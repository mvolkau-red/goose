// Goose `web` platform runtime engine (`stdlib/web_rt.goose`):
//   - Thread-per-core slot-direct event loop (Linux `io_uring` SINGLE_ISSUER|DEFER_TASKRUN +
//     multishot poll, automatic `epoll` fallback, Windows `WSAPoll`, macOS/BSD `poll`) вЂ” ZERO `fd2slot` hash dict!
//   - Cache-line-dense `ConnSlot` (`#assert sizeof<ConnSlot> <= 64`)
//   - Unified `io_ring` proactor TX/RX slab & zero-copy `SharedPage` sends (plain HTTP + Handshake-Dropped kTLS)
//   - HTTP/1.1 (`KnownHeaders`, `BodyPort`, `ChunkPort`, `gzip`) + HTTP/2 (`H2Req`, `H2_DATA` buffering,
//     `WINDOW_UPDATE`, multiplexed H2 SSE) + optional TLS 1.3 ALPN/kTLS (`--tls-cert`/`--tls-key`)
//   - Async SQLite WAL `writer_actor` with Linux `eventfd` wakeup (zero busy-spin) & Tier-1 `GOOSE_DEV_LISTEN_FD` handoff.
import std, os, fs, http, http_io, io_ring, ilp, sse, ws, binary, blake3, sim, storage_sim, gfork_core, crypto, secret, tls_crypto, log, metrics, gzip, zstd, brotli, sqlite, slot_pool, dictionary, json, spec;

namespace web_rt;

extern fn dev_signal_ready() -> bool = "gs_os_dev_signal_ready";

const MAX_PENDING_WR:        i64 = 4096;
const MAX_REM_POOL:          i64 = 4096;
const SLOWLORIS_TIMEOUT_SEC: u32 = 10;
const IDLE_TIMEOUT_SEC:      u32 = 60;
const H2_MAX_PENDING_BYTES:  i64 = 262144; // 256 KiB per-connection outbound H2 DATA cap

const CONN_HTTP: u8 = 0;
const CONN_SSE:  u8 = 1;
const CONN_WS:   u8 = 2;

// Cache-dense connection slot (<= 64-byte L1 cache line).
struct ConnSlot {
    fd:          i64  = -1,
    gen:         i64  = 0,
    tls_ssl:     i64  = 0,
    rem_idx:     i32  = -1,
    ktls_idx:    i32  = -1, // Lazy `KtlsRekeySlot` index for kTLS-dropped connections (-1 on plain HTTP)
    h2_idx:      i32  = -1,
    h2_d_idx:    i32  = -1,
    in_flight:   i32  = 0,
    push_slot:   i32  = -1, // Active `sse::SharedStream` / WS push subscriber slot (-1 if none)
    last_rx_sec:     u32  = 0,
    phase_start_sec: u32  = 0, // Stage 53B (WireLab M1): PhaseClock start for partial request/WS head
    conn_mode:       u8   = 0, // 0=HTTP, 1=SSE, 2=WS
    is_h2:       bool = false,
    h2_ready:    bool = false,
    seen_data:   bool = false,
    tls_ready:   bool = false,
    ktls_on:     bool = false,
    recv_muted:  bool = false,
}
#assert sizeof<ConnSlot> <= 64, "ConnSlot must fit inside one 64-byte L1 cache line";

// Lazily allocated 97B TLS 1.3 rekey state ONLY for kTLS-dropped connections (0 B on plain HTTP;
// zeroized via `crypto::secure_zero` on close; replaces 25.14 KiB OpenSSL `SSL*`!).
struct KtlsRekeySlot {
    rx_sec:  u8[48] = [0; 48],
    tx_sec:  u8[48] = [0; 48],
    sec_len: u8     = 0,
}

// `53C-WEB-BATTERIES`: Per-worker lock-free HTTP request & connection counters (`ConnSlot` untouched <= 64B!).
const METRICS_SNAP_MAGIC: u32 = 0x54454D47; // "GMET"
const METRICS_SNAP_BYTES: i64 = 60;

struct WorkerMetrics {
    wid:          i64 = 0,
    req_2xx:      u64 = 0,
    req_3xx:      u64 = 0,
    req_4xx:      u64 = 0,
    req_5xx:      u64 = 0,
    req_other:    u64 = 0,
    active_conns: u64 = 0,
}

inline fn note_status(ctx: Ctx&, status: i64) {
    ctx.last_status = clamp(status, 0, 999) as! u16;
}

inline fn record_metrics_status(m: WorkerMetrics&, status: i64) {
    if status >= 200 && status < 300 { m.req_2xx += 1; }
    else if status >= 300 && status < 400 { m.req_3xx += 1; }
    else if status >= 400 && status < 500 { m.req_4xx += 1; }
    else if status >= 500 && status < 600 { m.req_5xx += 1; }
    else if status > 0 { m.req_other += 1; }
}

fn encode_metrics_snapshot(m: const WorkerMetrics&, out: u8[>..]&) {
    out.clear();
    out.resize(METRICS_SNAP_BYTES, 0);
    store_le32(out[..], 0, METRICS_SNAP_MAGIC);
    store_le64(out[..], 4, m.wid as! u64);
    store_le64(out[..], 12, m.req_2xx);
    store_le64(out[..], 20, m.req_3xx);
    store_le64(out[..], 28, m.req_4xx);
    store_le64(out[..], 36, m.req_5xx);
    store_le64(out[..], 44, m.req_other);
    store_le64(out[..], 52, m.active_conns);
}

fn apply_metrics_snapshot(ctx: Ctx&, raw: const u8[:]) -> bool {
    if raw.len < METRICS_SNAP_BYTES || load_le32(raw, 0) != METRICS_SNAP_MAGIC { return false; }
    let wid = load_le64(raw, 4) as! i64;
    if wid == ctx.wid { return true; }
    let snap = WorkerMetrics {
        wid:          wid,
        req_2xx:      load_le64(raw, 12),
        req_3xx:      load_le64(raw, 20),
        req_4xx:      load_le64(raw, 28),
        req_5xx:      load_le64(raw, 36),
        req_other:    load_le64(raw, 44),
        active_conns: load_le64(raw, 52),
    };
    for i in 0..ctx.metrics_peers.len {
        if ctx.metrics_peers[i].wid == wid {
            ctx.metrics_peers[i] = snap;
            return true;
        }
    }
    if ctx.metrics_peers.len < 1024 { ctx.metrics_peers.push(snap); }
    return true;
}

// Broadcasts one worker's `GMET` snapshot via zero-copy `SharedPage<u8>` to peer worker mailboxes.
fn broadcast_metrics_snapshot(peer_tids: const i64[:], self_tid: i64, m: const WorkerMetrics&) -> i64 {
    #if TARGET_OS != "wasi" {
        if peer_tids.len <= 0 { return 0; }
        var raw: u8[>..] = [];
        encode_metrics_snapshot(m, raw);
        let sp, ok = sse::shared_freeze_bytes(raw[..]);
        defer shared_release(sp);
        if !ok { return 0; }
        var sent: i64 = 0;
        for tid in peer_tids {
            if tid == self_tid || tid < 0 { continue; }
            let cl = shared_clone(sp);
            if shared_mput(tid, cl) { sent += 1; }
        }
        return sent;
    }
    return 0;
}

#cold
fn format_worker_metrics_prom(ctx: const Ctx&, out: u8[>..]&) {
    var r2 = ctx.w_metrics.req_2xx;
    var r3 = ctx.w_metrics.req_3xx;
    var r4 = ctx.w_metrics.req_4xx;
    var r5 = ctx.w_metrics.req_5xx;
    var ro = ctx.w_metrics.req_other;
    var ac = ctx.w_metrics.active_conns;
    for pm in ctx.metrics_peers {
        r2 += pm.req_2xx;
        r3 += pm.req_3xx;
        r4 += pm.req_4xx;
        r5 += pm.req_5xx;
        ro += pm.req_other;
        ac += pm.active_conns;
    }
    metrics::append_prom_header(out, "gfork_http_requests_total", "Total HTTP requests by status class.", "counter");
    metrics::format_prometheus_counter_value(out, "gfork_http_requests_total", r2, "status=\"2xx\"");
    metrics::format_prometheus_counter_value(out, "gfork_http_requests_total", r3, "status=\"3xx\"");
    metrics::format_prometheus_counter_value(out, "gfork_http_requests_total", r4, "status=\"4xx\"");
    metrics::format_prometheus_counter_value(out, "gfork_http_requests_total", r5, "status=\"5xx\"");
    metrics::format_prometheus_counter_value(out, "gfork_http_requests_total", ro, "status=\"other\"");
    metrics::append_prom_header(out, "gfork_http_active_connections", "Current active HTTP connections.", "gauge");
    metrics::format_prometheus_gauge_value(out, "gfork_http_active_connections", ac as! i64);
}

// `53B-SEC-CLUSTER`: Lazily allocated mTLS verified peer cert identity (extracted pre-kTLS `SSL_free`!).
struct PeerCertInfo {
    spiffe:     u8[128] = [0; 128],
    spiffe_len: i32     = 0,
    sha256:     u8[32]  = [0; 32],
    has_sha256: bool    = false,
}

const H2_FLOW_MAX_STREAMS:         i64 = 16;
const H2_STREAM_MAX_PENDING_BYTES: i64 = 131072; // B+P per-stream cap inside 256 KiB H2FlowBuf (128 KiB reserve for siblings)
const H2_RX_WU_THRESHOLD:          i64 = 32767;  // rammux T_c = H2_INIT_WIN / 2 WINDOW_UPDATE coalescing threshold
const H2_MAX_DRAIN_BYTES_DEF:      i64 = 196608; // per-drain chunk cap keeping frame headers safely under 256 KiB tx_cap

// On-demand 256 KiB HTTP/2 flow-control queue buffer (allocated ONLY when a peer
// exhausts its flow-control window; 0 bytes on idle or fast H2 connections!).
struct H2FlowBuf {
    buf: u8[262144] = [0; 262144],
}

// RFC 9113 HTTP/2 outbound flow-control state (tiny fixed metadata; 0 bytes on HTTP/1.1!).
// Narrowed `wins: i32[16]` (-64 B) + `rr_cursor` for rammux 1-frame Turns round-robin fairness.
struct H2FlowState {
    conn_send_win:   i64      = http::H2_INIT_WIN,
    init_stream_win: i64      = http::H2_INIT_WIN,
    stalled_sec:     u32      = 0,
    buf_idx:         i32      = -1,
    n_pending:       i32      = 0,
    buf_len:         i32      = 0,
    pending_bytes:   i32      = 0,
    rr_cursor:       u8       = 0,
    sids:            u32[16]  = [0; 16],
    offs:            i32[16]  = [0; 16],
    lens:            i32[16]  = [0; 16],
    wins:            i32[16]  = [0; 16],
    ends:            bool[16] = [false; 16],
}

// Combined per-HTTP/2-connection state (HPACK dynamic table allocated lazily in `hpack_pool`:
// `5.4 KiB -> ~348 B` <= 512 B on idle & static-table H2 connections!).
struct H2ConnState {
    hpack_idx:       i32         = -1,
    last_client_sid: u32         = 0, // Stage 53B (WireLab M7): RFC 9113 §5.1.1 monotonic odd stream_id
    rst_sec:         u32         = 0, // Stage 53B (WireLab M7): CVE-2023-44487 Rapid Reset window sec
    ctrl_sec:        u32         = 0, // rammux/CVE-2019-9512/9515: PING/SETTINGS flood window sec
    sse_h2_sid:      u32         = 0, // Stage 53B (Seam #2): Active H2 SSE push stream id
    conn_rx_unacked: i32         = 0, // rammux T_c=32KiB inbound DATA WINDOW_UPDATE coalescing accumulator
    rst_cnt:         u16         = 0, // Stage 53B (WireLab M7): RST_STREAM count in `rst_sec`
    ctrl_cnt:        u16         = 0, // rammux/CVE-2019-9512/9515: PING+SETTINGS count in `ctrl_sec`
    flow:            H2FlowState = H2FlowState { .. },
}
#assert sizeof<H2ConnState> <= 512, "H2ConnState must keep HPACK table lazy";

fn h2_flow_release(fs: H2FlowState&, fb_pool: bitmap_pool<H2FlowBuf>&) {
    if fs.buf_idx >= 0 {
        bp_free(fb_pool, fs.buf_idx);
        fs.buf_idx = -1;
    }
    fs.conn_send_win = http::H2_INIT_WIN;
    fs.init_stream_win = http::H2_INIT_WIN;
    fs.stalled_sec = 0;
    fs.n_pending = 0;
    fs.buf_len = 0;
    fs.pending_bytes = 0;
    fs.rr_cursor = 0;
}

// Inbound DATA connection-level WINDOW_UPDATE coalescing (`T_c = H2_INIT_WIN / 2 = 32767`).
// Emits connection `WINDOW_UPDATE(0)` ONLY when unacked bytes reach `T_c` (eliminates 26x 1B amplification DoS).
fn h2_rx_data_window_update(conn_rx_unacked: i32&, frame_bytes: i64, w: u8[>..]&) -> bool {
    if frame_bytes <= 0 { return false; }
    let tot = conn_rx_unacked + frame_bytes;
    if tot >= H2_RX_WU_THRESHOLD {
        http::h2_write_window_update(w, 0, tot as! u32);
        conn_rx_unacked = 0;
        return true;
    }
    conn_rx_unacked = tot as! i32;
    return false;
}

// Compacts live queued DATA & pre-response stream window credits in-place, freeing `H2FlowBuf` when empty.
fn h2_flow_compact(fs: H2FlowState&, fb_pool: bitmap_pool<H2FlowBuf>&) {
    let bi = fs.buf_idx as i64;
    var dst: i64 = 0;
    var dst_off: i64 = 0;
    var rem_total: i64 = 0;
    for i in 0..(fs.n_pending as i64) {
        let ln = fs.lens[i] as i64;
        let is_pre = ln == 0 && fs.sids[i] != 0 && !fs.ends[i];
        if ln <= 0 && !is_pre { continue; }
        let src_off = fs.offs[i] as i64;
        if ln > 0 && bi >= 0 && dst_off != src_off {
            // `dst_off <= src_off` always holds -> forward loop is strictly overlap-safe.
            for k in 0..ln { fb_pool.items[bi].buf[dst_off + k] = fb_pool.items[bi].buf[src_off + k]; }
        }
        fs.sids[dst] = fs.sids[i];
        fs.offs[dst] = if ln > 0 { dst_off as! i32 } else { 0 };
        fs.lens[dst] = ln as! i32;
        fs.wins[dst] = fs.wins[i];
        fs.ends[dst] = fs.ends[i];
        dst += 1;
        if ln > 0 {
            dst_off += ln;
            rem_total += ln;
        }
    }
    fs.n_pending = dst as! i32;
    fs.buf_len = dst_off as! i32;
    fs.pending_bytes = rem_total as! i32;
    if dst == 0 { fs.rr_cursor = 0; }
    else if fs.rr_cursor >= dst { fs.rr_cursor = (fs.rr_cursor % dst) as! u8; }
    if rem_total == 0 {
        fs.stalled_sec = 0;
        if fs.buf_idx >= 0 {
            bp_free(fb_pool, fs.buf_idx);
            fs.buf_idx = -1;
        }
    }
}

// Two-pass validate-then-apply RFC 9113 §6.5 SETTINGS frame (`SETTINGS_INITIAL_WINDOW_SIZE`, ID=0x0004).
// Leaves `fs` untouched and returns `false` on malformed length or `FLOW_CONTROL_ERROR` (> 2^31 - 1).
fn h2_apply_settings(fs: H2FlowState&, payload: const u8[:]) -> bool {
    if (payload.len % 6) != 0 { return false; }
    var sim_init = fs.init_stream_win;
    var off: i64 = 0;
    while off + 6 <= payload.len {
        let sid_id: i64 = ((payload[off] as i64) << 8) | payload[off + 1];
        let val: i64 = ((payload[off + 2] as i64) << 24) | ((payload[off + 3] as i64) << 16) |
                       ((payload[off + 4] as i64) << 8) | payload[off + 5];
        if sid_id == 4 {
            if val > http::H2_MAX_WIN { return false; }
            let cum_delta = val - fs.init_stream_win;
            for i in 0..(fs.n_pending as i64) {
                if fs.lens[i] > 0 || (fs.sids[i] != 0 && !fs.ends[i]) {
                    let nw = fs.wins[i] + cum_delta;
                    if nw > http::H2_MAX_WIN || nw < -2147483647 { return false; }
                }
            }
            sim_init = val;
        }
        off += 6;
    }
    let net_delta = sim_init - fs.init_stream_win;
    if net_delta != 0 {
        fs.init_stream_win = sim_init;
        for i in 0..(fs.n_pending as i64) {
            if fs.lens[i] > 0 || (fs.sids[i] != 0 && !fs.ends[i]) {
                fs.wins[i] = (fs.wins[i] + net_delta) as! i32;
            }
        }
    }
    return true;
}

// Applies inbound RFC 9113 §6.9 WINDOW_UPDATE frame (`sid == 0` connection, `sid > 0` stream).
// Rejects ghost idle-stream WINDOW_UPDATE (`last_client_sid >= 0 && (sid > last_client_sid || even)`), 0-inc, and > 2^31-1 overflow.
fn h2_apply_window_update(fs: H2FlowState&, fb_pool: bitmap_pool<H2FlowBuf>&, sid: u32, payload: const u8[:],
                          last_client_sid: i64 = -1) -> bool {
    if payload.len != 4 { return false; }
    let inc: i64 = (((payload[0] & 0x7F) as i64) << 24) | ((payload[1] as i64) << 16) |
                   ((payload[2] as i64) << 8) | payload[3];
    if inc <= 0 { return false; }
    if sid == 0 {
        if fs.conn_send_win + inc > http::H2_MAX_WIN { return false; }
        fs.conn_send_win += inc;
        return true;
    }
    // RFC 9113 §5.1 / EXP-R3C: WINDOW_UPDATE on an idle (never-opened) or even stream is a connection PROTOCOL_ERROR!
    if last_client_sid >= 0 && (sid > last_client_sid || (sid & 1) == 0) { return false; }
    for i in 0..(fs.n_pending as i64) {
        if fs.sids[i] == sid && (fs.lens[i] > 0 || !fs.ends[i]) {
            let nw = fs.wins[i] + inc;
            if nw > http::H2_MAX_WIN { return false; }
            fs.wins[i] = nw as! i32;
            return true;
        }
    }
    // Pre-response stream WINDOW_UPDATE: validate overflow & record credit until response DATA arrives.
    if fs.init_stream_win + inc > http::H2_MAX_WIN { return false; }
    if fs.n_pending >= H2_FLOW_MAX_STREAMS { h2_flow_compact(fs, fb_pool); }
    let np = fs.n_pending as i64;
    if np >= H2_FLOW_MAX_STREAMS { return false; }
    fs.sids[np] = sid;
    fs.offs[np] = 0;
    fs.lens[np] = 0;
    fs.wins[np] = (fs.init_stream_win + inc) as! i32;
    fs.ends[np] = false;
    fs.n_pending = (np + 1) as! i32;
    return true;
}

// Drops any queued outbound DATA or pre-response window credit for a reset stream (`RST_STREAM`).
fn h2_flow_rst_stream(fs: H2FlowState&, fb_pool: bitmap_pool<H2FlowBuf>&, sid: u32) {
    for i in 0..(fs.n_pending as i64) {
        if fs.sids[i] == sid {
            fs.sids[i] = 0;
            fs.lens[i] = 0;
            fs.ends[i] = true;
        }
    }
    h2_flow_compact(fs, fb_pool);
}

// Drains queued outbound HTTP/2 DATA frames using rammux 1-frame Turns round-robin (`rr_cursor`)
// capped at `max_drain_bytes` per call (preventing EXP-R3A stream-0 starvation & EXP-R3B tx_cap overflow).
fn h2_drain_flow(fs: H2FlowState&, fb_pool: bitmap_pool<H2FlowBuf>&, w: u8[>..]&, now_sec: u32,
                 max_drain_bytes: i64 = H2_MAX_DRAIN_BYTES_DEF) {
    if fs.pending_bytes <= 0 || fs.buf_idx < 0 { fs.stalled_sec = 0; return; }
    let bi = fs.buf_idx as i64;
    let n = fs.n_pending as i64;
    if n <= 0 { fs.stalled_sec = 0; return; }
    let cap = if max_drain_bytes > 0 { max_drain_bytes } else { H2_MAX_DRAIN_BYTES_DEF };
    var drained: i64 = 0;
    var cur: i64 = fs.rr_cursor % n;
    while fs.conn_send_win > 0 && drained < cap {
        var progress = false;
        for step in 0..n {
            if fs.conn_send_win <= 0 || drained >= cap { break; }
            let idx = (cur + step) % n;
            let ln = fs.lens[idx] as i64;
            let swin = fs.wins[idx] as i64;
            if ln <= 0 || swin <= 0 { continue; }
            let budget = min(http::H2_MAX_FRAME_SIZE, cap - drained);
            let chunk = min(ln, min(budget, min(fs.conn_send_win, swin)));
            if chunk <= 0 { continue; }
            let off = fs.offs[idx] as i64;
            let is_last = (chunk == ln) && fs.ends[idx];
            let fl: u8 = if is_last { http::H2_FLAG_END_STREAM } else { 0 };
            http::h2_write_frame(w, http::H2_DATA, fl, fs.sids[idx], fb_pool.items[bi].buf[off..off + chunk]);
            fs.conn_send_win -= chunk;
            fs.wins[idx] = (swin - chunk) as! i32;
            fs.offs[idx] = (off + chunk) as! i32;
            fs.lens[idx] = (ln - chunk) as! i32;
            if ln - chunk == 0 && fs.ends[idx] { fs.sids[idx] = 0; }
            drained += chunk;
            cur = (idx + 1) % n;
            progress = true;
            break; // 1-frame Turn complete; advance rr_cursor to next sibling stream!
        }
        if !progress { break; }
    }
    fs.rr_cursor = cur as! u8;
    h2_flow_compact(fs, fb_pool);
    if fs.pending_bytes > 0 && fs.stalled_sec == 0 { fs.stalled_sec = now_sec; }
}

// Writes HTTP/2 DATA frames for `sid` respecting RFC 9113 peer flow-control windows,
// rammux congested-arrival enqueue (when `pending_bytes > 0`), single-entry-per-stream FIFO
// ordering (for multi-frame `!end_stream` H2 SSE / Arrow Flight), and `B+P` per-stream `128 KiB` cap.
fn h2_write_data_flow(fs: H2FlowState&, fb_pool: bitmap_pool<H2FlowBuf>&,
                      w: u8[>..]&, sid: u32, body: const u8[:], now_sec: u32,
                      end_stream: bool = true, max_drain_bytes: i64 = H2_MAX_DRAIN_BYTES_DEF) -> bool {
    let cap = if max_drain_bytes > 0 { max_drain_bytes } else { H2_MAX_DRAIN_BYTES_DEF };
    // O(1) direct DATA fast path for single-frame `end_stream` responses with zero pending flow entries!
    if likely(end_stream && fs.n_pending == 0 && body.len <= http::H2_MAX_FRAME_SIZE &&
              body.len <= fs.conn_send_win && body.len <= fs.init_stream_win && w.len + body.len + 9 <= cap) {
        if body.len > 0 || end_stream {
            http::h2_write_frame(w, http::H2_DATA, http::H2_FLAG_END_STREAM, sid, body);
            fs.conn_send_win -= body.len;
        }
        return true;
    }
    var swin = fs.init_stream_win;
    var existing_idx: i64 = -1;
    var credit_idx: i64 = -1;
    for i in 0..(fs.n_pending as i64) {
        if fs.sids[i] == sid && fs.lens[i] > 0 {
            existing_idx = i;
            swin = fs.wins[i];
            break;
        }
        if fs.sids[i] == sid && fs.lens[i] == 0 && !fs.ends[i] {
            credit_idx = i;
            swin = fs.wins[i];
        }
    }
    if body.len == 0 {
        if end_stream {
            if existing_idx >= 0 {
                fs.ends[existing_idx] = true;
            } else {
                if credit_idx >= 0 { fs.sids[credit_idx] = 0; fs.ends[credit_idx] = true; }
                http::h2_write_frame(w, http::H2_DATA, http::H2_FLAG_END_STREAM, sid, body);
            }
        }
        return true;
    }
    var off: i64 = 0;
    // rammux congested-arrival rule: when peer window already has queued streams (`pending_bytes > 0`)
    // or this stream already has queued frames (`existing_idx >= 0`), enqueue behind existing bytes
    // instead of jumping the queue or reordering frames, then drain fairly in 1-frame Turns!
    if fs.pending_bytes == 0 && existing_idx < 0 {
        while off < body.len && fs.conn_send_win > 0 && swin > 0 && w.len + 9 < cap {
            let w_rem = cap - w.len - 9;
            let chunk = min(body.len - off, min(http::H2_MAX_FRAME_SIZE, min(w_rem, min(fs.conn_send_win, swin))));
            if chunk <= 0 { break; }
            let fl: u8 = if end_stream && off + chunk == body.len { http::H2_FLAG_END_STREAM } else { 0 };
            http::h2_write_frame(w, http::H2_DATA, fl, sid, body[off..off + chunk]);
            fs.conn_send_win -= chunk;
            swin -= chunk;
            off += chunk;
        }
    }
    let rem = body.len - off;
    if rem == 0 {
        if end_stream {
            if credit_idx >= 0 { fs.sids[credit_idx] = 0; fs.ends[credit_idx] = true; }
        } else {
            // Persist remaining stream window credit across repeated `!end_stream` writes (H2 SSE / Flight).
            if credit_idx >= 0 {
                fs.wins[credit_idx] = swin as! i32;
            } else {
                if fs.n_pending >= H2_FLOW_MAX_STREAMS { h2_flow_compact(fs, fb_pool); }
                let np = fs.n_pending as i64;
                if np >= H2_FLOW_MAX_STREAMS { return false; }
                fs.sids[np] = sid;
                fs.offs[np] = 0;
                fs.lens[np] = 0;
                fs.wins[np] = swin as! i32;
                fs.ends[np] = false;
                fs.n_pending = (np + 1) as! i32;
            }
        }
        return true;
    }
    // B+P per-stream reservation cap (`H2_STREAM_MAX_PENDING_BYTES = 128 KiB`): no single stream
    // can monopolize all 256 KiB of `H2FlowBuf` and starve sibling streams (EXP-R3D).
    let old_len: i64 = if existing_idx >= 0 { fs.lens[existing_idx] } else { 0 };
    if old_len + rem > H2_STREAM_MAX_PENDING_BYTES { return false; }
    if existing_idx >= 0 {
        // Coalesce into ONE contiguous FIFO entry for `sid`, preserving strict monotonic `offs[]`
        // (`offs[0] < offs[1] < ... < offs[n-1]`) required by `h2_flow_compact`'s forward copy loop!
        let bi = fs.buf_idx as i64;
        let old_off = fs.offs[existing_idx] as i64;
        let np = fs.n_pending as i64;
        if existing_idx == np - 1 && old_off + old_len == fs.buf_len && fs.buf_len + rem <= H2_MAX_PENDING_BYTES {
            // Tail fast-path: append `body[off..]` directly in-place (0 extra copy)!
            let bl: i64 = fs.buf_len;
            copy_from(fb_pool.items[bi].buf[bl..bl + rem], body[off..]);
            fs.lens[existing_idx] = (old_len + rem) as! i32;
            fs.ends[existing_idx] = end_stream;
            fs.buf_len = (bl + rem) as! i32;
            fs.pending_bytes = (fs.pending_bytes + rem) as! i32;
        } else {
            let need_tail = old_len + rem;
            if fs.buf_len + need_tail > H2_MAX_PENDING_BYTES {
                h2_flow_compact(fs, fb_pool);
                existing_idx = -1;
                for i in 0..(fs.n_pending as i64) {
                    if fs.sids[i] == sid && fs.lens[i] > 0 { existing_idx = i; break; }
                }
                if existing_idx < 0 { return false; }
            }
            if fs.buf_len + need_tail > H2_MAX_PENDING_BYTES { return false; }
            let bi2 = fs.buf_idx as i64;
            let ooff = fs.offs[existing_idx] as i64;
            let bl = fs.buf_len as i64;
            let w_save = fs.wins[existing_idx];
            copy_from(fb_pool.items[bi2].buf[bl..bl + old_len], fb_pool.items[bi2].buf[ooff..ooff + old_len]);
            copy_from(fb_pool.items[bi2].buf[bl + old_len..bl + need_tail], body[off..]);
            // Shift `existing_idx + 1 .. np2 - 1` down by 1 and place coalesced entry at `np2 - 1`!
            let np2 = fs.n_pending as i64;
            for j in existing_idx..np2 - 1 {
                fs.sids[j] = fs.sids[j + 1];
                fs.offs[j] = fs.offs[j + 1];
                fs.lens[j] = fs.lens[j + 1];
                fs.wins[j] = fs.wins[j + 1];
                fs.ends[j] = fs.ends[j + 1];
            }
            let last = np2 - 1;
            fs.sids[last] = sid;
            fs.offs[last] = bl as! i32;
            fs.lens[last] = need_tail as! i32;
            fs.wins[last] = w_save;
            fs.ends[last] = end_stream;
            fs.buf_len = (bl + need_tail) as! i32;
            fs.pending_bytes = (fs.pending_bytes + rem) as! i32;
        }
    } else {
        if credit_idx >= 0 { fs.sids[credit_idx] = 0; fs.ends[credit_idx] = true; }
        if fs.n_pending >= H2_FLOW_MAX_STREAMS || fs.buf_len + rem > H2_MAX_PENDING_BYTES {
            h2_flow_compact(fs, fb_pool);
        }
        let bl = fs.buf_len as i64;
        let np = fs.n_pending as i64;
        if np >= H2_FLOW_MAX_STREAMS || bl + rem > H2_MAX_PENDING_BYTES { return false; }
        if fs.buf_idx < 0 {
            fs.buf_idx = bp_alloc(fb_pool, H2FlowBuf { .. }) as! i32;
        }
        let bi = fs.buf_idx as i64;
        copy_from(fb_pool.items[bi].buf[bl..bl + rem], body[off..]);
        fs.sids[np] = sid;
        fs.offs[np] = bl as! i32;
        fs.lens[np] = rem as! i32;
        fs.wins[np] = swin as! i32;
        fs.ends[np] = end_stream;
        fs.n_pending = (np + 1) as! i32;
        fs.buf_len = (bl + rem) as! i32;
        fs.pending_bytes = (fs.pending_bytes + rem) as! i32;
    }
    if fs.stalled_sec == 0 { fs.stalled_sec = now_sec; }
    let rem_budget = cap - w.len;
    if fs.conn_send_win > 0 && rem_budget > 0 {
        h2_drain_flow(fs, fb_pool, w, now_sec, rem_budget);
    }
    return true;
}

pure fn should_evict_conn(sl: const ConnSlot&, h2_stalled_sec: u32, now_sec: u32,
                          slowloris_sec: u32, idle_sec: u32, ws_in_frag: bool = false) -> bool {
    // Stage 53B/53C: Long-lived SSE stays exempt; WS evicts stalled partial frames OR unfinished fragmented messages.
    if sl.conn_mode == CONN_SSE { return false; }
    if sl.conn_mode == CONN_WS {
        return (sl.rem_idx != -1 || ws_in_frag) && sl.phase_start_sec > 0 && now_sec >= sl.phase_start_sec &&
               (now_sec - sl.phase_start_sec) > slowloris_sec;
    }
    let age: u32 = if now_sec >= sl.last_rx_sec { now_sec - sl.last_rx_sec } else { 0 };
    let p_start: u32 = if sl.phase_start_sec > 0 { sl.phase_start_sec } else { sl.last_rx_sec };
    let phase_age: u32 = if now_sec >= p_start { now_sec - p_start } else { 0 };
    let has_partial = !sl.seen_data || sl.rem_idx != -1 || sl.h2_d_idx >= 0;
    let slow_hdr = sl.in_flight == 0 && has_partial && phase_age > slowloris_sec;
    let idle_ka = sl.in_flight == 0 && !has_partial && age > idle_sec;
    let h2_stall = sl.is_h2 && h2_stalled_sec > 0 && now_sec >= h2_stalled_sec &&
                   (now_sec - h2_stalled_sec) > slowloris_sec;
    return slow_hdr || idle_ka || h2_stall;
}

fn env_i64_or(name: const u8[:], fallback: i64, lo: i64, hi: i64) -> i64 {
    var ev: u8[>..] = [];
    if env(name, ev) && ev.len > 0 {
        let v, ok = parse_int(ev[..]);
        if ok && v >= lo && v <= hi { return v; }
    }
    return fallback;
}

struct RemBuf {
    len: i64       = 0,
    buf: u8[16384] = [0; 16384],
}

// Allocated from `h2_data_pool` ONLY for HTTP/2 requests carrying DATA frames (`POST /echo`, `POST /api/...`).
// Intrusive `next_idx` supports up to `H2_FLOW_MAX_STREAMS` (16) concurrent H2 POST streams per connection (0 B added to `ConnSlot`!).
struct H2StreamReq {
    next_idx:           i32       = -1,
    sid:                u32       = 0,
    method_len:         u16       = 0,
    path_len:           u16       = 0,
    query_len:          u16       = 0,
    auth_len:           u16       = 0,
    traceparent_len:    u16       = 0,
    x_gfork_lsn_len:    u16       = 0,
    last_event_id_len:  u16       = 0,
    cookie_len:         u16       = 0,
    origin_len:         u16       = 0,
    sec_fetch_site_len: u16       = 0,
    host_len:           u16       = 0,
    if_none_match_len:  u16       = 0,
    range_len:          u16       = 0,
    body_len:           i32       = 0,
    accept_enc:         u8        = 0,
    method:             u8[16]    = [0; 16],
    path:               u8[256]   = [0; 256],
    query:              u8[1024]  = [0; 1024],
    auth:               u8[512]   = [0; 512],
    traceparent:        u8[64]    = [0; 64],
    x_gfork_lsn:        u8[32]    = [0; 32],
    last_event_id:      u8[64]    = [0; 64],
    cookie:             u8[2048]  = [0; 2048],
    origin:             u8[256]   = [0; 256],
    sec_fetch_site:     u8[32]    = [0; 32],
    host:               u8[256]   = [0; 256],
    if_none_match:      u8[128]   = [0; 128],
    range:              u8[64]    = [0; 64],
    body:               u8[16384] = [0; 16384],
}

struct PendingWrite {
    fd:            i64,
    sidx:          i64,
    gen:           i64,
    keep_alive:    bool,
    is_h2:         bool,
    h2_sid:        u32,
    shed_tracked:  bool = false,
    shed_admit_ns: i64  = 0,
}

const DB_SQLITE: i64 = 0;
const DB_GFORK:  i64 = 1;
const DB_SHADOW: i64 = 2;

// ---- Stage 41A: Multi-Core `DB_GFORK` Single-Writer + `SharedPage<u8>` CQRS Read Replica ----
struct GforkWriteReq {
    reply_tid:   i64     = -2, // -2 = no reply; -1 = main thread; >=0 = worker thread
    wake_ring:   i64     = -1,
    tag:         i64     = 0,
    trace_hi:    u64     = 0,  // Stage 53B (Seam #4): Cross-thread W3C traceparent high 64b
    trace_lo:    u64     = 0,  // Stage 53B (Seam #4): Cross-thread W3C traceparent low 64b
    span_id:     u64     = 0,  // Stage 53B (Seam #4): Cross-thread span id
    deadline_ns: i64     = 0,  // Stage 53B (Seam #4): Pre-commit monotonic ns deadline (0 = none)
    op:          u8      = gfork_core::OP_PUT,
    table_id:    u8      = 1,
    k_len:       i32     = 0,
    v_len:       i32     = 0,
    key:         u8[128] = [0; 128],
    val:         u8[512] = [0; 512],
}

struct GforkWriteAck {
    tag: i64  = 0,
    lsn: u64  = 0,
    ok:  bool = false,
}

root struct GforkReadReplica {
    applied_lsn:   u64                     = 0,
    wal_base_lsn:  u64                     = 0,
    wal_pos:       i64                     = 0,
    wal_crc:       u32                     = 0,
    hash_seed:     u64                     = 0, // Stage 53B: per-instance HashDoS seed
    pages_drained: i64                     = 0,
    frames_applied: i64                    = 0,
    arena:         u8[>..]                 = [],
    recs:          gfork_core::KvRec[>..]  = [],
    buckets:       dictionary<u64, i64>    = dictionary<u64, i64> {},
}

// Stage 43B: Zero-copy `shared_view(page)` + Single-CRC Pass-1 WAL page consumer with direct
// `#view`/SSE callback `F(op: u8, table_id: u8, lsn: u64, key: const u8[:], val: const u8[:])`!
// Pass 1 validates the full CRC32C chain & strict monotonic LSN BEFORE mutating state; Pass 2 uses
// zero-CRC `decode_wal_frame_hdr` (0 heap copies, 1x CRC32C!).
fn wal_page_apply_with<F>(rep: GforkReadReplica&, page: linear SharedPage<u8>) -> bool, i64 {
    defer shared_release(page);
    let pg = shared_view(page);
    let nbytes = pg.len;
    if nbytes < gfork_core::SHARED_WAL_HDR_BYTES { return false, 0; }
    if binary::u32le(pg, 0) != gfork_core::SHARED_WAL_MAGIC { return false, 0; }
    let base_lsn = binary::u64le(pg, 4);
    let start_u  = binary::u64le(pg, 12);
    let pay_u    = binary::u64le(pg, 20);
    if start_u > 0x7FFFFFFFFFFFFFFF || pay_u == 0 || pay_u > ((nbytes - gfork_core::SHARED_WAL_HDR_BYTES) as! u64) {
        return false, 0;
    }
    let start_pos = start_u as! i64;
    let pay_len   = pay_u as! i64;
    var chk_base = rep.wal_base_lsn;
    var chk_pos = rep.wal_pos;
    var chk_crc = rep.wal_crc;
    if base_lsn < chk_base { return true, 0; }
    if base_lsn != chk_base {
        if rep.applied_lsn < base_lsn { return false, 0; }
        chk_base = base_lsn;
        chk_pos = 0;
        chk_crc = 0;
    }
    var skip: i64 = 0;
    if start_pos != chk_pos {
        if base_lsn == chk_base && start_pos >= 0 && start_pos < chk_pos {
            let s_off = chk_pos - start_pos;
            if pay_len <= s_off { return true, 0; }
            skip = s_off;
        } else {
            return false, 0;
        }
    }
    let chunk = pg[gfork_core::SHARED_WAL_HDR_BYTES..gfork_core::SHARED_WAL_HDR_BYTES + pay_len];

    // Pass 1 (zero copies, 1x CRC32C!): verify every frame's CRC32C chain, contiguity, and `U64_MAX` overflow!
    var v_off = skip;
    var v_crc = chk_crc;
    var v_lsn = rep.applied_lsn;
    var prev_lsn: u64 = 0;
    var has_prev = false;
    while v_off < pay_len {
        let fr = gfork_core::decode_wal_frame(chunk[v_off..], v_crc);
        if !fr.ok || fr.total_len <= 0 || fr.total_len > pay_len - v_off { return false, 0; }
        if has_prev && (prev_lsn == gfork_core::U64_MAX || fr.lsn != prev_lsn + 1) { return false, 0; }
        if fr.lsn > v_lsn {
            if v_lsn == gfork_core::U64_MAX || fr.lsn != v_lsn + 1 { return false, 0; }
            v_lsn = fr.lsn;
        }
        prev_lsn = fr.lsn;
        has_prev = true;
        v_crc = fr.frame_crc;
        v_off += fr.total_len;
    }

    // Pass 2 (zero-CRC header parse): apply all pre-validated frames in-place + fire `F`!
    if rep.hash_seed == 0 {
        let rs = random_seed();
        rep.hash_seed = if rs != 0 { rs } else { 0x9E3779B97F4A7C15 };
    }
    rep.wal_base_lsn = chk_base;
    rep.wal_pos = chk_pos;
    rep.wal_crc = chk_crc;
    var applied: i64 = 0;
    var a_off = skip;
    while a_off < pay_len {
        let fr = gfork_core::decode_wal_frame_hdr(chunk[a_off..]);
        if !fr.ok || fr.total_len <= 0 || fr.total_len > pay_len - a_off { return false, applied; }
        if fr.lsn > rep.applied_lsn {
            let ko = a_off + gfork_core::WAL_REC_HDR;
            let ke = ko + fr.key_len;
            let ve = a_off + fr.total_len;
            if fr.table_id < gfork_core::STREAM_TABLE_ID &&
               (fr.op == gfork_core::OP_PUT || fr.op == gfork_core::OP_DEL) {
                let _ = gfork_core::arena_index_put(rep.buckets, rep.recs, rep.arena,
                                                    fr.table_id, fr.op == gfork_core::OP_DEL, fr.lsn, 0, 0,
                                                    chunk[ko..ke], chunk[ke..ve], true, rep.hash_seed);
            }
            F(fr.op, fr.table_id, fr.lsn, chunk[ko..ke], chunk[ke..ve]);
            rep.applied_lsn = fr.lsn;
            rep.frames_applied += 1;
            applied += 1;
        }
        rep.wal_crc = fr.frame_crc;
        rep.wal_pos += fr.total_len;
        a_off += fr.total_len;
    }
    rep.pages_drained += 1;
    return true, applied;
}

// Consumes one frozen `"GWAL"` `SharedPage<u8>` delta into a worker-local CQRS read replica.
fn gfork_replica_apply_page(rep: GforkReadReplica&, page: linear SharedPage<u8>) -> bool, i64 {
    return wal_page_apply_with(rep, page) { _op, _tid, _lsn, _k, _v =>
        let _ = _op; let _ = _tid; let _ = _lsn; let _ = _k.len; let _ = _v.len;
    };
}

#if TARGET_OS != "wasi" {
fn gfork_replica_drain(rep: GforkReadReplica&, max_pages: i64 = 64) -> i64 {
    var total: i64 = 0;
    let lim = if max_pages < 1 { 1 } else { max_pages };
    for _ in 0..lim {
        let pg, ok = shared_mpoll<u8>();
        if !ok {
            shared_release(pg);
            break;
        }
        let ok_a, n = gfork_replica_apply_page(rep, pg);
        if !ok_a { break; }
        total += n;
    }
    return total;
}

// Single-writer `GforkCore` actor step: validates user table IDs (`1..60`, blocking internal stream/2PC/cursor
// tables!), auto-rotates WAL if needed, commits ONE WAL batch (publishing `"GWAL"` SharedPage + wake), and acks.
const GFORK_OP_CTRL: u8 = 255;

fn gfork_writer_step_with<D>(core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                             first_req: const GforkWriteReq&, has_first: bool, max_batch: i64 = 64) -> i64 {
    let lim = clamp(max_batch, 1, gfork_core::WORKER_RING_CAP);
    var reqs: GforkWriteReq[>..] = [];
    var cur_used: i64 = gfork_core::WAL_PAGE_HDR;
    var wal_need: i64 = 0;
    var used_first = !has_first;
    for _ in 0..lim {
        var req = GforkWriteReq {};
        var got = false;
        if !used_first {
            req = first_req;
            got = true;
            used_first = true;
        } else {
            let r_p, g_p = mpoll<GforkWriteReq>();
            req = r_p;
            got = g_p;
        }
        if !got { break; }
        if req.op == GFORK_OP_CTRL { continue; }
        // Stage 53B (Seam #4): Pre-commit deadline fast-drop (never waste WAL fsync on expired writes!).
        if req.deadline_ns > 0 && clock_ns() > req.deadline_ns {
            if req.reply_tid >= -1 { let _ = mput(req.reply_tid, GforkWriteAck { tag: req.tag, lsn: 0, ok: false }); }
            if req.wake_ring > 0 { io_ring::wake(req.wake_ring); }
            continue;
        }
        let valid_op = req.op == gfork_core::OP_PUT || req.op == gfork_core::OP_DEL;
        let valid_tid = req.table_id >= 1 && req.table_id < gfork_core::STREAM_TABLE_ID;
        if !valid_op || !valid_tid {
            if req.reply_tid >= -1 { let _ = mput(req.reply_tid, GforkWriteAck { tag: req.tag, lsn: 0, ok: false }); }
            if req.wake_ring > 0 { io_ring::wake(req.wake_ring); }
            continue;
        }
        let kl = clamp(req.k_len as i64, 0, 128);
        let vl = if req.op == gfork_core::OP_DEL { 0 } else { clamp(req.v_len as i64, 0, 512) };
        let fbytes = gfork_core::WAL_REC_HDR + kl + vl;
        if cur_used > gfork_core::WAL_PAGE_HDR && cur_used + fbytes > gfork_core::PAGE_SIZE {
            wal_need += gfork_core::align_page_up(cur_used);
            cur_used = gfork_core::WAL_PAGE_HDR;
        }
        cur_used += fbytes;
        reqs.push(req);
    }
    if reqs.len == 0 { return 0; }
    if cur_used > gfork_core::WAL_PAGE_HDR {
        wal_need += gfork_core::align_page_up(cur_used);
    }
    let wal_cap = gfork_core::effective_wal_cap(core);
    if (core.wal_tail_off as i64) + wal_need > wal_cap {
        gfork_core::freeze_warm(core);
        if !gfork_core::flush_cold(core, dev, s) || !gfork_core::rotate_wal(core, dev, s) {
            for rq in reqs {
                if rq.reply_tid >= -1 { let _ = mput(rq.reply_tid, GforkWriteAck { tag: rq.tag, lsn: 0, ok: false }); }
                if rq.wake_ring > 0 { io_ring::wake(rq.wake_ring); }
            }
            return 0;
        }
    }
    var enq: GforkWriteReq[>..] = [];
    for req in reqs {
        let kl = clamp(req.k_len as i64, 0, 128);
        let vl = clamp(req.v_len as i64, 0, 512);
        let enq_ok = if req.op == gfork_core::OP_DEL {
            gfork_core::enqueue_del(core, 0, req.table_id, req.key[..kl], 0)
        } else {
            gfork_core::enqueue_put(core, 0, req.table_id, req.key[..kl], req.val[..vl], 0)
        };
        if !enq_ok {
            if req.reply_tid >= -1 { let _ = mput(req.reply_tid, GforkWriteAck { tag: req.tag, lsn: 0, ok: false }); }
            if req.wake_ring > 0 { io_ring::wake(req.wake_ring); }
            continue;
        }
        enq.push(req);
    }
    if enq.len == 0 { return 0; }
    let cr = gfork_core::commit_batch(core, dev, s);
    if cr.ok {
        gfork_core::flush_wal_subscribers(core);
        for rh in core.wake_rings {
            if rh > 0 { io_ring::wake(rh); }
        }
    }
    for i in 0..enq.len {
        let rq = enq[i];
        let lsn = if cr.ok { cr.first_lsn + (i as u64) } else { 0 };
        if rq.reply_tid >= -1 {
            let _ = mput(rq.reply_tid, GforkWriteAck { tag: rq.tag, lsn: lsn, ok: cr.ok });
        }
        if rq.wake_ring > 0 { io_ring::wake(rq.wake_ring); }
    }
    return enq.len;
}

fn gfork_writer_step<D>(core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&, max_batch: i64 = 64) -> i64 {
    return gfork_writer_step_with(core, dev, s, GforkWriteReq {}, false, max_batch);
}

// Stage 53A/53B (`CP-207b` / `53B-TLS1`): Blocking `mget<GforkWriteReq>` single-writer actor
// (0 `sleep_ms(1)` -> 2.49x c=1 durable TPS & 16 MiB `wal_zone_bytes`!).
struct GforkWriterInit {
    db_path: u8[],
}

struct GforkWriterStop {
    dummy: u8 = 0,
}

struct GforkWriterSub {
    worker_tid: i64 = -1,
    wake_ring:  i64 = -1,
}

struct GforkWriterUnsub {
    worker_tid: i64 = -1,
    wake_ring:  i64 = -1,
}

struct GforkWriterUnsubAck {
    wake_ring: i64 = -1,
}

thread_fn __gfork_writer_actor(_unused: i64) {
    let init = mget<GforkWriterInit>();
    var s = sim::Sim {};
    sim::init_seed(s, 1, 10000);
    var dev = storage_sim::DirectIoRing {};
    var core = gfork_core::GforkCore {};
    let path_s: const u8[:] = init.db_path[..];
    let dir_s = fs::dir(path_s);
    if dir_s.len > 0 { let _ = fs::make_dirs(dir_s); }
    let existed = file_exists(path_s);
    let cfg = gfork_core::CoreConfig { wal_zone_bytes: 16777216, .. };
    if gfork_core::open_direct(core, dev, s, dir_s, path_s, cfg, !existed) {
        fn drain_ctrl() -> bool {
            loop {
                let sub, got_s = mpoll<GforkWriterSub>();
                if !got_s { break; }
                if sub.worker_tid >= -1 { core.wal_sub_tids.push(sub.worker_tid); }
                if sub.wake_ring > 0 { core.wake_rings.push(sub.wake_ring); }
            }
            loop {
                let unsub, got_u = mpoll<GforkWriterUnsub>();
                if !got_u { break; }
                // Remove exiting worker's ring BEFORE it calls `ring_free` (prevents multi-worker wake UAF!).
                var wr_keep: i64[>..] = [];
                for rh in core.wake_rings { if rh != unsub.wake_ring { wr_keep.push(rh); } }
                core.wake_rings.clear();
                for rh in wr_keep { core.wake_rings.push(rh); }
                var tid_keep: i64[>..] = [];
                for wt in core.wal_sub_tids { if wt != unsub.worker_tid { tid_keep.push(wt); } }
                core.wal_sub_tids.clear();
                for wt in tid_keep { core.wal_sub_tids.push(wt); }
                if unsub.worker_tid >= -1 {
                    let _ = mput(unsub.worker_tid, GforkWriterUnsubAck { wake_ring: unsub.wake_ring });
                }
            }
            let _, stop = mpoll<GforkWriterStop>();
            return !stop;
        }
        var active = true;
        while active {
            // Instant blocking wakeup on `GforkWriteReq` (ctrl sentinel wakes SUB/UNSUB/STOP with 0 sleep!).
            let first = mget<GforkWriteReq>();
            if !drain_ctrl() { active = false; break; }
            let _ = gfork_writer_step_with(core, dev, s, first, first.op != GFORK_OP_CTRL, 64);
            // Re-drain control messages in case a `GFORK_OP_CTRL` sentinel was consumed mid-batch!
            if !drain_ctrl() { active = false; break; }
        }
        storage_sim::direct_close(dev);
    }
}

fn unsub_gfork_writer(writer_tid: i64, worker_tid: i64, wake_ring: i64) {
    if writer_tid < 0 || wake_ring <= 0 { return; }
    let _ = mput(writer_tid, GforkWriterUnsub { worker_tid: worker_tid, wake_ring: wake_ring });
    let _ = mput(writer_tid, GforkWriteReq { op: GFORK_OP_CTRL, .. });
    if worker_tid >= -1 {
        for _ in 0..200 {
            let ack, got = mpoll<GforkWriterUnsubAck>();
            if got && ack.wake_ring == wake_ring { return; }
            sleep_ms(1);
        }
    }
}

fn start_gfork_writer(db_path: const u8[:]) -> i64 {
    let tid = thread_spawn(__gfork_writer_actor, 0);
    var pb: u8[>..] = [];
    pb.append(db_path);
    let _ = mput(tid, GforkWriterInit { db_path: copy(pb) });
    return tid;
}

fn stop_gfork_writer(writer_tid: i64) {
    if writer_tid < 0 { return; }
    let _ = mput(writer_tid, GforkWriterStop { dummy: 1 });
    let _ = mput(writer_tid, GforkWriteReq { op: GFORK_OP_CTRL, .. });
    thread_wait(writer_tid);
}
}

// Stage 53A (`CP-207b`): Async RYW `min_lsn` park-resume entry on worker-local `GforkReadReplica`!
struct GforkPendingRead {
    sidx:       i64     = -1,
    gen:        i64     = 0,
    keep_alive: bool    = true,
    is_h2:      bool    = false,
    h2_sid:     u32     = 0,
    table_id:   u8      = 1,
    min_lsn:    u64     = 0,
    key:        u8[128] = [0; 128],
    k_len:      i32     = 0,
}

// Causal RYW lookup on a worker-local `GforkReadReplica`: returns `(found, fresh)`.
fn gfork_replica_get_ryw(rep: GforkReadReplica&, table_id: u8, key: const u8[:],
                         min_lsn: u64, out: u8[>..]&) -> bool, bool {
    out.clear();
    if rep.applied_lsn < min_lsn { return false, false; }
    let idx = gfork_core::arena_index_find(rep.buckets, rep.recs[..], rep.arena[..], table_id, key, false, rep.hash_seed);
    if idx < 0 { return false, true; }
    let rec = rep.recs[idx];
    if rec.deleted { return false, true; }
    out.append(rep.arena[rec.v_off..rec.v_off + rec.v_len]);
    return true, true;
}

// Attempts immediate causal RYW lookup; if replica lags `min_lsn`, parks request in `parked` for `EV_WAKE` resume!
// Returns `(found, immediate_fresh, parked_ok)` вЂ” if `!immediate_fresh && !parked_ok`, caller MUST reply 503/400 (never hang!).
fn gfork_try_read_or_park(rep: GforkReadReplica&, parked: GforkPendingRead[>..]&,
                          sidx: i64, gen: i64, keep_alive: bool, is_h2: bool, h2_sid: u32,
                          table_id: u8, key: const u8[:], min_lsn: u64, out: u8[>..]&) -> bool, bool, bool {
    let found, fresh = gfork_replica_get_ryw(rep, table_id, key, min_lsn, out);
    if fresh { return found, true, false; }
    if key.len > 128 || parked.len >= MAX_PENDING_WR { return false, false, false; }
    var pr = GforkPendingRead {
        sidx: sidx, gen: gen, keep_alive: keep_alive, is_h2: is_h2,
        h2_sid: h2_sid, table_id: table_id, min_lsn: min_lsn, k_len: key.len as! i32,
    };
    if key.len > 0 { copy_from(pr.key[0..key.len], key); }
    parked.push(pr);
    return false, false, true;
}

// ---- Stage 41A: RFC 6455 В§4.2.1 WebSocket Upgrade & Credit-Paced SharedPage Push ----
pure fn contains_token_ci(hdr_val: const u8[:], tok: const u8[:]) -> bool {
    if tok.len == 0 || tok.len > hdr_val.len { return false; }
    var p: i64 = 0;
    while p < hdr_val.len {
        while p < hdr_val.len && (hdr_val[p] == ' ' || hdr_val[p] == '\t' || hdr_val[p] == ',') { p += 1; }
        var e = p;
        while e < hdr_val.len && hdr_val[e] != ',' { e += 1; }
        var te = e;
        while te > p && (hdr_val[te - 1] == ' ' || hdr_val[te - 1] == '\t') { te -= 1; }
        if te - p == tok.len && eq_ignore_ascii_case(hdr_val[p..te], tok) { return true; }
        p = e + 1;
    }
    return false;
}

pure fn valid_ws_key_b64(k: const u8[:]) -> bool {
    // RFC 6455 В§4.2.1: 16-byte nonce Base64-encoded is ALWAYS 24 chars ending in "==".
    if k.len != 24 || k[22] != '=' || k[23] != '=' { return false; }
    for i in 0..22 {
        let c = k[i];
        let ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                 (c >= '0' && c <= '9') || c == '+' || c == '/';
        if !ok { return false; }
    }
    return true;
}

fn ws_append_accept_101(client_key: const u8[:], wbuf: u8[>..]&) {
    var acc: u8[>..] = [];
    ws::accept_key(client_key, acc);
    wbuf.append("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ");
    wbuf.append(acc[..]);
    wbuf.append("\r\n\r\n");
}

fn ws_try_upgrade(req_buf: const u8[:], req: const http::Req&, wbuf: u8[>..]&) -> bool {
    // Enforce RFC 6455 В§4.2.1: GET method + Connection: Upgrade + Upgrade: websocket + 24-char Base64 key!
    if req.method_off < 0 || req.method_len != 3 || req.method_off + 3 > req_buf.len ||
       req_buf[req.method_off..req.method_off + 3] != "GET" {
        return false;
    }
    let up_bit = (1 as u32) << (http::KH_UPGRADE as! u32);
    let conn_bit = (1 as u32) << (http::KH_CONNECTION as! u32);
    let key_bit = (1 as u32) << (http::KH_SEC_WS_KEY as! u32);
    if (req.kh_mask & up_bit) == 0 || (req.kh_mask & conn_bit) == 0 || (req.kh_mask & key_bit) == 0 {
        return false;
    }
    let up_off = req.kh_off[http::KH_UPGRADE] as i64;
    let up_len = req.kh_len[http::KH_UPGRADE] as i64;
    let cn_off = req.kh_off[http::KH_CONNECTION] as i64;
    let cn_len = req.kh_len[http::KH_CONNECTION] as i64;
    let k_off = req.kh_off[http::KH_SEC_WS_KEY] as i64;
    let k_len = req.kh_len[http::KH_SEC_WS_KEY] as i64;
    if up_off < 0 || up_len <= 0 || up_off + up_len > req_buf.len { return false; }
    if cn_off < 0 || cn_len <= 0 || cn_off + cn_len > req_buf.len { return false; }
    if k_off < 0 || k_len != 24 || k_off + k_len > req_buf.len { return false; }
    if !contains_token_ci(req_buf[up_off..up_off + up_len], "websocket") { return false; }
    if !contains_token_ci(req_buf[cn_off..cn_off + cn_len], "upgrade") { return false; }
    if !valid_ws_key_b64(req_buf[k_off..k_off + k_len]) { return false; }
    // Stage 53B (WireLab M9): RFC 6455 §4.2.1 requires `Sec-WebSocket-Version: 13`.
    var has_ver13 = false;
    for h in req.hdrs {
        let no = h.name_off as i64; let nl = h.name_len as i64;
        let vo = h.val_off as i64; let vl = h.val_len as i64;
        if nl == 21 && no >= 0 && no + nl <= req_buf.len &&
           eq_ignore_ascii_case(req_buf[no..no + nl], "sec-websocket-version") {
            if vl == 2 && vo >= 0 && vo + 2 <= req_buf.len && req_buf[vo..vo + 2] == "13" {
                has_ver13 = true;
            } else {
                return false;
            }
        }
    }
    if !has_ver13 { return false; }
    ws_append_accept_101(req_buf[k_off..k_off + k_len], wbuf);
    return true;
}

const WS_ASM_MAX_MSG:  i64 = 65536;
const MAX_WS_ASM_POOL: i64 = 1024;

// POD per-connection RFC 6455 §5.4 fragmentation buffer (`bitmap_pool`-compatible, lazily allocated only during fragmentation).
struct WsAsmSlot {
    opcode:  u8        = 0,
    in_frag: bool      = false,
    len:     i32       = 0,
    buf:     u8[65536] = [0; 65536],
}

// Stage 53C: RFC 6455 §5.4 fragmented-message & interleaved-control inbound WS decoder (zero extra alloc on unfragmented path).
// Returns >0 (bytes consumed; `out_opcode == 0` for non-final fragment/PING/PONG), 0 (incomplete), -1 (protocol error), -2 (CLOSE).
fn ws_decode_inbound_assembled(asm: WsAsmSlot&, buf: const u8[:], out_opcode: u8&,
                               out_payload: u8[>..]&, reply_wbuf: u8[>..]&) -> i64 {
    out_opcode = 0;
    out_payload.clear();
    let f, consumed = ws::parse_frame(buf);
    if consumed <= 0 { return consumed; }
    if !f.masked { return -1; }
    if f.opcode == ws::OP_CLOSE && f.pay_len == 1 { return -1; }
    if f.pay_len > 0 {
        out_payload.append(buf[f.pay_off..f.pay_off + f.pay_len]);
        ws::mask_payload(out_payload[..], f.mask);
    }
    if (f.opcode & 8) != 0 {
        if (f.opcode != ws::OP_CLOSE && f.opcode != ws::OP_PING && f.opcode != ws::OP_PONG) || !f.fin || f.pay_len > 125 {
            out_payload.clear();
            return -1;
        }
        if f.opcode == ws::OP_PING {
            ws::write_frame(reply_wbuf, ws::OP_PONG, out_payload[..]);
            out_payload.clear();
            return consumed;
        }
        if f.opcode == ws::OP_CLOSE {
            ws::write_frame(reply_wbuf, ws::OP_CLOSE, out_payload[..]);
            return -2;
        }
        out_payload.clear(); // PONG
        return consumed;
    }
    if f.opcode == ws::OP_CONT {
        if !asm.in_frag { out_payload.clear(); return -1; }
        let alen: i64 = asm.len;
        if out_payload.len > WS_ASM_MAX_MSG - alen {
            asm.in_frag = false; asm.len = 0; out_payload.clear(); return -1;
        }
        if out_payload.len > 0 {
            copy_from(asm.buf[alen..alen + out_payload.len], out_payload[..]);
            asm.len = (alen + out_payload.len) as! i32;
        }
        out_payload.clear();
        if f.fin {
            let total: i64 = asm.len;
            if total > 0 { out_payload.append(asm.buf[0..total]); }
            out_opcode = asm.opcode;
            asm.in_frag = false;
            asm.len = 0;
        }
        return consumed;
    }
    if f.opcode != ws::OP_TEXT && f.opcode != ws::OP_BINARY { out_payload.clear(); return -1; }
    if asm.in_frag { asm.in_frag = false; asm.len = 0; out_payload.clear(); return -1; }
    if f.fin {
        out_opcode = f.opcode;
        return consumed;
    }
    if out_payload.len > WS_ASM_MAX_MSG { out_payload.clear(); return -1; }
    if out_payload.len > 0 { copy_from(asm.buf[0..out_payload.len], out_payload[..]); }
    asm.len = out_payload.len as! i32;
    asm.opcode = f.opcode;
    asm.in_frag = true;
    out_payload.clear();
    return consumed;
}

// Stage 53A/53C: RFC 6455 §5.1 single-frame masked inbound decoder (zero-alloc on unfragmented path).
fn ws_decode_inbound(buf: const u8[:], out_opcode: u8&, out_payload: u8[>..]&, reply_wbuf: u8[>..]&) -> i64 {
    out_opcode = 0;
    out_payload.clear();
    let f, consumed = ws::parse_frame(buf);
    if consumed <= 0 { return consumed; }
    if !f.masked || !f.fin || f.opcode == ws::OP_CONT { return -1; }
    if f.opcode == ws::OP_CLOSE && f.pay_len == 1 { return -1; }
    if f.pay_len > 0 {
        out_payload.append(buf[f.pay_off..f.pay_off + f.pay_len]);
        ws::mask_payload(out_payload[..], f.mask);
    }
    if (f.opcode & 8) != 0 {
        if (f.opcode != ws::OP_CLOSE && f.opcode != ws::OP_PING && f.opcode != ws::OP_PONG) || f.pay_len > 125 {
            out_payload.clear();
            return -1;
        }
        if f.opcode == ws::OP_PING {
            ws::write_frame(reply_wbuf, ws::OP_PONG, out_payload[..]);
            out_payload.clear();
            return consumed;
        }
        if f.opcode == ws::OP_CLOSE {
            ws::write_frame(reply_wbuf, ws::OP_CLOSE, out_payload[..]);
            return -2;
        }
        out_payload.clear();
        return consumed;
    }
    if f.opcode != ws::OP_TEXT && f.opcode != ws::OP_BINARY { out_payload.clear(); return -1; }
    out_opcode = f.opcode;
    return consumed;
}

// ============================================================================
// Stage 53C: 2-Tier Per-Worker O(1) Hashed `TimerWheel` (16 ms Coarse + 1 ms Fine)
// & Startup-Frozen Pre-Compressed `StaticAssetCache` (.br/.gz/raw, Traversal-Safe)
// ============================================================================

const TW_SLOTS:          i64 = 256;
const TW_COARSE_TICK_MS: i64 = 16;

struct TimerNode {
    next:       i32  = -1,
    rounds:     i32  = 0,
    sidx:       i32  = -1,
    gen:        i64  = 0,
    status:     i32  = 200,
    body_off:   i32  = 0,
    body_len:   i32  = 0,
    ctype_off:  i32  = 0,
    ctype_len:  i32  = 0,
    h2_sid:     u32  = 0,
    bucket:     u8   = 0,
    keep_alive: bool = true,
    is_h2:      bool = false,
    is_head:    bool = false,
    in_fine:    bool = false,
    active:     bool = false,
}

root struct TimerWheel {
    fine_heads:         i32[256]        = [-1; 256],
    coarse_heads:       i32[256]        = [-1; 256],
    fine_cursor:        i64             = 0,
    coarse_cursor:      i64             = 0,
    fine_active:        i32             = 0,
    coarse_active:      i32             = 0,
    last_ms:            i64             = 0,
    coarse_rem_ms:      i64             = 0,
    live_payload_bytes: i64             = 0,
    free_head:          i32             = -1,
    nodes:              TimerNode[>..]  = [],
    payloads:           u8[>..]         = [],
}

fn timer_wheel_init(tw: TimerWheel&, now_ms: i64) {
    for i in 0..TW_SLOTS {
        tw.fine_heads[i] = -1;
        tw.coarse_heads[i] = -1;
    }
    tw.fine_cursor = 0;
    tw.coarse_cursor = 0;
    tw.fine_active = 0;
    tw.coarse_active = 0;
    tw.last_ms = now_ms;
    tw.coarse_rem_ms = 0;
    tw.live_payload_bytes = 0;
    tw.free_head = -1;
    tw.nodes.clear();
    tw.payloads.clear();
}

pure inline fn timer_wheel_next_poll_ms(tw: const TimerWheel&, default_ms: i64) -> i64 {
    if tw.fine_active > 0 { return 1; }
    if tw.coarse_active > 0 { return min(TW_COARSE_TICK_MS, default_ms); }
    return default_ms;
}

fn timer_wheel_compact_payloads(tw: TimerWheel&) {
    if tw.fine_active == 0 && tw.coarse_active == 0 {
        tw.payloads.clear();
        tw.live_payload_bytes = 0;
        return;
    }
    var next_p: u8[>..] = [];
    for i in 0..tw.nodes.len {
        if !tw.nodes[i].active { continue; }
        let c0: i64 = tw.nodes[i].ctype_off;
        let cl: i64 = tw.nodes[i].ctype_len;
        let nc = next_p.len as! i32;
        if cl > 0 { next_p.append(tw.payloads[c0..c0 + cl]); }
        let b0: i64 = tw.nodes[i].body_off;
        let bl: i64 = tw.nodes[i].body_len;
        let nb = next_p.len as! i32;
        if bl > 0 { next_p.append(tw.payloads[b0..b0 + bl]); }
        tw.nodes[i].ctype_off = nc;
        tw.nodes[i].body_off = nb;
    }
    tw.payloads.clear();
    if next_p.len > 0 { tw.payloads.append(next_p[..]); }
    tw.live_payload_bytes = tw.payloads.len;
}

fn timer_wheel_schedule(tw: TimerWheel&, delay_ms: i64, sidx: i64, gen: i64,
                        status: i64, ctype: const u8[:], body: const u8[:],
                        keep_alive: bool = true, is_h2: bool = false, h2_sid: u32 = 0,
                        is_head: bool = false, now_ms: i64 = -1) -> i32 {
    if tw.fine_active + tw.coarse_active >= 32768 { return -1; }
    if tw.fine_active == 0 && tw.coarse_active == 0 && now_ms >= 0 {
        tw.last_ms = now_ms;
        tw.coarse_rem_ms = 0;
    }
    if tw.payloads.len > 65536 && tw.payloads.len > tw.live_payload_bytes * 2 {
        timer_wheel_compact_payloads(tw);
    }
    if tw.payloads.len + ctype.len + body.len > 16777216 {
        timer_wheel_compact_payloads(tw);
        if tw.payloads.len + ctype.len + body.len > 16777216 { return -1; }
    }
    var nid: i32 = -1;
    if tw.free_head >= 0 {
        nid = tw.free_head;
        tw.free_head = tw.nodes[nid as i64].next;
    } else {
        nid = tw.nodes.len as! i32;
        tw.nodes.push(TimerNode {});
    }
    let eff_delay = if delay_ms < 1 { 1 } else if delay_ms > 86400000 { 86400000 } else { delay_ms };
    let use_fine = eff_delay < 1000;
    let c_off = tw.payloads.len as! i32;
    if ctype.len > 0 { tw.payloads.append(ctype); }
    let b_off = tw.payloads.len as! i32;
    if body.len > 0 { tw.payloads.append(body); }
    var slot: i64 = 0;
    var rounds: i64 = 0;
    if use_fine {
        let ticks = eff_delay;
        rounds = (ticks - 1) / TW_SLOTS;
        slot = (tw.fine_cursor + ticks) & (TW_SLOTS - 1);
    } else {
        let ticks = max(1, (eff_delay + TW_COARSE_TICK_MS - 1) / TW_COARSE_TICK_MS);
        rounds = (ticks - 1) / TW_SLOTS;
        slot = (tw.coarse_cursor + ticks) & (TW_SLOTS - 1);
    }
    let prev_head = if use_fine { tw.fine_heads[slot] } else { tw.coarse_heads[slot] };
    tw.nodes[nid as i64] = TimerNode {
        next:       prev_head,
        rounds:     rounds as! i32,
        sidx:       sidx as! i32,
        gen:        gen,
        status:     status as! i32,
        body_off:   b_off,
        body_len:   body.len as! i32,
        ctype_off:  c_off,
        ctype_len:  ctype.len as! i32,
        h2_sid:     h2_sid,
        bucket:     slot as! u8,
        keep_alive: keep_alive,
        is_h2:      is_h2,
        is_head:    is_head,
        in_fine:    use_fine,
        active:     true,
    };
    if use_fine {
        tw.fine_heads[slot] = nid;
        tw.fine_active += 1;
    } else {
        tw.coarse_heads[slot] = nid;
        tw.coarse_active += 1;
    }
    tw.live_payload_bytes += ctype.len + body.len;
    return nid;
}

fn timer_wheel_cancel(tw: TimerWheel&, id: i32) {
    if id < 0 || id >= tw.nodes.len { return; }
    let idx: i64 = id;
    if !tw.nodes[idx].active { return; }
    let use_fine = tw.nodes[idx].in_fine;
    let slot: i64 = tw.nodes[idx].bucket;
    let plen: i64 = tw.nodes[idx].ctype_len + tw.nodes[idx].body_len;
    tw.live_payload_bytes = max(0, tw.live_payload_bytes - plen);
    tw.nodes[idx].active = false;
    if use_fine {
        if tw.fine_active > 0 { tw.fine_active -= 1; }
    } else {
        if tw.coarse_active > 0 { tw.coarse_active -= 1; }
    }
    // Unlink immediately from bucket ring & push onto `free_head` so canceled timers never leak `tw.nodes`!
    var prev: i32 = -1;
    var cur: i32 = if use_fine { tw.fine_heads[slot] } else { tw.coarse_heads[slot] };
    while cur >= 0 {
        if cur == id {
            let nxt = tw.nodes[cur as i64].next;
            if prev < 0 {
                if use_fine { tw.fine_heads[slot] = nxt; } else { tw.coarse_heads[slot] = nxt; }
            } else {
                tw.nodes[prev as i64].next = nxt;
            }
            tw.nodes[idx].next = tw.free_head;
            tw.free_head = id;
            break;
        }
        prev = cur;
        cur = tw.nodes[cur as i64].next;
    }
}

fn timer_wheel_tick<F>(tw: TimerWheel&, now_ms: i64) -> i64 {
    if now_ms <= tw.last_ms { return 0; }
    let dt = now_ms - tw.last_ms;
    tw.last_ms = now_ms;
    var fired: i64 = 0;
    if tw.fine_active > 0 {
        let steps = min(dt, 4096);
        for _ in 0..steps {
            if tw.fine_active == 0 { break; }
            tw.fine_cursor = (tw.fine_cursor + 1) & (TW_SLOTS - 1);
            var cur = tw.fine_heads[tw.fine_cursor];
            tw.fine_heads[tw.fine_cursor] = -1;
            var keep_head: i32 = -1;
            while cur >= 0 {
                let nxt = tw.nodes[cur as i64].next;
                if !tw.nodes[cur as i64].active {
                    tw.nodes[cur as i64].next = tw.free_head;
                    tw.free_head = cur;
                } else if tw.nodes[cur as i64].rounds > 0 {
                    tw.nodes[cur as i64].rounds -= 1;
                    tw.nodes[cur as i64].next = keep_head;
                    keep_head = cur;
                } else {
                    tw.nodes[cur as i64].active = false;
                    if tw.fine_active > 0 { tw.fine_active -= 1; }
                    let nd = tw.nodes[cur as i64];
                    tw.live_payload_bytes = max(0, tw.live_payload_bytes - (nd.ctype_len + nd.body_len));
                    let c0: i64 = nd.ctype_off;
                    let c1 = c0 + nd.ctype_len;
                    let b0: i64 = nd.body_off;
                    let b1 = b0 + nd.body_len;
                    let ct = tw.payloads[c0..c1];
                    let bd = tw.payloads[b0..b1];
                    F(nd, ct, bd);
                    fired += 1;
                    tw.nodes[cur as i64].next = tw.free_head;
                    tw.free_head = cur;
                }
                cur = nxt;
            }
            tw.fine_heads[tw.fine_cursor] = keep_head;
        }
    }
    if tw.coarse_active > 0 {
        tw.coarse_rem_ms += dt;
        let csteps = min(tw.coarse_rem_ms / TW_COARSE_TICK_MS, 4096);
        tw.coarse_rem_ms -= csteps * TW_COARSE_TICK_MS;
        for _ in 0..csteps {
            if tw.coarse_active == 0 { break; }
            tw.coarse_cursor = (tw.coarse_cursor + 1) & (TW_SLOTS - 1);
            var cur = tw.coarse_heads[tw.coarse_cursor];
            tw.coarse_heads[tw.coarse_cursor] = -1;
            var keep_head: i32 = -1;
            while cur >= 0 {
                let nxt = tw.nodes[cur as i64].next;
                if !tw.nodes[cur as i64].active {
                    tw.nodes[cur as i64].next = tw.free_head;
                    tw.free_head = cur;
                } else if tw.nodes[cur as i64].rounds > 0 {
                    tw.nodes[cur as i64].rounds -= 1;
                    tw.nodes[cur as i64].next = keep_head;
                    keep_head = cur;
                } else {
                    tw.nodes[cur as i64].active = false;
                    if tw.coarse_active > 0 { tw.coarse_active -= 1; }
                    let nd = tw.nodes[cur as i64];
                    tw.live_payload_bytes = max(0, tw.live_payload_bytes - (nd.ctype_len + nd.body_len));
                    let c0: i64 = nd.ctype_off;
                    let c1 = c0 + nd.ctype_len;
                    let b0: i64 = nd.body_off;
                    let b1 = b0 + nd.body_len;
                    let ct = tw.payloads[c0..c1];
                    let bd = tw.payloads[b0..b1];
                    F(nd, ct, bd);
                    fired += 1;
                    tw.nodes[cur as i64].next = tw.free_head;
                    tw.free_head = cur;
                }
                cur = nxt;
            }
            tw.coarse_heads[tw.coarse_cursor] = keep_head;
        }
    } else {
        tw.coarse_rem_ms = 0;
    }
    return fired;
}

// Startup-frozen pre-compressed static asset cache (`.zst`/`.br`/`.gz`/raw in one contiguous L1/L2 slab, traversal-safe lookup).
struct StaticAsset {
    path_off:  i32 = 0,
    path_len:  i32 = 0,
    ctype_off: i32 = 0,
    ctype_len: i32 = 0,
    etag_off:  i32 = 0,
    etag_len:  i32 = 0,
    raw_off:   i32 = 0,
    raw_len:   i32 = 0,
    gz_off:    i32 = 0,
    gz_len:    i32 = 0,
    br_off:    i32 = 0,
    br_len:    i32 = 0,
    zst_off:   i32 = 0,
    zst_len:   i32 = 0,
}

root struct StaticAssetCache {
    assets: StaticAsset[>..]     = [],
    blob:   u8[>..]              = [],
    index:  dictionary<u64, i64> = dictionary<u64, i64> {},
}

// Canonical traversal-safe asset path check: requires leading `/`, rejects `..`, `\`, NUL, `%`, CTLs, `//`.
pure fn static_asset_path_safe(p: const u8[:]) -> bool {
    if p.len == 0 || p.len > 512 || p[0] != '/' { return false; }
    var prev_slash = false;
    var i: i64 = 0;
    while i < p.len {
        let c = p[i];
        if c <= 0x20 || c >= 0x7F || c == '\\' || c == '%' || c == '?' || c == '#' { return false; }
        if c == '/' {
            if prev_slash { return false; }
            prev_slash = true;
            if i + 2 < p.len && p[i + 1] == '.' && p[i + 2] == '.' &&
               (i + 3 == p.len || p[i + 3] == '/') {
                return false;
            }
            if i + 1 < p.len && p[i + 1] == '.' && (i + 2 == p.len || p[i + 2] == '/') {
                return false;
            }
        } else {
            prev_slash = false;
        }
        i += 1;
    }
    return true;
}

fn static_asset_add(cache: StaticAssetCache&, url_path: const u8[:], ctype: const u8[:], raw_bytes: const u8[:]) -> bool {
    if !static_asset_path_safe(url_path) || ctype.len == 0 || !http::valid_http_field_val(ctype) {
        return false;
    }
    let dig = blake3::hash(raw_bytes);
    var hx: u8[>..] = [];
    blake3::to_hex(dig, hx);
    var et: u8[>..] = [];
    format(et, "\"", hx[0..16], "\"");
    var gz_b: u8[>..] = [];
    var br_b: u8[>..] = [];
    var zst_b: u8[>..] = [];
    if raw_bytes.len >= 128 && is_compressible_ctype(ctype) {
        var gws = gzip::GzipWorkspace { .. };
        gzip::compress_with(gws, raw_bytes, gz_b);
        if gz_b.len >= raw_bytes.len { gz_b.clear(); }
        var bws = brotli::BrotliWorkspace { .. };
        brotli::compress_with(bws, raw_bytes, br_b);
        if br_b.len >= raw_bytes.len { br_b.clear(); }
        zstd::compress(raw_bytes, zst_b);
        if zst_b.len >= raw_bytes.len { zst_b.clear(); }
    }
    let p_off = cache.blob.len as! i32; cache.blob.append(url_path);
    let c_off = cache.blob.len as! i32; cache.blob.append(ctype);
    let e_off = cache.blob.len as! i32; cache.blob.append(et[..]);
    let r_off = cache.blob.len as! i32; cache.blob.append(raw_bytes);
    let g_off = cache.blob.len as! i32; if gz_b.len > 0 { cache.blob.append(gz_b[..]); }
    let b_off = cache.blob.len as! i32; if br_b.len > 0 { cache.blob.append(br_b[..]); }
    let z_off = cache.blob.len as! i32; if zst_b.len > 0 { cache.blob.append(zst_b[..]); }
    let idx = cache.assets.len;
    cache.assets.push(StaticAsset {
        path_off:  p_off, path_len:  url_path.len as! i32,
        ctype_off: c_off, ctype_len: ctype.len as! i32,
        etag_off:  e_off, etag_len:  et.len as! i32,
        raw_off:   r_off, raw_len:   raw_bytes.len as! i32,
        gz_off:    g_off, gz_len:    gz_b.len as! i32,
        br_off:    b_off, br_len:    br_b.len as! i32,
        zst_off:   z_off, zst_len:   zst_b.len as! i32,
    });
    cache.index.insert(fnv1a_64(url_path), idx);
    return true;
}

fn static_asset_lookup(cache: const StaticAssetCache&, url_path: const u8[:]) -> i64 {
    if !static_asset_path_safe(url_path) { return -1; }
    let idx = cache.index.get(fnv1a_64(url_path));
    if !idx { return -1; } // O(1) 404 miss: every inserted asset's hash is present in `cache.index`
    if idx >= 0 && idx < cache.assets.len {
        let a = cache.assets[idx];
        let p0: i64 = a.path_off;
        if cache.blob[p0..p0 + a.path_len] == url_path { return idx; }
    }
    // Hash collision fallback only
    for i in 0..cache.assets.len {
        let a = cache.assets[i];
        let p0: i64 = a.path_off;
        if cache.blob[p0..p0 + a.path_len] == url_path { return i; }
    }
    return -1;
}

// Serves a startup-frozen pre-compressed static asset (`.zst`/`.br`/`.gz`/raw, ETag `304`, `HEAD`, zero runtime compression!).
fn static_asset_serve(cache: const StaticAssetCache&, ctx: Ctx&, port: linear http::ResponsePort,
                      w: u8[>..]&, url_path: const u8[:]) -> bool {
    let idx = static_asset_lookup(cache, url_path);
    if idx < 0 {
        http::abort_response(port);
        return false;
    }
    let a = cache.assets[idx];
    let e0: i64 = a.etag_off;
    let elen: i64 = a.etag_len;
    let inm = req_header(ctx, "if-none-match");
    if elen > 0 && inm.len > 0 && inm == cache.blob[e0..e0 + elen] {
        note_status(ctx, 304);
        http::abort_response(port);
        if ctx.is_h2 {
            ctx.h2_hblk.clear();
            http::hpack_encode_response(ctx.h2_hblk, 304, "", -1);
            http::hpack_encode_int(ctx.h2_hblk, 34, 4, 0);
            http::hpack_encode_str(ctx.h2_hblk, cache.blob[e0..e0 + elen]);
            http::h2_write_frame(w, http::H2_HEADERS, http::H2_FLAG_END_HEADERS | http::H2_FLAG_END_STREAM, ctx.h2_sid, ctx.h2_hblk);
            ctx.h2_has_body = false;
        } else {
            format(w, "HTTP/1.1 304 Not Modified\r\nETag: ", cache.blob[e0..e0 + elen], "\r\nConnection: ",
                   if ctx.keep_alive { "keep-alive" } else { "close" }, "\r\n\r\n");
        }
        return true;
    }
    let c0: i64 = a.ctype_off;
    let clen: i64 = a.ctype_len;
    var enc: u8 = http::ENC_NONE;
    var pay_off: i64 = a.raw_off;
    var pay_len: i64 = a.raw_len;
    // Strict RFC 9110 §12.5.3 + Stage 54B BREACH gate: only serve compressed variant when `!ctx.no_compress`!
    if !ctx.no_compress {
        if ctx.accept_enc == http::ENC_ZSTD && a.zst_len > 0 {
            enc = http::ENC_ZSTD;
            pay_off = a.zst_off;
            pay_len = a.zst_len;
        } else if ctx.accept_enc == http::ENC_BR && a.br_len > 0 {
            enc = http::ENC_BR;
            pay_off = a.br_off;
            pay_len = a.br_len;
        } else if ctx.accept_enc == http::ENC_GZIP && a.gz_len > 0 {
            enc = http::ENC_GZIP;
            pay_off = a.gz_off;
            pay_len = a.gz_len;
        }
    }
    note_status(ctx, 200);
    http::abort_response(port);
    if ctx.is_h2 {
        ctx.h2_hblk.clear();
        http::hpack_encode_response(ctx.h2_hblk, 200, cache.blob[c0..c0 + clen], pay_len);
        let ename = http::encoding_name(enc);
        if ename.len > 0 {
            http::hpack_encode_int(ctx.h2_hblk, 26, 4, 0);
            http::hpack_encode_str(ctx.h2_hblk, ename);
            http::hpack_encode_int(ctx.h2_hblk, 59, 4, 0);
            http::hpack_encode_str(ctx.h2_hblk, "Accept-Encoding");
        }
        if elen > 0 {
            http::hpack_encode_int(ctx.h2_hblk, 34, 4, 0);
            http::hpack_encode_str(ctx.h2_hblk, cache.blob[e0..e0 + elen]);
        }
        let bodyless = ctx.is_head || pay_len == 0;
        let fl: u8 = http::H2_FLAG_END_HEADERS | (if bodyless { http::H2_FLAG_END_STREAM } else { 0 });
        http::h2_write_frame(w, http::H2_HEADERS, fl, ctx.h2_sid, ctx.h2_hblk);
        if !bodyless {
            if ctx.h2_flow_on {
                ctx.h2_body.clear();
                ctx.h2_body.append(cache.blob[pay_off..pay_off + pay_len]);
                ctx.h2_has_body = true;
            } else {
                h2_write_data_frames(w, ctx.h2_sid, cache.blob[pay_off..pay_off + pay_len]);
                ctx.h2_has_body = false;
            }
        } else {
            ctx.h2_has_body = false;
        }
        return true;
    }
    format(w, "HTTP/1.1 200 OK\r\nContent-Type: ", cache.blob[c0..c0 + clen], "\r\nETag: ", cache.blob[e0..e0 + elen]);
    if enc != http::ENC_NONE {
        format(w, "\r\nContent-Encoding: ", http::encoding_name(enc), "\r\nVary: Accept-Encoding");
    }
    format(w, "\r\nContent-Length: ", pay_len, "\r\nConnection: ",
           if ctx.keep_alive { "keep-alive" } else { "close" }, "\r\n\r\n");
    if !ctx.is_head && pay_len > 0 { w.append(cache.blob[pay_off..pay_off + pay_len]); }
    return true;
}

// Zero-copy credit-paced `SharedPage<u8>` send bypassing the 256 KiB `TxBuf` cap (`CP-207b`)!
#if TARGET_OS != "wasi" {
fn send_shared_page(ring: i64, sidx: i64, gen: i64, sp: const SharedPage<u8>&,
                    credit: ilp::CreditWindow&) -> bool {
    let nbytes = shared_bytes(sp);
    if nbytes <= 0 || !ilp::credit_acquire(credit, 1) { return false; }
    let sent = io_ring::submit_send_shared(ring, sidx, gen, sp, 0, nbytes);
    if !sent { let _ = ilp::credit_release(credit, 1); }
    return sent;
}

fn ws_freeze_frame(opcode: u8, payload: const u8[:]) -> linear SharedPage<u8>, bool {
    var frame: u8[>..] = [];
    ws::write_frame(frame, opcode, payload);
    return sse::shared_freeze_bytes(frame[..]);
}

fn ws_push_shared_frame(ring: i64, sidx: i64, gen: i64, opcode: u8, payload: const u8[:],
                        credit: ilp::CreditWindow&) -> bool {
    if !ilp::credit_acquire(credit, 1) { return false; }
    let sp, ok = ws_freeze_frame(opcode, payload);
    defer shared_release(sp);
    if !ok {
        let _ = ilp::credit_release(credit, 1);
        return false;
    }
    let sent = io_ring::submit_send_shared(ring, sidx, gen, sp, 0, shared_bytes(sp));
    if !sent { let _ = ilp::credit_release(credit, 1); }
    return sent;
}

// Stage 43B: 1-frame-for-N-subscribers zero-copy WebSocket fan-out over a single frozen `SharedPage<u8>`!
fn ws_fanout_shared_page(ring: i64, sidxs: const i64[:], gens: const i64[:],
                         sp: const SharedPage<u8>&, credit: ilp::CreditWindow&) -> i64 {
    let n = min(sidxs.len, gens.len);
    let flen = shared_bytes(sp);
    if n <= 0 || flen <= 0 { return 0; }
    var sent_cnt: i64 = 0;
    for i in 0..n {
        if !ilp::credit_acquire(credit, 1) { break; }
        if io_ring::submit_send_shared(ring, sidxs[i], gens[i], sp, 0, flen) {
            sent_cnt += 1;
        } else {
            let _ = ilp::credit_release(credit, 1);
        }
    }
    return sent_cnt;
}

fn ws_fanout_shared_frame(ring: i64, sidxs: const i64[:], gens: const i64[:],
                          opcode: u8, payload: const u8[:], credit: ilp::CreditWindow&) -> i64 {
    let sp, ok = ws_freeze_frame(opcode, payload);
    defer shared_release(sp);
    if !ok { return 0; }
    return ws_fanout_shared_page(ring, sidxs, gens, sp, credit);
}

const SHARED_WS_SCOPED_MAGIC: u32 = 0x31535747; // "GWS1": `[magic:4][tenant_id:8][topic_hash:8][ws_frame...]`
const SHARED_WS_SCOPED_HDR:   i64 = 20;

// Stage 43B / `53A-SEC-P0` (POL-03): Cross-worker zero-copy WebSocket broadcast via `shared_clone` + `shared_mput`
// (carries 20B `"GWS1"` `(tenant_id, topic_hash)` header whenever scoped so fanout is fail-closed per tenant!).
fn ws_broadcast_workers(worker_tids: const i64[:], opcode: u8, payload: const u8[:],
                        tenant_id: u64 = 0, topic_hash: u64 = 0) -> i64 {
    if worker_tids.len <= 0 { return 0; }
    var frame: u8[>..] = [];
    if tenant_id != 0 || topic_hash != 0 {
        var hdr: u8[20] = [0; 20];
        store_le32(hdr[..], 0, SHARED_WS_SCOPED_MAGIC);
        store_le64(hdr[..], 4, tenant_id);
        store_le64(hdr[..], 12, topic_hash);
        frame.append(hdr[..]);
    }
    ws::write_frame(frame, opcode, payload);
    let sp, ok = sse::shared_freeze_bytes(frame[..]);
    defer shared_release(sp);
    if !ok { return 0; }
    var sent: i64 = 0;
    for tid in worker_tids {
        let cl = shared_clone(sp);
        if shared_mput(tid, cl) {
            sent += 1;
        }
    }
    return sent;
}
}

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
    is_head:      bool                          = false, // Stage 53B (WireLab M4): HEAD omits body bytes
    h2_from_buf:  bool                          = false,
    h2_flow_on:       bool                          = false,
    h2_has_body:      bool                          = false,
    h2_no_end_stream: bool                          = false,
    h2_fast_win:      i64                           = -1,
    h2_fast_sent:     i64                           = 0,
    delay_ms:         i64                           = 0,
    delay_status:     i64                           = 200,
    delay_ctype:      u8[>..]                       = [],
    delay_body:       u8[>..]                       = [],
    keep_alive:   bool                          = true,
    accept_enc:   u8                            = 0,
    enable_gz:    bool                          = false,
    no_compress:  bool                          = false, // Stage 54B BREACH gate (checked only inside `enable_gz`)
    allow_quit:   bool                          = false,
    quit_req:     bool                          = false,
    draining:     bool                          = false,
    gfork_lsn:    u64                           = 0,
    close_after:   bool                          = false,
    paused:        bool                          = false,
    shed_tracked:    bool                          = false,
    shed_fast_fail:  bool                          = false,
    shed_admit_ns:   i64                           = 0,
    // CP-204 (`V1`): 32 -> 2 batch `clock_ns()` timing (strictly preserving CoDel `t1 - t0 > 0`)
    // + zero-copy scoped `RxLease` H1 view pointer (cleared before `io_ring::release(lease)`!).
    in_batch_timing: bool                          = false,
    batch_t0_ns:     i64                           = 0,
    batch_ok:        i64                           = 0,
    batch_fail:      i64                           = 0,
    rx_view_ptr:     u64                           = 0,
    rx_view_len:     i64                           = 0,
    dbr_on:          bool                          = false,
    dbr_priority_hi: bool                          = false,
    dbr_ext_permille: i64                          = 0,
    dbr_seq:         u64                           = 0,
    dbr_rope:        ilp::DbrRope                  = ilp::DbrRope { .. },
    tenant_id:       u64                           = 0,
    tenant_drr:      ilp::DrrScheduler             = ilp::DrrScheduler { .. },
    h1_chunked_body: bool                          = false,
    h1_body_buf:     u8[>..]                       = [],
    rbuf:            u8[>..]                       = [],
    wbuf:         u8[>..]                       = [],
    param0:       u8[>..]                       = [],
    h2_req:       http::H2Req                   = http::H2Req { .. },
    h2_in_method: u8[>..]                       = [],
    h2_in_path:   u8[>..]                       = [],
    h2_in_query:  u8[>..]                       = [],
    h2_in_auth:           u8[>..]                       = [],
    h2_in_traceparent:    u8[>..]                       = [],
    h2_in_gfork_lsn:      u8[>..]                       = [],
    h2_in_last_event_id:  u8[>..]                       = [],
    h2_in_cookie:         u8[>..]                       = [],
    h2_in_origin:         u8[>..]                       = [],
    h2_in_sec_fetch_site: u8[>..]                       = [],
    h2_in_host:           u8[>..]                       = [],
    h2_in_if_none_match:  u8[>..]                       = [],
    h2_in_range:          u8[>..]                       = [],
    h2_in_body:           u8[>..]                       = [],
    upgrade_mode:        u8                            = CONN_HTTP,
    ws_opcode:           u8                            = 0,
    ws_in_payload:       u8[>..]                       = [],
    parked_ryw:          GforkPendingRead[>..]         = [],
    scratch:      u8[>..]                       = [],
    scratch2:     u8[>..]                       = [],
    h2_hblk:      u8[>..]                       = [],
    h2_body:      u8[>..]                       = [],
    gz_buf:       u8[>..]                       = [],
    // CP-204: Lazy-initialized compression workspaces (0 B RSS until first compressed response!).
    zst_ws:       zstd::ZstdWorkspace[>..]      = [],
    zst_lits:     u8[>..]                       = [],
    zst_seqs:     zstd::ZSeq[>..]               = [],
    zst_payload:  u8[>..]                       = [],
    zst_hbuf:     u8[>..]                       = [],
    br_ws:        brotli::BrotliWorkspace[>..]  = [],
    gz_ws:        gzip::GzipWorkspace[>..]      = [],
    db_path:      u8[>..]                       = [],
    peer_spiffe:  u8[>..]                       = [],
    peer_sha256:  u8[32]                        = [0; 32],
    has_peer_sha: bool                          = false,
    push_scopes:  PushSlotScope[>..]            = [],
    last_status:  u16                           = 0,
    w_metrics:    WorkerMetrics                 = WorkerMetrics {},
    metrics_peers: WorkerMetrics[>..]           = [],
    pending_wr:   dictionary<i64, PendingWrite> = dictionary<i64, PendingWrite> {},
}

// `53A-OSSPERF`: Immediate `> 256 KiB` scratch-buffer shrink (`1.00-1.04x` CPU, `-99.6%` idle RSS, 0 hysteresis!).
inline fn reset_buf_shrink(buf: u8[>..]&) {
    if buf.len > 262144 { buf = []; } else { buf.clear(); }
}

trusted pure fn ctx_h1_buf(c: const Ctx&) -> const u8[:] {
    if c.rx_view_ptr != 0 && c.rx_view_len > 0 {
        return __raw_slice(c, c.rx_view_ptr, c.rx_view_len);
    }
    return c.rbuf[..];
}

pure fn ctx_method(c: const Ctx&) -> const u8[:] {
    if !c.is_h2 { let b = ctx_h1_buf(c); return b[c.m_off..c.m_off + c.m_len]; }
    if c.h2_from_buf { return c.h2_in_method[..]; }
    return http::h2_req_method(c.h2_req);
}
pure fn ctx_path(c: const Ctx&) -> const u8[:] {
    if !c.is_h2 { let b = ctx_h1_buf(c); return b[c.p_off..c.p_off + c.p_len]; }
    if c.h2_from_buf { return c.h2_in_path[..]; }
    return http::h2_req_path(c.h2_req);
}
pure fn ctx_query(c: const Ctx&) -> const u8[:] {
    if !c.is_h2 { let b = ctx_h1_buf(c); return b[c.q_off..c.q_off + c.q_len]; }
    if c.h2_from_buf { return c.h2_in_query[..]; }
    return http::h2_req_query(c.h2_req);
}
fn ctx_set_tenant_id(c: Ctx&, tenant_id: u64) { c.tenant_id = tenant_id; }
pure fn ctx_tenant_id(c: const Ctx&) -> u64 { return c.tenant_id; }

// Phase 48B: Per-slot `CreditWindow` + per-tenant `DrrScheduler` socket recv clamp (`0.0%` tax when `tenant_id == 0`).
// Clamps ONLY offending noisy-neighbor `tenant_id` sockets at the kernel TCP window with 0 HoL blocking!
pure fn tenant_recv_should_pause(tenant_id: u64, sched: const ilp::DrrScheduler&,
                                 slot_credit: const ilp::CreditWindow&) -> bool {
    return io_ring::drr_should_pause_recv(tenant_id, sched, slot_credit);
}

fn tenant_slot_credit_admit(tenant_id: u64, sched: ilp::DrrScheduler&,
                            slot_credit: ilp::CreditWindow&, cost: i64 = 1) -> bool {
    if ilp::drr_is_bypass(tenant_id) {
        return ilp::credit_acquire(slot_credit, cost);
    }
    if !ilp::drr_credit_admit(sched, tenant_id, cost) { return false; }
    if !ilp::credit_acquire(slot_credit, cost) {
        let _ = ilp::drr_credit_release(sched, tenant_id, cost);
        return false;
    }
    return true;
}

fn tenant_slot_credit_release(tenant_id: u64, sched: ilp::DrrScheduler&,
                              slot_credit: ilp::CreditWindow&, cost: i64 = 1) {
    let _ = ilp::credit_release(slot_credit, cost);
    if !ilp::drr_is_bypass(tenant_id) {
        let _ = ilp::drr_credit_release(sched, tenant_id, cost);
    }
}
pure fn ctx_body(c: const Ctx&) -> const u8[:] {
    if !c.is_h2 {
        if unlikely(c.h1_chunked_body) { return c.h1_body_buf[..]; }
        let b = ctx_h1_buf(c);
        return b[c.b_off..c.b_off + c.b_len];
    }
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

fn send_503_retry_after(ctx: Ctx&, w: u8[>..]&, retry_after_sec: i64 = 1, msg: const u8[:] = "overloaded") {
    note_status(ctx, 503);
    ctx.shed_fast_fail = true;
    if ctx.is_h2 {
        ctx.h2_hblk.clear();
        http::hpack_encode_response(ctx.h2_hblk, 503, "text/plain", msg.len);
        http::hpack_encode_int(ctx.h2_hblk, 53, 4, 0); // retry-after
        http::hpack_encode_dec_str(ctx.h2_hblk, max(0, retry_after_sec));
        http::h2_write_frame(w, http::H2_HEADERS, http::H2_FLAG_END_HEADERS, ctx.h2_sid, ctx.h2_hblk);
        if ctx.h2_flow_on {
            ctx.h2_body.clear();
            ctx.h2_body.append(msg);
            ctx.h2_has_body = true;
        } else {
            h2_write_data_frames(w, ctx.h2_sid, msg);
        }
        return;
    }
    format(w, "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nRetry-After: ",
           retry_after_sec, "\r\nContent-Length: ", msg.len,
           if ctx.keep_alive { "\r\nConnection: keep-alive\r\n\r\n" } else { "\r\nConnection: close\r\n\r\n" },
           msg);
}

fn h2_write_resp_headers(w: u8[>..]&, hblk: u8[>..]&, sid: u32, status: i64, ctype: const u8[:],
                         body_len: i64, enc: u8 = 0, gfork_lsn: u64 = 0, end_stream: bool = false) {
    hblk.clear();
    http::hpack_encode_response(hblk, status, ctype, body_len);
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
    let fl: u8 = if end_stream { http::H2_FLAG_END_HEADERS | http::H2_FLAG_END_STREAM } else { http::H2_FLAG_END_HEADERS };
    http::h2_write_frame(w, http::H2_HEADERS, fl, sid, hblk);
}

// Writes one HTTP/2 response (HEADERS + 16 KiB DATA frames, optional `content-encoding`, `vary`, & `x-gfork-lsn`).
fn h2_reply(w: u8[>..]&, hblk: u8[>..]&, sid: u32, status: i64, ctype: const u8[:], body: const u8[:], enc: u8 = 0, gfork_lsn: u64 = 0, is_head: bool = false) {
    let bodyless = status == 204 || status == 304;
    let no_data = bodyless || is_head;
    let cl: i64 = if bodyless { -1 } else { body.len };
    h2_write_resp_headers(w, hblk, sid, status, ctype, cl, enc, gfork_lsn, no_data);
    if !no_data { h2_write_data_frames(w, sid, body); }
}

fn h2_reply_ctx(ctx: Ctx&, w: u8[>..]&, status: i64, ctype: const u8[:], body: const u8[:], enc: u8 = 0) {
    let bodyless = status == 204 || status == 304;
    let no_data = bodyless || ctx.is_head;
    if !ctx.h2_flow_on || no_data {
        h2_reply(w, ctx.h2_hblk, ctx.h2_sid, status, ctype, body, enc, ctx.gfork_lsn, ctx.is_head);
        ctx.h2_has_body = false;
        return;
    }
    h2_write_resp_headers(w, ctx.h2_hblk, ctx.h2_sid, status, ctype, body.len, enc, ctx.gfork_lsn, false);
    // Zero-copy direct DATA fast path when `n_pending == 0` and body fits in 1 frame + peer send windows!
    if likely(body.len <= ctx.h2_fast_win && body.len <= http::H2_MAX_FRAME_SIZE) {
        http::h2_write_frame(w, http::H2_DATA, http::H2_FLAG_END_STREAM, ctx.h2_sid, body);
        ctx.h2_fast_win -= body.len;
        ctx.h2_fast_sent += body.len;
        ctx.h2_has_body = false;
        return;
    }
    ctx.h2_body.clear();
    if body.len > 0 { ctx.h2_body.append(body); }
    ctx.h2_has_body = true;
}

// Sends a response already rendered into `ctx.h2_body` (zero-copy, statically alias-free!).
fn send_staged_h2_body(ctx: Ctx&, port: linear http::ResponsePort, w: u8[>..]&,
                       status: i64, ctype: const u8[:]) {
    note_status(ctx, status);
    var enc: u8 = http::ENC_NONE;
    if ctx.enable_gz && !ctx.no_compress && ctx.accept_enc != http::ENC_NONE && ctx.h2_body.len >= 512 &&
       status != 204 && status != 304 && is_compressible_ctype(ctype) {
        ctx.gz_buf.clear();
        if ctx.accept_enc == http::ENC_ZSTD {
            if ctx.zst_ws.len == 0 { ctx.zst_ws.push(zstd::ZstdWorkspace { .. }); }
            zstd::compress_with_bufs(ctx.zst_ws[0].htab[..], ctx.zst_lits, ctx.zst_seqs,
                                     ctx.zst_payload, ctx.zst_hbuf, ctx.h2_body[..], ctx.gz_buf);
        } else if ctx.accept_enc == http::ENC_BR {
            if ctx.br_ws.len == 0 { ctx.br_ws.push(brotli::BrotliWorkspace { .. }); }
            brotli::compress_with(ctx.br_ws[0], ctx.h2_body[..], ctx.gz_buf);
        } else {
            if ctx.gz_ws.len == 0 { ctx.gz_ws.push(gzip::GzipWorkspace { .. }); }
            gzip::compress_with(ctx.gz_ws[0], ctx.h2_body[..], ctx.gz_buf);
        }
        if ctx.gz_buf.len > 0 && ctx.gz_buf.len < ctx.h2_body.len { enc = ctx.accept_enc; }
    }
    if ctx.is_h2 {
        http::abort_response(port);
        if enc != http::ENC_NONE {
            h2_reply_ctx(ctx, w, status, ctype, ctx.gz_buf[..], enc);
            return;
        }
        let bodyless = status == 204 || status == 304;
        let no_data = bodyless || ctx.is_head;
        let cl: i64 = if bodyless { -1 } else { ctx.h2_body.len };
        h2_write_resp_headers(w, ctx.h2_hblk, ctx.h2_sid, status, ctype, cl, 0, ctx.gfork_lsn, no_data);
        if no_data {
            ctx.h2_has_body = false;
        } else if ctx.h2_flow_on {
            ctx.h2_has_body = true;
        } else {
            h2_write_data_frames(w, ctx.h2_sid, ctx.h2_body[..]);
        }
        return;
    }
    let payload = if enc != http::ENC_NONE { ctx.gz_buf[..] } else { ctx.h2_body[..] };
    let bodyless = status == 204 || status == 304;
    if bodyless || ctx.is_head || enc != http::ENC_NONE || ctx.gfork_lsn > 0 {
        http::abort_response(port);
        format(w, "HTTP/1.1 ", status, " ", http::status_reason(status));
        if !bodyless {
            format(w, "\r\nContent-Type: ", ctype);
            if enc != http::ENC_NONE {
                format(w, "\r\nContent-Encoding: ", http::encoding_name(enc), "\r\nVary: Accept-Encoding");
            }
            format(w, "\r\nContent-Length: ", payload.len);
        }
        if ctx.gfork_lsn > 0 { format(w, "\r\nX-Gfork-LSN: ", ctx.gfork_lsn); }
        w.append(if ctx.keep_alive { "\r\nConnection: keep-alive\r\n\r\n" } else { "\r\nConnection: close\r\n\r\n" });
        if !bodyless && !ctx.is_head && payload.len > 0 { w.append(payload); }
        return;
    }
    http::send_response(port, w, status, ctype, ctx.h2_body[..], ctx.keep_alive);
}

pure fn is_compressible_ctype(ctype: const u8[:]) -> bool {
    if ctype.len >= 6 && (ctype[..6] == "image/" || ctype[..6] == "video/" || ctype[..6] == "audio/") { return false; }
    if ctype.len >= 10 && ctype[..10] == "font/woff2" { return false; }
    if ctype.len >= 16 && (ctype[..16] == "application/gzip" || ctype[..16] == "application/zstd") { return false; }
    if ctype.len >= 15 && ctype[..15] == "application/zip" { return false; }
    if ctype.len >= 35 && ctype[..35] == "application/vnd.apache.arrow.stream" { return false; }
    return true;
}

const ARROW_IPC_CTYPE: const u8[:] = "application/vnd.apache.arrow.stream";

// Stage 41B HTTP Arrow IPC stream response helper (HTTP/1.1 + HTTP/2 zero-copy framing;
// pair with `arrow_ipc::write_stream(tbl, use_zstd)`!).
fn send_arrow_ipc_bytes(ctx: Ctx&, port: linear http::ResponsePort, w: u8[>..]&, arrow_bytes: const u8[:]) {
    note_status(ctx, 200);
    if ctx.is_h2 {
        http::abort_response(port);
        h2_reply_ctx(ctx, w, 200, ARROW_IPC_CTYPE, arrow_bytes);
        return;
    }
    http::send_response(port, w, 200, ARROW_IPC_CTYPE, arrow_bytes, ctx.keep_alive);
}

// Standalone HTTP/1.1 Arrow IPC response formatter (for direct `io_ring`/test writers).
fn write_arrow_ipc_response(w: u8[>..]&, arrow_bytes: const u8[:], keep_alive: bool = true) {
    let conn = if keep_alive { "keep-alive" } else { "close" };
    format(w, "HTTP/1.1 200 OK\r\nContent-Type: ", ARROW_IPC_CTYPE,
           "\r\nContent-Length: ", arrow_bytes.len, "\r\nConnection: ", conn, "\r\n\r\n");
    if arrow_bytes.len > 0 { w.append(arrow_bytes); }
}

// Reads optional graceful-drain readiness grace window in ms (default 150 ms so `/readyz` serves 503).
fn drain_grace_ns() -> i64 {
    return env_i64_or("GOOSE_DRAIN_GRACE_MS", 150, 0, 5000) * 1000000;
}

// Fast-path response for static responses (pre-baked verbatim HTTP/1.1 bytes + H2 fallback).
fn send_raw_or_h2(ctx: Ctx&, port: linear http::ResponsePort, w: u8[>..]&,
                  raw_ka: const u8[:], raw_cl: const u8[:],
                  status: i64, ctype: const u8[:], body: const u8[:]) {
    note_status(ctx, status);
    if ctx.is_h2 {
        http::abort_response(port);
        h2_reply_ctx(ctx, w, status, ctype, body);
        return;
    }
    let raw = if ctx.keep_alive { raw_ka } else { raw_cl };
    if unlikely(ctx.is_head) {
        let hend = find_bytes(raw, "\r\n\r\n");
        if hend >= 0 {
            http::send_response_raw(port, w, raw[0..hend + 4]);
            return;
        }
    }
    http::send_response_raw(port, w, raw);
}

fn send_bytes(ctx: Ctx&, port: linear http::ResponsePort, w: u8[>..]&,
              status: i64, ctype: const u8[:], body: const u8[:]) {
    note_status(ctx, status);
    var enc: u8 = http::ENC_NONE;
    if ctx.enable_gz && !ctx.no_compress && ctx.accept_enc != http::ENC_NONE && body.len >= 512 &&
       status != 204 && status != 304 && is_compressible_ctype(ctype) {
        ctx.gz_buf.clear();
        if ctx.accept_enc == http::ENC_ZSTD {
            if ctx.zst_ws.len == 0 { ctx.zst_ws.push(zstd::ZstdWorkspace { .. }); }
            zstd::compress_with_bufs(ctx.zst_ws[0].htab[..], ctx.zst_lits, ctx.zst_seqs,
                                     ctx.zst_payload, ctx.zst_hbuf, body, ctx.gz_buf);
        } else if ctx.accept_enc == http::ENC_BR {
            if ctx.br_ws.len == 0 { ctx.br_ws.push(brotli::BrotliWorkspace { .. }); }
            brotli::compress_with(ctx.br_ws[0], body, ctx.gz_buf);
        } else {
            if ctx.gz_ws.len == 0 { ctx.gz_ws.push(gzip::GzipWorkspace { .. }); }
            gzip::compress_with(ctx.gz_ws[0], body, ctx.gz_buf);
        }
        if ctx.gz_buf.len > 0 && ctx.gz_buf.len < body.len { enc = ctx.accept_enc; }
    }
    let payload = if enc != http::ENC_NONE { ctx.gz_buf[..] } else { body };
    if ctx.is_h2 {
        http::abort_response(port);
        h2_reply_ctx(ctx, w, status, ctype, payload, enc);
        return;
    }
    let bodyless = status == 204 || status == 304;
    if bodyless || ctx.is_head || enc != http::ENC_NONE || ctx.gfork_lsn > 0 {
        http::abort_response(port);
        format(w, "HTTP/1.1 ", status, " ", http::status_reason(status));
        if !bodyless {
            format(w, "\r\nContent-Type: ", ctype);
            if enc != http::ENC_NONE {
                format(w, "\r\nContent-Encoding: ", http::encoding_name(enc), "\r\nVary: Accept-Encoding");
            }
            format(w, "\r\nContent-Length: ", payload.len);
        }
        if ctx.gfork_lsn > 0 { format(w, "\r\nX-Gfork-LSN: ", ctx.gfork_lsn); }
        w.append(if ctx.keep_alive { "\r\nConnection: keep-alive\r\n\r\n" } else { "\r\nConnection: close\r\n\r\n" });
        if !bodyless && !ctx.is_head && payload.len > 0 { w.append(payload); }
        return;
    }
    http::send_response(port, w, status, ctype, body, ctx.keep_alive);
}

#cold
fn send_401_cold(ctx: Ctx&, port: linear http::ResponsePort) {
    send_bytes(ctx, port, ctx.wbuf, 401, "text/plain", "unauthorized");
}

// Stage 45B / 53A (`CP-145`/`CP-207b`): On-demand zero-allocation HTTP/1.1 & H2 request header reader.
// On HTTP/2 preserves `traceparent`, `authorization`, `x-gfork-lsn`, and `last-event-id`.
fn req_header(ctx: const Ctx&, name: const u8[:]) -> const u8[:] {
    if name.len == 0 { return ""; }
    if ctx.is_h2 {
        if eq_ignore_ascii_case(name, "traceparent") {
            return if ctx.h2_from_buf { ctx.h2_in_traceparent[..] } else { http::h2_req_traceparent(ctx.h2_req) };
        }
        if eq_ignore_ascii_case(name, "x-gfork-lsn") {
            return if ctx.h2_from_buf { ctx.h2_in_gfork_lsn[..] } else { http::h2_req_gfork_lsn(ctx.h2_req) };
        }
        if eq_ignore_ascii_case(name, "last-event-id") {
            return if ctx.h2_from_buf { ctx.h2_in_last_event_id[..] } else { http::h2_req_last_event_id(ctx.h2_req) };
        }
        if eq_ignore_ascii_case(name, "authorization") { return auth_header(ctx); }
        if eq_ignore_ascii_case(name, "cookie") {
            return if ctx.h2_from_buf { ctx.h2_in_cookie[..] } else { http::h2_req_cookie(ctx.h2_req) };
        }
        if eq_ignore_ascii_case(name, "origin") {
            return if ctx.h2_from_buf { ctx.h2_in_origin[..] } else { http::h2_req_origin(ctx.h2_req) };
        }
        if eq_ignore_ascii_case(name, "sec-fetch-site") {
            return if ctx.h2_from_buf { ctx.h2_in_sec_fetch_site[..] } else { http::h2_req_sec_fetch_site(ctx.h2_req) };
        }
        if eq_ignore_ascii_case(name, "host") {
            return if ctx.h2_from_buf { ctx.h2_in_host[..] } else { http::h2_req_host(ctx.h2_req) };
        }
        if eq_ignore_ascii_case(name, "if-none-match") {
            return if ctx.h2_from_buf { ctx.h2_in_if_none_match[..] } else { http::h2_req_if_none_match(ctx.h2_req) };
        }
        if eq_ignore_ascii_case(name, "range") {
            return if ctx.h2_from_buf { ctx.h2_in_range[..] } else { http::h2_req_range(ctx.h2_req) };
        }
        return "";
    }
    let h1b = ctx_h1_buf(ctx);
    if h1b.len == 0 || ctx.m_off < 0 || ctx.m_off >= h1b.len { return ""; }
    let req = h1b[ctx.m_off..];
    let hdr_end = find_bytes(req, "\r\n\r\n");
    let lim = if hdr_end >= 0 { hdr_end } else { req.len };
    let first_nl = find_bytes(req[..lim], "\r\n");
    if first_nl < 0 { return ""; }
    var p: i64 = first_nl + 2;
    while p < lim {
        var e = p;
        while e < lim && req[e] != '\r' && req[e] != '\n' { e += 1; }
        if e - p > name.len && req[p + name.len] == ':' && eq_ignore_ascii_case(req[p..p + name.len], name) {
            var q = p + name.len + 1;
            while q < e && (req[q] == ' ' || req[q] == '\t') { q += 1; }
            var r = e;
            while r > q && (req[r - 1] == ' ' || req[r - 1] == '\t') { r -= 1; }
            return req[q..r];
        }
        p = e + 1;
        if p < lim && req[p] == '\n' { p += 1; }
    }
    return "";
}

// Stage 45B (`CP-145`): Inbound W3C `traceparent` parser (00-<trace32>-<span16>-<flags2>) over H1 & H2!
fn req_traceparent(ctx: const Ctx&) -> log::TraceCtx, bool {
    let raw = req_header(ctx, "traceparent");
    if raw.len == 0 { return log::TraceCtx {}, false; }
    return log::parse_traceparent(raw);
}

// Stage 45B (`CP-146`): Flight-lite chunked HTTP/2 + HTTP/1.1 Arrow IPC multi-batch streaming helpers!
fn flight_write_h2_start(w: u8[>..]&, sid: u32) {
    var hblk: u8[>..] = [];
    http::hpack_encode_response(hblk, 200, ARROW_IPC_CTYPE, -1);
    http::h2_write_frame(w, http::H2_HEADERS, http::H2_FLAG_END_HEADERS, sid, hblk[..]);
}

// Splits arbitrarily large Arrow IPC batches into RFC 9113 `<= 16384 B` DATA frames (0 FRAME_SIZE_ERROR / panic!).
fn flight_write_h2_batch(w: u8[>..]&, sid: u32, arrow_batch: const u8[:], is_last: bool = false) {
    if arrow_batch.len == 0 {
        if is_last { http::h2_write_frame(w, http::H2_DATA, http::H2_FLAG_END_STREAM, sid, ""); }
        return;
    }
    var off: i64 = 0;
    while off < arrow_batch.len {
        let take = min(http::H2_MAX_FRAME_SIZE, arrow_batch.len - off);
        let fin = is_last && (off + take >= arrow_batch.len);
        let fl: u8 = if fin { http::H2_FLAG_END_STREAM } else { 0 };
        http::h2_write_frame(w, http::H2_DATA, fl, sid, arrow_batch[off..off + take]);
        off += take;
    }
}

// Flow-controlled Arrow Flight HTTP/2 batch writer routed through `H2FlowState` (rammux Turns + window safe!).
fn flight_write_h2_batch_flow(fs: H2FlowState&, fb_pool: bitmap_pool<H2FlowBuf>&,
                              w: u8[>..]&, sid: u32, arrow_batch: const u8[:],
                              now_sec: u32, is_last: bool = false) -> bool {
    return h2_write_data_flow(fs, fb_pool, w, sid, arrow_batch, now_sec, is_last);
}

fn flight_write_h1_start(w: u8[>..]&, keep_alive: bool = true) {
    w.append("HTTP/1.1 200 OK\r\nContent-Type: ");
    w.append(ARROW_IPC_CTYPE);
    w.append("\r\nTransfer-Encoding: chunked\r\nConnection: ");
    w.append(if keep_alive { "keep-alive\r\n\r\n" } else { "close\r\n\r\n" });
}

fn flight_write_h1_batch(w: u8[>..]&, arrow_batch: const u8[:]) {
    if arrow_batch.len == 0 { return; }
    let hex = "0123456789abcdef";
    var n = arrow_batch.len as! u64;
    var tmp: u8[16] = [0; 16];
    var k: i64 = 0;
    while n > 0 { tmp[k] = hex[(n & 15) as i64]; n >>= 4; k += 1; }
    while k > 0 { k -= 1; w.push(tmp[k]); }
    w.append("\r\n");
    w.append(arrow_batch);
    w.append("\r\n");
}

fn flight_write_h1_end(w: u8[>..]&) {
    w.append("0\r\n\r\n");
}

pure fn is_ident_byte(b: u8) -> bool {
    return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_';
}

// Stage 45B (`CP-146`): Connect-JSON (`POST /pkg.Svc/Method`) & Verified Webhook HMAC ACL helpers!
fn connect_parse_route(path: const u8[:]) -> const u8[:], const u8[:], bool {
    if path.len < 4 || path[0] != '/' { return "", "", false; }
    let sl = find_byte(path[1..], '/');
    if sl <= 0 || sl + 2 >= path.len { return "", "", false; }
    let svc = path[1..1 + sl];
    let meth = path[2 + sl..];
    var has_dot = false;
    var prev_dot = true;
    for b in svc {
        if b == '.' {
            if prev_dot { return "", "", false; }
            has_dot = true;
            prev_dot = true;
        } else if is_ident_byte(b) {
            prev_dot = false;
        } else {
            return "", "", false;
        }
    }
    if !has_dot || prev_dot || meth.len == 0 { return "", "", false; }
    for b in meth {
        if !is_ident_byte(b) { return "", "", false; }
    }
    return svc, meth, true;
}

pure fn hex_nib_ct(c: u8) -> i64 {
    if c >= '0' && c <= '9' { return c - '0'; }
    if c >= 'a' && c <= 'f' { return 10 + (c - 'a'); }
    if c >= 'A' && c <= 'F' { return 10 + (c - 'A'); }
    return -1;
}

// `53A-SEC-P0` (WEB-05): Zero-alloc streaming HMAC-SHA256 + CT raw 32-byte compare (0 secret-indexed hex LUT!).
fn webhook_verify_hmac(secret: const u8[:], ts_hdr: const u8[:], sig_hex: const u8[:],
                       body: const u8[:], now_wall_sec: i64, max_skew_sec: i64 = 300) -> bool {
    if secret.len == 0 || ts_hdr.len == 0 || ts_hdr.len > 18 || sig_hex.len != 64 || max_skew_sec < 0 {
        return false;
    }
    var ts: i64 = 0;
    for b in ts_hdr {
        if b < '0' || b > '9' { return false; }
        ts = ts * 10 + (b - '0');
    }
    let diff: u64 = if now_wall_sec >= ts {
        (now_wall_sec as! u64) - (ts as! u64)
    } else {
        (ts as! u64) - (now_wall_sec as! u64)
    };
    if diff > (max_skew_sec as! u64) { return false; }
    var sig_raw: u8[32] = [0; 32];
    for i in 0..32 {
        let hi = hex_nib_ct(sig_hex[i * 2]);
        let lo = hex_nib_ct(sig_hex[i * 2 + 1]);
        if hi < 0 || lo < 0 { return false; }
        sig_raw[i] = ((hi << 4) | lo) as! u8;
    }
    let hk = crypto::hmac_sha256_key(secret);
    var st = crypto::hmac_sha256_init(hk);
    crypto::hmac_sha256_update(st, ts_hdr);
    crypto::hmac_sha256_update(st, ".");
    crypto::hmac_sha256_update(st, body);
    let mac = crypto::hmac_sha256_final(hk, st);
    return crypto::ct_eq(mac[..], sig_raw[..]);
}

// `53A-SEC-WEB-POL` (WEB-03): 95/5 OWASP Security Headers + Strict CORS Allowlist (`0.0%` Dragrace tax!).
fn append_owasp_sec_headers(w: u8[>..]&, is_tls: bool = false, csp: const u8[:] = "default-src 'self'") {
    w.append("\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: strict-origin-when-cross-origin\r\nCross-Origin-Opener-Policy: same-origin");
    if is_tls { w.append("\r\nStrict-Transport-Security: max-age=63072000; includeSubDomains"); }
    if csp.len > 0 && find_byte(csp, '\r') < 0 && find_byte(csp, '\n') < 0 {
        w.append("\r\nContent-Security-Policy: ");
        w.append(csp);
    }
}

pure fn cors_origin_allowed(origin: const u8[:], allow_csv: const u8[:]) -> bool {
    if origin.len == 0 || allow_csv.len == 0 { return false; }
    if find_byte(origin, '\r') >= 0 || find_byte(origin, '\n') >= 0 { return false; }
    var p: i64 = 0;
    while p < allow_csv.len {
        let c = find_byte(allow_csv[p..], ',');
        let end = if c >= 0 { p + c } else { allow_csv.len };
        let tok = trim(allow_csv[p..end]);
        if tok.len > 0 && tok != "*" && eq_ignore_ascii_case(origin, tok) { return true; }
        p = if c >= 0 { end + 1 } else { allow_csv.len };
    }
    return false;
}

// `53A-SEC-P0` (POL-03): Per-connection tenant/topic scope for SSE/WS live push isolation!
struct PushSlotScope {
    tenant_id:  u64 = 0,
    topic_hash: u64 = 0,
    roles_mask: u64 = 0,
}

pure fn push_fanout_allowed(slot: const PushSlotScope&, frame_tenant: u64, frame_topic: u64) -> bool {
    // Fail-closed: tenant-scoped frames NEVER leak to other tenants or anonymous slots!
    if frame_tenant != 0 && slot.tenant_id != frame_tenant { return false; }
    if frame_topic != 0 && slot.topic_hash != frame_topic { return false; }
    return true;
}

const MAX_PUSH_SLOTS_PER_TENANT: i64 = 64;

fn ctx_bind_push_slot(ctx: Ctx&, sidx: i64, tenant_id: u64, topic_hash: u64 = 0, roles_mask: u64 = 0) -> bool {
    if sidx < 0 || sidx > 65536 { return false; }
    if tenant_id != 0 {
        var tcnt: i64 = 0;
        for i in 0..ctx.push_scopes.len {
            if i != sidx && ctx.push_scopes[i].tenant_id == tenant_id { tcnt += 1; }
        }
        if tcnt >= MAX_PUSH_SLOTS_PER_TENANT { return false; }
    }
    if ctx.push_scopes.len <= sidx { ctx.push_scopes.resize(sidx + 1, PushSlotScope {}); }
    ctx.push_scopes[sidx] = PushSlotScope { tenant_id: tenant_id, topic_hash: topic_hash, roles_mask: roles_mask };
    return true;
}

// On-demand HTTP/1.1 & HTTP/2 `X-Gfork-LSN` request header parser for authenticated RYW routes (reuses `req_header`).
fn req_gfork_lsn(ctx: const Ctx&) -> u64 {
    let v = req_header(ctx, "x-gfork-lsn");
    if v.len == 0 { return 0; }
    var acc: u64 = 0;
    for b in v {
        if b < '0' || b > '9' { return 0; }
        let d = (b - '0') as u64;
        if acc > (18446744073709551615 - d) / 10 { return 0; }
        acc = acc * 10 + d;
    }
    return acc;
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
    if path == "/metrics" {
        ctx.scratch.clear();
        format_worker_metrics_prom(ctx, ctx.scratch);
        send_bytes(ctx, port, ctx.wbuf, 200, "text/plain; version=0.0.4; charset=utf-8", ctx.scratch[..]);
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
    note_status(ctx, status);
    if ctx.is_h2 || ctx.is_head || status == 204 || status == 304 || (ctx.enable_gz && !ctx.no_compress && ctx.accept_enc != http::ENC_NONE) || ctx.gfork_lsn > 0 {
        ctx.h2_body.clear();
        F(ctx.h2_body);
        send_staged_h2_body(ctx, port, w, status, ctype);
        return;
    }
    let bp = http::begin_response(port, w, status, ctype, ctx.keep_alive);
    F(w);
    http::end_response(bp, w);
}

// General protocol-agnostic BEDD SSE response (works for dmax, Datastar, HTMX, or custom SSE
// over both HTTP/1.1 chunked `text/event-stream` and HTTP/2 DATA frames, preserving `X-Gfork-LSN`
// and `Cache-Control: no-cache`!).
fn send_sse<F>(ctx: Ctx&, port: linear http::ResponsePort, w: u8[>..]&) {
    note_status(ctx, 200);
    if ctx.is_h2 {
        http::abort_response(port);
        ctx.h2_hblk.clear();
        http::hpack_encode_response(ctx.h2_hblk, 200, "text/event-stream", -1);
        http::hpack_encode_int(ctx.h2_hblk, 24, 4, 0); // static index 24 = cache-control
        http::hpack_encode_str(ctx.h2_hblk, "no-cache");
        if ctx.gfork_lsn > 0 {
            var lsn_s: u8[>..] = [];
            format(lsn_s, ctx.gfork_lsn);
            http::hpack_encode_int(ctx.h2_hblk, 0, 4, 0);
            http::hpack_encode_str(ctx.h2_hblk, "x-gfork-lsn");
            http::hpack_encode_str(ctx.h2_hblk, lsn_s[..]);
        }
        http::h2_write_frame(w, http::H2_HEADERS, http::H2_FLAG_END_HEADERS, ctx.h2_sid, ctx.h2_hblk);
        ctx.h2_body.clear();
        F(ctx.h2_body);
        if ctx.h2_flow_on {
            ctx.h2_has_body = true;
        } else {
            h2_write_data_frames(w, ctx.h2_sid, ctx.h2_body[..]);
        }
        return;
    }
    if ctx.gfork_lsn > 0 {
        http::abort_response(port);
        http::write_sse_headers_ext(w, http::ENC_NONE, ctx.gfork_lsn);
        let cp = http::begin_chunk(w);
        F(w);
        http::end_chunk(cp, w);
        http::write_chunk_end(w);
        return;
    }
    let sp = http::start_sse_response(port, w);
    let cp = http::begin_chunk(w);
    F(w);
    http::end_chunk(cp, w);
    http::finish_stream(sp, w);
}

// Stage 53A (`CP-207b`): Persistent live SSE stream opener (keeps socket open in `CONN_SSE`, NO `write_chunk_end` / `END_STREAM`!).
fn open_live_sse(ctx: Ctx&, port: linear http::ResponsePort, w: u8[>..]&,
                 enc: u8 = http::ENC_NONE, initial_data: const u8[:] = "") {
    note_status(ctx, 200);
    http::abort_response(port);
    ctx.upgrade_mode = CONN_SSE;
    ctx.keep_alive = true;
    let eff_enc = if ctx.no_compress { http::ENC_NONE } else { enc };
    if ctx.is_h2 {
        ctx.h2_hblk.clear();
        http::hpack_encode_response(ctx.h2_hblk, 200, "text/event-stream", -1);
        http::hpack_encode_int(ctx.h2_hblk, 24, 4, 0); // cache-control
        http::hpack_encode_str(ctx.h2_hblk, "no-cache");
        if eff_enc != http::ENC_NONE {
            http::hpack_encode_int(ctx.h2_hblk, 26, 4, 0); // content-encoding
            http::hpack_encode_str(ctx.h2_hblk, http::encoding_name(eff_enc));
        }
        if ctx.gfork_lsn > 0 {
            var lsn_s: u8[>..] = [];
            format(lsn_s, ctx.gfork_lsn);
            http::hpack_encode_int(ctx.h2_hblk, 0, 4, 0);
            http::hpack_encode_str(ctx.h2_hblk, "x-gfork-lsn");
            http::hpack_encode_str(ctx.h2_hblk, lsn_s[..]);
        }
        http::h2_write_frame(w, http::H2_HEADERS, http::H2_FLAG_END_HEADERS, ctx.h2_sid, ctx.h2_hblk);
        if initial_data.len > 0 {
            if ctx.h2_flow_on {
                // Route initial SSE DATA through H2FlowState with `end_stream = false` (zero window drift!).
                ctx.h2_body.clear();
                ctx.h2_body.append(initial_data);
                ctx.h2_has_body = true;
                ctx.h2_no_end_stream = true;
            } else {
                var d_off: i64 = 0;
                while d_off < initial_data.len {
                    let take = min(initial_data.len - d_off, http::H2_MAX_FRAME_SIZE);
                    http::h2_write_frame(w, http::H2_DATA, 0, ctx.h2_sid, initial_data[d_off..d_off + take]);
                    d_off += take;
                }
            }
        }
        return;
    }
    http::write_sse_headers_ext(w, eff_enc, ctx.gfork_lsn);
    if initial_data.len > 0 {
        let cp = http::begin_chunk(w);
        w.append(initial_data);
        http::end_chunk(cp, w);
    }
}

// Stage 53A (`CP-207b` + `53A-SEC-P0` WEB-03): Promotes current H1 GET request to RFC 6455 `CONN_WS` mode
// on valid upgrade headers AND validates `Origin` (blocking Cross-Site WebSocket Hijacking / CSWSH!).
fn ws_origin_matches(origin: const u8[:], allowed_origin: const u8[:], host_hdr: const u8[:]) -> bool {
    if allowed_origin.len > 0 {
        return origin.len > 0 && cors_origin_allowed(origin, allowed_origin);
    }
    if origin.len == 0 { return true; } // Non-browser clients omit Origin unless allowlist is explicitly required
    if host_hdr.len == 0 { return false; }
    // Extract host[:port] from `http(s)://<host[:port]>`
    var p: i64 = 0;
    if origin.len >= 8 && eq_ignore_ascii_case(origin[0..8], "https://") { p = 8; }
    else if origin.len >= 7 && eq_ignore_ascii_case(origin[0..7], "http://") { p = 7; }
    else { return false; }
    return eq_ignore_ascii_case(origin[p..], host_hdr);
}

// `53A-SEC-P0` (WEB-03): Auto-CSRF Fetch-Metadata + Origin + non-cookie Bearer guard for mutating routes!
// Enforces same-origin on browser requests (rejects `cross-site` / `same-site` / mismatched `Origin`),
// and allows non-browser API requests without Fetch-Metadata/Origin ONLY with explicit `Authorization` and no `Cookie`.
fn check_mutating_csrf(ctx: const Ctx&) -> bool {
    let sfs = req_header(ctx, "sec-fetch-site");
    let orig = req_header(ctx, "origin");
    let host = req_header(ctx, "host");
    if sfs.len > 0 {
        if eq_ignore_ascii_case(sfs, "same-origin") || eq_ignore_ascii_case(sfs, "none") {
            if orig.len > 0 { return ws_origin_matches(orig, "", host); }
            return true;
        }
        return false; // Rejects "cross-site", "same-site" (subdomain CSRF), and unknown values fail-closed!
    }
    if orig.len > 0 {
        return ws_origin_matches(orig, "", host);
    }
    return auth_header(ctx).len > 0 && req_header(ctx, "cookie").len == 0;
}

fn ws_upgrade_ctx(ctx: Ctx&, port: linear http::ResponsePort, w: u8[>..]&,
                  allowed_origin: const u8[:] = "") -> bool {
    if ctx.is_h2 {
        send_bytes(ctx, port, w, 426, "text/plain", "upgrade requires HTTP/1.1");
        return false;
    }
    let key = req_header(ctx, "sec-websocket-key");
    let ver = req_header(ctx, "sec-websocket-version");
    let up = req_header(ctx, "upgrade");
    let cn = req_header(ctx, "connection");
    let orig = req_header(ctx, "origin");
    let host = req_header(ctx, "host");
    if !ws_origin_matches(orig, allowed_origin, host) {
        send_bytes(ctx, port, w, 403, "text/plain", "forbidden websocket origin");
        return false;
    }
    if ctx_method(ctx) != "GET" || key.len != 24 || ver != "13" || !contains_token_ci(up, "websocket") ||
       !contains_token_ci(cn, "upgrade") || !valid_ws_key_b64(key) {
        send_bytes(ctx, port, w, 400, "text/plain", "invalid websocket upgrade");
        return false;
    }
    http::abort_response(port);
    note_status(ctx, 101);
    ws_append_accept_101(key, w);
    ctx.upgrade_mode = CONN_WS;
    ctx.keep_alive = true;
    return true;
}

// Strict RFC 9110 unsigned ASCII digit parser (rejects `+`, `-`, spaces, and empty strings).
pure fn parse_ascii_uint(s: const u8[:]) -> u64, bool {
    if s.len == 0 || s.len > 20 { return 0, false; }
    for b in s { if b < '0' || b > '9' { return 0, false; } }
    return parse_uint(s);
}

// Stage 53B (WireLab M6): RFC 9110 `Range: bytes=start-end` / `bytes=start-` / `bytes=-suffix` strict unsigned parser!
// Rejects signed `+`/`-` prefixes via `parse_ascii_uint`; case-insensitive `bytes=`. Returns `(start, end_inclusive, ok)`.
pure fn parse_http_range(hdr: const u8[:], total_len: i64) -> i64, i64, bool {
    if total_len <= 0 || hdr.len < 7 || !eq_ignore_ascii_case(hdr[0..6], "bytes=") { return 0, -1, false; }
    let spec = hdr[6..];
    if find_byte(spec, ',') >= 0 { return 0, -1, false; } // single-range strict
    let dash = find_byte(spec, '-');
    if dash < 0 { return 0, -1, false; }
    let lo_s = spec[0..dash];
    let hi_s = spec[dash + 1..];
    if lo_s.len == 0 {
        if hi_s.len == 0 { return 0, -1, false; }
        let sufu, ok_s = parse_ascii_uint(hi_s);
        if !ok_s || sufu == 0 { return 0, -1, false; }
        let suf: i64 = if sufu > (total_len as! u64) { total_len } else { sufu as! i64 };
        let st = if suf >= total_len { 0 } else { total_len - suf };
        return st, total_len - 1, true;
    }
    let stu, ok_lo = parse_ascii_uint(lo_s);
    if !ok_lo || stu >= (total_len as! u64) { return 0, -1, false; }
    let st = stu as! i64;
    if hi_s.len == 0 { return st, total_len - 1, true; }
    let enu, ok_hi = parse_ascii_uint(hi_s);
    if !ok_hi || enu < stu { return 0, -1, false; }
    let en: i64 = if enu >= (total_len as! u64) { total_len - 1 } else { enu as! i64 };
    return st, en, true;
}

// RFC 9110 §14.2: Ignore `Range` (return 200 OK instead of 416) on non-GET/HEAD, unknown unit, or multi-range.
pure fn range_should_ignore(meth: const u8[:], hdr: const u8[:]) -> bool {
    if meth != "GET" && meth != "HEAD" { return true; }
    if hdr.len < 6 || !eq_ignore_ascii_case(hdr[0..6], "bytes=") { return true; }
    return find_byte(hdr[6..], ',') >= 0;
}

// Stage 53A/53B (`CP-207b` + WireLab M4/M6): H1+H2 `ETag` `304` (no Content-Length) + `206`/`416` + `HEAD` responder!
fn send_range_or_etag(ctx: Ctx&, port: linear http::ResponsePort, w: u8[>..]&,
                      ctype: const u8[:], etag: const u8[:], data: const u8[:]) {
    let safe_ctype: const u8[:] = if find_byte(ctype, '\r') < 0 && find_byte(ctype, '\n') < 0 { ctype } else { "application/octet-stream" };
    let safe_etag: const u8[:] = if find_byte(etag, '\r') < 0 && find_byte(etag, '\n') < 0 { etag } else { "" };
    let inm = req_header(ctx, "if-none-match");
    if safe_etag.len > 0 && inm.len > 0 && inm == safe_etag {
        note_status(ctx, 304);
        if ctx.is_h2 {
            http::abort_response(port);
            ctx.h2_hblk.clear();
            http::hpack_encode_response(ctx.h2_hblk, 304, "", -1);
            http::hpack_encode_int(ctx.h2_hblk, 34, 4, 0); // static idx 34 = etag
            http::hpack_encode_str(ctx.h2_hblk, safe_etag);
            http::h2_write_frame(w, http::H2_HEADERS, http::H2_FLAG_END_HEADERS | http::H2_FLAG_END_STREAM, ctx.h2_sid, ctx.h2_hblk);
            ctx.h2_has_body = false;
            return;
        }
        http::abort_response(port);
        format(w, "HTTP/1.1 304 Not Modified\r\nETag: ", safe_etag, "\r\nConnection: ",
               if ctx.keep_alive { "keep-alive" } else { "close" }, "\r\n\r\n");
        return;
    }
    let rng = req_header(ctx, "range");
    if rng.len > 0 && !range_should_ignore(ctx_method(ctx), rng) {
        let st, en, ok_r = parse_http_range(rng, data.len);
        http::abort_response(port);
        if !ok_r {
            note_status(ctx, 416);
            if ctx.is_h2 {
                ctx.h2_hblk.clear();
                http::hpack_encode_response(ctx.h2_hblk, 416, "", 0);
                http::hpack_encode_int(ctx.h2_hblk, 30, 4, 0); // static idx 30 = content-range
                ctx.scratch.clear();
                format(ctx.scratch, "bytes */", data.len);
                http::hpack_encode_str(ctx.h2_hblk, ctx.scratch[..]);
                http::h2_write_frame(w, http::H2_HEADERS, http::H2_FLAG_END_HEADERS | http::H2_FLAG_END_STREAM, ctx.h2_sid, ctx.h2_hblk);
                ctx.h2_has_body = false;
                return;
            }
            format(w, "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */", data.len,
                   "\r\nContent-Length: 0\r\nConnection: ",
                   if ctx.keep_alive { "keep-alive" } else { "close" }, "\r\n\r\n");
            return;
        }
        let slice = data[st..en + 1];
        note_status(ctx, 206);
        if ctx.is_h2 {
            ctx.h2_hblk.clear();
            http::hpack_encode_response(ctx.h2_hblk, 206, safe_ctype, slice.len);
            http::hpack_encode_int(ctx.h2_hblk, 18, 4, 0); // static idx 18 = accept-ranges
            http::hpack_encode_str(ctx.h2_hblk, "bytes");
            http::hpack_encode_int(ctx.h2_hblk, 30, 4, 0); // static idx 30 = content-range
            ctx.scratch.clear();
            format(ctx.scratch, "bytes ", st, "-", en, "/", data.len);
            http::hpack_encode_str(ctx.h2_hblk, ctx.scratch[..]);
            if safe_etag.len > 0 {
                http::hpack_encode_int(ctx.h2_hblk, 34, 4, 0);
                http::hpack_encode_str(ctx.h2_hblk, safe_etag);
            }
            let fl: u8 = if ctx.is_head { http::H2_FLAG_END_HEADERS | http::H2_FLAG_END_STREAM } else { http::H2_FLAG_END_HEADERS };
            http::h2_write_frame(w, http::H2_HEADERS, fl, ctx.h2_sid, ctx.h2_hblk);
            if ctx.is_head {
                ctx.h2_has_body = false;
            } else if ctx.h2_flow_on {
                ctx.h2_body.clear();
                ctx.h2_body.append(slice);
                ctx.h2_has_body = true;
            } else {
                h2_write_data_frames(w, ctx.h2_sid, slice);
            }
            return;
        }
        format(w, "HTTP/1.1 206 Partial Content\r\nContent-Type: ", safe_ctype,
               "\r\nAccept-Ranges: bytes\r\nContent-Range: bytes ", st, "-", en, "/", data.len);
        if safe_etag.len > 0 { format(w, "\r\nETag: ", safe_etag); }
        format(w, "\r\nContent-Length: ", slice.len, "\r\nConnection: ",
               if ctx.keep_alive { "keep-alive" } else { "close" }, "\r\n\r\n");
        if !ctx.is_head { w.append(slice); }
        return;
    }
    if safe_etag.len > 0 {
        http::abort_response(port);
        note_status(ctx, 200);
        if ctx.is_h2 {
            ctx.h2_hblk.clear();
            http::hpack_encode_response(ctx.h2_hblk, 200, safe_ctype, data.len);
            http::hpack_encode_int(ctx.h2_hblk, 18, 4, 0); // static idx 18 = accept-ranges
            http::hpack_encode_str(ctx.h2_hblk, "bytes");
            http::hpack_encode_int(ctx.h2_hblk, 34, 4, 0); // static idx 34 = etag
            http::hpack_encode_str(ctx.h2_hblk, safe_etag);
            let fl: u8 = if ctx.is_head || data.len == 0 { http::H2_FLAG_END_HEADERS | http::H2_FLAG_END_STREAM } else { http::H2_FLAG_END_HEADERS };
            http::h2_write_frame(w, http::H2_HEADERS, fl, ctx.h2_sid, ctx.h2_hblk);
            if ctx.is_head || data.len == 0 {
                ctx.h2_has_body = false;
            } else if ctx.h2_flow_on {
                ctx.h2_body.clear();
                ctx.h2_body.append(data);
                ctx.h2_has_body = true;
            } else {
                h2_write_data_frames(w, ctx.h2_sid, data);
            }
            return;
        }
        format(w, "HTTP/1.1 200 OK\r\nContent-Type: ", safe_ctype, "\r\nAccept-Ranges: bytes\r\nETag: ", safe_etag,
               "\r\nContent-Length: ", data.len, "\r\nConnection: ",
               if ctx.keep_alive { "keep-alive" } else { "close" }, "\r\n\r\n");
        if !ctx.is_head { w.append(data); }
        return;
    }
    send_bytes(ctx, port, w, 200, safe_ctype, data);
}

// Stage 53A (`CP-207b`): Streaming multipart `/blobs/uploads` accumulator lifting the 256 KiB `TxBuf` cap!
struct BlobUploadSession {
    upload_id:  u64     = 0,
    max_bytes:  i64     = 67108864, // 64 MiB default cap
    next_part:  i32     = 0,
    committed:  bool    = false,
    digest:     u8[32]  = [0; 32],
    data:       u8[>..] = [],
}

fn blob_upload_begin(upload_id: u64, max_bytes: i64 = 67108864) -> BlobUploadSession {
    return BlobUploadSession { upload_id: upload_id, max_bytes: max(1, max_bytes) };
}

fn blob_upload_part(sess: BlobUploadSession&, part_no: i32, chunk: const u8[:]) -> bool {
    if sess.committed || part_no != sess.next_part { return false; }
    if chunk.len > sess.max_bytes - sess.data.len { return false; }
    if chunk.len > 0 { sess.data.append(chunk); }
    sess.next_part += 1;
    return true;
}

fn blob_upload_commit(sess: BlobUploadSession&, etag_out: u8[>..]&) -> bool {
    etag_out.clear();
    if sess.committed { return false; }
    sess.digest = blake3::hash(sess.data[..]);
    sess.committed = true;
    var hx: u8[>..] = [];
    blake3::to_hex(sess.digest, hx);
    format(etag_out, "\"", hx[0..16], "\"");
    return true;
}

// Single-pass zero-copy dragrace Datastar SSE response (HTTP/1.1 chunked + HTTP/2 DATA).
fn send_datastar(ctx: Ctx&, port: linear http::ResponsePort, w: u8[>..]&, next_count: i64) {
    note_status(ctx, 200);
    if ctx.is_h2 {
        http::abort_response(port);
        ctx.h2_hblk.clear();
        http::hpack_encode_response(ctx.h2_hblk, 200, "text/event-stream", -1);
        http::h2_write_frame(w, http::H2_HEADERS, http::H2_FLAG_END_HEADERS, ctx.h2_sid, ctx.h2_hblk);
        ctx.h2_body.clear();
        sse::datastar_write_dragrace_stream(ctx.h2_body, next_count, false);
        if ctx.h2_flow_on {
            ctx.h2_has_body = true;
        } else {
            h2_write_data_frames(w, ctx.h2_sid, ctx.h2_body[..]);
        }
        return;
    }
    let sp = http::start_sse_response(port, w);
    sse::datastar_write_dragrace_stream(w, next_count, true);
    http::finish_stream(sp, w);
}

// Submits a non-blocking SQLite WAL group-commit write with `eventfd` worker wakeup.
fn submit_write3(ctx: Ctx&, port: linear http::ResponsePort, w: u8[>..]&,
                 sql: const u8[:], p1: const u8[:], p2: const u8[:], p3: const u8[:]) -> bool {
    if ctx.writer_tid < 0 || ctx.pending_wr.count >= MAX_PENDING_WR {
        http::abort_response(port);
        send_503_retry_after(ctx, w, 1, "busy");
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
            fd:            ctx.conn_fd, sidx: ctx.conn_sidx, gen: ctx.conn_gen,
            keep_alive:    ctx.keep_alive, is_h2: ctx.is_h2, h2_sid: ctx.h2_sid,
            shed_tracked:  ctx.shed_tracked, shed_admit_ns: ctx.shed_admit_ns,
        });
        if ctx.dbr_on { ilp::dbr_publish_permille(ctx.dbr_rope, max(pending_wr_pressure_permille(ctx), ctx.dbr_ext_permille)); }
        http::abort_response(port);
        ctx.paused = true;
        return true;
    }
    if ctx.dbr_on { ilp::dbr_publish_permille(ctx.dbr_rope, 1000); }
    http::abort_response(port);
    send_503_retry_after(ctx, w, 1, "busy");
    return false;
}

// Reports downstream write-queue Drum buffer penetration in permille (`0..1000`) for `ilp::DbrRope`.
pure fn pending_wr_pressure_permille(ctx: const Ctx&) -> i64 {
    return ilp::dbr_stage_permille(ctx.pending_wr.count, MAX_PENDING_WR);
}

// Updates worker `ilp::DbrRope` with downstream write-queue, WAL, S3 lag, TX, and custom pressures.
// Retains max external pressure across write/ack churn so Red/Yellow WAL/S3 signals are never clobbered!
fn dbr_update_pressure(ctx: Ctx&, wal_permille: i64 = 0, s3_lag: bool = false,
                       tx_permille: i64 = 0, extra_permille: i64 = 0) {
    let s3_p: i64 = if s3_lag { 1000 } else { 0 };
    ctx.dbr_ext_permille = clamp(max(max(wal_permille, s3_p), max(tx_permille, extra_permille)), 0, 1000);
    ilp::dbr_publish_max5(
        ctx.dbr_rope,
        pending_wr_pressure_permille(ctx),
        wal_permille,
        s3_p,
        tx_permille,
        extra_permille);
}

// Inner handler dispatch after DBR admission (shared by `dispatch_with_shedder` and `dispatch_with_shedder_dbr`).
fn dispatch_after_dbr<F>(ctx: Ctx&, shedder: ilp::LoadShedder&, path: const u8[:]) {
    if !ilp::shedder_try_admit(shedder, path) {
        send_503_retry_after(ctx, ctx.wbuf, 1, "overloaded");
        return;
    }
    let tracked = !ilp::shedder_is_exempt(path);
    if ctx.in_batch_timing {
        ctx.shed_tracked = tracked;
        ctx.shed_admit_ns = ctx.batch_t0_ns;
        F(ctx);
        if tracked && !ctx.paused {
            if shedder.in_flight > 0 { shedder.in_flight -= 1; }
            if ctx.shed_fast_fail { ctx.batch_fail += 1; } else { ctx.batch_ok += 1; }
        }
        return;
    }
    let t0: i64 = if tracked { clock_ns() } else { 0 };
    ctx.shed_tracked = tracked;
    ctx.shed_admit_ns = t0;
    F(ctx);
    if tracked && !ctx.paused {
        let t1 = clock_ns();
        ilp::shedder_finish_status(shedder, t1 - t0, t1, ctx.shed_fast_fail);
    }
}

// CP-204 (`V1`): Returns `(max_slots, rx_bufs, rx_buf_size)` for compact-RSS (`64x4K`, L2-fit) vs default profile.
pure fn compact_ring_dims(compact: bool, is_win: bool) -> i64, i64, i64 {
    if compact && !is_win { return 256, 64, 4096; }
    return 1024, if is_win { 1024 } else { 512 }, 8192;
}

// Stage 53B (`53B-TLS1`): 95/5 Potato-Box auto-scaled ring slots (lifts 1024/4096 caps up to 65536 via `--max-conns`).
pure fn auto_ring_slots(max_conns_cli: i64, env_max_conns: i64, compact: bool, is_win: bool) -> i64 {
    if max_conns_cli > 0 { return clamp(max_conns_cli, 16, 65536); }
    if env_max_conns > 0 { return clamp(env_max_conns, 16, 65536); }
    if compact && !is_win { return 256; }
    return if is_win { 1024 } else { 4096 };
}

// Shared handler dispatch with optional CoDel+Gradient2 + `ilp::DbrRope` load shedding (`shed_on = false` -> 0 overhead).
// When `ctx.paused == true` (async DB write), completion is deferred to the `WriteAck` drain path!
fn dispatch_with_shedder<F>(ctx: Ctx&, shed_on: bool, shedder: ilp::LoadShedder&, path: const u8[:]) {
    ctx.shed_tracked = false;
    ctx.shed_fast_fail = false;
    ctx.shed_admit_ns = 0;
    ctx.last_status = 0;
    if !shed_on {
        F(ctx);
        if !ctx.paused && ctx.last_status > 0 { record_metrics_status(ctx.w_metrics, ctx.last_status as i64); }
        return;
    }
    if ctx.dbr_on {
        ctx.dbr_seq += 1;
        if !ilp::dbr_admit(ctx.dbr_rope, path, ctx.dbr_priority_hi, ctx.dbr_seq) {
            send_503_retry_after(ctx, ctx.wbuf, 1, "overloaded");
            record_metrics_status(ctx.w_metrics, 503);
            return;
        }
    }
    dispatch_after_dbr(ctx, shedder, path) { c => F(c); };
    if !ctx.paused && ctx.last_status > 0 { record_metrics_status(ctx.w_metrics, ctx.last_status as i64); }
}

// Variant accepting an explicit cross-thread shared `ilp::DbrRope` alongside `LoadShedder` (single DBR check!).
fn dispatch_with_shedder_dbr<F>(ctx: Ctx&, shed_on: bool, shedder: ilp::LoadShedder&,
                                rope: const ilp::DbrRope&, path: const u8[:],
                                priority_hi: bool = false) {
    ctx.shed_tracked = false;
    ctx.shed_fast_fail = false;
    ctx.shed_admit_ns = 0;
    ctx.last_status = 0;
    if !shed_on {
        F(ctx);
        if !ctx.paused && ctx.last_status > 0 { record_metrics_status(ctx.w_metrics, ctx.last_status as i64); }
        return;
    }
    ctx.dbr_seq += 1;
    if !ilp::dbr_admit(rope, path, priority_hi, ctx.dbr_seq) {
        send_503_retry_after(ctx, ctx.wbuf, 1, "overloaded");
        record_metrics_status(ctx.w_metrics, 503);
        return;
    }
    dispatch_after_dbr(ctx, shedder, path) { c => F(c); };
    if !ctx.paused && ctx.last_status > 0 { record_metrics_status(ctx.w_metrics, ctx.last_status as i64); }
}

// `53C-WEB-BATTERIES`: Socket-free in-process HTTP/1.1 test injector exercising the real H1 parser,
// context setup, `HEAD`, `Accept-Encoding`, `Authorization`, and per-worker metrics accounting!
fn inject_h1_ctx<F>(ctx: Ctx&, raw_req: const u8[:], out_resp: u8[>..]&,
                    enable_gz: bool = false, max_body_bytes: i64 = 1048576) -> i64 {
    out_resp.clear();
    ctx.rbuf.clear();
    if raw_req.len > 0 { ctx.rbuf.append(raw_req); }
    ctx.wbuf.clear();
    ctx.rx_view_ptr = 0;
    ctx.rx_view_len = 0;
    ctx.enable_gz = enable_gz;
    var req = http::Req { .. };
    var off: i64 = 0;
    while off < ctx.rbuf.len {
        let consumed = http::parse_request(ctx.rbuf[off..], req);
        if consumed == 0 {
            if req.content_len > max_body_bytes {
                append_h1_err_cold(ctx.wbuf, http::PARSE_ERR_TOO_LARGE_BODY);
                record_metrics_status(ctx.w_metrics, 413);
                out_resp.append(ctx.wbuf[..]);
                return http::PARSE_ERR_TOO_LARGE_BODY;
            }
            break;
        }
        if consumed < 0 {
            append_h1_err_cold(ctx.wbuf, consumed);
            record_metrics_status(ctx.w_metrics, if consumed == http::PARSE_ERR_TOO_LARGE_BODY { 413 } else { 400 });
            out_resp.append(ctx.wbuf[..]);
            return consumed;
        }
        if req.content_len > max_body_bytes {
            append_h1_err_cold(ctx.wbuf, http::PARSE_ERR_TOO_LARGE_BODY);
            record_metrics_status(ctx.w_metrics, 413);
            out_resp.append(ctx.wbuf[..]);
            return http::PARSE_ERR_TOO_LARGE_BODY;
        }
        ctx.is_h2 = false;
        ctx.h2_from_buf = false;
        ctx.h2_sid = 0;
        ctx.keep_alive = if ctx.draining { false } else { req.keep_alive };
        ctx.gfork_lsn = 0;
        ctx.no_compress = false;
        ctx.accept_enc = if enable_gz { http::req_accept_encoding(ctx.rbuf[off..off + consumed], req) } else { http::ENC_NONE };
        if (req.kh_mask & ((1 as u32) << (http::KH_AUTHORIZATION as! u32))) != 0 {
            ctx.auth_off = off + (req.kh_off[http::KH_AUTHORIZATION] as i64);
            ctx.auth_len = req.kh_len[http::KH_AUTHORIZATION] as i64;
        } else {
            ctx.auth_off = 0;
            ctx.auth_len = 0;
        }
        ctx.conn_fd = 0;
        ctx.conn_sidx = 0;
        ctx.conn_gen = 1;
        ctx.close_after = false;
        ctx.paused = false;
        ctx.upgrade_mode = CONN_HTTP;
        ctx.ws_opcode = 0;
        ctx.last_status = 0;
        ctx.m_off = off + req.method_off; ctx.m_len = req.method_len;
        ctx.p_off = off + req.path_off;   ctx.p_len = req.path_len;
        ctx.q_off = off + req.query_off;  ctx.q_len = req.query_len;
        ctx.b_off = off + req.body_off;   ctx.b_len = req.body_len;
        if unlikely(req.chunked) {
            ctx.h1_chunked_body = true;
            ctx.h1_body_buf.clear();
            ctx.h1_body_buf.append(req.decoded_body[..]);
        } else {
            ctx.h1_chunked_body = false;
        }
        ctx.is_head = (req.method_len == 4 && ctx.rbuf[ctx.m_off..ctx.m_off + 4] == "HEAD");
        F(ctx);
        if !ctx.paused && ctx.last_status > 0 { record_metrics_status(ctx.w_metrics, ctx.last_status as i64); }
        off += consumed;
        if ctx.close_after || !ctx.keep_alive || ctx.paused || ctx.upgrade_mode != CONN_HTTP { break; }
    }
    if ctx.wbuf.len > 0 { out_resp.append(ctx.wbuf[..]); }
    return off;
}

fn inject_h1<F>(raw_req: const u8[:], out_resp: u8[>..]&,
                enable_gz: bool = false, max_body_bytes: i64 = 1048576) -> i64 {
    var ctx = Ctx { .. };
    return inject_h1_ctx(ctx, raw_req, out_resp, enable_gz, max_body_bytes) { c => F(c); };
}

// ---- `53C-TEST-STORY-WEB-AUTH`: Socket-Free HTTP/1.1 & HTTP/2 `TestClient` + Race-Free Live Server Handles ----

const READY_PORT_NONE: i64 = -2;

struct LiveServerReady {
    port:       i64 = 0,
    wake_ring:  i64 = 0,
    worker_tid: i64 = -1,
}

struct LiveServerStop {
    code: i64 = 1,
}

fn wait_live_server_ready(timeout_ms: i64 = 5000) -> LiveServerReady, bool {
    return mget<LiveServerReady>(timeout_ms);
}

fn stop_live_server(srv: LiveServerReady) {
    if srv.worker_tid >= 0 { mput(srv.worker_tid, LiveServerStop { code: 1 }); }
    if srv.wake_ring > 0 { io_ring::wake(srv.wake_ring); }
}

pure fn is_h1_tchar_name(nm: const u8[:]) -> bool {
    if nm.len == 0 { return false; }
    for b in nm {
        let ok = (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') ||
                 b == '-' || b == '_' || b == '.' || b == '!' || b == '#' || b == '$' ||
                 b == '%' || b == '&' || b == '\'' || b == '*' || b == '+' || b == '^' ||
                 b == '`' || b == '|' || b == '~';
        if !ok { return false; }
    }
    return true;
}

fn h2_stage_from_h2req(ctx: Ctx&, body: const u8[:]) {
    ctx.h2_from_buf = true;
    ctx.h2_in_method.clear(); ctx.h2_in_method.append(http::h2_req_method(ctx.h2_req));
    ctx.h2_in_path.clear(); ctx.h2_in_path.append(http::h2_req_path(ctx.h2_req));
    ctx.h2_in_query.clear(); ctx.h2_in_query.append(http::h2_req_query(ctx.h2_req));
    ctx.h2_in_auth.clear(); ctx.h2_in_auth.append(http::h2_req_auth(ctx.h2_req));
    ctx.h2_in_traceparent.clear(); ctx.h2_in_traceparent.append(http::h2_req_traceparent(ctx.h2_req));
    ctx.h2_in_gfork_lsn.clear(); ctx.h2_in_gfork_lsn.append(http::h2_req_gfork_lsn(ctx.h2_req));
    ctx.h2_in_last_event_id.clear(); ctx.h2_in_last_event_id.append(http::h2_req_last_event_id(ctx.h2_req));
    ctx.h2_in_cookie.clear(); ctx.h2_in_cookie.append(http::h2_req_cookie(ctx.h2_req));
    ctx.h2_in_origin.clear(); ctx.h2_in_origin.append(http::h2_req_origin(ctx.h2_req));
    ctx.h2_in_sec_fetch_site.clear(); ctx.h2_in_sec_fetch_site.append(http::h2_req_sec_fetch_site(ctx.h2_req));
    ctx.h2_in_host.clear(); ctx.h2_in_host.append(http::h2_req_host(ctx.h2_req));
    ctx.h2_in_if_none_match.clear(); ctx.h2_in_if_none_match.append(http::h2_req_if_none_match(ctx.h2_req));
    ctx.h2_in_range.clear(); ctx.h2_in_range.append(http::h2_req_range(ctx.h2_req));
    ctx.h2_in_body.clear(); ctx.h2_in_body.append(body);
}

// Socket-free HTTP/2 request injector: encodes real HPACK HEADERS (RFC 7541 §6.2.2 literal without indexing)
// + stages optional `body` into `ctx.h2_in_body`, decodes via `http::hpack_decode_req`, invokes `F(ctx)`,
// and strictly parses all emitted H2 HEADERS + DATA response frames.
fn inject_h2_ctx<F>(ctx: Ctx&, method: const u8[:], path: const u8[:], body: const u8[:],
                    extra_headers: const u8[:], out_status: i64&, out_body: u8[>..]&,
                    out_hdr_buf: u8[>..]&, out_n_off: i64[>..]&, out_n_len: i64[>..]&,
                    out_v_off: i64[>..]&, out_v_len: i64[>..]&, sid: u32 = 1,
                    authority: const u8[:] = "", enable_gz: bool = false) -> bool {
    out_status = 0;
    out_body.clear();
    out_hdr_buf.clear();
    out_n_off.clear(); out_n_len.clear();
    out_v_off.clear(); out_v_len.clear();

    var hblk: u8[>..] = [];
    http::hpack_encode_request(hblk, method, path);
    if authority.len > 0 {
        if !http::valid_http_field_val(authority) { return false; }
        http::hpack_encode_int(hblk, 1, 4, 0); // RFC 7541 static index 1 = `:authority` (before regular headers!)
        http::hpack_encode_str(hblk, authority);
    }
    // Encode any `\r\n` or `\n`-delimited `Name: Value` headers strictly as RFC 7541 §6.2.2 literal fields.
    if extra_headers.len > 0 {
        var lo_nm: u8[>..] = [];
        var hdr_ok = true;
        each_split(extra_headers, '\n') { ln_r =>
            if hdr_ok {
                var ln = ln_r;
                if ln.len > 0 && ln[ln.len - 1] == '\r' { ln = ln[..ln.len - 1]; }
                if ln.len > 0 {
                    let col = find_byte(ln, ':');
                    if col <= 0 {
                        hdr_ok = false;
                    } else {
                        let nm = trim(ln[..col]);
                        let val = trim(ln[col + 1..]);
                        if !is_h1_tchar_name(nm) || !http::valid_http_field_val(val) {
                            hdr_ok = false;
                        } else {
                            lo_nm.clear();
                            for ch in nm { lo_nm.push(if ch >= 'A' && ch <= 'Z' { ch + 32 } else { ch }); }
                            hblk.push(0x00); // RFC 7541 §6.2.2 Literal Header Field without Indexing - New Name
                            http::hpack_encode_str(hblk, lo_nm[..]);
                            http::hpack_encode_str(hblk, val);
                        }
                    }
                }
            }
        };
        if !hdr_ok { return false; }
    }

    var wire: u8[>..] = [];
    let hdr_flags: u8 = if body.len == 0 { http::H2_FLAG_END_HEADERS | http::H2_FLAG_END_STREAM }
                        else { http::H2_FLAG_END_HEADERS };
    http::h2_write_frame(wire, http::H2_HEADERS, hdr_flags, sid, hblk[..]);
    var fh = http::H2FrameHeader {};
    let n_hdr = http::h2_read_frame(wire[..], 0, fh);
    if n_hdr != wire.len || fh.ftype != http::H2_HEADERS { return false; }

    var htbl = http::HpackTable { .. };
    ctx.h2_req = http::H2Req { .. };
    if !http::hpack_decode_req(htbl, wire[9..9 + fh.length], ctx.h2_req) { return false; }

    ctx.wbuf.clear();
    ctx.rx_view_ptr = 0; ctx.rx_view_len = 0;
    ctx.auth_off = 0; ctx.auth_len = 0;
    ctx.quit_req = false;
    ctx.enable_gz = enable_gz;
    ctx.no_compress = false;
    ctx.accept_enc = if enable_gz { ctx.h2_req.accept_enc } else { http::ENC_NONE };
    ctx.is_h2 = true;
    ctx.h2_flow_on = false;
    ctx.h2_fast_win = -1;
    ctx.h2_sid = sid;
    ctx.h2_has_body = false;
    ctx.h2_no_end_stream = false;
    if body.len > 0 { h2_stage_from_h2req(ctx, body); } else { ctx.h2_from_buf = false; }
    ctx.keep_alive = true;
    ctx.gfork_lsn = 0;
    ctx.conn_fd = 0;
    ctx.conn_sidx = 0;
    ctx.conn_gen = 1;
    ctx.close_after = false;
    ctx.paused = false;
    ctx.upgrade_mode = CONN_HTTP;
    ctx.last_status = 0;
    ctx.is_head = (method == "HEAD");
    F(ctx);
    if !ctx.paused && ctx.last_status > 0 { record_metrics_status(ctx.w_metrics, ctx.last_status as i64); }

    // Strictly parse all emitted H2 HEADERS + DATA frames from `ctx.wbuf` (fail closed on truncated/malformed frames).
    var rtbl = http::HpackTable { .. };
    var pos: i64 = 0;
    var rfh = http::H2FrameHeader {};
    var got_hdr = false;
    while pos < ctx.wbuf.len {
        let got = http::h2_read_frame(ctx.wbuf[..], pos, rfh);
        if got <= 0 { return false; }
        let pay = ctx.wbuf[pos + 9..pos + 9 + rfh.length];
        if rfh.ftype == http::H2_HEADERS && rfh.stream_id == sid {
            got_hdr = true;
            let h_start = out_n_off.len;
            if !http::hpack_decode_block(rtbl, pay, out_hdr_buf, out_n_off, out_n_len, out_v_off, out_v_len) {
                return false;
            }
            for hi in h_start..out_n_off.len {
                let nm = out_hdr_buf[out_n_off[hi]..out_n_off[hi] + out_n_len[hi]];
                if nm == ":status" {
                    let sv = out_hdr_buf[out_v_off[hi]..out_v_off[hi] + out_v_len[hi]];
                    let st_i, ok_s = parse_int(sv);
                    if ok_s { out_status = st_i; }
                }
            }
        } else if rfh.ftype == http::H2_DATA && rfh.stream_id == sid {
            out_body.append(pay);
        }
        pos += got;
    }
    return got_hdr && out_status > 0;
}

root struct TestClient {
    host:           u8[>..] = [],
    cookie:         u8[>..] = [],
    bearer:         u8[>..] = [],
    dpop:           u8[>..] = [],
    origin:         u8[>..] = [],
    sec_fetch_site: u8[>..] = [],
    gfork_lsn:      u64     = 0,
    last_ctx_lsn:   u64     = 0,
    enable_gz:      bool    = false,
    use_h2:         bool    = false,
    next_h2_sid:    u32     = 1,
    auto_cookies:   bool    = true,
}

root struct TestRes {
    status:    i64      = 0,
    raw:       u8[>..]  = [],
    body:      u8[>..]  = [],
    hdr_buf:   u8[>..]  = [],
    n_off:     i64[>..] = [],
    n_len:     i64[>..] = [],
    v_off:     i64[>..] = [],
    v_len:     i64[>..] = [],
    is_h2:     bool     = false,
    gfork_lsn: u64      = 0,
    ok:        bool     = false,
}

fn test_client_init(c: TestClient&, host: const u8[:] = "test.local", use_h2: bool = false) {
    c.host.clear(); c.host.append(host);
    c.cookie.clear(); c.bearer.clear(); c.dpop.clear();
    c.origin.clear(); c.sec_fetch_site.clear();
    c.gfork_lsn = 0; c.last_ctx_lsn = 0;
    c.enable_gz = false; c.use_h2 = use_h2;
    c.next_h2_sid = 1; c.auto_cookies = true;
}

fn test_client_set_bearer(c: TestClient&, tok: const u8[:]) {
    c.bearer.clear(); c.bearer.append(tok);
}

fn test_client_set_dpop(c: TestClient&, proof: const u8[:]) {
    c.dpop.clear(); c.dpop.append(proof);
}

fn test_client_set_cookie(c: TestClient&, cookie_val: const u8[:]) {
    c.cookie.clear(); c.cookie.append(cookie_val);
}

fn test_client_set_lsn(c: TestClient&, lsn: u64) {
    c.gfork_lsn = lsn;
}

fn test_client_same_origin(c: TestClient&, orig: const u8[:] = "") {
    c.origin.clear();
    if orig.len > 0 { c.origin.append(orig); }
    else { format(c.origin, "https://", if c.host.len > 0 { c.host[..] } else { "test.local" }); }
    c.sec_fetch_site.clear();
    c.sec_fetch_site.append("same-origin");
}

fn test_res_header(res: const TestRes&, name: const u8[:]) -> const u8[:], bool {
    for i in 0..res.n_off.len {
        let nm = res.hdr_buf[res.n_off[i]..res.n_off[i] + res.n_len[i]];
        if eq_ignore_ascii_case(nm, name) {
            return res.hdr_buf[res.v_off[i]..res.v_off[i] + res.v_len[i]], true;
        }
    }
    return "", false;
}

fn test_res_json<T>(res: const TestRes&, out: T&) -> bool {
    let ok, _ = json::decode<T>(res.body[..], out);
    return ok;
}

// Upserts or clears one `Set-Cookie` header in `c.cookie` (`name=val; name2=val2`).
// Deletes `name` when value is empty or `Max-Age <= 0` (matching RFC 6265 / BFF logout semantics!).
fn test_client_apply_set_cookie(c: TestClient&, sc: const u8[:]) {
    let semi = find_byte(sc, ';');
    let head = trim(if semi >= 0 { sc[..semi] } else { sc });
    let eq = find_byte(head, '=');
    if eq <= 0 { return; }
    let nm = trim(head[..eq]);
    let val = trim(head[eq + 1..]);
    if nm.len == 0 { return; }
    var should_del = (val.len == 0);
    if !should_del && semi >= 0 {
        each_split(sc[semi + 1..], ';') { attr_r =>
            let attr = trim(attr_r);
            let ae = find_byte(attr, '=');
            if ae > 0 && eq_ignore_ascii_case(trim(attr[..ae]), "max-age") {
                let ma, ok_m = parse_int(trim(attr[ae + 1..]));
                if ok_m && ma <= 0 { should_del = true; }
            }
        };
    }
    var rebuilt: u8[>..] = [];
    if c.cookie.len > 0 {
        each_split(c.cookie[..], ';') { part_r =>
            let part = trim(part_r);
            let pe = find_byte(part, '=');
            if pe > 0 && trim(part[..pe]) != nm {
                if rebuilt.len > 0 { rebuilt.append("; "); }
                rebuilt.append(part);
            }
        };
    }
    if !should_del {
        if rebuilt.len > 0 { rebuilt.append("; "); }
        rebuilt.append(nm);
        rebuilt.push('=');
        rebuilt.append(val);
    }
    c.cookie.clear();
    c.cookie.append(rebuilt[..]);
}

// Parses an H1 response for `test_call`, supporting standard `Content-Length`, `HEAD` (0 wire body bytes),
// and `Transfer-Encoding: chunked` (including open live SSE streams without trailing `0\r\n\r\n`).
fn parse_h1_test_response(raw: const u8[:], is_head: bool, res: TestRes&) -> bool {
    if !is_head {
        var h1_resp = http::Response {};
        if http::parse_response(raw, h1_resp) > 0 {
            res.status = h1_resp.status;
            res.body.append(http::resp_body(raw, h1_resp));
            res.hdr_buf.append(raw[0..h1_resp.body_off]);
            for h in h1_resp.headers {
                res.n_off.push(h.name_off); res.n_len.push(h.name_len);
                res.v_off.push(h.val_off);  res.v_len.push(h.val_len);
            }
            return true;
        }
    }
    let hdr_end = find_bytes(raw, "\r\n\r\n");
    if hdr_end < 12 || !starts_with(raw, "HTTP/1.") { return false; }
    let sp = find_byte(raw[..hdr_end], ' ');
    if sp < 0 || sp + 4 > hdr_end { return false; }
    let st_i, ok_s = parse_int(raw[sp + 1..sp + 4]);
    if !ok_s || st_i < 100 || st_i > 599 { return false; }
    res.status = st_i;
    res.hdr_buf.append(raw[0..hdr_end + 4]);
    var is_chunked = false;
    let first_nl = find_bytes(raw[..hdr_end], "\r\n");
    if first_nl >= 0 {
        var p = first_nl + 2;
        while p < hdr_end {
            let nl_rel = find_bytes(raw[p..hdr_end], "\r\n");
            let e = if nl_rel >= 0 { p + nl_rel } else { hdr_end };
            let col = find_byte(raw[p..e], ':');
            if col > 0 {
                let n_off = p;
                let n_len = col;
                var vs = p + col + 1;
                while vs < e && (raw[vs] == ' ' || raw[vs] == '\t') { vs += 1; }
                var ve = e;
                while ve > vs && (raw[ve - 1] == ' ' || raw[ve - 1] == '\t') { ve -= 1; }
                res.n_off.push(n_off); res.n_len.push(n_len);
                res.v_off.push(vs);    res.v_len.push(ve - vs);
                if eq_ignore_ascii_case(raw[n_off..n_off + n_len], "transfer-encoding") &&
                   eq_ignore_ascii_case(raw[vs..ve], "chunked") {
                    is_chunked = true;
                }
            }
            p = e + 2;
        }
    }
    if is_head { return true; }
    if !is_chunked { return false; }
    // Decode RFC 9112 chunked frames (tolerates open live SSE stream without trailing `0\r\n\r\n`).
    var cp = hdr_end + 4;
    while cp < raw.len {
        let crlf = find_bytes(raw[cp..], "\r\n");
        if crlf < 0 { return false; }
        let sz_line = raw[cp..cp + crlf];
        let semi = find_byte(sz_line, ';');
        let hex_s = trim(if semi >= 0 { sz_line[..semi] } else { sz_line });
        if hex_s.len == 0 { return false; }
        var csz: i64 = 0;
        for ch in hex_s {
            var d: i64 = -1;
            if ch >= '0' && ch <= '9' { d = ch - '0'; }
            else if ch >= 'a' && ch <= 'f' { d = 10 + (ch - 'a'); }
            else if ch >= 'A' && ch <= 'F' { d = 10 + (ch - 'A'); }
            else { return false; }
            if csz > 0x0FFFFFFF { return false; }
            csz = csz * 16 + d;
        }
        cp = cp + crlf + 2;
        if csz == 0 { break; }
        if cp + csz + 2 > raw.len || raw[cp + csz] != '\r' || raw[cp + csz + 1] != '\n' { return false; }
        res.body.append(raw[cp..cp + csz]);
        cp = cp + csz + 2;
    }
    return true;
}

fn test_call<F>(c: TestClient&, method: const u8[:], path: const u8[:], res: TestRes&,
                body: const u8[:] = "", content_type: const u8[:] = "",
                extra_headers: const u8[:] = "") -> bool {
    res.status = 0; res.raw.clear(); res.body.clear();
    res.hdr_buf.clear(); res.n_off.clear(); res.n_len.clear();
    res.v_off.clear(); res.v_len.clear();
    res.is_h2 = c.use_h2; res.gfork_lsn = 0; res.ok = false;
    let host_s: const u8[:] = if c.host.len > 0 { c.host[..] } else { "test.local" };
    // Fail closed on empty/CTL/space `path` or CR/LF/CTL in any header value (blocks H1 assert/smuggling & guarantees H1/H2 parity).
    if path.len == 0 { return false; }
    for pb in path { if pb <= 0x20 || pb >= 0x7F { return false; } }
    if !is_h1_tchar_name(method) || !http::valid_http_field_val(host_s) ||
       !http::valid_http_field_val(c.cookie[..]) || !http::valid_http_field_val(c.bearer[..]) ||
       !http::valid_http_field_val(c.dpop[..]) || !http::valid_http_field_val(c.origin[..]) ||
       !http::valid_http_field_val(c.sec_fetch_site[..]) || !http::valid_http_field_val(content_type) {
        return false;
    }
    var hdrs: u8[>..] = [];
    if c.cookie.len > 0 { format(hdrs, "Cookie: ", c.cookie[..], "\r\n"); }
    if c.bearer.len > 0 {
        if c.dpop.len > 0 { format(hdrs, "Authorization: DPoP ", c.bearer[..], "\r\nDPoP: ", c.dpop[..], "\r\n"); }
        else { format(hdrs, "Authorization: Bearer ", c.bearer[..], "\r\n"); }
    } else if c.dpop.len > 0 {
        format(hdrs, "DPoP: ", c.dpop[..], "\r\n");
    }
    if c.gfork_lsn > 0 { format(hdrs, "X-Gfork-LSN: ", c.gfork_lsn, "\r\n"); }
    if c.origin.len > 0 { format(hdrs, "Origin: ", c.origin[..], "\r\n"); }
    if c.sec_fetch_site.len > 0 { format(hdrs, "Sec-Fetch-Site: ", c.sec_fetch_site[..], "\r\n"); }
    var eff_host: u8[>..] = [];
    eff_host.append(host_s);
    var extra_has_host = false;
    if extra_headers.len > 0 {
        var extra_ok = true;
        each_split(extra_headers, '\n') { ln_r =>
            if extra_ok {
                var ln = ln_r;
                if ln.len > 0 && ln[ln.len - 1] == '\r' { ln = ln[..ln.len - 1]; }
                if ln.len > 0 {
                    let col = find_byte(ln, ':');
                    if col <= 0 {
                        extra_ok = false;
                    } else {
                        let nm = trim(ln[..col]);
                        let val = trim(ln[col + 1..]);
                        if !is_h1_tchar_name(nm) || !http::valid_http_field_val(val) {
                            extra_ok = false;
                        } else if eq_ignore_ascii_case(nm, "host") {
                            if extra_has_host { extra_ok = false; }
                            else { extra_has_host = true; eff_host.clear(); eff_host.append(val); }
                        } else {
                            format(hdrs, nm, ": ", val, "\r\n");
                        }
                    }
                }
            }
        };
        if !extra_ok { return false; }
    }
    var ctx = Ctx { .. };
    if c.use_h2 {
        if content_type.len > 0 { format(hdrs, "content-type: ", content_type, "\r\n"); }
        let sid = c.next_h2_sid;
        c.next_h2_sid += 2;
        res.ok = inject_h2_ctx(ctx, method, path, body, hdrs[..], res.status, res.body,
                               res.hdr_buf, res.n_off, res.n_len, res.v_off, res.v_len,
                               sid, eff_host[..], c.enable_gz) { cx => F(cx); };
        if ctx.wbuf.len > 0 { res.raw.append(ctx.wbuf[..]); }
    } else {
        var wire: u8[>..] = [];
        http::write_request(wire, method, path, eff_host[..], body, content_type, hdrs[..], true);
        let n_in = inject_h1_ctx(ctx, wire[..], res.raw, c.enable_gz) { cx => F(cx); };
        if n_in > 0 && res.raw.len > 0 {
            res.ok = parse_h1_test_response(res.raw[..], method == "HEAD", res);
        }
    }
    c.last_ctx_lsn = ctx.gfork_lsn;
    if res.ok {
        if c.auto_cookies {
            for hi in 0..res.n_off.len {
                let hnm = res.hdr_buf[res.n_off[hi]..res.n_off[hi] + res.n_len[hi]];
                if eq_ignore_ascii_case(hnm, "set-cookie") {
                    test_client_apply_set_cookie(c, res.hdr_buf[res.v_off[hi]..res.v_off[hi] + res.v_len[hi]]);
                }
            }
        }
        let lsn_v, has_lsn = test_res_header(res, "X-Gfork-LSN");
        if has_lsn {
            let lv, ok_l = parse_ascii_uint(trim(lsn_v));
            if ok_l && lv > 0 {
                res.gfork_lsn = lv;
                if res.gfork_lsn > c.gfork_lsn { c.gfork_lsn = res.gfork_lsn; }
            }
        }
    }
    return res.ok;
}

// Scenario-aware overload: dispatches via `test_call` AND auto-narrates `client -> api` trace edge!
fn test_call_ctx<F>(sc: spec::ScenarioCtx&, c: TestClient&, method: const u8[:], path: const u8[:],
                    res: TestRes&, body: const u8[:] = "", content_type: const u8[:] = "",
                    extra_headers: const u8[:] = "") -> bool {
    let ok = test_call(c, method, path, res, body, content_type, extra_headers) { cx => F(cx); };
    var lbl: u8[>..] = [];
    format(lbl, method, " ", path, " -> ", res.status, if c.use_h2 { " (h2)" } else { "" });
    spec::scenario_when(sc, "client", "api", lbl[..]);
    return ok;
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
        let b = ctx_h1_buf(c);
        if c.auth_len > 0 && c.auth_off >= 0 && c.auth_off <= b.len && c.auth_len <= b.len - c.auth_off {
            return b[c.auth_off..c.auth_off + c.auth_len];
        }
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
fn peer_spiffe_uri(c: const Ctx&) -> const u8[:] = c.peer_spiffe[..];
fn peer_cert_sha256(c: const Ctx&) -> const u8[:], bool {
    if !c.has_peer_sha { return c.peer_sha256[..0], false; }
    return c.peer_sha256[..], true;
}
fn set_gfork_lsn(c: Ctx&, lsn: u64) { c.gfork_lsn = lsn; }
fn disable_compress(c: Ctx&) { c.no_compress = true; }
pure fn accept_encoding(c: const Ctx&) -> u8 = c.accept_enc;
pure fn is_draining(c: const Ctx&) -> bool = c.draining;

fn datastar_count(c: Ctx&) -> i64, bool {
    return sse::datastar_parse_count(ctx_query(c), c.scratch);
}

fn signals<T>(c: Ctx&, out: T&, param_name: const u8[:] = "", strict: bool = true) -> bool {
    return sse::signals<T>(ctx_method(c), ctx_query(c), ctx_body(c), out, c.scratch, param_name, strict);
}

// `53C-HYDRO-SECRET-HARDEN`: Master-key-encrypted rotatable password hashing (retires legacy unencrypted `crypto::password_hash`).
fn pwhash_create(c: Ctx&, kr: const secret::KeyRing&, pw: const u8[:], rounds: i64 = 100000) -> const u8[:], bool {
    c.scratch.clear();
    let ok = secret::pwhash_create(kr, pw, c.scratch, rounds);
    return c.scratch[..], ok;
}

fn pwhash_verify(kr: const secret::KeyRing&, pw: const u8[:], stored: const u8[:]) -> u32, bool {
    return secret::pwhash_verify(kr, pw, stored);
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
    note_status(ctx, status);
    let st = sqlite::prepare(ctx.rdb_handle, sql);
    defer if st != 0 { sqlite::stmt_reset(st); }
    if ctx.is_h2 || ctx.is_head || status == 204 || status == 304 || (ctx.enable_gz && !ctx.no_compress && ctx.accept_enc != http::ENC_NONE) || ctx.gfork_lsn > 0 {
        ctx.h2_body.clear();
        {
            var q = Query { st: st, buf: ctx.scratch };
            F(ctx.h2_body, q);
        }
        send_staged_h2_body(ctx, port, w, status, ctype);
        return;
    }
    let bp = http::begin_response(port, w, status, ctype, ctx.keep_alive);
    {
        var q = Query { st: st, buf: ctx.scratch };
        F(w, q);
    }
    http::end_response(bp, w);
}

// Stage 53B (Seam #2): Handler-facing causal RYW read over worker-local `GforkReadReplica` with automatic park-resume!
// Returns `(found, immediate_fresh)`: when `!immediate_fresh && ctx.paused`, response is parked for `EV_WAKE`.
fn gfork_read_ryw(ctx: Ctx&, rep: GforkReadReplica&, table_id: u8, key: const u8[:],
                  min_lsn: u64, out: u8[>..]&) -> bool, bool {
    let found, fresh, parked = gfork_try_read_or_park(
        rep, ctx.parked_ryw, ctx.conn_sidx, ctx.conn_gen,
        ctx.keep_alive, ctx.is_h2, ctx.h2_sid, table_id, key, min_lsn, out);
    if fresh {
        ctx.gfork_lsn = rep.applied_lsn;
        return found, true;
    }
    if parked { ctx.paused = true; }
    return false, false;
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
// Zero-alloc stack-formatted decimal integer text response (ntex `int_body` insight).
trusted fn text_int(r: linear Ctx&, status: i64, val: i64) {
    var dig: u8[24] = [0; 24];
    var p: i64 = 24;
    let neg = val < 0;
    var u: u64 = if neg { 0 - (val as! u64) } else { val as! u64 };
    if u == 0 {
        p -= 1;
        dig[p] = '0';
    } else {
        while u > 0 && p > 1 {
            p -= 1;
            dig[p] = ('0' + ((u % 10) as! u8));
            u /= 10;
        }
    }
    if neg {
        p -= 1;
        dig[p] = '-';
    }
    let port = http::open_response(r.conn_fd);
    send_bytes(r, port, r.wbuf, status, "text/plain", dig[p..24]);
}
// Non-blocking delayed reply backed by per-worker 2-tier `TimerWheel` (16 ms coarse / 1 ms fine).
trusted fn delay_reply(r: linear Ctx&, delay_ms: i64, status: i64, ctype: const u8[:], body: const u8[:]) {
    if delay_ms <= 0 {
        let port = http::open_response(r.conn_fd);
        send_bytes(r, port, r.wbuf, status, ctype, body);
        return;
    }
    r.delay_ms = delay_ms;
    r.delay_status = status;
    r.delay_ctype.clear();
    r.delay_ctype.append(ctype);
    r.delay_body.clear();
    r.delay_body.append(body);
    r.paused = true;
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
trusted fn sse<F>(r: linear Ctx&) {
    let port = http::open_response(r.conn_fd);
    send_sse(r, port, r.wbuf) { out => F(out); };
}
trusted fn db_write(r: linear Ctx&, sql: const u8[:], p1: const u8[:], p2: const u8[:], p3: const u8[:]) {
    let port = http::open_response(r.conn_fd);
    let _ = submit_write3(r, port, r.wbuf, sql, p1, p2, p3);
}
trusted fn arrow_ipc(r: linear Ctx&, arrow_bytes: const u8[:]) {
    let port = http::open_response(r.conn_fd);
    send_arrow_ipc_bytes(r, port, r.wbuf, arrow_bytes);
}
trusted fn connect_json_ok(r: linear Ctx&, json_body: const u8[:]) {
    let port = http::open_response(r.conn_fd);
    send_bytes(r, port, r.wbuf, 200, "application/json", json_body);
}
trusted fn connect_json_err(r: linear Ctx&, code: const u8[:], msg: const u8[:]) {
    let port = http::open_response(r.conn_fd);
    var b: u8[>..] = [];
    b.append("{\"code\":");
    json::format_string(b, code);
    b.append(",\"message\":");
    json::format_string(b, msg);
    b.push('}');
    send_bytes(r, port, r.wbuf, 400, "application/json", b[..]);
}

struct ServerCfg {
    port:              i64  = 8080,
    workers:           i64  = 1,
    db_engine:         i64  = 0, // 0 = sqlite, 1 = gfork, 2 = shadow
    max_conns:         i64  = 0, // 0 = 95/5 auto-scale; >0 = explicit `--max-conns` up to 65536
    allow_quit:        bool = false,
    use_db:            bool = false,
    enable_gz:         bool = false,
    pin_workers:       bool = false, // Opt-in 5% bare-metal cpuset-safe thread pinning (`--pin-workers`)
    reuseport_cpu_cbpf: bool = false, // Opt-in 5% Linux SO_ATTACH_REUSEPORT_CBPF CPU->worker routing (`--reuseport-cbpf`)
    host:              u8[] = "127.0.0.1",
    db_path:           u8[] = "",
    tls_cert:          u8[] = "",
    tls_key:           u8[] = "",
    tls_ca:            u8[] = "",
}

// Stage 53B (`53B-TLS1` + `53B-SEC-CLUSTER`): Cross-platform TLS 1.3 server context
// (`tls_crypto` + optional mTLS `ca_path` + ALPN h2/http1.1 + kTLS keylog).
fn tls_ctx_from_files(cert_path: const u8[:], key_path: const u8[:], ca_path: const u8[:] = "") -> i64 {
    return tls_crypto::reloader_build_ctx(cert_path, key_path, ca_path, true) as! i64;
}

fn tls_ctx_free(ctx: i64) {
    if ctx != 0 { tls_crypto::raw_ctx_free(ctx as! u64); }
}

type TlsCertReloader = tls_crypto::TlsCertReloader;
fn tls_reloader_init(r: TlsCertReloader&, cert_path: const u8[:], key_path: const u8[:],
                     ca_path: const u8[:] = "", enable_alpn_ktls: bool = true) -> bool {
    return tls_crypto::tls_reloader_init(r, cert_path, key_path, ca_path, enable_alpn_ktls);
}
fn tls_reloader_poll(r: TlsCertReloader&, force: bool = false) -> bool {
    return tls_crypto::tls_reloader_poll(r, force);
}
fn tls_reloader_close(r: TlsCertReloader&) {
    tls_crypto::tls_reloader_close(r);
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
    var max_conns: i64 = 0;
    var allow_quit = def_allow_quit;
    var enable_gz = false;
    var pin_workers = env_i64_or("GOOSE_PIN_WORKERS", 0, 0, 1) != 0;
    var reuseport_cpu_cbpf = env_i64_or("GOOSE_REUSEPORT_CBPF", 0, 0, 1) != 0;
    var host: u8[>..] = [];
    host.append("127.0.0.1");
    var db_path:  u8[>..] = [];
    var tls_cert: u8[>..] = [];
    var tls_key:  u8[>..] = [];
    var tls_ca:   u8[>..] = [];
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
    ev.clear();
    if env("ROUX_TLS_CA", ev) && ev.len > 0 { tls_ca.clear(); tls_ca.append(ev[..]); }
    ev.clear();
    if env("ROUX_MAX_CONNS", ev) {
        let mv, mok = parse_int(ev[..]);
        if mok && mv > 0 { max_conns = mv; }
    }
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
        if av[i] == "--tls-ca" && i + 1 < av.len {
            tls_ca.clear(); tls_ca.append(av[i + 1]);
            i += 2; continue;
        }
        if av[i] == "--max-conns" && i + 1 < av.len {
            let m, ok = parse_int(av[i + 1]);
            if ok && m > 0 { max_conns = m; }
            i += 2; continue;
        }
        if av[i].len >= 12 && av[i][..12] == "--max-conns=" {
            let m, ok = parse_int(av[i][12..]);
            if ok && m > 0 { max_conns = m; }
            i += 1; continue;
        }
        if av[i] == "--allow-quit" { allow_quit = true; i += 1; continue; }
        if av[i] == "--gzip" { enable_gz = true; i += 1; continue; }
        if av[i] == "--pin-workers" { pin_workers = true; i += 1; continue; }
        if av[i] == "--reuseport-cbpf" { reuseport_cpu_cbpf = true; i += 1; continue; }
        i += 1;
    }
    if db_engine == DB_SHADOW && workers > 1 {
        eprint("note: --db-engine=shadow requires single-worker state consistency (forcing --workers 1)");
        workers = 1;
    }
    return ServerCfg {
        port: port, workers: workers, db_engine: db_engine, max_conns: max_conns, allow_quit: allow_quit, use_db: use_db, enable_gz: enable_gz,
        pin_workers: pin_workers, reuseport_cpu_cbpf: reuseport_cpu_cbpf,
        host: host[..], db_path: db_path[..], tls_cert: tls_cert[..], tls_key: tls_key[..], tls_ca: tls_ca[..],
    };
}

// `const`-specialized completion-based proactor worker (`stdlib/io_ring.goose`):
//   - Linux: registered direct files + `ACCEPT_DIRECT` + `PBUF_RING` + linked `SEND->RECV` / `SEND->CLOSE`
//   - Windows: multi-worker IOCP (`AcceptEx` round-robin + `WSARecv`/`WSASend` + `GetQueuedCompletionStatusEx`)
//   - Compile-time `const GZ: bool` removes gzip branches from plain HTTP hot loops; 0 TLS branches.
// Stage 53A/53B (`CP-199`/`S4a`/`53B-TLS1`): Cold helpers factored OUT of `serve_worker_proactor`
// so the hot HTTP/1.1 `EV_RECV` loop stays `<16 KiB` L1i-resident!
// 1/64 chunked 1 Hz timeout sweep (62.3x lower pause on 65k slots; full pass in <= 1s).
#cold
fn sweep_idle_conns_chunk_cold(slots: ConnSlot[>..]&, h2_pool: bitmap_pool<H2ConnState>&,
                               slot_ws_asm_idx: const i32[:],
                               now_sec: u32, slowloris_sec: u32, idle_sec: u32,
                               cursor: i64&, out_close: i64[>..]&) {
    out_close.clear();
    let n = slots.len;
    if n <= 0 { cursor = 0; return; }
    if cursor < 0 || cursor >= n { cursor = 0; }
    let chunk = max(64, (n + 63) / 64);
    let end = min(n, cursor + chunk);
    for si in cursor..end {
        if slots[si].fd < 0 { continue; }
        let hi = slots[si].h2_idx as i64;
        let h2_st: u32 = if hi >= 0 { h2_pool.items[hi].flow.stalled_sec } else { 0 };
        let ws_frag = si < slot_ws_asm_idx.len && slot_ws_asm_idx[si] >= 0;
        if should_evict_conn(slots[si], h2_st, now_sec, slowloris_sec, idle_sec, ws_frag) {
            out_close.push(si);
        }
    }
    cursor = if end >= n { 0 } else { end };
}

#cold
fn tls_wrap_send_cold(th: u64, plain: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if th == 0 { return false; }
    var off: i64 = 0;
    while off < plain.len {
        let wn = tls_crypto::raw_write_app(th, plain[off..]);
        if wn <= 0 { return false; }
        off += wn;
        if tls_crypto::raw_drain_net(th, out) < 0 { return false; }
    }
    if plain.len == 0 && tls_crypto::raw_drain_net(th, out) < 0 { return false; }
    return true;
}

// Unified wire send: 0-overhead direct `io_ring` on plain HTTP AND Handshake-Dropped kTLS (`tls_ssl == 0`);
// automatic memory-BIO encryption fallback ONLY when `tls_ssl != 0` (Win/macOS/no-kTLS/ChaCha20).
// `after`: 0 = SEND, 1 = SEND_RECV, 2 = SEND_CLOSE.
inline fn wire_submit_send(ring: i64, sidx: i64, g: i64, tls_ssl: i64, data: const u8[:],
                           after: i32, tls_tx: u8[>..]&) -> bool {
    if likely(tls_ssl == 0) {
        if after == 1 { return io_ring::submit_send_recv(ring, sidx, g, data); }
        if after == 2 { return io_ring::submit_send_close(ring, sidx, g, data); }
        return io_ring::submit_send(ring, sidx, g, data);
    }
    if data.len > 0 {
        if !tls_wrap_send_cold(tls_ssl as! u64, data, tls_tx) {
            if after == 2 { io_ring::submit_close(ring, sidx, g); }
            return false;
        }
        if after == 1 { return io_ring::submit_send_recv(ring, sidx, g, tls_tx[..]); }
        if after == 2 { return io_ring::submit_send_close(ring, sidx, g, tls_tx[..]); }
        return io_ring::submit_send(ring, sidx, g, tls_tx[..]);
    }
    if after == 1 { return io_ring::submit_recv(ring, sidx, g); }
    if after == 2 { return io_ring::submit_send_close(ring, sidx, g, ""); }
    return true;
}

// Attempts Handshake-Dropped kTLS offload (`keylog` + `crypto::tls13_derive_ktls_keys` + `io_ring::enable_ktls_ex`
// + `raw_conn_free` cutting userspace TLS RAM 71.8x: `25.14 -> 0.35 KiB/ep`!).
// Returns `1` (kTLS attached & `SSL*` freed!), `0` (unsupported/no-`tls.ko`, stay on memory-BIO), `-1` (partial attach fail-closed).
#cold
fn tls_try_offload_ktls_cold(ring: i64, sidx: i64, g: i64, th: u64, rx_app_recs: u64,
                             slots: ConnSlot[>..]&, ktls_pool: bitmap_pool<KtlsRekeySlot>&) -> i32 {
    var cli_sec: u8[>..] = [];
    var srv_sec: u8[>..] = [];
    defer { secure_zero(cli_sec[..]); secure_zero(srv_sec[..]); }
    let klen = tls_crypto::raw_conn_ktls_secrets(th, cli_sec, srv_sec);
    if klen != 16 && klen != 32 { return 0; }
    var tx_key: u8[>..] = [];
    var rx_key: u8[>..] = [];
    var tx_salt: u8[4] = [0; 4];
    var tx_iv: u8[8] = [0; 8];
    var rx_salt: u8[4] = [0; 4];
    var rx_iv: u8[8] = [0; 8];
    defer {
        secure_zero(tx_key[..]); secure_zero(rx_key[..]);
        secure_zero(tx_salt[..]); secure_zero(tx_iv[..]);
        secure_zero(rx_salt[..]); secure_zero(rx_iv[..]);
    }
    if !crypto::tls13_derive_ktls_keys(srv_sec[..], tx_key, tx_salt, tx_iv) { return 0; }
    if !crypto::tls13_derive_ktls_keys(cli_sec[..], rx_key, rx_salt, rx_iv) { return 0; }
    let tx_seq: u8[8] = [0; 8];
    var rx_seq: u8[8] = [0; 8];
    for i in 0..8 { rx_seq[i] = ((rx_app_recs >> (((7 - i) * 8) as! u64)) & 255) as! u8; }
    let rc_tx = io_ring::enable_ktls_ex(ring, sidx, g, true, tx_key[..], tx_iv[..], tx_salt[..], tx_seq[..]);
    if rc_tx != 0 { return 0; } // Unsupported (Win/macOS/no tls.ko): cleanly stay on memory-BIO!
    let rc_rx = io_ring::enable_ktls_ex(ring, sidx, g, false, rx_key[..], rx_iv[..], rx_salt[..], rx_seq[..]);
    if rc_rx != 0 { return -1; } // Partial TX-only attach: fail-closed, caller must close connection!
    // Both TX & RX attached in kernel: save 97B rekey state & drop OpenSSL `SSL*` (`SSL_free`)!
    let ki = bp_alloc(ktls_pool, KtlsRekeySlot { .. });
    ktls_pool.items[ki].sec_len = cli_sec.len as! u8;
    copy_from(ktls_pool.items[ki].rx_sec[0..cli_sec.len], cli_sec[..]);
    copy_from(ktls_pool.items[ki].tx_sec[0..srv_sec.len], srv_sec[..]);
    slots[sidx].ktls_idx = ki as! i32;
    slots[sidx].ktls_on = true;
    tls_crypto::raw_conn_free(th);
    slots[sidx].tls_ssl = 0;
    return 1;
}

// Handles Linux kTLS `-EIO` `TLS_GET_RECORD_TYPE` control records (`KeyUpdate`):
// Linux `>= 6.14`: in-place `setsockopt(SOL_TLS, TLS_RX/TX)` rekey -> returns `true` (connection stays live!).
// Linux `< 6.14` (`-EBUSY`): sends H2 `GOAWAY(NO_ERROR)` (if H2) + TLS `close_notify` -> returns `false` (graceful close!).
#cold
fn tls_handle_ctrl_cold(ring: i64, sidx: i64, g: i64, aux: i64, ev_len: i64,
                        slots: ConnSlot[>..]&, ktls_pool: bitmap_pool<KtlsRekeySlot>&) -> bool {
    if aux != 22 || (ev_len >> 8) != 0x18 { return false; }
    let req_upd = (ev_len & 1) != 0;
    let ki = slots[sidx].ktls_idx as i64;
    var rekey_ok = false;
    if ki >= 0 && ktls_pool.items[ki].sec_len > 0 {
        let slen = ktls_pool.items[ki].sec_len as i64;
        var next_rx: u8[>..] = [];
        var rx_key: u8[>..] = [];
        var rx_salt: u8[4] = [0; 4];
        var rx_iv: u8[8] = [0; 8];
        defer {
            secure_zero(next_rx[..]); secure_zero(rx_key[..]);
            secure_zero(rx_salt[..]); secure_zero(rx_iv[..]);
        }
        let zero_seq: u8[8] = [0; 8];
        if crypto::tls13_update_traffic_secret(ktls_pool.items[ki].rx_sec[0..slen], next_rx) &&
           crypto::tls13_derive_ktls_keys(next_rx[..], rx_key, rx_salt, rx_iv) &&
           io_ring::enable_ktls_ex(ring, sidx, g, false, rx_key[..], rx_iv[..], rx_salt[..], zero_seq[..]) == 0 {
            copy_from(ktls_pool.items[ki].rx_sec[0..slen], next_rx[..]);
            rekey_ok = true;
            if req_upd {
                let ku_reply: u8[5] = [0x18, 0, 0, 1, 0];
                var next_tx: u8[>..] = [];
                var tx_key: u8[>..] = [];
                var tx_salt: u8[4] = [0; 4];
                var tx_iv: u8[8] = [0; 8];
                defer {
                    secure_zero(next_tx[..]); secure_zero(tx_key[..]);
                    secure_zero(tx_salt[..]); secure_zero(tx_iv[..]);
                }
                // Refuse in-place TX rekey if async SEND SQEs are pending (prevents wire/key race!).
                if io_ring::tx_pending(ring, sidx, g) != 0 ||
                   !io_ring::send_tls_ctrl(ring, sidx, g, 22, ku_reply[..]) ||
                   !crypto::tls13_update_traffic_secret(ktls_pool.items[ki].tx_sec[0..slen], next_tx) ||
                   !crypto::tls13_derive_ktls_keys(next_tx[..], tx_key, tx_salt, tx_iv) ||
                   io_ring::enable_ktls_ex(ring, sidx, g, true, tx_key[..], tx_iv[..], tx_salt[..], zero_seq[..]) != 0 {
                    rekey_ok = false;
                } else {
                    copy_from(ktls_pool.items[ki].tx_sec[0..slen], next_tx[..]);
                }
            }
        }
    }
    if rekey_ok {
        return io_ring::submit_recv(ring, sidx, g);
    }
    // Linux < 6.14 (`-EBUSY`) or TX rekey failure: synchronous wire-ordered H2 GOAWAY -> TLS close_notify!
    if slots[sidx].is_h2 {
        let goaway: u8[17] = [0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let _ = io_ring::send_tls_ctrl(ring, sidx, g, 23, goaway[..]);
    }
    let cn: u8[2] = [1, 0];
    let _ = io_ring::send_tls_ctrl(ring, sidx, g, 21, cn[..]);
    return false;
}

// `53B-SEC-CLUSTER`: Extracts verified mTLS peer cert SHA-256 + SPIFFE URI BEFORE kTLS `SSL_free`!
#cold
fn tls_capture_peer_cert_cold(sidx: i64, th: u64, slot_peer_idx: i32[>..]&,
                              peer_pool: bitmap_pool<PeerCertInfo>&) {
    var sha: u8[>..] = [];
    let got_sha = tls_crypto::raw_conn_peer_cert_sha256(th, sha) == 1 && sha.len == 32;
    var spiffe: u8[>..] = [];
    let got_spiffe = tls_crypto::raw_conn_peer_spiffe_uri(th, spiffe) && spiffe.len <= 128;
    if !got_sha && !got_spiffe { return; }
    if sidx >= slot_peer_idx.len { slot_peer_idx.resize(sidx + 1, -1); }
    if slot_peer_idx[sidx] >= 0 {
        bp_free(peer_pool, slot_peer_idx[sidx]);
        slot_peer_idx[sidx] = -1;
    }
    let pi = bp_alloc(peer_pool, PeerCertInfo { .. });
    if got_sha {
        copy_from(peer_pool.items[pi].sha256[..], sha[0..32]);
        peer_pool.items[pi].has_sha256 = true;
    }
    if got_spiffe {
        copy_from(peer_pool.items[pi].spiffe[0..spiffe.len], spiffe[..]);
        peer_pool.items[pi].spiffe_len = spiffe.len as! i32;
    }
    slot_peer_idx[sidx] = pi as! i32;
}

// Drives TLS 1.3 handshake (record-framed for exact `rx_app_recs` accounting + Handshake-Dropped kTLS)
// and steady-state memory-BIO fallback decryption when kTLS is unavailable.
// Returns `1` (TLS ready; process `plain_out` / send `wire_tx_out`), `0` (handshake needs more bytes), `-1` (fatal).
#cold
fn tls_step_rx_cold(ring: i64, sidx: i64, g: i64, in_bytes: const u8[:],
                    slots: ConnSlot[>..]&, rem_pool: bitmap_pool<RemBuf>&,
                    h2_pool: bitmap_pool<H2ConnState>&, ktls_pool: bitmap_pool<KtlsRekeySlot>&,
                    slot_peer_idx: i32[>..]&, peer_pool: bitmap_pool<PeerCertInfo>&,
                    raw_in: u8[>..]&, plain_out: u8[>..]&, wire_tx_out: u8[>..]&) -> i32 {
    wire_tx_out.clear();
    let th = slots[sidx].tls_ssl as! u64;
    if th == 0 { return -1; }
    if !slots[sidx].tls_ready {
        raw_in.clear();
        let ri0 = slots[sidx].rem_idx as i64;
        if ri0 >= 0 {
            let rl = rem_pool.items[ri0].len;
            if rl > 0 { raw_in.append(rem_pool.items[ri0].buf[0..rl]); }
            rem_pool.items[ri0].len = 0;
            bp_free(rem_pool, ri0);
            slots[sidx].rem_idx = -1;
        }
        if in_bytes.len > 0 { raw_in.append(in_bytes); }
        var pos: i64 = 0;
        var hs: i32 = 0;
        while pos + 5 <= raw_in.len {
            let rlen = ((raw_in[pos + 3] as i64) << 8) | raw_in[pos + 4];
            if rlen < 0 || rlen > 18432 { return -1; }
            if pos + 5 + rlen > raw_in.len { break; }
            if tls_crypto::raw_feed_net(th, raw_in[pos..pos + 5 + rlen]) < 0 { return -1; }
            pos += 5 + rlen;
            hs = tls_crypto::raw_handshake(th);
            if tls_crypto::raw_drain_net(th, wire_tx_out) < 0 { return -1; }
            if hs < 0 { return -1; }
            if hs == 1 { break; }
        }
        if hs != 1 {
            let rem = raw_in.len - pos;
            if rem > 0 {
                if rem > 16384 || bp_live(rem_pool) >= MAX_REM_POOL { return -1; }
                let ri = bp_alloc(rem_pool, RemBuf { .. });
                copy_from(rem_pool.items[ri].buf[0..rem], raw_in[pos..]);
                rem_pool.items[ri].len = rem;
                slots[sidx].rem_idx = ri as! i32;
            }
            return 0;
        }
        // Handshake complete! Capture verified mTLS peer cert BEFORE kTLS drops `SSL*`, and check ALPN.
        slots[sidx].tls_ready = true;
        tls_capture_peer_cert_cold(sidx, th, slot_peer_idx, peer_pool);
        var alpn: u8[>..] = [];
        tls_crypto::raw_conn_alpn(th, alpn);
        if alpn[..] == "h2" {
            slots[sidx].is_h2 = true;
            slots[sidx].seen_data = true;
            slots[sidx].h2_idx = bp_alloc(h2_pool, H2ConnState { .. }) as! i32;
        }
        var rx_app_recs: u64 = 0;
        while pos + 5 <= raw_in.len {
            let rt = raw_in[pos];
            let rlen = ((raw_in[pos + 3] as i64) << 8) | raw_in[pos + 4];
            if rlen < 0 || rlen > 18432 { return -1; }
            if pos + 5 + rlen > raw_in.len { break; }
            if tls_crypto::raw_feed_net(th, raw_in[pos..pos + 5 + rlen]) < 0 { return -1; }
            pos += 5 + rlen;
            if rt == 23 { rx_app_recs += 1; }
            loop {
                let rn = tls_crypto::raw_read_app(th, plain_out, 65536);
                if rn > 0 { continue; }
                if rn == -2 { break; }
                return -1; // close_notify (0) or TLS error (-1)
            }
            if tls_crypto::raw_drain_net(th, wire_tx_out) < 0 { return -1; }
        }
        if pos < raw_in.len {
            // Partial pipelined ciphertext record after ClientFinished: feed into OpenSSL rbio & stay on memory-BIO!
            if tls_crypto::raw_feed_net(th, raw_in[pos..]) < 0 { return -1; }
            let _ = io_ring::promote_recv(ring, sidx, g);
            return 1;
        }
        if wire_tx_out.len == 0 && tls_crypto::raw_rbio_pending(th) == 0 {
            let krc = tls_try_offload_ktls_cold(ring, sidx, g, th, rx_app_recs, slots, ktls_pool);
            if krc < 0 { return -1; }
            if krc == 0 { let _ = io_ring::promote_recv(ring, sidx, g); }
        } else {
            let _ = io_ring::promote_recv(ring, sidx, g);
        }
        return 1;
    }
    // Steady-state memory-BIO fallback (Win/macOS/no-kTLS/ChaCha20).
    if in_bytes.len > 0 && tls_crypto::raw_feed_net(th, in_bytes) < 0 { return -1; }
    loop {
        let rn = tls_crypto::raw_read_app(th, plain_out, 65536);
        if rn > 0 { continue; }
        if rn == -2 { break; }
        return -1; // close_notify (0) or fatal TLS error (-1)
    }
    if tls_crypto::raw_drain_net(th, wire_tx_out) < 0 { return -1; }
    return 1;
}

#cold
fn append_h1_err_cold(w: u8[>..]&, err_code: i64) -> i64 {
    let status: i64 = match err_code {
        http::PARSE_ERR_TOO_LARGE_BODY => 413,
        http::PARSE_ERR_TOO_LARGE_HDR  => 431,
        http::PARSE_ERR_NOT_IMPL       => 501,
        http::PARSE_ERR_BAD_VER        => 505,
        _                              => 400,
    };
    format(w, "HTTP/1.1 ", status, " ", http::status_reason(status),
           "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    return status;
}

// Returns `1` (keep open), `0` (caller must `close_conn`), or `-1` (already submitted `send_close`, caller must `release_aux` only!).
// Lazily allocates a 64 KiB `WsAsmSlot` from `ws_asm_pool` ONLY when a fragmented frame arrives (0 B on unfragmented frames!).
#cold
fn handle_ws_proactor_cold<F>(ring: i64, sidx: i64, g: i64, ctx: Ctx&,
                              slots: ConnSlot[>..]&, rem_pool: bitmap_pool<RemBuf>&,
                              ws_asm_pool: bitmap_pool<WsAsmSlot>&, slot_ws_asm_idx: i32[>..]&,
                              now_sec: u32, tls_tx: u8[>..]&) -> i32 {
    ctx.wbuf.clear();
    var pos: i64 = 0;
    var should_close = false;
    while pos < ctx.rbuf.len {
        var op: u8 = 0;
        var used: i64 = 0;
        let has_asm = sidx < slot_ws_asm_idx.len && slot_ws_asm_idx[sidx] >= 0;
        if !has_asm {
            let f_peek, c_peek = ws::parse_frame(ctx.rbuf[pos..]);
            if c_peek <= 0 { used = c_peek; }
            else if !f_peek.fin && (f_peek.opcode == ws::OP_TEXT || f_peek.opcode == ws::OP_BINARY) {
                if bp_live(ws_asm_pool) >= MAX_WS_ASM_POOL { should_close = true; break; }
                if sidx >= slot_ws_asm_idx.len { slot_ws_asm_idx.resize(sidx + 1, -1); }
                let ai = bp_alloc(ws_asm_pool, WsAsmSlot { .. });
                slot_ws_asm_idx[sidx] = ai as! i32;
                used = ws_decode_inbound_assembled(ws_asm_pool.items[ai], ctx.rbuf[pos..], op, ctx.ws_in_payload, ctx.wbuf);
                if ws_asm_pool.items[ai].in_frag {
                    if slots[sidx].phase_start_sec == 0 { slots[sidx].phase_start_sec = now_sec; }
                } else {
                    bp_free(ws_asm_pool, ai);
                    slot_ws_asm_idx[sidx] = -1;
                }
            } else {
                used = ws_decode_inbound(ctx.rbuf[pos..], op, ctx.ws_in_payload, ctx.wbuf);
            }
        } else {
            let ai: i64 = slot_ws_asm_idx[sidx];
            used = ws_decode_inbound_assembled(ws_asm_pool.items[ai], ctx.rbuf[pos..], op, ctx.ws_in_payload, ctx.wbuf);
            if !ws_asm_pool.items[ai].in_frag {
                bp_free(ws_asm_pool, ai);
                slot_ws_asm_idx[sidx] = -1;
                slots[sidx].phase_start_sec = 0;
            }
        }
        if used == 0 { break; }
        if used == -1 { should_close = true; break; }
        if used == -2 { should_close = true; pos = ctx.rbuf.len; break; }
        pos += used;
        slots[sidx].last_rx_sec = now_sec;
        if !(sidx < slot_ws_asm_idx.len && slot_ws_asm_idx[sidx] >= 0) {
            slots[sidx].phase_start_sec = 0;
        }
        if op == ws::OP_TEXT || op == ws::OP_BINARY {
            ctx.ws_opcode = op;
            ctx.is_h2 = false;
            ctx.h2_from_buf = false;
            ctx.rx_view_ptr = 0; ctx.rx_view_len = 0;
            ctx.m_off = 0; ctx.m_len = 0;
            ctx.p_off = 0; ctx.p_len = 0;
            ctx.q_off = 0; ctx.q_len = 0;
            ctx.b_off = 0; ctx.b_len = 0;
            ctx.conn_fd = sidx;
            ctx.conn_sidx = sidx;
            ctx.conn_gen = g;
            ctx.close_after = false;
            F(ctx);
            if ctx.close_after { should_close = true; break; }
        }
    }
    if pos > 0 { slots[sidx].phase_start_sec = 0; }
    if !should_close && pos < ctx.rbuf.len {
        let tail = ctx.rbuf[pos..];
        if tail.len > 16384 {
            should_close = true;
        } else {
            if slots[sidx].rem_idx < 0 {
                if bp_live(rem_pool) >= MAX_REM_POOL {
                    should_close = true;
                } else {
                    slots[sidx].rem_idx = bp_alloc(rem_pool, RemBuf { .. }) as! i32;
                    if slots[sidx].phase_start_sec == 0 { slots[sidx].phase_start_sec = now_sec; }
                }
            }
            if !should_close {
                let ri = slots[sidx].rem_idx as i64;
                let cur = rem_pool.items[ri].len;
                if cur + tail.len > 16384 {
                    should_close = true;
                } else {
                    copy_from(rem_pool.items[ri].buf[cur..cur + tail.len], tail);
                    rem_pool.items[ri].len = cur + tail.len;
                }
            }
        }
    } else if !should_close && pos >= ctx.rbuf.len {
        slots[sidx].phase_start_sec = 0;
    }
    if should_close {
        if ctx.wbuf.len > 0 {
            let _ = wire_submit_send(ring, sidx, g, slots[sidx].tls_ssl, ctx.wbuf[..], 2, tls_tx);
            return -1; // Already submitted send+close; caller releases aux without double-closing!
        }
        return 0;
    }
    if ctx.wbuf.len > 0 {
        if !wire_submit_send(ring, sidx, g, slots[sidx].tls_ssl, ctx.wbuf[..], 1, tls_tx) { return 0; }
    } else {
        if !io_ring::submit_recv(ring, sidx, g) { return 0; }
    }
    return 1;
}

#cold
fn drain_gfork_wake_cold(ring: i64, ctx: Ctx&, gfork_rep: GforkReadReplica&, slots: ConnSlot[>..]&,
                         slot_credits: ilp::CreditWindow[>..]&,
                         h2_pool: bitmap_pool<H2ConnState>&, h2fb_pool: bitmap_pool<H2FlowBuf>&,
                         shedder: ilp::LoadShedder&, now_sec: u32, tls_tx: u8[>..]&,
                         out_close: i64[>..]&, out_release: i64[>..]&, out_resumed: i64[>..]&) {
    out_close.clear();
    out_release.clear();
    out_resumed.clear();
    // 1. Drain cross-worker `SharedPage<u8>` frames: `"GWAL"` feeds `gfork_rep`, `"GSSE"`/WS fans out per-slot!
    #if TARGET_OS != "wasi" {
    for _ in 0..64 {
        let sp, got_p = shared_mpoll<u8>();
        if !got_p {
            shared_release(sp);
            break;
        }
        var pg_len: i64 = 0;
        var magic: u32 = 0;
        var ws_ten: u64 = 0;
        var ws_top: u64 = 0;
        {
            let pg = shared_view(sp);
            pg_len = pg.len;
            if pg_len >= 4 { magic = binary::u32le(pg, 0); }
            if magic == SHARED_WS_SCOPED_MAGIC && pg_len > SHARED_WS_SCOPED_HDR {
                ws_ten = binary::u64le(pg, 4);
                ws_top = binary::u64le(pg, 12);
            }
        }
        if pg_len >= 4 {
            if magic == gfork_core::SHARED_WAL_MAGIC {
                let _, _ = gfork_replica_apply_page(gfork_rep, sp);
                continue;
            }
            if magic == sse::SHARED_SSE_MAGIC {
                var raw_ev: u8[>..] = [];
                var f_ten: u64 = 0;
                var f_top: u64 = 0;
                let ok_ev = sse::shared_read_worker_frame_scoped(sp, raw_ev, f_ten, f_top);
                shared_release(sp);
                if ok_ev && raw_ev.len > 0 {
                    ctx.wbuf.clear();
                    let cp = http::begin_chunk(ctx.wbuf);
                    ctx.wbuf.append(raw_ev[..]);
                    http::end_chunk(cp, ctx.wbuf);
                    for si in 0..slots.len {
                        // Fan out to BOTH HTTP/1.1 chunked AND HTTP/2 `CONN_SSE` sockets (Seam #2),
                        // enforcing per-frame `(f_ten, f_top)` tenant/topic isolation (`53A-SEC-P0` POL-03)!
                        if slots[si].fd < 0 || slots[si].conn_mode != CONN_SSE { continue; }
                        let slot_sc = if si < ctx.push_scopes.len { ctx.push_scopes[si] } else { PushSlotScope {} };
                        if !push_fanout_allowed(slot_sc, f_ten, f_top) { continue; }
                        if f_ten == 0 && f_top == 0 && (slot_sc.tenant_id != 0 || slot_sc.topic_hash != 0) { continue; }
                        if slots[si].is_h2 {
                            let hi = slots[si].h2_idx as i64;
                            if hi < 0 || h2_pool.items[hi].sse_h2_sid == 0 { continue; }
                            let sse_sid = h2_pool.items[hi].sse_h2_sid;
                            if si < slot_credits.len && ilp::credit_acquire(slot_credits[si], 1) {
                                ctx.scratch.clear();
                                if !h2_write_data_flow(h2_pool.items[hi].flow, h2fb_pool, ctx.scratch,
                                                       sse_sid, raw_ev[..], now_sec, false) {
                                    let _ = ilp::credit_release(slot_credits[si], 1);
                                    out_close.push(si);
                                } else if ctx.scratch.len > 0 {
                                    if !wire_submit_send(ring, si, slots[si].gen, slots[si].tls_ssl, ctx.scratch[..], 0, tls_tx) {
                                        let _ = ilp::credit_release(slot_credits[si], 1);
                                        out_close.push(si);
                                    }
                                } else {
                                    let _ = ilp::credit_release(slot_credits[si], 1);
                                }
                            }
                            continue;
                        }
                        if si < slot_credits.len && ilp::credit_acquire(slot_credits[si], 1) {
                            if !wire_submit_send(ring, si, slots[si].gen, slots[si].tls_ssl, ctx.wbuf[..], 0, tls_tx) {
                                let _ = ilp::credit_release(slot_credits[si], 1);
                                out_close.push(si);
                            }
                        }
                    }
                }
                continue;
            }
            if magic == SHARED_WS_SCOPED_MAGIC {
                if pg_len > SHARED_WS_SCOPED_HDR {
                    let pay_len = pg_len - SHARED_WS_SCOPED_HDR;
                    for si in 0..slots.len {
                        if slots[si].fd < 0 || slots[si].conn_mode != CONN_WS { continue; }
                        let slot_sc = if si < ctx.push_scopes.len { ctx.push_scopes[si] } else { PushSlotScope {} };
                        if !push_fanout_allowed(slot_sc, ws_ten, ws_top) { continue; }
                        if si < slot_credits.len && ilp::credit_acquire(slot_credits[si], 1) {
                            let ok_ws = if likely(slots[si].tls_ssl == 0) {
                                io_ring::submit_send_shared(ring, si, slots[si].gen, sp, SHARED_WS_SCOPED_HDR, pay_len)
                            } else {
                                let pv = shared_view(sp);
                                wire_submit_send(ring, si, slots[si].gen, slots[si].tls_ssl,
                                                 pv[SHARED_WS_SCOPED_HDR..SHARED_WS_SCOPED_HDR + pay_len], 0, tls_tx)
                            };
                            if !ok_ws {
                                let _ = ilp::credit_release(slot_credits[si], 1);
                            }
                        }
                    }
                }
                shared_release(sp);
                continue;
            }
            if magic == METRICS_SNAP_MAGIC {
                let pv = shared_view(sp);
                let _ = apply_metrics_snapshot(ctx, pv);
                shared_release(sp);
                continue;
            }
            // Unscoped frozen RFC 6455 WS SharedPage: fail-closed, deliver ONLY to unscoped `CONN_WS` slots!
            for si in 0..slots.len {
                if slots[si].fd < 0 || slots[si].conn_mode != CONN_WS { continue; }
                let slot_sc = if si < ctx.push_scopes.len { ctx.push_scopes[si] } else { PushSlotScope {} };
                if slot_sc.tenant_id != 0 || slot_sc.topic_hash != 0 { continue; }
                if si < slot_credits.len {
                    if likely(slots[si].tls_ssl == 0) {
                        let _ = send_shared_page(ring, si, slots[si].gen, sp, slot_credits[si]);
                    } else if ilp::credit_acquire(slot_credits[si], 1) {
                        let pv = shared_view(sp);
                        if !wire_submit_send(ring, si, slots[si].gen, slots[si].tls_ssl, pv, 0, tls_tx) {
                            let _ = ilp::credit_release(slot_credits[si], 1);
                        }
                    }
                }
            }
        }
        shared_release(sp);
    }
    }

    // 2. Resume any parked async RYW `min_lsn` requests (evicting dead/disconnected slots FIRST!).
    if ctx.parked_ryw.len > 0 {
        var rem_pr: GforkPendingRead[>..] = [];
        for pr in ctx.parked_ryw {
            let cidx = pr.sidx;
            if cidx < 0 || cidx >= slots.len || slots[cidx].fd < 0 || slots[cidx].gen != pr.gen { continue; }
            if gfork_rep.applied_lsn < pr.min_lsn {
                rem_pr.push(pr);
                continue;
            }
            if slots[cidx].in_flight > 0 { slots[cidx].in_flight -= 1; }
            let kl = clamp(pr.k_len as i64, 0, 128);
            ctx.scratch.clear();
            let found, _ = gfork_replica_get_ryw(gfork_rep, pr.table_id, pr.key[0..kl], pr.min_lsn, ctx.scratch);
            ctx.wbuf.clear();
            let st_code: i64 = if found { 200 } else { 404 };
            record_metrics_status(ctx.w_metrics, st_code);
            let body: const u8[:] = if found { ctx.scratch[..] } else { "not found" };
            if pr.is_h2 {
                let hi = slots[cidx].h2_idx as i64;
                if hi >= 0 {
                    h2_write_resp_headers(ctx.wbuf, ctx.h2_hblk, pr.h2_sid, st_code,
                                          "application/octet-stream", body.len, http::ENC_NONE, gfork_rep.applied_lsn);
                    if cidx < slot_credits.len { let _ = ilp::credit_acquire(slot_credits[cidx], 1); }
                    if !h2_write_data_flow(h2_pool.items[hi].flow, h2fb_pool, ctx.wbuf, pr.h2_sid, body, now_sec) ||
                       !wire_submit_send(ring, cidx, pr.gen, slots[cidx].tls_ssl, ctx.wbuf[..], 0, tls_tx) {
                        out_close.push(cidx);
                    } else {
                        out_resumed.push(cidx);
                    }
                } else {
                    h2_reply(ctx.wbuf, ctx.h2_hblk, pr.h2_sid, st_code, "application/octet-stream",
                             body, http::ENC_NONE, gfork_rep.applied_lsn);
                    if cidx < slot_credits.len { let _ = ilp::credit_acquire(slot_credits[cidx], 1); }
                    if !wire_submit_send(ring, cidx, pr.gen, slots[cidx].tls_ssl, ctx.wbuf[..], 0, tls_tx) { out_close.push(cidx); }
                    else { out_resumed.push(cidx); }
                }
            } else {
                format(ctx.wbuf, "HTTP/1.1 ", if found { "200 OK" } else { "404 Not Found" },
                       "\r\nContent-Type: application/octet-stream\r\nX-Gfork-LSN: ", gfork_rep.applied_lsn,
                       "\r\nContent-Length: ", body.len, "\r\nConnection: ",
                       if pr.keep_alive { "keep-alive" } else { "close" }, "\r\n\r\n");
                if body.len > 0 { ctx.wbuf.append(body); }
                if !pr.keep_alive {
                    let _ = wire_submit_send(ring, cidx, pr.gen, slots[cidx].tls_ssl, ctx.wbuf[..], 2, tls_tx);
                    out_release.push(cidx);
                } else {
                    if cidx < slot_credits.len { let _ = ilp::credit_acquire(slot_credits[cidx], 1); }
                    if !wire_submit_send(ring, cidx, pr.gen, slots[cidx].tls_ssl, ctx.wbuf[..], 0, tls_tx) { out_close.push(cidx); }
                    else { out_resumed.push(cidx); }
                }
            }
        }
        ctx.parked_ryw.clear();
        for pr in rem_pr { ctx.parked_ryw.push(pr); }
    }

    // 3. Drain `GforkWriteAck` replies from `DB_GFORK` writer actor!
    if ctx.pending_wr.count > 0 {
        loop {
            let ack, got = mpoll<GforkWriteAck>();
            if !got { break; }
            let pw = ctx.pending_wr.get(ack.tag);
            if pw {
                let cidx = pw.sidx;
                let target_gen = pw.gen;
                let ka = pw.keep_alive;
                let is_h2 = pw.is_h2;
                let h2_sid = pw.h2_sid;
                let s_tr = pw.shed_tracked;
                let s_ns = pw.shed_admit_ns;
                let _ = ctx.pending_wr.remove(ack.tag);
                if ctx.dbr_on { ilp::dbr_publish_permille(ctx.dbr_rope, max(pending_wr_pressure_permille(ctx), ctx.dbr_ext_permille)); }
                if s_tr {
                    let t1 = clock_ns();
                    ilp::shedder_finish(shedder, t1 - s_ns, t1);
                }
                if cidx >= 0 && cidx < slots.len && slots[cidx].fd >= 0 && slots[cidx].gen == target_gen {
                    if slots[cidx].in_flight > 0 { slots[cidx].in_flight -= 1; }
                    ctx.wbuf.clear();
                    let st_code: i64 = if ack.ok { 201 } else { 500 };
                    record_metrics_status(ctx.w_metrics, st_code);
                    ctx.scratch.clear();
                    format(ctx.scratch, "{\"ok\":", if ack.ok { "true" } else { "false" },
                           ",\"id\":", ack.tag, ",\"lsn\":", ack.lsn, "}");
                    if is_h2 {
                        let hi = slots[cidx].h2_idx as i64;
                        if hi >= 0 {
                            h2_write_resp_headers(ctx.wbuf, ctx.h2_hblk, h2_sid, st_code,
                                                  "application/json", ctx.scratch.len, http::ENC_NONE, ack.lsn);
                            if cidx < slot_credits.len { let _ = ilp::credit_acquire(slot_credits[cidx], 1); }
                            if !h2_write_data_flow(h2_pool.items[hi].flow, h2fb_pool, ctx.wbuf, h2_sid, ctx.scratch[..], now_sec) ||
                               !wire_submit_send(ring, cidx, target_gen, slots[cidx].tls_ssl, ctx.wbuf[..], 0, tls_tx) {
                                out_close.push(cidx);
                            } else {
                                out_resumed.push(cidx);
                            }
                        } else {
                            h2_reply(ctx.wbuf, ctx.h2_hblk, h2_sid, st_code, "application/json",
                                     ctx.scratch[..], http::ENC_NONE, ack.lsn);
                            if cidx < slot_credits.len { let _ = ilp::credit_acquire(slot_credits[cidx], 1); }
                            if !wire_submit_send(ring, cidx, target_gen, slots[cidx].tls_ssl, ctx.wbuf[..], 0, tls_tx) { out_close.push(cidx); }
                            else { out_resumed.push(cidx); }
                        }
                    } else {
                        format(ctx.wbuf, "HTTP/1.1 ", if ack.ok { "201 Created" } else { "500 Internal Server Error" },
                               "\r\nContent-Type: application/json\r\nX-Gfork-LSN: ", ack.lsn,
                               "\r\nContent-Length: ", ctx.scratch.len, "\r\nConnection: ",
                               if ka { "keep-alive" } else { "close" }, "\r\n\r\n");
                        ctx.wbuf.append(ctx.scratch[..]);
                        if !ka {
                            let _ = wire_submit_send(ring, cidx, target_gen, slots[cidx].tls_ssl, ctx.wbuf[..], 2, tls_tx);
                            out_release.push(cidx);
                        } else {
                            if cidx < slot_credits.len { let _ = ilp::credit_acquire(slot_credits[cidx], 1); }
                            if !wire_submit_send(ring, cidx, target_gen, slots[cidx].tls_ssl, ctx.wbuf[..], 0, tls_tx) { out_close.push(cidx); }
                            else { out_resumed.push(cidx); }
                        }
                    }
                }
            }
        }
    }
}

// 54A-LINEAR-PARSER: Cold incremental O(N) chunked HTTP/1.1 staging (0 B idle RSS, 0% non-chunked tax).
// Contiguous same-slot tail coalescing prevents 1B/packet descriptor amplification DoS.
root struct ChunkStaging {
    sidx:     i64[>..]                = [],
    st:       http::ChunkedState[>..] = [],
    seg_sidx: i64[>..]                = [],
    seg_off:  i64[>..]                = [],
    seg_len:  i64[>..]                = [],
    seg_live: i64                     = 0,
    seg_data: u8[>..]                 = [],
}

pure fn chunk_staging_find(cs: const ChunkStaging&, sidx: i64) -> i64 {
    for i in 0..cs.sidx.len {
        if cs.sidx[i] == sidx { return i; }
    }
    return -1;
}

fn chunk_staging_compact(cs: ChunkStaging&) {
    if cs.seg_live <= 0 {
        cs.seg_live = 0;
        if cs.seg_data.len > 0 { cs.seg_data = []; }
        return;
    }
    if cs.seg_live >= cs.seg_data.len { return; }
    var fresh_c: u8[>..] = [];
    for i in 0..cs.seg_sidx.len {
        let bo = cs.seg_off[i];
        let bl = cs.seg_len[i];
        cs.seg_off[i] = fresh_c.len;
        if bl > 0 { fresh_c.append(cs.seg_data[bo..bo + bl]); }
    }
    cs.seg_data = copy(fresh_c);
}

fn chunk_staging_drop(cs: ChunkStaging&, sidx: i64) {
    if cs.sidx.len == 0 && cs.seg_sidx.len == 0 { return; }
    var wi: i64 = 0;
    for i in 0..cs.sidx.len {
        if cs.sidx[i] != sidx {
            if wi != i {
                cs.sidx[wi] = cs.sidx[i];
                cs.st[wi] = cs.st[i];
            }
            wi += 1;
        }
    }
    cs.sidx.resize(wi, 0);
    cs.st.resize(wi, http::ChunkedState {});
    var sw: i64 = 0;
    for i in 0..cs.seg_sidx.len {
        if cs.seg_sidx[i] != sidx {
            if sw != i {
                cs.seg_sidx[sw] = cs.seg_sidx[i];
                cs.seg_off[sw] = cs.seg_off[i];
                cs.seg_len[sw] = cs.seg_len[i];
            }
            sw += 1;
        } else {
            cs.seg_live -= cs.seg_len[i];
        }
    }
    cs.seg_sidx.resize(sw, 0);
    cs.seg_off.resize(sw, 0);
    cs.seg_len.resize(sw, 0);
    if cs.seg_sidx.len == 0 {
        cs.seg_live = 0;
        if cs.seg_data.len > 0 { cs.seg_data = []; }
    } else if cs.seg_data.len > 65536 && cs.seg_data.len > cs.seg_live * 2 {
        chunk_staging_compact(cs);
    }
}

fn chunk_staging_append(cs: ChunkStaging&, sidx: i64, bytes: const u8[:], chunk_cap: i64) -> bool {
    if bytes.len == 0 { return true; }
    if cs.seg_live + bytes.len > chunk_cap { return false; }
    if cs.seg_data.len + bytes.len > chunk_cap { chunk_staging_compact(cs); }
    if cs.seg_data.len + bytes.len > chunk_cap { return false; }
    // Coalesce contiguous tail appends for the same `sidx` (0 new descriptors on 1B/packet drips!).
    let nseg = cs.seg_sidx.len;
    if nseg > 0 && cs.seg_sidx[nseg - 1] == sidx &&
       cs.seg_off[nseg - 1] + cs.seg_len[nseg - 1] == cs.seg_data.len {
        cs.seg_data.append(bytes);
        cs.seg_len[nseg - 1] += bytes.len;
        cs.seg_live += bytes.len;
        return true;
    }
    if nseg >= 65536 { return false; }
    let so = cs.seg_data.len;
    cs.seg_data.append(bytes);
    cs.seg_sidx.push(sidx);
    cs.seg_off.push(so);
    cs.seg_len.push(bytes.len);
    cs.seg_live += bytes.len;
    return true;
}

fn chunk_staging_collect(cs: const ChunkStaging&, sidx: i64, out: u8[>..]&) {
    out.clear();
    for i in 0..cs.seg_sidx.len {
        if cs.seg_sidx[i] == sidx {
            let so = cs.seg_off[i];
            let sl = cs.seg_len[i];
            if sl > 0 { out.append(cs.seg_data[so..so + sl]); }
        }
    }
}

#hot
fn serve_worker_proactor<const GZ: bool, F>(wid: i64, reply_tid: i64, host: const u8[:], req_port: i64,
                                            writer_tid: i64, db_path: const u8[:], use_db: bool,
                                            allow_quit: bool, db_engine: i64 = 0,
                                            slowloris_override_sec: i64 = 0,
                                            tls_ctx: i64 = 0, max_conns: i64 = 0,
                                            tls_cert_path: const u8[:] = "",
                                            tls_key_path: const u8[:] = "",
                                            tls_ca_path: const u8[:] = "",
                                            peer_tids: const i64[:] = [],
                                            pin_workers: bool = false,
                                            reuseport_cpu_cbpf: bool = false,
                                            n_workers: i64 = 1,
                                            ready_port_tid: i64 = READY_PORT_NONE) {
    if pin_workers { let _ = pin_thread(wid); }
    var ctx = Ctx {
        wid:      wid, reply_tid: reply_tid, writer_tid: writer_tid, db_engine: db_engine,
        next_seq: 1000 + wid * 1000000, enable_gz: GZ, allow_quit: allow_quit,
        w_metrics: WorkerMetrics { wid: wid, .. }, ..
    };
    if db_path.len > 0 { ctx.db_path.append(db_path); }
    if use_db && db_path.len > 0 && db_engine != DB_GFORK {
        let rdb = sqlite::open_read_cap(db_path);
        ctx.rdb_handle = sqlite::read_handle(rdb);
        ctx.wdb_handle = sqlite::open(db_path);
    }

    // CP-204 (`V1`) & `53B-TLS1`: 95/5 auto-scaled slots (`--max-conns` up to 65536) + L2-fit compact profile.
    let compact_rss = env_i64_or("GOOSE_COMPACT_RSS", 0, 0, 1) != 0;
    let _, def_rx_bufs, def_rx_sz = compact_ring_dims(compact_rss, TARGET_OS == "windows");
    let env_max_c = env_i64_or("GOOSE_MAX_CONNS", 0, 0, 65536);
    let def_slots = auto_ring_slots(max_conns, env_max_c, compact_rss, TARGET_OS == "windows");
    let rx_bufs = env_i64_or("GOOSE_RX_BUFS", def_rx_bufs, 32, 32768);
    let rx_sz = env_i64_or("GOOSE_RX_BUF_SIZE", def_rx_sz, 2048, 65536);
    var tls_reloader = TlsCertReloader {};
    let own_tls_reloader = tls_ctx == 0 && tls_cert_path.len > 0 && tls_key_path.len > 0;
    var active_tls_ctx = tls_ctx;
    if own_tls_reloader {
        assert(tls_reloader_init(tls_reloader, tls_cert_path, tls_key_path, tls_ca_path, true));
        active_tls_ctx = tls_reloader.ctx_h as! i64;
    }
    defer if own_tls_reloader { tls_reloader_close(tls_reloader); }
    let ring = io_ring::ring_new(def_slots, rx_bufs, rx_sz);
    assert(ring > 0);
    if active_tls_ctx != 0 { let _ = io_ring::set_keep_fd(ring, true); }
    let tx_cap = env_i64_or("GOOSE_TX_CAP", 262144, 4096, 67108864);
    let _ = io_ring::set_tx_cap(ring, tx_cap);
    let slowloris_sec = (if slowloris_override_sec > 0 { slowloris_override_sec }
                         else { env_i64_or("GOOSE_SLOWLORIS_SEC", SLOWLORIS_TIMEOUT_SEC as i64, 1, 3600) }) as! u32;
    let idle_sec = env_i64_or("GOOSE_IDLE_SEC", IDLE_TIMEOUT_SEC as i64, 1, 86400) as! u32;
    let max_body_bytes = env_i64_or("GOOSE_MAX_BODY_BYTES", 1048576, 4096, 67108864);
    // Stage 38B 95/5 zero-config default: backpressure ON by default (`1024`; set `GOOSE_MAX_CONCURRENCY=0` to opt out).
    let max_conc = env_i64_or("GOOSE_MAX_CONCURRENCY", 1024, 0, 100000);
    let shed_on = max_conc > 0;
    var shedder = ilp::shedder_new(max(1, max_conc / 16), max(1, max_conc));
    ctx.dbr_on = shed_on;
    ctx.dbr_rope = ilp::dbr_new();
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
    if reuseport_cpu_cbpf && n_workers > 1 && wid == 0 {
        let _ = io_ring::attach_reuseport_cbpf(lfd, n_workers);
    }
    let max_h2_drain = max(16384, min(H2_MAX_DRAIN_BYTES_DEF, tx_cap - 16384));
    let bound_port = io_ring::local_port(ring);
    if unlikely(ready_port_tid >= -1) {
        mput(ready_port_tid, LiveServerReady { port: bound_port, wake_ring: ring, worker_tid: worker_id() });
    }
    if wid == 0 {
        let _ = dev_signal_ready();
        print("READY ", bound_port, " backend=", io_ring::backend_name(ring),
              if active_tls_ctx != 0 { " tls=1.3" } else { "" });
    }

    var slots: ConnSlot[>..] = [];
    let conn_credit_cap = env_i64_or("GOOSE_CONN_CREDIT", 64, 1, 4096);
    var slot_credits: ilp::CreditWindow[>..] = [];
    var slot_tenants: u64[>..] = [];
    var slot_peer_idx: i32[>..] = [];
    var peer_pool = bitmap_pool<PeerCertInfo> {};
    var cold_close: i64[>..] = [];
    var cold_release: i64[>..] = [];
    var cold_resumed: i64[>..] = [];
    var tls_raw: u8[>..] = [];
    var tls_tx: u8[>..] = [];
    var gfork_rep = GforkReadReplica {};
    // Stage 53B (WireLab M3): Cold growable `big_rem` staging for >16 KiB bodies up to `max_body_bytes` (0 B idle RSS!).
    var big_rem_sidx: i64[>..] = [];
    var big_rem_off:  i64[>..] = [];
    var big_rem_len:  i64[>..] = [];
    var big_rem_data: u8[>..]  = [];
    // 54A-LINEAR-PARSER: Cold incremental O(N) chunked HTTP/1.1 staging (0 B idle RSS, 0% non-chunked tax).
    var chunk_stg   = ChunkStaging {};
    var chunk_delta: u8[>..] = [];
    var chunk_stash: u8[>..] = [];
    let chunk_cap = max(16777216, (max_body_bytes + http::MAX_HEADER_BYTES) * 4);
    if db_engine == DB_GFORK && writer_tid >= 0 {
        let _ = mput(writer_tid, GforkWriterSub { worker_tid: reply_tid, wake_ring: ring });
        let _ = mput(writer_tid, GforkWriteReq { op: GFORK_OP_CTRL, .. });
    }
    var rem_pool = bitmap_pool<RemBuf> {};
    var h2_pool = bitmap_pool<H2ConnState> {};
    var hpack_pool = bitmap_pool<http::HpackTable> {};
    var scratch_hpack = http::HpackTable { .. };
    var h2fb_pool = bitmap_pool<H2FlowBuf> {};
    var h2d_pool = bitmap_pool<H2StreamReq> {};
    var ktls_pool = bitmap_pool<KtlsRekeySlot> {};
    var slot_ws_asm_idx: i32[>..] = [];
    var ws_asm_pool = bitmap_pool<WsAsmSlot> {};
    var tw = TimerWheel {};
    var ev_kinds: i64[>..] = [];
    var ev_slots: i64[>..] = [];
    var ev_gens:  i64[>..] = [];
    var ev_aux:   i64[>..] = [];
    var ev_lens:  i64[>..] = [];
    var req = http::Req { .. };
    var running = true;
    var drain_deadline_ns: i64 = 0;
    var drain_grace_until_ns: i64 = 0;
    let boot_ns: i64 = clock_ns();
    timer_wheel_init(tw, boot_ns / 1000000);
    var wait_now_ns: i64 = boot_ns;
    var now_sec: u32 = 1;
    var next_sweep_ns: i64 = boot_ns + 15625000; // 1/64 s (~15.6 ms) chunked sweep interval!
    var next_reload_ns: i64 = boot_ns + 1000000000; // 1 Hz SIGHUP + mtime hot cert reload check
    var next_metrics_ns: i64 = boot_ns + 1000000000; // 1 Hz multi-worker GMET snapshot fanout (0% when <= 1 worker)
    var sweep_cursor: i64 = 0;

    fn bind_ctx_peer_cert(sidx: i64) {
        if unlikely(sidx >= 0 && sidx < slot_peer_idx.len && slot_peer_idx[sidx] >= 0) {
            let pi = slot_peer_idx[sidx] as i64;
            ctx.peer_spiffe.clear();
            let sl = peer_pool.items[pi].spiffe_len as i64;
            if sl > 0 { ctx.peer_spiffe.append(peer_pool.items[pi].spiffe[0..sl]); }
            ctx.has_peer_sha = peer_pool.items[pi].has_sha256;
            if ctx.has_peer_sha { copy_from(ctx.peer_sha256[..], peer_pool.items[pi].sha256[..]); }
        } else if unlikely(ctx.has_peer_sha || ctx.peer_spiffe.len > 0) {
            ctx.peer_spiffe.clear();
            ctx.has_peer_sha = false;
        }
    }

    fn big_rem_compact() {
        var live_b: i64 = 0;
        for bl in big_rem_len { live_b += bl; }
        if live_b == 0 {
            if big_rem_data.len > 0 { big_rem_data = []; }
            return;
        }
        var fresh: u8[>..] = [];
        for i in 0..big_rem_sidx.len {
            let bo = big_rem_off[i];
            let bl = big_rem_len[i];
            big_rem_off[i] = fresh.len;
            if bl > 0 { fresh.append(big_rem_data[bo..bo + bl]); }
        }
        big_rem_data = copy(fresh);
    }

    fn big_rem_drop(sidx: i64) {
        var wi: i64 = 0;
        for i in 0..big_rem_sidx.len {
            if big_rem_sidx[i] != sidx {
                if wi != i {
                    big_rem_sidx[wi] = big_rem_sidx[i];
                    big_rem_off[wi] = big_rem_off[i];
                    big_rem_len[wi] = big_rem_len[i];
                }
                wi += 1;
            }
        }
        big_rem_sidx.resize(wi, 0);
        big_rem_off.resize(wi, 0);
        big_rem_len.resize(wi, 0);
        if big_rem_sidx.len == 0 && big_rem_data.len > 0 {
            big_rem_data = [];
        } else {
            var live_b: i64 = 0;
            for bl in big_rem_len { live_b += bl; }
            if big_rem_data.len > 65536 && big_rem_data.len > live_b * 2 { big_rem_compact(); }
        }
    }

    fn release_aux(sidx: i64) {
        if sidx < 0 || sidx >= slots.len { return; }
        if unlikely(chunk_stg.sidx.len > 0) { chunk_staging_drop(chunk_stg, sidx); }
        let ssl = slots[sidx].tls_ssl;
        if ssl != 0 {
            tls_crypto::raw_conn_free(ssl as! u64);
            slots[sidx].tls_ssl = 0;
        }
        let ki = slots[sidx].ktls_idx as i64;
        if ki >= 0 {
            secure_zero(ktls_pool.items[ki].rx_sec[..]);
            secure_zero(ktls_pool.items[ki].tx_sec[..]);
            ktls_pool.items[ki].sec_len = 0;
            bp_free(ktls_pool, ki);
            slots[sidx].ktls_idx = -1;
        }
        let ri = slots[sidx].rem_idx as i64;
        if ri >= 0 {
            rem_pool.items[ri].len = 0;
            bp_free(rem_pool, ri);
            slots[sidx].rem_idx = -1;
        } else if ri == -2 {
            big_rem_drop(sidx);
            slots[sidx].rem_idx = -1;
        }
        let hi = slots[sidx].h2_idx as i64;
        if hi >= 0 {
            let hpi = h2_pool.items[hi].hpack_idx as i64;
            if hpi >= 0 {
                bp_free(hpack_pool, hpi);
                h2_pool.items[hi].hpack_idx = -1;
            }
            h2_flow_release(h2_pool.items[hi].flow, h2fb_pool);
            bp_free(h2_pool, hi);
            slots[sidx].h2_idx = -1;
        }
        var di = slots[sidx].h2_d_idx as i64;
        while di >= 0 {
            let nxt = h2d_pool.items[di].next_idx as i64;
            bp_free(h2d_pool, di);
            di = nxt;
        }
        slots[sidx].h2_d_idx = -1;
        if sidx < slot_ws_asm_idx.len && slot_ws_asm_idx[sidx] >= 0 {
            let ai: i64 = slot_ws_asm_idx[sidx];
            ws_asm_pool.items[ai].in_frag = false;
            ws_asm_pool.items[ai].len = 0;
            bp_free(ws_asm_pool, ai);
            slot_ws_asm_idx[sidx] = -1;
        }
        if slots[sidx].push_slot >= 0 {
            slots[sidx].push_slot = -1;
        }
        let was_active = slots[sidx].fd >= 0;
        slots[sidx].conn_mode = CONN_HTTP;
        slots[sidx].fd = -1;
        if was_active && ctx.w_metrics.active_conns > 0 { ctx.w_metrics.active_conns -= 1; }
        slots[sidx].in_flight = 0;
        slots[sidx].phase_start_sec = 0;
        slots[sidx].is_h2 = false;
        slots[sidx].h2_ready = false;
        slots[sidx].seen_data = false;
        slots[sidx].tls_ready = false;
        slots[sidx].ktls_on = false;
        slots[sidx].recv_muted = false;
        if sidx < slot_credits.len { slot_credits[sidx] = ilp::credit_new(conn_credit_cap); }
        if sidx < slot_tenants.len { slot_tenants[sidx] = 0; }
        if sidx < slot_peer_idx.len && slot_peer_idx[sidx] >= 0 {
            bp_free(peer_pool, slot_peer_idx[sidx]);
            slot_peer_idx[sidx] = -1;
        }
        if sidx < ctx.push_scopes.len { ctx.push_scopes[sidx] = PushSlotScope {}; }
    }

    fn maybe_resume_recv(sidx: i64, g: i64) {
        let tid = if sidx >= 0 && sidx < slot_tenants.len { slot_tenants[sidx] } else { 0 };
        if sidx >= 0 && sidx < slots.len && slots[sidx].fd >= 0 && slots[sidx].gen == g &&
           slots[sidx].recv_muted && sidx < slot_credits.len &&
           !io_ring::drr_should_pause_recv(tid, ctx.tenant_drr, slot_credits[sidx]) &&
           slots[sidx].in_flight < conn_credit_cap {
            slots[sidx].recv_muted = false;
            if !io_ring::submit_recv(ring, sidx, g) {
                close_conn(sidx, g);
            }
        }
    }

    fn close_conn(sidx: i64, g: i64) {
        release_aux(sidx);
        io_ring::submit_close(ring, sidx, g);
    }

    // Returns `1` (ok), `-413` (exceeded `max_body_bytes + 16384`), or `0` (pool limit/error).
    fn stash_rem(sidx: i64, tail: const u8[:]) -> i32 {
        if tail.len == 0 { return 1; }
        let max_total = max_body_bytes + http::MAX_HEADER_BYTES;
        let big_rem_cap = max(16777216, max_total * 4);
        if slots[sidx].rem_idx == -1 {
            if tail.len <= 16384 {
                if bp_live(rem_pool) >= MAX_REM_POOL { return 0; }
                slots[sidx].rem_idx = bp_alloc(rem_pool, RemBuf { .. }) as! i32;
                if slots[sidx].phase_start_sec == 0 { slots[sidx].phase_start_sec = now_sec; }
                let ri = slots[sidx].rem_idx as i64;
                copy_from(rem_pool.items[ri].buf[0..tail.len], tail);
                rem_pool.items[ri].len = tail.len;
                return 1;
            }
            if tail.len > max_total { return -413; }
            if big_rem_sidx.len >= MAX_REM_POOL { return 0; }
            if big_rem_data.len + tail.len > big_rem_cap { big_rem_compact(); }
            if big_rem_data.len + tail.len > big_rem_cap { return 0; }
            let boff = big_rem_data.len;
            big_rem_data.append(tail);
            big_rem_sidx.push(sidx);
            big_rem_off.push(boff);
            big_rem_len.push(tail.len);
            slots[sidx].rem_idx = -2;
            if slots[sidx].phase_start_sec == 0 { slots[sidx].phase_start_sec = now_sec; }
            return 1;
        }
        if slots[sidx].rem_idx >= 0 {
            let ri = slots[sidx].rem_idx as i64;
            let cur = rem_pool.items[ri].len;
            if cur + tail.len <= 16384 {
                copy_from(rem_pool.items[ri].buf[cur..cur + tail.len], tail);
                rem_pool.items[ri].len = cur + tail.len;
                return 1;
            }
            if cur + tail.len > max_total { return -413; }
            if big_rem_sidx.len >= MAX_REM_POOL { return 0; }
            if big_rem_data.len + cur + tail.len > big_rem_cap { big_rem_compact(); }
            if big_rem_data.len + cur + tail.len > big_rem_cap { return 0; }
            let boff = big_rem_data.len;
            if cur > 0 { big_rem_data.append(rem_pool.items[ri].buf[0..cur]); }
            big_rem_data.append(tail);
            rem_pool.items[ri].len = 0;
            bp_free(rem_pool, ri);
            big_rem_sidx.push(sidx);
            big_rem_off.push(boff);
            big_rem_len.push(cur + tail.len);
            slots[sidx].rem_idx = -2;
            return 1;
        }
        // Existing `big_rem` (`rem_idx == -2`): append into cold flat staging buffer (never self-alias!).
        var bi: i64 = -1;
        for i in 0..big_rem_sidx.len { if big_rem_sidx[i] == sidx { bi = i; break; } }
        if bi < 0 {
            if tail.len > max_total { return -413; }
            if big_rem_data.len + tail.len > big_rem_cap { big_rem_compact(); }
            if big_rem_data.len + tail.len > big_rem_cap { return 0; }
            let boff = big_rem_data.len;
            big_rem_data.append(tail);
            big_rem_sidx.push(sidx);
            big_rem_off.push(boff);
            big_rem_len.push(tail.len);
            return 1;
        }
        let prev_off = big_rem_off[bi];
        let prev_len = big_rem_len[bi];
        if prev_len + tail.len > max_total { return -413; }
        if prev_off + prev_len == big_rem_data.len {
            if big_rem_data.len + tail.len > big_rem_cap { big_rem_compact(); }
            if big_rem_data.len + tail.len > big_rem_cap { return 0; }
            if big_rem_off[bi] + big_rem_len[bi] == big_rem_data.len {
                big_rem_data.append(tail);
                big_rem_len[bi] = prev_len + tail.len;
                return 1;
            }
        }
        // Relocate via non-aliasing scratch copy, compacting when dead bytes dominate.
        if big_rem_data.len + prev_len + tail.len > big_rem_cap { big_rem_compact(); }
        if big_rem_data.len + prev_len + tail.len > big_rem_cap { return 0; }
        let cur_off = big_rem_off[bi];
        var reloc: u8[>..] = [];
        if prev_len > 0 { reloc.append(big_rem_data[cur_off..cur_off + prev_len]); }
        reloc.append(tail);
        let new_off = big_rem_data.len;
        big_rem_data.append(reloc[..]);
        big_rem_off[bi] = new_off;
        big_rem_len[bi] = prev_len + tail.len;
        var live_b: i64 = 0;
        for bl in big_rem_len { live_b += bl; }
        if big_rem_data.len > 65536 && big_rem_data.len > live_b * 2 { big_rem_compact(); }
        return 1;
    }

    fn take_rem(sidx: i64) {
        let ri = slots[sidx].rem_idx as i64;
        if ri >= 0 {
            let rl = rem_pool.items[ri].len;
            if rl > 0 { ctx.rbuf.append(rem_pool.items[ri].buf[0..rl]); }
            rem_pool.items[ri].len = 0;
            bp_free(rem_pool, ri);
            slots[sidx].rem_idx = -1;
        } else if ri == -2 {
            for i in 0..big_rem_sidx.len {
                if big_rem_sidx[i] == sidx {
                    let bo = big_rem_off[i];
                    let bl = big_rem_len[i];
                    if bl > 0 { ctx.rbuf.append(big_rem_data[bo..bo + bl]); }
                    break;
                }
            }
            big_rem_drop(sidx);
            slots[sidx].rem_idx = -1;
        }
    }

    fn dispatch_h2_inline(sidx: i64, sid: u32, accept_enc: u8) -> bool {
        let hi = slots[sidx].h2_idx as i64;
        ctx.is_h2 = true;
        ctx.h2_from_buf = false;
        ctx.h2_flow_on = true;
        ctx.h2_has_body = false;
        ctx.h2_no_end_stream = false;
        ctx.delay_ms = 0;
        ctx.h2_fast_win = if h2_pool.items[hi].flow.n_pending == 0 {
            min(h2_pool.items[hi].flow.conn_send_win, h2_pool.items[hi].flow.init_stream_win)
        } else { -1 };
        ctx.h2_fast_sent = 0;
        ctx.h2_sid = sid;
        ctx.keep_alive = true;
        ctx.no_compress = false;
        ctx.accept_enc = accept_enc;
        ctx.gfork_lsn = 0;
        ctx.auth_off = 0; ctx.auth_len = 0;
        ctx.conn_fd = sidx;
        ctx.conn_sidx = sidx;
        ctx.conn_gen = slots[sidx].gen;
        ctx.close_after = false;
        ctx.paused = false;
        ctx.upgrade_mode = CONN_HTTP;
        ctx.ws_opcode = 0;
        ctx.is_head = (ctx_method(ctx) == "HEAD");
        bind_ctx_peer_cert(sidx);
        let p = ctx_path(ctx);
        dispatch_with_shedder(ctx, shed_on, shedder, p) { c => F(c); };
        if ctx.upgrade_mode != CONN_HTTP {
            slots[sidx].conn_mode = ctx.upgrade_mode;
            if ctx.upgrade_mode == CONN_SSE {
                h2_pool.items[hi].sse_h2_sid = sid;
            }
        }
        ctx.h2_flow_on = false;
        if ctx.h2_fast_sent > 0 {
            h2_pool.items[hi].flow.conn_send_win -= ctx.h2_fast_sent;
            ctx.h2_fast_sent = 0;
        }
        ctx.h2_fast_win = -1;
        var flow_ok = true;
        if ctx.h2_has_body {
            flow_ok = h2_write_data_flow(h2_pool.items[hi].flow, h2fb_pool, ctx.wbuf, sid,
                                         ctx.h2_body[..], now_sec, !ctx.h2_no_end_stream, max_h2_drain);
            ctx.h2_has_body = false;
            ctx.h2_no_end_stream = false;
        }
        if ctx.delay_ms > 0 {
            let tid = timer_wheel_schedule(tw, ctx.delay_ms, sidx, slots[sidx].gen,
                                           ctx.delay_status, ctx.delay_ctype[..], ctx.delay_body[..],
                                           true, true, sid, ctx.is_head, wait_now_ns / 1000000);
            ctx.delay_ms = 0;
            if tid < 0 { ctx.paused = false; return false; }
        }
        if ctx.paused { slots[sidx].in_flight += 1; }
        if ctx.quit_req { running = false; }
        return flow_ok;
    }

    fn dispatch_h2_buffered(sidx: i64, h2r: const H2StreamReq&) -> bool {
        let hi = slots[sidx].h2_idx as i64;
        ctx.is_h2 = true;
        ctx.h2_from_buf = true;
        ctx.h2_flow_on = true;
        ctx.h2_has_body = false;
        ctx.h2_no_end_stream = false;
        ctx.delay_ms = 0;
        ctx.h2_fast_win = if h2_pool.items[hi].flow.n_pending == 0 {
            min(h2_pool.items[hi].flow.conn_send_win, h2_pool.items[hi].flow.init_stream_win)
        } else { -1 };
        ctx.h2_fast_sent = 0;
        ctx.h2_sid = h2r.sid;
        ctx.keep_alive = true;
        ctx.no_compress = false;
        ctx.accept_enc = h2r.accept_enc;
        ctx.gfork_lsn = 0;
        ctx.auth_off = 0; ctx.auth_len = 0;
        ctx.conn_fd = sidx;
        ctx.conn_sidx = sidx;
        ctx.conn_gen = slots[sidx].gen;
        ctx.close_after = false;
        ctx.paused = false;
        ctx.upgrade_mode = CONN_HTTP;
        ctx.ws_opcode = 0;
        let path = h2r.path[0..h2r.path_len as i64];
        ctx.h2_in_method.clear(); ctx.h2_in_method.append(h2r.method[0..h2r.method_len as i64]);
        ctx.h2_in_path.clear(); ctx.h2_in_path.append(path);
        ctx.h2_in_query.clear(); ctx.h2_in_query.append(h2r.query[0..h2r.query_len as i64]);
        ctx.h2_in_auth.clear(); ctx.h2_in_auth.append(h2r.auth[0..h2r.auth_len as i64]);
        ctx.h2_in_traceparent.clear(); ctx.h2_in_traceparent.append(h2r.traceparent[0..h2r.traceparent_len as i64]);
        ctx.h2_in_gfork_lsn.clear(); ctx.h2_in_gfork_lsn.append(h2r.x_gfork_lsn[0..h2r.x_gfork_lsn_len as i64]);
        ctx.h2_in_last_event_id.clear(); ctx.h2_in_last_event_id.append(h2r.last_event_id[0..h2r.last_event_id_len as i64]);
        ctx.h2_in_cookie.clear(); ctx.h2_in_cookie.append(h2r.cookie[0..h2r.cookie_len as i64]);
        ctx.h2_in_origin.clear(); ctx.h2_in_origin.append(h2r.origin[0..h2r.origin_len as i64]);
        ctx.h2_in_sec_fetch_site.clear(); ctx.h2_in_sec_fetch_site.append(h2r.sec_fetch_site[0..h2r.sec_fetch_site_len as i64]);
        ctx.h2_in_host.clear(); ctx.h2_in_host.append(h2r.host[0..h2r.host_len as i64]);
        ctx.h2_in_if_none_match.clear(); ctx.h2_in_if_none_match.append(h2r.if_none_match[0..h2r.if_none_match_len as i64]);
        ctx.h2_in_range.clear(); ctx.h2_in_range.append(h2r.range[0..h2r.range_len as i64]);
        ctx.h2_in_body.clear(); ctx.h2_in_body.append(h2r.body[0..h2r.body_len as i64]);
        ctx.is_head = (ctx.h2_in_method[..] == "HEAD");
        bind_ctx_peer_cert(sidx);
        dispatch_with_shedder(ctx, shed_on, shedder, path) { c => F(c); };
        if ctx.upgrade_mode != CONN_HTTP {
            slots[sidx].conn_mode = ctx.upgrade_mode;
            if ctx.upgrade_mode == CONN_SSE {
                h2_pool.items[hi].sse_h2_sid = h2r.sid;
            }
        }
        ctx.h2_flow_on = false;
        if ctx.h2_fast_sent > 0 {
            h2_pool.items[hi].flow.conn_send_win -= ctx.h2_fast_sent;
            ctx.h2_fast_sent = 0;
        }
        ctx.h2_fast_win = -1;
        var flow_ok = true;
        if ctx.h2_has_body {
            flow_ok = h2_write_data_flow(h2_pool.items[hi].flow, h2fb_pool, ctx.wbuf, h2r.sid,
                                         ctx.h2_body[..], now_sec, !ctx.h2_no_end_stream, max_h2_drain);
            ctx.h2_has_body = false;
            ctx.h2_no_end_stream = false;
        }
        if ctx.delay_ms > 0 {
            let tid = timer_wheel_schedule(tw, ctx.delay_ms, sidx, slots[sidx].gen,
                                           ctx.delay_status, ctx.delay_ctype[..], ctx.delay_body[..],
                                           true, true, h2r.sid, ctx.is_head, wait_now_ns / 1000000);
            ctx.delay_ms = 0;
            if tid < 0 { ctx.paused = false; return false; }
        }
        if ctx.paused { slots[sidx].in_flight += 1; }
        if ctx.quit_req { running = false; }
        return flow_ok;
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
            if fh.ftype == http::H2_SETTINGS {
                if fh.stream_id != 0 { return -1; }
                // CVE-2019-9515 Settings Flood cap (>100 control frames/s -> GOAWAY ENHANCE_YOUR_CALM).
                if h2_pool.items[hi].ctrl_sec != now_sec {
                    h2_pool.items[hi].ctrl_sec = now_sec;
                    h2_pool.items[hi].ctrl_cnt = 0;
                }
                h2_pool.items[hi].ctrl_cnt += 1;
                if h2_pool.items[hi].ctrl_cnt > 100 {
                    http::h2_write_goaway(ctx.wbuf, h2_pool.items[hi].last_client_sid, 11);
                    return -1;
                }
                if (fh.flags & http::H2_FLAG_ACK) != 0 {
                    if payload.len != 0 { return -1; }
                } else {
                    if !h2_apply_settings(h2_pool.items[hi].flow, payload) { return -1; }
                    http::h2_write_frame(ctx.wbuf, http::H2_SETTINGS, http::H2_FLAG_ACK, 0, "");
                    let rem_b = max_h2_drain - ctx.wbuf.len;
                    if rem_b > 0 { h2_drain_flow(h2_pool.items[hi].flow, h2fb_pool, ctx.wbuf, now_sec, rem_b); }
                }
            } else if fh.ftype == http::H2_WINDOW_UPDATE {
                if !h2_apply_window_update(h2_pool.items[hi].flow, h2fb_pool, fh.stream_id, payload, h2_pool.items[hi].last_client_sid) { return -1; }
                let rem_b = max_h2_drain - ctx.wbuf.len;
                if rem_b > 0 { h2_drain_flow(h2_pool.items[hi].flow, h2fb_pool, ctx.wbuf, now_sec, rem_b); }
            } else if fh.ftype == http::H2_PING {
                if fh.stream_id != 0 || payload.len != 8 { return -1; }
                // CVE-2019-9512 Ping Flood cap (>100 control frames/s -> GOAWAY ENHANCE_YOUR_CALM, incl. PING ACK!).
                if h2_pool.items[hi].ctrl_sec != now_sec {
                    h2_pool.items[hi].ctrl_sec = now_sec;
                    h2_pool.items[hi].ctrl_cnt = 0;
                }
                h2_pool.items[hi].ctrl_cnt += 1;
                if h2_pool.items[hi].ctrl_cnt > 100 {
                    http::h2_write_goaway(ctx.wbuf, h2_pool.items[hi].last_client_sid, 11);
                    return -1;
                }
                if (fh.flags & http::H2_FLAG_ACK) == 0 {
                    http::h2_write_frame(ctx.wbuf, http::H2_PING, http::H2_FLAG_ACK, 0, payload);
                }
            } else if fh.ftype == http::H2_HEADERS {
                if ctx.draining {
                    http::h2_write_goaway(ctx.wbuf, h2_pool.items[hi].last_client_sid, 0);
                    return -1;
                }
                if fh.stream_id == 0 || (fh.flags & http::H2_FLAG_END_HEADERS) == 0 {
                    http::h2_write_goaway(ctx.wbuf, h2_pool.items[hi].last_client_sid, 1);
                    return -1;
                }
                // Stage 53B (WireLab M7): RFC 9113 §5.1.1 strict monotonic odd client stream_id!
                if (fh.stream_id & 1) == 0 || fh.stream_id <= h2_pool.items[hi].last_client_sid {
                    http::h2_write_goaway(ctx.wbuf, h2_pool.items[hi].last_client_sid, 1);
                    return -1;
                }
                h2_pool.items[hi].last_client_sid = fh.stream_id;
                var hdr_off: i64 = 0;
                var hdr_end: i64 = payload.len;
                if (fh.flags & http::H2_FLAG_PADDED) != 0 {
                    if payload.len < 1 { return -1; }
                    hdr_off += 1;
                    hdr_end -= payload[0];
                }
                if (fh.flags & http::H2_FLAG_PRIORITY) != 0 { hdr_off += 5; }
                if hdr_off > hdr_end { return -1; }
                let hpi = h2_pool.items[hi].hpack_idx as i64;
                var hpack_ok = false;
                if hpi >= 0 {
                    hpack_ok = http::hpack_decode_req(hpack_pool.items[hpi], payload[hdr_off..hdr_end], ctx.h2_req);
                } else {
                    scratch_hpack.count = 0;
                    scratch_hpack.cur_size = 0;
                    scratch_hpack.buf_len = 0;
                    scratch_hpack.max_size = 4096;
                    hpack_ok = http::hpack_decode_req(scratch_hpack, payload[hdr_off..hdr_end], ctx.h2_req);
                    if hpack_ok && (scratch_hpack.count > 0 || scratch_hpack.max_size != 4096) {
                        let new_pi = bp_alloc(hpack_pool, scratch_hpack);
                        h2_pool.items[hi].hpack_idx = new_pi as! i32;
                    }
                }
                if !hpack_ok { return -1; }
                if (fh.flags & http::H2_FLAG_END_STREAM) != 0 {
                    if !dispatch_h2_inline(sidx, fh.stream_id, ctx.h2_req.accept_enc) { return -1; }
                } else {
                    let meth = http::h2_req_method(ctx.h2_req);
                    let path = http::h2_req_path(ctx.h2_req);
                    let query = http::h2_req_query(ctx.h2_req);
                    let auth = http::h2_req_auth(ctx.h2_req);
                    let tracep = http::h2_req_traceparent(ctx.h2_req);
                    let glsn = http::h2_req_gfork_lsn(ctx.h2_req);
                    let leid = http::h2_req_last_event_id(ctx.h2_req);
                    let ck = http::h2_req_cookie(ctx.h2_req);
                    let orig = http::h2_req_origin(ctx.h2_req);
                    let sfs = http::h2_req_sec_fetch_site(ctx.h2_req);
                    let host = http::h2_req_host(ctx.h2_req);
                    let inm = http::h2_req_if_none_match(ctx.h2_req);
                    let rng = http::h2_req_range(ctx.h2_req);
                    var n_open_post: i64 = 0;
                    var walk = slots[sidx].h2_d_idx as i64;
                    while walk >= 0 {
                        n_open_post += 1;
                        walk = h2d_pool.items[walk].next_idx as i64;
                    }
                    if n_open_post >= H2_FLOW_MAX_STREAMS || meth.len > 16 || path.len > 256 || query.len > 1024 ||
                       auth.len > 512 || tracep.len > 64 || glsn.len > 32 || leid.len > 64 ||
                       ck.len > 2048 || orig.len > 256 || sfs.len > 32 || host.len > 256 ||
                       inm.len > 128 || rng.len > 64 {
                        return -1;
                    }
                    let di = bp_alloc(h2d_pool, H2StreamReq { .. });
                    h2d_pool.items[di].next_idx = slots[sidx].h2_d_idx;
                    slots[sidx].h2_d_idx = di as! i32;
                    if slots[sidx].phase_start_sec == 0 { slots[sidx].phase_start_sec = now_sec; }
                    h2d_pool.items[di].sid = fh.stream_id;
                    h2d_pool.items[di].method_len = meth.len as! u16;
                    h2d_pool.items[di].path_len = path.len as! u16;
                    h2d_pool.items[di].query_len = query.len as! u16;
                    h2d_pool.items[di].auth_len = auth.len as! u16;
                    h2d_pool.items[di].traceparent_len = tracep.len as! u16;
                    h2d_pool.items[di].x_gfork_lsn_len = glsn.len as! u16;
                    h2d_pool.items[di].last_event_id_len = leid.len as! u16;
                    h2d_pool.items[di].cookie_len = ck.len as! u16;
                    h2d_pool.items[di].origin_len = orig.len as! u16;
                    h2d_pool.items[di].sec_fetch_site_len = sfs.len as! u16;
                    h2d_pool.items[di].host_len = host.len as! u16;
                    h2d_pool.items[di].if_none_match_len = inm.len as! u16;
                    h2d_pool.items[di].range_len = rng.len as! u16;
                    h2d_pool.items[di].body_len = 0;
                    h2d_pool.items[di].accept_enc = ctx.h2_req.accept_enc;
                    if meth.len > 0 { copy_from(h2d_pool.items[di].method[0..meth.len], meth); }
                    if path.len > 0 { copy_from(h2d_pool.items[di].path[0..path.len], path); }
                    if query.len > 0 { copy_from(h2d_pool.items[di].query[0..query.len], query); }
                    if auth.len > 0 { copy_from(h2d_pool.items[di].auth[0..auth.len], auth); }
                    if tracep.len > 0 { copy_from(h2d_pool.items[di].traceparent[0..tracep.len], tracep); }
                    if glsn.len > 0 { copy_from(h2d_pool.items[di].x_gfork_lsn[0..glsn.len], glsn); }
                    if leid.len > 0 { copy_from(h2d_pool.items[di].last_event_id[0..leid.len], leid); }
                    if ck.len > 0 { copy_from(h2d_pool.items[di].cookie[0..ck.len], ck); }
                    if orig.len > 0 { copy_from(h2d_pool.items[di].origin[0..orig.len], orig); }
                    if sfs.len > 0 { copy_from(h2d_pool.items[di].sec_fetch_site[0..sfs.len], sfs); }
                    if host.len > 0 { copy_from(h2d_pool.items[di].host[0..host.len], host); }
                    if inm.len > 0 { copy_from(h2d_pool.items[di].if_none_match[0..inm.len], inm); }
                    if rng.len > 0 { copy_from(h2d_pool.items[di].range[0..rng.len], rng); }
                }
            } else if fh.ftype == http::H2_RST_STREAM {
                // Stage 53B (WireLab M7): RFC 9113 §6.4 (`stream_id != 0`, len == 4) + CVE-2023-44487 Rapid Reset cap (>100/s)!
                if fh.stream_id == 0 || payload.len != 4 {
                    http::h2_write_goaway(ctx.wbuf, h2_pool.items[hi].last_client_sid, 1);
                    return -1;
                }
                if h2_pool.items[hi].rst_sec != now_sec {
                    h2_pool.items[hi].rst_sec = now_sec;
                    h2_pool.items[hi].rst_cnt = 0;
                }
                h2_pool.items[hi].rst_cnt += 1;
                if h2_pool.items[hi].rst_cnt > 100 {
                    http::h2_write_goaway(ctx.wbuf, h2_pool.items[hi].last_client_sid, 11); // ENHANCE_YOUR_CALM
                    return -1;
                }
                h2_flow_rst_stream(h2_pool.items[hi].flow, h2fb_pool, fh.stream_id);
                if h2_pool.items[hi].sse_h2_sid == fh.stream_id {
                    h2_pool.items[hi].sse_h2_sid = 0;
                    slots[sidx].conn_mode = CONN_HTTP;
                }
                var prev_di: i64 = -1;
                var cur_di = slots[sidx].h2_d_idx as i64;
                while cur_di >= 0 {
                    let nxt_di = h2d_pool.items[cur_di].next_idx as i64;
                    if h2d_pool.items[cur_di].sid == fh.stream_id {
                        if prev_di < 0 { slots[sidx].h2_d_idx = nxt_di as! i32; }
                        else { h2d_pool.items[prev_di].next_idx = nxt_di as! i32; }
                        bp_free(h2d_pool, cur_di);
                        if slots[sidx].h2_d_idx < 0 { slots[sidx].phase_start_sec = 0; }
                        break;
                    }
                    prev_di = cur_di;
                    cur_di = nxt_di;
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
                var prev_di: i64 = -1;
                var di = slots[sidx].h2_d_idx as i64;
                while di >= 0 && h2d_pool.items[di].sid != fh.stream_id {
                    prev_di = di;
                    di = h2d_pool.items[di].next_idx as i64;
                }
                if di < 0 {
                    // Reject H2_DATA on unknown/closed stream (closes 26x 1B WINDOW_UPDATE amplification DoS!).
                    http::h2_write_goaway(ctx.wbuf, h2_pool.items[hi].last_client_sid, 1);
                    return -1;
                }
                // rammux T_c = 32 KiB connection WINDOW_UPDATE coalescing!
                let _ = h2_rx_data_window_update(h2_pool.items[hi].conn_rx_unacked, payload.len, ctx.wbuf);
                let cur = h2d_pool.items[di].body_len as i64;
                if cur + dlen > 16384 { return -1; }
                if dlen > 0 { copy_from(h2d_pool.items[di].body[cur..cur + dlen], payload[d_off..d_end]); }
                h2d_pool.items[di].body_len = (cur + dlen) as! i32;
                if end_stream {
                    let ok_f = dispatch_h2_buffered(sidx, h2d_pool.items[di]);
                    let nxt_di = h2d_pool.items[di].next_idx as i64;
                    if prev_di < 0 { slots[sidx].h2_d_idx = nxt_di as! i32; }
                    else { h2d_pool.items[prev_di].next_idx = nxt_di as! i32; }
                    bp_free(h2d_pool, di);
                    if slots[sidx].h2_d_idx < 0 { slots[sidx].phase_start_sec = 0; }
                    if !ok_f { return -1; }
                }
            }
            pos += total;
        }
        return pos;
    }

    fn process_h1_proactor(sidx: i64, g: i64, use_wait_ts: bool = false) {
        var off: i64 = 0;
        var should_close = false;
        var pause_pipeline = false;
        reset_buf_shrink(ctx.wbuf);
        // CP-204 & `53B-TLS1`: Reuse wait-exit timestamp on first batch (eliminates extra `clock_ns()` while keeping CoDel `t1 - t0 > 0`).
        ctx.in_batch_timing = shed_on;
        ctx.batch_t0_ns = if shed_on { if use_wait_ts { wait_now_ns } else { clock_ns() } } else { 0 };
        ctx.batch_ok = 0;
        ctx.batch_fail = 0;
        let in_buf = ctx_h1_buf(ctx);
        var chunk_stashed_custom = false;
        while off < in_buf.len {
            let ci = if unlikely(chunk_stg.sidx.len > 0) { chunk_staging_find(chunk_stg, sidx) } else { -1 };
            var cur_cst = if ci >= 0 { chunk_stg.st[ci] } else { http::ChunkedState {} };
            let consumed, c_adv = http::parse_request_streaming(
                in_buf[off..], req, cur_cst, chunk_delta, max_body_bytes,
            );
            if consumed == 0 {
                if cur_cst.active {
                    if ci < 0 && chunk_stg.sidx.len >= MAX_REM_POOL {
                        should_close = true;
                        break;
                    }
                    if ci >= 0 {
                        chunk_stg.st[ci] = cur_cst;
                    } else {
                        chunk_stg.sidx.push(sidx);
                        chunk_stg.st.push(cur_cst);
                    }
                    if !chunk_staging_append(chunk_stg, sidx, chunk_delta[..], chunk_cap) {
                        chunk_staging_drop(chunk_stg, sidx);
                        should_close = true;
                        break;
                    }
                    // Retain ONLY small header prefix + unconsumed tail (`O(1)` per packet, dropping decoded chunks!).
                    chunk_stash.clear();
                    chunk_stash.append(in_buf[off..off + cur_cst.hdr_len]);
                    let tail_at = off + cur_cst.hdr_len + c_adv;
                    if tail_at < in_buf.len { chunk_stash.append(in_buf[tail_at..]); }
                    let st_rc_c = stash_rem(sidx, chunk_stash[..]);
                    chunk_stashed_custom = true;
                    if st_rc_c <= 0 {
                        chunk_staging_drop(chunk_stg, sidx);
                        if st_rc_c == -413 { let _ = append_h1_err_cold(ctx.wbuf, http::PARSE_ERR_TOO_LARGE_BODY); }
                        should_close = true;
                    }
                } else if req.content_len > max_body_bytes {
                    let st_e = append_h1_err_cold(ctx.wbuf, http::PARSE_ERR_TOO_LARGE_BODY);
                    record_metrics_status(ctx.w_metrics, st_e);
                    should_close = true;
                }
                break;
            }
            if consumed < 0 {
                if ci >= 0 { chunk_staging_drop(chunk_stg, sidx); }
                let st_e = append_h1_err_cold(ctx.wbuf, consumed);
                record_metrics_status(ctx.w_metrics, st_e);
                should_close = true;
                break;
            }
            if req.content_len > max_body_bytes {
                if ci >= 0 { chunk_staging_drop(chunk_stg, sidx); }
                let st_e = append_h1_err_cold(ctx.wbuf, http::PARSE_ERR_TOO_LARGE_BODY);
                record_metrics_status(ctx.w_metrics, st_e);
                should_close = true;
                break;
            }
            ctx.is_h2 = false;
            ctx.h2_from_buf = false;
            ctx.h2_sid = 0;
            ctx.keep_alive = if ctx.draining { false } else { req.keep_alive };
            ctx.gfork_lsn = 0;
            ctx.no_compress = false;
            ctx.accept_enc = if GZ { http::req_accept_encoding(in_buf[off..off + consumed], req) } else { http::ENC_NONE };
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
            ctx.delay_ms = 0;
            ctx.upgrade_mode = CONN_HTTP;
            ctx.ws_opcode = 0;
            ctx.tenant_id = if sidx < slot_tenants.len { slot_tenants[sidx] } else { 0 };
            ctx.m_off = off + req.method_off; ctx.m_len = req.method_len;
            ctx.p_off = off + req.path_off;   ctx.p_len = req.path_len;
            ctx.q_off = off + req.query_off;  ctx.q_len = req.query_len;
            ctx.b_off = off + req.body_off;   ctx.b_len = req.body_len;
            if unlikely(req.chunked) {
                ctx.h1_chunked_body = true;
                if ci >= 0 {
                    chunk_staging_collect(chunk_stg, sidx, ctx.h1_body_buf);
                    if chunk_delta.len > 0 { ctx.h1_body_buf.append(chunk_delta[..]); }
                    // Strictly clear ChunkedState BEFORE next keep-alive/pipelined request on this connection!
                    chunk_staging_drop(chunk_stg, sidx);
                } else {
                    ctx.h1_body_buf.clear();
                    ctx.h1_body_buf.append(chunk_delta[..]);
                }
            } else {
                ctx.h1_chunked_body = false;
            }
            ctx.is_head = (req.method_len == 4 && in_buf[ctx.m_off..ctx.m_off + 4] == "HEAD");
            bind_ctx_peer_cert(sidx);
            dispatch_with_shedder(ctx, shed_on, shedder, ctx_path(ctx)) { c => F(c); };
            if ctx.delay_ms > 0 {
                let tid = timer_wheel_schedule(tw, ctx.delay_ms, sidx, g,
                                               ctx.delay_status, ctx.delay_ctype[..], ctx.delay_body[..],
                                               ctx.keep_alive, false, 0, ctx.is_head, wait_now_ns / 1000000);
                ctx.delay_ms = 0;
                if tid < 0 { ctx.paused = false; should_close = true; }
            }
            if ctx.upgrade_mode != CONN_HTTP {
                slots[sidx].conn_mode = ctx.upgrade_mode;
                pause_pipeline = true;
            }
            if ctx.tenant_id != 0 {
                if sidx >= slot_tenants.len { slot_tenants.resize(sidx + 1, 0); }
                slot_tenants[sidx] = ctx.tenant_id;
            }
            if ctx.paused {
                slots[sidx].in_flight += 1;
                pause_pipeline = true;
            }
            if ctx.quit_req { running = false; should_close = true; }
            if ctx.close_after || (!pause_pipeline && !ctx.keep_alive) { should_close = true; }
            off += consumed;
            if should_close || pause_pipeline { break; }
        }
        ctx.in_batch_timing = false;
        let b_tot = ctx.batch_ok + ctx.batch_fail;
        if shed_on && b_tot > 0 {
            let t1 = clock_ns();
            let batch_dur = max(1, t1 - ctx.batch_t0_ns);
            let per_req = max(1, batch_dur / b_tot);
            shedder.in_flight += b_tot;
            for _ in 0..ctx.batch_ok {
                ilp::shedder_finish_status(shedder, per_req, t1, false);
            }
            for _ in 0..ctx.batch_fail {
                ilp::shedder_finish_status(shedder, per_req, t1, true);
            }
        }
        if off > 0 {
            slots[sidx].last_rx_sec = now_sec;
            slots[sidx].phase_start_sec = if chunk_stashed_custom && !should_close { now_sec } else { 0 };
        } else if chunk_stashed_custom && !should_close && slots[sidx].phase_start_sec == 0 {
            slots[sidx].phase_start_sec = now_sec;
        }
        if !should_close && !chunk_stashed_custom && off < in_buf.len {
            let st_rc = stash_rem(sidx, in_buf[off..]);
            if st_rc <= 0 {
                if st_rc == -413 { let _ = append_h1_err_cold(ctx.wbuf, http::PARSE_ERR_TOO_LARGE_BODY); }
                should_close = true;
            }
        } else if !should_close && !chunk_stashed_custom && off >= in_buf.len {
            slots[sidx].phase_start_sec = 0;
        }
        if should_close {
            let ssl_close = slots[sidx].tls_ssl;
            let _ = wire_submit_send(ring, sidx, g, ssl_close, ctx.wbuf[..], 2, tls_tx);
            release_aux(sidx);
        } else if ctx.wbuf.len > 0 {
            // `submit_send_recv` chains 1 send -> 1 recv without emitting `EV_SEND_DONE` (0 credit leak!).
            // Only fall back to credit-tracked `submit_send` + `recv_muted` when pending sends/writes saturate credit.
            let tid = if sidx < slot_tenants.len { slot_tenants[sidx] } else { 0 };
            if sidx < slot_credits.len &&
               !io_ring::drr_should_pause_recv(tid, ctx.tenant_drr, slot_credits[sidx]) &&
               slots[sidx].in_flight < conn_credit_cap {
                slots[sidx].recv_muted = false;
                if !wire_submit_send(ring, sidx, g, slots[sidx].tls_ssl, ctx.wbuf[..], 1, tls_tx) {
                    close_conn(sidx, g);
                }
            } else {
                slots[sidx].recv_muted = true;
                if sidx < slot_credits.len { let _ = ilp::credit_acquire(slot_credits[sidx], 1); }
                if !wire_submit_send(ring, sidx, g, slots[sidx].tls_ssl, ctx.wbuf[..], 0, tls_tx) {
                    close_conn(sidx, g);
                }
            }
        } else if slots[sidx].in_flight >= conn_credit_cap ||
                  (sidx < slot_credits.len &&
                   io_ring::drr_should_pause_recv(if sidx < slot_tenants.len { slot_tenants[sidx] } else { 0 },
                                                  ctx.tenant_drr, slot_credits[sidx])) {
            slots[sidx].recv_muted = true;
        } else {
            slots[sidx].recv_muted = false;
            if !io_ring::submit_recv(ring, sidx, g) {
                close_conn(sidx, g);
            }
        }
    }

    fn finish_h2_rx(sidx: i64, g: i64) {
        reset_buf_shrink(ctx.wbuf);
        let h2_used = process_h2(sidx);
        if h2_used < 0 {
            if ctx.wbuf.len > 0 {
                let ssl_c = slots[sidx].tls_ssl;
                let _ = wire_submit_send(ring, sidx, g, ssl_c, ctx.wbuf[..], 2, tls_tx);
                release_aux(sidx);
            } else {
                close_conn(sidx, g);
            }
            return;
        }
        if h2_used > 0 && slots[sidx].h2_ready && slots[sidx].h2_d_idx < 0 {
            slots[sidx].last_rx_sec = now_sec;
            slots[sidx].phase_start_sec = 0;
        }
        if stash_rem(sidx, ctx.rbuf[h2_used..]) <= 0 {
            close_conn(sidx, g);
            return;
        }
        if ctx.wbuf.len > 0 {
            let hi = slots[sidx].h2_idx as i64;
            let h2_more_drain = hi >= 0 && h2_pool.items[hi].flow.pending_bytes > 0 && h2_pool.items[hi].flow.conn_send_win > 0;
            if !h2_more_drain && sidx < slot_credits.len && ilp::credit_avail(slot_credits[sidx]) > 0 && slots[sidx].in_flight < conn_credit_cap {
                slots[sidx].recv_muted = false;
                if !wire_submit_send(ring, sidx, g, slots[sidx].tls_ssl, ctx.wbuf[..], 1, tls_tx) { close_conn(sidx, g); }
            } else {
                // Force credit-tracked `mode = 0` when `h2_more_drain` so `EV_SEND_DONE` resumes chunked H2 draining!
                slots[sidx].recv_muted = !h2_more_drain;
                if sidx < slot_credits.len { let _ = ilp::credit_acquire(slot_credits[sidx], 1); }
                if !wire_submit_send(ring, sidx, g, slots[sidx].tls_ssl, ctx.wbuf[..], 0, tls_tx) { close_conn(sidx, g); }
                else if h2_more_drain && !io_ring::submit_recv(ring, sidx, g) { close_conn(sidx, g); }
            }
        } else if slots[sidx].in_flight >= conn_credit_cap || (sidx < slot_credits.len && ilp::credit_avail(slot_credits[sidx]) <= 0) {
            slots[sidx].recv_muted = true;
        } else {
            slots[sidx].recv_muted = false;
            if !io_ring::submit_recv(ring, sidx, g) { close_conn(sidx, g); }
        }
    }

    fn apply_gfork_wake() {
        drain_gfork_wake_cold(ring, ctx, gfork_rep, slots, slot_credits, h2_pool, h2fb_pool,
                              shedder, now_sec, tls_tx, cold_close, cold_release, cold_resumed);
        for csi in cold_release { if csi >= 0 && csi < slots.len { release_aux(csi); } }
        for csi in cold_close {
            if csi >= 0 && csi < slots.len && slots[csi].fd >= 0 { close_conn(csi, slots[csi].gen); }
        }
        for csi in cold_resumed {
            if csi >= 0 && csi < slots.len && slots[csi].fd >= 0 {
                let g_r = slots[csi].gen;
                if !slots[csi].is_h2 && slots[csi].in_flight == 0 && slots[csi].rem_idx != -1 {
                    ctx.rbuf.clear();
                    take_rem(csi);
                    if ctx.rbuf.len > 0 { process_h1_proactor(csi, g_r); }
                    else if slots[csi].recv_muted { maybe_resume_recv(csi, g_r); }
                } else if slots[csi].recv_muted {
                    maybe_resume_recv(csi, g_r);
                }
            }
        }
    }

    while running {
        if unlikely(ready_port_tid >= -1) {
            let _, got_stop = mpoll<LiveServerStop>();
            if got_stop { running = false; break; }
        }
        if !ctx.draining && signal_fired() != 0 {
            ctx.draining = true;
            // Stage 53B (WireLab M8): Stop accepting new connections immediately & send H2 GOAWAY(NO_ERROR)!
            let _ = io_ring::stop_accept(ring);
            for si in 0..slots.len {
                if slots[si].fd >= 0 && slots[si].is_h2 && slots[si].h2_idx >= 0 {
                    if si < slot_credits.len && !ilp::credit_acquire(slot_credits[si], 1) { continue; }
                    let hi = slots[si].h2_idx as i64;
                    ctx.wbuf.clear();
                    http::h2_write_goaway(ctx.wbuf, h2_pool.items[hi].last_client_sid, 0);
                    if !wire_submit_send(ring, si, slots[si].gen, slots[si].tls_ssl, ctx.wbuf[..], 0, tls_tx) {
                        if si < slot_credits.len { let _ = ilp::credit_release(slot_credits[si], 1); }
                    }
                }
            }
            let now_ns = clock_ns();
            drain_grace_until_ns = now_ns + drain_grace_ns();
            drain_deadline_ns = now_ns + 5000000000;
        }
        if ctx.draining {
            let now_ns = clock_ns();
            var in_fl: i64 = ctx.pending_wr.count + ctx.parked_ryw.len;
            for si in 0..slots.len {
                let sl = slots[si];
                if sl.fd < 0 { continue; }
                let h2_pend = sl.h2_idx >= 0 && h2_pool.items[sl.h2_idx as i64].flow.pending_bytes > 0;
                let tx_pend = si < slot_credits.len && ilp::credit_avail(slot_credits[si]) < conn_credit_cap;
                if sl.in_flight > 0 || sl.h2_d_idx >= 0 || sl.rem_idx != -1 || h2_pend || tx_pend {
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
                    let s_tr = pw.shed_tracked;
                    let s_ns = pw.shed_admit_ns;
                    let _ = ctx.pending_wr.remove(ack.tag);
                    if ctx.dbr_on { ilp::dbr_publish_permille(ctx.dbr_rope, max(pending_wr_pressure_permille(ctx), ctx.dbr_ext_permille)); }
                    if s_tr {
                        let t1 = clock_ns();
                        ilp::shedder_finish(shedder, t1 - s_ns, t1);
                    }
                    if cidx >= 0 && cidx < slots.len &&
                       slots[cidx].fd >= 0 && slots[cidx].gen == target_gen {
                        if slots[cidx].in_flight > 0 { slots[cidx].in_flight -= 1; }
                        ctx.wbuf.clear();
                        let st_code: i64 = if ack.ok { 201 } else { 500 };
                        record_metrics_status(ctx.w_metrics, st_code);
                        if is_h2 {
                            ctx.scratch.clear();
                            format(ctx.scratch, "{\"ok\":", if ack.ok { "true" } else { "false" }, ",\"id\":", ack.tag, "}");
                            let hi = slots[cidx].h2_idx as i64;
                            if hi >= 0 {
                                h2_write_resp_headers(ctx.wbuf, ctx.h2_hblk, h2_sid, st_code, "application/json", ctx.scratch.len);
                                if cidx < slot_credits.len { let _ = ilp::credit_acquire(slot_credits[cidx], 1); }
                                if !h2_write_data_flow(h2_pool.items[hi].flow, h2fb_pool, ctx.wbuf, h2_sid, ctx.scratch[..], now_sec) ||
                                   !wire_submit_send(ring, cidx, target_gen, slots[cidx].tls_ssl, ctx.wbuf[..], 0, tls_tx) {
                                    close_conn(cidx, target_gen);
                                } else if slots[cidx].recv_muted {
                                    maybe_resume_recv(cidx, target_gen);
                                }
                            } else {
                                h2_reply(ctx.wbuf, ctx.h2_hblk, h2_sid, st_code, "application/json", ctx.scratch[..]);
                                if cidx < slot_credits.len { let _ = ilp::credit_acquire(slot_credits[cidx], 1); }
                                if !wire_submit_send(ring, cidx, target_gen, slots[cidx].tls_ssl, ctx.wbuf[..], 0, tls_tx) { close_conn(cidx, target_gen); }
                                else if slots[cidx].recv_muted { maybe_resume_recv(cidx, target_gen); }
                            }
                        } else {
                            let bp = http::begin_response(http::open_response(cidx), ctx.wbuf, st_code, "application/json", ka);
                            format(ctx.wbuf, "{\"ok\":", if ack.ok { "true" } else { "false" }, ",\"id\":", ack.tag, "}");
                            http::end_response(bp, ctx.wbuf);
                            if !ka {
                                let ssl_c = slots[cidx].tls_ssl;
                                let _ = wire_submit_send(ring, cidx, target_gen, ssl_c, ctx.wbuf[..], 2, tls_tx);
                                release_aux(cidx);
                            } else {
                                if cidx < slot_credits.len { let _ = ilp::credit_acquire(slot_credits[cidx], 1); }
                                if !wire_submit_send(ring, cidx, target_gen, slots[cidx].tls_ssl, ctx.wbuf[..], 0, tls_tx) {
                                    close_conn(cidx, target_gen);
                                } else if slots[cidx].in_flight == 0 && slots[cidx].rem_idx != -1 {
                                    ctx.rbuf.clear();
                                    take_rem(cidx);
                                    if ctx.rbuf.len > 0 { process_h1_proactor(cidx, target_gen); }
                                    else if slots[cidx].recv_muted { maybe_resume_recv(cidx, target_gen); }
                                } else if slots[cidx].recv_muted {
                                    maybe_resume_recv(cidx, target_gen);
                                }
                            }
                        }
                    }
                }
            }
        }

        // `53B-TLS1`: Gate `drain_gfork_wake_cold` so idle `DB_GFORK` reads pay 0.0% tick polling tax!
        // On Linux (`wake_evfd >= 0`), `EV_WAKE` drives `drain_gfork_wake_cold` directly; poll here only when
        // writes/RYW are in flight (or non-Linux where `wake_evfd < 0`).
        if (ctx.pending_wr.count > 0 || ctx.parked_ryw.len > 0) && ctx.wake_evfd < 0 {
            apply_gfork_wake();
        }
        // On Linux, `writer_actor` wakes `eventfd` directly; on Windows/macOS, 0ms poll avoids the 15.6ms timer tick.
        let base_poll_ms: i64 = if (ctx.pending_wr.count > 0 || ctx.parked_ryw.len > 0) && ctx.wake_evfd < 0 { 0 } else { 100 };
        let poll_ms: i64 = if base_poll_ms == 0 { 0 } else { timer_wheel_next_poll_ms(tw, base_poll_ms) };
        let nev = io_ring::wait(ring, ev_kinds, ev_slots, ev_gens, ev_aux, ev_lens, poll_ms);
        wait_now_ns = clock_ns();
        let elapsed_s = (wait_now_ns - boot_ns) / 1000000000;
        now_sec = (if elapsed_s >= 0 { elapsed_s + 1 } else { 1 }) as! u32;
        if tw.fine_active > 0 || tw.coarse_active > 0 {
            cold_resumed.clear();
            let _ = timer_wheel_tick(tw, wait_now_ns / 1000000) { nd, ct, bd =>
                let cidx = nd.sidx as i64;
                if cidx >= 0 && cidx < slots.len && slots[cidx].fd >= 0 && slots[cidx].gen == nd.gen {
                    if slots[cidx].in_flight > 0 { slots[cidx].in_flight -= 1; }
                    ctx.wbuf.clear();
                    let st_c: i64 = nd.status;
                    let bodyless = nd.is_head || st_c == 204 || st_c == 304 || (st_c >= 100 && st_c < 200);
                    record_metrics_status(ctx.w_metrics, st_c);
                    if nd.is_h2 {
                        let hi = slots[cidx].h2_idx as i64;
                        if hi >= 0 {
                            let h2_cl: i64 = if st_c == 204 || st_c == 304 || (st_c >= 100 && st_c < 200) { -1 } else { bd.len };
                            ctx.h2_hblk.clear();
                            http::hpack_encode_response(ctx.h2_hblk, st_c, ct, h2_cl);
                            let hfl: u8 = http::H2_FLAG_END_HEADERS | (if bodyless || bd.len == 0 { http::H2_FLAG_END_STREAM } else { 0 });
                            http::h2_write_frame(ctx.wbuf, http::H2_HEADERS, hfl, nd.h2_sid, ctx.h2_hblk);
                            if cidx < slot_credits.len { let _ = ilp::credit_acquire(slot_credits[cidx], 1); }
                            let ok_d = if bodyless || bd.len == 0 { true } else {
                                h2_write_data_flow(h2_pool.items[hi].flow, h2fb_pool, ctx.wbuf, nd.h2_sid, bd, now_sec, true, max_h2_drain)
                            };
                            if !ok_d || !wire_submit_send(ring, cidx, nd.gen, slots[cidx].tls_ssl, ctx.wbuf[..], 0, tls_tx) {
                                close_conn(cidx, nd.gen);
                            } else if slots[cidx].recv_muted {
                                maybe_resume_recv(cidx, nd.gen);
                            }
                        }
                    } else {
                        if nd.is_head && !((st_c >= 100 && st_c < 200) || st_c == 204 || st_c == 304) {
                            format(ctx.wbuf, "HTTP/1.1 ", st_c, " ", http::status_reason(st_c),
                                   "\r\nContent-Type: ", ct, "\r\nContent-Length: ", bd.len,
                                   "\r\nConnection: ", if nd.keep_alive { "keep-alive" } else { "close" }, "\r\n\r\n");
                        } else {
                            http::write_response(ctx.wbuf, st_c, ct, bd, nd.keep_alive);
                        }
                        if !nd.keep_alive {
                            let ssl_c = slots[cidx].tls_ssl;
                            let _ = wire_submit_send(ring, cidx, nd.gen, ssl_c, ctx.wbuf[..], 2, tls_tx);
                            release_aux(cidx);
                        } else {
                            if cidx < slot_credits.len { let _ = ilp::credit_acquire(slot_credits[cidx], 1); }
                            if !wire_submit_send(ring, cidx, nd.gen, slots[cidx].tls_ssl, ctx.wbuf[..], 0, tls_tx) {
                                close_conn(cidx, nd.gen);
                            } else if slots[cidx].in_flight == 0 && slots[cidx].rem_idx != -1 {
                                cold_resumed.push(cidx);
                            } else if slots[cidx].recv_muted {
                                maybe_resume_recv(cidx, nd.gen);
                            }
                        }
                    }
                }
            };
            if tw.payloads.len > 65536 && tw.payloads.len > tw.live_payload_bytes * 2 {
                timer_wheel_compact_payloads(tw);
            }
            for csi in cold_resumed {
                if csi >= 0 && csi < slots.len && slots[csi].fd >= 0 && slots[csi].in_flight == 0 && slots[csi].rem_idx != -1 {
                    let g_r = slots[csi].gen;
                    ctx.rbuf.clear();
                    take_rem(csi);
                    if ctx.rbuf.len > 0 { process_h1_proactor(csi, g_r); }
                    else if slots[csi].recv_muted { maybe_resume_recv(csi, g_r); }
                }
            }
        } else {
            tw.last_ms = wait_now_ns / 1000000;
            tw.coarse_rem_ms = 0;
        }
        if wait_now_ns >= next_sweep_ns {
            next_sweep_ns = wait_now_ns + 15625000;
            sweep_idle_conns_chunk_cold(slots, h2_pool, slot_ws_asm_idx[..], now_sec, slowloris_sec, idle_sec, sweep_cursor, cold_close);
            for si in cold_close {
                if si >= 0 && si < slots.len && slots[si].fd >= 0 { close_conn(si, slots[si].gen); }
            }
        }
        if unlikely(own_tls_reloader && wait_now_ns >= next_reload_ns) {
            next_reload_ns = wait_now_ns + 1000000000;
            if tls_reloader_poll(tls_reloader) {
                active_tls_ctx = tls_reloader.ctx_h as! i64;
            }
        }
        if unlikely(peer_tids.len > 1 && wait_now_ns >= next_metrics_ns) {
            next_metrics_ns = wait_now_ns + 1000000000;
            let _ = broadcast_metrics_snapshot(peer_tids, reply_tid, ctx.w_metrics);
            apply_gfork_wake();
        }
        var ei: i64 = 0;
        while ei < nev {
            let k = ev_kinds[ei];
            let sidx = ev_slots[ei];
            let g = ev_gens[ei];
            let is_first_ev = ei == 0;
            if k == io_ring::EV_RECV {
                let lease = io_ring::acquire_rx(ring, sidx, ev_aux[ei], ev_lens[ei]);
                if sidx < 0 || sidx >= slots.len || slots[sidx].fd < 0 || slots[sidx].gen != g {
                    io_ring::release(lease);
                    ei += 1;
                    continue;
                }
                // TLS 1.3 handshake OR memory-BIO fallback (0% hit on plain HTTP AND kTLS-dropped Linux sockets!).
                if slots[sidx].tls_ssl != 0 {
                    reset_buf_shrink(ctx.rbuf);
                    if slots[sidx].tls_ready && slots[sidx].rem_idx != -1 { take_rem(sidx); }
                    let rx_v = io_ring::rx_view(lease);
                    let trc = tls_step_rx_cold(ring, sidx, g, rx_v, slots, rem_pool, h2_pool, ktls_pool,
                                               slot_peer_idx, peer_pool, tls_raw, ctx.rbuf, tls_tx);
                    io_ring::release(lease);
                    if trc < 0 {
                        close_conn(sidx, g);
                    } else if trc == 0 {
                        if tls_tx.len > 0 {
                            if !io_ring::submit_send_recv(ring, sidx, g, tls_tx[..]) { close_conn(sidx, g); }
                        } else if !io_ring::submit_recv(ring, sidx, g) {
                            close_conn(sidx, g);
                        }
                    } else {
                        // TLS ready! Flush any handshake/protocol replies first, then dispatch plaintext.
                        if tls_tx.len > 0 {
                            if ctx.rbuf.len == 0 {
                                if !io_ring::submit_send_recv(ring, sidx, g, tls_tx[..]) { close_conn(sidx, g); }
                                ei += 1;
                                continue;
                            }
                            if !io_ring::submit_send(ring, sidx, g, tls_tx[..]) {
                                close_conn(sidx, g);
                                ei += 1;
                                continue;
                            }
                        }
                        if ctx.rbuf.len == 0 {
                            if !io_ring::submit_recv(ring, sidx, g) { close_conn(sidx, g); }
                        } else if slots[sidx].conn_mode == CONN_WS {
                            bind_ctx_peer_cert(sidx);
                            let ws_rc = handle_ws_proactor_cold(ring, sidx, g, ctx, slots, rem_pool, ws_asm_pool, slot_ws_asm_idx, now_sec, tls_tx) { c => F(c); };
                            if ws_rc == 0 { close_conn(sidx, g); }
                            else if ws_rc < 0 { release_aux(sidx); }
                        } else if slots[sidx].in_flight > 0 && !slots[sidx].is_h2 {
                            if stash_rem(sidx, ctx.rbuf[..]) <= 0 || !io_ring::submit_recv(ring, sidx, g) { close_conn(sidx, g); }
                        } else {
                            if !slots[sidx].seen_data && ctx.rbuf.len >= 4 {
                                slots[sidx].seen_data = true;
                                if active_tls_ctx == 0 && ctx.rbuf[0..4] == "PRI " {
                                    slots[sidx].is_h2 = true;
                                    slots[sidx].h2_idx = bp_alloc(h2_pool, H2ConnState { .. }) as! i32;
                                }
                            }
                            if slots[sidx].is_h2 { finish_h2_rx(sidx, g); }
                            else { process_h1_proactor(sidx, g, is_first_ev); }
                        }
                    }
                    ei += 1;
                    continue;
                }
                if slots[sidx].conn_mode == CONN_WS {
                    reset_buf_shrink(ctx.rbuf);
                    if slots[sidx].rem_idx != -1 { take_rem(sidx); }
                    let _ = io_ring::consume_into(lease, ctx.rbuf);
                    bind_ctx_peer_cert(sidx);
                    let ws_rc = handle_ws_proactor_cold(ring, sidx, g, ctx, slots, rem_pool, ws_asm_pool, slot_ws_asm_idx, now_sec, tls_tx) { c => F(c); };
                    if ws_rc == 0 { close_conn(sidx, g); }
                    else if ws_rc < 0 { release_aux(sidx); }
                    ei += 1;
                    continue;
                }
                if slots[sidx].in_flight > 0 && !slots[sidx].is_h2 {
                    reset_buf_shrink(ctx.rbuf);
                    let _ = io_ring::consume_into(lease, ctx.rbuf);
                    if stash_rem(sidx, ctx.rbuf[..]) <= 0 || !io_ring::submit_recv(ring, sidx, g) {
                        close_conn(sidx, g);
                    }
                    ei += 1;
                    continue;
                }
                // `53B-TLS1`: P16 consecutive `EV_RECV` coalescing for same `(sidx, g)` into one TX batch!
                let has_coal = ei + 1 < nev && ev_kinds[ei + 1] == io_ring::EV_RECV &&
                               ev_slots[ei + 1] == sidx && ev_gens[ei + 1] == g;
                // CP-204 & `53B-TLS1`: Zero-copy H1 fast path directly over scoped `RxLease` kernel buffer
                // EVEN ON REQ-1 via inline `rx_view` `"PRI "` peek (0 `consume_into` `memcpy` on Churn!).
                if !has_coal && slots[sidx].rem_idx == -1 && !slots[sidx].is_h2 && slots[sidx].conn_mode == CONN_HTTP {
                    let rx_p = http_io::ior_rx_ptr(ring, ev_aux[ei], ev_lens[ei]);
                    if rx_p != 0 && ev_lens[ei] > 0 {
                        var h1_ok = slots[sidx].seen_data;
                        if !h1_ok && ev_lens[ei] >= 4 {
                            let rv = io_ring::rx_view(lease);
                            if rv.len >= 4 {
                                slots[sidx].seen_data = true;
                                if active_tls_ctx == 0 && rv[0..4] == "PRI " {
                                    slots[sidx].is_h2 = true;
                                    slots[sidx].h2_idx = bp_alloc(h2_pool, H2ConnState { .. }) as! i32;
                                } else {
                                    h1_ok = true;
                                }
                            }
                        }
                        if h1_ok {
                            ctx.rx_view_ptr = rx_p;
                            ctx.rx_view_len = ev_lens[ei];
                            process_h1_proactor(sidx, g, is_first_ev);
                            ctx.rx_view_ptr = 0;
                            ctx.rx_view_len = 0;
                            io_ring::release(lease);
                            ei += 1;
                            continue;
                        }
                    }
                }
                reset_buf_shrink(ctx.rbuf);
                if slots[sidx].rem_idx != -1 { take_rem(sidx); }
                let _ = io_ring::consume_into(lease, ctx.rbuf);
                while ei + 1 < nev && ev_kinds[ei + 1] == io_ring::EV_RECV &&
                      ev_slots[ei + 1] == sidx && ev_gens[ei + 1] == g &&
                      ctx.rbuf.len + ev_lens[ei + 1] <= 16384 {
                    ei += 1;
                    let nlease = io_ring::acquire_rx(ring, sidx, ev_aux[ei], ev_lens[ei]);
                    let _ = io_ring::consume_into(nlease, ctx.rbuf);
                }
                if !slots[sidx].seen_data && ctx.rbuf.len >= 4 {
                    slots[sidx].seen_data = true;
                    if active_tls_ctx == 0 && ctx.rbuf[0..4] == "PRI " {
                        slots[sidx].is_h2 = true;
                        slots[sidx].h2_idx = bp_alloc(h2_pool, H2ConnState { .. }) as! i32;
                    }
                }
                if slots[sidx].is_h2 {
                    finish_h2_rx(sidx, g);
                } else {
                    process_h1_proactor(sidx, g, is_first_ev);
                }
            } else if k == io_ring::EV_ACCEPT {
                if sidx >= slots.len {
                    slots.resize(sidx + 1, ConnSlot { .. });
                    slot_credits.resize(sidx + 1, ilp::credit_new(conn_credit_cap));
                    slot_tenants.resize(sidx + 1, 0);
                } else if slots[sidx].fd >= 0 {
                    release_aux(sidx);
                }
                var ssl_h: i64 = 0;
                if active_tls_ctx != 0 {
                    let th = tls_crypto::raw_conn_new(active_tls_ctx as! u64, 1, "", "");
                    if th == 0 {
                        io_ring::submit_close(ring, sidx, g);
                        ei += 1;
                        continue;
                    }
                    ssl_h = th as! i64;
                }
                slots[sidx] = ConnSlot { fd: sidx, gen: g, tls_ssl: ssl_h, last_rx_sec: now_sec, phase_start_sec: now_sec, tls_ready: ssl_h == 0, .. };
                ctx.w_metrics.active_conns += 1;
                slot_credits[sidx] = ilp::credit_new(conn_credit_cap);
                slot_tenants[sidx] = 0;
            } else if k == io_ring::EV_TLS_CTRL {
                if sidx >= 0 && sidx < slots.len && slots[sidx].fd >= 0 && slots[sidx].gen == g {
                    if !tls_handle_ctrl_cold(ring, sidx, g, ev_aux[ei], ev_lens[ei], slots, ktls_pool) {
                        close_conn(sidx, g);
                    }
                }
            } else if k == io_ring::EV_SEND_DONE {
                if sidx >= 0 && sidx < slots.len && slots[sidx].fd >= 0 && slots[sidx].gen == g {
                    if sidx < slot_credits.len {
                        let _ = ilp::credit_release(slot_credits[sidx], 1);
                    }
                    // rammux EXP-R3B: resume chunked H2 flow drain across `tx_cap` boundaries on EV_SEND_DONE!
                    if slots[sidx].is_h2 && slots[sidx].h2_idx >= 0 {
                        let hi = slots[sidx].h2_idx as i64;
                        if h2_pool.items[hi].flow.pending_bytes > 0 && h2_pool.items[hi].flow.conn_send_win > 0 {
                            ctx.wbuf.clear();
                            h2_drain_flow(h2_pool.items[hi].flow, h2fb_pool, ctx.wbuf, now_sec, max_h2_drain);
                            if ctx.wbuf.len > 0 {
                                if sidx < slot_credits.len { let _ = ilp::credit_acquire(slot_credits[sidx], 1); }
                                if !wire_submit_send(ring, sidx, g, slots[sidx].tls_ssl, ctx.wbuf[..], 0, tls_tx) {
                                    close_conn(sidx, g);
                                }
                            }
                        }
                    }
                    if slots[sidx].fd >= 0 && slots[sidx].gen == g && slots[sidx].recv_muted {
                        maybe_resume_recv(sidx, g);
                    }
                }
            } else if k == io_ring::EV_WAKE {
                if unlikely(ready_port_tid >= -1) {
                    let _, got_stop = mpoll<LiveServerStop>();
                    if got_stop { running = false; break; }
                }
                apply_gfork_wake();
            } else if k == io_ring::EV_CLOSE {
                if sidx >= 0 && sidx < slots.len && slots[sidx].gen == g {
                    release_aux(sidx);
                }
            }
            ei += 1;
        }
    }

    // Flush any final queued `submit_send_close` (e.g. `/quit` "bye" response) and unsub before freeing the ring.
    if db_engine == DB_GFORK && writer_tid >= 0 {
        unsub_gfork_writer(writer_tid, reply_tid, ring);
    }
    let _ = io_ring::wait(ring, ev_kinds, ev_slots, ev_gens, ev_aux, ev_lens, 25);
    for si in 0..slots.len {
        if slots[si].fd >= 0 || slots[si].tls_ssl != 0 || slots[si].ktls_idx >= 0 {
            release_aux(si);
        }
    }
    io_ring::ring_free(ring);
    if ctx.rdb_handle != 0 { sqlite::close(ctx.rdb_handle); }
    if ctx.wdb_handle != 0 { sqlite::close(ctx.wdb_handle); }
}

// Unified entrypoint: routes ALL HTTP/1.1, h2c, HTTPS (Handshake-Dropped kTLS + memory-BIO fallback),
// H2+TLS, WSS, and SSE workloads through `serve_worker_proactor` (`53B-TLS1` deleted `serve_worker_tls`!).
fn serve_worker_loop<F>(wid: i64, reply_tid: i64, host: const u8[:], req_port: i64, writer_tid: i64,
                        db_path: const u8[:], use_db: bool, allow_quit: bool, enable_gz: bool,
                        tls_ctx: i64, db_engine: i64 = 0, max_conns: i64 = 0,
                        tls_cert_path: const u8[:] = "", tls_key_path: const u8[:] = "",
                        tls_ca_path: const u8[:] = "", peer_tids: const i64[:] = [],
                        pin_workers: bool = false, reuseport_cpu_cbpf: bool = false,
                        n_workers: i64 = 1, ready_port_tid: i64 = READY_PORT_NONE) {
    if enable_gz {
        serve_worker_proactor<true>(wid, reply_tid, host, req_port, writer_tid, db_path, use_db, allow_quit, db_engine, 0, tls_ctx, max_conns, tls_cert_path, tls_key_path, tls_ca_path, peer_tids, pin_workers, reuseport_cpu_cbpf, n_workers, ready_port_tid) { c => F(c); };
    } else {
        serve_worker_proactor<false>(wid, reply_tid, host, req_port, writer_tid, db_path, use_db, allow_quit, db_engine, 0, tls_ctx, max_conns, tls_cert_path, tls_key_path, tls_ca_path, peer_tids, pin_workers, reuseport_cpu_cbpf, n_workers, ready_port_tid) { c => F(c); };
    }
}
