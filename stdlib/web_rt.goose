// Goose `web` platform runtime engine (`stdlib/web_rt.goose`):
//   - Thread-per-core slot-direct event loop (Linux `io_uring` SINGLE_ISSUER|DEFER_TASKRUN +
//     multishot poll, automatic `epoll` fallback, Windows `WSAPoll`, macOS/BSD `poll`) — ZERO `fd2slot` hash dict!
//   - Cache-line-dense `ConnSlot` (`#assert sizeof<ConnSlot> <= 64`)
//   - Non-blocking per-connection TX queue (`TxBuf` pool + `EV_WRITE`) eliminating blocking `poll(POLLOUT)` stalls
//   - HTTP/1.1 (`KnownHeaders`, `BodyPort`, `ChunkPort`, `gzip`) + HTTP/2 (`H2Req`, `H2_DATA` buffering,
//     `WINDOW_UPDATE`, multiplexed H2 SSE) + optional TLS 1.3 ALPN/kTLS (`--tls-cert`/`--tls-key`)
//   - Async SQLite WAL `writer_actor` with Linux `eventfd` wakeup (zero busy-spin) & Tier-1 `GOOSE_DEV_LISTEN_FD` handoff.
import std, os, fs, http, http_io, io_ring, ilp, sse, ws, binary, blake3, sim, storage_sim, gfork_core, crypto, log, gzip, zstd, brotli, sqlite, slot_pool, dictionary;

namespace web_rt;

const MAX_PENDING_WR:        i64 = 4096;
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
    tx_idx:      i32  = -1,
    h2_idx:      i32  = -1,
    h2_d_idx:    i32  = -1,
    in_flight:   i32  = 0,
    push_slot:   i32  = -1, // Active `sse::SharedStream` / WS push subscriber slot (-1 if none)
    last_rx_sec: u32  = 0,
    conn_mode:   u8   = 0,  // 0=HTTP, 1=SSE, 2=WS
    is_h2:       bool = false,
    h2_ready:    bool = false,
    seen_data:   bool = false,
    tls_ready:   bool = false,
    close_tx:    bool = false,
    recv_muted:  bool = false,
}
#assert sizeof<ConnSlot> <= 64, "ConnSlot must fit inside one 64-byte L1 cache line";

const H2_FLOW_MAX_STREAMS: i64 = 16;

// On-demand 256 KiB HTTP/2 flow-control queue buffer (allocated ONLY when a peer
// exhausts its flow-control window; 0 bytes on idle or fast H2 connections!).
struct H2FlowBuf {
    buf: u8[262144] = [0; 262144],
}

// RFC 9113 HTTP/2 outbound flow-control state (tiny fixed metadata; 0 bytes on HTTP/1.1!).
struct H2FlowState {
    conn_send_win:   i64      = http::H2_INIT_WIN,
    init_stream_win: i64      = http::H2_INIT_WIN,
    stalled_sec:     u32      = 0,
    buf_idx:         i32      = -1,
    n_pending:       i32      = 0,
    buf_len:         i32      = 0,
    pending_bytes:   i32      = 0,
    sids:            u32[16]  = [0; 16],
    offs:            i32[16]  = [0; 16],
    lens:            i32[16]  = [0; 16],
    wins:            i64[16]  = [0; 16],
    ends:            bool[16] = [false; 16],
}

// Combined per-HTTP/2-connection state (allocated ONLY for H2 connections; 0 bytes on HTTP/1.1).
struct H2ConnState {
    hpack: http::HpackTable = http::HpackTable { .. },
    flow:  H2FlowState      = H2FlowState { .. },
}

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
                    if fs.wins[i] + cum_delta > http::H2_MAX_WIN { return false; }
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
                fs.wins[i] += net_delta;
            }
        }
    }
    return true;
}

// Applies inbound RFC 9113 §6.9 WINDOW_UPDATE frame (`sid == 0` connection, `sid > 0` stream).
// Tracks pre-response stream window credits (`ends=false, lens=0`) and rejects 0-inc / overflow (> 2^31-1).
fn h2_apply_window_update(fs: H2FlowState&, fb_pool: bitmap_pool<H2FlowBuf>&, sid: u32, payload: const u8[:]) -> bool {
    if payload.len != 4 { return false; }
    let inc: i64 = (((payload[0] & 0x7F) as i64) << 24) | ((payload[1] as i64) << 16) |
                   ((payload[2] as i64) << 8) | payload[3];
    if inc <= 0 { return false; }
    if sid == 0 {
        if fs.conn_send_win + inc > http::H2_MAX_WIN { return false; }
        fs.conn_send_win += inc;
        return true;
    }
    for i in 0..(fs.n_pending as i64) {
        if fs.sids[i] == sid && (fs.lens[i] > 0 || !fs.ends[i]) {
            if fs.wins[i] + inc > http::H2_MAX_WIN { return false; }
            fs.wins[i] += inc;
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
    fs.wins[np] = fs.init_stream_win + inc;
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

// Drains queued outbound HTTP/2 DATA frames respecting both connection & per-stream peer windows.
// Preserves `stalled_sec` until all queued bytes finish so 1-byte WINDOW_UPDATE trickles cannot pin slots forever.
fn h2_drain_flow(fs: H2FlowState&, fb_pool: bitmap_pool<H2FlowBuf>&, w: u8[>..]&, now_sec: u32) {
    if fs.pending_bytes <= 0 || fs.buf_idx < 0 { fs.stalled_sec = 0; return; }
    let bi = fs.buf_idx as i64;
    for i in 0..(fs.n_pending as i64) {
        var ln = fs.lens[i] as i64;
        if ln <= 0 { continue; }
        var off = fs.offs[i] as i64;
        var swin = fs.wins[i];
        let sid = fs.sids[i];
        while ln > 0 && fs.conn_send_win > 0 && swin > 0 {
            let chunk = min(ln, min(http::H2_MAX_FRAME_SIZE, min(fs.conn_send_win, swin)));
            let is_last = (chunk == ln) && fs.ends[i];
            let fl: u8 = if is_last { http::H2_FLAG_END_STREAM } else { 0 };
            http::h2_write_frame(w, http::H2_DATA, fl, sid, fb_pool.items[bi].buf[off..off + chunk]);
            fs.conn_send_win -= chunk;
            swin -= chunk;
            off += chunk;
            ln -= chunk;
        }
        fs.offs[i] = off as! i32;
        fs.lens[i] = ln as! i32;
        fs.wins[i] = swin;
        if ln == 0 { fs.sids[i] = 0; }
    }
    h2_flow_compact(fs, fb_pool);
    if fs.pending_bytes > 0 && fs.stalled_sec == 0 { fs.stalled_sec = now_sec; }
}

// Writes HTTP/2 DATA frames for `sid` respecting RFC 9113 peer flow-control windows (including
// pre-response `WINDOW_UPDATE` credits), queueing any remainder up to `H2_MAX_PENDING_BYTES`.
fn h2_write_data_flow(fs: H2FlowState&, fb_pool: bitmap_pool<H2FlowBuf>&,
                      w: u8[>..]&, sid: u32, body: const u8[:], now_sec: u32) -> bool {
    // O(1) direct DATA fast path when no pending flow entries exist and the entire body fits in 1 frame + peer windows!
    if likely(fs.n_pending == 0 && body.len <= http::H2_MAX_FRAME_SIZE &&
              body.len <= fs.conn_send_win && body.len <= fs.init_stream_win) {
        http::h2_write_frame(w, http::H2_DATA, http::H2_FLAG_END_STREAM, sid, body);
        fs.conn_send_win -= body.len;
        return true;
    }
    var swin = fs.init_stream_win;
    for i in 0..(fs.n_pending as i64) {
        if fs.sids[i] == sid && fs.lens[i] == 0 && !fs.ends[i] {
            swin = fs.wins[i];
            fs.sids[i] = 0;
            fs.ends[i] = true;
            break;
        }
    }
    if body.len == 0 {
        http::h2_write_frame(w, http::H2_DATA, http::H2_FLAG_END_STREAM, sid, body);
        return true;
    }
    var off: i64 = 0;
    while off < body.len && fs.conn_send_win > 0 && swin > 0 {
        let chunk = min(body.len - off, min(http::H2_MAX_FRAME_SIZE, min(fs.conn_send_win, swin)));
        let fl: u8 = if off + chunk == body.len { http::H2_FLAG_END_STREAM } else { 0 };
        http::h2_write_frame(w, http::H2_DATA, fl, sid, body[off..off + chunk]);
        fs.conn_send_win -= chunk;
        swin -= chunk;
        off += chunk;
    }
    let rem = body.len - off;
    if rem > 0 {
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
        fs.wins[np] = swin;
        fs.ends[np] = true;
        fs.n_pending = (np + 1) as! i32;
        fs.buf_len = (bl + rem) as! i32;
        fs.pending_bytes = (fs.pending_bytes + rem) as! i32;
        if fs.stalled_sec == 0 { fs.stalled_sec = now_sec; }
    }
    return true;
}

pure fn should_evict_conn(sl: const ConnSlot&, h2_stalled_sec: u32, now_sec: u32,
                          slowloris_sec: u32, idle_sec: u32) -> bool {
    // Stage 53A (`CP-207b`): Long-lived live SSE/WebSocket push connections are exempt from HTTP idle/slowloris sweep!
    if sl.conn_mode == CONN_SSE || sl.conn_mode == CONN_WS { return false; }
    let age: u32 = if now_sec >= sl.last_rx_sec { now_sec - sl.last_rx_sec } else { 0 };
    let slow_hdr = sl.in_flight == 0 && (!sl.seen_data || sl.rem_idx >= 0 || sl.h2_d_idx >= 0) && age > slowloris_sec;
    let idle_ka = sl.in_flight == 0 && sl.h2_d_idx < 0 && age > idle_sec;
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

// Allocated from `tx_pool` ONLY when a non-blocking send returns partial / EAGAIN (256 KiB cap).
struct TxBuf {
    off: i64        = 0,
    len: i64        = 0,
    buf: u8[262144] = [0; 262144],
}

// Allocated from `h2_data_pool` ONLY for HTTP/2 requests carrying DATA frames (`POST /echo`, `POST /api/...`).
struct H2StreamReq {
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
    reply_tid: i64     = -2, // -2 = no reply; -1 = main thread; >=0 = worker thread
    wake_ring: i64     = -1,
    tag:       i64     = 0,
    op:        u8      = gfork_core::OP_PUT,
    table_id:  u8      = 1,
    k_len:     i32     = 0,
    v_len:     i32     = 0,
    key:       u8[128] = [0; 128],
    val:       u8[512] = [0; 512],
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
                                                    chunk[ko..ke], chunk[ke..ve], true);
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
fn gfork_writer_step<D>(core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&, max_batch: i64 = 64) -> i64 {
    let lim = clamp(max_batch, 1, gfork_core::WORKER_RING_CAP);
    var reqs: GforkWriteReq[>..] = [];
    var cur_used: i64 = gfork_core::WAL_PAGE_HDR;
    var wal_need: i64 = 0;
    for _ in 0..lim {
        let req, got = mpoll<GforkWriteReq>();
        if !got { break; }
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

// Stage 53A (`CP-207b`): Background `DB_GFORK` single-writer actor spawned by `#platform web(db = true)`!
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
    let cfg = gfork_core::CoreConfig { wal_zone_bytes: 524288, .. };
    if gfork_core::open_direct(core, dev, s, dir_s, path_s, cfg, !existed) {
        var active = true;
        while active {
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
            if stop { active = false; break; }
            let n = gfork_writer_step(core, dev, s, 64);
            if n == 0 { sleep_ms(1); }
        }
        storage_sim::direct_close(dev);
    }
}

fn unsub_gfork_writer(writer_tid: i64, worker_tid: i64, wake_ring: i64) {
    if writer_tid < 0 || wake_ring <= 0 { return; }
    let _ = mput(writer_tid, GforkWriterUnsub { worker_tid: worker_tid, wake_ring: wake_ring });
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
    let idx = gfork_core::arena_index_find(rep.buckets, rep.recs[..], rep.arena[..], table_id, key, false);
    if idx < 0 { return false, true; }
    let rec = rep.recs[idx];
    if rec.deleted { return false, true; }
    out.append(rep.arena[rec.v_off..rec.v_off + rec.v_len]);
    return true, true;
}

// Attempts immediate causal RYW lookup; if replica lags `min_lsn`, parks request in `parked` for `EV_WAKE` resume!
// Returns `(found, immediate_fresh, parked_ok)` — if `!immediate_fresh && !parked_ok`, caller MUST reply 503/400 (never hang!).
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

// ---- Stage 41A: RFC 6455 §4.2.1 WebSocket Upgrade & Credit-Paced SharedPage Push ----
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
    // RFC 6455 §4.2.1: 16-byte nonce Base64-encoded is ALWAYS 24 chars ending in "==".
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
    // Enforce RFC 6455 §4.2.1: GET method + Connection: Upgrade + Upgrade: websocket + 24-char Base64 key!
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
    ws_append_accept_101(req_buf[k_off..k_off + k_len], wbuf);
    return true;
}

// Stage 53A (`CP-196r` / `CP-207b`): RFC 6455 §5.1 inbound client-to-server masked frame decoder!
// Enforces `f.masked == true`, unfragmented `f.fin && opcode != OP_CONT`, valid CLOSE payload (0 or >=2 B),
// unmasks via SIMD `ws::mask_payload`, auto-replies PONG on PING and CLOSE on CLOSE.
fn ws_decode_inbound(buf: const u8[:], out_opcode: u8&, out_payload: u8[>..]&, reply_wbuf: u8[>..]&) -> i64 {
    out_opcode = 0;
    out_payload.clear();
    let f, consumed = ws::parse_frame(buf);
    if consumed <= 0 { return consumed; }
    if !f.masked || !f.fin || f.opcode == ws::OP_CONT { return -1; }
    if f.opcode == ws::OP_CLOSE && f.pay_len == 1 { return -1; } // RFC 6455 §5.5.1: close body must be 0 or >=2 B
    out_opcode = f.opcode;
    if f.pay_len > 0 {
        out_payload.append(buf[f.pay_off..f.pay_off + f.pay_len]);
        ws::mask_payload(out_payload[..], f.mask);
    }
    if f.opcode == ws::OP_PING {
        ws::write_frame(reply_wbuf, ws::OP_PONG, out_payload[..]);
        out_payload.clear();
    } else if f.opcode == ws::OP_CLOSE {
        ws::write_frame(reply_wbuf, ws::OP_CLOSE, out_payload[..]);
        return -2;
    }
    return consumed;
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
    h2_from_buf:  bool                          = false,
    h2_flow_on:   bool                          = false,
    h2_has_body:  bool                          = false,
    h2_fast_win:  i64                           = -1,
    h2_fast_sent: i64                           = 0,
    keep_alive:   bool                          = true,
    accept_enc:   u8                            = 0,
    enable_gz:    bool                          = false,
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
    rbuf:         u8[>..]                       = [],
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
    push_scopes:  PushSlotScope[>..]            = [],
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
    if !c.is_h2 { let b = ctx_h1_buf(c); return b[c.b_off..c.b_off + c.b_len]; }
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
                         body_len: i64, enc: u8 = 0, gfork_lsn: u64 = 0) {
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
    http::h2_write_frame(w, http::H2_HEADERS, http::H2_FLAG_END_HEADERS, sid, hblk);
}

// Writes one HTTP/2 response (HEADERS + 16 KiB DATA frames, optional `content-encoding`, `vary`, & `x-gfork-lsn`).
fn h2_reply(w: u8[>..]&, hblk: u8[>..]&, sid: u32, status: i64, ctype: const u8[:], body: const u8[:], enc: u8 = 0, gfork_lsn: u64 = 0) {
    h2_write_resp_headers(w, hblk, sid, status, ctype, body.len, enc, gfork_lsn);
    h2_write_data_frames(w, sid, body);
}

fn h2_reply_ctx(ctx: Ctx&, w: u8[>..]&, status: i64, ctype: const u8[:], body: const u8[:], enc: u8 = 0) {
    if !ctx.h2_flow_on {
        h2_reply(w, ctx.h2_hblk, ctx.h2_sid, status, ctype, body, enc, ctx.gfork_lsn);
        return;
    }
    h2_write_resp_headers(w, ctx.h2_hblk, ctx.h2_sid, status, ctype, body.len, enc, ctx.gfork_lsn);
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
    var enc: u8 = http::ENC_NONE;
    if ctx.enable_gz && ctx.accept_enc != http::ENC_NONE && ctx.h2_body.len >= 512 &&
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
        h2_write_resp_headers(w, ctx.h2_hblk, ctx.h2_sid, status, ctype, ctx.h2_body.len, 0, ctx.gfork_lsn);
        if ctx.h2_flow_on {
            ctx.h2_has_body = true;
        } else {
            h2_write_data_frames(w, ctx.h2_sid, ctx.h2_body[..]);
        }
        return;
    }
    let payload = if enc != http::ENC_NONE { ctx.gz_buf[..] } else { ctx.h2_body[..] };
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
    if ctx.is_h2 {
        http::abort_response(port);
        h2_reply_ctx(ctx, w, status, ctype, body);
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
    http::abort_response(port);
    ctx.upgrade_mode = CONN_SSE;
    ctx.keep_alive = true;
    if ctx.is_h2 {
        ctx.h2_hblk.clear();
        http::hpack_encode_response(ctx.h2_hblk, 200, "text/event-stream", -1);
        http::hpack_encode_int(ctx.h2_hblk, 24, 4, 0); // cache-control
        http::hpack_encode_str(ctx.h2_hblk, "no-cache");
        if enc != http::ENC_NONE {
            http::hpack_encode_int(ctx.h2_hblk, 26, 4, 0); // content-encoding
            http::hpack_encode_str(ctx.h2_hblk, http::encoding_name(enc));
        }
        if ctx.gfork_lsn > 0 {
            var lsn_s: u8[>..] = [];
            format(lsn_s, ctx.gfork_lsn);
            http::hpack_encode_int(ctx.h2_hblk, 0, 4, 0);
            http::hpack_encode_str(ctx.h2_hblk, "x-gfork-lsn");
            http::hpack_encode_str(ctx.h2_hblk, lsn_s[..]);
        }
        http::h2_write_frame(w, http::H2_HEADERS, http::H2_FLAG_END_HEADERS, ctx.h2_sid, ctx.h2_hblk);
        var d_off: i64 = 0;
        while d_off < initial_data.len {
            let take = min(initial_data.len - d_off, http::H2_MAX_FRAME_SIZE);
            http::h2_write_frame(w, http::H2_DATA, 0, ctx.h2_sid, initial_data[d_off..d_off + take]);
            d_off += take;
        }
        return;
    }
    http::write_sse_headers_ext(w, enc, ctx.gfork_lsn);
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
    let up = req_header(ctx, "upgrade");
    let cn = req_header(ctx, "connection");
    let orig = req_header(ctx, "origin");
    let host = req_header(ctx, "host");
    if !ws_origin_matches(orig, allowed_origin, host) {
        send_bytes(ctx, port, w, 403, "text/plain", "forbidden websocket origin");
        return false;
    }
    if ctx_method(ctx) != "GET" || key.len != 24 || !contains_token_ci(up, "websocket") ||
       !contains_token_ci(cn, "upgrade") || !valid_ws_key_b64(key) {
        send_bytes(ctx, port, w, 400, "text/plain", "invalid websocket upgrade");
        return false;
    }
    http::abort_response(port);
    ws_append_accept_101(key, w);
    ctx.upgrade_mode = CONN_WS;
    ctx.keep_alive = true;
    return true;
}

// Stage 53A (`CP-207b`): RFC 9110 `Range: bytes=start-end` / `bytes=start-` / `bytes=-suffix` fail-closed parser!
// Returns `(start, end_inclusive, ok)`.
pure fn parse_http_range(hdr: const u8[:], total_len: i64) -> i64, i64, bool {
    if total_len <= 0 || hdr.len < 7 || hdr[0..6] != "bytes=" { return 0, -1, false; }
    let spec = hdr[6..];
    if find_byte(spec, ',') >= 0 { return 0, -1, false; } // single-range strict fail-closed
    let dash = find_byte(spec, '-');
    if dash < 0 { return 0, -1, false; }
    let lo_s = spec[0..dash];
    let hi_s = spec[dash + 1..];
    if lo_s.len == 0 {
        if hi_s.len == 0 { return 0, -1, false; }
        let suf, ok_s = parse_int(hi_s);
        if !ok_s || suf <= 0 { return 0, -1, false; }
        let st = if suf >= total_len { 0 } else { total_len - suf };
        return st, total_len - 1, true;
    }
    let st, ok_lo = parse_int(lo_s);
    if !ok_lo || st < 0 || st >= total_len { return 0, -1, false; }
    if hi_s.len == 0 { return st, total_len - 1, true; }
    let en, ok_hi = parse_int(hi_s);
    if !ok_hi || en < st { return 0, -1, false; }
    return st, min(en, total_len - 1), true;
}

// Stage 53A (`CP-207b` + `53A-SEC-P0` WEB-04): HTTP/1.1 `ETag` `304` + `206`/`416` responder (CRLF-safe!).
fn send_range_or_etag(ctx: Ctx&, port: linear http::ResponsePort, w: u8[>..]&,
                      ctype: const u8[:], etag: const u8[:], data: const u8[:]) {
    let safe_ctype: const u8[:] = if find_byte(ctype, '\r') < 0 && find_byte(ctype, '\n') < 0 { ctype } else { "application/octet-stream" };
    let safe_etag: const u8[:] = if find_byte(etag, '\r') < 0 && find_byte(etag, '\n') < 0 { etag } else { "" };
    if ctx.is_h2 {
        send_bytes(ctx, port, w, 200, safe_ctype, data);
        return;
    }
    let inm = req_header(ctx, "if-none-match");
    if safe_etag.len > 0 && inm.len > 0 && inm == safe_etag {
        http::abort_response(port);
        format(w, "HTTP/1.1 304 Not Modified\r\nETag: ", safe_etag, "\r\nContent-Length: 0\r\nConnection: ",
               if ctx.keep_alive { "keep-alive" } else { "close" }, "\r\n\r\n");
        return;
    }
    let rng = req_header(ctx, "range");
    if rng.len > 0 {
        let st, en, ok_r = parse_http_range(rng, data.len);
        http::abort_response(port);
        if !ok_r {
            format(w, "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */", data.len,
                   "\r\nContent-Length: 0\r\nConnection: ",
                   if ctx.keep_alive { "keep-alive" } else { "close" }, "\r\n\r\n");
            return;
        }
        let slice = data[st..en + 1];
        format(w, "HTTP/1.1 206 Partial Content\r\nContent-Type: ", safe_ctype,
               "\r\nAccept-Ranges: bytes\r\nContent-Range: bytes ", st, "-", en, "/", data.len);
        if safe_etag.len > 0 { format(w, "\r\nETag: ", safe_etag); }
        format(w, "\r\nContent-Length: ", slice.len, "\r\nConnection: ",
               if ctx.keep_alive { "keep-alive" } else { "close" }, "\r\n\r\n");
        w.append(slice);
        return;
    }
    if safe_etag.len > 0 {
        http::abort_response(port);
        format(w, "HTTP/1.1 200 OK\r\nContent-Type: ", safe_ctype, "\r\nAccept-Ranges: bytes\r\nETag: ", safe_etag,
               "\r\nContent-Length: ", data.len, "\r\nConnection: ",
               if ctx.keep_alive { "keep-alive" } else { "close" }, "\r\n\r\n");
        w.append(data);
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

// Shared handler dispatch with optional CoDel+Gradient2 + `ilp::DbrRope` load shedding (`shed_on = false` -> 0 overhead).
// When `ctx.paused == true` (async DB write), completion is deferred to the `WriteAck` drain path!
fn dispatch_with_shedder<F>(ctx: Ctx&, shed_on: bool, shedder: ilp::LoadShedder&, path: const u8[:]) {
    ctx.shed_tracked = false;
    ctx.shed_fast_fail = false;
    ctx.shed_admit_ns = 0;
    if !shed_on {
        F(ctx);
        return;
    }
    if ctx.dbr_on {
        ctx.dbr_seq += 1;
        if !ilp::dbr_admit(ctx.dbr_rope, path, ctx.dbr_priority_hi, ctx.dbr_seq) {
            send_503_retry_after(ctx, ctx.wbuf, 1, "overloaded");
            return;
        }
    }
    dispatch_after_dbr(ctx, shedder, path) { c => F(c); };
}

// Variant accepting an explicit cross-thread shared `ilp::DbrRope` alongside `LoadShedder` (single DBR check!).
fn dispatch_with_shedder_dbr<F>(ctx: Ctx&, shed_on: bool, shedder: ilp::LoadShedder&,
                                rope: const ilp::DbrRope&, path: const u8[:],
                                priority_hi: bool = false) {
    ctx.shed_tracked = false;
    ctx.shed_fast_fail = false;
    ctx.shed_admit_ns = 0;
    if !shed_on {
        F(ctx);
        return;
    }
    ctx.dbr_seq += 1;
    if !ilp::dbr_admit(rope, path, priority_hi, ctx.dbr_seq) {
        send_503_retry_after(ctx, ctx.wbuf, 1, "overloaded");
        return;
    }
    dispatch_after_dbr(ctx, shedder, path) { c => F(c); };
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
fn set_gfork_lsn(c: Ctx&, lsn: u64) { c.gfork_lsn = lsn; }
pure fn accept_encoding(c: const Ctx&) -> u8 = c.accept_enc;
pure fn is_draining(c: const Ctx&) -> bool = c.draining;

fn datastar_count(c: Ctx&) -> i64, bool {
    return sse::datastar_parse_count(ctx_query(c), c.scratch);
}

fn signals<T>(c: Ctx&, out: T&, param_name: const u8[:] = "", strict: bool = true) -> bool {
    return sse::signals<T>(ctx_method(c), ctx_query(c), ctx_body(c), out, c.scratch, param_name, strict);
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
fn append_json_str_esc(out: u8[>..]&, s: const u8[:]) {
    let h = "0123456789abcdef";
    for c in s {
        if c == '"' || c == '\\' { out.push('\\'); out.push(c); }
        else if c == '\n' { out.append("\\n"); }
        else if c == '\r' { out.append("\\r"); }
        else if c == '\t' { out.append("\\t"); }
        else if c < 32 { out.append("\\u00"); out.push(h[c >> 4]); out.push(h[c & 15]); }
        else { out.push(c); }
    }
}
trusted fn connect_json_err(r: linear Ctx&, code: const u8[:], msg: const u8[:]) {
    let port = http::open_response(r.conn_fd);
    var b: u8[>..] = [];
    b.append("{\"code\":\"");
    append_json_str_esc(b, code);
    b.append("\",\"message\":\"");
    append_json_str_esc(b, msg);
    b.append("\"}");
    send_bytes(r, port, r.wbuf, 400, "application/json", b[..]);
}

struct ServerCfg {
    port:              i64  = 8080,
    workers:           i64  = 1,
    db_engine:         i64  = 0, // 0 = sqlite, 1 = gfork, 2 = shadow
    allow_quit:        bool = false,
    use_db:            bool = false,
    enable_gz:         bool = false,
    host:              u8[] = "127.0.0.1",
    db_path:           u8[] = "",
    tls_cert:          u8[] = "",
    tls_key:           u8[] = "",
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
// Stage 53A (`CP-199`/`S4a`/`CP-207b`): Cold helpers factored OUT of `serve_worker_proactor`
// so the hot HTTP/1.1 `EV_RECV` loop stays `<16 KiB` L1i-resident!
#cold
fn sweep_idle_conns_cold(slots: ConnSlot[>..]&, h2_pool: bitmap_pool<H2ConnState>&,
                         now_sec: u32, slowloris_sec: u32, idle_sec: u32,
                         out_close: i64[>..]&) {
    out_close.clear();
    for si in 0..slots.len {
        if slots[si].fd < 0 { continue; }
        let hi = slots[si].h2_idx as i64;
        let h2_st: u32 = if hi >= 0 { h2_pool.items[hi].flow.stalled_sec } else { 0 };
        if should_evict_conn(slots[si], h2_st, now_sec, slowloris_sec, idle_sec) {
            out_close.push(si);
        }
    }
}

// Returns `1` (keep open), `0` (caller must `close_conn`), or `-1` (already submitted `send_close`, caller must `release_aux` only!).
#cold
fn handle_ws_proactor_cold<F>(ring: i64, sidx: i64, g: i64, ctx: Ctx&,
                              slots: ConnSlot[>..]&, rem_pool: bitmap_pool<RemBuf>&,
                              now_sec: u32) -> i32 {
    ctx.wbuf.clear();
    var pos: i64 = 0;
    var should_close = false;
    while pos < ctx.rbuf.len {
        var op: u8 = 0;
        let used = ws_decode_inbound(ctx.rbuf[pos..], op, ctx.ws_in_payload, ctx.wbuf);
        if used == 0 { break; }
        if used == -1 { should_close = true; break; }
        if used == -2 { should_close = true; pos = ctx.rbuf.len; break; }
        pos += used;
        slots[sidx].last_rx_sec = now_sec;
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
    if !should_close && pos < ctx.rbuf.len {
        let tail = ctx.rbuf[pos..];
        if tail.len > 16384 {
            should_close = true;
        } else {
            if slots[sidx].rem_idx < 0 {
                slots[sidx].rem_idx = bp_alloc(rem_pool, RemBuf { .. }) as! i32;
            }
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
    if should_close {
        if ctx.wbuf.len > 0 {
            let _ = io_ring::submit_send_close(ring, sidx, g, ctx.wbuf[..]);
            return -1; // Already submitted send+close; caller releases aux without double-closing!
        }
        return 0;
    }
    if ctx.wbuf.len > 0 {
        if !io_ring::submit_send_recv(ring, sidx, g, ctx.wbuf[..]) { return 0; }
    } else {
        if !io_ring::submit_recv(ring, sidx, g) { return 0; }
    }
    return 1;
}

#cold
fn drain_gfork_wake_cold(ring: i64, ctx: Ctx&, gfork_rep: GforkReadReplica&, slots: ConnSlot[>..]&,
                         slot_credits: ilp::CreditWindow[>..]&,
                         h2_pool: bitmap_pool<H2ConnState>&, h2fb_pool: bitmap_pool<H2FlowBuf>&,
                         shedder: ilp::LoadShedder&, now_sec: u32,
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
                        // Only send H1 chunked frames to HTTP/1.1 `CONN_SSE` sockets (never corrupt H2!)
                        // AND enforce per-frame `(f_ten, f_top)` tenant/topic isolation (`53A-SEC-P0` POL-03)!
                        if slots[si].fd < 0 || slots[si].conn_mode != CONN_SSE || slots[si].is_h2 { continue; }
                        let slot_sc = if si < ctx.push_scopes.len { ctx.push_scopes[si] } else { PushSlotScope {} };
                        if !push_fanout_allowed(slot_sc, f_ten, f_top) { continue; }
                        if f_ten == 0 && f_top == 0 && (slot_sc.tenant_id != 0 || slot_sc.topic_hash != 0) { continue; }
                        if si < slot_credits.len && ilp::credit_acquire(slot_credits[si], 1) {
                            if !io_ring::submit_send(ring, si, slots[si].gen, ctx.wbuf[..]) {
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
                            if !io_ring::submit_send_shared(ring, si, slots[si].gen, sp, SHARED_WS_SCOPED_HDR, pay_len) {
                                let _ = ilp::credit_release(slot_credits[si], 1);
                            }
                        }
                    }
                }
                shared_release(sp);
                continue;
            }
            // Unscoped frozen RFC 6455 WS SharedPage: fail-closed, deliver ONLY to unscoped `CONN_WS` slots!
            for si in 0..slots.len {
                if slots[si].fd < 0 || slots[si].conn_mode != CONN_WS { continue; }
                let slot_sc = if si < ctx.push_scopes.len { ctx.push_scopes[si] } else { PushSlotScope {} };
                if slot_sc.tenant_id != 0 || slot_sc.topic_hash != 0 { continue; }
                if si < slot_credits.len {
                    let _ = send_shared_page(ring, si, slots[si].gen, sp, slot_credits[si]);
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
            let body: const u8[:] = if found { ctx.scratch[..] } else { "not found" };
            if pr.is_h2 {
                let hi = slots[cidx].h2_idx as i64;
                if hi >= 0 {
                    h2_write_resp_headers(ctx.wbuf, ctx.h2_hblk, pr.h2_sid, st_code,
                                          "application/octet-stream", body.len, http::ENC_NONE, gfork_rep.applied_lsn);
                    if cidx < slot_credits.len { let _ = ilp::credit_acquire(slot_credits[cidx], 1); }
                    if !h2_write_data_flow(h2_pool.items[hi].flow, h2fb_pool, ctx.wbuf, pr.h2_sid, body, now_sec) ||
                       !io_ring::submit_send(ring, cidx, pr.gen, ctx.wbuf[..]) {
                        out_close.push(cidx);
                    } else {
                        out_resumed.push(cidx);
                    }
                } else {
                    h2_reply(ctx.wbuf, ctx.h2_hblk, pr.h2_sid, st_code, "application/octet-stream",
                             body, http::ENC_NONE, gfork_rep.applied_lsn);
                    if cidx < slot_credits.len { let _ = ilp::credit_acquire(slot_credits[cidx], 1); }
                    if !io_ring::submit_send(ring, cidx, pr.gen, ctx.wbuf[..]) { out_close.push(cidx); }
                    else { out_resumed.push(cidx); }
                }
            } else {
                format(ctx.wbuf, "HTTP/1.1 ", if found { "200 OK" } else { "404 Not Found" },
                       "\r\nContent-Type: application/octet-stream\r\nX-Gfork-LSN: ", gfork_rep.applied_lsn,
                       "\r\nContent-Length: ", body.len, "\r\nConnection: ",
                       if pr.keep_alive { "keep-alive" } else { "close" }, "\r\n\r\n");
                if body.len > 0 { ctx.wbuf.append(body); }
                if !pr.keep_alive {
                    let _ = io_ring::submit_send_close(ring, cidx, pr.gen, ctx.wbuf[..]);
                    out_release.push(cidx);
                } else {
                    if cidx < slot_credits.len { let _ = ilp::credit_acquire(slot_credits[cidx], 1); }
                    if !io_ring::submit_send(ring, cidx, pr.gen, ctx.wbuf[..]) { out_close.push(cidx); }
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
                               !io_ring::submit_send(ring, cidx, target_gen, ctx.wbuf[..]) {
                                out_close.push(cidx);
                            } else {
                                out_resumed.push(cidx);
                            }
                        } else {
                            h2_reply(ctx.wbuf, ctx.h2_hblk, h2_sid, st_code, "application/json",
                                     ctx.scratch[..], http::ENC_NONE, ack.lsn);
                            if cidx < slot_credits.len { let _ = ilp::credit_acquire(slot_credits[cidx], 1); }
                            if !io_ring::submit_send(ring, cidx, target_gen, ctx.wbuf[..]) { out_close.push(cidx); }
                            else { out_resumed.push(cidx); }
                        }
                    } else {
                        format(ctx.wbuf, "HTTP/1.1 ", if ack.ok { "201 Created" } else { "500 Internal Server Error" },
                               "\r\nContent-Type: application/json\r\nX-Gfork-LSN: ", ack.lsn,
                               "\r\nContent-Length: ", ctx.scratch.len, "\r\nConnection: ",
                               if ka { "keep-alive" } else { "close" }, "\r\n\r\n");
                        ctx.wbuf.append(ctx.scratch[..]);
                        if !ka {
                            let _ = io_ring::submit_send_close(ring, cidx, target_gen, ctx.wbuf[..]);
                            out_release.push(cidx);
                        } else {
                            if cidx < slot_credits.len { let _ = ilp::credit_acquire(slot_credits[cidx], 1); }
                            if !io_ring::submit_send(ring, cidx, target_gen, ctx.wbuf[..]) { out_close.push(cidx); }
                            else { out_resumed.push(cidx); }
                        }
                    }
                }
            }
        }
    }
}

#hot
fn serve_worker_proactor<const GZ: bool, F>(wid: i64, reply_tid: i64, host: const u8[:], req_port: i64,
                                            writer_tid: i64, db_path: const u8[:], use_db: bool,
                                            allow_quit: bool, db_engine: i64 = 0,
                                            slowloris_override_sec: i64 = 0) {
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

    // CP-204 (`V1`): Configurable L2-fit `64x4K` compact-RSS ring (`GOOSE_COMPACT_RSS=1` cuts HWM ~20%!).
    let compact_rss = env_i64_or("GOOSE_COMPACT_RSS", 0, 0, 1) != 0;
    let def_slots, def_rx_bufs, def_rx_sz = compact_ring_dims(compact_rss, TARGET_OS == "windows");
    let rx_bufs = env_i64_or("GOOSE_RX_BUFS", def_rx_bufs, 32, 4096);
    let rx_sz = env_i64_or("GOOSE_RX_BUF_SIZE", def_rx_sz, 2048, 65536);
    let ring = io_ring::ring_new(def_slots, rx_bufs, rx_sz);
    assert(ring > 0);
    let tx_cap = env_i64_or("GOOSE_TX_CAP", 262144, 4096, 67108864);
    let _ = io_ring::set_tx_cap(ring, tx_cap);
    let slowloris_sec = (if slowloris_override_sec > 0 { slowloris_override_sec }
                         else { env_i64_or("GOOSE_SLOWLORIS_SEC", SLOWLORIS_TIMEOUT_SEC as i64, 1, 3600) }) as! u32;
    let idle_sec = env_i64_or("GOOSE_IDLE_SEC", IDLE_TIMEOUT_SEC as i64, 1, 86400) as! u32;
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
    let bound_port = io_ring::local_port(ring);
    if wid == 0 {
        print("READY ", bound_port, " backend=", io_ring::backend_name(ring));
    }

    var slots: ConnSlot[>..] = [];
    let conn_credit_cap = env_i64_or("GOOSE_CONN_CREDIT", 64, 1, 4096);
    var slot_credits: ilp::CreditWindow[>..] = [];
    var slot_tenants: u64[>..] = [];
    var cold_close: i64[>..] = [];
    var cold_release: i64[>..] = [];
    var cold_resumed: i64[>..] = [];
    var gfork_rep = GforkReadReplica {};
    if db_engine == DB_GFORK && writer_tid >= 0 {
        let _ = mput(writer_tid, GforkWriterSub { worker_tid: reply_tid, wake_ring: ring });
    }
    var rem_pool = bitmap_pool<RemBuf> {};
    var h2_pool = bitmap_pool<H2ConnState> {};
    var h2fb_pool = bitmap_pool<H2FlowBuf> {};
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
    let boot_ns: i64 = clock_ns();
    var now_sec: u32 = 1;
    var last_sweep_sec: u32 = 1;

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
            h2_flow_release(h2_pool.items[hi].flow, h2fb_pool);
            bp_free(h2_pool, hi);
            slots[sidx].h2_idx = -1;
        }
        let di = slots[sidx].h2_d_idx as i64;
        if di >= 0 {
            bp_free(h2d_pool, di);
            slots[sidx].h2_d_idx = -1;
        }
        if slots[sidx].push_slot >= 0 {
            slots[sidx].push_slot = -1;
        }
        slots[sidx].conn_mode = CONN_HTTP;
        slots[sidx].fd = -1;
        slots[sidx].in_flight = 0;
        slots[sidx].is_h2 = false;
        slots[sidx].h2_ready = false;
        slots[sidx].seen_data = false;
        slots[sidx].recv_muted = false;
        if sidx < slot_credits.len { slot_credits[sidx] = ilp::credit_new(conn_credit_cap); }
        if sidx < slot_tenants.len { slot_tenants[sidx] = 0; }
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

    fn dispatch_h2_inline(sidx: i64, sid: u32, accept_enc: u8) -> bool {
        let hi = slots[sidx].h2_idx as i64;
        ctx.is_h2 = true;
        ctx.h2_from_buf = false;
        ctx.h2_flow_on = true;
        ctx.h2_has_body = false;
        ctx.h2_fast_win = if h2_pool.items[hi].flow.n_pending == 0 {
            min(h2_pool.items[hi].flow.conn_send_win, h2_pool.items[hi].flow.init_stream_win)
        } else { -1 };
        ctx.h2_fast_sent = 0;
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
        ctx.upgrade_mode = CONN_HTTP;
        ctx.ws_opcode = 0;
        let p = ctx_path(ctx);
        dispatch_with_shedder(ctx, shed_on, shedder, p) { c => F(c); };
        if ctx.upgrade_mode != CONN_HTTP { slots[sidx].conn_mode = ctx.upgrade_mode; }
        ctx.h2_flow_on = false;
        if ctx.h2_fast_sent > 0 {
            h2_pool.items[hi].flow.conn_send_win -= ctx.h2_fast_sent;
            ctx.h2_fast_sent = 0;
        }
        ctx.h2_fast_win = -1;
        var flow_ok = true;
        if ctx.h2_has_body {
            flow_ok = h2_write_data_flow(h2_pool.items[hi].flow, h2fb_pool, ctx.wbuf, sid, ctx.h2_body[..], now_sec);
            ctx.h2_has_body = false;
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
        ctx.h2_fast_win = if h2_pool.items[hi].flow.n_pending == 0 {
            min(h2_pool.items[hi].flow.conn_send_win, h2_pool.items[hi].flow.init_stream_win)
        } else { -1 };
        ctx.h2_fast_sent = 0;
        ctx.h2_sid = h2r.sid;
        ctx.keep_alive = true;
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
        dispatch_with_shedder(ctx, shed_on, shedder, path) { c => F(c); };
        if ctx.upgrade_mode != CONN_HTTP { slots[sidx].conn_mode = ctx.upgrade_mode; }
        ctx.h2_flow_on = false;
        if ctx.h2_fast_sent > 0 {
            h2_pool.items[hi].flow.conn_send_win -= ctx.h2_fast_sent;
            ctx.h2_fast_sent = 0;
        }
        ctx.h2_fast_win = -1;
        var flow_ok = true;
        if ctx.h2_has_body {
            flow_ok = h2_write_data_flow(h2_pool.items[hi].flow, h2fb_pool, ctx.wbuf, h2r.sid, ctx.h2_body[..], now_sec);
            ctx.h2_has_body = false;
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
                if (fh.flags & http::H2_FLAG_ACK) != 0 {
                    if payload.len != 0 { return -1; }
                } else {
                    if !h2_apply_settings(h2_pool.items[hi].flow, payload) { return -1; }
                    http::h2_write_frame(ctx.wbuf, http::H2_SETTINGS, http::H2_FLAG_ACK, 0, "");
                    h2_drain_flow(h2_pool.items[hi].flow, h2fb_pool, ctx.wbuf, now_sec);
                }
            } else if fh.ftype == http::H2_WINDOW_UPDATE {
                if !h2_apply_window_update(h2_pool.items[hi].flow, h2fb_pool, fh.stream_id, payload) { return -1; }
                h2_drain_flow(h2_pool.items[hi].flow, h2fb_pool, ctx.wbuf, now_sec);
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
                if !http::hpack_decode_req(h2_pool.items[hi].hpack, payload[hdr_off..hdr_end], ctx.h2_req) { return -1; }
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
                    if slots[sidx].h2_d_idx >= 0 || meth.len > 16 || path.len > 256 || query.len > 1024 ||
                       auth.len > 512 || tracep.len > 64 || glsn.len > 32 || leid.len > 64 ||
                       ck.len > 2048 || orig.len > 256 || sfs.len > 32 || host.len > 256 ||
                       inm.len > 128 || rng.len > 64 {
                        return -1;
                    }
                    let di = bp_alloc(h2d_pool, H2StreamReq { .. });
                    slots[sidx].h2_d_idx = di as! i32;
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
            } else if fh.ftype == http::H2_RST_STREAM && fh.stream_id != 0 {
                h2_flow_rst_stream(h2_pool.items[hi].flow, h2fb_pool, fh.stream_id);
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
                        let ok_f = dispatch_h2_buffered(sidx, h2d_pool.items[di]);
                        bp_free(h2d_pool, di);
                        slots[sidx].h2_d_idx = -1;
                        if !ok_f { return -1; }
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
        reset_buf_shrink(ctx.wbuf);
        // CP-204 (`V1`): Sample `clock_ns()` TWICE per recv batch (`32 -> 2` on p=16; NEVER `32 -> 1` which breaks CoDel!).
        ctx.in_batch_timing = shed_on;
        ctx.batch_t0_ns = if shed_on { clock_ns() } else { 0 };
        ctx.batch_ok = 0;
        ctx.batch_fail = 0;
        let in_buf = ctx_h1_buf(ctx);
        while off < in_buf.len {
            let consumed = http::parse_request(in_buf[off..], req);
            if consumed == 0 { break; }
            if consumed < 0 { should_close = true; break; }
            ctx.is_h2 = false;
            ctx.h2_from_buf = false;
            ctx.h2_sid = 0;
            ctx.keep_alive = if ctx.draining { false } else { req.keep_alive };
            ctx.gfork_lsn = 0;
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
            ctx.upgrade_mode = CONN_HTTP;
            ctx.ws_opcode = 0;
            ctx.tenant_id = if sidx < slot_tenants.len { slot_tenants[sidx] } else { 0 };
            ctx.m_off = off + req.method_off; ctx.m_len = req.method_len;
            ctx.p_off = off + req.path_off;   ctx.p_len = req.path_len;
            ctx.q_off = off + req.query_off;  ctx.q_len = req.query_len;
            ctx.b_off = off + req.body_off;   ctx.b_len = req.body_len;
            dispatch_with_shedder(ctx, shed_on, shedder, ctx_path(ctx)) { c => F(c); };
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
        if off > 0 { slots[sidx].last_rx_sec = now_sec; }
        if !should_close && off < in_buf.len && !stash_rem(sidx, in_buf[off..]) {
            should_close = true;
        }
        if should_close {
            release_aux(sidx);
            let _ = io_ring::submit_send_close(ring, sidx, g, ctx.wbuf[..]);
        } else if ctx.wbuf.len > 0 {
            // `submit_send_recv` chains 1 send -> 1 recv without emitting `EV_SEND_DONE` (0 credit leak!).
            // Only fall back to credit-tracked `submit_send` + `recv_muted` when pending sends/writes saturate credit.
            let tid = if sidx < slot_tenants.len { slot_tenants[sidx] } else { 0 };
            if sidx < slot_credits.len &&
               !io_ring::drr_should_pause_recv(tid, ctx.tenant_drr, slot_credits[sidx]) &&
               slots[sidx].in_flight < conn_credit_cap {
                slots[sidx].recv_muted = false;
                if !io_ring::submit_send_recv(ring, sidx, g, ctx.wbuf[..]) {
                    close_conn(sidx, g);
                }
            } else {
                slots[sidx].recv_muted = true;
                if sidx < slot_credits.len { let _ = ilp::credit_acquire(slot_credits[sidx], 1); }
                if !io_ring::submit_send(ring, sidx, g, ctx.wbuf[..]) {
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
                        if is_h2 {
                            ctx.scratch.clear();
                            format(ctx.scratch, "{\"ok\":", if ack.ok { "true" } else { "false" }, ",\"id\":", ack.tag, "}");
                            let hi = slots[cidx].h2_idx as i64;
                            if hi >= 0 {
                                h2_write_resp_headers(ctx.wbuf, ctx.h2_hblk, h2_sid, st_code, "application/json", ctx.scratch.len);
                                if cidx < slot_credits.len { let _ = ilp::credit_acquire(slot_credits[cidx], 1); }
                                if !h2_write_data_flow(h2_pool.items[hi].flow, h2fb_pool, ctx.wbuf, h2_sid, ctx.scratch[..], now_sec) ||
                                   !io_ring::submit_send(ring, cidx, target_gen, ctx.wbuf[..]) {
                                    close_conn(cidx, target_gen);
                                } else if slots[cidx].recv_muted {
                                    maybe_resume_recv(cidx, target_gen);
                                }
                            } else {
                                h2_reply(ctx.wbuf, ctx.h2_hblk, h2_sid, st_code, "application/json", ctx.scratch[..]);
                                if cidx < slot_credits.len { let _ = ilp::credit_acquire(slot_credits[cidx], 1); }
                                if !io_ring::submit_send(ring, cidx, target_gen, ctx.wbuf[..]) { close_conn(cidx, target_gen); }
                                else if slots[cidx].recv_muted { maybe_resume_recv(cidx, target_gen); }
                            }
                        } else {
                            let bp = http::begin_response(http::open_response(cidx), ctx.wbuf, st_code, "application/json", ka);
                            format(ctx.wbuf, "{\"ok\":", if ack.ok { "true" } else { "false" }, ",\"id\":", ack.tag, "}");
                            http::end_response(bp, ctx.wbuf);
                            if !ka {
                                release_aux(cidx);
                                let _ = io_ring::submit_send_close(ring, cidx, target_gen, ctx.wbuf[..]);
                            } else {
                                if cidx < slot_credits.len { let _ = ilp::credit_acquire(slot_credits[cidx], 1); }
                                if !io_ring::submit_send(ring, cidx, target_gen, ctx.wbuf[..]) {
                                    close_conn(cidx, target_gen);
                                } else if slots[cidx].in_flight == 0 && slots[cidx].rem_idx >= 0 {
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

        if ctx.db_engine == DB_GFORK || ctx.parked_ryw.len > 0 {
            drain_gfork_wake_cold(ring, ctx, gfork_rep, slots, slot_credits, h2_pool, h2fb_pool,
                                  shedder, now_sec, cold_close, cold_release, cold_resumed);
            for csi in cold_release { if csi >= 0 && csi < slots.len { release_aux(csi); } }
            for csi in cold_close {
                if csi >= 0 && csi < slots.len && slots[csi].fd >= 0 { close_conn(csi, slots[csi].gen); }
            }
            for csi in cold_resumed {
                if csi >= 0 && csi < slots.len && slots[csi].fd >= 0 {
                    let g_r = slots[csi].gen;
                    if !slots[csi].is_h2 && slots[csi].in_flight == 0 && slots[csi].rem_idx >= 0 {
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
        // On Linux, `writer_actor` wakes `eventfd` directly; on Windows/macOS, 0ms poll avoids the 15.6ms timer tick.
        let poll_ms: i64 = if (ctx.pending_wr.count > 0 || ctx.parked_ryw.len > 0) && ctx.wake_evfd < 0 { 0 } else { 100 };
        let nev = io_ring::wait(ring, ev_kinds, ev_slots, ev_gens, ev_aux, ev_lens, poll_ms);
        let elapsed_s = (clock_ns() - boot_ns) / 1000000000;
        now_sec = (if elapsed_s >= 0 { elapsed_s + 1 } else { 1 }) as! u32;
        if now_sec != last_sweep_sec {
            last_sweep_sec = now_sec;
            sweep_idle_conns_cold(slots, h2_pool, now_sec, slowloris_sec, idle_sec, cold_close);
            for si in cold_close {
                if si >= 0 && si < slots.len && slots[si].fd >= 0 { close_conn(si, slots[si].gen); }
            }
        }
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
                if slots[sidx].conn_mode == CONN_WS {
                    reset_buf_shrink(ctx.rbuf);
                    if slots[sidx].rem_idx >= 0 { take_rem(sidx); }
                    let _ = io_ring::consume_into(lease, ctx.rbuf);
                    let ws_rc = handle_ws_proactor_cold(ring, sidx, g, ctx, slots, rem_pool, now_sec) { c => F(c); };
                    if ws_rc == 0 { close_conn(sidx, g); }
                    else if ws_rc < 0 { release_aux(sidx); }
                    continue;
                }
                if slots[sidx].in_flight > 0 && !slots[sidx].is_h2 {
                    reset_buf_shrink(ctx.rbuf);
                    let _ = io_ring::consume_into(lease, ctx.rbuf);
                    if !stash_rem(sidx, ctx.rbuf[..]) || !io_ring::submit_recv(ring, sidx, g) {
                        close_conn(sidx, g);
                    }
                    continue;
                }
                // CP-204 (`CP-199` residual): Zero-copy H1 fast path directly over scoped `RxLease`
                // kernel buffer when `rem_idx < 0` and connection is already known H1 (0 `memcpy`!).
                if slots[sidx].rem_idx < 0 && slots[sidx].seen_data && !slots[sidx].is_h2 && slots[sidx].conn_mode == CONN_HTTP {
                    let rx_p = http_io::ior_rx_ptr(ring, ev_aux[ei], ev_lens[ei]);
                    if rx_p != 0 && ev_lens[ei] > 0 {
                        ctx.rx_view_ptr = rx_p;
                        ctx.rx_view_len = ev_lens[ei];
                        process_h1_proactor(sidx, g);
                        ctx.rx_view_ptr = 0;
                        ctx.rx_view_len = 0;
                        io_ring::release(lease);
                        continue;
                    }
                }
                reset_buf_shrink(ctx.rbuf);
                if slots[sidx].rem_idx >= 0 { take_rem(sidx); }
                let _ = io_ring::consume_into(lease, ctx.rbuf);
                if !slots[sidx].seen_data && ctx.rbuf.len >= 4 {
                    slots[sidx].seen_data = true;
                    if ctx.rbuf[0..4] == "PRI " {
                        slots[sidx].is_h2 = true;
                        slots[sidx].h2_idx = bp_alloc(h2_pool, H2ConnState { .. }) as! i32;
                    }
                }
                if slots[sidx].is_h2 {
                    reset_buf_shrink(ctx.wbuf);
                    let h2_used = process_h2(sidx);
                    if h2_used < 0 || !stash_rem(sidx, ctx.rbuf[h2_used..]) {
                        close_conn(sidx, g);
                    } else {
                        if h2_used > 0 && slots[sidx].h2_ready && slots[sidx].h2_d_idx < 0 {
                            slots[sidx].last_rx_sec = now_sec;
                        }
                        if ctx.wbuf.len > 0 {
                            if sidx < slot_credits.len && ilp::credit_avail(slot_credits[sidx]) > 0 && slots[sidx].in_flight < conn_credit_cap {
                                slots[sidx].recv_muted = false;
                                if !io_ring::submit_send_recv(ring, sidx, g, ctx.wbuf[..]) { close_conn(sidx, g); }
                            } else {
                                slots[sidx].recv_muted = true;
                                if sidx < slot_credits.len { let _ = ilp::credit_acquire(slot_credits[sidx], 1); }
                                if !io_ring::submit_send(ring, sidx, g, ctx.wbuf[..]) { close_conn(sidx, g); }
                            }
                        } else if slots[sidx].in_flight >= conn_credit_cap || (sidx < slot_credits.len && ilp::credit_avail(slot_credits[sidx]) <= 0) {
                            slots[sidx].recv_muted = true;
                        } else {
                            slots[sidx].recv_muted = false;
                            if !io_ring::submit_recv(ring, sidx, g) { close_conn(sidx, g); }
                        }
                    }
                } else {
                    process_h1_proactor(sidx, g);
                }
            } else if k == io_ring::EV_ACCEPT {
                if sidx >= slots.len {
                    slots.resize(sidx + 1, ConnSlot { .. });
                    slot_credits.resize(sidx + 1, ilp::credit_new(conn_credit_cap));
                    slot_tenants.resize(sidx + 1, 0);
                } else if slots[sidx].fd >= 0 {
                    release_aux(sidx);
                }
                slots[sidx] = ConnSlot { fd: sidx, gen: g, last_rx_sec: now_sec, tls_ready: true, .. };
                slot_credits[sidx] = ilp::credit_new(conn_credit_cap);
                slot_tenants[sidx] = 0;
            } else if k == io_ring::EV_SEND_DONE {
                if sidx >= 0 && sidx < slots.len && slots[sidx].fd >= 0 && slots[sidx].gen == g {
                    if sidx < slot_credits.len {
                        let _ = ilp::credit_release(slot_credits[sidx], 1);
                        if slots[sidx].recv_muted { maybe_resume_recv(sidx, g); }
                    }
                }
            } else if k == io_ring::EV_WAKE {
                drain_gfork_wake_cold(ring, ctx, gfork_rep, slots, slot_credits, h2_pool, h2fb_pool,
                                      shedder, now_sec, cold_close, cold_release, cold_resumed);
                for csi in cold_release { if csi >= 0 && csi < slots.len { release_aux(csi); } }
                for csi in cold_close {
                    if csi >= 0 && csi < slots.len && slots[csi].fd >= 0 { close_conn(csi, slots[csi].gen); }
                }
                for csi in cold_resumed {
                    if csi >= 0 && csi < slots.len && slots[csi].fd >= 0 {
                        let g_r = slots[csi].gen;
                        if !slots[csi].is_h2 && slots[csi].in_flight == 0 && slots[csi].rem_idx >= 0 {
                            ctx.rbuf.clear();
                            take_rem(csi);
                            if ctx.rbuf.len > 0 { process_h1_proactor(csi, g_r); }
                            else if slots[csi].recv_muted { maybe_resume_recv(csi, g_r); }
                        } else if slots[csi].recv_muted {
                            maybe_resume_recv(csi, g_r);
                        }
                    }
                }
            } else if k == io_ring::EV_CLOSE {
                if sidx >= 0 && sidx < slots.len && slots[sidx].gen == g {
                    release_aux(sidx);
                }
            }
        }
    }

    // Flush any final queued `submit_send_close` (e.g. `/quit` "bye" response) and unsub before freeing the ring.
    if db_engine == DB_GFORK && writer_tid >= 0 {
        unsub_gfork_writer(writer_tid, reply_tid, ring);
    }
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
                       tls_ctx: i64, db_engine: i64 = 0, slowloris_override_sec: i64 = 0) {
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
    var slot_tenants: u64[>..] = [];
    var rem_pool = bitmap_pool<RemBuf> {};
    var tx_pool = bitmap_pool<TxBuf> {};
    var h2_pool = bitmap_pool<H2ConnState> {};
    var h2fb_pool = bitmap_pool<H2FlowBuf> {};
    var h2d_pool = bitmap_pool<H2StreamReq> {};
    var fds:   i64[>..] = [];
    var slots: i64[>..] = [];
    var kinds: i64[>..] = [];
    var req = http::Req { .. };
    var next_conn_gen: i64 = 1;
    var running = true;
    var drain_deadline_ns: i64 = 0;
    var drain_grace_until_ns: i64 = 0;
    let tx_cap = env_i64_or("GOOSE_TX_CAP", 262144, 4096, 262144);
    let slowloris_sec = (if slowloris_override_sec > 0 { slowloris_override_sec }
                         else { env_i64_or("GOOSE_SLOWLORIS_SEC", SLOWLORIS_TIMEOUT_SEC as i64, 1, 3600) }) as! u32;
    let idle_sec = env_i64_or("GOOSE_IDLE_SEC", IDLE_TIMEOUT_SEC as i64, 1, 86400) as! u32;
    // Stage 38B 95/5 zero-config default: backpressure ON by default (`1024`; set `GOOSE_MAX_CONCURRENCY=0` to opt out).
    let max_conc = env_i64_or("GOOSE_MAX_CONCURRENCY", 1024, 0, 100000);
    let shed_on = max_conc > 0;
    var shedder = ilp::shedder_new(max(1, max_conc / 16), max(1, max_conc));
    ctx.dbr_on = shed_on;
    ctx.dbr_rope = ilp::dbr_new();
    let boot_ns: i64 = clock_ns();
    var now_sec: u32 = 1;
    var last_sweep_sec: u32 = 1;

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
            h2_flow_release(h2_pool.items[hi].flow, h2fb_pool);
            bp_free(h2_pool, hi);
            pool.items[sidx].h2_idx = -1;
        }
        let di = pool.items[sidx].h2_d_idx as i64;
        if di >= 0 {
            bp_free(h2d_pool, di);
            pool.items[sidx].h2_d_idx = -1;
        }
        pool.items[sidx].fd = -1;
        if sidx < slot_tenants.len { slot_tenants[sidx] = 0; }
        if sidx < ctx.push_scopes.len { ctx.push_scopes[sidx] = PushSlotScope {}; }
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
            if rem_len > tx_cap { close_slot(sidx); return false; }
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
        if used + data.len > tx_cap { close_slot(sidx); return false; }
        if cur_off > 0 && cur_len + data.len > tx_cap {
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

    fn dispatch_h2_inline(sidx: i64, sid: u32, accept_enc: u8) -> bool {
        let hi = pool.items[sidx].h2_idx as i64;
        ctx.is_h2 = true;
        ctx.h2_from_buf = false;
        ctx.h2_flow_on = true;
        ctx.h2_has_body = false;
        ctx.h2_fast_win = if h2_pool.items[hi].flow.n_pending == 0 {
            min(h2_pool.items[hi].flow.conn_send_win, h2_pool.items[hi].flow.init_stream_win)
        } else { -1 };
        ctx.h2_fast_sent = 0;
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
        ctx.upgrade_mode = CONN_HTTP;
        ctx.ws_opcode = 0;
        let p = ctx_path(ctx);
        dispatch_with_shedder(ctx, shed_on, shedder, p) { c => F(c); };
        if ctx.upgrade_mode != CONN_HTTP { pool.items[sidx].conn_mode = ctx.upgrade_mode; }
        ctx.h2_flow_on = false;
        if ctx.h2_fast_sent > 0 {
            h2_pool.items[hi].flow.conn_send_win -= ctx.h2_fast_sent;
            ctx.h2_fast_sent = 0;
        }
        ctx.h2_fast_win = -1;
        var flow_ok = true;
        if ctx.h2_has_body {
            flow_ok = h2_write_data_flow(h2_pool.items[hi].flow, h2fb_pool, ctx.wbuf, sid, ctx.h2_body[..], now_sec);
            ctx.h2_has_body = false;
        }
        if ctx.paused { pool.items[sidx].in_flight += 1; }
        if ctx.quit_req { running = false; }
        return flow_ok;
    }

    fn dispatch_h2_buffered(sidx: i64, h2r: const H2StreamReq&) -> bool {
        let hi = pool.items[sidx].h2_idx as i64;
        ctx.is_h2 = true;
        ctx.h2_from_buf = true;
        ctx.h2_flow_on = true;
        ctx.h2_has_body = false;
        ctx.h2_fast_win = if h2_pool.items[hi].flow.n_pending == 0 {
            min(h2_pool.items[hi].flow.conn_send_win, h2_pool.items[hi].flow.init_stream_win)
        } else { -1 };
        ctx.h2_fast_sent = 0;
        ctx.h2_sid = h2r.sid;
        ctx.keep_alive = true;
        ctx.accept_enc = h2r.accept_enc;
        ctx.gfork_lsn = 0;
        ctx.auth_off = 0; ctx.auth_len = 0;
        ctx.conn_fd = pool.items[sidx].fd;
        ctx.conn_sidx = sidx;
        ctx.conn_gen = pool.items[sidx].gen;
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
        dispatch_with_shedder(ctx, shed_on, shedder, path) { c => F(c); };
        if ctx.upgrade_mode != CONN_HTTP { pool.items[sidx].conn_mode = ctx.upgrade_mode; }
        ctx.h2_flow_on = false;
        if ctx.h2_fast_sent > 0 {
            h2_pool.items[hi].flow.conn_send_win -= ctx.h2_fast_sent;
            ctx.h2_fast_sent = 0;
        }
        ctx.h2_fast_win = -1;
        var flow_ok = true;
        if ctx.h2_has_body {
            flow_ok = h2_write_data_flow(h2_pool.items[hi].flow, h2fb_pool, ctx.wbuf, h2r.sid, ctx.h2_body[..], now_sec);
            ctx.h2_has_body = false;
        }
        if ctx.paused { pool.items[sidx].in_flight += 1; }
        if ctx.quit_req { running = false; }
        return flow_ok;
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
            if fh.ftype == http::H2_SETTINGS {
                if fh.stream_id != 0 { return -1; }
                if (fh.flags & http::H2_FLAG_ACK) != 0 {
                    if payload.len != 0 { return -1; }
                } else {
                    if !h2_apply_settings(h2_pool.items[hi].flow, payload) { return -1; }
                    http::h2_write_frame(ctx.wbuf, http::H2_SETTINGS, http::H2_FLAG_ACK, 0, "");
                    h2_drain_flow(h2_pool.items[hi].flow, h2fb_pool, ctx.wbuf, now_sec);
                }
            } else if fh.ftype == http::H2_WINDOW_UPDATE {
                if !h2_apply_window_update(h2_pool.items[hi].flow, h2fb_pool, fh.stream_id, payload) { return -1; }
                h2_drain_flow(h2_pool.items[hi].flow, h2fb_pool, ctx.wbuf, now_sec);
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
                if !http::hpack_decode_req(h2_pool.items[hi].hpack, payload[hdr_off..hdr_end], ctx.h2_req) { return -1; }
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
                    // shortcut: 1 active H2 DATA stream per connection; reject concurrent or oversized headers.
                    if pool.items[sidx].h2_d_idx >= 0 || meth.len > 16 || path.len > 256 || query.len > 1024 ||
                       auth.len > 512 || tracep.len > 64 || glsn.len > 32 || leid.len > 64 ||
                       ck.len > 2048 || orig.len > 256 || sfs.len > 32 || host.len > 256 ||
                       inm.len > 128 || rng.len > 64 {
                        return -1;
                    }
                    let di = bp_alloc(h2d_pool, H2StreamReq { .. });
                    pool.items[sidx].h2_d_idx = di as! i32;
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
            } else if fh.ftype == http::H2_RST_STREAM && fh.stream_id != 0 {
                h2_flow_rst_stream(h2_pool.items[hi].flow, h2fb_pool, fh.stream_id);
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
                        let ok_f = dispatch_h2_buffered(sidx, h2d_pool.items[di]);
                        bp_free(h2d_pool, di);
                        pool.items[sidx].h2_d_idx = -1;
                        if !ok_f { return -1; }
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
        reset_buf_shrink(ctx.wbuf);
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
            ctx.upgrade_mode = CONN_HTTP;
            ctx.ws_opcode = 0;
            ctx.tenant_id = if sidx < slot_tenants.len { slot_tenants[sidx] } else { 0 };
            ctx.m_off = off + req.method_off; ctx.m_len = req.method_len;
            ctx.p_off = off + req.path_off;   ctx.p_len = req.path_len;
            ctx.q_off = off + req.query_off;  ctx.q_len = req.query_len;
            ctx.b_off = off + req.body_off;   ctx.b_len = req.body_len;
            dispatch_with_shedder(ctx, shed_on, shedder, ctx_path(ctx)) { c => F(c); };
            if ctx.tenant_id != 0 {
                if sidx >= slot_tenants.len { slot_tenants.resize(sidx + 1, 0); }
                slot_tenants[sidx] = ctx.tenant_id;
            }
            if ctx.paused {
                pool.items[sidx].in_flight += 1;
                pause_pipeline = true;
            }
            if ctx.upgrade_mode != CONN_HTTP {
                pool.items[sidx].conn_mode = ctx.upgrade_mode;
                ctx.upgrade_mode = CONN_HTTP;
                pause_pipeline = true;
            }
            if ctx.quit_req { running = false; should_close = true; }
            if ctx.close_after || (!pause_pipeline && !ctx.keep_alive) { should_close = true; }
            off += consumed;
            if should_close || pause_pipeline { break; }
        }
        if off > 0 { pool.items[sidx].last_rx_sec = now_sec; }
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
        pool.items[sidx].last_rx_sec = now_sec;
        if http_io::tls_alpn_is_h2(ssl) != 0 {
            pool.items[sidx].is_h2 = true;
            pool.items[sidx].seen_data = true;
            pool.items[sidx].h2_idx = bp_alloc(h2_pool, H2ConnState { .. }) as! i32;
        }
        return true;
    }

    fn handle_readable(sidx: i64, fd: i64) {
        let ssl = pool.items[sidx].tls_ssl;
        if pool.items[sidx].in_flight > 0 && !pool.items[sidx].is_h2 {
            reset_buf_shrink(ctx.rbuf);
            let nr = if ssl != 0 { http_io::tls_recv(ssl, ctx.rbuf, 16384) } else { http_io::recv(fd, ctx.rbuf, 16384) };
            if nr <= 0 {
                if nr == 0 || nr == -2 { close_slot(sidx); }
            } else if !stash_rem(sidx, ctx.rbuf[..]) {
                close_slot(sidx);
            }
            return;
        }
        reset_buf_shrink(ctx.rbuf);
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
                pool.items[sidx].h2_idx = bp_alloc(h2_pool, H2ConnState { .. }) as! i32;
            }
        }
        if pool.items[sidx].conn_mode == CONN_WS {
            reset_buf_shrink(ctx.wbuf);
            var pos: i64 = 0;
            var ws_close = false;
            while pos < ctx.rbuf.len {
                var op: u8 = 0;
                let used = ws_decode_inbound(ctx.rbuf[pos..], op, ctx.ws_in_payload, ctx.wbuf);
                if used == 0 { break; }
                if used == -1 { ws_close = true; break; }
                if used == -2 { ws_close = true; pos = ctx.rbuf.len; break; }
                pos += used;
                pool.items[sidx].last_rx_sec = now_sec;
                if op == ws::OP_TEXT || op == ws::OP_BINARY {
                    ctx.ws_opcode = op;
                    ctx.is_h2 = false;
                    ctx.h2_from_buf = false;
                    ctx.rx_view_ptr = 0; ctx.rx_view_len = 0;
                    ctx.m_off = 0; ctx.m_len = 0;
                    ctx.p_off = 0; ctx.p_len = 0;
                    ctx.q_off = 0; ctx.q_len = 0;
                    ctx.b_off = 0; ctx.b_len = 0;
                    ctx.conn_fd = fd;
                    ctx.conn_sidx = sidx;
                    ctx.conn_gen = pool.items[sidx].gen;
                    ctx.close_after = false;
                    F(ctx);
                    if ctx.close_after { ws_close = true; break; }
                }
            }
            if !ws_close && pos < ctx.rbuf.len && !stash_rem(sidx, ctx.rbuf[pos..]) { ws_close = true; }
            let _ = flush_or_queue(sidx, ctx.wbuf[..], ws_close);
            return;
        }
        if pool.items[sidx].is_h2 {
            reset_buf_shrink(ctx.wbuf);
            let h2_used = process_h2(sidx);
            if h2_used < 0 || !stash_rem(sidx, ctx.rbuf[h2_used..]) {
                close_slot(sidx);
            } else {
                if h2_used > 0 && pool.items[sidx].h2_ready && pool.items[sidx].h2_d_idx < 0 {
                    pool.items[sidx].last_rx_sec = now_sec;
                }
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
                    let s_tr = pw.shed_tracked;
                    let s_ns = pw.shed_admit_ns;
                    let _ = ctx.pending_wr.remove(ack.tag);
                    if ctx.dbr_on { ilp::dbr_publish_permille(ctx.dbr_rope, max(pending_wr_pressure_permille(ctx), ctx.dbr_ext_permille)); }
                    if s_tr {
                        let t1 = clock_ns();
                        ilp::shedder_finish(shedder, t1 - s_ns, t1);
                    }
                    if cidx >= 0 && cidx < pool.items.len &&
                       pool.items[cidx].fd == target_fd && pool.items[cidx].gen == target_gen {
                        if pool.items[cidx].in_flight > 0 { pool.items[cidx].in_flight -= 1; }
                        ctx.wbuf.clear();
                        let st_code: i64 = if ack.ok { 201 } else { 500 };
                        if is_h2 {
                            ctx.scratch.clear();
                            format(ctx.scratch, "{\"ok\":", if ack.ok { "true" } else { "false" }, ",\"id\":", ack.tag, "}");
                            let hi = pool.items[cidx].h2_idx as i64;
                            if hi >= 0 {
                                h2_write_resp_headers(ctx.wbuf, ctx.h2_hblk, h2_sid, st_code, "application/json", ctx.scratch.len);
                                if !h2_write_data_flow(h2_pool.items[hi].flow, h2fb_pool, ctx.wbuf, h2_sid, ctx.scratch[..], now_sec) {
                                    close_slot(cidx);
                                } else {
                                    let _ = flush_or_queue(cidx, ctx.wbuf[..], false);
                                }
                            } else {
                                h2_reply(ctx.wbuf, ctx.h2_hblk, h2_sid, st_code, "application/json", ctx.scratch[..]);
                                let _ = flush_or_queue(cidx, ctx.wbuf[..], false);
                            }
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
        let elapsed_s = (clock_ns() - boot_ns) / 1000000000;
        now_sec = (if elapsed_s >= 0 { elapsed_s + 1 } else { 1 }) as! u32;
        if now_sec != last_sweep_sec {
            last_sweep_sec = now_sec;
            for si in 0..pool.items.len {
                if pool.items[si].fd < 0 { continue; }
                let hi = pool.items[si].h2_idx as i64;
                let h2_st: u32 = if hi >= 0 { h2_pool.items[hi].flow.stalled_sec } else { 0 };
                if should_evict_conn(pool.items[si], h2_st, now_sec, slowloris_sec, idle_sec) {
                    close_slot(si);
                }
            }
        }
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
                        fd: cfd, gen: g, tls_ssl: ssl, last_rx_sec: now_sec, tls_ready: ssl == 0, ..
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
