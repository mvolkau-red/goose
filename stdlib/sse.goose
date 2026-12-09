// Server-Sent Events (SSE) zero-alloc frame writer & bounded multi-tab pub/sub hub
// with backpressure slow-client eviction.
import std;
import http;

namespace sse;

// Writes `text` split on LF/CRLF, prefixing every line with `prefix` and terminating with `\n`.
fn write_prefixed_lines(out: u8[>..]&, prefix: const u8[:], text: const u8[:]) {
    var pos: i64 = 0;
    loop {
        let rel = find_byte(text[pos..], '\n');
        let nl = if rel < 0 { text.len } else { pos + rel };
        var line_end = nl;
        if line_end > pos && text[line_end - 1] == '\r' { line_end -= 1; }
        out.append(prefix);
        if line_end > pos { out.append(text[pos..line_end]); }
        out.push('\n');
        if nl >= text.len { break; }
        pos = nl + 1;
    }
}

// Appends one SSE event directly into `out` (splitting multi-line `data` per WHATWG spec).
fn write_event(out: u8[>..]&, ev_name: const u8[:], id: const u8[:], data: const u8[:]) {
    if ev_name.len > 0 {
        assert(find_byte(ev_name, '\r') < 0 && find_byte(ev_name, '\n') < 0);
        out.append("event: ");
        out.append(ev_name);
        out.push('\n');
    }
    if id.len > 0 {
        assert(find_byte(id, '\r') < 0 && find_byte(id, '\n') < 0);
        out.append("id: ");
        out.append(id);
        out.push('\n');
    }
    write_prefixed_lines(out, "data: ", data);
    out.push('\n');
}

// Appends one SSE event wrapped as an HTTP/1.1 chunked frame directly into `out`.
fn write_chunked_event(out: u8[>..]&, ev_name: const u8[:], id: const u8[:], data: const u8[:]) {
    var frame: u8[>..] = [];
    write_event(frame, ev_name, id, data);
    http::write_chunk(out, frame);
}

fn write_keepalive(out: u8[>..]&) {
    out.append(": keepalive\n\n");
}

// ---- Multi-tab Pub/Sub Hub with Bounded Queue Backpressure & Slow-Client Eviction ----
root struct Hub {
    max_pending_bytes: i64       = 65536,
    sub_id:            i64[>..]  = [],
    sub_active:        bool[>..] = [],
    sub_pending:       i64[>..]  = [],
    active_count:      i64       = 0,
    evicted:           i64       = 0,
    published:         i64       = 0,
    delivered:         i64       = 0,
}

fn hub_subscribe(h: Hub&, client_id: i64) -> i64 {
    for i in 0..h.sub_active.len {
        if !h.sub_active[i] {
            h.sub_id[i] = client_id;
            h.sub_active[i] = true;
            h.sub_pending[i] = 0;
            h.active_count += 1;
            return i;
        }
    }
    let slot = h.sub_id.len;
    h.sub_id.push(client_id);
    h.sub_active.push(true);
    h.sub_pending.push(0);
    h.active_count += 1;
    return slot;
}

fn hub_unsubscribe(h: Hub&, slot: i64) {
    if slot >= 0 && slot < h.sub_active.len && h.sub_active[slot] {
        h.sub_active[slot] = false;
        h.sub_pending[slot] = 0;
        h.active_count -= 1;
    }
}

fn hub_ack_flushed(h: Hub&, slot: i64, bytes: i64) {
    if bytes <= 0 { return; }
    if slot >= 0 && slot < h.sub_pending.len {
        h.sub_pending[slot] = max(0, h.sub_pending[slot] - bytes);
    }
}

// Broadcasts an SSE payload of `payload_bytes` to all active subscribers.
// Any subscriber whose pending queue would exceed `max_pending_bytes` is evicted
// immediately (preventing unbounded RSS growth from stalled tabs).
fn hub_publish(h: Hub&, payload_bytes: i64) -> i64 {
    if payload_bytes < 0 { return 0; }
    h.published += 1;
    var ok_cnt: i64 = 0;
    for i in 0..h.sub_active.len {
        if !h.sub_active[i] { continue; }
        if payload_bytes > h.max_pending_bytes - h.sub_pending[i] {
            h.sub_active[i] = false;
            h.sub_pending[i] = 0;
            h.active_count -= 1;
            h.evicted += 1;
        } else {
            h.sub_pending[i] += payload_bytes;
            h.delivered += 1;
            ok_cnt += 1;
        }
    }
    return ok_cnt;
}

pure fn hub_active_count(h: const Hub&) -> i64 { h.active_count }
