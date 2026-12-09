// Server-Sent Events (SSE) zero-alloc frame writer, Datastar & dmax hypermedia SSE helpers,
// and bounded multi-tab pub/sub hub with backpressure slow-client eviction.
import std;
import http;
import json;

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

fn write_keepalive(out: u8[>..]&) {
    out.append(": keepalive\n\n");
}

// ---- Datastar & dmax Hypermedia SSE Helpers ----

fn datastar_patch_elements(out: u8[>..]&, elements_html: const u8[:],
                           selector: const u8[:] = "", mode: const u8[:] = "") {
    out.append("event: datastar-patch-elements\n");
    if selector.len > 0 {
        assert(find_byte(selector, '\r') < 0 && find_byte(selector, '\n') < 0);
        format(out, "data: selector ", selector, "\n");
    }
    if mode.len > 0 {
        assert(find_byte(mode, '\r') < 0 && find_byte(mode, '\n') < 0);
        format(out, "data: mode ", mode, "\n");
    }
    write_prefixed_lines(out, "data: elements ", elements_html);
    out.push('\n');
}

fn datastar_patch_signals(out: u8[>..]&, signals_json: const u8[:], only_if_missing: bool = false) {
    out.append("event: datastar-patch-signals\n");
    if only_if_missing { out.append("data: onlyIfMissing true\n"); }
    write_prefixed_lines(out, "data: signals ", signals_json);
    out.push('\n');
}

fn datastar_remove_elements(out: u8[>..]&, selector: const u8[:]) {
    assert(find_byte(selector, '\r') < 0 && find_byte(selector, '\n') < 0);
    format(out, "event: datastar-patch-elements\ndata: mode remove\ndata: selector ", selector, "\n\n");
}

fn datastar_query_signals(query: const u8[:], out: u8[>..]&) -> bool {
    return http::query_param(query, "datastar", out);
}

fn dmax_swap(out: u8[>..]&, target: const u8[:], fragment_html: const u8[:], mode: const u8[:] = "morph") {
    assert(find_byte(target, '\r') < 0 && find_byte(target, '\n') < 0);
    assert(find_byte(mode, '\r') < 0 && find_byte(mode, '\n') < 0);
    format(out, "event: dmax-swap\ndata: target ", target, "\ndata: mode ", mode, "\n");
    write_prefixed_lines(out, "data: html ", fragment_html);
    out.push('\n');
}

fn dmax_redirect(out: u8[>..]&, url: const u8[:]) {
    write_event(out, "dmax-redirect", "", url);
}

fn dmax_trigger(out: u8[>..]&, event_name: const u8[:], detail_json: const u8[:]) {
    var payload: u8[>..] = [];
    payload.append("{\"event\":\"");
    json::format_escaped(payload, event_name);
    format(payload, "\",\"detail\":", detail_json, "}");
    write_event(out, "dmax-trigger", "", payload);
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
