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

// Zero-alloc parser for Datastar's `datastar={"count":N}` query parameter (dragrace contract):
// accepts optional whitespace, extra JSON keys, and uint32 count values (0..4294967295).
fn datastar_parse_count(query: const u8[:], scratch: u8[>..]&) -> i64, bool {
    if query.len == 0 || query.len > 1024 { return 0, false; }
    scratch.clear();
    if !http::query_param(query, "datastar", scratch) { return 0, false; }
    let s = scratch[..];
    var pos: i64 = 0;
    while pos < s.len && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\r' || s[pos] == '\n') { pos += 1; }
    if pos >= s.len || s[pos] != '{' { return 0, false; }
    pos += 1;
    var found = false;
    var val: i64 = 0;
    while pos < s.len {
        while pos < s.len && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\r' || s[pos] == '\n' || s[pos] == ',') { pos += 1; }
        if pos >= s.len || s[pos] == '}' { break; }
        if s[pos] != '"' { return 0, false; }
        let ks = pos + 1;
        pos = ks;
        while pos < s.len && s[pos] != '"' {
            if s[pos] == '\\' { pos += 1; }
            pos += 1;
        }
        if pos >= s.len { return 0, false; }
        let key = s[ks..pos];
        pos += 1;
        while pos < s.len && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\r' || s[pos] == '\n') { pos += 1; }
        if pos >= s.len || s[pos] != ':' { return 0, false; }
        pos += 1;
        while pos < s.len && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\r' || s[pos] == '\n') { pos += 1; }
        if pos >= s.len { return 0, false; }
        if key == "count" {
            let quoted = s[pos] == '"';
            if quoted { pos += 1; }
            let vs = pos;
            while pos < s.len && s[pos] >= '0' && s[pos] <= '9' { pos += 1; }
            if pos == vs { return 0, false; }
            let n, ok = parse_uint(s[vs..pos]);
            if !ok || n > 4294967295 { return 0, false; }
            if quoted {
                if pos >= s.len || s[pos] != '"' { return 0, false; }
                pos += 1;
            } else if pos < s.len && (s[pos] == '.' || s[pos] == 'e' || s[pos] == 'E') {
                return 0, false;
            }
            val = n as! i64;
            found = true;
        } else {
            // Skip other JSON scalar/string/nested value.
            if s[pos] == '"' {
                pos += 1;
                while pos < s.len && s[pos] != '"' {
                    if s[pos] == '\\' { pos += 1; }
                    pos += 1;
                }
                if pos >= s.len { return 0, false; }
                pos += 1;
            } else if s[pos] == '{' || s[pos] == '[' {
                var dep: i64 = 1;
                var in_str = false;
                pos += 1;
                while pos < s.len && dep > 0 {
                    let c = s[pos];
                    if in_str {
                        if c == '\\' { pos += 2; continue; }
                        if c == '"' { in_str = false; }
                    } else {
                        if c == '"' { in_str = true; }
                        else if c == '{' || c == '[' { dep += 1; }
                        else if c == '}' || c == ']' { dep -= 1; }
                    }
                    pos += 1;
                }
                if dep != 0 || in_str { return 0, false; }
            } else {
                while pos < s.len && s[pos] != ',' && s[pos] != '}' && s[pos] != ' ' && s[pos] != '\t' && s[pos] != '\r' && s[pos] != '\n' { pos += 1; }
            }
        }
    }
    if pos >= s.len || s[pos] != '}' { return 0, false; }
    return val, found;
}

// Single-pass zero-copy dragrace Datastar SSE response (byte-identical to `workloads/sse.txt`):
// writes all 10 events directly into `out` via `ChunkPort` (when `chunked == true`, HTTP/1.1)
// or raw SSE body (for HTTP/2 DATA frames), with ZERO intermediate fragment/scratch copies!
const DATASTAR_LOG_EVENTS: const u8[:] = "event: datastar-patch-elements\ndata: selector #log\ndata: mode append\ndata: elements <li>Event 1 of 8</li>\n\nevent: datastar-patch-elements\ndata: selector #log\ndata: mode append\ndata: elements <li>Event 2 of 8</li>\n\nevent: datastar-patch-elements\ndata: selector #log\ndata: mode append\ndata: elements <li>Event 3 of 8</li>\n\nevent: datastar-patch-elements\ndata: selector #log\ndata: mode append\ndata: elements <li>Event 4 of 8</li>\n\nevent: datastar-patch-elements\ndata: selector #log\ndata: mode append\ndata: elements <li>Event 5 of 8</li>\n\nevent: datastar-patch-elements\ndata: selector #log\ndata: mode append\ndata: elements <li>Event 6 of 8</li>\n\nevent: datastar-patch-elements\ndata: selector #log\ndata: mode append\ndata: elements <li>Event 7 of 8</li>\n\nevent: datastar-patch-elements\ndata: selector #log\ndata: mode append\ndata: elements <li>Event 8 of 8</li>\n\n";
// Pre-framed single HTTP/1.1 chunk for the 8 static log events (8 * 107 = 856 = 0x358 bytes).
const DATASTAR_LOG_EVENTS_CHUNKED: const u8[:] = "358\r\nevent: datastar-patch-elements\ndata: selector #log\ndata: mode append\ndata: elements <li>Event 1 of 8</li>\n\nevent: datastar-patch-elements\ndata: selector #log\ndata: mode append\ndata: elements <li>Event 2 of 8</li>\n\nevent: datastar-patch-elements\ndata: selector #log\ndata: mode append\ndata: elements <li>Event 3 of 8</li>\n\nevent: datastar-patch-elements\ndata: selector #log\ndata: mode append\ndata: elements <li>Event 4 of 8</li>\n\nevent: datastar-patch-elements\ndata: selector #log\ndata: mode append\ndata: elements <li>Event 5 of 8</li>\n\nevent: datastar-patch-elements\ndata: selector #log\ndata: mode append\ndata: elements <li>Event 6 of 8</li>\n\nevent: datastar-patch-elements\ndata: selector #log\ndata: mode append\ndata: elements <li>Event 7 of 8</li>\n\nevent: datastar-patch-elements\ndata: selector #log\ndata: mode append\ndata: elements <li>Event 8 of 8</li>\n\n\r\n";

fn datastar_write_dragrace_stream(out: u8[>..]&, next_count: i64, chunked: bool) {
    if chunked {
        let c0 = http::begin_chunk(out);
        format(out, "event: datastar-patch-signals\ndata: signals {\"count\":", next_count, "}\n\n",
               "event: datastar-patch-elements\ndata: elements <span id=\"count\">", next_count, "</span>\n\n");
        http::end_chunk(c0, out);
        out.append(DATASTAR_LOG_EVENTS_CHUNKED);
    } else {
        format(out, "event: datastar-patch-signals\ndata: signals {\"count\":", next_count, "}\n\n",
               "event: datastar-patch-elements\ndata: elements <span id=\"count\">", next_count, "</span>\n\n");
        out.append(DATASTAR_LOG_EVENTS);
    }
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
// Uses a flat 64-bit live bitmap (`live_bits` words) for O(N/64) lowest-slot reuse and
// 64-slots/cycle `ctz` live-subscriber sweeps during broadcast.
root struct Hub {
    max_pending_bytes: i64      = 65536,
    sub_id:            i64[>..] = [],
    sub_pending:       i64[>..] = [],
    live_bits:         u64[>..] = [],
    active_count:      i64      = 0,
    evicted:           i64      = 0,
    published:         i64      = 0,
    delivered:         i64      = 0,
}

fn hub_subscribe(h: Hub&, client_id: i64) -> i64 {
    for wi in 0..h.live_bits.len {
        let free = ~h.live_bits[wi];
        if free != 0 {
            let bit = ctz(free);
            let slot = wi * 64 + bit;
            if slot < h.sub_id.len {
                h.live_bits[wi] |= (1 as u64) << (bit as! u64);
                h.sub_id[slot] = client_id;
                h.sub_pending[slot] = 0;
                h.active_count += 1;
                return slot;
            }
        }
    }
    let slot = h.sub_id.len;
    let wi = slot >> 6;
    if wi >= h.live_bits.len { h.live_bits.push(0); }
    h.live_bits[wi] |= (1 as u64) << ((slot & 63) as! u64);
    h.sub_id.push(client_id);
    h.sub_pending.push(0);
    h.active_count += 1;
    return slot;
}

fn hub_unsubscribe(h: Hub&, slot: i64) {
    if slot < 0 || slot >= h.sub_id.len { return; }
    let wi = slot >> 6;
    let bit = (1 as u64) << ((slot & 63) as! u64);
    if (h.live_bits[wi] & bit) != 0 {
        h.live_bits[wi] &= ~bit;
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

// Broadcasts an SSE payload of `payload_bytes` to all active subscribers (64-slots/cycle `ctz`).
// Any subscriber whose pending queue would exceed `max_pending_bytes` is evicted immediately.
fn hub_publish(h: Hub&, payload_bytes: i64) -> i64 {
    if payload_bytes < 0 { return 0; }
    h.published += 1;
    var ok_cnt: i64 = 0;
    for wi in 0..h.live_bits.len {
        var m = h.live_bits[wi];
        let base = wi * 64;
        while m != 0 {
            let bit = ctz(m);
            let i = base + bit;
            if payload_bytes > h.max_pending_bytes - h.sub_pending[i] {
                h.live_bits[wi] &= ~((1 as u64) << (bit as! u64));
                h.sub_pending[i] = 0;
                h.active_count -= 1;
                h.evicted += 1;
            } else {
                h.sub_pending[i] += payload_bytes;
                h.delivered += 1;
                ok_cnt += 1;
            }
            m &= m - 1;
        }
    }
    return ok_cnt;
}

pure fn hub_active_count(h: const Hub&) -> i64 { h.active_count }
