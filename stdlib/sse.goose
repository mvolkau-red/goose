// Server-Sent Events (SSE) zero-alloc frame writer, Datastar & dmax hypermedia SSE helpers,
// and bounded multi-tab pub/sub hub with backpressure slow-client eviction.
import std;
import os;
import ilp;
import http;
import json;
import zstd;
import brotli;
import gzip;
import ws;
import search;

namespace sse;

// Writes `text` split on CRLF, bare CR, or LF (WHATWG EventSource §9.2.6), prefixing every line.
fn write_prefixed_lines(out: u8[>..]&, prefix: const u8[:], text: const u8[:]) {
    var pos: i64 = 0;
    loop {
        let rel = search::scan_fast(search::LUT_CRLF, text[pos..]);
        let nl = pos + rel;
        out.append(prefix);
        if nl > pos { out.append(text[pos..nl]); }
        out.push('\n');
        if nl >= text.len { break; }
        if text[nl] == '\r' && nl + 1 < text.len && text[nl + 1] == '\n' {
            pos = nl + 2;
        } else {
            pos = nl + 1;
        }
    }
}

// Appends one SSE event directly into `out` (splitting multi-line `data` per WHATWG spec).
fn write_event(out: u8[>..]&, ev_name: const u8[:], id: const u8[:], data: const u8[:]) {
    if ev_name.len > 0 {
        assert(search::find_any(search::LUT_CRLF, ev_name) < 0);
        out.append("event: ");
        out.append(ev_name);
        out.push('\n');
    }
    if id.len > 0 {
        assert(search::find_any(search::LUT_CRLF, id) < 0);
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

fn patch_elements(out: u8[>..]&, elements_html: const u8[:],
                  selector: const u8[:] = "", mode: const u8[:] = "", lsn: u64 = 0,
                  event_name: const u8[:] = "datastar-patch-elements") {
    assert(event_name.len > 0 && search::find_any(search::LUT_CRLF, event_name) < 0);
    format(out, "event: ", event_name, "\n");
    if lsn > 0 { format(out, "id: ", lsn, "\n"); }
    if selector.len > 0 {
        assert(search::find_any(search::LUT_CRLF, selector) < 0);
        format(out, "data: selector ", selector, "\n");
    }
    if mode.len > 0 {
        assert(search::find_any(search::LUT_CRLF, mode) < 0);
        format(out, "data: mode ", mode, "\n");
    }
    write_prefixed_lines(out, "data: elements ", elements_html);
    out.push('\n');
}

fn datastar_patch_elements(out: u8[>..]&, elements_html: const u8[:],
                           selector: const u8[:] = "", mode: const u8[:] = "", lsn: u64 = 0) {
    patch_elements(out, elements_html, selector, mode, lsn, "datastar-patch-elements");
}

fn datastar_patch_signals(out: u8[>..]&, signals_json: const u8[:], only_if_missing: bool = false) {
    out.append("event: datastar-patch-signals\n");
    if only_if_missing { out.append("data: onlyIfMissing true\n"); }
    write_prefixed_lines(out, "data: signals ", signals_json);
    out.push('\n');
}

// Secret-safe zero-alloc typed signal patch (compile-time `#secret` barrier via `holds_note<T, "secret">`).
// `json::encode<T>` emits single-line RFC 8259 JSON (all `\r`/`\n` escaped), avoiding any temp buffer!
fn patch_signals<T>(out: u8[>..]&, val: const T&, only_if_missing: bool = false,
                    event_name: const u8[:] = "datastar-patch-signals")
    #requires !holds_note<T, "secret">, "sse::patch_signals refuses to serialize #secret types over SSE"
{
    assert(event_name.len > 0 && search::find_any(search::LUT_CRLF, event_name) < 0);
    format(out, "event: ", event_name, "\n");
    if only_if_missing { out.append("data: onlyIfMissing true\n"); }
    out.append("data: signals ");
    json::encode<T>(out, val);
    out.append("\n\n");
}

// Protocol-agnostic typed BEDD signal decoder (Stage 38B 95/5 auto-detect):
//   - GET/HEAD/DELETE: when `param_name` is empty (default), auto-detects `?dmax=` then `?datastar=`;
//     when `param_name` is given, decodes that specific URL query parameter.
//   - POST/PUT/PATCH:  decodes JSON request body via strict (or partial) `json::decode<T>`.
fn signals<T>(method: const u8[:], query: const u8[:], body: const u8[:],
              out: T&, scratch: u8[>..]&,
              param_name: const u8[:] = "", strict: bool = true) -> bool {
    if method == "GET" || method == "HEAD" || method == "DELETE" {
        if query.len == 0 || query.len > 65536 { return false; }
        scratch.clear();
        if param_name.len > 0 {
            if !http::query_param(query, param_name, scratch) { return false; }
        } else {
            if !http::query_param(query, "dmax", scratch) {
                scratch.clear();
                if !http::query_param(query, "datastar", scratch) { return false; }
            }
        }
        let ok, _ = json::decode<T>(scratch[..], out, strict, !strict);
        return ok;
    }
    if method == "POST" || method == "PUT" || method == "PATCH" {
        if body.len == 0 || body.len > 1048576 { return false; }
        let ok, _ = json::decode<T>(body, out, strict, !strict);
        return ok;
    }
    return false;
}

fn datastar_remove_elements(out: u8[>..]&, selector: const u8[:]) {
    assert(search::find_any(search::LUT_CRLF, selector) < 0);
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
    assert(search::find_any(search::LUT_CRLF, target) < 0);
    assert(search::find_any(search::LUT_CRLF, mode) < 0);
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

// Secret-safe zero-alloc typed dmax trigger (compile-time `#secret` barrier via `holds_note<T, "secret">`).
// Both `json::format_escaped` and `json::encode<T>` emit single-line escaped JSON, avoiding temp allocations!
fn dmax_trigger<T>(out: u8[>..]&, event_name: const u8[:], detail: const T&)
    #requires !holds_note<T, "secret">, "sse::dmax_trigger refuses to serialize #secret types over SSE"
{
    out.append("event: dmax-trigger\ndata: {\"event\":\"");
    json::format_escaped(out, event_name);
    out.append("\",\"detail\":");
    json::encode<T>(out, detail);
    out.append("}\n\n");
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

// ============================================================================
// Stage 34C Track 3: Datastar Shared-Stream SSE (`1 ZstdStream + 1 BrotliStream`),
// `sealed struct SubRing` Slow-Client Eviction, `X-Gfork-LSN`, & Policy Gate
// ============================================================================

// Emits a Datastar `datastar-patch-elements` event stamped with causal `id: <lsn>`.
fn datastar_patch_elements_lsn(out: u8[>..]&, html: const u8[:], selector: const u8[:],
                               mode: const u8[:], lsn: u64) {
    datastar_patch_elements(out, html, selector, mode, lsn);
}

// Sealed per-subscriber bounded byte ring enforcing Z3-provable queue limits & slow-client eviction.
sealed struct SubRing invariant self.cap > 0 && self.pending >= 0 && self.pending <= self.cap {
    cap:     i64  = 65536,
    pending: i64  = 0,
    evicted: bool = false,
}

pure fn sub_ring_new(cap: i64 = 65536) -> SubRing {
    let c = if cap > 0 { cap } else { 65536 };
    return SubRing { cap: c, pending: 0, evicted: false };
}

// Attempts to enqueue `nbytes`; if `pending + nbytes > cap`, marks subscriber evicted cleanly.
pure fn sub_ring_push(r: SubRing, nbytes: i64) -> SubRing, bool {
    let cap = if r.cap > 0 { r.cap } else { 65536 };
    let pend = if r.pending < 0 { 0 } else if r.pending > cap { cap } else { r.pending };
    if r.evicted || nbytes < 0 {
        return SubRing { cap: cap, pending: pend, evicted: r.evicted }, false;
    }
    if nbytes > cap - pend {
        return SubRing { cap: cap, pending: pend, evicted: true }, false;
    }
    return SubRing { cap: cap, pending: pend + nbytes, evicted: false }, true;
}

pure fn sub_ring_ack(r: SubRing, nbytes: i64) -> SubRing {
    let cap = if r.cap > 0 { r.cap } else { 65536 };
    let pend = if r.pending < 0 { 0 } else if r.pending > cap { cap } else { r.pending };
    if nbytes <= 0 || r.evicted {
        return SubRing { cap: cap, pending: pend, evicted: r.evicted };
    }
    let rem = if nbytes >= pend { 0 } else { pend - nbytes };
    return SubRing { cap: cap, pending: rem, evicted: false };
}

// Shared-Stream multi-tier SSE broadcast compressor (`1 ZstdStream + 1 BrotliStream` + optional `GzipStream`):
//   - Compresses each public Datastar fat-morph frame ONCE per active encoding tier (`zstd`, `br`, `gzip`)
//   - Broadcasts identical compressed chunks across 10,000+ mixed Chrome/Safari/legacy tabs in O(1) compressor RAM!
//   - Per-subscriber `sealed struct SubRing` enforces bounded memory & immediate slow-client eviction.
// Heap-backed lazy tiers (`[>..]` length 0 until first subscriber of that tier connects -> 0 stack bloat,
// 0 RAM for unused tiers, O(1) compressor RAM for 10,000+ mixed Chrome/Safari/legacy tabs!).
root struct SharedStream {
    zst:          zstd::ZstdStream     = zstd::ZstdStream { .. },
    br:           brotli::BrotliStream = brotli::BrotliStream { .. },
    gz:           gzip::GzipStream     = gzip::GzipStream { .. },
    zst_inited:   bool                 = false,
    br_inited:    bool                 = false,
    gz_inited:    bool                 = false,
    zst_hdr:      u8[>..]              = [],
    br_hdr:       u8[>..]              = [],
    gz_hdr:       u8[>..]              = [],
    zst_frame:    u8[>..]              = [],
    br_frame:     u8[>..]              = [],
    gz_frame:     u8[>..]              = [],
    raw_bytes:    i64                  = 0,
    zst_bytes:    i64                  = 0,
    br_bytes:     i64                  = 0,
    gz_bytes:     i64                  = 0,
    frames_sent:  i64                  = 0,
    last_lsn:     u64                  = 0,
    // Subscribers partitioned by negotiated tier (`http::ENC_*`) with sealed `SubRing` backpressure
    // and O(N/64) `live_bits` bitset for slot reuse + `ctz` live-only broadcasts.
    // Note: Compressed shared tiers assume cohort-start subscriptions (or history replay on late join);
    // when a tier's active count drops to 0 or `shared_finish` runs, its compressor resets cleanly.
    sub_enc:      u8[>..]              = [],
    sub_ring:     SubRing[>..]         = [],
    live_bits:    u64[>..]             = [],
    n_none:       i64                  = 0,
    n_gz:         i64                  = 0,
    n_br:         i64                  = 0,
    n_zst:              i64                  = 0,
    evicted:            i64                  = 0,
    delivered:          i64                  = 0,
    per_frame_compress: bool                 = false, // true = independent compressed frame per broadcast (safe for late joiners!)
    // Stage 43D: Pre-shared Zstd dictionary for late-joiner RFC-concatenable frames + 64-bit identical-tick skip!
    zstd_dict:          zstd::ZstdDict         = zstd::ZstdDict { .. },
    has_zstd_dict:      bool                   = false,
    zst_ws:             zstd::ZstdWorkspace    = zstd::ZstdWorkspace { .. },
    br_ws:              brotli::BrotliWorkspace = brotli::BrotliWorkspace { .. },
    gz_ws:              gzip::GzipWorkspace    = gzip::GzipWorkspace { .. },
    dedup_identical:    bool                   = false,
    last_frame_hash:    u64                  = 0,
    has_last_frame:     bool                 = false,
    last_frame:         u8[>..]              = [],
    skipped_identical:  i64                  = 0,
}

fn shared_set_zstd_dict(ss: SharedStream&, raw_dict: const u8[:]) -> bool {
    if !zstd::zstd_dict_load(raw_dict, ss.zstd_dict) { return false; }
    ss.has_zstd_dict = true;
    return true;
}

// Stage 43D (`CP-127c`): `ilp::DbrRope` backpressure admission gate for SSE fan-out!
fn shared_admit_dbr(rope: const ilp::DbrRope&, path: const u8[:], priority_hi: bool, seq: u32) -> bool {
    return ilp::dbr_admit(rope, path, priority_hi, seq);
}

fn shared_ensure_tier(ss: SharedStream&, enc: u8) {
    if enc == http::ENC_ZSTD && !ss.zst_inited {
        ss.zst_hdr.clear();
        zstd::zstd_stream_init(ss.zst, ss.zst_hdr);
        ss.zst_inited = true;
    } else if enc == http::ENC_BR && !ss.br_inited {
        ss.br_hdr.clear();
        brotli::brotli_stream_init(ss.br, ss.br_hdr);
        ss.br_inited = true;
    } else if enc == http::ENC_GZIP && !ss.gz_inited {
        ss.gz_hdr.clear();
        gzip::gzip_stream_init(ss.gz, ss.gz_hdr);
        ss.gz_inited = true;
    }
}

fn shared_dec_tier(ss: SharedStream&, enc: u8) {
    if enc == http::ENC_ZSTD {
        ss.n_zst -= 1;
        if ss.n_zst <= 0 { ss.n_zst = 0; ss.zst_inited = false; ss.zst_hdr.clear(); }
    } else if enc == http::ENC_BR {
        ss.n_br -= 1;
        if ss.n_br <= 0 { ss.n_br = 0; ss.br_inited = false; ss.br_hdr.clear(); }
    } else if enc == http::ENC_GZIP {
        ss.n_gz -= 1;
        if ss.n_gz <= 0 { ss.n_gz = 0; ss.gz_inited = false; ss.gz_hdr.clear(); }
    } else {
        ss.n_none -= 1;
        if ss.n_none < 0 { ss.n_none = 0; }
    }
}

fn shared_subscribe(ss: SharedStream&, accept_encoding: const u8[:], cap_bytes: i64 = 65536) -> i64, u8 {
    var enc = http::negotiate_encoding(accept_encoding);
    // RFC 7932 Brotli forbids concatenating independent ISLAST frames on an HTTP stream;
    // in `per_frame_compress` mode fall back to RFC-concatenable zstd -> gzip -> identity!
    if ss.per_frame_compress && enc == http::ENC_BR {
        enc = http::negotiate_encoding(str(accept_encoding, ", br;q=0"));
    }
    shared_ensure_tier(ss, enc);
    // Reuse a freed/evicted slot via `live_bits` first (`~m` has a 1-bit for any free slot).
    var slot: i64 = -1;
    for w in 0..ss.live_bits.len {
        let free_m = ~ss.live_bits[w];
        if free_m != 0 {
            let b = ctz(free_m);
            let cand = w * 64 + b;
            if cand < ss.sub_enc.len {
                slot = cand;
                ss.live_bits[w] |= (1 as u64) << (b as! u64);
                ss.sub_enc[slot] = enc;
                ss.sub_ring[slot] = sub_ring_new(cap_bytes);
                break;
            }
        }
    }
    if slot < 0 {
        slot = ss.sub_enc.len;
        let wi = slot >> 6;
        if wi >= ss.live_bits.len { ss.live_bits.push(0); }
        ss.live_bits[wi] |= (1 as u64) << ((slot & 63) as! u64);
        ss.sub_enc.push(enc);
        ss.sub_ring.push(sub_ring_new(cap_bytes));
    }
    if enc == http::ENC_ZSTD { ss.n_zst += 1; }
    else if enc == http::ENC_BR { ss.n_br += 1; }
    else if enc == http::ENC_GZIP { ss.n_gz += 1; }
    else { ss.n_none += 1; }
    // Invalidate identical-frame cache so newly joined subscribers never miss their first broadcast!
    ss.has_last_frame = false;
    ss.last_frame.clear();
    return slot, enc;
}

fn shared_unsubscribe(ss: SharedStream&, slot: i64) -> bool {
    if slot < 0 || slot >= ss.sub_enc.len { return false; }
    let wi = slot >> 6;
    let bit = (1 as u64) << ((slot & 63) as! u64);
    if wi >= ss.live_bits.len || (ss.live_bits[wi] & bit) == 0 { return false; }
    ss.live_bits[wi] &= ~bit;
    shared_dec_tier(ss, ss.sub_enc[slot]);
    return true;
}

fn shared_ack(ss: SharedStream&, slot: i64, nbytes: i64) {
    if slot < 0 || slot >= ss.sub_ring.len { return; }
    let wi = slot >> 6;
    let bit = (1 as u64) << ((slot & 63) as! u64);
    if wi < ss.live_bits.len && (ss.live_bits[wi] & bit) != 0 {
        ss.sub_ring[slot] = sub_ring_ack(ss.sub_ring[slot], nbytes);
    }
}

// Zero-byte sealed capability proving a `#policy` is viewer-independent (`shared_view = true`).
// Z3 verifies `requires viewer_indep` statically (0 ns runtime) and refutes viewer-dependent policies!
sealed struct SharedViewProof {}

pure fn prove_shared_view(viewer_indep: bool) -> SharedViewProof
    requires viewer_indep
{
    assert(viewer_indep);
    return SharedViewProof {};
}

fn shared_compress_tiers(ss: SharedStream&, raw_sse: const u8[:], lsn: u64) {
    ss.zst_frame.clear();
    ss.br_frame.clear();
    ss.gz_frame.clear();
    if ss.n_zst > 0 {
        if ss.per_frame_compress {
            if ss.has_zstd_dict {
                zstd::compress_with_dict_ws(ss.zst_ws, raw_sse, ss.zstd_dict, ss.zst_frame);
            } else {
                zstd::compress_with(ss.zst_ws, raw_sse, ss.zst_frame);
            }
        } else {
            shared_ensure_tier(ss, http::ENC_ZSTD);
            zstd::zstd_stream_push_flush(ss.zst, raw_sse, ss.zst_frame);
        }
        ss.zst_bytes += ss.zst_frame.len;
    }
    if ss.n_br > 0 {
        if ss.per_frame_compress {
            brotli::compress_with(ss.br_ws, raw_sse, ss.br_frame);
        } else {
            shared_ensure_tier(ss, http::ENC_BR);
            brotli::brotli_stream_push_flush(ss.br, raw_sse, ss.br_frame);
        }
        ss.br_bytes += ss.br_frame.len;
    }
    if ss.n_gz > 0 {
        if ss.per_frame_compress {
            gzip::compress_with(ss.gz_ws, raw_sse, ss.gz_frame);
        } else {
            shared_ensure_tier(ss, http::ENC_GZIP);
            gzip::gzip_stream_push_flush(ss.gz, raw_sse, ss.gz_frame);
        }
        ss.gz_bytes += ss.gz_frame.len;
    }
    ss.raw_bytes += raw_sse.len;
    ss.frames_sent += 1;
    if lsn > ss.last_lsn { ss.last_lsn = lsn; }
}

pure fn shared_tier_len(ss: const SharedStream&, enc: u8, raw_len: i64) -> i64 {
    if enc == http::ENC_ZSTD { return ss.zst_frame.len; }
    if enc == http::ENC_BR { return ss.br_frame.len; }
    if enc == http::ENC_GZIP { return ss.gz_frame.len; }
    return raw_len;
}

// Broadcasts public SSE bytes to all active shared-stream tiers. Requires a `SharedViewProof` witness
// constructed from `<Record>_SHARED_VIEW_SAFE` so viewer-dependent rows can never enter a shared stream!
fn shared_broadcast(ss: SharedStream&, proof: SharedViewProof, raw_sse: const u8[:], lsn: u64 = 0) -> i64 {
    let _ = proof;
    if raw_sse.len == 0 { return 0; }
    if ss.dedup_identical {
        let fh = hash(raw_sse);
        if ss.has_last_frame && fh == ss.last_frame_hash &&
           raw_sse.len == ss.last_frame.len && raw_sse == ss.last_frame[..] {
            ss.skipped_identical += 1;
            if lsn > ss.last_lsn { ss.last_lsn = lsn; }
            return 0;
        }
        ss.last_frame_hash = fh;
        ss.has_last_frame = true;
        ss.last_frame.clear();
        ss.last_frame.append(raw_sse);
    }
    shared_compress_tiers(ss, raw_sse, lsn);

    var sent: i64 = 0;
    for w in 0..ss.live_bits.len {
        var m = ss.live_bits[w];
        while m != 0 {
            let b = ctz(m);
            let i = w * 64 + b;
            m &= m - 1;
            if i >= ss.sub_ring.len { break; }
            let enc = ss.sub_enc[i];
            let sz = shared_tier_len(ss, enc, raw_sse.len);
            let nr, ok = sub_ring_push(ss.sub_ring[i], sz);
            ss.sub_ring[i] = nr;
            if ok {
                sent += 1;
                ss.delivered += 1;
            } else {
                ss.live_bits[w] &= ~((1 as u64) << (b as! u64));
                ss.evicted += 1;
                shared_dec_tier(ss, enc);
            }
        }
    }
    return sent;
}

fn shared_finish(ss: SharedStream&, zst_tail: u8[>..]&, br_tail: u8[>..]&, gz_tail: u8[>..]&) {
    if ss.zst_inited { zstd::zstd_stream_finish(ss.zst, zst_tail); ss.zst_inited = false; ss.zst_hdr.clear(); }
    if ss.br_inited { brotli::brotli_stream_finish(ss.br, br_tail); ss.br_inited = false; ss.br_hdr.clear(); }
    if ss.gz_inited { gzip::gzip_stream_finish(ss.gz, gz_tail); ss.gz_inited = false; ss.gz_hdr.clear(); }
}

// Freezes a byte slice ONCE into an immutable `linear SharedPage<u8>` for zero-copy fan-out.
fn shared_freeze_bytes(src: const u8[:]) -> linear SharedPage<u8>, bool {
    if src.len <= 0 { return shared_empty<u8>(), true; }
    return build_shared<u8>(src.len) { pb => page_write_bytes(pb, 0, src) };
}

fn shared_freeze_if(active: bool, src: const u8[:]) -> linear SharedPage<u8>, bool {
    if !active { return shared_empty<u8>(), true; }
    return shared_freeze_bytes(src);
}

// Zero-copy shared-stream fan-out: compresses each active tier ONCE, freezes each active tier
// ONCE into a `linear SharedPage<u8>`, enforces bounded `SubRing` backpressure, and invokes
// `F(slot_idx, enc, tier_page)` with 0 per-subscriber `memcpy` (ideal for `io_ring::submit_send_shared`).
fn shared_broadcast_with<F>(ss: SharedStream&, proof: SharedViewProof, raw_sse: const u8[:],
                            lsn: u64 = 0) -> i64 {
    let _ = proof;
    if raw_sse.len == 0 { return 0; }
    shared_compress_tiers(ss, raw_sse, lsn);

    let p_none, ok_none = shared_freeze_if(ss.n_none > 0, raw_sse);
    defer shared_release(p_none);
    let p_gz, ok_gz = shared_freeze_if(ss.n_gz > 0, ss.gz_frame[..]);
    defer shared_release(p_gz);
    let p_br, ok_br = shared_freeze_if(ss.n_br > 0, ss.br_frame[..]);
    defer shared_release(p_br);
    let p_zst, ok_zst = shared_freeze_if(ss.n_zst > 0, ss.zst_frame[..]);
    defer shared_release(p_zst);

    var sent: i64 = 0;
    for w in 0..ss.live_bits.len {
        var m = ss.live_bits[w];
        while m != 0 {
            let b = ctz(m);
            let i = w * 64 + b;
            m &= m - 1;
            if i >= ss.sub_ring.len { break; }
            let enc = ss.sub_enc[i];
            let tier_ready = if enc == http::ENC_ZSTD { ok_zst }
                             else if enc == http::ENC_BR { ok_br }
                             else if enc == http::ENC_GZIP { ok_gz }
                             else { ok_none };
            if !tier_ready {
                // Evict compressed-tier subscribers if freezing failed so their stream cannot desync;
                // never inflate `SubRing.pending` when `F` is not invoked.
                if enc != http::ENC_NONE {
                    ss.live_bits[w] &= ~((1 as u64) << (b as! u64));
                    ss.evicted += 1;
                    shared_dec_tier(ss, enc);
                }
                continue;
            }
            let sz = shared_tier_len(ss, enc, raw_sse.len);
            let nr, ok = sub_ring_push(ss.sub_ring[i], sz);
            ss.sub_ring[i] = nr;
            if ok {
                if enc == http::ENC_ZSTD { F(i, enc, p_zst); }
                else if enc == http::ENC_BR { F(i, enc, p_br); }
                else if enc == http::ENC_GZIP { F(i, enc, p_gz); }
                else { F(i, enc, p_none); }
                sent += 1;
                ss.delivered += 1;
            } else {
                ss.live_bits[w] &= ~((1 as u64) << (b as! u64));
                ss.evicted += 1;
                shared_dec_tier(ss, enc);
            }
        }
    }
    return sent;
}

pure fn shared_active_count(ss: const SharedStream&) -> i64 {
    return ss.n_none + ss.n_gz + ss.n_br + ss.n_zst;
}

const SHARED_SSE_MAGIC:     u32 = 0x45535347; // "GSSE" tag disambiguating SSE frames from "GWAL" SharedPages
const SHARED_SSE_HDR_BYTES: i64 = 8;          // `[magic:4][raw_len:4][raw_sse...]`

#if TARGET_OS != "wasi" {
// Cross-worker zero-copy `SharedPage<u8>` fan-out: freezes `"GSSE"`-tagged `raw_sse` ONCE and delivers
// O(1) refcount clones to every target worker thread mailbox via `shared_mput` (requires `SharedViewProof`!).
fn shared_broadcast_workers(ss: SharedStream&, proof: SharedViewProof, raw_sse: const u8[:],
                            worker_tids: const i64[:], lsn: u64 = 0) -> i64 {
    let _ = proof;
    if raw_sse.len == 0 || raw_sse.len > 0x7FFFFFFF || worker_tids.len == 0 { return 0; }
    var hdr: u8[8] = [0; 8];
    store_le32(hdr[..], 0, SHARED_SSE_MAGIC);
    store_le32(hdr[..], 4, raw_sse.len as u32);
    let sp, ok = build_shared<u8>(SHARED_SSE_HDR_BYTES + raw_sse.len) { pb =>
        page_write_bytes(pb, 0, hdr[..]) && page_write_bytes(pb, SHARED_SSE_HDR_BYTES, raw_sse)
    };
    defer shared_release(sp);
    if !ok { return 0; }
    var sent: i64 = 0;
    for tid in worker_tids {
        let cl = shared_clone(sp);
        if shared_bytes(cl) == 0 {
            shared_release(cl);
            continue;
        }
        if shared_mput(tid, cl) { sent += 1; }
    }
    ss.raw_bytes += raw_sse.len;
    ss.frames_sent += 1;
    if lsn > ss.last_lsn { ss.last_lsn = lsn; }
    return sent;
}

// Validates and extracts a `"GSSE"`-tagged worker `SharedPage<u8>` frame into `out` (rejects `"GWAL"` cleanly!).
fn shared_read_worker_frame(page: const SharedPage<u8>&, out: u8[>..]&) -> bool {
    out.clear();
    let nb = shared_bytes(page);
    if nb < SHARED_SSE_HDR_BYTES { return false; }
    var hdr: u8[8] = [0; 8];
    if !shared_read_bytes(page, 0, hdr[..]) { return false; }
    let magic = load_le32(hdr[..], 0);
    let plen = load_le32(hdr[..], 4) as i64;
    if magic != SHARED_SSE_MAGIC || plen <= 0 || plen > nb - SHARED_SSE_HDR_BYTES { return false; }
    out.resize(plen, 0);
    return shared_read_bytes(page, SHARED_SSE_HDR_BYTES, out[..]);
}
}

// Stage 41B Direct DBSP View Delta -> `SharedStream` SSE / RFC 6455 WS push (gated by `SharedViewProof`!).
fn view_push_sse(ss: SharedStream&, proof: SharedViewProof,
                 event_name: const u8[:], payload: const u8[:], lsn: u64) -> i64 {
    var frame: u8[>..] = [];
    let eid = str(lsn);
    write_event(frame, event_name, eid[..], payload);
    return shared_broadcast(ss, proof, frame[..], lsn);
}

fn view_push_ws(out: u8[>..]&, proof: SharedViewProof, payload: const u8[:]) {
    let _ = proof;
    ws::write_frame(out, ws::OP_TEXT, payload);
}
