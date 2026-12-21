// Phase 34A1 (M3): Unified Structured Trace IR & Pluggable HTML Inspector.
// One JSONL + Mermaid sequence/flow emitter and lightweight `inspect_html` hook shared across
// Porcupine/Elle/VOPR/TLA+ counterexamples, Stage-3 trace instrumentation, and `gfork_dash`.
import std;
import json;
import html;

namespace trace_ir;

enum EventKind {
    Call,
    Return,
    Send,
    Recv,
    Commit,
    Crash,
    Fault,
    Checkpoint,
    Note,
}

pure fn kind_name(k: EventKind) -> const u8[:] = match k {
    .Call       => "call",
    .Return     => "return",
    .Send       => "send",
    .Recv       => "recv",
    .Commit     => "commit",
    .Crash      => "crash",
    .Fault      => "fault",
    .Checkpoint => "checkpoint",
    .Note       => "note",
};

struct TraceEvent {
    ts:             u64       = 0,
    lsn:            u64       = 0,
    trace_id:       u64       = 0,
    trace_id_hi:    u64       = 0,
    span_id:        u64       = 0,
    parent_span_id: u64       = 0,
    cause_lsn:      u64       = 0,
    kind:           EventKind = EventKind.Note,
    actor_off:      i64       = 0,
    actor_len:      i64       = 0,
    peer_off:       i64       = 0,
    peer_len:       i64       = 0,
    label_off:      i64       = 0,
    label_len:      i64       = 0,
    dur_ns:         u64       = 0,
    file_off:       i64       = 0,
    file_len:       i64       = 0,
    line:           i64       = 0,
    func_off:       i64       = 0,
    func_len:       i64       = 0,
}

root struct TraceLog {
    enabled:  bool            = true,
    events:   TraceEvent[>..] = [],
    pool:     u8[>..]         = [],
    // Deduplicated span-interning table (open-addressed hash index into `pool`).
    str_off:  i64[>..]        = [],
    str_len:  i64[>..]        = [],
    str_hash: u64[>..]        = [],
    buckets:  i64[>..]        = [],
}

fn clear(log: TraceLog&) {
    log.events.clear();
    log.pool.clear();
    log.str_off.clear();
    log.str_len.clear();
    log.str_hash.clear();
    log.buckets.clear();
}

pure fn span_hash64(s: const u8[:]) -> u64 {
    var h: u64 = 0xcbf29ce484222325;
    for c in s {
        h ^= c;
        h *= 0x100000001b3;
    }
    return if h == 0 { 1 } else { h };
}

fn intern_span(pool: u8[>..]&, s: const u8[:]) -> i64, i64 {
    if s.len == 0 { return 0, 0; }
    // Scan `pool` for exact existing byte span to avoid duplicate storage.
    if s.len <= pool.len {
        let limit = pool.len - s.len + 1;
        for i in 0..limit {
            if pool[i] == s[0] && pool[i..i + s.len] == s {
                return i, s.len;
            }
        }
    }
    let off = pool.len;
    pool.append(s);
    return off, s.len;
}

fn intern_log_span(log: TraceLog&, s: const u8[:]) -> i64, i64 {
    if s.len == 0 { return 0, 0; }
    let h = span_hash64(s);
    if log.buckets.len > 0 {
        let mask0 = (log.buckets.len - 1) as! u64;
        var slot0 = (h & mask0) as i64;
        while log.buckets[slot0] >= 0 {
            let si = log.buckets[slot0];
            if log.str_hash[si] == h && log.str_len[si] == s.len {
                let o = log.str_off[si];
                if log.pool[o..o + s.len] == s { return o, s.len; }
            }
            slot0 = (slot0 + 1) & (log.buckets.len - 1);
        }
    }
    if log.buckets.len == 0 || (log.str_off.len + 1) * 2 > log.buckets.len {
        let new_cap = if log.buckets.len == 0 { 64 } else { log.buckets.len * 2 };
        log.buckets.clear();
        log.buckets.resize(new_cap, -1);
        let mask = (new_cap - 1) as! u64;
        for si in 0..log.str_off.len {
            var slot = (log.str_hash[si] & mask) as i64;
            while log.buckets[slot] >= 0 {
                slot = (slot + 1) & (new_cap - 1);
            }
            log.buckets[slot] = si;
        }
    }
    let mask = (log.buckets.len - 1) as! u64;
    var slot = (h & mask) as i64;
    while log.buckets[slot] >= 0 {
        slot = (slot + 1) & (log.buckets.len - 1);
    }
    let off = log.pool.len;
    log.pool.append(s);
    let idx = log.str_off.len;
    log.str_off.push(off);
    log.str_len.push(s.len);
    log.str_hash.push(h);
    log.buckets[slot] = idx;
    return off, s.len;
}

fn record(log: TraceLog&, ts: u64, lsn: u64, trace_id: u64, span_id: u64,
          kind: EventKind, actor: const u8[:], peer: const u8[:], label: const u8[:],
          parent_span_id: u64 = 0, cause_lsn: u64 = 0, trace_id_hi: u64 = 0, dur_ns: u64 = 0) {
    if !log.enabled { return; }
    let ao, al = intern_log_span(log, actor);
    let po, pl = intern_log_span(log, peer);
    let lo, ll = intern_log_span(log, label);
    log.events.push(TraceEvent {
        ts: ts,
        lsn: lsn,
        trace_id: trace_id,
        trace_id_hi: trace_id_hi,
        span_id: span_id,
        parent_span_id: parent_span_id,
        cause_lsn: cause_lsn,
        kind: kind,
        actor_off: ao,
        actor_len: al,
        peer_off: po,
        peer_len: pl,
        label_off: lo,
        label_len: ll,
        dur_ns: dur_ns,
    });
}

// Compile-time constant-foldable source-location recording (default `!BUILD_RELEASE`):
// when `capture == false`, 0 bytes are interned and the branch folds away completely.
inline fn record_loc(log: TraceLog&, ts: u64, lsn: u64, trace_id: u64, span_id: u64,
                     kind: EventKind, actor: const u8[:], peer: const u8[:], label: const u8[:],
                     capture: bool = !BUILD_RELEASE, parent_span_id: u64 = 0, cause_lsn: u64 = 0,
                     trace_id_hi: u64 = 0, dur_ns: u64 = 0, loc: SrcLoc = SrcLoc {}) {
    if !log.enabled { return; }
    let ao, al = intern_log_span(log, actor);
    let po, pl = intern_log_span(log, peer);
    let lo, ll = intern_log_span(log, label);
    var fo: i64 = 0;
    var fl: i64 = 0;
    var ln: i64 = 0;
    var uo: i64 = 0;
    var ul: i64 = 0;
    if capture {
        fo, fl = intern_log_span(log, loc.file);
        ln = loc.line;
        uo, ul = intern_log_span(log, loc.func);
    }
    log.events.push(TraceEvent {
        ts: ts, lsn: lsn, trace_id: trace_id, trace_id_hi: trace_id_hi,
        span_id: span_id, parent_span_id: parent_span_id, cause_lsn: cause_lsn,
        kind: kind, actor_off: ao, actor_len: al, peer_off: po, peer_len: pl,
        label_off: lo, label_len: ll, dur_ns: dur_ns,
        file_off: fo, file_len: fl, line: ln, func_off: uo, func_len: ul,
    });
}

pure fn span_str(pool: const u8[:], off: i64, len: i64) -> const u8[:] {
    if off < 0 || len <= 0 || off > pool.len || len > pool.len - off { return ""; }
    return pool[off..off + len];
}

// Emits one RFC 8259 JSON object per event (JSONL) with fused formatting (~2x fewer builder calls).
fn emit_jsonl(log: const TraceLog&, out: u8[>..]&) {
    for ev in log.events {
        format(out, "{\"ts\":", ev.ts, ",\"lsn\":", ev.lsn, ",\"trace_id\":", ev.trace_id,
               ",\"span_id\":", ev.span_id, ",\"parent_span_id\":", ev.parent_span_id,
               ",\"cause_lsn\":", ev.cause_lsn, ",\"kind\":");
        json::format_string(out, kind_name(ev.kind));
        out.append(",\"actor\":");
        json::format_string(out, span_str(log.pool, ev.actor_off, ev.actor_len));
        out.append(",\"peer\":");
        json::format_string(out, span_str(log.pool, ev.peer_off, ev.peer_len));
        out.append(",\"label\":");
        json::format_string(out, span_str(log.pool, ev.label_off, ev.label_len));
        if ev.dur_ns > 0 { format(out, ",\"dur_ns\":", ev.dur_ns); }
        if ev.file_len > 0 {
            out.append(",\"file\":");
            json::format_string(out, span_str(log.pool, ev.file_off, ev.file_len));
            format(out, ",\"line\":", ev.line);
            if ev.func_len > 0 {
                out.append(",\"func\":");
                json::format_string(out, span_str(log.pool, ev.func_off, ev.func_len));
            }
        }
        out.append("}\n");
    }
}

// Stage 37C-Perf: Perfetto / Chrome Trace Event JSON Export (`ui.perfetto.dev` compatible!).
// Maps each `TraceEvent` into `{"traceEvents":[...]}` with `pid` (process/track), `tid` (actor hash),
// microsecond timestamp `ts`, `ph:"i"` instant event, and causal `args`.
fn emit_chrome_trace(log: const TraceLog&, out: u8[>..]&, pid_label: const u8[:] = "CPU") {
    out.append("{\"traceEvents\":[");
    for i in 0..log.events.len {
        if i > 0 { out.push(','); }
        let ev = log.events[i];
        let actor = span_str(log.pool, ev.actor_off, ev.actor_len);
        let peer  = span_str(log.pool, ev.peer_off, ev.peer_len);
        let label = span_str(log.pool, ev.label_off, ev.label_len);
        let tid = (hash(actor) & 0xFFFF) as! i64;
        let ts_us = ev.ts / 1000;
        out.append("{\"name\":");
        json::format_string(out, if label.len > 0 { label } else { kind_name(ev.kind) });
        out.append(",\"cat\":");
        json::format_string(out, kind_name(ev.kind));
        if ev.dur_ns > 0 {
            let dur_us = ev.dur_ns / 1000;
            format(out, ",\"ph\":\"X\",\"ts\":", ts_us, ",\"dur\":", if dur_us > 0 { dur_us } else { 1 as u64 }, ",\"pid\":");
        } else {
            format(out, ",\"ph\":\"i\",\"s\":\"t\",\"ts\":", ts_us, ",\"pid\":");
        }
        json::format_string(out, pid_label);
        format(out, ",\"tid\":", tid, ",\"args\":{\"lsn\":", ev.lsn,
               ",\"trace_id\":", ev.trace_id, ",\"span_id\":", ev.span_id,
               ",\"parent_span_id\":", ev.parent_span_id, ",\"cause_lsn\":", ev.cause_lsn, ",\"actor\":");
        json::format_string(out, actor);
        out.append(",\"peer\":");
        json::format_string(out, peer);
        out.append("}}");
    }
    out.append("]}\n");
}

// Sanitizes an identifier for Mermaid participant IDs (`[A-Za-z0-9_]`, avoiding reserved `end`).
fn append_mermaid_id(out: u8[>..]&, s: const u8[:]) {
    if s.len == 0 {
        out.append("anon");
        return;
    }
    let c0 = s[0];
    let first_ok = (c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z') || c0 == '_';
    if !first_ok || eq_ignore_ascii_case(s, "end") {
        out.push('p');
        out.push('_');
    }
    for b in s {
        let ok = (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_';
        out.push(if ok { b } else { '_' });
    }
}

// Sanitizes a label for Mermaid text (strips control bytes and Mermaid syntax metacharacters).
fn append_mermaid_text(out: u8[>..]&, s: const u8[:]) {
    for b in s {
        if b < 0x20 || b == 0x7F {
            out.push(' ');
        } else if b == ';' || b == '"' || b == '<' || b == '>' || b == '#' || b == '\\' || b == '|' || b == '`' {
            out.push('_');
        } else {
            out.push(b);
        }
    }
}

// Emits a Mermaid `sequenceDiagram` showing actor-to-peer messages and state transitions.
fn emit_mermaid_seq(log: const TraceLog&, out: u8[>..]&) {
    out.append("sequenceDiagram\n");
    for ev in log.events {
        let actor = span_str(log.pool, ev.actor_off, ev.actor_len);
        let peer = span_str(log.pool, ev.peer_off, ev.peer_len);
        let label = span_str(log.pool, ev.label_off, ev.label_len);
        let has_peer = peer.len > 0 && peer != actor;
        match ev.kind {
            .Call | .Send | .Return | .Recv => {
                let arrow = match ev.kind { .Call | .Send => "->>", _ => "-->>" };
                out.append("    ");
                append_mermaid_id(out, actor);
                out.append(arrow);
                append_mermaid_id(out, if has_peer { peer } else { actor });
                out.append(": [");
                format(out, ev.lsn);
                out.append("] ");
                append_mermaid_text(out, label);
                out.push('\n');
            },
            _ => {
                out.append("    Note over ");
                append_mermaid_id(out, actor);
                if has_peer {
                    out.push(',');
                    append_mermaid_id(out, peer);
                }
                out.append(": ");
                out.append(kind_name(ev.kind));
                out.append(" [lsn=");
                format(out, ev.lsn);
                out.append("] ");
                append_mermaid_text(out, label);
                out.push('\n');
            },
        };
    }
}

// Emits a Mermaid `flowchart LR` summarizing actor interactions and fault/crash nodes.
fn emit_mermaid_flow(log: const TraceLog&, out: u8[>..]&) {
    out.append("flowchart LR\n");
    for i in 0..log.events.len {
        let ev = log.events[i];
        let actor = span_str(log.pool, ev.actor_off, ev.actor_len);
        let peer = span_str(log.pool, ev.peer_off, ev.peer_len);
        let label = span_str(log.pool, ev.label_off, ev.label_len);
        if peer.len > 0 && peer != actor {
            out.append("    ");
            append_mermaid_id(out, actor);
            out.append(" -->|\"");
            out.append(kind_name(ev.kind));
            out.append(": ");
            append_mermaid_text(out, label);
            out.append("\"| ");
            append_mermaid_id(out, peer);
            out.push('\n');
        } else {
            out.append("    ev_");
            format(out, i);
            out.append("[\"");
            append_mermaid_text(out, actor);
            out.append(" ");
            out.append(kind_name(ev.kind));
            out.append(" ");
            append_mermaid_text(out, label);
            out.append("\"]\n");
        }
    }
}

// Pluggable `inspect_html` view hook: renders an escaped HTML card with key/value metrics.
fn inspect_card_html(title: const u8[:], keys: (const u8[:])[:], vals: (const u8[:])[:], out: u8[>..]&) {
    out.append("<section class=\"gfork-inspect\"><h3>");
    html::escape(out, title);
    out.append("</h3><table><tbody>");
    let n = min(keys.len, vals.len);
    for i in 0..n {
        out.append("<tr><th>");
        html::escape(out, keys[i]);
        out.append("</th><td>");
        html::escape(out, vals[i]);
        out.append("</td></tr>");
    }
    out.append("</tbody></table></section>\n");
}

// Renders a `TraceLog` as an HTML table + embedded Mermaid sequence diagram.
fn inspect_html(log: const TraceLog&, title: const u8[:], out: u8[>..]&) {
    out.append("<section class=\"gfork-trace\"><h3>");
    html::escape(out, title);
    out.append("</h3><table><thead><tr><th>ts</th><th>lsn</th><th>kind</th><th>actor</th><th>peer</th><th>label</th></tr></thead><tbody>");
    for ev in log.events {
        out.append("<tr><td>");
        format(out, ev.ts);
        out.append("</td><td>");
        format(out, ev.lsn);
        out.append("</td><td>");
        out.append(kind_name(ev.kind));
        out.append("</td><td>");
        html::escape(out, span_str(log.pool, ev.actor_off, ev.actor_len));
        out.append("</td><td>");
        html::escape(out, span_str(log.pool, ev.peer_off, ev.peer_len));
        out.append("</td><td>");
        html::escape(out, span_str(log.pool, ev.label_off, ev.label_len));
        out.append("</td></tr>");
    }
    out.append("</tbody></table><pre class=\"mermaid\">");
    var mmd: u8[>..] = [];
    emit_mermaid_seq(log, mmd);
    html::escape(out, mmd);
    out.append("</pre></section>\n");
}

// Lowercase fixed-width 16-hex-char formatter for 64-bit OTLP IDs.
fn append_hex_u64(out: u8[>..]&, v: u64) {
    let hex = "0123456789abcdef";
    var buf: u8[16] = [0; 16];
    var i: i64 = 15;
    var x = v;
    while i >= 0 {
        buf[i] = hex[(x & 15) as i64];
        x >>= 4;
        i -= 1;
    }
    out.append(buf);
}

fn append_otlp_u64_attr(out: u8[>..]&, key: const u8[:], v: u64) {
    out.append(",{\"key\":\"");
    out.append(key);
    if v <= 9223372036854775807 {
        out.append("\",\"value\":{\"intValue\":\"");
    } else {
        out.append("\",\"value\":{\"stringValue\":\"");
    }
    format(out, v);
    out.append("\"}}");
}

// Emits OpenTelemetry OTLP/HTTP JSON (`ExportTraceServiceRequest`) over a `TraceLog`.
// Guarantees non-zero W3C/OTLP traceId/spanId, preserves `parent_span_id` and `cause_lsn`.
fn emit_otlp_json(log: const TraceLog&, service_name: const u8[:], out: u8[>..]&) {
    out.append("{\"resourceSpans\":[{\"resource\":{\"attributes\":[{\"key\":\"service.name\",\"value\":{\"stringValue\":");
    json::format_string(out, service_name);
    out.append("}}]},\"scopeSpans\":[{\"scope\":{\"name\":\"gfork.trace_ir\"},\"spans\":[");
    for i in 0..log.events.len {
        let ev = log.events[i];
        if i > 0 { out.push(','); }
        let tid_hi = ev.trace_id_hi;
        let tid_lo = if tid_hi == 0 && ev.trace_id == 0 { 1 as u64 } else { ev.trace_id };
        let sid = if ev.span_id == 0 { 1 as u64 } else { ev.span_id };
        out.append("{\"traceId\":\"");
        append_hex_u64(out, tid_hi);
        append_hex_u64(out, tid_lo);
        out.append("\",\"spanId\":\"");
        append_hex_u64(out, sid);
        out.push('"');
        if ev.parent_span_id != 0 {
            out.append(",\"parentSpanId\":\"");
            append_hex_u64(out, ev.parent_span_id);
            out.push('"');
        }
        out.append(",\"name\":");
        let lbl = span_str(log.pool, ev.label_off, ev.label_len);
        json::format_string(out, if lbl.len > 0 { lbl } else { kind_name(ev.kind) });
        out.append(",\"kind\":1,\"startTimeUnixNano\":\"");
        format(out, ev.ts);
        out.append("\",\"endTimeUnixNano\":\"");
        format(out, ev.ts + ev.dur_ns);
        out.append("\",\"attributes\":[{\"key\":\"gfork.kind\",\"value\":{\"stringValue\":");
        json::format_string(out, kind_name(ev.kind));
        out.append("}},{\"key\":\"gfork.actor\",\"value\":{\"stringValue\":");
        json::format_string(out, span_str(log.pool, ev.actor_off, ev.actor_len));
        out.append("}}");
        append_otlp_u64_attr(out, "gfork.lsn", ev.lsn);
        if ev.cause_lsn != 0 {
            append_otlp_u64_attr(out, "gfork.cause_lsn", ev.cause_lsn);
        }
        let peer = span_str(log.pool, ev.peer_off, ev.peer_len);
        if peer.len > 0 {
            out.append(",{\"key\":\"gfork.peer\",\"value\":{\"stringValue\":");
            json::format_string(out, peer);
            out.append("}}");
        }
        out.append("]}");
    }
    out.append("]}]}]}");
}
