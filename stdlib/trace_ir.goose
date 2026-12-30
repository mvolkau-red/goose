// Phase 34A1 (M3): Unified Structured Trace IR & Pluggable HTML Inspector.
// One JSONL + Mermaid sequence/flow emitter and lightweight `inspect_html` hook shared across
// Porcupine/Elle/VOPR/TLA+ counterexamples, Stage-3 trace instrumentation, and `gfork_dash`.
import std;
import json;
import html;
import binary;
import csr;
import dictionary;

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
    enabled:      bool            = true,
    events:       TraceEvent[>..] = [],
    pool:         u8[>..]         = [],
    // Deduplicated span-interning table (open-addressed hash index into `pool`).
    str_off:      i64[>..]        = [],
    str_len:      i64[>..]        = [],
    str_hash:     u64[>..]        = [],
    buckets:      i64[>..]        = [],
    // CP-204 (`V5a`): Portable flat circular flight-recorder ring (0 allocs on record, native + wasm32!).
    ring_cap:       i64             = 0,
    ring_head:      i64             = 0,
    ring_count:     i64             = 0,
    ring_dropped:   u64             = 0,
    ring_pool_cap:  i64             = 0,
    ring_str_cap:   i64             = 0,
    pool_truncated: i64             = 0,
}

fn clear(log: TraceLog&) {
    if log.ring_cap > 0 {
        log.ring_head = 0;
        log.ring_count = 0;
        log.ring_dropped = 0;
    } else {
        log.events.clear();
    }
    log.pool.clear();
    log.str_off.clear();
    log.str_len.clear();
    log.str_hash.clear();
    log.buckets.clear();
    log.pool_truncated = 0;
}

// Pre-allocates a bounded flat circular flight-recorder ring (`0` heap allocs on subsequent `record` calls,
// plus bounded string-pool & intern-entry caps so dynamic spans can never OOM!).
fn init_flight_ring(log: TraceLog&, cap: i64 = 4096, pool_cap: i64 = 262144, str_cap: i64 = 4096) {
    let c = if cap < 16 { 16 } else if cap > 1048576 { 1048576 } else { cap };
    log.events.clear();
    log.events.resize(c, TraceEvent {});
    log.pool.clear();
    log.str_off.clear();
    log.str_len.clear();
    log.str_hash.clear();
    log.buckets.clear();
    log.ring_cap = c;
    log.ring_head = 0;
    log.ring_count = 0;
    log.ring_dropped = 0;
    log.ring_pool_cap = if pool_cap < 256 { 256 } else { pool_cap };
    log.ring_str_cap = if str_cap < 16 { 16 } else { str_cap };
    log.pool_truncated = 0;
    log.enabled = true;
}

pure fn event_count(log: const TraceLog&) -> i64 {
    return if log.ring_cap > 0 && log.events.len >= log.ring_cap { log.ring_count } else { log.events.len };
}

pure fn event_at(log: const TraceLog&, logical_idx: i64) -> TraceEvent {
    if log.ring_cap > 0 && log.events.len >= log.ring_cap {
        let oldest = if log.ring_count < log.ring_cap { 0 } else { log.ring_head };
        let phys = (oldest + logical_idx) % log.ring_cap;
        return log.events[phys];
    }
    return log.events[logical_idx];
}

fn push_trace_event(log: TraceLog&, ev: TraceEvent) {
    if log.ring_cap > 0 && log.events.len >= log.ring_cap {
        log.events[log.ring_head] = ev;
        log.ring_head += 1;
        if log.ring_head >= log.ring_cap { log.ring_head = 0; }
        if log.ring_count < log.ring_cap {
            log.ring_count += 1;
        } else {
            log.ring_dropped += 1;
        }
    } else {
        log.events.push(ev);
    }
}

pure fn span_hash64(s: const u8[:]) -> u64 {
    let h = fnv1a_64(s);
    return if h == 0 { 1 } else { h };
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
    if log.ring_pool_cap > 0 && (log.pool.len + s.len > log.ring_pool_cap || log.str_off.len >= log.ring_str_cap) {
        log.pool_truncated += 1;
        return 0, 0;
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
    push_trace_event(log, TraceEvent {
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
    push_trace_event(log, TraceEvent {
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

pure fn parse_kind(s: const u8[:]) -> EventKind, bool {
    if s == "call" { return EventKind.Call, true; }
    if s == "return" { return EventKind.Return, true; }
    if s == "send" { return EventKind.Send, true; }
    if s == "recv" { return EventKind.Recv, true; }
    if s == "commit" { return EventKind.Commit, true; }
    if s == "crash" { return EventKind.Crash, true; }
    if s == "fault" { return EventKind.Fault, true; }
    if s == "checkpoint" { return EventKind.Checkpoint, true; }
    if s == "note" { return EventKind.Note, true; }
    return EventKind.Note, false;
}

// Shared fail-closed RFC 8259 JSONL parser (`trace_ir` & `gfork.trace.v1`):
// parses every non-empty JSON object line into `log` (rejecting duplicate keys, negative u64/line
// fields, unknown/missing `kind`, and trailing garbage; skipping unknown metadata keys cleanly)
// and returns parsed event count, or `-1` on any error (rolling back unbounded `log.events`).
fn read_jsonl(raw: const u8[:], log: TraceLog&) -> i64 {
    let saved_len = log.events.len;
    var count: i64 = 0;
    var bad = false;
    var sb: u8[>..] = [];
    each_split(raw, '\n') { ln_r =>
        if !bad {
            let ln = trim(ln_r);
            if ln.len > 0 {
                if ln[0] != '{' { bad = true; }
                else {
                    var ts: u64 = 0; var lsn: u64 = 0; var tid: u64 = 0; var tid_hi: u64 = 0;
                    var sid: u64 = 0; var psid: u64 = 0; var clsn: u64 = 0; var dur: u64 = 0;
                    var line_no: i64 = 0;
                    var seen: u32 = 0;
                    var kd: u8[>..] = []; var ac: u8[>..] = []; var pr: u8[>..] = []; var lb: u8[>..] = [];
                    var fl: u8[>..] = []; var fnm: u8[>..] = [];
                    var jr = json::reader(ln);
                    json::each_member_decoded(jr) { k =>
                        if k == "ts" || k == "ts_ns" {
                            if (seen & (1 << 0)) != 0 { bad = true; } seen |= (1 << 0);
                            ts = json::read_u64(jr);
                        } else if k == "lsn" {
                            if (seen & (1 << 1)) != 0 { bad = true; } seen |= (1 << 1);
                            lsn = json::read_u64(jr);
                        } else if k == "trace_id" || k == "tid" {
                            if (seen & (1 << 2)) != 0 { bad = true; } seen |= (1 << 2);
                            tid = json::read_u64(jr);
                        } else if k == "trace_id_hi" {
                            if (seen & (1 << 3)) != 0 { bad = true; } seen |= (1 << 3);
                            tid_hi = json::read_u64(jr);
                        } else if k == "span_id" {
                            if (seen & (1 << 4)) != 0 { bad = true; } seen |= (1 << 4);
                            sid = json::read_u64(jr);
                        } else if k == "parent_span_id" {
                            if (seen & (1 << 5)) != 0 { bad = true; } seen |= (1 << 5);
                            psid = json::read_u64(jr);
                        } else if k == "cause_lsn" {
                            if (seen & (1 << 6)) != 0 { bad = true; } seen |= (1 << 6);
                            clsn = json::read_u64(jr);
                        } else if k == "dur_ns" {
                            if (seen & (1 << 7)) != 0 { bad = true; } seen |= (1 << 7);
                            dur = json::read_u64(jr);
                        } else if k == "line" {
                            if (seen & (1 << 8)) != 0 { bad = true; } seen |= (1 << 8);
                            line_no = json::read_int(jr);
                            if line_no < 0 { bad = true; }
                        } else if k == "kind" {
                            if (seen & (1 << 9)) != 0 { bad = true; } seen |= (1 << 9);
                            sb.clear(); kd.append(json::read_string(jr, sb));
                        } else if k == "actor" {
                            if (seen & (1 << 10)) != 0 { bad = true; } seen |= (1 << 10);
                            sb.clear(); ac.append(json::read_string(jr, sb));
                        } else if k == "peer" {
                            if (seen & (1 << 11)) != 0 { bad = true; } seen |= (1 << 11);
                            sb.clear(); pr.append(json::read_string(jr, sb));
                        } else if k == "label" {
                            if (seen & (1 << 12)) != 0 { bad = true; } seen |= (1 << 12);
                            sb.clear(); lb.append(json::read_string(jr, sb));
                        } else if k == "file" {
                            if (seen & (1 << 13)) != 0 { bad = true; } seen |= (1 << 13);
                            sb.clear(); fl.append(json::read_string(jr, sb));
                        } else if k == "func" {
                            if (seen & (1 << 14)) != 0 { bad = true; } seen |= (1 << 14);
                            sb.clear(); fnm.append(json::read_string(jr, sb));
                        } else {
                            json::skip(jr);
                        }
                    };
                    if bad || !json::finish(jr) {
                        bad = true;
                    } else {
                        let ev_k, ok_k = parse_kind(kd[..]);
                        if !ok_k {
                            bad = true;
                        } else {
                            let ao, al = intern_log_span(log, ac[..]);
                            let po, pl = intern_log_span(log, pr[..]);
                            let lo, ll = intern_log_span(log, lb[..]);
                            let fo, fln = intern_log_span(log, fl[..]);
                            let uo, uln = intern_log_span(log, fnm[..]);
                            push_trace_event(log, TraceEvent {
                                ts: ts, lsn: lsn, trace_id: tid, trace_id_hi: tid_hi,
                                span_id: sid, parent_span_id: psid, cause_lsn: clsn,
                                kind: ev_k, actor_off: ao, actor_len: al, peer_off: po, peer_len: pl,
                                label_off: lo, label_len: ll, dur_ns: dur,
                                file_off: fo, file_len: fln, line: line_no, func_off: uo, func_len: uln,
                            });
                            count += 1;
                        }
                    }
                }
            }
        }
    };
    if bad {
        if log.ring_cap == 0 && log.events.len > saved_len {
            log.events.resize(saved_len, TraceEvent {});
        }
        return -1;
    }
    return count;
}

// Emits one RFC 8259 JSON object per event (JSONL) in chronological order (flat ring & unbounded!).
fn emit_jsonl(log: const TraceLog&, out: u8[>..]&) {
    let n = event_count(log);
    for ei in 0..n {
        let ev = event_at(log, ei);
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
    let n = event_count(log);
    for i in 0..n {
        if i > 0 { out.push(','); }
        let ev = event_at(log, i);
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
    let n_seq = event_count(log);
    for si in 0..n_seq {
        let ev = event_at(log, si);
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
    let n_fl = event_count(log);
    for i in 0..n_fl {
        let ev = event_at(log, i);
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
    let n_seq = event_count(log);
    for si in 0..n_seq {
        let ev = event_at(log, si);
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
    binary::append_hex_u64(out, v);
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
    let n_fl = event_count(log);
    for i in 0..n_fl {
        let ev = event_at(log, i);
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

fn append_folded_sanitized(out: u8[>..]&, s: const u8[:]) {
    for b in s {
        if b == ';' || b == ' ' || b == '\n' || b == '\r' || b == '\t' {
            out.push('_');
        } else {
            out.push(b);
        }
    }
}

// CP-204 (`V5a`): Brendan Gregg folded FlameGraph exporter (`actor;kind;label <dur_ns|1>\n`)
// in chronological ring order, suitable for `flamegraph.pl` / `inferno` / `speedscope`!
fn emit_flamegraph_folded(log: const TraceLog&, out: u8[>..]&) {
    let n = event_count(log);
    for i in 0..n {
        let ev = event_at(log, i);
        let act = span_str(log.pool, ev.actor_off, ev.actor_len);
        let lbl = span_str(log.pool, ev.label_off, ev.label_len);
        let peer = span_str(log.pool, ev.peer_off, ev.peer_len);
        if act.len > 0 { append_folded_sanitized(out, act); } else { out.append("main"); }
        out.push(';');
        out.append(kind_name(ev.kind));
        if peer.len > 0 { out.push(';'); append_folded_sanitized(out, peer); }
        if lbl.len > 0 { out.push(';'); append_folded_sanitized(out, lbl); }
        let weight: u64 = if ev.dur_ns > 0 { ev.dur_ns } else { 1 };
        format(out, " ", weight, "\n");
    }
}

// CP-204 Self-Diagnosing Flight-Ring Immune Loop helper:
// When observed `p999_ns` breaches `budget_p999_ns`, snapshots folded stacks from the flight ring
// and formats a canonical `perf_lesson1:-:` tombstone body for `gfork_mem` (`mem_record_perf_tombstone`)!
fn flight_check_spike_immune(log: const TraceLog&, workload_tag: const u8[:],
                             p999_ns: i64, budget_p999_ns: i64,
                             folded_out: u8[>..]&, tombstone_title_out: u8[>..]&) -> bool {
    folded_out.clear();
    tombstone_title_out.clear();
    if budget_p999_ns <= 0 || p999_ns <= budget_p999_ns { return false; }
    emit_flamegraph_folded(log, folded_out);
    format(tombstone_title_out, "perf_lesson1:-:", workload_tag, ":p999_spike");
    return true;
}

// 53C-CAUSAL-CEX-V2: O(V+E) backward causal slicing via `csr::csr_bfs_cone` over `cause_lsn` + `parent_span_id`
// edges! Works identically on unbounded `TraceLog` and circular flight-recorder rings (`event_count`/`event_at`).
// Writes chronologically sorted logical event indices reaching `target_idx` into `out_idxs` and returns count.
fn causal_slice_to(log: const TraceLog&, target_idx: i64, out_idxs: i64[>..]&) -> i64 {
    out_idxs.clear();
    let n = event_count(log);
    if target_idx < 0 || target_idx >= n { return 0; }

    var lsn_map = dictionary<u64, i64> {};
    var span_map = dictionary<u64, i64> {};
    // First-occurrence wins: preserves opening `Call` event for shared Call/Return `span_id` (never jumps to future `Return`!).
    for i in 0..n {
        let ev = event_at(log, i);
        if ev.lsn != 0 && !lsn_map.contains(ev.lsn) { let _ = lsn_map.insert(ev.lsn, i); }
        if ev.span_id != 0 && !span_map.contains(ev.span_id) { let _ = span_map.insert(ev.span_id, i); }
    }

    var src_e: u32[>..] = [];
    var dst_e: u32[>..] = [];
    for i in 0..n {
        let ev = event_at(log, i);
        if ev.cause_lsn != 0 {
            let p = lsn_map.get(ev.cause_lsn) ?? -1;
            if p >= 0 && p != i {
                src_e.push(i as! u32);
                dst_e.push(p as! u32);
            }
        }
        if ev.parent_span_id != 0 {
            let p = span_map.get(ev.parent_span_id) ?? -1;
            if p >= 0 && p != i {
                src_e.push(i as! u32);
                dst_e.push(p as! u32);
            }
        }
    }

    var rev_g = csr::CsrSlice<u32> {};
    var sc = csr::GraphScratch {};
    if !csr::csr_build_directed(rev_g, sc, n, src_e[..], dst_e[..]) { return 0; }

    let seeds: u32[1] = [target_idx as! u32];
    let no_stop: u8[0] = [];
    var cone: u32[>..] = [];
    csr::csr_bfs_cone(rev_g, sc, seeds[..], no_stop[..], cone);
    sort(cone[..]) { a, b => a < b };
    for u in cone { out_idxs.push(u); }
    return out_idxs.len;
}

// Materializes the backward causal cone to `target_idx` into a fresh chronological `TraceLog` (preserving all
// causal metadata & interned strings), collapsing noisy multi-thousand-event traces 200x+ before `ddmin`!
fn causal_slice_log(src: const TraceLog&, target_idx: i64, dst: TraceLog&) -> i64 {
    clear(dst);
    var idxs: i64[>..] = [];
    let cnt = causal_slice_to(src, target_idx, idxs);
    for idx in idxs {
        let ev = event_at(src, idx);
        let ao, al = intern_log_span(dst, span_str(src.pool, ev.actor_off, ev.actor_len));
        let po, pl = intern_log_span(dst, span_str(src.pool, ev.peer_off, ev.peer_len));
        let lo, ll = intern_log_span(dst, span_str(src.pool, ev.label_off, ev.label_len));
        let fo, fl = intern_log_span(dst, span_str(src.pool, ev.file_off, ev.file_len));
        let uo, ul = intern_log_span(dst, span_str(src.pool, ev.func_off, ev.func_len));
        push_trace_event(dst, TraceEvent {
            ts: ev.ts, lsn: ev.lsn, trace_id: ev.trace_id, trace_id_hi: ev.trace_id_hi,
            span_id: ev.span_id, parent_span_id: ev.parent_span_id, cause_lsn: ev.cause_lsn,
            kind: ev.kind, actor_off: ao, actor_len: al, peer_off: po, peer_len: pl,
            label_off: lo, label_len: ll, dur_ns: ev.dur_ns,
            file_off: fo, file_len: fl, line: ev.line, func_off: uo, func_len: ul,
        });
    }
    return cnt;
}
