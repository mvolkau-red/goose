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
        if ev.file_len > 0 {
            out.append(",\"file\":");
            json::format_string(out, span_str(log.pool, ev.file_off, ev.file_len));
            format(out, ",\"line\":", ev.line);
            if ev.func_len > 0 {
                out.append(",\"func\":");
                json::format_string(out, span_str(log.pool, ev.func_off, ev.func_len));
            }
        }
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
        if ev.file_len > 0 {
            out.append(",{\"key\":\"code.filepath\",\"value\":{\"stringValue\":");
            json::format_string(out, span_str(log.pool, ev.file_off, ev.file_len));
            out.append("}}");
            if ev.line >= 0 {
                out.append(",{\"key\":\"code.lineno\",\"value\":{\"intValue\":\"");
                format(out, ev.line);
                out.append("\"}}");
            }
            if ev.func_len > 0 {
                out.append(",{\"key\":\"code.function\",\"value\":{\"stringValue\":");
                json::format_string(out, span_str(log.pool, ev.func_off, ev.func_len));
                out.append("}}");
            }
        }
        out.append("]}");
    }
    out.append("]}]}]}");
}

fn append_folded_sanitized(out: u8[>..]&, s: const u8[:]) {
    for b in s {
        if b <= 0x20 || b == 0x7F || b == ';' {
            out.push('_');
        } else {
            out.push(b);
        }
    }
}

fn format_folded_stack(log: const TraceLog&, ev: TraceEvent, out: u8[>..]&) {
    let act = span_str(log.pool, ev.actor_off, ev.actor_len);
    let lbl = span_str(log.pool, ev.label_off, ev.label_len);
    let peer = span_str(log.pool, ev.peer_off, ev.peer_len);
    if act.len > 0 { append_folded_sanitized(out, act); } else { out.append("main"); }
    out.push(';');
    out.append(kind_name(ev.kind));
    if peer.len > 0 { out.push(';'); append_folded_sanitized(out, peer); }
    if lbl.len > 0 { out.push(';'); append_folded_sanitized(out, lbl); }
    if ev.file_len > 0 {
        out.push(';');
        append_folded_sanitized(out, span_str(log.pool, ev.file_off, ev.file_len));
        format(out, ":", ev.line);
        if ev.func_len > 0 {
            out.push(':');
            append_folded_sanitized(out, span_str(log.pool, ev.func_off, ev.func_len));
        }
    }
}

// `53C-TRACE-DIFF-HEATMAP-COZ` + `54A-REPLAY-DDMIN-FLAGGER`: Exact percentile `dur_ns` threshold (`p99` / `p999`).
fn trace_percentile_dur_ns(log: const TraceLog&, num: i64, den: i64) -> u64 {
    let n = event_count(log);
    if n <= 0 || den <= 0 || num < 0 { return 0; }
    var durs: u64[>..] = [];
    for i in 0..n { durs.push(event_at(log, i).dur_ns); }
    sort(durs[..]) { a, b => a < b };
    let idx = min(n - 1, (n * num) / den);
    return durs[idx];
}

fn trace_p99_dur_ns(log: const TraceLog&) -> u64 = trace_percentile_dur_ns(log, 99, 100);
fn trace_p999_dur_ns(log: const TraceLog&) -> u64 = trace_percentile_dur_ns(log, 999, 1000);

// `54A-REPLAY-DDMIN-FLAGGER`: Shared deterministic runtime-to-code flag collector (reused by `replay` & `sympathy`).
struct TraceFlag {
    file_off:   i64         = 0,
    file_len:   i64         = 0,
    line:       i64         = 0,
    func_off:   i64         = 0,
    func_len:   i64         = 0,
    fix_class:  const u8[:] = "",
    patch_kind: const u8[:] = "",
    max_dur_ns: u64         = 0,
    count:      i64         = 0,
    has_fault:  bool        = false,
    fric_off:   i64         = 0,
    fric_len:   i64         = 0,
    fric_new:   bool        = false,
}

pure fn func_short_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len == 0 || b.len == 0 { return false; }
    if a == b { return true; }
    let sa = rfind_bytes(a, "::");
    let sb = rfind_bytes(b, "::");
    if sa >= 0 && sb >= 0 { return false; } // Both qualified and unequal (`a::f != b::f`)!
    if sa >= 0 { return sa + 2 < a.len && a[sa + 2..] == b; }
    if sb >= 0 { return sb + 2 < b.len && b[sb + 2..] == a; }
    return false;
}

pure fn path_basename(p: const u8[:]) -> const u8[:] {
    var s = rfind_byte(p, '/');
    let bs = rfind_byte(p, '\\');
    if bs > s { s = bs; }
    return if s >= 0 && s + 1 < p.len { p[s + 1..] } else { p };
}

pure fn path_matches_target(ev_file: const u8[:], target: const u8[:]) -> bool {
    if ev_file.len == 0 || target.len == 0 { return false; }
    if ev_file == target { return true; }
    let eb = path_basename(ev_file);
    let tb = path_basename(target);
    return eb.len > 0 && eb == tb;
}

pure fn classify_eff_fix(eff_mask: i64, ef_blocking: i64, ef_alloc: i64, ef_abort: i64) -> const u8[:], const u8[:], bool {
    if (eff_mask & ef_blocking) != 0 { return "BLOCKING_ON_HOT_PATH", "move_off_hot_path", true; }
    if (eff_mask & ef_alloc) != 0 { return "ALLOC_ON_HOT_PATH", "hoist_alloc", true; }
    if (eff_mask & ef_abort) != 0 { return "UNPROVED_TRAP_ON_HOT_PATH", "prove_bounds_z3", true; }
    return "", "", false;
}

// Fail-closed: skips any event with `file_len == 0`; emits `0` flags on clean traces; upgrades deduped
// spike sites to `RUNTIME_FAULT_SRCLOC` if a subsequent `Fault`/`Crash` hits the same `(file, line, func)`.
fn collect_trace_flags(log: const TraceLog&, budget_p999_ns: u64, tail_min_ns: u64,
                       pool: u8[>..]&, out: TraceFlag[>..]&) -> u64, bool {
    out.clear();
    let n = event_count(log);
    if n <= 0 { return 0, false; }
    let p999_ns = trace_p999_dur_ns(log);
    let spike = budget_p999_ns > 0 && p999_ns > budget_p999_ns;
    for i in 0..n {
        let ev = event_at(log, i);
        let is_fault = ev.kind == EventKind.Fault || ev.kind == EventKind.Crash;
        let is_spike = spike && ev.dur_ns > budget_p999_ns;
        let is_tail = tail_min_ns > 0 && ev.dur_ns >= tail_min_ns;
        if !is_fault && !is_spike && !is_tail { continue; }
        if ev.file_len <= 0 { continue; }
        let fpath = span_str(log.pool, ev.file_off, ev.file_len);
        let ffunc = span_str(log.pool, ev.func_off, ev.func_len);
        if fpath.len == 0 { continue; }
        var dup_i: i64 = -1;
        for fi in 0..out.len {
            let ex = out[fi];
            if ex.line == ev.line &&
               pool[ex.file_off..ex.file_off + ex.file_len] == fpath &&
               pool[ex.func_off..ex.func_off + ex.func_len] == ffunc {
                dup_i = fi;
                break;
            }
        }
        if dup_i >= 0 {
            out[dup_i].count += 1;
            if ev.dur_ns > out[dup_i].max_dur_ns { out[dup_i].max_dur_ns = ev.dur_ns; }
            if is_fault && !out[dup_i].has_fault {
                out[dup_i].has_fault = true;
                out[dup_i].fix_class = "RUNTIME_FAULT_SRCLOC";
                out[dup_i].patch_kind = "inspect_fault_site";
            }
            continue;
        }
        let fo = pool.len; pool.append(fpath);
        let uo = pool.len; pool.append(ffunc);
        out.push(TraceFlag {
            file_off: fo, file_len: fpath.len, line: ev.line,
            func_off: uo, func_len: ffunc.len,
            fix_class: if is_fault { "RUNTIME_FAULT_SRCLOC" } else { "P999_SPIKE_SRCLOC" },
            patch_kind: if is_fault { "inspect_fault_site" } else { "optimize_hot_site" },
            max_dur_ns: ev.dur_ns, count: 1, has_fault: is_fault,
        });
    }
    return p999_ns, spike;
}

// CP-204 (`V5a`) + `53C-TRACE-DIFF-HEATMAP-COZ`: Brendan Gregg folded FlameGraph exporter
// (`actor;kind[;peer][;label] <dur_ns|1>\n`) with optional `min_dur_ns` tail-only jank filter (`0` = all).
fn emit_flamegraph_folded(log: const TraceLog&, out: u8[>..]&, min_dur_ns: u64 = 0) {
    let n = event_count(log);
    for i in 0..n {
        let ev = event_at(log, i);
        if min_dur_ns > 0 && ev.dur_ns < min_dur_ns { continue; }
        format_folded_stack(log, ev, out);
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

fn causal_slice_indexed(log: const TraceLog&, target_idx: i64,
                        lsn_map: dictionary<u64, i64>&, span_map: dictionary<u64, i64>&,
                        out_idxs: i64[>..]&) -> i64 {
    out_idxs.clear();
    let n = event_count(log);
    if target_idx < 0 || target_idx >= n { return 0; }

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
        var p1: i64 = -1;
        if ev.cause_lsn != 0 {
            p1 = lsn_map.get(ev.cause_lsn) ?? -1;
            if p1 >= 0 && p1 != i {
                src_e.push(i as! u32);
                dst_e.push(p1 as! u32);
            }
        }
        if ev.parent_span_id != 0 {
            let p2 = span_map.get(ev.parent_span_id) ?? -1;
            if p2 >= 0 && p2 != i && p2 != p1 {
                src_e.push(i as! u32);
                dst_e.push(p2 as! u32);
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

// 53C-CAUSAL-CEX-V2: O(V+E) backward causal slicing via `csr::csr_bfs_cone` over `cause_lsn` + `parent_span_id`
// edges! Works identically on unbounded `TraceLog` and circular flight-recorder rings (`event_count`/`event_at`).
// Writes chronologically sorted logical event indices reaching `target_idx` into `out_idxs` and returns count.
fn causal_slice_to(log: const TraceLog&, target_idx: i64, out_idxs: i64[>..]&) -> i64 {
    var lsn_map = dictionary<u64, i64> {};
    var span_map = dictionary<u64, i64> {};
    return causal_slice_indexed(log, target_idx, lsn_map, span_map, out_idxs);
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

// ============================================================================
// `53C-TRACE-DIFF-HEATMAP-COZ`: Unified Zero-Tax Observability Lens
//   (a) Differential FlameGraph + deterministic <=30-tok Agent Regression Digest
//   (b) Exact 960 B POD 20x24 FlameScope Subsecond-Offset x Log2-Latency Heatmap
//   (c) Portable Offline CSR-DAG Critical-Path COZ (10%/25%/50% per-label shrink)
// ============================================================================

fn intern_key_idx(keys: csr::CsrBytes&, hmap: dictionary<u64, i64>&, k: const u8[:]) -> i64 {
    let h = span_hash64(k);
    let existing = hmap.get(h) ?? -1;
    if existing >= 0 {
        if csr::csr_get(keys, existing) == k { return existing; }
        let n = csr::csr_len(keys);
        for i in 0..n {
            if csr::csr_get(keys, i) == k { return i; }
        }
    }
    let id = csr::csr_push(keys, k);
    if existing < 0 { let _ = hmap.insert(h, id); }
    return id;
}

const U64_MAX_VAL: u64 = 0xFFFFFFFFFFFFFFFF;

pure fn sat_add_u64(a: u64, b: u64) -> u64 {
    return if b > U64_MAX_VAL - a { U64_MAX_VAL } else { a + b };
}

pure fn u64_delta(base: u64, curr: u64) -> bool, u64 {
    if curr >= base { return false, curr - base; }
    return true, base - curr;
}

fn format_signed_dur_compact(out: u8[>..]&, is_neg: bool, abs_d: u64) {
    out.push(if is_neg { '-' } else { '+' });
    if abs_d > 0 && abs_d < 1000 {
        format(out, abs_d, "ns");
    } else {
        format(out, abs_d / 1000, "us");
    }
}

fn agg_folded_weights(log: const TraceLog&, min_dur_ns: u64, keys: csr::CsrBytes&,
                      hmap: dictionary<u64, i64>&, weights: u64[>..]&) -> u64 {
    var total: u64 = 0;
    var kbuf: u8[>..] = [];
    let n = event_count(log);
    for i in 0..n {
        let ev = event_at(log, i);
        if min_dur_ns > 0 && ev.dur_ns < min_dur_ns { continue; }
        kbuf.clear();
        format_folded_stack(log, ev, kbuf);
        let id = intern_key_idx(keys, hmap, kbuf[..]);
        while weights.len <= id { weights.push(0); }
        let w: u64 = if ev.dur_ns > 0 { ev.dur_ns } else { 1 };
        weights[id] = sat_add_u64(weights[id], w);
        total = sat_add_u64(total, w);
    }
    return total;
}

// Emits red/blue folded A/B delta lines (`<stack> <base_ns> <curr_ns> <+/-delta_ns>\n`) into `diff_out`
// and a deterministic <=30-token Agent Top-N Regression Digest into `digest_out`. Returns changed stack count.
fn diff_flamegraph(base_log: const TraceLog&, curr_log: const TraceLog&,
                   diff_out: u8[>..]&, digest_out: u8[>..]&,
                   top_n: i64 = 3, min_dur_ns: u64 = 0) -> i64 {
    diff_out.clear();
    digest_out.clear();
    var keys = csr::CsrBytes {};
    var hmap = dictionary<u64, i64> {};
    var base_w: u64[>..] = [];
    var curr_w: u64[>..] = [];
    let base_tot = agg_folded_weights(base_log, min_dur_ns, keys, hmap, base_w);
    let curr_tot = agg_folded_weights(curr_log, min_dur_ns, keys, hmap, curr_w);
    let nk = csr::csr_len(keys);
    while base_w.len < nk { base_w.push(0); }
    while curr_w.len < nk { curr_w.push(0); }

    var changed: i64[>..] = [];
    for i in 0..nk {
        if curr_w[i] != base_w[i] { changed.push(i); }
    }
    if changed.len > 1 {
        sort(changed[..]) { a, b =>
            let na, aa = u64_delta(base_w[a], curr_w[a]);
            let nb, ab = u64_delta(base_w[b], curr_w[b]);
            if aa != ab { aa > ab }
            else if na != nb { !na }
            else { compare(csr::csr_get(keys, a), csr::csr_get(keys, b)) < 0 }
        };
    }

    for id in changed {
        let neg, abs_d = u64_delta(base_w[id], curr_w[id]);
        diff_out.append(csr::csr_get(keys, id));
        format(diff_out, " ", base_w[id], " ", curr_w[id], " ", if neg { "-" } else { "+" }, abs_d, "\n");
    }

    let net_neg, net_abs = u64_delta(base_tot, curr_tot);
    format(digest_out, "DIFF_DIGEST base=", base_tot / 1000, "us curr=", curr_tot / 1000, "us net=");
    format_signed_dur_compact(digest_out, net_neg, net_abs);
    digest_out.append(" top=[");
    let show_n = if top_n > 0 { min(top_n, changed.len) } else { 0 };
    for ti in 0..show_n {
        let id = changed[ti];
        let neg, abs_d = u64_delta(base_w[id], curr_w[id]);
        let k = csr::csr_get(keys, id);
        let semi = rfind_byte(k, ';');
        let leaf = if semi >= 0 && semi + 1 < k.len { k[semi + 1..] } else { k };
        let leaf_tr = if leaf.len > 24 { leaf[..24] } else { leaf };
        if ti > 0 { digest_out.push(','); }
        digest_out.append(leaf_tr);
        digest_out.push(':');
        format_signed_dur_compact(digest_out, neg, abs_d);
    }
    digest_out.append("]\n");
    return changed.len;
}

// Exact 960-byte POD 20x24 FlameScope subsecond-offset (50ms cols) x log2-latency (128ns base rows) heatmap.
const HEATMAP_COLS: i64 = 20;
const HEATMAP_ROWS: i64 = 24;

struct FlameHeatmap960 {
    cells: u16[480] = [0; 480],
}
#assert sizeof<FlameHeatmap960> == 960;

pure fn heatmap_col_of_ts(ts_ns: u64) -> i64 {
    return ((ts_ns % 1000000000) / 50000000) as! i64;
}

pure fn heatmap_row_of_dur(dur_ns: u64) -> i64 {
    let q = dur_ns >> 7; // 128ns base unit: row 0 = <256ns, row 13 = ~1ms, row 20 = ~134ms, row 23 = >=1.07s
    if q == 0 { return 0; }
    let r = 63 - clz(q);
    return if r >= HEATMAP_ROWS { HEATMAP_ROWS - 1 } else { r };
}

fn build_subsecond_heatmap(log: const TraceLog&, hm: FlameHeatmap960&, min_dur_ns: u64 = 0) -> i64 {
    for i in 0..480 { hm.cells[i] = 0; }
    var cnt: i64 = 0;
    let n = event_count(log);
    for i in 0..n {
        let ev = event_at(log, i);
        if min_dur_ns > 0 && ev.dur_ns < min_dur_ns { continue; }
        let c = heatmap_col_of_ts(ev.ts);
        let r = heatmap_row_of_dur(ev.dur_ns);
        let idx = r * HEATMAP_COLS + c;
        if hm.cells[idx] < 65535 { hm.cells[idx] += 1; }
        cnt += 1;
    }
    return cnt;
}

pure fn heatmap_peak_cell(hm: const FlameHeatmap960&) -> i64, i64, u16 {
    var best_c: i64 = 0;
    var best_r: i64 = 0;
    var best_v: u16 = 0;
    for r in 0..HEATMAP_ROWS {
        for c in 0..HEATMAP_COLS {
            let v = hm.cells[r * HEATMAP_COLS + c];
            if v > best_v {
                best_v = v;
                best_c = c;
                best_r = r;
            }
        }
    }
    return best_c, best_r, best_v;
}

fn emit_heatmap_ascii(hm: const FlameHeatmap960&, out: u8[>..]&) {
    let ramp = " .:-=+*#%@";
    let pc, pr, pv = heatmap_peak_cell(hm);
    format(out, "HEATMAP 20x24 (50ms cols x log2-128ns rows, peak=c", pc, "@", pc * 50, "ms r", pr, " cnt=", pv, ")\n");
    var r = HEATMAP_ROWS - 1;
    while r >= 0 {
        if r < 10 { out.push('0'); }
        format(out, r, "|");
        for c in 0..HEATMAP_COLS {
            let v = hm.cells[r * HEATMAP_COLS + c];
            if v == 0 {
                out.push(' ');
            } else {
                let v64: i64 = v;
                let p64: i64 = pv;
                let lv = if pv > 1 { 1 + (v64 * 8) / p64 } else { 9 };
                out.push(ramp[min(9, max(1, lv))]);
            }
        }
        out.append("|\n");
        r -= 1;
    }
    out.append("   +0ms     500ms   950ms\n");
}

fn emit_heatmap_json(hm: const FlameHeatmap960&, out: u8[>..]&) {
    let pc, pr, pv = heatmap_peak_cell(hm);
    var jw = json::Writer { out: out, indent: 0 };
    json::write_object(jw) {
        json::write_key(jw, "schema");    json::write_string(jw, "gfork.heatmap.v1");
        json::write_key(jw, "cols");      json::write_int(jw, HEATMAP_COLS);
        json::write_key(jw, "rows");      json::write_int(jw, HEATMAP_ROWS);
        json::write_key(jw, "col_ms");    json::write_int(jw, 50);
        json::write_key(jw, "peak_col");  json::write_int(jw, pc);
        json::write_key(jw, "peak_row");  json::write_int(jw, pr);
        json::write_key(jw, "peak_cnt");  json::write_int(jw, pv);
        json::write_key(jw, "nonzero");
        json::write_array(jw) {
            for r in 0..HEATMAP_ROWS {
                for c in 0..HEATMAP_COLS {
                    let v = hm.cells[r * HEATMAP_COLS + c];
                    if v > 0 {
                        json::write_array(jw) {
                            json::write_int(jw, c);
                            json::write_int(jw, r);
                            json::write_int(jw, v);
                        };
                    }
                }
            }
        };
    };
}

// Portable offline CSR-DAG Critical-Path COZ sensitivity entry (10% / 25% / 50% virtual speedup).
struct CozEntry {
    label_id:  i64 = 0,
    base_ns:   u64 = 0,
    save10_ns: u64 = 0,
    save25_ns: u64 = 0,
    save50_ns: u64 = 0,
}

fn coz_eval_cp_dp(fwd: const csr::CsrSlice<u32>&, topo: const i64[:], durs: const u64[:],
                  node_lbl: const i64[:], target_lid: i64, shrink_pct: u64,
                  target_cone_idx: i64, dp: u64[>..]&) -> u64 {
    let m = durs.len;
    let keep = 100 - shrink_pct;
    for i in 0..m { dp[i] = 0; }
    for u in topo {
        let du = if target_lid >= 0 && node_lbl[u] == target_lid {
            (durs[u] / 100) * keep + ((durs[u] % 100) * keep) / 100
        } else {
            durs[u]
        };
        let end_u = sat_add_u64(dp[u], du);
        dp[u] = end_u;
        for v_u32 in csr::slice_get(fwd, u) {
            let v: i64 = v_u32;
            if end_u > dp[v] { dp[v] = end_u; }
        }
    }
    return dp[target_cone_idx];
}

// Portable Offline CSR-DAG Critical-Path COZ over `causal_slice_to`: simulates 10%/25%/50% per-label
// `dur_ns` virtual speedups on the causal DAG reaching `target_idx` (`-1` = last event) and returns
// `(base_cp_ns, ok)`. Populates `labels` (`csr::CsrBytes`) and `results` sorted descending by `save50_ns`.
fn causal_coz_sensitivity(log: const TraceLog&, target_idx: i64,
                          labels: csr::CsrBytes&, results: CozEntry[>..]&) -> u64, bool {
    csr::csr_clear(labels);
    results.clear();
    let n = event_count(log);
    if n <= 0 || target_idx < -1 { return 0, false; }
    let eff_t = if target_idx == -1 { n - 1 } else { target_idx };
    if eff_t < 0 || eff_t >= n { return 0, false; }

    var lsn_map = dictionary<u64, i64> {};
    var span_map = dictionary<u64, i64> {};
    var cone: i64[>..] = [];
    let m = causal_slice_indexed(log, eff_t, lsn_map, span_map, cone);
    if m <= 0 { return 0, false; }

    var orig_to_c: i64[>..] = [];
    orig_to_c.resize(n, -1);
    var target_c: i64 = -1;
    for ci in 0..m {
        orig_to_c[cone[ci]] = ci;
        if cone[ci] == eff_t { target_c = ci; }
    }
    if target_c < 0 { return 0, false; }

    var src_e: u32[>..] = [];
    var dst_e: u32[>..] = [];
    var in_deg: i64[>..] = [];
    in_deg.resize(m, 0);
    var durs: u64[>..] = [];
    var node_lbl: i64[>..] = [];
    var lbl_map = dictionary<u64, i64> {};
    var lbl_base: u64[>..] = [];
    for ci in 0..m {
        let oi = cone[ci];
        let ev = event_at(log, oi);
        let d: u64 = if ev.dur_ns > 0 { ev.dur_ns } else { 1 };
        durs.push(d);
        let lbl = span_str(log.pool, ev.label_off, ev.label_len);
        let act = span_str(log.pool, ev.actor_off, ev.actor_len);
        let tag = if lbl.len > 0 { lbl } else if act.len > 0 { act } else { "unknown" };
        let lid = intern_key_idx(labels, lbl_map, tag);
        while lbl_base.len <= lid { lbl_base.push(0); }
        lbl_base[lid] = sat_add_u64(lbl_base[lid], d);
        node_lbl.push(lid);

        var p1: i64 = -1;
        if ev.cause_lsn != 0 {
            let po = lsn_map.get(ev.cause_lsn) ?? -1;
            if po >= 0 && po != oi { p1 = orig_to_c[po]; }
        }
        var p2: i64 = -1;
        if ev.parent_span_id != 0 {
            let po = span_map.get(ev.parent_span_id) ?? -1;
            if po >= 0 && po != oi { p2 = orig_to_c[po]; }
        }
        if p1 >= 0 && p1 != ci {
            src_e.push(p1 as! u32); dst_e.push(ci as! u32); in_deg[ci] += 1;
        }
        if p2 >= 0 && p2 != ci && p2 != p1 {
            src_e.push(p2 as! u32); dst_e.push(ci as! u32); in_deg[ci] += 1;
        }
    }

    var fwd = csr::CsrSlice<u32> {};
    var sc = csr::GraphScratch {};
    if !csr::csr_build_directed(fwd, sc, m, src_e[..], dst_e[..]) { return 0, false; }

    // Kahn's topological sort (fails closed on cycle instead of hanging!).
    var topo: i64[>..] = [];
    for i in 0..m { if in_deg[i] == 0 { topo.push(i); } }
    var qh: i64 = 0;
    while qh < topo.len {
        let u = topo[qh]; qh += 1;
        for v_u32 in csr::slice_get(fwd, u) {
            let v: i64 = v_u32;
            in_deg[v] -= 1;
            if in_deg[v] == 0 { topo.push(v); }
        }
    }
    if topo.len != m { return 0, false; }

    var dp: u64[>..] = [];
    dp.resize(m, 0);
    let base_cp = coz_eval_cp_dp(fwd, topo[..], durs[..], node_lbl[..], -1, 0, target_c, dp);

    // One O(V+E) reverse tight-edge pass marks labels on any critical path so off-critical labels skip all 3 DP passes!
    let nl = csr::csr_len(labels);
    var on_crit_lbl: u8[>..] = [];
    on_crit_lbl.resize(nl, 0);
    if base_cp < U64_MAX_VAL {
        var on_crit: u8[>..] = [];
        on_crit.resize(m, 0);
        on_crit[target_c] = 1;
        var ti = m - 1;
        while ti >= 0 {
            let u = topo[ti];
            if on_crit[u] == 0 {
                for v_u32 in csr::slice_get(fwd, u) {
                    let v: i64 = v_u32;
                    if on_crit[v] != 0 && sat_add_u64(dp[u], durs[v]) == dp[v] {
                        on_crit[u] = 1;
                        break;
                    }
                }
            }
            if on_crit[u] != 0 { on_crit_lbl[node_lbl[u]] = 1; }
            ti -= 1;
        }
    } else {
        for lid in 0..nl { on_crit_lbl[lid] = 1; }
    }

    for lid in 0..nl {
        var s10: u64 = 0;
        var s25: u64 = 0;
        var s50: u64 = 0;
        if on_crit_lbl[lid] != 0 {
            let c50 = coz_eval_cp_dp(fwd, topo[..], durs[..], node_lbl[..], lid, 50, target_c, dp);
            if base_cp > c50 {
                s50 = base_cp - c50;
                let c10 = coz_eval_cp_dp(fwd, topo[..], durs[..], node_lbl[..], lid, 10, target_c, dp);
                let c25 = coz_eval_cp_dp(fwd, topo[..], durs[..], node_lbl[..], lid, 25, target_c, dp);
                if base_cp > c10 { s10 = base_cp - c10; }
                if base_cp > c25 { s25 = base_cp - c25; }
            }
        }
        results.push(CozEntry {
            label_id:  lid,
            base_ns:   lbl_base[lid],
            save10_ns: s10,
            save25_ns: s25,
            save50_ns: s50,
        });
    }
    if results.len > 1 {
        sort(results[..]) { a, b =>
            if a.save50_ns != b.save50_ns { a.save50_ns > b.save50_ns }
            else if a.save25_ns != b.save25_ns { a.save25_ns > b.save25_ns }
            else if a.save10_ns != b.save10_ns { a.save10_ns > b.save10_ns }
            else { compare(csr::csr_get(labels, a.label_id), csr::csr_get(labels, b.label_id)) < 0 }
        };
    }
    return base_cp, true;
}
