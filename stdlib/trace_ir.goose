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
    ts:        u64       = 0,
    lsn:       u64       = 0,
    trace_id:  u64       = 0,
    span_id:   u64       = 0,
    kind:      EventKind = EventKind.Note,
    actor_off: i64       = 0,
    actor_len: i64       = 0,
    peer_off:  i64       = 0,
    peer_len:  i64       = 0,
    label_off: i64       = 0,
    label_len: i64       = 0,
}

root struct TraceLog {
    events: TraceEvent[>..] = [],
    pool:   u8[>..]         = [],
}

fn clear(log: TraceLog&) {
    log.events.clear();
    log.pool.clear();
}

fn intern_span(pool: u8[>..]&, s: const u8[:]) -> i64, i64 {
    let off = pool.len;
    pool.append(s);
    return off, s.len;
}

fn record(log: TraceLog&, ts: u64, lsn: u64, trace_id: u64, span_id: u64,
          kind: EventKind, actor: const u8[:], peer: const u8[:], label: const u8[:]) {
    let ao, al = intern_span(log.pool, actor);
    let po, pl = intern_span(log.pool, peer);
    let lo, ll = intern_span(log.pool, label);
    log.events.push(TraceEvent {
        ts: ts,
        lsn: lsn,
        trace_id: trace_id,
        span_id: span_id,
        kind: kind,
        actor_off: ao,
        actor_len: al,
        peer_off: po,
        peer_len: pl,
        label_off: lo,
        label_len: ll,
    });
}

pure fn span_str(pool: const u8[:], off: i64, len: i64) -> const u8[:] {
    if off < 0 || len <= 0 || off > pool.len || len > pool.len - off { return ""; }
    return pool[off..off + len];
}

// Emits one RFC 8259 JSON object per event (JSONL).
fn emit_jsonl(log: const TraceLog&, out: u8[>..]&) {
    for ev in log.events {
        out.append("{\"ts\":");
        format(out, ev.ts);
        out.append(",\"lsn\":");
        format(out, ev.lsn);
        out.append(",\"trace_id\":");
        format(out, ev.trace_id);
        out.append(",\"span_id\":");
        format(out, ev.span_id);
        out.append(",\"kind\":");
        json::format_string(out, kind_name(ev.kind));
        out.append(",\"actor\":");
        json::format_string(out, span_str(log.pool, ev.actor_off, ev.actor_len));
        out.append(",\"peer\":");
        json::format_string(out, span_str(log.pool, ev.peer_off, ev.peer_len));
        out.append(",\"label\":");
        json::format_string(out, span_str(log.pool, ev.label_off, ev.label_len));
        out.append("}\n");
    }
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
