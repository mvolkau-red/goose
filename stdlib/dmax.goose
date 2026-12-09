// First-class dmax hypermedia SSE protocol helpers (`dmax-swap`, `dmax-redirect`, `dmax-trigger`).
import std;
import sse;

namespace dmax;

// Emits a `dmax-swap` SSE event replacing/morphing `target` selector with `fragment_html`.
fn swap(out: u8[>..]&, target: const u8[:], fragment_html: const u8[:], mode: const u8[:] = "morph") {
    assert(find_byte(target, '\r') < 0 && find_byte(target, '\n') < 0);
    assert(find_byte(mode, '\r') < 0 && find_byte(mode, '\n') < 0);
    out.append("event: dmax-swap\ndata: target ");
    out.append(target);
    out.append("\ndata: mode ");
    out.append(mode);
    out.push('\n');
    sse::write_prefixed_lines(out, "data: html ", fragment_html);
    out.push('\n');
}

fn redirect(out: u8[>..]&, url: const u8[:]) {
    sse::write_event(out, "dmax-redirect", "", url);
}

fn trigger(out: u8[>..]&, event_name: const u8[:], detail_json: const u8[:]) {
    var payload: u8[>..] = [];
    payload.append("{\"event\":\"");
    for c in event_name {
        if c == '"' || c == '\\' { payload.push('\\'); payload.push(c); }
        else if c == '\n' { payload.append("\\n"); }
        else if c == '\r' { payload.append("\\r"); }
        else { payload.push(c); }
    }
    format(payload, "\",\"detail\":", detail_json, "}");
    sse::write_event(out, "dmax-trigger", "", payload);
}
