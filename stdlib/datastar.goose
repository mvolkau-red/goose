// First-class Datastar hypermedia SSE protocol helpers (`datastar-patch-elements`,
// `datastar-patch-signals`, query signal decoding).
import std;
import http;
import sse;

namespace datastar;

// Emits a `datastar-patch-elements` SSE event with optional CSS selector and merge mode.
fn patch_elements(out: u8[>..]&, elements_html: const u8[:],
                  selector: const u8[:] = "", mode: const u8[:] = "") {
    out.append("event: datastar-patch-elements\n");
    if selector.len > 0 {
        assert(find_byte(selector, '\r') < 0 && find_byte(selector, '\n') < 0);
        out.append("data: selector ");
        out.append(selector);
        out.push('\n');
    }
    if mode.len > 0 {
        assert(find_byte(mode, '\r') < 0 && find_byte(mode, '\n') < 0);
        out.append("data: mode ");
        out.append(mode);
        out.push('\n');
    }
    sse::write_prefixed_lines(out, "data: elements ", elements_html);
    out.push('\n');
}

// Emits a `datastar-patch-signals` SSE event merging a JSON object into client signals.
fn patch_signals(out: u8[>..]&, signals_json: const u8[:], only_if_missing: bool = false) {
    out.append("event: datastar-patch-signals\n");
    if only_if_missing { out.append("data: onlyIfMissing true\n"); }
    sse::write_prefixed_lines(out, "data: signals ", signals_json);
    out.push('\n');
}

fn remove_elements(out: u8[>..]&, selector: const u8[:]) {
    assert(find_byte(selector, '\r') < 0 && find_byte(selector, '\n') < 0);
    out.append("event: datastar-patch-elements\ndata: mode remove\ndata: selector ");
    out.append(selector);
    out.append("\n\n");
}

// Extracts and URL-decodes the `?datastar=<json>` query signal payload.
fn read_query_signals(query: const u8[:], out: u8[>..]&) -> bool {
    return http::query_param(query, "datastar", out);
}
