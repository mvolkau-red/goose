// Pure-Goose typed route metadata for `#platform web;` (`#!web::static_text`, `#web::get`, ...).
namespace web;

struct Route {
    method:      const u8[:] = "GET",
    path:        const u8[:] = "",
    mime:        const u8[:] = "",
    body:        const u8[:] = "",
    close:       bool        = false,
    shared_view: bool        = false,
}

pure fn route(method: const u8[:], path: const u8[:]) -> Route = .{ method, path }
pure fn get(path: const u8[:]) -> Route = .{ method: "GET", path }
pure fn post(path: const u8[:]) -> Route = .{ method: "POST", path }
pure fn put(path: const u8[:]) -> Route = .{ method: "PUT", path }
pure fn del(path: const u8[:]) -> Route = .{ method: "DELETE", path }
pure fn sse(path: const u8[:], shared_view: bool = false) -> Route = .{ method: "GET", path, shared_view }
pure fn static_text(path: const u8[:], body: const u8[:], close: bool = false) -> Route =
    .{ method: "GET", path, mime: "text/plain", body, close }
pure fn static_route(method: const u8[:], path: const u8[:], mime: const u8[:], body: const u8[:], close: bool = false) -> Route =
    .{ method, path, mime, body, close }

// Typed `web::Route` URL helpers for compile-time route link safety (0 HTML parsing, 0 JS deps).
pure fn route_path(r: Route) -> const u8[:] = r.path

fn append_uri_component(out: u8[>..]&, s: const u8[:]) {
    let hex = "0123456789ABCDEF";
    for b in s {
        let ok = (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') ||
                 b == '-' || b == '_' || b == '.' || b == '~';
        if ok {
            out.push(b);
        } else {
            out.push('%');
            out.push(hex[((b >> 4) & 15) as i64]);
            out.push(hex[(b & 15) as i64]);
        }
    }
}

pure fn route_path_clean(p: const u8[:]) -> bool {
    for b in p { if b == 0 || b == '\r' || b == '\n' { return false; } }
    return true;
}

// Substitutes the first segment-leading `:param` or `*` in `r.path` with percent-encoded `val`
// (encoding dot-segments `.` / `..` to prevent path traversal).
fn route_with_param(r: Route, val: const u8[:], out: u8[>..]&) {
    assert(route_path_clean(r.path));
    out.clear();
    var i: i64 = 0;
    var replaced = false;
    while i < r.path.len {
        let at_seg_start = (i == 0 || r.path[i - 1] == '/');
        if !replaced && at_seg_start && (r.path[i] == ':' || r.path[i] == '*') {
            if val == "." { out.append("%2E"); }
            else if val == ".." { out.append("%2E%2E"); }
            else { append_uri_component(out, val); }
            replaced = true;
            while i < r.path.len && r.path[i] != '/' { i += 1; }
        } else {
            out.push(r.path[i]);
            i += 1;
        }
    }
}

fn route_url_query(r: Route, key: const u8[:], val: const u8[:], out: u8[>..]&) {
    assert(route_path_clean(r.path));
    out.clear();
    out.append(r.path);
    var has_q = false;
    for b in r.path { if b == '?' { has_q = true; break; } }
    out.push(if has_q { '&' } else { '?' });
    append_uri_component(out, key);
    out.push('=');
    append_uri_component(out, val);
}
