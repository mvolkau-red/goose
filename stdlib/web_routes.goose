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
