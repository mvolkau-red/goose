// Shared HttpArena route dispatcher & per-worker reusable `json::Node` DOM scratch
// (imported by BOTH `server.goose` and `http_probe_harness.goose` -> zero duplicated route logic!).
namespace arena_routes;

import std, http, web_rt, json;

root struct JsonScratch {
    raw: u8[>..] = [],
    out: u8[>..] = [],
}

// Dynamic JSON reorder helper reusing per-worker `JsonScratch` `raw`/`out` buffers (NEVER killed JsonTape).
fn handle_json_reorder(c: web_rt::Ctx&, port: linear http::ResponsePort, n_items: i64, sc: JsonScratch&) {
    let lim = if n_items < 1 { 1 } else if n_items > 100 { 100 } else { n_items };
    sc.raw.clear();
    sc.out.clear();
    sc.raw.append("[");
    for i in 0..lim {
        if i > 0 { sc.raw.push(','); }
        format(sc.raw, "{\"z\":", i, ",\"a\":\"item_", i, "\",\"ok\":true}");
    }
    sc.raw.append("]");
    sc.out.append("[");
    var doc: json::Node[>..] = [];
    var dec: u8[>..] = [];
    let root, err = json::parse(sc.raw[..], doc, dec);
    if err.len == 0 && root {
        var first = true;
        var item = root.first;
        while item {
            if !first { sc.out.push(','); }
            first = false;
            let a_val, _ = json::as_string(json::member(item, "a"));
            let z_val, _ = json::as_i64(json::member(item, "z"));
            format(sc.out, "{\"a\":\"", a_val, "\",\"ok\":true,\"z\":", z_val, "}");
            item .= item.next;
        }
    }
    sc.out.append("]");
    web_rt::send_bytes(c, port, c.wbuf, 200, "application/json", sc.out[..]);
}

fn build_static_cache(cache: web_rt::StaticAssetCache&) {
    let js = "export function arenaPing(){return 'gfork-http-arena-v1';}\n";
    let _ = web_rt::static_asset_add(cache, "/static/app.js", "application/javascript; charset=utf-8", js);
}

fn dispatch_arena(c: web_rt::Ctx&, cache: const web_rt::StaticAssetCache&, sc: JsonScratch&) {
    let port = http::open_response(c.conn_fd);
    let p = web_rt::path(c);
    let m = web_rt::method(c);
    if p == "/plaintext" && m == "GET" {
        web_rt::send_bytes(c, port, c.wbuf, 200, "text/plain", "Hello, World!");
        return;
    }
    if p == "/json" && m == "GET" {
        handle_json_reorder(c, port, 1, sc);
        return;
    }
    if p.len > 6 && p[..6] == "/json/" && m == "GET" {
        let nv, ok = parse_int(p[6..]);
        handle_json_reorder(c, port, if ok { nv } else { 25 }, sc);
        return;
    }
    if p.len >= 8 && p[..8] == "/static/" && m == "GET" {
        if find_bytes(p, "..") >= 0 || find_bytes(p, "%2e") >= 0 || find_bytes(p, "%2E") >= 0 {
            web_rt::send_bytes(c, port, c.wbuf, 400, "text/plain", "bad path");
            return;
        }
        if web_rt::static_asset_serve(cache, c, port, c.wbuf, p) { return; }
        let p404 = http::open_response(c.conn_fd);
        web_rt::send_bytes(c, p404, c.wbuf, 404, "text/plain", "not found");
        return;
    }
    if p == "/echo" && m == "POST" {
        web_rt::send_bytes(c, port, c.wbuf, 200, "application/octet-stream", web_rt::body(c));
        return;
    }
    web_rt::send_bytes(c, port, c.wbuf, 404, "text/plain", "not found");
}
