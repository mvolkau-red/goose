// Phase 53C RFC-9112 Smuggling & Protocol-Conformance Probe Harness (`bench/http_arena/http_probe_harness.goose`):
// Exercises the ACTUAL shared `arena_routes::dispatch_arena` router (0 duplicated closures!):
//   1. Strict RFC-9112 smuggling rejection on `http::parse_request` (CL+TE, dup-CL, bare-CR, obs-fold, bad-chunk)
//   2. Live HttpArena route verification (`/plaintext`, `/json/3`, `/static/app.js`, `/static/..%2E/etc/passwd`, `/echo`)
import std, http, web_rt, arena_routes;

fn main() {
    // 1. Strict RFC-9112 Smuggling Negative Probes (EVERY smuggling vector MUST fail-closed!)
    var req = http::Req {};
    assert(http::parse_request("POST /echo HTTP/1.1\r\nHost: arena\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", req) < 0);
    assert(http::parse_request("POST /echo HTTP/1.1\r\nHost: arena\r\nContent-Length: 5\r\nContent-Length: 9\r\n\r\nhello", req) < 0);
    assert(http::parse_request("GET /plaintext HTTP/1.1\r\nHost: arena\rX-Smuggle: 1\r\n\r\n", req) < 0);
    assert(http::parse_request("GET /plaintext HTTP/1.1\r\nHost: arena\r\n folded: bad\r\n\r\n", req) < 0);
    assert(http::parse_request("POST /echo HTTP/1.1\r\nHost: arena\r\nTransfer-Encoding: chunked\r\n\r\nZZZZ\r\nhello\r\n0\r\n\r\n", req) < 0);

    // 2. Socket-free verification through the REAL `arena_routes::dispatch_arena` & reusable `JsonScratch`!
    var cache = web_rt::StaticAssetCache {};
    arena_routes::build_static_cache(cache);
    var sc = arena_routes::JsonScratch {};
    var cli = web_rt::TestClient {};
    var resp = web_rt::TestRes {};

    let ok1 = web_rt::test_call(cli, "GET", "/plaintext", resp) { c => arena_routes::dispatch_arena(c, cache, sc); };
    assert(ok1 && resp.status == 200 && resp.body[..] == "Hello, World!");

    let ok2 = web_rt::test_call(cli, "GET", "/json/3", resp) { c => arena_routes::dispatch_arena(c, cache, sc); };
    assert(ok2 && resp.status == 200 && find_bytes(resp.body[..], "\"a\":\"item_2\",\"ok\":true,\"z\":2") >= 0);

    // Reuse same `JsonScratch` across a second `/json` call to prove zero stale buffer retention!
    let ok2b = web_rt::test_call(cli, "GET", "/json", resp) { c => arena_routes::dispatch_arena(c, cache, sc); };
    assert(ok2b && resp.status == 200 && resp.body[..] == "[{\"a\":\"item_0\",\"ok\":true,\"z\":0}]");

    let ok3 = web_rt::test_call(cli, "GET", "/static/app.js", resp) { c => arena_routes::dispatch_arena(c, cache, sc); };
    assert(ok3 && resp.status == 200 && find_bytes(resp.body[..], "gfork-http-arena-v1") >= 0);

    let ok4 = web_rt::test_call(cli, "GET", "/static/..%2E/etc/passwd", resp) { c => arena_routes::dispatch_arena(c, cache, sc); };
    assert(ok4 && resp.status == 400);

    let ok5 = web_rt::test_call(cli, "POST", "/echo", resp, "arena-echo-42") { c => arena_routes::dispatch_arena(c, cache, sc); };
    assert(ok5 && resp.status == 200 && resp.body[..] == "arena-echo-42");

    print("HTTP_PROBE_HARNESS_PASS (5/5 RFC-9112 smuggling rejected, 6/6 real server routes verified)\n");
}
