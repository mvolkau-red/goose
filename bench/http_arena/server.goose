// Phase 53C HttpArena Multi-Listener Server (`bench/http_arena/server.goose`):
//   - `GET /plaintext` -> `"Hello, World!"`
//   - `GET /json` & `GET /json/<n>` -> dynamic JSON reorder via reusable per-worker `JsonScratch` DOM
//   - `GET /static/app.js` -> startup-frozen `web_rt::StaticAssetCache` (`.br`/`.gz`/raw, traversal-safe)
//   - `POST /echo` -> echoes request body
//   - Installs `os::on_signal()` so `SIGTERM` triggers clean exit + LLVM PGO `profraw` flush!
import std, os, web_rt, arena_routes;

fn arena_worker_run(wid: i64, port: i64) {
    var cache = web_rt::StaticAssetCache {};
    arena_routes::build_static_cache(cache);
    var sc = arena_routes::JsonScratch {};
    web_rt::serve_worker_proactor<false>(wid, -1, "0.0.0.0", port, -1, "", false, false, 0, 10, 0, 4096,
                                         "", "", "", [], false, false, 1, -1) { c =>
        arena_routes::dispatch_arena(c, cache, sc);
    };
}

thread_fn arena_worker(wid: i64, port: i64) {
    arena_worker_run(wid, port);
}

fn main() {
    on_signal(); // Ensures `SIGTERM` exits cleanly through `atexit()` for PGO `.profraw` flush!
    var port: i64 = 8080;
    var workers: i64 = 4;
    let av = args();
    var i: i64 = 1;
    while i < av.len {
        if av[i] == "--port" && i + 1 < av.len {
            let p, ok = parse_int(av[i + 1]);
            if ok && p > 0 { port = p; }
            i += 2; continue;
        }
        if av[i] == "--workers" && i + 1 < av.len {
            let w, ok = parse_int(av[i + 1]);
            if ok && w > 0 { workers = w; }
            i += 2; continue;
        }
        i += 1;
    }
    var tids: i64[>..] = [];
    for w in 1..workers {
        tids.push(thread_spawn(arena_worker, w, port));
    }
    arena_worker_run(0, port);
    for t in tids { thread_wait(t); }
}
