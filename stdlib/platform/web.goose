// Goose standard platform: `#platform web(port = 8080, workers = 1, db = false, allow_quit = false);`
// Collects typed `web::Route` notes (`#web::get`/`#web::post`/`#!web::static_text`/user `pure fn` partials)
// via `comptime::notes<web::Route>()` and optional `#init_db` hooks, emits a zero-vtable compiled router +
// thread-per-core worker `main()` backed by `stdlib/web_rt.goose`, and runs Stage 2 checks.
namespace web;

import std, comptime, checks, web_routes;

struct Params {
    port:       i64  = 8080,
    workers:    i64  = 1,
    db:         bool = false,
    allow_quit: bool = false,
    sandbox:    bool = false,
    metrics:    bool = false,
}

fn prelude(p: Params) {
    emit("import std, os, fs, html, http, http_io, io_ring, sse, crypto, json, gzip, sim, web_routes, web_rt");
    if p.db { emit(", sqlite"); }
    if p.metrics { emit(", metrics"); }
    emit(";\ntype WebRes = web_rt::Ctx&;\n");
}

// `emit_router()` now lives in `stdlib/web_routes.goose` (shared by `#platform web` and composable `web::p()`).
fn entry(p: Params) {
    emit_router(p.metrics);
    emit("struct __WebWorkerInit { port: i64, writer_tid: i64, db_engine: i64, max_conns: i64, n_workers: i64, allow_quit: bool, use_db: bool, enable_gz: bool, pin_workers: bool, reuseport_cpu_cbpf: bool, host: u8[], db_path: u8[], tls_cert: u8[], tls_key: u8[], tls_ca: u8[], peer_tids: i64[] }\n");
    emit("thread_fn __web_worker(wid: i64) {\n");
    emit("    let cfg = mget<__WebWorkerInit>();\n");
    emit("    web_rt::serve_worker_loop(wid, worker_id(), cfg.host, cfg.port, cfg.writer_tid, cfg.db_path, cfg.use_db, cfg.allow_quit, cfg.enable_gz, 0, cfg.db_engine, cfg.max_conns, cfg.tls_cert, cfg.tls_key, cfg.tls_ca, cfg.peer_tids, cfg.pin_workers, cfg.reuseport_cpu_cbpf, cfg.n_workers) { ctx => __web_dispatch(ctx); };\n");
    emit("}\n");
    emit("fn main() {\n");
    emit("    on_signal();\n");
    emit(str("    let cfg = web_rt::parse_cli(", p.port, ", ", p.workers, ", ",
             if p.allow_quit { "true" } else { "false" }, ", ",
             if p.db { "true" } else { "false" }, ");\n"));
    emit("    var db_path: u8[>..] = [];\n");
    emit("    var own_db = false;\n");
    emit("    var writer: i64 = -1;\n");
    if p.db {
        emit("    var preseeded = false;\n");
        emit("    if cfg.db_path.len > 0 {\n");
        emit("        db_path.append(cfg.db_path[..]);\n");
        emit("        if file_exists(db_path[..]) { preseeded = true; }\n");
        emit("    } else {\n");
        emit("        var td: u8[>..] = [];\n");
        emit("        let ok = temp_dir(td);\n");
        emit("        assert(ok);\n");
        emit("        db_path.append(fs::join(td[..], str(\"goose_web_\", pid(), \".sqlite\")[..])[..]);\n");
        emit("        own_db = true;\n");
        emit("    }\n");
        emit("    if !preseeded {\n");
        emit("        if cfg.db_engine != web_rt::DB_GFORK {\n");
        emit("            web_rt::cleanup_db_files(db_path[..]);\n");
        emit("            let idb = sqlite::open(db_path[..]);\n");
        emit("            assert(idb != 0);\n");
        emit("            __web_init_db(idb);\n");
        emit("            sqlite::close(idb);\n");
        emit("        }\n");
        emit("    } else if cfg.db_engine != web_rt::DB_GFORK {\n");
        emit("        // Set WAL + synchronous=NORMAL once before spawning workers so concurrent open never contends.\n");
        emit("        let idb = sqlite::open(db_path[..]);\n");
        emit("        assert(idb != 0);\n");
        emit("        sqlite::close(idb);\n");
        emit("    }\n");
        emit("    if cfg.db_engine == web_rt::DB_GFORK { writer = web_rt::start_gfork_writer(db_path[..]); } else { writer = sqlite::start_writer(db_path[..]); }\n");
    }
    emit("    if cfg.tls_cert.len > 0 || cfg.tls_key.len > 0 || cfg.tls_ca.len > 0 {\n");
    emit("        assert(cfg.tls_cert.len > 0 && cfg.tls_key.len > 0);\n");
    emit("    }\n");
    emit("    if cfg.workers <= 1 {\n");
    emit("        web_rt::serve_worker_loop(0, -1, cfg.host[..], cfg.port, writer, db_path[..], cfg.use_db, cfg.allow_quit, cfg.enable_gz, 0, cfg.db_engine, cfg.max_conns, cfg.tls_cert[..], cfg.tls_key[..], cfg.tls_ca[..], [], cfg.pin_workers, cfg.reuseport_cpu_cbpf, 1) { ctx => __web_dispatch(ctx); };\n");
    emit("    } else {\n");
    emit("        // shortcut: `--allow-quit` is single-worker only (multi-worker uses SIGTERM/process stop).\n");
    emit("        var tids: i64[>..] = [];\n");
    emit("        for w in 0..cfg.workers {\n");
    emit("            tids.push(thread_spawn(__web_worker, w));\n");
    emit("        }\n");
    emit("        for tid in tids {\n");
    emit("            let _ = mput(tid, __WebWorkerInit { port: cfg.port, writer_tid: writer, db_engine: cfg.db_engine, max_conns: cfg.max_conns, n_workers: cfg.workers, allow_quit: cfg.allow_quit, use_db: cfg.use_db, enable_gz: cfg.enable_gz, pin_workers: cfg.pin_workers, reuseport_cpu_cbpf: cfg.reuseport_cpu_cbpf, host: copy(cfg.host), db_path: copy(db_path), tls_cert: copy(cfg.tls_cert), tls_key: copy(cfg.tls_key), tls_ca: copy(cfg.tls_ca), peer_tids: copy(tids) });\n");
    emit("        }\n");
    emit("        for tid in tids { thread_wait(tid); }\n");
    emit("    }\n");
    if p.db {
        emit("    if writer >= 0 { if cfg.db_engine == web_rt::DB_GFORK { web_rt::stop_gfork_writer(writer); } else { sqlite::stop_writer(writer); } }\n");
        emit("    if own_db { web_rt::cleanup_db_files(db_path[..]); }\n");
    }
    emit("}\n");
}

fn entry_test(p: Params) {
    emit_router(p.metrics);
    let pool = decl_pool();
    let fns = decl_fns();
    let params = decl_params();
    let note_vals = decl_note_vals();
    var has_param: bool[>..] = [];
    has_param.resize(fns.len, false);
    for pr in params { if pr.fn_ >= 0 && pr.fn_ < has_param.len { has_param[pr.fn_] = true; } }
    var has_spec_scens = false;
    for nv in note_vals {
        let tn = decl_str(pool, nv.type_name);
        if tn == "spec::ScenarioNote" || tn == "ScenarioNote" { has_spec_scens = true; break; }
    }
    var has_spec_runner = false;
    var has_spec_run = false;
    for i in 0..fns.len {
        let nm = decl_str(pool, fns[i].name);
        if nm == "test_spec_scenarios" { has_spec_runner = true; }
        else if nm == "spec_run_scenarios" { has_spec_run = true; }
        if has_spec_runner && has_spec_run { break; }
    }
    var out: u8[>..] = [];
    if has_spec_scens && !has_spec_runner {
        out.append("#import spec;\n");
        out.append("#insert(whole_program, assemble) #run spec::wire_models();\n");
        out.append("#check #run spec::check_annotations();\n");
    }
    out.append("fn main() {\n    let __argv = args();\n    var __flt: const u8[:] = \"\";\n");
    out.append("    if __argv.len > 1 { __flt = __argv[1]; }\n");
    if p.db {
        out.append("    let __test_db = sqlite::open(\":memory:\");\n");
        out.append("    assert(__test_db != 0);\n");
        out.append("    defer sqlite::close(__test_db);\n");
        out.append("    __web_init_db(__test_db);\n");
    }
    out.append("    var __ran: i64 = 0;\n");
    for i in 0..fns.len {
        if (fns[i].flags & (DECL_EXTERN | DECL_GENERIC | DECL_THREAD)) != 0 || has_param[i] { continue; }
        let nm = decl_str(pool, fns[i].name);
        let base = ct_short_name(nm);
        if base.len >= 5 && base[..5] == "test_" {
            emit_line_dir(out, decl_str(pool, fns[i].file), fns[i].line);
            format(out, "    if __flt.len == 0 || find(\"", nm, "\", __flt) >= 0 { ", nm, "(); __ran += 1; }\n");
            emit_line_reset(out);
        }
    }
    if has_spec_scens && !has_spec_runner {
        out.append("    if __flt.len == 0 || find(\"test_spec_scenarios\", __flt) >= 0 { ::test_spec_scenarios(); __ran += 1; }\n");
        out.append("    else { assert(::spec_run_scenarios(__flt)); }\n");
    } else if has_spec_scens && has_spec_runner && has_spec_run {
        out.append("    if __flt.len > 0 && find(\"test_spec_scenarios\", __flt) < 0 { assert(::spec_run_scenarios(__flt)); }\n");
    }
    out.append("    print(\"web entry_test: \", __ran, \" passed\");\n}\n");
    emit(out[..]);
}

fn entry_sim(p: Params) {
    emit_router(p.metrics);
    let pool = decl_pool();
    let rnotes = notes<web::Route>(pool);
    let rcount = rnotes.len;
    emit("fn main() {\n");
    emit("    var s = sim::Sim {};\n");
    emit("    sim::init(s);\n");
    emit("    sim::register_check(s, \"h1_parse\");\n");
    emit("    sim::register_check(s, \"response_nonempty\");\n");
    emit("    sim::register_check(s, \"h1_status_line\");\n");
    if p.db {
        emit("    let db = sqlite::open(\":memory:\");\n");
        emit("    assert(db != 0);\n");
        emit("    __web_init_db(db);\n");
    }
    emit("    var ctx = web_rt::Ctx {};\n");
    emit("    ctx.writer_tid = -2;\n");   // invalid tid so async writer mput fails cleanly instead of hitting main mbox
    if p.db { emit("    ctx.rdb_handle = db;\n"); }
    emit("    ctx.enable_gz = true;\n");
    emit("    var req = http::Req {};\n");
    emit("    var h2_tbl = http::HpackTable {};\n");
    emit("    var h2_fh = http::H2FrameHeader {};\n");
    emit("    var h2_rfh = http::H2FrameHeader {};\n");
    emit("    var wire: u8[>..] = [];\n");
    emit("    var h2_blk: u8[>..] = [];\n");
    emit("    var next_sid: u32 = 1;\n");
    emit("    var tl: u8[>..] = [];\n");
    emit("    var digest: u64 = 14695981039346656037;\n");
    emit("    var ok_count: i64 = 0;\n");
    emit("    let nsteps = if s.max_steps > 0 { s.max_steps } else { 100 };\n");
    emit("    if nsteps >= 2 {\n");
    emit("        sim::register_check(s, \"h2_parse\");\n");
    emit("        sim::register_check(s, \"h2_resp_frame\");\n");
    emit("    }\n");
    emit(str("    let nroutes: i64 = ", rcount, ";\n"));
    emit("    for step in 0..nsteps {\n");
    emit("        s.steps = step + 1;\n");
    emit("        let choice = if nroutes > 0 { sim::next_range(s, 0, nroutes + 1) } else { 0 };\n");
    emit("        var meth: const u8[:] = \"GET\";\n");
    emit("        var path: const u8[:] = \"/__sim_404\";\n");
    if rcount > 0 {
        for idx in 0..rnotes.len {
            let rt = rnotes[idx].val;
            var me:       u8[>..] = [];
            var pe:       u8[>..] = [];
            var sim_path: u8[>..] = [];
            var pi:       i64     = 0;
            while pi < rt.path.len {
                if rt.path[pi] == ':' {
                    sim_path.append("article-1");
                    pi += 1;
                    while pi < rt.path.len && rt.path[pi] != '/' { pi += 1; }
                } else {
                    sim_path.push(rt.path[pi]);
                    pi += 1;
                }
            }
            ct_escape_quoted(if rt.method == "*" { "GET" } else { rt.method }, me);
            ct_escape_quoted(sim_path[..], pe);
            emit(if idx == 0 { "        if " } else { "        else if " });
            emit(str("choice == ", idx, " { meth = \""));
            emit(me[..]);
            emit("\"; path = \"");
            emit(pe[..]);
            emit("\"; }\n");
        }
    }
    emit("        let use_h2 = (step % 3) == 1;\n");
    emit("        ctx.conn_fd = (step % 4) + 1;\n");
    emit("        ctx.is_h2 = use_h2;\n");
    emit("        ctx.h2_from_buf = false;\n");
    emit("        ctx.h2_flow_on = false;\n");
    emit("        ctx.h2_fast_win = -1;\n");
    emit("        ctx.keep_alive = true;\n");
    emit("        ctx.paused = false;\n");
    emit("        ctx.close_after = false;\n");
    emit("        ctx.quit_req = false;\n");
    emit("        ctx.gfork_lsn = 0;\n");
    emit("        ctx.accept_enc = (sim::next_u64(s) & 3) as! u8;\n");
    emit("        ctx.rbuf.clear();\n");
    emit("        wire.clear();\n");
    emit("        ctx.wbuf.clear();\n");
    emit("        if use_h2 {\n");
    emit("            let sid = next_sid;\n");
    emit("            next_sid += 2;\n");
    emit("            ctx.h2_sid = sid;\n");
    emit("            h2_blk.clear();\n");
    emit("            http::hpack_encode_request(h2_blk, meth, path);\n");
    emit("            http::h2_write_frame(wire, http::H2_HEADERS, http::H2_FLAG_END_HEADERS | http::H2_FLAG_END_STREAM, sid, h2_blk[..]);\n");
    emit("            // Deterministic split-frame delivery: feed wire in random 1..9 byte chunks.\n");
    emit("            var wpos: i64 = 0;\n");
    emit("            var h2_inc = false;\n");
    emit("            var h2_got: i64 = 0;\n");
    emit("            while wpos < wire.len {\n");
    emit("                let chunk = min(wire.len - wpos, sim::next_range(s, 1, 10));\n");
    emit("                ctx.rbuf.append(wire[wpos..wpos + chunk]);\n");
    emit("                wpos += chunk;\n");
    emit("                h2_got = http::h2_read_frame(ctx.rbuf[..], 0, h2_fh);\n");
    emit("                if wpos < wire.len {\n");
    emit("                    if h2_got == 0 { h2_inc = true; }\n");
    emit("                    sim::check(s, \"h2_parse\", h2_got == 0);\n");
    emit("                }\n");
    emit("            }\n");
    emit("            sim::sometimes(s, \"h2_split_incomplete\", h2_inc);\n");
    emit("            let h2_dec = h2_got == wire.len && h2_fh.ftype == http::H2_HEADERS && h2_fh.stream_id == sid &&\n");
    emit("                         http::hpack_decode_req(h2_tbl, ctx.rbuf[9..9 + h2_fh.length], ctx.h2_req);\n");
    emit("            sim::check(s, \"h2_parse\", h2_dec);\n");
    emit("            __web_dispatch(ctx);\n");
    emit("            sim::check(s, \"response_nonempty\", ctx.wbuf.len > 0);\n");
    emit("            let rf = http::h2_read_frame(ctx.wbuf[..], 0, h2_rfh);\n");
    emit("            sim::check(s, \"h2_resp_frame\", rf > 0 && h2_rfh.ftype == http::H2_HEADERS && h2_rfh.stream_id == sid);\n");
    emit("        } else {\n");
    emit("            http::write_request(wire, meth, path, \"sim.local\");\n");
    emit("            // Deterministic split-frame delivery: feed wire in random 1..13 byte chunks.\n");
    emit("            var wpos: i64 = 0;\n");
    emit("            var h1_inc = false;\n");
    emit("            var consumed: i64 = 0;\n");
    emit("            while wpos < wire.len {\n");
    emit("                let chunk = min(wire.len - wpos, sim::next_range(s, 1, 14));\n");
    emit("                ctx.rbuf.append(wire[wpos..wpos + chunk]);\n");
    emit("                wpos += chunk;\n");
    emit("                consumed = http::parse_request(ctx.rbuf[..], req);\n");
    emit("                if wpos < wire.len {\n");
    emit("                    if consumed == 0 { h1_inc = true; }\n");
    emit("                    sim::check(s, \"h1_parse\", consumed == 0);\n");
    emit("                }\n");
    emit("            }\n");
    emit("            sim::sometimes(s, \"h1_split_incomplete\", h1_inc);\n");
    emit("            sim::check(s, \"h1_parse\", consumed == wire.len);\n");
    emit("            ctx.m_off = req.method_off; ctx.m_len = req.method_len;\n");
    emit("            ctx.p_off = req.path_off;   ctx.p_len = req.path_len;\n");
    emit("            ctx.q_off = req.query_off;  ctx.q_len = req.query_len;\n");
    emit("            ctx.b_off = req.body_off;   ctx.b_len = req.body_len;\n");
    emit("            __web_dispatch(ctx);\n");
    emit("            sim::check(s, \"response_nonempty\", ctx.wbuf.len > 0);\n");
    emit("            sim::check(s, \"h1_status_line\", ctx.wbuf.len >= 12 && ctx.wbuf[0..9] == \"HTTP/1.1 \");\n");
    emit("        }\n");
    emit("        if nroutes > 0 { sim::sometimes(s, \"route_dispatched\", choice < nroutes); }\n");
    emit("        sim::sometimes(s, \"not_found_hit\", choice == nroutes);\n");
    emit("        for b in ctx.wbuf { digest = (digest ^ b) * 1099511628211; }\n");
    emit("        if s.trace_path.len > 0 {\n");
    emit("            tl.clear();\n");
    emit("            format(tl, \"{\\\"step\\\":\", s.steps, \",\\\"fd\\\":\", ctx.conn_fd, \",\\\"h2\\\":\", if use_h2 { 1 } else { 0 }, \",\\\"status_ok\\\":\", if ctx.wbuf.len >= 9 { 1 } else { 0 }, \",\\\"bytes\\\":\", ctx.wbuf.len, \"}\");\n");
    emit("            sim::trace_record(s, tl[..]);\n");
    emit("        }\n");
    emit("        ok_count += 1;\n");
    emit("    }\n");
    if p.db { emit("    sqlite::close(db);\n"); }
    emit("    assert(sim::verify_fired(s));\n");
    emit("    if nroutes > 0 && nsteps >= 20 { assert(sim::verify_sometimes(s)); }\n");
    emit("    if s.trace_path.len > 0 { assert(sim::trace_flush(s)); }\n");
    emit("    print(\"web entry_sim: seed=\", s.seed, \" steps=\", ok_count, \" routes=\", nroutes, \" digest=\", digest);\n");
    emit("}\n");
}

fn check(p: Params) {
    checks::forbid_blocking_in_handlers("handle_", "web::Route", p.db);
    if p.sandbox { checks::sandbox_policy(); }
    checks::must_use();
    checks::assert_layout("web_rt::ConnSlot", 64);
}
