// Goose standard platform: `#platform web(port = 8080, workers = 1, db = false, allow_quit = false);`
// Collects `@route("METHOD /path")` handlers and optional `@init_db` hooks from `comptime::decl_notes()`,
// emits a zero-vtable compiled router + thread-per-core worker `main()` backed by `stdlib/web_rt.goose`,
// and runs Stage 2 `forbid_blocking_in_handlers` + `must_use` + `ConnSlot <= 64` layout checks.
namespace web;

import std, comptime, checks;

struct Params {
    port:       i64  = 8080,
    workers:    i64  = 1,
    db:         bool = false,
    allow_quit: bool = false,
}

fn prelude(p: Params) {
    emit("import std, os, fs, html, http, http_io, sse, crypto, json, gzip, sim, web_rt");
    if p.db { emit(", sqlite"); }
    emit(";\n");
}

fn unquote(s: const u8[:]) -> const u8[:] {
    if s.len >= 2 && s[0] == '"' && s[s.len - 1] == '"' { return s[1..s.len - 1]; }
    return s;
}

fn emit_router() {
    let pool = decl_pool();
    let notes = decl_notes();
    var init_db_fn: u8[>..] = [];
    emit("fn __web_dispatch(ctx: web_rt::Ctx&, w: u8[>..]&) {\n");
    emit("    let port = http::open_response(ctx.conn_fd);\n");
    emit("    let path = web_rt::ctx_path(ctx);\n");
    emit("    let meth = web_rt::ctx_method(ctx);\n");
    var first = true;
    var rcount: i64 = 0;
    for n in notes {
        let nname = decl_str(pool, n.name);
        let owner = decl_str(pool, n.owner);
        if nname == "init_db" {
            init_db_fn.clear();
            init_db_fn.append(owner);
            continue;
        }
        if nname != "route" { continue; }
        let spec = unquote(decl_str(pool, n.args));
        let sp = find_byte(spec, ' ');
        if sp <= 0 || sp + 1 >= spec.len {
            abort(str("web platform: malformed @route(\"", spec, "\") on ", owner, " (expected \"METHOD /path\")"));
        }
        rcount += 1;
        let rmeth = spec[..sp];
        let rpath = spec[sp + 1..];
        var pm_esc: u8[>..] = [];
        var pp_esc: u8[>..] = [];
        ct_escape_quoted(rmeth, pm_esc);
        ct_escape_quoted(rpath, pp_esc);
        emit(if first { "    if " } else { "    else if " });
        first = false;
        emit("path == \"");
        emit(pp_esc[..]);
        if rmeth != "*" {
            emit("\" && meth == \"");
            emit(pm_esc[..]);
        }
        emit("\" { ");
        emit(owner);
        emit("(ctx, port, w); }\n");
    }
    emit(if first { "    if " } else { "    else if " });
    emit("ctx.allow_quit && path == \"/quit\" { web_rt::send_bytes(ctx, port, w, 200, \"text/plain\", \"bye\"); ctx.quit_req = true; }\n");
    emit("    else { web_rt::send_bytes(ctx, port, w, 404, \"text/plain\", \"not found\"); }\n");
    emit("}\n");
    emit(str("export fn goose_web_route_count() -> i64 { return ", rcount, "; }\n"));
    emit("fn __web_init_db(db: i64) {\n");
    if init_db_fn.len > 0 {
        emit("    ");
        emit(init_db_fn[..]);
        emit("(db);\n");
    } else {
        emit("    let _ = db;\n");
    }
    emit("}\n");
}

fn entry(p: Params) {
    emit_router();
    emit("struct __WebWorkerInit { port: i64, writer_tid: i64, allow_quit: bool, use_db: bool, enable_gz: bool, tls_ctx: i64, host: u8[], db_path: u8[] }\n");
    emit("thread_fn __web_worker(wid: i64) {\n");
    emit("    let cfg = mget<__WebWorkerInit>();\n");
    emit("    web_rt::serve_worker_loop(wid, worker_id(), cfg.host, cfg.port, cfg.writer_tid, cfg.db_path, cfg.use_db, cfg.allow_quit, cfg.enable_gz, cfg.tls_ctx) { ctx, w => __web_dispatch(ctx, w); };\n");
    emit("}\n");
    emit("fn main() {\n");
    emit(str("    let cfg = web_rt::parse_cli(", p.port, ", ", p.workers, ", ",
             if p.allow_quit { "true" } else { "false" }, ", ",
             if p.db { "true" } else { "false" }, ");\n"));
    emit("    var db_path: u8[>..] = [];\n");
    emit("    var own_db = false;\n");
    emit("    var writer: i64 = -1;\n");
    if p.db {
        emit("    if cfg.db_path.len > 0 { db_path.append(cfg.db_path[..]); } else {\n");
        emit("        let td, ok = temp_dir();\n");
        emit("        assert(ok);\n");
        emit("        db_path.append(fs::join(td[..], str(\"goose_web_\", pid(), \".sqlite\")[..])[..]);\n");
        emit("        own_db = true;\n");
        emit("    }\n");
        emit("    web_rt::cleanup_db_files(db_path[..]);\n");
        emit("    let idb = sqlite::open(db_path[..]);\n");
        emit("    assert(idb != 0);\n");
        emit("    __web_init_db(idb);\n");
        emit("    sqlite::close(idb);\n");
        emit("    writer = sqlite::start_writer(db_path[..]);\n");
    }
    emit("    var tls_ctx: i64 = 0;\n");
    emit("    if cfg.tls_cert.len > 0 || cfg.tls_key.len > 0 {\n");
    emit("        assert(cfg.tls_cert.len > 0 && cfg.tls_key.len > 0);\n");
    emit("        tls_ctx = http_io::tls_ctx_new(cfg.tls_cert[..], cfg.tls_key[..]);\n");
    emit("        assert(tls_ctx != 0);\n");
    emit("    }\n");
    emit("    if cfg.workers <= 1 {\n");
    emit("        web_rt::serve_worker_loop(0, -1, cfg.host[..], cfg.port, writer, db_path[..], cfg.use_db, cfg.allow_quit, cfg.enable_gz, tls_ctx) { ctx, w => __web_dispatch(ctx, w); };\n");
    emit("    } else {\n");
    emit("        // shortcut: `--allow-quit` is single-worker only (multi-worker uses SIGTERM/process stop).\n");
    emit("        var tids: i64[>..] = [];\n");
    emit("        for w in 0..cfg.workers {\n");
    emit("            let tid = thread_spawn(__web_worker, w);\n");
    emit("            let _ = mput(tid, __WebWorkerInit { port: cfg.port, writer_tid: writer, allow_quit: cfg.allow_quit, use_db: cfg.use_db, enable_gz: cfg.enable_gz, tls_ctx: tls_ctx, host: copy(cfg.host), db_path: copy(db_path) });\n");
    emit("            tids.push(tid);\n");
    emit("        }\n");
    emit("        for tid in tids { thread_wait(tid); }\n");
    emit("    }\n");
    emit("    if tls_ctx != 0 { http_io::tls_ctx_free(tls_ctx); }\n");
    if p.db {
        emit("    sqlite::stop_writer(writer);\n");
        emit("    if own_db { web_rt::cleanup_db_files(db_path[..]); }\n");
    }
    emit("}\n");
}

fn entry_test(p: Params) {
    let _ = p;
    emit_router();
    let pool = decl_pool();
    let fns = decl_fns();
    let params = decl_params();
    var has_param: bool[>..] = [];
    has_param.resize(fns.len, false);
    for pr in params { if pr.fn_ >= 0 && pr.fn_ < has_param.len { has_param[pr.fn_] = true; } }
    emit("fn main() {\n");
    emit("    var __ran: i64 = 0;\n");
    for i in 0..fns.len {
        if (fns[i].flags & (DECL_EXTERN | DECL_GENERIC | DECL_THREAD)) != 0 || has_param[i] { continue; }
        let nm = decl_str(pool, fns[i].name);
        if nm.len >= 5 && nm[..5] == "test_" {
            emit("    "); emit(nm); emit("();\n    __ran += 1;\n");
        }
    }
    emit("    print(\"web entry_test: \", __ran, \" passed\");\n}\n");
}

fn entry_sim(p: Params) {
    emit_router();
    let pool = decl_pool();
    let notes = decl_notes();
    var rcount: i64 = 0;
    for n in notes {
        if decl_str(pool, n.name) != "route" { continue; }
        let spec = unquote(decl_str(pool, n.args));
        let sp = find_byte(spec, ' ');
        if sp > 0 && sp + 1 < spec.len { rcount += 1; }
    }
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
    emit("    var w: u8[>..] = [];\n");
    emit("    var tl: u8[>..] = [];\n");
    emit("    var digest: u64 = 14695981039346656037;\n");
    emit("    var ok_count: i64 = 0;\n");
    emit("    let nsteps = if s.max_steps > 0 { s.max_steps } else { 100 };\n");
    emit(str("    let nroutes: i64 = ", rcount, ";\n"));
    emit("    for step in 0..nsteps {\n");
    emit("        s.steps = step + 1;\n");
    emit("        let choice = if nroutes > 0 { sim::next_range(s, 0, nroutes + 1) } else { 0 };\n");
    emit("        var meth: const u8[:] = \"GET\";\n");
    emit("        var path: const u8[:] = \"/__sim_404\";\n");
    if rcount > 0 {
        var idx: i64 = 0;
        for n in notes {
            if decl_str(pool, n.name) != "route" { continue; }
            let spec = unquote(decl_str(pool, n.args));
            let sp = find_byte(spec, ' ');
            if sp <= 0 || sp + 1 >= spec.len { continue; }
            let rmeth = spec[..sp];
            let rpath = spec[sp + 1..];
            var me: u8[>..] = [];
            var pe: u8[>..] = [];
            ct_escape_quoted(if rmeth == "*" { "GET" } else { rmeth }, me);
            ct_escape_quoted(rpath, pe);
            emit(if idx == 0 { "        if " } else { "        else if " });
            emit(str("choice == ", idx, " { meth = \""));
            emit(me[..]);
            emit("\"; path = \"");
            emit(pe[..]);
            emit("\"; }\n");
            idx += 1;
        }
    }
    emit("        ctx.conn_fd = (step % 4) + 1;\n");
    emit("        ctx.is_h2 = false;\n");
    emit("        ctx.keep_alive = true;\n");
    emit("        ctx.paused = false;\n");
    emit("        ctx.close_after = false;\n");
    emit("        ctx.quit_req = false;\n");
    emit("        ctx.accept_gz = (sim::next_u64(s) & 3) == 0;\n");
    emit("        ctx.rbuf.clear();\n");
    emit("        http::write_request(ctx.rbuf, meth, path, \"sim.local\");\n");
    emit("        let consumed = http::parse_request(ctx.rbuf[..], req);\n");
    emit("        sim::check(s, \"h1_parse\", consumed > 0);\n");
    emit("        ctx.m_off = req.method_off; ctx.m_len = req.method_len;\n");
    emit("        ctx.p_off = req.path_off;   ctx.p_len = req.path_len;\n");
    emit("        ctx.q_off = req.query_off;  ctx.q_len = req.query_len;\n");
    emit("        ctx.b_off = req.body_off;   ctx.b_len = req.body_len;\n");
    emit("        w.clear();\n");
    emit("        __web_dispatch(ctx, w);\n");
    emit("        sim::check(s, \"response_nonempty\", w.len > 0);\n");
    emit("        sim::check(s, \"h1_status_line\", w.len >= 12 && w[0..9] == \"HTTP/1.1 \");\n");
    emit("        if nroutes > 0 { sim::sometimes(s, \"route_dispatched\", choice < nroutes); }\n");
    emit("        sim::sometimes(s, \"not_found_hit\", choice == nroutes);\n");
    emit("        for b in w { digest = (digest ^ (b as u64)) * 1099511628211; }\n");
    emit("        if s.trace_path.len > 0 {\n");
    emit("            tl.clear();\n");
    emit("            format(tl, \"{\\\"step\\\":\", s.steps, \",\\\"fd\\\":\", ctx.conn_fd, \",\\\"status_ok\\\":\", if w.len >= 12 { 1 } else { 0 }, \",\\\"bytes\\\":\", w.len, \"}\");\n");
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
    let _ = p;
    checks::forbid_blocking_in_handlers("handle_", "route");
    checks::must_use();
    checks::assert_layout("web_rt::ConnSlot", 64);
}
