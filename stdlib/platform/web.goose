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
    emit("import std, os, fs, html, http, http_io, sse, crypto, json, gzip, web_rt");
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

fn check(p: Params) {
    let _ = p;
    checks::forbid_blocking_in_handlers("handle_", "route");
    checks::must_use();
    checks::assert_layout("web_rt::ConnSlot", 64);
}
