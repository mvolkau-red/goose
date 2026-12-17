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
}

fn prelude(p: Params) {
    emit("import std, os, fs, html, http, http_io, io_ring, sse, crypto, json, gzip, sim, web_routes, web_rt");
    if p.db { emit(", sqlite"); }
    emit(";\ntype WebRes = web_rt::Ctx&;\n");
}

fn has_bad_header_byte(s: const u8[:], allow_space: bool = false) -> bool {
    for b in s {
        if b < 0x20 || b == 0x7f || (!allow_space && b == 0x20) { return true; }
    }
    return false;
}

struct WebRouteEmit {
    method: u8[],
    path:   u8[],
    body:   u8[],
    colon:  i64,
}

fn append_str_lit(out: u8[>..]&, s: const u8[:]) {
    for i in 0..s.len {
        let b = s[i];
        if b == '\\' { out.append("\\\\"); }
        else if b == '"' { out.append("\\\""); }
        else if b == '$' && i + 1 < s.len && s[i + 1] == '{' { out.append("$$"); }
        else { out.push(b); }
    }
}

fn append_pat_lit(out: u8[>..]&, s: const u8[:]) {
    for b in s {
        if b == '\\' { out.append("\\\\"); }
        else if b == '"' { out.append("\\\""); }
        else if b == '$' { out.append("$$"); }
        else if b == '{' { out.append("{{"); }
        else if b == '}' { out.append("}}"); }
        else { out.push(b); }
    }
}

fn emit_router() {
    let pool = decl_pool();
    let rnotes = notes<web::Route>(pool);
    let init_notes = decl_notes_by(pool, "init_db");
    let fns = decl_fns();
    let params = decl_params();
    var pcounts: i64[>..] = [];
    pcounts.resize(fns.len, 0);
    for pr in params { if pr.fn_ >= 0 && pr.fn_ < pcounts.len { pcounts[pr.fn_] += 1; } }

    // Pre-bake comptime raw HTTP/1.1 keep-alive & close byte constants for static routes (owner == "").
    var sidx: i64 = 0;
    for rn in rnotes {
        if rn.owner.len > 0 { continue; }
        let sr = rn.val;
        if sr.method.len == 0 || sr.path.len == 0 || sr.mime.len == 0 ||
           has_bad_header_byte(sr.method) || has_bad_header_byte(sr.path) || has_bad_header_byte(sr.mime, true) {
            abort(str("web platform: malformed static web::Route ", sr.method, " ", sr.path));
        }
        var mime_esc: u8[>..] = [];
        var body_esc: u8[>..] = [];
        ct_escape_quoted(sr.mime, mime_esc);
        ct_escape_quoted(sr.body, body_esc);
        let blen = sr.body.len;
        if !sr.close {
            emit(str("const __WEB_SR_", sidx, "_KA: const u8[:] = \"HTTP/1.1 200 OK\\r\\nContent-Type: "));
            emit(mime_esc[..]);
            emit(str("\\r\\nContent-Length: ", blen, "\\r\\nConnection: keep-alive\\r\\n\\r\\n"));
            emit(body_esc[..]);
            emit("\";\n");
        }
        emit(str("const __WEB_SR_", sidx, "_CL: const u8[:] = \"HTTP/1.1 200 OK\\r\\nContent-Type: "));
        emit(mime_esc[..]);
        emit(str("\\r\\nContent-Length: ", blen, "\\r\\nConnection: close\\r\\n\\r\\n"));
        emit(body_esc[..]);
        emit("\";\n");
        sidx += 1;
    }

    var init_db_fn: u8[>..] = [];
    for n in init_notes {
        init_db_fn.clear();
        init_db_fn.append(decl_str(pool, n.owner));
    }

    emit("#hot\nfn __web_dispatch(ctx: web_rt::Ctx&) {\n");
    emit("    let port = http::open_response(ctx.conn_fd);\n");
    emit("    let path = web_rt::ctx_path(ctx);\n");
    emit("    let meth = web_rt::ctx_method(ctx);\n");
    var rspecs: WebRouteEmit[>..] = [];
    var rcount: i64               = 0;
    var cur_sr: i64               = 0;
    for rn in rnotes {
        let rt = rn.val;
        if rt.method.len == 0 || rt.path.len == 0 || has_bad_header_byte(rt.method) || has_bad_header_byte(rt.path) {
            abort(str("web platform: malformed web::Route on ", rn.owner));
        }
        if rn.owner.len > 0 && (rt.mime.len > 0 || rt.body.len > 0 || rt.close) {
            abort(str("web platform: static route note attached to ", rn.owner, "; use standalone #!web::static_text / #!web::static_route"));
        }
        if rt.shared_view && rt.method != "GET" {
            abort(str("web platform: shared_view SSE route on ", rn.owner, " must use GET"));
        }
        var bcode: u8[>..] = [];
        if rn.owner.len == 0 {
            var mime_esc: u8[>..] = [];
            var body_esc: u8[>..] = [];
            ct_escape_quoted(rt.mime, mime_esc);
            ct_escape_quoted(rt.body, body_esc);
            if rt.close { bcode.append("ctx.close_after = true; "); }
            let ka_name = if rt.close { str("__WEB_SR_", cur_sr, "_CL") } else { str("__WEB_SR_", cur_sr, "_KA") };
            let cl_name = str("__WEB_SR_", cur_sr, "_CL");
            bcode.append("web_rt::send_raw_or_h2(ctx, port, ctx.wbuf, ");
            bcode.append(ka_name[..]); bcode.append(", "); bcode.append(cl_name[..]);
            bcode.append(", 200, \""); bcode.append(mime_esc[..]); bcode.append("\", \""); bcode.append(body_esc[..]);
            bcode.append("\");");
            cur_sr += 1;
        } else {
            var nparams: i64 = -1;
            var hfile: const u8[:] = pool[..0];
            var hline: i64 = 0;
            for fi in 0..fns.len {
                if decl_str(pool, fns[fi].name) == rn.owner {
                    nparams = pcounts[fi];
                    hfile = decl_str(pool, fns[fi].file);
                    hline = fns[fi].line;
                    break;
                }
            }
            if nparams != 1 && nparams != 3 {
                abort(str("web platform: route handler ", rn.owner, " must take 1 (linear WebRes) or 3 (ctx, port, w) parameters, found ", nparams));
            }
            if hfile.len > 0 && hline > 0 {
                bcode.push('\n');
                emit_line_dir(bcode, hfile, hline);
            }
            bcode.append(rn.owner);
            if nparams == 1 {
                bcode.append("(web_rt::open_res(ctx, port));");
            } else {
                bcode.append("(ctx, port, ctx.wbuf);");
            }
            if hfile.len > 0 && hline > 0 {
                bcode.push('\n');
                emit_line_reset(bcode);
            }
        }
        let cpos = find_byte(rt.path, ':');
        rspecs.push(WebRouteEmit { method: rt.method, path: rt.path, body: bcode[..], colon: cpos });
        rcount += 1;
    }
    let fb = "web_rt::dispatch_builtin_fallback(ctx, port, path);";
    // Emit native O(1) prefix-trie + `gs_pm_le64` `match path` directly (Stage 32D).
    // Exact routes emit `return;` on hit so linear `port` stays live if a different HTTP method
    // falls through to parameterized `:slug` routes (e.g. `GET /items/new` + `POST /items/:id`).
    var dcode: u8[>..] = [];
    var has_exact = false;
    var has_param = false;
    for r in rspecs {
        if r.colon < 0 { has_exact = true; } else { has_param = true; }
    }
    var handled: bool[>..] = [];
    handled.resize(rspecs.len, false);
    if has_exact {
        dcode.append("    match path {\n");
        for r, i in rspecs {
            if handled[i] || r.colon >= 0 { continue; }
            let p = r.path[..];
            dcode.append("        \"");
            append_pat_lit(dcode, p);
            dcode.append("\" => {\n            match meth {\n");
            var star_body: u8[>..] = [];
            var has_star = false;
            var seen_meths: u8[>..] = [];
            for r2, j in rspecs {
                if j < i || handled[j] || r2.colon >= 0 || r2.path[..] != p { continue; }
                handled[j] = true;
                if r2.method[..] == "*" {
                    if has_star { abort(str("web platform: duplicate wildcard route for ", p)); }
                    has_star = true;
                    star_body.append(r2.body[..]);
                    continue;
                }
                // Check for duplicate exact `(method, path)` pair.
                let needle = str("\n", r2.method[..], "\n");
                if find_bytes(seen_meths[..], needle[..]) >= 0 {
                    abort(str("web platform: duplicate route ", r2.method[..], " ", p));
                }
                if seen_meths.len == 0 { seen_meths.push('\n'); }
                seen_meths.append(r2.method[..]);
                seen_meths.push('\n');
                dcode.append("                \"");
                append_pat_lit(dcode, r2.method[..]);
                format(dcode, "\" => { ", r2.body[..], " return; },\n");
            }
            if has_star {
                format(dcode, "                _ => { ", star_body[..], " return; },\n");
            } else {
                dcode.append("                _ => {},\n");
            }
            dcode.append("            };\n        },\n");
        }
        dcode.append("        _ => {},\n    };\n");
    }
    if has_param {
        dcode.append("    match path {\n");
        for r in rspecs {
            let cpos = r.colon;
            if cpos < 0 { continue; }
            let p = r.path[..];
            var send = cpos + 1;
            while send < p.len && p[send] != '/' { send += 1; }
            assert(send > cpos + 1);
            let pfx = p[0..cpos];
            let sfx = p[send..p.len];
            assert(find_byte(sfx, ':') < 0);
            dcode.append("        \"");
            append_pat_lit(dcode, pfx);
            dcode.append("$${__p0}");
            append_pat_lit(dcode, sfx);
            dcode.append("\" if __p0.len > 0 && find_byte(__p0, '/') < 0");
            if r.method[..] != "*" {
                dcode.append(" && meth == \"");
                append_str_lit(dcode, r.method[..]);
                dcode.push('"');
            }
            format(dcode, " => { ctx.set_param0(__p0); ", r.body[..], " },\n");
        }
        format(dcode, "        _ => { ", fb, " },\n    };\n");
    } else {
        format(dcode, "    ", fb, "\n");
    }
    emit(dcode[..]);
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
    emit("struct __WebWorkerInit { port: i64, writer_tid: i64, db_engine: i64, allow_quit: bool, use_db: bool, enable_gz: bool, tls_ctx: i64, host: u8[], db_path: u8[] }\n");
    emit("thread_fn __web_worker(wid: i64) {\n");
    emit("    let cfg = mget<__WebWorkerInit>();\n");
    emit("    web_rt::serve_worker_loop(wid, worker_id(), cfg.host, cfg.port, cfg.writer_tid, cfg.db_path, cfg.use_db, cfg.allow_quit, cfg.enable_gz, cfg.tls_ctx, cfg.db_engine) { ctx => __web_dispatch(ctx); };\n");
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
        emit("        let td, ok = temp_dir();\n");
        emit("        assert(ok);\n");
        emit("        db_path.append(fs::join(td[..], str(\"goose_web_\", pid(), \".sqlite\")[..])[..]);\n");
        emit("        own_db = true;\n");
        emit("    }\n");
        emit("    if !preseeded {\n");
        emit("        web_rt::cleanup_db_files(db_path[..]);\n");
        emit("        let idb = sqlite::open(db_path[..]);\n");
        emit("        assert(idb != 0);\n");
        emit("        __web_init_db(idb);\n");
        emit("        sqlite::close(idb);\n");
        emit("    } else if cfg.db_engine != web_rt::DB_GFORK {\n");
        emit("        // Set WAL + synchronous=NORMAL once before spawning workers so concurrent open never contends.\n");
        emit("        let idb = sqlite::open(db_path[..]);\n");
        emit("        assert(idb != 0);\n");
        emit("        sqlite::close(idb);\n");
        emit("    }\n");
        emit("    if cfg.db_engine != web_rt::DB_GFORK { writer = sqlite::start_writer(db_path[..]); }\n");
    }
    emit("    var tls_ctx: i64 = 0;\n");
    emit("    if cfg.tls_cert.len > 0 || cfg.tls_key.len > 0 {\n");
    emit("        assert(cfg.tls_cert.len > 0 && cfg.tls_key.len > 0);\n");
    emit("        tls_ctx = http_io::tls_ctx_new(cfg.tls_cert[..], cfg.tls_key[..]);\n");
    emit("        assert(tls_ctx != 0);\n");
    emit("    }\n");
    emit("    if cfg.workers <= 1 {\n");
    emit("        web_rt::serve_worker_loop(0, -1, cfg.host[..], cfg.port, writer, db_path[..], cfg.use_db, cfg.allow_quit, cfg.enable_gz, tls_ctx, cfg.db_engine) { ctx => __web_dispatch(ctx); };\n");
    emit("    } else {\n");
    emit("        // shortcut: `--allow-quit` is single-worker only (multi-worker uses SIGTERM/process stop).\n");
    emit("        var tids: i64[>..] = [];\n");
    emit("        for w in 0..cfg.workers {\n");
    emit("            let tid = thread_spawn(__web_worker, w);\n");
    emit("            let _ = mput(tid, __WebWorkerInit { port: cfg.port, writer_tid: writer, db_engine: cfg.db_engine, allow_quit: cfg.allow_quit, use_db: cfg.use_db, enable_gz: cfg.enable_gz, tls_ctx: tls_ctx, host: copy(cfg.host), db_path: copy(db_path) });\n");
    emit("            tids.push(tid);\n");
    emit("        }\n");
    emit("        for tid in tids { thread_wait(tid); }\n");
    emit("    }\n");
    emit("    if tls_ctx != 0 { http_io::tls_ctx_free(tls_ctx); }\n");
    if p.db {
        emit("    if writer >= 0 { sqlite::stop_writer(writer); }\n");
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
    let _ = p;
    checks::forbid_blocking_in_handlers("handle_", "web::Route");
    checks::must_use();
    checks::assert_layout("web_rt::ConnSlot", 64);
}
