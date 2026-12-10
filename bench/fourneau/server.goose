// Goose Fourneau — Complete Roux/Fourneau Dragrace Server on `#platform web;` (<= 150 LOC).
#platform web(port = 8080, workers = 1, db = true);

const JWT_SECRET: const u8[:] = "goose-fourneau-dragrace-jwt-key";
const RESP_PT_KA: const u8[:] = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 13\r\nConnection: keep-alive\r\n\r\nHello, World!";
const RESP_PT_CL: const u8[:] = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 13\r\nConnection: close\r\n\r\nHello, World!";
const RESP_CH_CL: const u8[:] = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
const CAT_NAMES: (const u8[:])[8] = ["Roux", "Skyr & ber", "Crème", "<b>Stew</b>", "Hákarl", "Kjöt \"s\"", "O'Brien", "Pylsa"];
const CAT_MONS:  i64[12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
const CAT_HDR:   const u8[:] = "<!doctype html>\n<html lang=\"en\">\n<head><meta charset=\"utf-8\"><title>";

fn write_2d(w: u8[>..]&, n: i64) { w.push(('0' + (n / 10)) as! u8); w.push(('0' + (n % 10)) as! u8); }
fn write_kr(w: u8[>..]&, c: i64) { format(w, c / 100, "."); write_2d(w, c % 100); }
fn write_date(w: u8[>..]&, day: i64) {
    var left = day; var m: i64 = 1;
    for d in CAT_MONS { if left < d { break; } left -= d; m += 1; }
    write_2d(w, m); w.push('-'); write_2d(w, left + 1);
}

// Byte-for-byte match to Roux/Fourneau dragrace `workloads/templates.html` (8,700 bytes).
fn render_catalog(w: u8[>..]&) {
    let title = "Catalog <&> \"one\" 'two'";
    w.append(CAT_HDR); html::escape(w, title);
    w.append("</title></head>\n<body>\n<h1>"); html::escape(w, title);
    w.append("</h1>\n<p><em>Fresh</em> &amp; local</p>\n<p>");
    html::escape(w, "Eldhús"); w.append(", "); html::escape(w, "Reykjavík");
    w.append(" (open)</p>\n<p>Open today.</p>\n<p>No specials.</p>\n<ul>\n");
    let offers_w: (const u8[:])[3] = ["Soup of the day", "Bread & butter", "Coffee <hot>"];
    let offers_p: i64[3] = [10, 25, 5];
    for oi in 0..3 { w.append("<li>"); html::escape(w, offers_w[oi]); format(w, ": ", offers_p[oi], "% off</li>\n"); }
    var total: i64 = 0;
    for i in 0..96 { total += 500 + (i * 7919) % 20000; }
    w.append("</ul>\n<p>6 groups, 96 rows, "); write_kr(w, total); w.append(" kr in stock</p>\n");
    for k in 0..6 {
        format(w, "<h2>Group ", k + 1, "</h2><p>");
        for j in 0..3 { html::escape(w, CAT_NAMES[(k + j) % 8]); w.push(';'); }
        w.append("</p>\n");
    }
    w.append("<ul>\n");
    for i in 0..96 {
        let price = 500 + (i * 7919) % 20000; let disc = (i * 37) % 40;
        let stock = (i * 13) % 50 - 10; let grams = 50 + (i * 997) % 5000;
        let lvl = if stock <= 0 { "out" } else if stock < 10 { "low" } else { "ok" };
        format(w, "<li class=\"", lvl, if i % 7 == 0 { " hot" } else { "" }, "\">", i + 1, " ");
        html::escape(w, CAT_NAMES[i % 8]); w.append(", ");
        if stock <= 0 { w.append("out"); } else if stock < 10 { format(w, stock, " left"); } else { format(w, stock); }
        let tm = i % 3;
        w.append(if tm == 0 { " -, " } else if tm == 1 { " veg, " } else { " veg gf, " });
        if disc > 0 { w.append("<s>"); write_kr(w, price); w.append("</s> "); write_kr(w, price - price * disc / 100); }
        else { write_kr(w, price); }
        w.append(", "); write_date(w, (i * 53) % 365); w.append(", ");
        if grams < 1000 { format(w, grams, " g"); } else { format(w, grams / 1000, "."); write_2d(w, (grams % 1000) / 10); w.append(" kg"); }
        w.append("</li>\n");
    }
    w.append("</ul>\n</body>\n</html>\n");
}

@init_db
fn init_conduit_db(db: i64) {
    assert(sqlite::exec(db, "CREATE TABLE articles (id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL) STRICT;"));
    assert(sqlite::exec(db, "BEGIN;"));
    for k in 1..21 {
        assert(sqlite::exec(db, "INSERT INTO articles(slug, title, body) VALUES ('article-${k}', 'Goose Fourneau #${k}', 'Zero-alloc HTML & SQLite WAL article body #${k}');"));
    }
    assert(sqlite::exec(db, "COMMIT;"));
}

@route("GET /plaintext")
fn handle_plaintext(ctx: web_rt::Ctx&, port: linear http::ResponsePort, w: u8[>..]&) { web_rt::send_raw_or_h2(ctx, port, w, RESP_PT_KA, RESP_PT_CL, 200, "text/plain", "Hello, World!"); }
@route("POST /echo")
fn handle_echo(ctx: web_rt::Ctx&, port: linear http::ResponsePort, w: u8[>..]&) { web_rt::send_bytes(ctx, port, w, 200, "application/octet-stream", web_rt::ctx_body(ctx)); }
@route("GET /catalog")
fn handle_catalog(ctx: web_rt::Ctx&, port: linear http::ResponsePort, w: u8[>..]&) { web_rt::send_streamed(ctx, port, w, 200, "text/html; charset=utf-8") { out => render_catalog(out); }; }
@route("GET /templates")
fn handle_templates(ctx: web_rt::Ctx&, port: linear http::ResponsePort, w: u8[>..]&) { web_rt::send_streamed(ctx, port, w, 200, "text/html; charset=utf-8") { out => render_catalog(out); }; }
@route("GET /sse/datastar")
fn handle_sse_datastar(ctx: web_rt::Ctx&, port: linear http::ResponsePort, w: u8[>..]&) { web_rt::send_datastar(ctx, port, w, 42); }
@route("GET /health")
fn handle_health(ctx: web_rt::Ctx&, port: linear http::ResponsePort, w: u8[>..]&) { web_rt::send_bytes(ctx, port, w, 200, "text/plain", "ok"); }
@route("GET /churn")
fn handle_churn(ctx: web_rt::Ctx&, port: linear http::ResponsePort, w: u8[>..]&) { ctx.close_after = true; web_rt::send_raw_or_h2(ctx, port, w, RESP_CH_CL, RESP_CH_CL, 200, "text/plain", "ok"); }
@route("GET /sse")
fn handle_sse(ctx: web_rt::Ctx&, port: linear http::ResponsePort, w: u8[>..]&) {
    let q = web_rt::ctx_query(ctx);
    if q.len > 0 {
        let cnt, ok = sse::datastar_parse_count(q, ctx.scratch);
        if !ok { web_rt::send_bytes(ctx, port, w, 400, "text/plain", "bad datastar query"); return; }
        web_rt::send_datastar(ctx, port, w, cnt + 1);
    } else { web_rt::send_datastar(ctx, port, w, 42); }
}
@route("GET /api/articles")
fn handle_conduit_list(ctx: web_rt::Ctx&, port: linear http::ResponsePort, w: u8[>..]&) {
    if ctx.st_list == 0 { ctx.st_list = sqlite::prepare(ctx.rdb_handle, "SELECT id, slug, title FROM articles ORDER BY id DESC LIMIT 20"); }
    else { sqlite::stmt_reset(ctx.st_list); }
    web_rt::send_streamed(ctx, port, w, 200, "application/json") { out =>
        out.append("{\"articles\":[");
        var first = true;
        while sqlite::step(ctx.st_list) == 1 {
            if !first { out.push(','); } first = false;
            ctx.scratch.clear(); sqlite::col_text(ctx.st_list, 1, ctx.scratch);
            ctx.scratch2.clear(); sqlite::col_text(ctx.st_list, 2, ctx.scratch2);
            format(out, "{\"id\":", sqlite::col_i64(ctx.st_list, 0), ",\"slug\":\"");
            json::format_escaped(out, ctx.scratch[..]); out.append("\",\"title\":\"");
            json::format_escaped(out, ctx.scratch2[..]); out.append("\"}");
        }
        out.append("]}");
    };
}
@route("POST /api/articles")
fn handle_conduit_create(ctx: web_rt::Ctx&, port: linear http::ResponsePort, w: u8[>..]&) {
    let _ = web_rt::submit_write3(ctx, port, w, "INSERT INTO articles(slug, title, body) VALUES (?1, ?2, ?3)",
                                  "post-${ctx.next_seq + 1}", "Benchmark Article", "WAL group-commit write");
}
@route("GET /articles")
fn handle_conduit_ssr(ctx: web_rt::Ctx&, port: linear http::ResponsePort, w: u8[>..]&) {
    if ctx.st_ssr == 0 { ctx.st_ssr = sqlite::prepare(ctx.rdb_handle, "SELECT id, slug, title, body FROM articles ORDER BY id DESC LIMIT 20"); }
    else { sqlite::stmt_reset(ctx.st_ssr); }
    web_rt::send_streamed(ctx, port, w, 200, "text/html; charset=utf-8") { out =>
        out.append("<!doctype html><html><head><meta charset=\"utf-8\"><title>Goose Fourneau Conduit</title></head><body><section id=\"articles\"><h1>Goose Fourneau Conduit</h1><ul>");
        while sqlite::step(ctx.st_ssr) == 1 {
            format(out, "<li data-id=\"", sqlite::col_i64(ctx.st_ssr, 0), "\"><a href=\"/articles/");
            ctx.scratch.clear(); sqlite::col_text(ctx.st_ssr, 1, ctx.scratch); html::escape(out, ctx.scratch[..]);
            out.append("\">"); ctx.scratch.clear(); sqlite::col_text(ctx.st_ssr, 2, ctx.scratch); html::escape(out, ctx.scratch[..]);
            out.append("</a><p>"); ctx.scratch.clear(); sqlite::col_text(ctx.st_ssr, 3, ctx.scratch); html::escape(out, ctx.scratch[..]);
            out.append("</p></li>");
        }
        out.append("</ul></section></body></html>");
    };
}
@route("POST /api/users")
fn handle_conduit_register(ctx: web_rt::Ctx&, port: linear http::ResponsePort, w: u8[>..]&) {
    ctx.scratch.clear(); crypto::password_hash("s3cr3t!", "salt42", 4, ctx.scratch);
    ctx.scratch2.clear(); crypto::jwt_sign_hs256("{\"sub\":\"bench@fourneau.dev\"}", JWT_SECRET, ctx.scratch2);
    web_rt::send_streamed(ctx, port, w, 201, "application/json") { out =>
        out.append("{\"user\":{\"email\":\"bench@fourneau.dev\",\"token\":\"");
        out.append(ctx.scratch2[..]); out.append("\"}}");
    };
}
