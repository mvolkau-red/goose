// RealWorld Conduit + Datastar/dmax Hypermedia Reference App in Goose.
// Demonstrates the complete Fourneau full stack in one self-contained file:
//   - Compiled streaming `#html"""..."""` templates + SSE2 `html::escape_scan`
//   - Vendored `packages/sqlite` (`STRICT` schema, `ReadCap`, WAL group-commit `writer_actor`)
//   - `stdlib/crypto` (salted password hash + HS256 JWT auth)
//   - `stdlib/http` + `stdlib/sse` (Datastar/dmax hypermedia SSE)
//   - Stage 2 `#check #run checks::forbid_blocking_in_handlers("handle_")`
#import checks;
#check #run checks::forbid_blocking_in_handlers("handle_");
import std;
import os;
import fs;
import html;
import http;
import sse;
import crypto;
import sqlite;

const JWT_SECRET: const u8[:] = "goose-fourneau-conduit-secret-key";

struct ArticleRow {
    id:    i64,
    slug:  u8[],
    title: u8[],
    body:  u8[],
}

fn render_catalog(w: u8[>..]&, heading: const u8[:], rows: const ArticleRow[:]) {
    #html"""<section id="catalog"><h1>${heading}</h1><ul>@for r in rows { <li data-id="${r.id}"><a href="/articles/${r.slug}">${r.title}</a><p>${r.body}</p></li> }</ul></section>""";
}

fn render_latest_badge(w: u8[>..]&, latest_title: const u8[:]) {
    #html"""<div id="latest">${latest_title}</div>""";
}

// Non-blocking HTTP handler (enforced at compile time by `forbid_blocking_in_handlers`!)
fn handle_articles_list(rdb: const sqlite::ReadCap&, w: u8[>..]&) {
    let db = sqlite::read_handle(rdb);
    var rows:  ArticleRow[>..] = [];
    var slug:  u8[>..]         = [];
    var title: u8[>..]         = [];
    var body:  u8[>..]         = [];
    let st = sqlite::prepare(db, "SELECT id, slug, title, body FROM articles ORDER BY id DESC LIMIT 96");
    while sqlite::step(st) == 1 {
        let id = sqlite::col_i64(st, 0);
        slug.clear(); title.clear(); body.clear();
        sqlite::col_text(st, 1, slug);
        sqlite::col_text(st, 2, title);
        sqlite::col_text(st, 3, body);
        rows.push(ArticleRow { id: id, slug: copy(slug), title: copy(title), body: copy(body) });
    }
    let bp = http::begin_response(http::open_response(0), w, 200, "text/html; charset=utf-8", true);
    render_catalog(w, "Conduit Articles", rows);
    http::end_response(bp, w);
}

fn handle_datastar_stream(w: u8[>..]&, latest_title: const u8[:]) {
    var el: u8[>..] = [];
    render_latest_badge(el, latest_title);
    sse::datastar_patch_elements(w, el, "#latest", "outer");
    sse::datastar_patch_signals(w, "{\"synced\":true}");
}

fn main() {
    var td: u8[>..] = [];
    let _ = temp_dir(td);
    var dbp: u8[>..] = [];
    fs::join(dbp, td, "conduit_sample.sqlite");
    let _ = delete_file(dbp);
    let _ = delete_file(str(dbp, "-wal"));
    let _ = delete_file(str(dbp, "-shm"));

    let db = sqlite::open(dbp);
    assert(db != 0);
    assert(sqlite::exec(db, "CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, pass_hash TEXT NOT NULL) STRICT; CREATE TABLE articles (id INTEGER PRIMARY KEY, slug TEXT UNIQUE NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL) STRICT;"));
    sqlite::close(db);

    // 1. Register user with salted password hash + issue HS256 JWT
    let writer = sqlite::start_writer(dbp);
    var phash: u8[>..] = [];
    crypto::password_hash("s3cr3t!", "salt42", 16, phash);
    let _ = mput(writer, sqlite::WriteOp {
        tag:   1, nparams: 2,
        sql:   "INSERT INTO users(email, pass_hash) VALUES (?1, ?2)",
        p1_s:  "alice@conduit.dev", p2_s: copy(phash),
        flags: sqlite::OP_P1_STR | sqlite::OP_P2_STR, ..
    });
    let uack = mget<sqlite::WriteAck>();
    assert(uack.ok);

    var jwt: u8[>..] = [];
    crypto::jwt_sign_hs256("{\"sub\":\"alice@conduit.dev\"}", JWT_SECRET, jwt);
    var claims: u8[>..] = [];
    assert(crypto::jwt_verify_hs256(jwt, JWT_SECRET, claims));
    assert(crypto::password_verify("s3cr3t!", phash, 16));

    // 2. Group-commit 3 articles via writer actor
    for i in 1..4 {
        var sl: u8[>..] = []; format(sl, "post-", i);
        var ti: u8[>..] = []; format(ti, "Goose & Fourneau #", i);
        let _ = mput(writer, sqlite::WriteOp {
            tag:   i + 10, nparams: 3,
            sql:   "INSERT INTO articles(slug, title, body) VALUES (?1, ?2, ?3)",
            p1_s:  copy(sl), p2_s: copy(ti), p3_s: "Zero-copy <safe> HTML & SQLite WAL",
            flags: sqlite::OP_P1_STR | sqlite::OP_P2_STR | sqlite::OP_P3_STR, ..
        });
    }
    for i in 1..4 {
        let a = mget<sqlite::WriteAck>();
        assert(a.ok);
    }

    // 3. Render catalog via ReadCap + compiled `#html` template
    let rcap = sqlite::open_read_cap(dbp);
    var resp: u8[>..] = [];
    handle_articles_list(rcap, resp);
    assert(resp.len > 100);

    // 4. Emit Datastar SSE update
    var sse_out: u8[>..] = [];
    handle_datastar_stream(sse_out, "Goose & Fourneau #3");
    assert(sse_out.len > 40);

    print("conduit_ok resp_bytes=", resp.len, " sse_bytes=", sse_out.len, " claims=", claims);
    sqlite::close(sqlite::read_handle(rcap));
    sqlite::stop_writer(writer);
    let _ = delete_file(dbp);
    let _ = delete_file(str(dbp, "-wal"));
    let _ = delete_file(str(dbp, "-shm"));
}
