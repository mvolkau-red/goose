// Official `fourneau-dragrace` RealWorld Conduit implementation supporting:
//   - `--db-engine=sqlite` (default): vendored SQLite3 (`SQLITE_PREPARE_PERSISTENT`, WAL + synchronous=NORMAL)
//   - `--db-engine=gfork`:  Zero-SQL `GforkRecords` Hot/Cold `soa` slabs + SwissTable + bitmap favorites
//   - `--db-engine=shadow`: Runs BOTH SQLite & `GforkRecords` per request, asserting 100% byte-for-byte parity!
import std, json, html, sqlite, web_rt, conduit_gfork, conduit_kv;

namespace conduit;

const STMT_LIST:        i64 = 0;
const STMT_COUNT:       i64 = 1;
const STMT_BY_SLUG:     i64 = 2;
const STMT_USER:        i64 = 3;
const STMT_ADD_COMMENT: i64 = 4;
const STMT_FAVORITE:    i64 = 5;
const STMT_BEGIN:       i64 = 6;
const STMT_COMMIT:      i64 = 7;
const STMT_ROLLBACK:    i64 = 8;
const STMT_ADD_ARTICLE: i64 = 9;
const STMT_SSR_LIST:    i64 = 10;

const ARTICLE_COLS = "SELECT a.id, a.slug, a.title, a.description, a.body, a.created_at, a.updated_at, u.username, u.bio, u.image, (SELECT count(*) FROM favorites f WHERE f.article_id = a.id), (SELECT group_concat(name, char(31)) FROM (SELECT t.name FROM article_tags at JOIN tags t ON t.id = at.tag_id WHERE at.article_id = a.id ORDER BY t.name)), (CASE WHEN ?1 > 0 THEN EXISTS(SELECT 1 FROM favorites f WHERE f.user_id = ?1 AND f.article_id = a.id) ELSE 0 END) FROM articles a JOIN users u ON u.id = a.author_id";

fn ensure_gfork(r: web_rt::Ctx&) -> bool {
    if conduit_gfork::is_loaded() { return true; }
    return conduit_gfork::import_sqlite_db(r.db_read());
}

fn shadow_mismatch_msg(route: const u8[:], st_sql: i64, st_gf: i64, a: const u8[:], b: const u8[:]) -> u8[>..] {
    var msg: u8[>..] = [];
    format(msg, "{\"errors\":{\"body\":[\"shadow mismatch on ", route, ": sql=", st_sql, "(", a.len, "B) gf=", st_gf, "(", b.len, "B)\"]}}");
    return msg;
}

fn init_schema(db: i64) {
    sqlite::exec_ok(db, "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE, bio TEXT NOT NULL, image TEXT, token TEXT NOT NULL UNIQUE) STRICT;");
    sqlite::exec_ok(db, "CREATE TABLE articles (id INTEGER PRIMARY KEY, slug TEXT NOT NULL UNIQUE, title TEXT NOT NULL, description TEXT NOT NULL, body TEXT NOT NULL, author_id INTEGER NOT NULL REFERENCES users (id), created_at TEXT NOT NULL, updated_at TEXT NOT NULL) STRICT;");
    sqlite::exec_ok(db, "CREATE INDEX articles_by_created ON articles (created_at, id);");
    sqlite::exec_ok(db, "CREATE TABLE tags (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE) STRICT;");
    sqlite::exec_ok(db, "CREATE TABLE article_tags (article_id INTEGER NOT NULL REFERENCES articles (id), tag_id INTEGER NOT NULL REFERENCES tags (id), PRIMARY KEY (article_id, tag_id)) STRICT, WITHOUT ROWID;");
    sqlite::exec_ok(db, "CREATE TABLE favorites (user_id INTEGER NOT NULL REFERENCES users (id), article_id INTEGER NOT NULL REFERENCES articles (id), PRIMARY KEY (user_id, article_id)) STRICT, WITHOUT ROWID;");
    sqlite::exec_ok(db, "CREATE INDEX favorites_by_article ON favorites (article_id);");
    sqlite::exec_ok(db, "CREATE TABLE comments (id INTEGER PRIMARY KEY, article_id INTEGER NOT NULL REFERENCES articles (id), author_id INTEGER NOT NULL REFERENCES users (id), body TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL) STRICT;");
    sqlite::exec_ok(db, "CREATE INDEX comments_by_article ON comments (article_id);");
    sqlite::tx(db) {
        sqlite::exec_ok(db, "INSERT INTO users(id, username, bio, image, token) VALUES (1, 'jake', 'Goose Fourneau author', NULL, 'demo-token');");
        sqlite::exec_ok(db, "INSERT INTO tags(id, name) VALUES (1, 'goose'), (2, 'fourneau');");
        for k in 1..21 {
            sqlite::exec_ok(db, "INSERT INTO articles(slug, title, description, body, author_id, created_at, updated_at) VALUES ('article-${k}', 'Goose Fourneau #${k}', 'Zero-alloc Conduit article #${k}', 'Zero-alloc HTML & SQLite WAL article body #${k}', 1, '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z');");
            sqlite::exec_ok(db, "INSERT INTO article_tags(article_id, tag_id) VALUES (${k}, 1), (${k}, 2);");
        }
    }
}

fn ensure_stmts(db: i64) -> bool {
    if db == 0 { return false; }
    if sqlite::get_stmt(db, STMT_SSR_LIST) != 0 { return true; }
    var ok = true;
    ok = ok && sqlite::reg_stmt(db, STMT_LIST, str(ARTICLE_COLS, " ORDER BY a.created_at DESC, a.id DESC LIMIT ?2 OFFSET ?3")[..]);
    ok = ok && sqlite::reg_stmt(db, STMT_COUNT, "SELECT count(*) FROM articles");
    ok = ok && sqlite::reg_stmt(db, STMT_BY_SLUG, str(ARTICLE_COLS, " WHERE a.slug = ?2")[..]);
    ok = ok && sqlite::reg_stmt(db, STMT_USER, "SELECT id, username, bio, image FROM users WHERE token = ?1");
    ok = ok && sqlite::reg_stmt(db, STMT_ADD_COMMENT, "INSERT INTO comments (article_id, author_id, body, created_at, updated_at) SELECT id, ?1, ?2, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), strftime('%Y-%m-%dT%H:%M:%fZ', 'now') FROM articles WHERE slug = ?3 RETURNING id, created_at");
    ok = ok && sqlite::reg_stmt(db, STMT_FAVORITE, "INSERT OR IGNORE INTO favorites (user_id, article_id) SELECT ?1, id FROM articles WHERE slug = ?2");
    ok = ok && sqlite::reg_stmt(db, STMT_BEGIN, "BEGIN IMMEDIATE");
    ok = ok && sqlite::reg_stmt(db, STMT_COMMIT, "COMMIT");
    ok = ok && sqlite::reg_stmt(db, STMT_ROLLBACK, "ROLLBACK");
    ok = ok && sqlite::reg_stmt(db, STMT_ADD_ARTICLE, "INSERT INTO articles(slug, title, description, body, author_id, created_at, updated_at) VALUES (?1, ?2, 'bench', ?3, 1, '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z') RETURNING id");
    ok = ok && sqlite::reg_stmt(db, STMT_SSR_LIST, "SELECT id, slug, title, body FROM articles ORDER BY id DESC LIMIT 20");
    return ok;
}

pure fn query_int(q: const u8[:], name: const u8[:], fallback: i64) -> i64 {
    if q.len == 0 { return fallback; }
    var pos: i64 = 0;
    while pos < q.len {
        var end = pos;
        while end < q.len && q[end] != '&' { end += 1; }
        let seg = q[pos..end];
        if seg.len > name.len + 1 && seg[0..name.len] == name && seg[name.len] == '=' {
            let v, ok = parse_int(seg[name.len + 1..]);
            if ok && v >= 0 { return v; }
            return fallback;
        }
        pos = end + 1;
    }
    return fallback;
}

fn write_col_json_str(st: i64, col: i64, out: u8[>..]&, tmp: u8[>..]&) {
    tmp.clear();
    sqlite::col_text(st, col, tmp);
    json::format_string(out, tmp[..]);
}

fn write_profile_cols(st: i64, col_user: i64, col_bio: i64, col_img: i64, out: u8[>..]&, tmp: u8[>..]&) {
    out.append("{\"username\":");
    write_col_json_str(st, col_user, out, tmp);
    out.append(",\"bio\":");
    write_col_json_str(st, col_bio, out, tmp);
    out.append(",\"image\":");
    if sqlite::col_is_null(st, col_img) {
        out.append("null");
    } else {
        write_col_json_str(st, col_img, out, tmp);
    }
    out.append(",\"following\":false}");
}

fn write_article_row(st: i64, with_body: bool, favorited: bool, out: u8[>..]&, tmp: u8[>..]&) {
    out.append("{\"slug\":");
    write_col_json_str(st, 1, out, tmp);
    out.append(",\"title\":");
    write_col_json_str(st, 2, out, tmp);
    out.append(",\"description\":");
    write_col_json_str(st, 3, out, tmp);
    if with_body {
        out.append(",\"body\":");
        write_col_json_str(st, 4, out, tmp);
    }
    out.append(",\"tagList\":[");
    if !sqlite::col_is_null(st, 11) {
        tmp.clear();
        sqlite::col_text(st, 11, tmp);
        var p: i64 = 0;
        var first = true;
        while p < tmp.len {
            var e = p;
            while e < tmp.len && tmp[e] != 31 { e += 1; }
            if e > p {
                if !first { out.push(','); }
                first = false;
                json::format_string(out, tmp[p..e]);
            }
            p = e + 1;
        }
    }
    out.append("],\"createdAt\":");
    write_col_json_str(st, 5, out, tmp);
    out.append(",\"updatedAt\":");
    write_col_json_str(st, 6, out, tmp);
    format(out, ",\"favorited\":", if favorited { "true" } else { "false" },
           ",\"favoritesCount\":", sqlite::col_i64(st, 10), ",\"author\":");
    write_profile_cols(st, 7, 8, 9, out, tmp);
    out.push('}');
}

fn render_sqlite_list(db: i64, viewer_uid: i64, lim: i64, off: i64, out: u8[>..]&) {
    out.append("{\"articles\":[");
    let st = sqlite::get_stmt(db, STMT_LIST);
    let _ = sqlite::bind_i64(st, 1, viewer_uid);
    let _ = sqlite::bind_i64(st, 2, lim);
    let _ = sqlite::bind_i64(st, 3, off);
    var idx: i64 = 0;
    var tmp: u8[>..] = [];
    while sqlite::step(st) == 1 {
        if idx > 0 { out.push(','); }
        write_article_row(st, false, sqlite::col_i64(st, 12) != 0, out, tmp);
        idx += 1;
    }
    sqlite::stmt_reset(st);
    let cst = sqlite::get_stmt(db, STMT_COUNT);
    var cnt: i64 = 0;
    if sqlite::step(cst) == 1 { cnt = sqlite::col_i64(cst, 0); }
    sqlite::stmt_reset(cst);
    format(out, "],\"articlesCount\":", cnt, "}");
}

fn run_simple_stmt(db: i64, slot: i64) -> bool {
    let st = sqlite::get_stmt(db, slot);
    if st == 0 { return false; }
    defer sqlite::stmt_reset(st);
    return sqlite::step(st) == 0;
}

fn lookup_uid(db: i64, tok: const u8[:]) -> i64, bool {
    if tok.len == 0 { return 0, false; }
    let st = sqlite::get_stmt(db, STMT_USER);
    if st == 0 { return 0, false; }
    defer sqlite::stmt_reset(st);
    let _ = sqlite::bind_text_static(st, 1, tok);
    if sqlite::step(st) != 1 { return 0, false; }
    return sqlite::col_i64(st, 0), true;
}

fn lookup_user(db: i64, tok: const u8[:], profile_out: u8[>..]&, tmp: u8[>..]&) -> i64, bool {
    if tok.len == 0 { return 0, false; }
    let st = sqlite::get_stmt(db, STMT_USER);
    if st == 0 { return 0, false; }
    defer sqlite::stmt_reset(st);
    let _ = sqlite::bind_text_static(st, 1, tok);
    if sqlite::step(st) != 1 { return 0, false; }
    let uid = sqlite::col_i64(st, 0);
    profile_out.clear();
    write_profile_cols(st, 1, 2, 3, profile_out, tmp);
    return uid, true;
}

struct CommentPayload { body: u8[>..] = [] }
struct CommentReq { comment: CommentPayload = CommentPayload {} }

// Parses `{"comment":{"body":"..."}}` extracting the comment body string into `out`.
fn parse_comment_body(raw: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var req = CommentReq {};
    let ok, _ = json::decode(raw, req, false, true);
    if !ok || req.comment.body.len == 0 { return false; }
    out.append(req.comment.body[..]);
    return true;
}

fn handle_list(r: linear web_rt::Ctx&) {
    let eng = r.db_engine;
    let lim_raw = query_int(r.query(), "limit", 20);
    let lim = if lim_raw > 100 { 100 } else { lim_raw };
    let off = query_int(r.query(), "offset", 0);
    let tok = r.auth_token();
    if unlikely(conduit_kv::is_token_revoked(tok)) {
        r.bytes(401, "application/json", "{\"errors\":{\"body\":[\"token revoked\"]}}");
        return;
    }
    if eng == web_rt::DB_GFORK {
        if !ensure_gfork(r) {
            r.bytes(500, "application/json", "{\"errors\":{\"body\":[\"gfork_records load error\"]}}");
            return;
        }
        r.json(200) { out =>
            let _ = conduit_gfork::render_list(lim, off, tok, out);
        };
        return;
    }
    if eng == web_rt::DB_SHADOW && !ensure_gfork(r) {
        r.bytes(500, "application/json", "{\"errors\":{\"body\":[\"gfork_records shadow load error\"]}}");
        return;
    }
    let db = r.db_read();
    if !ensure_stmts(db) {
        r.bytes(500, "application/json", "{\"errors\":{\"body\":[\"database error\"]}}");
        return;
    }
    var viewer_uid: i64 = 0;
    if tok.len > 0 {
        let uid, ok_u = lookup_uid(db, tok);
        if ok_u { viewer_uid = uid; }
    }
    if eng == web_rt::DB_SHADOW {
        var sql_out: u8[>..] = [];
        render_sqlite_list(db, viewer_uid, lim, off, sql_out);
        var gf_out: u8[>..] = [];
        let gf_st = conduit_gfork::render_list(lim, off, tok, gf_out);
        if gf_st != 200 || sql_out[..] != gf_out[..] {
            let err = shadow_mismatch_msg("GET /api/articles", 200, gf_st, sql_out[..], gf_out[..]);
            r.bytes(500, "application/json", err[..]);
            return;
        }
        r.bytes(200, "application/json", sql_out[..]);
        return;
    }
    r.json(200) { out => render_sqlite_list(db, viewer_uid, lim, off, out); };
}

fn handle_get(r: linear web_rt::Ctx&) {
    let eng = r.db_engine;
    let tok = r.auth_token();
    if unlikely(conduit_kv::is_token_revoked(tok)) {
        r.bytes(401, "application/json", "{\"errors\":{\"body\":[\"token revoked\"]}}");
        return;
    }
    let slug = r.param();
    if eng == web_rt::DB_GFORK {
        if !ensure_gfork(r) {
            r.bytes(500, "application/json", "{\"errors\":{\"body\":[\"gfork_records load error\"]}}");
            return;
        }
        let arow = conduit_gfork::lookup_article_row(slug);
        if arow < 0 {
            r.bytes(404, "application/json", "{\"errors\":{\"body\":[\"article not found\"]}}");
            return;
        }
        r.json(200) { out => conduit_gfork::write_get_row(arow, tok, out); };
        return;
    }
    if eng == web_rt::DB_SHADOW && !ensure_gfork(r) {
        r.bytes(500, "application/json", "{\"errors\":{\"body\":[\"gfork_records shadow load error\"]}}");
        return;
    }
    let db = r.db_read();
    if !ensure_stmts(db) {
        r.bytes(500, "application/json", "{\"errors\":{\"body\":[\"database error\"]}}");
        return;
    }
    var viewer_uid: i64 = 0;
    if tok.len > 0 {
        let uid, ok_u = lookup_uid(db, tok);
        if ok_u { viewer_uid = uid; }
    }
    let st = sqlite::get_stmt(db, STMT_BY_SLUG);
    let _ = sqlite::bind_i64(st, 1, viewer_uid);
    let _ = sqlite::bind_text_static(st, 2, slug);
    let rc = sqlite::step(st);
    if rc < 0 {
        sqlite::stmt_reset(st);
        r.bytes(500, "application/json", "{\"errors\":{\"body\":[\"database error\"]}}");
        return;
    }
    let found = rc == 1;
    if eng == web_rt::DB_SHADOW {
        var sql_out: u8[>..] = [];
        var sql_st: i64 = 404;
        if !found {
            sqlite::stmt_reset(st);
            sql_out.append("{\"errors\":{\"body\":[\"article not found\"]}}");
        } else {
            sql_st = 200;
            var tmp: u8[>..] = [];
            sql_out.append("{\"article\":");
            write_article_row(st, true, sqlite::col_i64(st, 12) != 0, sql_out, tmp);
            sql_out.push('}');
            sqlite::stmt_reset(st);
        }
        var gf_out: u8[>..] = [];
        let gf_st = conduit_gfork::render_get(slug, tok, gf_out);
        if sql_st != gf_st || sql_out[..] != gf_out[..] {
            let err = shadow_mismatch_msg("GET /api/articles/:slug", sql_st, gf_st, sql_out[..], gf_out[..]);
            r.bytes(500, "application/json", err[..]);
            return;
        }
        r.bytes(sql_st, "application/json", sql_out[..]);
        return;
    }
    if !found {
        sqlite::stmt_reset(st);
        r.bytes(404, "application/json", "{\"errors\":{\"body\":[\"article not found\"]}}");
        return;
    }
    r.json(200) { out =>
        var tmp: u8[>..] = [];
        out.append("{\"article\":");
        write_article_row(st, true, sqlite::col_i64(st, 12) != 0, out, tmp);
        out.push('}');
        sqlite::stmt_reset(st);
    };
}

fn handle_comment(r: linear web_rt::Ctx&) {
    let eng = r.db_engine;
    let tok = r.auth_token();
    if unlikely(conduit_kv::is_token_revoked(tok)) {
        r.bytes(401, "application/json", "{\"errors\":{\"body\":[\"token revoked\"]}}");
        return;
    }
    let slug = r.param();
    if eng == web_rt::DB_GFORK {
        if !ensure_gfork(r) {
            r.bytes(500, "application/json", "{\"errors\":{\"body\":[\"gfork_records load error\"]}}");
            return;
        }
        let urow = conduit_gfork::lookup_user_row(tok);
        if urow < 0 {
            r.bytes(401, "application/json", "{\"errors\":{\"body\":[\"a token is needed\"]}}");
            return;
        }
        var cbody: u8[>..] = [];
        if !parse_comment_body(r.body(), cbody) {
            r.bytes(422, "application/json", "{\"errors\":{\"body\":[\"a comment needs a body\"]}}");
            return;
        }
        let arow = conduit_gfork::lookup_article_row(slug);
        if unlikely(arow < 0) {
            r.bytes(404, "application/json", "{\"errors\":{\"body\":[\"article not found\"]}}");
            return;
        }
        r.json(200) { out => conduit_gfork::exec_comment_validated_mem(urow, arow, cbody[..], "", out); };
        return;
    }
    // Load shadow store BEFORE any SQLite write so post-commit import can never double-count!
    if eng == web_rt::DB_SHADOW && !ensure_gfork(r) {
        r.bytes(500, "application/json", "{\"errors\":{\"body\":[\"gfork_records shadow load error\"]}}");
        return;
    }
    let db = r.db_write_handle();
    if !ensure_stmts(db) {
        r.bytes(500, "application/json", "{\"errors\":{\"body\":[\"database error\"]}}");
        return;
    }
    var author_prof: u8[>..] = [];
    var tmp: u8[>..] = [];
    let uid, authed = lookup_user(db, tok, author_prof, tmp);
    if !authed {
        if eng == web_rt::DB_SHADOW {
            var gf_out: u8[>..] = [];
            let gf_st = conduit_gfork::exec_comment_mem(slug, tok, "", "", gf_out);
            if gf_st != 401 || gf_out[..] != "{\"errors\":{\"body\":[\"a token is needed\"]}}" {
                let err = shadow_mismatch_msg("POST /comments (401)", 401, gf_st, "{\"errors\":{\"body\":[\"a token is needed\"]}}", gf_out[..]);
                r.bytes(500, "application/json", err[..]);
                return;
            }
        }
        r.bytes(401, "application/json", "{\"errors\":{\"body\":[\"a token is needed\"]}}");
        return;
    }
    var cbody: u8[>..] = [];
    if !parse_comment_body(r.body(), cbody) {
        if eng == web_rt::DB_SHADOW {
            var gf_out: u8[>..] = [];
            let gf_st = conduit_gfork::exec_comment_mem(slug, tok, "", "", gf_out);
            if gf_st != 422 || gf_out[..] != "{\"errors\":{\"body\":[\"a comment needs a body\"]}}" {
                let err = shadow_mismatch_msg("POST /comments (422)", 422, gf_st, "{\"errors\":{\"body\":[\"a comment needs a body\"]}}", gf_out[..]);
                r.bytes(500, "application/json", err[..]);
                return;
            }
        }
        r.bytes(422, "application/json", "{\"errors\":{\"body\":[\"a comment needs a body\"]}}");
        return;
    }
    if !run_simple_stmt(db, STMT_BEGIN) {
        r.bytes(503, "application/json", "{\"errors\":{\"body\":[\"database busy\"]}}");
        return;
    }
    let st = sqlite::get_stmt(db, STMT_ADD_COMMENT);
    let _ = sqlite::bind_i64(st, 1, uid);
    let _ = sqlite::bind_text_static(st, 2, cbody[..]);
    let _ = sqlite::bind_text_static(st, 3, slug);
    let rc = sqlite::step(st);
    if rc != 1 {
        sqlite::stmt_reset(st);
        let _ = run_simple_stmt(db, STMT_ROLLBACK);
        if rc == 0 {
            if eng == web_rt::DB_SHADOW {
                var gf_out: u8[>..] = [];
                let gf_st = conduit_gfork::exec_comment_mem(slug, tok, cbody[..], "", gf_out);
                if gf_st != 404 || gf_out[..] != "{\"errors\":{\"body\":[\"article not found\"]}}" {
                    let err = shadow_mismatch_msg("POST /comments (404)", 404, gf_st, "{\"errors\":{\"body\":[\"article not found\"]}}", gf_out[..]);
                    r.bytes(500, "application/json", err[..]);
                    return;
                }
            }
            r.bytes(404, "application/json", "{\"errors\":{\"body\":[\"article not found\"]}}");
        } else {
            r.bytes(500, "application/json", "{\"errors\":{\"body\":[\"database error\"]}}");
        }
        return;
    }
    let cid = sqlite::col_i64(st, 0);
    var created: u8[>..] = [];
    sqlite::col_text(st, 1, created);
    sqlite::stmt_reset(st);
    if !run_simple_stmt(db, STMT_COMMIT) {
        let _ = run_simple_stmt(db, STMT_ROLLBACK);
        r.bytes(500, "application/json", "{\"errors\":{\"body\":[\"commit failed\"]}}");
        return;
    }
    if eng == web_rt::DB_SHADOW {
        var sql_out: u8[>..] = [];
        format(sql_out, "{\"comment\":{\"id\":", cid, ",\"createdAt\":");
        json::format_string(sql_out, created[..]);
        sql_out.append(",\"updatedAt\":");
        json::format_string(sql_out, created[..]);
        sql_out.append(",\"body\":");
        json::format_string(sql_out, cbody[..]);
        format(sql_out, ",\"author\":", author_prof[..], "}}");
        var gf_out: u8[>..] = [];
        let gf_st = conduit_gfork::exec_comment_mem(slug, tok, cbody[..], created[..], gf_out);
        if gf_st != 200 || sql_out[..] != gf_out[..] {
            let err = shadow_mismatch_msg("POST /comments (200)", 200, gf_st, sql_out[..], gf_out[..]);
            r.bytes(500, "application/json", err[..]);
            return;
        }
        r.bytes(200, "application/json", sql_out[..]);
        return;
    }
    r.json(200) { out =>
        format(out, "{\"comment\":{\"id\":", cid, ",\"createdAt\":");
        json::format_string(out, created[..]);
        out.append(",\"updatedAt\":");
        json::format_string(out, created[..]);
        out.append(",\"body\":");
        json::format_string(out, cbody[..]);
        format(out, ",\"author\":", author_prof[..], "}}");
    };
}

fn handle_favorite(r: linear web_rt::Ctx&) {
    let eng = r.db_engine;
    let tok = r.auth_token();
    if unlikely(conduit_kv::is_token_revoked(tok)) {
        r.bytes(401, "application/json", "{\"errors\":{\"body\":[\"token revoked\"]}}");
        return;
    }
    let slug = r.param();
    if eng == web_rt::DB_GFORK {
        if !ensure_gfork(r) {
            r.bytes(500, "application/json", "{\"errors\":{\"body\":[\"gfork_records load error\"]}}");
            return;
        }
        let urow = conduit_gfork::lookup_user_row(tok);
        if unlikely(urow < 0) {
            r.bytes(401, "application/json", "{\"errors\":{\"body\":[\"a token is needed\"]}}");
            return;
        }
        let arow = conduit_gfork::lookup_article_row(slug);
        if unlikely(arow < 0) {
            r.bytes(404, "application/json", "{\"errors\":{\"body\":[\"article not found\"]}}");
            return;
        }
        r.json(200) { out => conduit_gfork::exec_favorite_rows_mem(urow, arow, out); };
        return;
    }
    if eng == web_rt::DB_SHADOW && !ensure_gfork(r) {
        r.bytes(500, "application/json", "{\"errors\":{\"body\":[\"gfork_records shadow load error\"]}}");
        return;
    }
    let db = r.db_write_handle();
    if !ensure_stmts(db) {
        r.bytes(500, "application/json", "{\"errors\":{\"body\":[\"database error\"]}}");
        return;
    }
    let uid, authed = lookup_uid(db, tok);
    if !authed {
        if eng == web_rt::DB_SHADOW {
            var gf_out: u8[>..] = [];
            let gf_st = conduit_gfork::exec_favorite_mem(slug, tok, gf_out);
            if gf_st != 401 || gf_out[..] != "{\"errors\":{\"body\":[\"a token is needed\"]}}" {
                let err = shadow_mismatch_msg("POST /favorite (401)", 401, gf_st, "{\"errors\":{\"body\":[\"a token is needed\"]}}", gf_out[..]);
                r.bytes(500, "application/json", err[..]);
                return;
            }
        }
        r.bytes(401, "application/json", "{\"errors\":{\"body\":[\"a token is needed\"]}}");
        return;
    }
    if !run_simple_stmt(db, STMT_BEGIN) {
        r.bytes(503, "application/json", "{\"errors\":{\"body\":[\"database busy\"]}}");
        return;
    }
    let fst = sqlite::get_stmt(db, STMT_FAVORITE);
    let _ = sqlite::bind_i64(fst, 1, uid);
    let _ = sqlite::bind_text_static(fst, 2, slug);
    let frc = sqlite::step(fst);
    sqlite::stmt_reset(fst);
    if frc != 0 {
        let _ = run_simple_stmt(db, STMT_ROLLBACK);
        r.bytes(500, "application/json", "{\"errors\":{\"body\":[\"database error\"]}}");
        return;
    }
    let st = sqlite::get_stmt(db, STMT_BY_SLUG);
    let _ = sqlite::bind_i64(st, 1, uid);
    let _ = sqlite::bind_text_static(st, 2, slug);
    let rc = sqlite::step(st);
    if rc != 1 {
        sqlite::stmt_reset(st);
        let _ = run_simple_stmt(db, STMT_ROLLBACK);
        if rc == 0 {
            if eng == web_rt::DB_SHADOW {
                var gf_out: u8[>..] = [];
                let gf_st = conduit_gfork::exec_favorite_mem(slug, tok, gf_out);
                if gf_st != 404 || gf_out[..] != "{\"errors\":{\"body\":[\"article not found\"]}}" {
                    let err = shadow_mismatch_msg("POST /favorite (404)", 404, gf_st, "{\"errors\":{\"body\":[\"article not found\"]}}", gf_out[..]);
                    r.bytes(500, "application/json", err[..]);
                    return;
                }
            }
            r.bytes(404, "application/json", "{\"errors\":{\"body\":[\"article not found\"]}}");
        } else {
            r.bytes(500, "application/json", "{\"errors\":{\"body\":[\"database error\"]}}");
        }
        return;
    }
    var out: u8[>..] = [];
    var tmp: u8[>..] = [];
    out.append("{\"article\":");
    write_article_row(st, true, true, out, tmp);
    out.push('}');
    sqlite::stmt_reset(st);
    if !run_simple_stmt(db, STMT_COMMIT) {
        let _ = run_simple_stmt(db, STMT_ROLLBACK);
        r.bytes(500, "application/json", "{\"errors\":{\"body\":[\"commit failed\"]}}");
        return;
    }
    if eng == web_rt::DB_SHADOW {
        var gf_out: u8[>..] = [];
        let gf_st = conduit_gfork::exec_favorite_mem(slug, tok, gf_out);
        if gf_st != 200 || out[..] != gf_out[..] {
            let err = shadow_mismatch_msg("POST /favorite (200)", 200, gf_st, out[..], gf_out[..]);
            r.bytes(500, "application/json", err[..]);
            return;
        }
    }
    r.bytes(200, "application/json", out[..]);
}

fn handle_create_gfork(r: linear web_rt::Ctx&) {
    if !ensure_gfork(r) {
        r.bytes(500, "application/json", "{\"errors\":{\"body\":[\"gfork_records load error\"]}}");
        return;
    }
    r.next_seq += 1;
    let seq = r.next_seq;
    let slug = str("post-", seq);
    let arow_u = conduit_gfork::lookup_user_by_id(1);
    if unlikely(arow_u < 0 || conduit_gfork::lookup_article_row(slug[..]) >= 0) {
        r.bytes(500, "application/json", "{\"ok\":false,\"id\":0}");
        return;
    }
    r.json(201) { out =>
        conduit_gfork::exec_create_article_validated_mem(arow_u, 1, slug[..], "Benchmark Article", "bench", "WAL group-commit write", out);
    };
}

fn handle_create_shadow(r: linear web_rt::Ctx&) {
    if !ensure_gfork(r) {
        r.bytes(500, "application/json", "{\"errors\":{\"body\":[\"gfork_records shadow load error\"]}}");
        return;
    }
    let db = r.db_write_handle();
    if !ensure_stmts(db) {
        r.bytes(500, "application/json", "{\"errors\":{\"body\":[\"database error\"]}}");
        return;
    }
    r.next_seq += 1;
    let seq = r.next_seq;
    let slug = str("post-", seq);
    if !run_simple_stmt(db, STMT_BEGIN) {
        r.bytes(503, "application/json", "{\"errors\":{\"body\":[\"database busy\"]}}");
        return;
    }
    let st = sqlite::get_stmt(db, STMT_ADD_ARTICLE);
    let _ = sqlite::bind_text_static(st, 1, slug[..]);
    let _ = sqlite::bind_text_static(st, 2, "Benchmark Article");
    let _ = sqlite::bind_text_static(st, 3, "WAL group-commit write");
    let rc = sqlite::step(st);
    var sql_out: u8[>..] = [];
    var sql_st: i64 = 500;
    if rc == 1 {
        let id = sqlite::col_i64(st, 0);
        sqlite::stmt_reset(st);
        if !run_simple_stmt(db, STMT_COMMIT) {
            let _ = run_simple_stmt(db, STMT_ROLLBACK);
            r.bytes(500, "application/json", "{\"ok\":false,\"id\":0}");
            return;
        }
        sql_st = 201;
        format(sql_out, "{\"ok\":true,\"id\":", id, "}");
    } else {
        sqlite::stmt_reset(st);
        let _ = run_simple_stmt(db, STMT_ROLLBACK);
        if rc != -19 {
            // Non-constraint SQLite error (e.g. BUSY/IOERR): do not mutate shadow store.
            r.bytes(500, "application/json", "{\"ok\":false,\"id\":0}");
            return;
        }
        sql_out.append("{\"ok\":false,\"id\":0}");
    }
    var gf_out: u8[>..] = [];
    let gf_st = conduit_gfork::exec_create_article_mem(slug[..], "Benchmark Article", "bench", "WAL group-commit write", 1, gf_out);
    if sql_st != gf_st || sql_out[..] != gf_out[..] {
        let err = shadow_mismatch_msg("POST /api/articles", sql_st, gf_st, sql_out[..], gf_out[..]);
        r.bytes(500, "application/json", err[..]);
        return;
    }
    r.bytes(sql_st, "application/json", sql_out[..]);
}

fn handle_ssr_gfork(r: linear web_rt::Ctx&) {
    if !ensure_gfork(r) {
        r.bytes(500, "text/plain", "gfork_records load error");
        return;
    }
    r.html(200) { w => conduit_gfork::render_ssr_articles(w); };
}

fn handle_ssr_shadow(r: linear web_rt::Ctx&) {
    if !ensure_gfork(r) {
        r.bytes(500, "text/plain", "gfork_records shadow load error");
        return;
    }
    let db = r.db_read();
    if !ensure_stmts(db) {
        r.bytes(500, "text/plain", "database error");
        return;
    }
    var sql_w: u8[>..] = [];
    sql_w.append("<!doctype html><html><head><meta charset=\"utf-8\"><title>Goose Fourneau Conduit</title></head><body><section id=\"articles\"><h1>Goose Fourneau Conduit</h1><ul>");
    let st = sqlite::get_stmt(db, STMT_SSR_LIST);
    var tmp: u8[>..] = [];
    while sqlite::step(st) == 1 {
        let id = sqlite::col_i64(st, 0);
        format(sql_w, "<li data-id=\"", id, "\"><a href=\"/articles/");
        tmp.clear(); sqlite::col_text(st, 1, tmp); html::escape(sql_w, tmp[..]);
        sql_w.append("\">");
        tmp.clear(); sqlite::col_text(st, 2, tmp); html::escape(sql_w, tmp[..]);
        sql_w.append("</a><p>");
        tmp.clear(); sqlite::col_text(st, 3, tmp); html::escape(sql_w, tmp[..]);
        sql_w.append("</p></li>");
    }
    sqlite::stmt_reset(st);
    sql_w.append("</ul></section></body></html>");

    var gf_w: u8[>..] = [];
    conduit_gfork::render_ssr_articles(gf_w);
    if sql_w[..] != gf_w[..] {
        let err = shadow_mismatch_msg("GET /articles", 200, 200, sql_w[..], gf_w[..]);
        r.bytes(500, "application/json", err[..]);
        return;
    }
    r.bytes(200, "text/html; charset=utf-8", sql_w[..]);
}
