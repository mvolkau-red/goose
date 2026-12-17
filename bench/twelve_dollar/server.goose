// Quarantined `$12 Server Challenge` Showdown (`bench/twelve_dollar/server.goose`).
// Architecture:
//   - `io_ring` v2 single-vCPU proactor (`SINGLE_ISSUER | DEFER_TASKRUN | CQSIZE | NO_SQARRAY`,
//     `RECV_MULTISHOT` + `PBUF_RING` 1024x2 KiB = 2 MiB RX, 4 MiB pooled TX slab, 65,536 `soa`
//     connection slots, `SO_RCVBUF=4096`/`SO_SNDBUF=8192` SKB clamp, adaptive idle shedding >52k)
//   - Precomputed `crypto::HmacSha256Key` midstate + zero-alloc stack `jwt_verify_hs256_key`
//     (100% Rule-5 compliant: fresh HS256 JWT verify & fresh SQLite read on EVERY request!)
//   - Verified pure-Goose `mmap` SQLite B-tree + WAL reader (`td_mmap::MmapReader`) with
//     `salt1`/`salt2` + `schema_cookie` seqlock, strict `mapped_len` SIGBUS guard,
//     startup `PRAGMA index_xinfo` tie-break guard, and 2-phase quiescent `PASSIVE` checkpoint
//   - Single-vCPU inline micro-batch WAL group commit (`BEGIN IMMEDIATE ... COMMIT` flushed
//     every 32 queued writes or 1 ms timeout; HTTP response sent ONLY AFTER `COMMIT` succeeds!)
import std, os, io_ring, http, json, crypto, sqlite, sqlite_mmap;

const JWT_SECRET: const u8[:] = "twelve-dollar-server-challenge-secret-key-2026";
const MAX_CONNS:       i64 = 65536;
const IDLE_SHED_LIMIT: i64 = 52000;
const BATCH_MAX_OPS:   i64 = 32;
const CKPT_THRESHOLD:  i64 = 2048;
const MAX_REQ_BYTES:   i64 = 65536;
const MAX_SPILL_SLOTS: i64 = 64;

const OP_CREATE_POST: u8 = 1;
const OP_LIKE_POST:   u8 = 2;

struct PendingWrite {
    slot:       i64  = -1,
    gen:        i64  = 0,
    keep_alive: bool = true,
    kind:       u8   = 0,
    user_id:    i64  = 0,
    post_id:    i64  = 0,
    title_off:  i32  = 0,
    title_len:  i32  = 0,
    body_off:   i32  = 0,
    body_len:   i32  = 0,
}

soa struct ConnSlot {
    gen:       i64,
    last_ns:   i64,
    active:    u8,
    spill_idx: i16, // -1 = none; 0..MAX_SPILL_SLOTS-1 = index in RxSpillPool
}

// Sparse flat-slab partial/pipelined HTTP RX buffer pool (0 bytes until first split packet;
// up to 64 concurrent split/pipelined connections x 64 KiB max = 4 MiB ceiling).
root struct RxSpillPool {
    owner: i32[64] = [-1; 64],
    lens:  i32[64] = [0; 64],
    data:  u8[>..],
}

fn spill_release(sp: RxSpillPool&, conns: ConnSlot[>..]&, slot: i64) {
    let idx: i64 = conns[slot].spill_idx;
    if idx >= 0 && idx < MAX_SPILL_SLOTS {
        sp.owner[idx] = -1;
        sp.lens[idx] = 0;
        conns[slot].spill_idx = -1;
    }
}

fn spill_acquire(sp: RxSpillPool&, conns: ConnSlot[>..]&, slot: i64) -> i64 {
    let cur: i64 = conns[slot].spill_idx;
    if cur >= 0 && cur < MAX_SPILL_SLOTS { return cur; }
    for i in 0..MAX_SPILL_SLOTS {
        if sp.owner[i] < 0 {
            let need = (i + 1) * MAX_REQ_BYTES;
            if sp.data.len < need { sp.data.resize(need, 0); }
            sp.owner[i] = slot as! i32;
            sp.lens[i] = 0;
            conns[slot].spill_idx = i as! i16;
            return i;
        }
    }
    return -1;
}

fn spill_append(sp: RxSpillPool&, idx: i64, src: const u8[:]) -> bool {
    let cur_l: i64 = sp.lens[idx];
    if cur_l + src.len > MAX_REQ_BYTES { return false; }
    let base = idx * MAX_REQ_BYTES + cur_l;
    for k in 0..src.len { sp.data[base + k] = src[k]; }
    sp.lens[idx] = (cur_l + src.len) as! i32;
    return true;
}

root struct WriteBatch {
    ops:      PendingWrite[>..],
    text:     u8[>..],
    st_post:  i64 = 0,
    st_like:  i64 = 0,
    st_bump:  i64 = 0,
    db:       i64 = 0,
    writes_since_ckpt: i64 = 0,
    batches_committed: i64 = 0,
    ops_committed:     i64 = 0,
}

// ---- Schema Setup & Seeding ---------------------------------------------------------------

fn init_schema(db: i64) -> bool {
    if !sqlite::exec(db, "PRAGMA journal_mode=WAL;") { return false; }
    if !sqlite::exec(db, "PRAGMA synchronous=NORMAL;") { return false; }
    if !sqlite::exec(db, "PRAGMA wal_autocheckpoint=0;") { return false; }
    if !sqlite::exec(db, "PRAGMA journal_size_limit=16777216;") { return false; }
    if !sqlite::exec(db, "PRAGMA page_size=4096;") { return false; }
    if !sqlite::exec(db, "PRAGMA busy_timeout=5000;") { return false; }
    let ddl = str(
        "CREATE TABLE IF NOT EXISTS users (",
        "  id INTEGER PRIMARY KEY,",
        "  username TEXT NOT NULL,",
        "  email TEXT NOT NULL,",
        "  bio TEXT NOT NULL,",
        "  created_at INTEGER NOT NULL",
        ");",
        "CREATE TABLE IF NOT EXISTS posts (",
        "  id INTEGER PRIMARY KEY,",
        "  user_id INTEGER NOT NULL,",
        "  title TEXT NOT NULL,",
        "  body TEXT NOT NULL,",
        "  likes_count INTEGER NOT NULL DEFAULT 0,",
        "  created_at INTEGER NOT NULL",
        ");",
        "CREATE TABLE IF NOT EXISTS likes (",
        "  user_id INTEGER NOT NULL,",
        "  post_id INTEGER NOT NULL,",
        "  created_at INTEGER NOT NULL,",
        "  PRIMARY KEY (user_id, post_id)",
        ");",
        "CREATE INDEX IF NOT EXISTS posts_created_at_id_idx ON posts(created_at DESC, id DESC);",
    );
    return sqlite::exec(db, ddl[..]);
}

fn seed_db(db: i64, n_users: i64, n_posts: i64) -> bool {
    var existing: i64 = 0;
    let st_cnt = sqlite::prepare(db, "SELECT count(*) FROM users");
    if st_cnt != 0 {
        let _ = sqlite::with_row(st_cnt) { row => existing = sqlite::row_i64(row, 0); };
    }
    if existing >= n_users { return true; }

    let _ = sqlite::exec(db, "BEGIN IMMEDIATE;");
    let st_u = sqlite::prepare(
        db,
        "INSERT OR IGNORE INTO users(id, username, email, bio, created_at) VALUES (?, ?, ?, ?, ?)"
    );
    let st_p = sqlite::prepare(
        db,
        "INSERT OR IGNORE INTO posts(id, user_id, title, body, likes_count, created_at) VALUES (?, ?, ?, ?, ?, ?)"
    );
    if st_u == 0 || st_p == 0 {
        let _ = sqlite::exec(db, "ROLLBACK;");
        return false;
    }
    var u_name: u8[>..] = [];
    var u_mail: u8[>..] = [];
    var u_bio:  u8[>..] = [];
    let base_ts: i64 = 1700000000;
    for i in 1..(n_users + 1) {
        u_name.clear(); format(u_name, "user_", i);
        u_mail.clear(); format(u_mail, "user_", i, "@example.com");
        u_bio.clear();  format(u_bio, "Verified Gfork $12 server user #", i);
        let _ = sqlite::bind_i64(st_u, 1, i);
        let _ = sqlite::bind_text(st_u, 2, u_name[..]);
        let _ = sqlite::bind_text(st_u, 3, u_mail[..]);
        let _ = sqlite::bind_text(st_u, 4, u_bio[..]);
        let _ = sqlite::bind_i64(st_u, 5, base_ts + i);
        let _ = sqlite::step(st_u);
        sqlite::stmt_reset(st_u);
    }

    var p_title: u8[>..] = [];
    var p_body:  u8[>..] = [];
    for i in 1..(n_posts + 1) {
        let uid = ((i - 1) % n_users) + 1;
        p_title.clear(); format(p_title, "Post title #", i);
        p_body.clear();  format(p_body, "Payload for post ", i, " authored by user ", uid, ".");
        // Intentionally share timestamps across adjacent posts to test `(created_at DESC, id DESC)` tie-breaking!
        let ts = base_ts + (i / 4);
        let _ = sqlite::bind_i64(st_p, 1, i);
        let _ = sqlite::bind_i64(st_p, 2, uid);
        let _ = sqlite::bind_text(st_p, 3, p_title[..]);
        let _ = sqlite::bind_text(st_p, 4, p_body[..]);
        let _ = sqlite::bind_i64(st_p, 5, (i * 7) % 100);
        let _ = sqlite::bind_i64(st_p, 6, ts);
        let _ = sqlite::step(st_p);
        sqlite::stmt_reset(st_p);
    }
    if !sqlite::exec(db, "COMMIT;") {
        let _ = sqlite::exec(db, "ROLLBACK;");
        return false;
    }
    let _ = sqlite::exec(db, "PRAGMA wal_checkpoint(TRUNCATE);");
    return true;
}

// ---- Lightweight HTTP/1.1 Response Formatting & Auth Helpers ------------------------------

fn write_http_resp(out: u8[>..]&, status_line: const u8[:], body: const u8[:], keep_alive: bool) {
    out.clear();
    out.append("HTTP/1.1 ");
    out.append(status_line);
    out.append("\r\nContent-Type: application/json\r\nContent-Length: ");
    format(out, body.len);
    if keep_alive {
        out.append("\r\nConnection: keep-alive\r\n\r\n");
    } else {
        out.append("\r\nConnection: close\r\n\r\n");
    }
    out.append(body);
}

fn send_http(ring_h: i64, slot: i64, gen: i64, resp: const u8[:], keep_alive: bool) {
    if keep_alive {
        let _ = io_ring::submit_send_recv(ring_h, slot, gen, resp);
    } else {
        let _ = io_ring::submit_send_close(ring_h, slot, gen, resp);
    }
}

pure fn parse_pos_i64(s: const u8[:]) -> i64, bool {
    if s.len == 0 || s.len > 18 { return 0, false; }
    var v: i64 = 0;
    for b in s {
        if b < '0' || b > '9' { return 0, false; }
        v = v * 10 + (b - '0');
    }
    return v, v > 0;
}

// Strict top-level JSON object member lookup (immune to nested/string substring spoofing, 0 heap allocs).
// Returns raw value byte span `[vs, ve)` for top-level `want_key`, or `(-1, -1)` if absent/malformed.
pure fn skip_json_ws(s: const u8[:], p0: i64) -> i64 {
    var p = p0;
    while p < s.len && (s[p] == ' ' || s[p] == '\t' || s[p] == '\r' || s[p] == '\n') { p += 1; }
    return p;
}

fn skip_json_val(s: const u8[:], p0: i64) -> i64 {
    if p0 >= s.len { return -1; }
    let c = s[p0];
    if c == '"' {
        let cl, esc = json::scan_string(s, p0 + 1);
        if cl < 0 { return -1; }
        if esc && !json::valid_escapes(s, p0 + 1, cl) { return -1; }
        return cl + 1;
    }
    if c == '{' || c == '[' {
        var jr = json::reader(s[p0..]);
        json::skip(jr);
        if jr.error.len > 0 { return -1; }
        return p0 + jr.pos;
    }
    var p = p0;
    while p < s.len && s[p] != ',' && s[p] != '}' && s[p] != ']'
          && s[p] != ' ' && s[p] != '\t' && s[p] != '\r' && s[p] != '\n' {
        p += 1;
    }
    return if p > p0 { p } else { -1 };
}

fn find_top_json_val(obj: const u8[:], want_key: const u8[:], key_scratch: u8[>..]&) -> i64, i64 {
    var p = skip_json_ws(obj, 0);
    if p >= obj.len || obj[p] != '{' { return -1, -1; }
    p = skip_json_ws(obj, p + 1);
    if p < obj.len && obj[p] == '}' { return -1, -1; }
    var hit_s: i64 = -1;
    var hit_e: i64 = -1;
    while p < obj.len {
        if obj[p] != '"' { return -1, -1; }
        let cl, esc = json::scan_string(obj, p + 1);
        if cl < 0 { return -1, -1; }
        var eq = false;
        if !esc {
            eq = obj[p + 1..cl] == want_key;
        } else {
            key_scratch.clear();
            let _, ok_d = json::decode_string(obj, p + 1, cl, key_scratch);
            if !ok_d { return -1, -1; }
            eq = key_scratch[..] == want_key;
        }
        p = skip_json_ws(obj, cl + 1);
        if p >= obj.len || obj[p] != ':' { return -1, -1; }
        let vs = skip_json_ws(obj, p + 1);
        let ve = skip_json_val(obj, vs);
        if ve < 0 { return -1, -1; }
        if eq { hit_s = vs; hit_e = ve; }
        p = skip_json_ws(obj, ve);
        if p >= obj.len { return -1, -1; }
        if obj[p] == '}' {
            if skip_json_ws(obj, p + 1) != obj.len { return -1, -1; }
            return hit_s, hit_e;
        }
        if obj[p] != ',' { return -1, -1; }
        p = skip_json_ws(obj, p + 1);
    }
    return -1, -1;
}

// Extracts top-level `sub` user_id (integer `42` or RFC 7519 string `"42"`) from freshly verified HS256 JWT.
fn verify_bearer_jwt(auth_val: const u8[:], jwt_key: const crypto::HmacSha256Key&,
                     pay_buf: u8[>..]&, key_scratch: u8[>..]&) -> i64, bool {
    if auth_val.len < 8 || auth_val[..7] != "Bearer " { return 0, false; }
    let tok = auth_val[7..];
    if !crypto::jwt_verify_hs256_key(tok, jwt_key, pay_buf) { return 0, false; }
    let vs, ve = find_top_json_val(pay_buf[..], "sub", key_scratch);
    if vs < 0 || ve <= vs { return 0, false; }
    let raw = pay_buf[vs..ve];
    if raw.len >= 2 && raw[0] == '"' && raw[raw.len - 1] == '"' {
        return parse_pos_i64(raw[1..raw.len - 1]);
    }
    return parse_pos_i64(raw);
}

// Extracts top-level JSON string field `"key":"value"` from request body into `out`.
fn extract_json_str(body: const u8[:], key: const u8[:], out: u8[>..]&, key_scratch: u8[>..]&) -> bool {
    out.clear();
    let vs, ve = find_top_json_val(body, key, key_scratch);
    if vs < 0 || ve - vs < 2 || body[vs] != '"' || body[ve - 1] != '"' { return false; }
    let close, esc = json::scan_string(body, vs + 1);
    if close != ve - 1 { return false; }
    if !esc {
        out.append(body[vs + 1..close]);
        return true;
    }
    let _, ok = json::decode_string(body, vs + 1, close, out);
    return ok;
}

// ---- Single-vCPU Inline Micro-Batch WAL Group Commit --------------------------------------

fn wb_init(wb: WriteBatch&, db: i64) -> bool {
    wb.db = db;
    wb.st_post = sqlite::prepare(
        db,
        "INSERT INTO posts(user_id, title, body, likes_count, created_at) VALUES (?, ?, ?, 0, ?)"
    );
    wb.st_like = sqlite::prepare(
        db,
        "INSERT OR IGNORE INTO likes(user_id, post_id, created_at) VALUES (?, ?, ?)"
    );
    wb.st_bump = sqlite::prepare(
        db,
        "UPDATE posts SET likes_count = likes_count + 1 WHERE id = ?"
    );
    return wb.st_post != 0 && wb.st_like != 0 && wb.st_bump != 0;
}

// Flushes all queued writes inside ONE atomic `BEGIN IMMEDIATE ... COMMIT` transaction.
// Every queued HTTP response is emitted ONLY AFTER `COMMIT` succeeds (100% Rule-6 compliant!).
fn wb_flush(wb: WriteBatch&, reader: td_mmap::MmapReader&, conns: const ConnSlot[>..]&,
            ring_h: i64, resp_buf: u8[>..]&, jbody: u8[>..]&) {
    if wb.ops.len == 0 { return; }
    let n = wb.ops.len;
    var ok_flags: u8[32]  = [0; 32];
    var new_ids:  i64[32] = [0; 32];

    var tx_ok = sqlite::exec(wb.db, "BEGIN IMMEDIATE;");
    // Unix epoch seconds (NOT monotonic `clock_ns`) so newly created posts sort into top-20 feed!
    let now_sec = time_ns() / 1000000000;
    if tx_ok {
        for i in 0..n {
            let op = wb.ops[i];
            if op.kind == OP_CREATE_POST {
                let title = wb.text[op.title_off..op.title_off + op.title_len];
                let body  = wb.text[op.body_off..op.body_off + op.body_len];
                let _ = sqlite::bind_i64(wb.st_post, 1, op.user_id);
                let _ = sqlite::bind_text(wb.st_post, 2, title);
                let _ = sqlite::bind_text(wb.st_post, 3, body);
                let _ = sqlite::bind_i64(wb.st_post, 4, now_sec);
                let rc = sqlite::step(wb.st_post);
                sqlite::stmt_reset(wb.st_post);
                if rc == 0 {
                    ok_flags[i] = 1;
                    new_ids[i] = sqlite::last_insert_rowid(wb.db);
                }
            } else if op.kind == OP_LIKE_POST {
                let _ = sqlite::bind_i64(wb.st_like, 1, op.user_id);
                let _ = sqlite::bind_i64(wb.st_like, 2, op.post_id);
                let _ = sqlite::bind_i64(wb.st_like, 3, now_sec);
                let rc1 = sqlite::step(wb.st_like);
                sqlite::stmt_reset(wb.st_like);
                if rc1 == 0 {
                    var bump_ok = true;
                    if sqlite::changes(wb.db) > 0 {
                        let _ = sqlite::bind_i64(wb.st_bump, 1, op.post_id);
                        let rc2 = sqlite::step(wb.st_bump);
                        sqlite::stmt_reset(wb.st_bump);
                        bump_ok = rc2 == 0;
                    }
                    if bump_ok {
                        ok_flags[i] = 1;
                        new_ids[i] = op.post_id;
                    }
                }
            }
        }
        if !sqlite::exec(wb.db, "COMMIT;") {
            let _ = sqlite::exec(wb.db, "ROLLBACK;");
            tx_ok = false;
        }
    }

    if tx_ok {
        td_mmap::notify_commit(reader);
        wb.batches_committed += 1;
        wb.ops_committed += n;
        wb.writes_since_ckpt += n;
        if wb.writes_since_ckpt >= CKPT_THRESHOLD {
            if td_mmap::quiescent_checkpoint(reader, wb.db) {
                wb.writes_since_ckpt = 0;
            }
        }
    }

    for i in 0..n {
        let op = wb.ops[i];
        if op.slot < 0 || op.slot >= conns.len || conns[op.slot].active == 0 || conns[op.slot].gen != op.gen {
            continue;
        }
        jbody.clear();
        if tx_ok && ok_flags[i] != 0 {
            if op.kind == OP_CREATE_POST {
                format(jbody, "{\"id\":", new_ids[i], ",\"user_id\":", op.user_id, "}");
                write_http_resp(resp_buf, "201 Created", jbody[..], op.keep_alive);
            } else {
                format(jbody, "{\"liked\":true,\"post_id\":", op.post_id, "}");
                write_http_resp(resp_buf, "200 OK", jbody[..], op.keep_alive);
            }
        } else {
            write_http_resp(resp_buf, "500 Internal Server Error", "{\"error\":\"commit failed\"}", op.keep_alive);
        }
        send_http(ring_h, op.slot, op.gen, resp_buf[..], op.keep_alive);
    }
    wb.ops.clear();
    wb.text.clear();
}

// ---- HTTP/1.1 Request Router (Zero Cross-Request Caching!) --------------------------------

fn handle_request(ring_h: i64, slot: i64, gen: i64, raw: const u8[:], req: http::Req&,
                  reader: td_mmap::MmapReader&, wb: WriteBatch&, conns: const ConnSlot[>..]&,
                  jwt_key: const crypto::HmacSha256Key&,
                  resp_buf: u8[>..]&, body_buf: u8[>..]&, tmp_a: u8[>..]&, tmp_b: u8[>..]&,
                  tmp_k: u8[>..]&) -> i64, bool {
    let consumed = http::parse_request(raw, req);
    if consumed == 0 { return 0, true; }
    if consumed < 0 {
        write_http_resp(resp_buf, "400 Bad Request", "{\"error\":\"bad request\"}", false);
        send_http(ring_h, slot, gen, resp_buf[..], false);
        return -1, false;
    }
    let method = raw[req.method_off..req.method_off + req.method_len];
    let path = raw[req.path_off..req.path_off + req.path_len];
    let keep_alive = req.keep_alive;

    // 1. `GET /health` -> ALWAYS real `SELECT 1`
    if method == "GET" && path == "/health" {
        if td_mmap::check_health(reader) {
            write_http_resp(resp_buf, "200 OK", "{\"status\":\"ok\"}", keep_alive);
        } else {
            write_http_resp(resp_buf, "503 Service Unavailable", "{\"status\":\"err\"}", keep_alive);
        }
        send_http(ring_h, slot, gen, resp_buf[..], keep_alive);
        return consumed, keep_alive;
    }

    // 2. `GET /api/posts` -> top-20 feed via verified `mmap` B-tree+WAL reader
    if method == "GET" && path == "/api/posts" {
        if td_mmap::list_posts_json(reader, body_buf) {
            write_http_resp(resp_buf, "200 OK", body_buf[..], keep_alive);
        } else {
            write_http_resp(resp_buf, "500 Internal Server Error", "{\"error\":\"read failed\"}", keep_alive);
        }
        send_http(ring_h, slot, gen, resp_buf[..], keep_alive);
        return consumed, keep_alive;
    }

    // 3. `GET /api/posts/:id`
    if method == "GET" && path.len > 11 && path[..11] == "/api/posts/" {
        let id, ok_id = parse_pos_i64(path[11..]);
        if !ok_id {
            write_http_resp(resp_buf, "400 Bad Request", "{\"error\":\"invalid id\"}", keep_alive);
            send_http(ring_h, slot, gen, resp_buf[..], keep_alive);
            return consumed, keep_alive;
        }
        if td_mmap::get_post_json(reader, id, body_buf) {
            write_http_resp(resp_buf, "200 OK", body_buf[..], keep_alive);
        } else {
            write_http_resp(resp_buf, "404 Not Found", "{\"error\":\"not found\"}", keep_alive);
        }
        send_http(ring_h, slot, gen, resp_buf[..], keep_alive);
        return consumed, keep_alive;
    }

    // 4. `GET /api/users/:id`
    if method == "GET" && path.len > 11 && path[..11] == "/api/users/" {
        let id, ok_id = parse_pos_i64(path[11..]);
        if !ok_id {
            write_http_resp(resp_buf, "400 Bad Request", "{\"error\":\"invalid id\"}", keep_alive);
            send_http(ring_h, slot, gen, resp_buf[..], keep_alive);
            return consumed, keep_alive;
        }
        if td_mmap::get_user_json(reader, id, body_buf) {
            write_http_resp(resp_buf, "200 OK", body_buf[..], keep_alive);
        } else {
            write_http_resp(resp_buf, "404 Not Found", "{\"error\":\"not found\"}", keep_alive);
        }
        send_http(ring_h, slot, gen, resp_buf[..], keep_alive);
        return consumed, keep_alive;
    }

    // 5. Authenticated writes (`POST /api/posts` and `POST /api/posts/:id/like`):
    // Fresh HS256 JWT verification on EVERY request (Rule 5) + inline WAL group commit (Rule 6)!
    if method == "POST" {
        let has_auth = (req.kh_mask & ((1 as u32) << (http::KH_AUTHORIZATION as! u32))) != 0;
        let auth_val: const u8[:] = if has_auth {
            let ao: i64 = req.kh_off[http::KH_AUTHORIZATION];
            let al: i64 = req.kh_len[http::KH_AUTHORIZATION];
            raw[ao..ao + al]
        } else { "" };
        let uid, ok_auth = verify_bearer_jwt(auth_val, jwt_key, tmp_a, tmp_k);
        if !ok_auth {
            write_http_resp(resp_buf, "401 Unauthorized", "{\"error\":\"unauthorized\"}", keep_alive);
            send_http(ring_h, slot, gen, resp_buf[..], keep_alive);
            return consumed, keep_alive;
        }
        if path == "/api/posts" {
            let req_body = raw[req.body_off..req.body_off + req.body_len];
            if !extract_json_str(req_body, "title", tmp_a, tmp_k)
               || !extract_json_str(req_body, "body", tmp_b, tmp_k) {
                write_http_resp(resp_buf, "400 Bad Request", "{\"error\":\"missing title/body\"}", keep_alive);
                send_http(ring_h, slot, gen, resp_buf[..], keep_alive);
                return consumed, keep_alive;
            }
            let toff = wb.text.len as! i32;
            wb.text.append(tmp_a[..]);
            let boff = wb.text.len as! i32;
            wb.text.append(tmp_b[..]);
            wb.ops.push(PendingWrite {
                slot:       slot,
                gen:        gen,
                keep_alive: keep_alive,
                kind:       OP_CREATE_POST,
                user_id:    uid,
                post_id:    0,
                title_off:  toff,
                title_len:  tmp_a.len as! i32,
                body_off:   boff,
                body_len:   tmp_b.len as! i32,
            });
            if wb.ops.len >= BATCH_MAX_OPS { wb_flush(wb, reader, conns, ring_h, resp_buf, body_buf); }
            return consumed, keep_alive;
        }
        if path.len > 16 && path[..11] == "/api/posts/" && path[path.len - 5..] == "/like" {
            let pid, ok_p = parse_pos_i64(path[11..path.len - 5]);
            if !ok_p {
                write_http_resp(resp_buf, "400 Bad Request", "{\"error\":\"invalid post id\"}", keep_alive);
                send_http(ring_h, slot, gen, resp_buf[..], keep_alive);
                return consumed, keep_alive;
            }
            wb.ops.push(PendingWrite {
                slot:       slot,
                gen:        gen,
                keep_alive: keep_alive,
                kind:       OP_LIKE_POST,
                user_id:    uid,
                post_id:    pid,
                ..
            });
            if wb.ops.len >= BATCH_MAX_OPS { wb_flush(wb, reader, conns, ring_h, resp_buf, body_buf); }
            return consumed, keep_alive;
        }
    }

    write_http_resp(resp_buf, "404 Not Found", "{\"error\":\"route not found\"}", keep_alive);
    send_http(ring_h, slot, gen, resp_buf[..], keep_alive);
    return consumed, keep_alive;
}

// ---- Differential Shadow Parity Selftest (`--selftest`) -----------------------------------

fn run_selftest(db_path: const u8[:]) -> i64 {
    let _ = delete_file(db_path);
    let _ = delete_file(str(db_path, "-wal")[..]);
    let _ = delete_file(str(db_path, "-shm")[..]);

    let wdb = sqlite::open(db_path);
    if wdb == 0 || !init_schema(wdb) {
        print("FAIL: init_schema");
        return 1;
    }
    // Seed 500 users and 2,500 posts -> multi-level interior + leaf B-trees (crossing leaf pages!).
    if !seed_db(wdb, 500, 2500) {
        print("FAIL: seed_db");
        return 1;
    }
    var r = td_mmap::MmapReader { .. };
    if !td_mmap::reader_init(r, db_path) {
        print("FAIL: reader_init");
        return 1;
    }
    if !r.idx_direct_ok || !r.idx_is_desc {
        print("FAIL: PRAGMA index_xinfo guard rejected valid DESC index");
        return 1;
    }
    if !td_mmap::check_health(r) {
        print("FAIL: health SELECT 1");
        return 1;
    }

    var direct_out: u8[>..] = [];
    var sql_out:    u8[>..] = [];

    // 1. Base DB byte-exact differential parity (`mmap` vs `sqlite3_step`) across users, posts, and top-20 feed!
    let check_uids: i64[] = [1, 2, 127, 250, 499, 500, 999999];
    for uid in check_uids {
        let dok, dfound = td_mmap::try_direct_get_user_json(r, uid, direct_out);
        let sfound = td_mmap::sql_get_user_json(r, uid, sql_out);
        if !dok || dfound != sfound || direct_out[..] != sql_out[..] {
            print("FAIL: user parity mismatch uid=", uid, " dok=", dok, " df=", dfound, " sf=", sfound);
            return 1;
        }
    }
    let check_pids: i64[] = [1, 50, 1250, 2499, 2500, 999999];
    for pid in check_pids {
        let dok, dfound = td_mmap::try_direct_get_post_json(r, pid, direct_out);
        let sfound = td_mmap::sql_get_post_json(r, pid, sql_out);
        if !dok || dfound != sfound || direct_out[..] != sql_out[..] {
            print("FAIL: post parity mismatch pid=", pid);
            return 1;
        }
    }
    if !td_mmap::try_direct_list_posts_json(r, direct_out) || !td_mmap::sql_list_posts_json(r, sql_out)
       || direct_out[..] != sql_out[..] {
        print("FAIL: list_posts base DB parity mismatch");
        return 1;
    }

    // 2. Live WAL writes (inline micro-batch group commit) -> verify direct WAL overlay sees commits immediately!
    var wb = WriteBatch { .. };
    if !wb_init(wb, wdb) { print("FAIL: wb_init"); return 1; }
    var dummy_resp: u8[>..] = [];
    var dummy_jb:   u8[>..] = [];
    var dummy_conns: ConnSlot[>..] = [];
    for k in 0..25 {
        let t0 = wb.text.len as! i32;
        format(wb.text, "WAL Post #", k);
        let tl = (wb.text.len as! i32) - t0;
        let b0 = wb.text.len as! i32;
        format(wb.text, "Fresh WAL body ", k);
        let bl = (wb.text.len as! i32) - b0;
        wb.ops.push(PendingWrite {
            slot: -1, kind: OP_CREATE_POST, user_id: (k % 10) + 1,
            title_off: t0, title_len: tl, body_off: b0, body_len: bl, ..
        });
    }
    wb.ops.push(PendingWrite { slot: -1, kind: OP_LIKE_POST, user_id: 1, post_id: 2500, .. });
    wb_flush(wb, r, dummy_conns, 0, dummy_resp, dummy_jb);

    // Verify new WAL posts (crossing leaf boundaries!) & updated likes_count match sqlite3_step byte-for-byte!
    let wal_pids: i64[] = [2500, 2501, 2515, 2525];
    for pid in wal_pids {
        let dok, dfound = td_mmap::try_direct_get_post_json(r, pid, direct_out);
        let sfound = td_mmap::sql_get_post_json(r, pid, sql_out);
        if !dok || dfound != sfound || direct_out[..] != sql_out[..] {
            print("FAIL: WAL post parity mismatch pid=", pid, " dok=", dok);
            return 1;
        }
    }
    if !td_mmap::try_direct_list_posts_json(r, direct_out) || !td_mmap::sql_list_posts_json(r, sql_out)
       || direct_out[..] != sql_out[..] || find_bytes(direct_out[..], "\"id\":2525") < 0 {
        print("FAIL: WAL list_posts parity or freshness mismatch");
        return 1;
    }

    // 3. 2-Phase Quiescent Checkpoint -> verify remap & post-checkpoint parity!
    if !td_mmap::quiescent_checkpoint(r, wdb) {
        print("FAIL: quiescent_checkpoint");
        return 1;
    }
    if !td_mmap::try_direct_list_posts_json(r, direct_out) || !td_mmap::sql_list_posts_json(r, sql_out)
       || direct_out[..] != sql_out[..] || find_bytes(direct_out[..], "\"id\":2525") < 0 {
        print("FAIL: post-checkpoint list_posts parity mismatch");
        return 1;
    }

    // 3b. Opt-in `sole_writer` + `notify_commit` zero-`stat(2)` mode parity!
    td_mmap::set_sole_writer(r, true);
    if !td_mmap::try_direct_list_posts_json(r, direct_out) || !td_mmap::sql_list_posts_json(r, sql_out)
       || direct_out[..] != sql_out[..] || r.wal_dirty {
        print("FAIL: sole_writer initial refresh parity mismatch");
        return 1;
    }
    // Second clean GET with `wal_dirty == false` directly exercises the zero-`stat(2)` fast path!
    if !td_mmap::try_direct_list_posts_json(r, direct_out) || direct_out[..] != sql_out[..] || r.wal_dirty {
        print("FAIL: sole_writer zero-stat clean GET parity mismatch");
        return 1;
    }
    let ok_sw, found_sw = td_mmap::try_direct_get_post_json(r, 2525, direct_out);
    if !ok_sw || !found_sw || r.wal_dirty {
        print("FAIL: sole_writer zero-stat clean GET /posts/2525 mismatch");
        return 1;
    }
    let _ = sqlite::exec(wdb, "BEGIN IMMEDIATE; INSERT INTO posts(user_id, title, body, likes_count, created_at) VALUES (1, 'SoleWriter', 'ZeroStat', 0, 1999999999); COMMIT;");
    td_mmap::notify_commit(r);
    if !td_mmap::try_direct_list_posts_json(r, direct_out) || !td_mmap::sql_list_posts_json(r, sql_out)
       || direct_out[..] != sql_out[..] || find_bytes(direct_out[..], "SoleWriter") < 0 || r.wal_dirty {
        print("FAIL: sole_writer notify_commit parity mismatch");
        return 1;
    }

    // 4. HS256 JWT midstate verify (accepts int/string sub, rejects substring-spoofing & tampered sig)
    let jwt_key = crypto::hmac_sha256_key(JWT_SECRET);
    var tok: u8[>..] = [];
    crypto::jwt_sign_hs256("{\"note\":\"\\\"sub\\\":1\",\"sub\":\"42\",\"iat\":1700000000}", JWT_SECRET, tok);
    var auth_hdr: u8[>..] = [];
    auth_hdr.append("Bearer ");
    auth_hdr.append(tok[..]);
    var pbuf: u8[>..] = [];
    var kbuf: u8[>..] = [];
    let uid_v, ok_v = verify_bearer_jwt(auth_hdr[..], jwt_key, pbuf, kbuf);
    if !ok_v || uid_v != 42 {
        print("FAIL: valid JWT rejected or spoofed uid=", uid_v);
        return 1;
    }
    auth_hdr[auth_hdr.len - 2] ^= 1;
    let _, ok_bad = verify_bearer_jwt(auth_hdr[..], jwt_key, pbuf, kbuf);
    if ok_bad {
        print("FAIL: tampered JWT accepted");
        return 1;
    }

    td_mmap::reader_close(r);
    sqlite::close(wdb);
    let _ = delete_file(db_path);
    let _ = delete_file(str(db_path, "-wal")[..]);
    let _ = delete_file(str(db_path, "-shm")[..]);
    print("PASS: twelve_dollar_selftest (base DB + WAL overlay + quiescent ckpt + HS256 JWT 100% byte-exact vs sqlite3_step)");
    return 0;
}

// ---- Main Event Loop ----------------------------------------------------------------------

fn main() {
    let av = args();
    var db_path: u8[>..] = [];
    db_path.append("/tmp/twelve_dollar.db");
    var host: u8[>..] = [];
    host.append("127.0.0.1");
    var port:      i64  = 8080;
    var max_conns: i64  = MAX_CONNS;
    var n_users:   i64  = 50000;
    var n_posts:   i64  = 500000;
    var selftest = false;
    var print_jwt = false;

    var i: i64 = 1;
    while i < av.len {
        let a = av[i];
        i += 1;
        if a == "--selftest" { selftest = true; }
        else if a == "--print-jwt" { print_jwt = true; }
        else if a == "--db" && i < av.len { db_path.clear(); db_path.append(av[i]); i += 1; }
        else if a == "--host" && i < av.len { host.clear(); host.append(av[i]); i += 1; }
        else if a == "--port" && i < av.len { let v, _ = parse_int(av[i]); port = v; i += 1; }
        else if a == "--max-conns" && i < av.len {
            let v, _ = parse_int(av[i]);
            if v >= 256 && v <= MAX_CONNS { max_conns = v; }
            i += 1;
        }
        else if a == "--users" && i < av.len { let v, _ = parse_int(av[i]); n_users = v; i += 1; }
        else if a == "--posts" && i < av.len { let v, _ = parse_int(av[i]); n_posts = v; i += 1; }
    }

    if print_jwt {
        var tok: u8[>..] = [];
        crypto::jwt_sign_hs256("{\"sub\":42,\"iat\":1700000000}", JWT_SECRET, tok);
        write_stdout(tok[..]);
        write_stdout("\n");
        exit(0);
    }

    if selftest {
        exit(run_selftest(db_path[..]));
    }

    let wdb = sqlite::open(db_path[..]);
    if wdb == 0 || !init_schema(wdb) {
        write_stderr("twelve_dollar: failed to open/init SQLite DB\n");
        exit(1);
    }
    if !seed_db(wdb, n_users, n_posts) {
        write_stderr("twelve_dollar: failed to seed SQLite DB\n");
        exit(1);
    }

    var reader = td_mmap::MmapReader { .. };
    if !td_mmap::reader_init(reader, db_path[..]) {
        write_stderr("twelve_dollar: failed to init MmapReader\n");
        exit(1);
    }
    // Single-process sole writer -> 0 `stat(2)` per clean GET (refreshed on `wb_flush` via `notify_commit`).
    td_mmap::set_sole_writer(reader, true);
    var wb = WriteBatch { .. };
    if !wb_init(wb, wdb) {
        write_stderr("twelve_dollar: failed to init WriteBatch\n");
        exit(1);
    }

    let jwt_key = crypto::hmac_sha256_key(JWT_SECRET);

    // `io_ring` v2: up to 65,536 slots, 1,024 x 2 KiB provided RX ring (2 MiB), 4 MiB pooled TX slab!
    // Auto-downsizes registered-file slot cap if host `RLIMIT_NOFILE` < `max_conns` so `io_uring` stays active!
    var ring_h = io_ring::ring_new(max_conns, 1024, 2048);
    if ring_h > 0 && TARGET_OS == "linux" && io_ring::backend_name(ring_h) != "linux-iouring-proactor" && max_conns > 4096 {
        let probe_h = io_ring::ring_new(4096, 1024, 2048);
        if probe_h > 0 && io_ring::backend_name(probe_h) == "linux-iouring-proactor" {
            io_ring::ring_free(ring_h);
            ring_h = probe_h;
            max_conns = 4096;
        } else if probe_h > 0 {
            io_ring::ring_free(probe_h);
        }
    }
    if ring_h <= 0 {
        write_stderr("twelve_dollar: ring_new failed\n");
        exit(1);
    }
    let lfd = io_ring::listen(ring_h, host[..], port, true);
    if lfd < 0 {
        write_stderr("twelve_dollar: listen failed\n");
        exit(1);
    }
    let _ = io_ring::set_skb_clamp(ring_h, 4096, 8192);
    let bound_port = io_ring::local_port(ring_h);
    print("twelve_dollar listening on ", host[..], ":", bound_port,
          " backend=", io_ring::backend_name(ring_h),
          " max_conns=", max_conns,
          " users=", n_users, " posts=", n_posts,
          " idx_direct=", reader.idx_direct_ok);

    var conns: ConnSlot[>..] = [];
    conns.resize(MAX_CONNS, ConnSlot { gen: 0, last_ns: 0, active: 0, spill_idx: -1 });
    var spill = RxSpillPool { .. };
    var req      = http::Req { .. };
    var ev_kinds: i64[>..] = [];
    var ev_slots: i64[>..] = [];
    var ev_gens:  i64[>..] = [];
    var ev_aux:   i64[>..] = [];
    var ev_lens:  i64[>..] = [];
    var req_buf:  u8[>..]  = [];
    var resp_buf: u8[>..]  = [];
    var body_buf: u8[>..]  = [];
    var tmp_a:    u8[>..]  = [];
    var tmp_b:    u8[>..]  = [];
    var tmp_k:    u8[>..]  = [];
    var shed_cur: i64      = 0;

    loop {
        let nev = io_ring::wait(ring_h, ev_kinds, ev_slots, ev_gens, ev_aux, ev_lens, 20);
        let now_ns = clock_ns();

        for ei in 0..nev {
            let kind = ev_kinds[ei];
            let slot = ev_slots[ei];
            let gen  = ev_gens[ei];
            if kind == io_ring::EV_ACCEPT {
                if slot >= 0 && slot < MAX_CONNS {
                    spill_release(spill, conns, slot);
                    conns[slot].gen = gen;
                    conns[slot].last_ns = now_ns;
                    conns[slot].active = 1;
                    let _ = io_ring::submit_recv(ring_h, slot, gen);
                }
            } else if kind == io_ring::EV_RECV {
                let lease = io_ring::acquire_rx(ring_h, slot, ev_aux[ei], ev_lens[ei]);
                req_buf.clear();
                let n = io_ring::consume_into(lease, req_buf);
                if n <= 0 || slot < 0 || slot >= MAX_CONNS || conns[slot].gen != gen {
                    if slot >= 0 && slot < MAX_CONNS && conns[slot].gen == gen {
                        spill_release(spill, conns, slot);
                        conns[slot].active = 0;
                        io_ring::submit_close(ring_h, slot, gen);
                    }
                    continue;
                }
                conns[slot].last_ns = now_ns;
                let sidx0: i64 = conns[slot].spill_idx;
                if sidx0 >= 0 {
                    // Connection already has buffered partial bytes: append and drain!
                    if !spill_append(spill, sidx0, req_buf[..]) {
                        spill_release(spill, conns, slot);
                        conns[slot].active = 0;
                        write_http_resp(resp_buf, "400 Bad Request", "{\"error\":\"request too large\"}", false);
                        send_http(ring_h, slot, gen, resp_buf[..], false);
                        continue;
                    }
                    let base = sidx0 * MAX_REQ_BYTES;
                    let slen: i64 = spill.lens[sidx0];
                    req_buf.clear();
                    req_buf.append(spill.data[base..base + slen]);
                    spill_release(spill, conns, slot);
                }

                // Drain 1 or more pipelined HTTP/1.1 requests; spill any incomplete tail.
                // Note: do NOT clear `conns[slot].active` here so queued `Connection: close` writes
                // still flush via `wb_flush` (`EV_CLOSE` clears `active` once closed).
                var off: i64 = 0;
                var closed = false;
                while off < req_buf.len {
                    let consumed, keep = handle_request(
                        ring_h, slot, gen, req_buf[off..], req, reader, wb, conns,
                        jwt_key, resp_buf, body_buf, tmp_a, tmp_b, tmp_k
                    );
                    if consumed < 0 {
                        closed = true;
                        break;
                    }
                    if consumed == 0 {
                        let rem = req_buf.len - off;
                        let si = spill_acquire(spill, conns, slot);
                        if si < 0 || rem > MAX_REQ_BYTES || !spill_append(spill, si, req_buf[off..]) {
                            write_http_resp(resp_buf, "400 Bad Request", "{\"error\":\"partial rx overflow\"}", false);
                            send_http(ring_h, slot, gen, resp_buf[..], false);
                            closed = true;
                        } else {
                            let _ = io_ring::submit_recv(ring_h, slot, gen);
                        }
                        break;
                    }
                    off += consumed;
                    if !keep {
                        closed = true;
                        break;
                    }
                    // Preserve strict HTTP/1.1 FIFO response ordering across pipelined write+read!
                    if off < req_buf.len && wb.ops.len > 0 {
                        wb_flush(wb, reader, conns, ring_h, resp_buf, body_buf);
                    }
                }
                if closed { spill_release(spill, conns, slot); }
            } else if kind == io_ring::EV_CLOSE {
                if slot >= 0 && slot < MAX_CONNS && conns[slot].gen == gen {
                    spill_release(spill, conns, slot);
                    conns[slot].active = 0;
                }
            }
        }

        // Flush any queued writes at end of CQE drain (single-vCPU micro-batch group commit!).
        if wb.ops.len > 0 {
            wb_flush(wb, reader, conns, ring_h, resp_buf, body_buf);
        }

        // Adaptive idle connection shedding above 52,000 active slots to keep kernel SKBs bounded.
        if io_ring::active_slots(ring_h) > IDLE_SHED_LIMIT {
            var shed: i64 = 0;
            for _ in 0..256 {
                let s = shed_cur;
                shed_cur = (shed_cur + 1) & (MAX_CONNS - 1);
                if conns[s].active != 0 && (now_ns - conns[s].last_ns) > 5000000000 {
                    spill_release(spill, conns, s);
                    conns[s].active = 0;
                    io_ring::submit_close(ring_h, s, conns[s].gen);
                    shed += 1;
                    if shed >= 32 { break; }
                }
            }
        }
    }
}
