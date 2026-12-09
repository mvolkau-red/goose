// Vendored SQLite3 package with prepared statement cache, WAL multi-reader support,
// and a dedicated group-commit writer `thread_fn` actor over `mput`/`mget`
// (verified by `docs/design/sqlite_wal_actor.tla`).
import std;

namespace sqlite;

extern fn sql_native::open(path: const u8[:], readonly: i64) -> i64 = "goose_sql_open";
extern fn sql_native::close(db: i64) = "goose_sql_close";
extern fn sql_native::exec(db: i64, sql: const u8[:]) -> i64 = "goose_sql_exec";
extern fn sql_native::prepare(db: i64, sql: const u8[:]) -> i64 = "goose_sql_prepare";
extern fn sql_native::bind_i64(st: i64, idx: i64, v: i64) -> i64 = "goose_sql_bind_i64";
extern fn sql_native::bind_f64(st: i64, idx: i64, v: f64) -> i64 = "goose_sql_bind_f64";
extern fn sql_native::bind_text(st: i64, idx: i64, v: const u8[:]) -> i64 = "goose_sql_bind_text";
extern fn sql_native::step(st: i64) -> i64 = "goose_sql_step";
extern fn sql_native::col_i64(st: i64, col: i64) -> i64 = "goose_sql_col_i64";
extern fn sql_native::col_f64(st: i64, col: i64) -> f64 = "goose_sql_col_f64";
extern fn sql_native::col_text(st: i64, col: i64, out: u8[>..]&) = "goose_sql_col_text";
extern fn sql_native::last_insert_rowid(db: i64) -> i64 = "goose_sql_last_insert_rowid";
extern fn sql_native::changes(db: i64) -> i64 = "goose_sql_changes";
extern fn sql_native::errmsg(db: i64, out: u8[>..]&) = "goose_sql_errmsg";

// Sealed capabilities enforcing read-only vs read-write DB access at compile time.
struct ReadCap  { sealed handle: i64 }
struct WriteCap { sealed handle: i64 }

fn open(path: const u8[:]) -> i64 { return sql_native::open(path, 0); }
fn open_readonly(path: const u8[:]) -> i64 { return sql_native::open(path, 1); }
fn open_read_cap(path: const u8[:]) -> ReadCap { return ReadCap { handle: sql_native::open(path, 1) }; }
fn open_write_cap(path: const u8[:]) -> WriteCap { return WriteCap { handle: sql_native::open(path, 0) }; }
fn read_handle(cap: const ReadCap&) -> i64 { return cap.handle; }
fn write_handle(cap: const WriteCap&) -> i64 { return cap.handle; }

fn close(db: i64) { sql_native::close(db); }
fn exec(db: i64, sql: const u8[:]) -> bool { return sql_native::exec(db, sql) == 0; }
fn prepare(db: i64, sql: const u8[:]) -> i64 { return sql_native::prepare(db, sql); }
fn bind_i64(st: i64, idx: i64, v: i64) -> bool { return sql_native::bind_i64(st, idx, v) == 0; }
fn bind_f64(st: i64, idx: i64, v: f64) -> bool { return sql_native::bind_f64(st, idx, v) == 0; }
fn bind_text(st: i64, idx: i64, v: const u8[:]) -> bool { return sql_native::bind_text(st, idx, v) == 0; }
fn step(st: i64) -> i64 { return sql_native::step(st); }
fn col_i64(st: i64, col: i64) -> i64 { return sql_native::col_i64(st, col); }
fn col_f64(st: i64, col: i64) -> f64 { return sql_native::col_f64(st, col); }
fn col_text(st: i64, col: i64, out: u8[>..]&) { sql_native::col_text(st, col, out); }
fn last_insert_rowid(db: i64) -> i64 { return sql_native::last_insert_rowid(db); }
fn changes(db: i64) -> i64 { return sql_native::changes(db); }
fn errmsg(db: i64, out: u8[>..]&) { sql_native::errmsg(db, out); }

// ---- Group-commit writer `thread_fn` actor (matches `docs/design/sqlite_wal_actor.tla`) ----
// Multiple HTTP worker threads submit write requests via `mput(writer_id, WriteOp { ... })`;
// the single writer drains up to `MAX_BATCH` pending ops into ONE `BEGIN IMMEDIATE ... COMMIT`
// transaction, amortizing fsync across concurrent writes while WAL readers run lock-free.

const WRITER_MAX_BATCH: i64 = 64;

struct WriteOp {
    reply_to:  i64 = -1,   // sender worker id (-1 for main)
    tag:       i64 = 0,    // caller correlation id
    nparams:   i64 = 0,    // 0..3 bound parameters
    p1_i:      i64 = 0,
    p2_i:      i64 = 0,
    p3_i:      i64 = 0,
    sql:       u8[] = "",  // SQL DML statement (prepared & cached inside writer)
    p1_s:      u8[] = "",
    p2_s:      u8[] = "",
    p3_s:      u8[] = "",
    stop:      bool = false, // true = shut down writer cleanly
    p1_is_str: bool = false,
    p2_is_str: bool = false,
    p3_is_str: bool = false,
}

struct WriteAck {
    tag:        i64,
    rowid:      i64,
    batch_size: i64,
    ok:         bool,
}

fn run_one_write(db: i64, op: const WriteOp&) -> bool, i64 {
    let st = prepare(db, op.sql);
    if st == 0 { return false, 0; }
    if op.nparams >= 1 {
        let ok1 = if op.p1_is_str { bind_text(st, 1, op.p1_s) } else { bind_i64(st, 1, op.p1_i) };
        if !ok1 { return false, 0; }
    }
    if op.nparams >= 2 {
        let ok2 = if op.p2_is_str { bind_text(st, 2, op.p2_s) } else { bind_i64(st, 2, op.p2_i) };
        if !ok2 { return false, 0; }
    }
    if op.nparams >= 3 {
        let ok3 = if op.p3_is_str { bind_text(st, 3, op.p3_s) } else { bind_i64(st, 3, op.p3_i) };
        if !ok3 { return false, 0; }
    }
    let rc = step(st);
    if rc < 0 { return false, 0; }
    return true, last_insert_rowid(db);
}

struct WriterInit { path: u8[] }

thread_fn writer_actor() {
    let init = mget<WriterInit>();
    let db = open(init.path);
    if db == 0 { return; }
    var batch_reply: i64[>..] = [];
    var batch_tag: i64[>..] = [];
    var batch_ok: bool[>..] = [];
    var batch_rowid: i64[>..] = [];

    loop {
        let first = mget<WriteOp>();
        if first.stop { break; }
        batch_reply.clear();
        batch_tag.clear();
        batch_ok.clear();
        batch_rowid.clear();

        let began = exec(db, "BEGIN IMMEDIATE");
        if !began {
            let _ = mput(first.reply_to, WriteAck { tag: first.tag, rowid: 0, batch_size: 1, ok: false });
            continue;
        }
        let ok0, rid0 = run_one_write(db, first);
        batch_reply.push(first.reply_to);
        batch_tag.push(first.tag);
        batch_ok.push(ok0);
        batch_rowid.push(rid0);

        var want_stop = false;
        while batch_tag.len < WRITER_MAX_BATCH {
            let nxt, got = mpoll<WriteOp>();
            if !got { break; }
            if nxt.stop { want_stop = true; break; }
            let oki, ridi = run_one_write(db, nxt);
            batch_reply.push(nxt.reply_to);
            batch_tag.push(nxt.tag);
            batch_ok.push(oki);
            batch_rowid.push(ridi);
        }

        let committed = exec(db, "COMMIT");
        if !committed { let _ = exec(db, "ROLLBACK"); }
        let bsz = batch_tag.len;
        for i in 0..bsz {
            let _ = mput(batch_reply[i], WriteAck {
                tag: batch_tag[i],
                rowid: batch_rowid[i],
                batch_size: bsz,
                ok: committed && batch_ok[i],
            });
        }
        if want_stop { break; }
    }
    close(db);
}

fn start_writer(path: const u8[:]) -> i64 {
    let wid = thread_spawn(writer_actor);
    let _ = mput(wid, WriterInit { path: path });
    return wid;
}

fn stop_writer(wid: i64) {
    let _ = mput(wid, WriteOp { stop: true, .. });
    thread_wait(wid);
}
