// Vendored SQLite3 package with prepared statement cache, WAL multi-reader support,
// and a dedicated group-commit writer `thread_fn` actor over `mput`/`mget`
// (verified by `docs/design/sqlite_wal_actor.tla`).
import std;

namespace sqlite;

extern fn open_raw(path: const u8[:], readonly: i64) -> i64 = "goose_sql_open";
extern fn close(db: i64) = "goose_sql_close";
extern fn exec(db: i64, sql: const u8[:]) -> bool = "goose_sql_exec";
extern fn prepare(db: i64, sql: const u8[:]) -> i64 = "goose_sql_prepare";
extern fn bind_i64(st: i64, idx: i64, v: i64) -> bool = "goose_sql_bind_i64";
extern fn bind_f64(st: i64, idx: i64, v: f64) -> bool = "goose_sql_bind_f64";
extern fn bind_text(st: i64, idx: i64, v: const u8[:]) -> bool = "goose_sql_bind_text";
extern fn step(st: i64) -> i64 = "goose_sql_step";
extern fn col_i64(st: i64, col: i64) -> i64 = "goose_sql_col_i64";
extern fn col_f64(st: i64, col: i64) -> f64 = "goose_sql_col_f64";
extern fn col_text(st: i64, col: i64, out: u8[>..]&) = "goose_sql_col_text";
extern fn last_insert_rowid(db: i64) -> i64 = "goose_sql_last_insert_rowid";
extern fn changes(db: i64) -> i64 = "goose_sql_changes";
extern fn errmsg(db: i64, out: u8[>..]&) = "goose_sql_errmsg";

// Sealed capabilities enforcing read-only vs read-write DB access at compile time.
struct ReadCap  { sealed handle: i64 }
struct WriteCap { sealed handle: i64 }

fn open(path: const u8[:]) -> i64 { return open_raw(path, 0); }
fn open_readonly(path: const u8[:]) -> i64 { return open_raw(path, 1); }
fn open_read_cap(path: const u8[:]) -> ReadCap { return ReadCap { handle: open_raw(path, 1) }; }
fn open_write_cap(path: const u8[:]) -> WriteCap { return WriteCap { handle: open_raw(path, 0) }; }
fn read_handle(cap: const ReadCap&) -> i64 { return cap.handle; }
fn write_handle(cap: const WriteCap&) -> i64 { return cap.handle; }

// ---- Group-commit writer `thread_fn` actor (matches `docs/design/sqlite_wal_actor.tla`) ----
// Multiple HTTP worker threads submit write requests via `mput(writer_id, WriteOp { ... })`;
// the single writer drains up to `MAX_BATCH` pending ops into ONE `BEGIN IMMEDIATE ... COMMIT`
// transaction, amortizing fsync across concurrent writes while WAL readers run lock-free.

const WRITER_MAX_BATCH: i64 = 64;
const OP_STOP:   u8 = 1;
const OP_P1_STR: u8 = 2;
const OP_P2_STR: u8 = 4;
const OP_P3_STR: u8 = 8;

struct WriteOp {
    reply_to: i64 = -1,   // sender worker id (-1 for main)
    tag:      i64 = 0,    // caller correlation id
    nparams:  i64 = 0,    // 0..3 bound parameters
    p1_i:     i64 = 0,
    p2_i:     i64 = 0,
    p3_i:     i64 = 0,
    sql:      u8[] = "",  // SQL DML statement (prepared & cached inside writer)
    p1_s:     u8[] = "",
    p2_s:     u8[] = "",
    p3_s:     u8[] = "",
    flags:    u8 = 0,     // bitmask: OP_STOP | OP_P1_STR | OP_P2_STR | OP_P3_STR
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
        let ok1 = if (op.flags & OP_P1_STR) != 0 { bind_text(st, 1, op.p1_s) } else { bind_i64(st, 1, op.p1_i) };
        if !ok1 { return false, 0; }
    }
    if op.nparams >= 2 {
        let ok2 = if (op.flags & OP_P2_STR) != 0 { bind_text(st, 2, op.p2_s) } else { bind_i64(st, 2, op.p2_i) };
        if !ok2 { return false, 0; }
    }
    if op.nparams >= 3 {
        let ok3 = if (op.flags & OP_P3_STR) != 0 { bind_text(st, 3, op.p3_s) } else { bind_i64(st, 3, op.p3_i) };
        if !ok3 { return false, 0; }
    }
    if step(st) < 0 { return false, 0; }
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
        if (first.flags & OP_STOP) != 0 { break; }
        batch_reply.clear();
        batch_tag.clear();
        batch_ok.clear();
        batch_rowid.clear();

        if !exec(db, "BEGIN IMMEDIATE") {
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
            if (nxt.flags & OP_STOP) != 0 { want_stop = true; break; }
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
    let _ = mput(wid, WriteOp { flags: OP_STOP, .. });
    thread_wait(wid);
}
