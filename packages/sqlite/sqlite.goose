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
extern fn bind_text_static(st: i64, idx: i64, v: const u8[:]) -> bool = "goose_sql_bind_text_static";
extern fn stmt_reset(st: i64) = "goose_sql_stmt_reset";
extern fn clear_bindings(st: i64) = "goose_sql_clear_bindings";
extern fn wake_fd(fd: i64) = "goose_sql_wake_fd";
extern fn step(st: i64) -> i64 = "goose_sql_step";
extern fn col_i64(st: i64, col: i64) -> i64 = "goose_sql_col_i64";
extern fn col_f64(st: i64, col: i64) -> f64 = "goose_sql_col_f64";
extern fn col_text(st: i64, col: i64, out: u8[>..]&) = "goose_sql_col_text";
extern fn col_text_len_raw(st: i64, col: i64) -> i64 = "goose_sql_col_text_len";
extern fn col_text_eq_raw(st: i64, col: i64, expected: const u8[:]) -> bool = "goose_sql_col_text_eq";
extern fn col_text_json_raw(st: i64, col: i64, out: u8[>..]&) = "goose_sql_col_text_json";
extern fn col_is_null(st: i64, col: i64) -> bool = "goose_sql_col_is_null";
extern fn reg_stmt(db: i64, slot: i64, sql: const u8[:]) -> bool = "goose_sql_reg_stmt";
extern fn get_stmt(db: i64, slot: i64) -> i64 = "goose_sql_get_stmt";
extern fn last_insert_rowid(db: i64) -> i64 = "goose_sql_last_insert_rowid";
extern fn changes(db: i64) -> i64 = "goose_sql_changes";
extern fn errmsg(db: i64, out: u8[>..]&) = "goose_sql_errmsg";

// Sealed capabilities enforcing read-only vs read-write DB access at compile time.
struct ReadCap  { sealed handle: i64 }
struct WriteCap { sealed handle: i64 }

// Linear transaction obligation: every code path after `begin_tx` MUST consume `Tx`
// via either `commit(tx)` or `rollback(tx)` (compile-time error if leaked or double-closed).
sealed struct Tx { db: i64 }

// Scoped SQLite row handle: can ONLY be obtained inside `with_row` / `each_row`,
// guaranteeing column views/encoders never outlive the active `sqlite3_step` cursor!
sealed struct RowView { st: i64 }

fn row_i64(row: const RowView&, col: i64) -> i64 { return col_i64(row.st, col); }
fn row_f64(row: const RowView&, col: i64) -> f64 { return col_f64(row.st, col); }
fn row_is_null(row: const RowView&, col: i64) -> bool { return col_is_null(row.st, col); }
fn row_text_len(row: const RowView&, col: i64) -> i64 { return col_text_len_raw(row.st, col); }
fn row_text_eq(row: const RowView&, col: i64, expected: const u8[:]) -> bool {
    return col_text_eq_raw(row.st, col, expected);
}
fn row_text_append(row: const RowView&, col: i64, out: u8[>..]&) { col_text(row.st, col, out); }
fn row_text_into(row: const RowView&, col: i64, out: u8[>..]&) {
    out.clear();
    col_text(row.st, col, out);
}
fn row_text_json(row: const RowView&, col: i64, out: u8[>..]&) {
    col_text_json_raw(row.st, col, out);
}

// Steps `st` once and invokes `F(row)` with a scoped `RowView`, always resetting `st` on exit.
// Returns `true` if a row was produced, `false` on `SQLITE_DONE` or error.
fn with_row<F>(st: i64) -> bool {
    defer stmt_reset(st);
    if step(st) != 1 { return false; }
    let row = RowView { st: st };
    F(row);
    return true;
}

// Steps through all rows of `st`, invoking `F(row)` with a scoped `RowView`.
// Resets `st` on exit via `defer`; returns rows visited (`>= 0`) or a negative SQLite error code.
fn each_row<F>(st: i64) -> i64 {
    defer stmt_reset(st);
    var n: i64 = 0;
    while true {
        let rc = step(st);
        if rc == 1 {
            let row = RowView { st: st };
            F(row);
            n += 1;
        } else if rc == 0 {
            return n;
        } else {
            return if rc < 0 { rc } else { -1 };
        }
    }
    return n;
}

fn open(path: const u8[:]) -> i64 { return open_raw(path, 0); }
fn open_readonly(path: const u8[:]) -> i64 { return open_raw(path, 1); }
fn open_read_cap(path: const u8[:]) -> ReadCap { return ReadCap { handle: open_raw(path, 1) }; }
fn open_write_cap(path: const u8[:]) -> WriteCap { return WriteCap { handle: open_raw(path, 0) }; }
fn read_handle(cap: const ReadCap&) -> i64 { return cap.handle; }
fn write_handle(cap: const WriteCap&) -> i64 { return cap.handle; }

trusted fn begin_tx(db: i64, immediate: bool = true) -> linear Tx, bool {
    let ok = run_tx_stmt(db, if immediate { "BEGIN IMMEDIATE" } else { "BEGIN" });
    return Tx { db: if ok { db } else { 0 } }, ok;
}

trusted fn begin_tx_cap(cap: const WriteCap&, immediate: bool = true) -> linear Tx, bool {
    return begin_tx(cap.handle, immediate);
}

fn tx_db(tx: const Tx&) -> i64 { return tx.db; }

trusted fn commit(tx: linear Tx) -> bool {
    let db = tx.db;
    if db == 0 { return false; }
    if run_tx_stmt(db, "COMMIT") { return true; }
    let _ = run_tx_stmt(db, "ROLLBACK");
    return false;
}

trusted fn rollback(tx: linear Tx) {
    let db = tx.db;
    if db != 0 { let _ = run_tx_stmt(db, "ROLLBACK"); }
}

// Typed row materializer powered by Phase 23/24 `#for <N, A, Ty> in fields<T>`:
// steps `st` once and fills each struct field in column order (0-copy scalars, in-place `u8[>..]` reuse).
fn query_into<T>(st: i64, out: T&) -> bool
    #requires is_struct<T>, "sqlite::query_into requires a struct type"
{
    if step(st) != 1 { return false; }
    var col: i64 = 0;
    #for <N, A, Ty> in fields<T> {
        #if is_int<Ty> {
            out.A = col_i64(st, col) as! Ty;
        } else if is_float<Ty> {
            out.A = col_f64(st, col) as! Ty;
        } else if is_bool<Ty> {
            out.A = col_i64(st, col) != 0;
        } else if is_array<Ty> {
            out.A.clear();
            col_text(st, col, out.A);
        } else {
            #assert false, "sqlite::query_into: unsupported field type (expected int, float, bool, or u8[>..])";
        }
        col += 1;
    }
    return true;
}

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
    wake_evfd: i64 = -1,  // optional Linux eventfd to wake worker event loop on ack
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
        let ok1 = if (op.flags & OP_P1_STR) != 0 { bind_text_static(st, 1, op.p1_s) } else { bind_i64(st, 1, op.p1_i) };
        if !ok1 { stmt_reset(st); return false, 0; }
    }
    if op.nparams >= 2 {
        let ok2 = if (op.flags & OP_P2_STR) != 0 { bind_text_static(st, 2, op.p2_s) } else { bind_i64(st, 2, op.p2_i) };
        if !ok2 { stmt_reset(st); return false, 0; }
    }
    if op.nparams >= 3 {
        let ok3 = if (op.flags & OP_P3_STR) != 0 { bind_text_static(st, 3, op.p3_s) } else { bind_i64(st, 3, op.p3_i) };
        if !ok3 { stmt_reset(st); return false, 0; }
    }
    let ok = step(st) >= 0;
    let rid = if ok { last_insert_rowid(db) } else { 0 };
    stmt_reset(st); // release SQLITE_STATIC slice pointers before caller's WriteOp drops
    return ok, rid;
}

struct WriterInit { path: u8[] }

fn run_tx_stmt(db: i64, sql: const u8[:]) -> bool {
    let st = prepare(db, sql);
    if st == 0 { return false; }
    let ok = step(st) >= 0;
    stmt_reset(st);
    return ok;
}

// Asserting one-shot SQL execution & scoped transaction helper (Tier 1 ergonomics).
fn exec_ok(db: i64, sql: const u8[:]) { assert(exec(db, sql)); }

fn tx<F>(db: i64) {
    assert(run_tx_stmt(db, "BEGIN"));
    var committed = false;
    defer if !committed { let _ = run_tx_stmt(db, "ROLLBACK"); }
    F();
    assert(run_tx_stmt(db, "COMMIT"));
    committed = true;
}

thread_fn writer_actor() {
    let init = mget<WriterInit>();
    let db = open(init.path);
    if db == 0 { return; }
    var batch_reply: i64[>..] = [];
    var batch_wake: i64[>..] = [];
    var batch_tag: i64[>..] = [];
    var batch_ok: bool[>..] = [];
    var batch_rowid: i64[>..] = [];
    var unique_wakes: i64[>..] = [];

    loop {
        let first = mget<WriteOp>();
        if (first.flags & OP_STOP) != 0 { break; }
        batch_reply.clear();
        batch_wake.clear();
        batch_tag.clear();
        batch_ok.clear();
        batch_rowid.clear();
        unique_wakes.clear();

        if !run_tx_stmt(db, "BEGIN IMMEDIATE") {
            let _ = mput(first.reply_to, WriteAck { tag: first.tag, rowid: 0, batch_size: 1, ok: false });
            if first.wake_evfd >= 0 { wake_fd(first.wake_evfd); }
            continue;
        }
        let ok0, rid0 = run_one_write(db, first);
        batch_reply.push(first.reply_to);
        batch_wake.push(first.wake_evfd);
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
            batch_wake.push(nxt.wake_evfd);
            batch_tag.push(nxt.tag);
            batch_ok.push(oki);
            batch_rowid.push(ridi);
        }

        let committed = run_tx_stmt(db, "COMMIT");
        if !committed {
            let _ = run_tx_stmt(db, "ROLLBACK");
        }
        let bsz = batch_tag.len;
        for i in 0..bsz {
            let _ = mput(batch_reply[i], WriteAck {
                tag: batch_tag[i],
                rowid: batch_rowid[i],
                batch_size: bsz,
                ok: committed && batch_ok[i],
            });
            let wfd = batch_wake[i];
            if wfd >= 0 {
                var seen = false;
                for u in unique_wakes { if u == wfd { seen = true; break; } }
                if !seen { unique_wakes.push(wfd); }
            }
        }
        for u in unique_wakes { wake_fd(u); }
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
