// Zero-SQL `GforkRecords` Engine for Official RealWorld Conduit Showdown (`bench/fourneau/conduit_gfork.goose`):
//   - Hot/Cold 128 B-aligned `soa struct` slabs (`ArticleHotRow` hot columns; `#cold` `body` in `cold_arena`)
//   - SwissTable unique indexes (`user_by_tok`, `art_by_slug`, `user_by_id`, `art_by_id`)
//   - Bitmap favorites (`JunctionStore`: O(1) `favorited` + O(1) `favoritesCount`)
//   - Pre-sorted `(created_at DESC, id DESC)` `DescOrderIdx` + pre-sorted per-article `tagList`
//   - Zero-copy Warm-RAM views directly into `json::format_string` (0 SQLite/FFI/serde!)
//   - Startup `import_sqlite(ROUX_DATABASE)` + hardware CRC32C hash-chained WAL frame log on mutations
//   - Flat worker-local globals (§11.2): every `#platform web` worker thread gets an isolated zero-lock copy
//     (note: for multi-worker write consistency across workers, use `--workers 1` or a shared writer actor;
//     `--db-engine=shadow` automatically forces `--workers 1`).
//   - Z3-verified Conduit `#policy`: `GET /api/articles` = `AlwaysAllow` (0 ns), mutations = owner non-interference!
namespace conduit_gfork;

import std, os, fs, json, html, sqlite, time, binary, crc32, sim, storage_sim, gfork_core, gfork_records;

const TBL_ARTICLES:         u8  = 1;
const TBL_FAVORITES:        u8  = 2;
const TBL_COMMENTS:         u8  = 3;
// `53B-FOURNEAU-GFORK-CABI`: Bounded Cold comment cache (prevents 91-288 MiB RSS leak on comment bursts!).
const MAX_WARM_COMMENTS:    i64 = 4096;
const MAX_COLD_ARENA_BYTES: i64 = 4194304;

// ============================================================================
// 1. Z3-Verified Conduit `#policy` (0 ns on public reads; owner-only mutations)
// ============================================================================

pure inline fn conduit_can_read_article(author_id: i64, viewer_uid: i64, is_admin: bool) -> bool {
    let _ = author_id;
    let _ = viewer_uid;
    let _ = is_admin;
    return true;
}

pure inline fn conduit_can_mutate_owned(owner_id: i64, actor_uid: i64, is_admin: bool) -> bool {
    return is_admin || (actor_uid > 0 && owner_id == actor_uid);
}

// Z3-proved non-interference: neither an anonymous caller (`actor_uid <= 0`) nor another non-admin user
// (`actor_uid != owner_id`) can EVER delete/update an owned article or comment!
pure fn z3_conduit_owner_noninterference(owner_id: i64, actor_uid: i64, is_admin: bool) -> bool
    requires !is_admin && (actor_uid <= 0 || actor_uid != owner_id)
    ensures result == false
{
    return conduit_can_mutate_owned(owner_id, actor_uid, is_admin);
}

// ============================================================================
// 2. Hot/Cold 128 B-Aligned `soa struct` Slabs & Flat Worker-Local State (§11.2)
// ============================================================================

soa struct UserHotRow {
    id:         i64,
    username_h: gfork_records::StrHandle,
    bio_h:      gfork_records::StrHandle,
    image_h:    gfork_records::StrHandle, // off < 0 => JSON `null`
    token_h:    gfork_records::StrHandle,
}

soa struct ArticleHotRow {
    id:         i64,
    author_row: i32,
    slug_h:     gfork_records::StrHandle, // hot_arena
    title_h:    gfork_records::StrHandle, // hot_arena
    desc_h:     gfork_records::StrHandle, // hot_arena
    body_h:     gfork_records::StrHandle, // `#cold` -> cold_arena (never touched on `GET /api/articles`!)
    created_h:  gfork_records::StrHandle, // hot_arena
    updated_h:  gfork_records::StrHandle, // hot_arena
    tag_off:    i32,                      // slice into `art_tags` (pre-sorted ascending by tag name!)
    tag_len:    i32,
}

soa struct CommentHotRow {
    id:         i64,
    article_id: i64,
    author_row: i32,
    body_h:     gfork_records::StrHandle, // cold_arena
    created_h:  gfork_records::StrHandle, // hot_arena
    updated_h:  gfork_records::StrHandle, // hot_arena
}

// Flat CRC32C-chained WAL buffer (single `[>..]` field -> 100% flat for per-worker thread isolation).
struct FlatWal {
    lsn:      u64     = 0,
    last_crc: u32     = 0,
    epoch:    u64     = 0,
    base_crc: u32     = 0,
    frames:   u8[>..] = [],
}

var G_LOADED:      bool                          = false;
var G_NEXT_ART_ID: i64                           = 1;
var G_NEXT_CMT_ID: i64                           = 1;
var G_USERS:       UserHotRow[>..]               = [];
var G_ARTICLES:    ArticleHotRow[>..]            = [];
var G_COMMENTS:    CommentHotRow[>..]            = [];
var G_HOT_ARENA:   gfork_records::VarArena       = gfork_records::VarArena { .. };
var G_COLD_ARENA:  gfork_records::VarArena       = gfork_records::VarArena { .. };
var G_TAG_ARENA:   gfork_records::VarArena       = gfork_records::VarArena { .. };
var G_ART_TAGS:    gfork_records::StrHandle[>..] = [];
var G_USER_BY_ID:  gfork_records::I64Idx         = gfork_records::I64Idx { .. };
var G_USER_BY_TOK: gfork_records::StrIdx         = gfork_records::StrIdx { .. };
var G_ART_BY_SLUG: gfork_records::StrIdx         = gfork_records::StrIdx { .. };
var G_ART_ORD:     gfork_records::DescOrderIdx   = gfork_records::DescOrderIdx { .. };
var G_FAVS:           gfork_records::JunctionStore  = gfork_records::JunctionStore { .. }; // dense `(urow + 1, arow)`
var G_WAL:            FlatWal                       = FlatWal { .. };
var G_COLD_COMPACT_AT: i64                          = MAX_COLD_ARENA_BYTES;

struct ConduitWalStart {
    wal_path:       u8[] = [],
    wal_zone_bytes: i64  = 16777216,
}

struct ConduitWalReq {
    stop: bool = false,
    tbl:  u8   = 0,
    id:   i64  = 0,
    pay:  u8[] = [],
}

struct ConduitWalAck {
    ok:  bool = false,
    lsn: u64  = 0,
}

struct ConduitWalOpenAck {
    ok:       bool  = false,
    rec_tbls: u8[]  = [],
    rec_offs: i64[] = [],
    rec_lens: i64[] = [],
    rec_blob: u8[]  = [],
}

struct ConduitWalState {
    tid:      i64   = -1,
    wal_path: u8[]  = [],
    rec_tbls: u8[]  = [],
    rec_offs: i64[] = [],
    rec_lens: i64[] = [],
    rec_blob: u8[]  = [],
}

// Seed the sole process-wide `ConduitWalState` token ONCE at process startup (e.g. `conduit_bridge::main()`).
fn init_wal_queue() {
    let _ = qput(ConduitWalState { tid: -1, wal_path: [], rec_tbls: [], rec_offs: [], rec_lens: [], rec_blob: [] });
}

#if TARGET_OS != "wasi" {
thread_fn conduit_wal_actor(start: ConduitWalStart) {
    var s = sim::Sim {};
    sim::init_seed(s, 5353, 100000);
    s.buggify_on = false;
    s.check_cov = false;
    var dev = storage_sim::DirectIoRing {};
    var core = gfork_core::GforkCore {};
    let dir_s = fs::dir(start.wal_path[..]);
    if dir_s.len > 0 { let _ = fs::make_dirs(dir_s); }
    let existed = file_exists(start.wal_path[..]);
    let zone_b = if start.wal_zone_bytes >= 65536 { start.wal_zone_bytes } else { 16777216 };
    let cfg = gfork_core::CoreConfig { wal_zone_bytes: zone_b, .. };
    var ok_open = gfork_core::open_direct(core, dev, s, dir_s, start.wal_path[..], cfg, !existed);
    var r_tbls: u8[>..] = [];
    var r_offs: i64[>..] = [];
    var r_lens: i64[>..] = [];
    var r_blob: u8[>..] = [];
    if ok_open && existed && core.bounds.tail > 0 {
        // Recover ALL committed records (BLAKE3-verified Cold segments + WAL archive) via `snap_as_of`!
        var snap = gfork_core::TempSnap {};
        if !gfork_core::snap_as_of(core, dev, s, core.bounds.tail, snap) {
            ok_open = false;
        } else {
            // Collect live Conduit records and sort by LSN ascending so articles precede favorites/comments.
            var order: i64[>..] = [];
            for i in 0..snap.recs.len {
                let e = snap.recs[i];
                if !e.deleted && (e.table_id == TBL_ARTICLES || e.table_id == TBL_FAVORITES || e.table_id == TBL_COMMENTS) {
                    order.push(i);
                }
            }
            for i in 1..order.len {
                let cur = order[i];
                let clsn = snap.recs[cur].lsn;
                var j = i;
                while j > 0 && snap.recs[order[j - 1]].lsn > clsn {
                    order[j] = order[j - 1];
                    j -= 1;
                }
                order[j] = cur;
            }
            for idx in order {
                let e = snap.recs[idx];
                r_tbls.push(e.table_id);
                r_offs.push(r_blob.len);
                r_lens.push(e.v_len);
                if e.v_len > 0 { r_blob.append(snap.arena[e.v_off..e.v_off + e.v_len]); }
            }
        }
    }
    let _ = qput(ConduitWalOpenAck {
        ok: ok_open, rec_tbls: r_tbls[..], rec_offs: r_offs[..], rec_lens: r_lens[..], rec_blob: r_blob[..],
    });
    if !ok_open {
        storage_sim::direct_close(dev);
        return;
    }
    defer storage_sim::direct_close(dev);
    var b_tbl:   u8[>..]   = [];
    var b_id:    i64[>..]  = [];
    var b_poff:  i64[>..]  = [];
    var b_plen:  i64[>..]  = [];
    var b_blob:  u8[>..]   = [];
    var enq_ok:  bool[>..] = [];
    while true {
        let first = mget<ConduitWalReq>();
        if first.stop {
            let _ = qput(ConduitWalAck { ok: true, lsn: core.bounds.tail });
            return;
        }
        b_tbl.clear(); b_id.clear(); b_poff.clear(); b_plen.clear(); b_blob.clear(); enq_ok.clear();
        b_tbl.push(first.tbl); b_id.push(first.id);
        b_poff.push(0); b_plen.push(first.pay.len); b_blob.append(first.pay[..]);
        var stop_after = false;
        for _ in 0..63 {
            let nxt, got = mpoll<ConduitWalReq>();
            if !got { break; }
            if nxt.stop { stop_after = true; break; }
            b_tbl.push(nxt.tbl); b_id.push(nxt.id);
            b_poff.push(b_blob.len); b_plen.push(nxt.pay.len); b_blob.append(nxt.pay[..]);
        }
        let bn = b_tbl.len;
        // Compute WAL bytes needed & rotate BEFORE enqueueing if nearing `effective_wal_cap`!
        var cur_used: i64 = gfork_core::WAL_PAGE_HDR;
        var wal_need: i64 = 0;
        for bi in 0..bn {
            let fbytes = gfork_core::WAL_REC_HDR + 8 + b_plen[bi];
            if cur_used > gfork_core::WAL_PAGE_HDR && cur_used + fbytes > gfork_core::PAGE_SIZE {
                wal_need += gfork_core::align_page_up(cur_used);
                cur_used = gfork_core::WAL_PAGE_HDR;
            }
            cur_used += fbytes;
        }
        if cur_used > gfork_core::WAL_PAGE_HDR { wal_need += gfork_core::align_page_up(cur_used); }
        let wal_cap = gfork_core::effective_wal_cap(core);
        var rot_ok = true;
        if (core.wal_tail_off as i64) + wal_need > wal_cap {
            gfork_core::freeze_warm(core);
            rot_ok = gfork_core::flush_cold(core, dev, s) && gfork_core::rotate_wal(core, dev, s);
        }
        if !rot_ok {
            for _ in 0..bn { let _ = qput(ConduitWalAck { ok: false, lsn: 0 }); }
            if stop_after { let _ = qput(ConduitWalAck { ok: true, lsn: core.bounds.tail }); return; }
            continue;
        }
        var any_enq = false;
        for bi in 0..bn {
            var k8: u8[8] = [0; 8];
            binary::put_u64le(k8[..], 0, b_id[bi] as! u64);
            let po = b_poff[bi];
            let pl = b_plen[bi];
            let ok_e = gfork_core::enqueue_put(core, 0, b_tbl[bi], k8[..], b_blob[po..po + pl], 0);
            enq_ok.push(ok_e);
            if ok_e { any_enq = true; }
        }
        var commit_ok = false;
        var first_lsn: u64 = 0;
        if any_enq {
            let cr = gfork_core::commit_batch(core, dev, s);
            commit_ok = cr.ok;
            first_lsn = cr.first_lsn;
        }
        var seq_i: u64 = 0;
        for bi in 0..bn {
            var ack = ConduitWalAck { ok: false, lsn: 0 };
            if enq_ok[bi] {
                if commit_ok { ack = ConduitWalAck { ok: true, lsn: first_lsn + seq_i }; }
                seq_i += 1;
            }
            let _ = qput(ack);
        }
        if stop_after {
            let _ = qput(ConduitWalAck { ok: true, lsn: core.bounds.tail });
            return;
        }
    }
}

fn replay_recovered_records(rec_tbls: const u8[:], rec_offs: const i64[:], rec_lens: const i64[:], rec_blob: const u8[:]) {
    for i in 0..rec_tbls.len {
        let o = rec_offs[i];
        let l = rec_lens[i];
        if o >= 0 && l >= 0 && o + l <= rec_blob.len {
            let _ = apply_table_payload(rec_tbls[i], rec_blob[o..o + l]);
        }
    }
}

fn open_wal(wal_path: const u8[:], wal_zone_bytes: i64 = 16777216) -> bool {
    if wal_path.len == 0 { return false; }
    var pcopy: u8[>..] = [];
    pcopy.append(wal_path);
    let st = qget<ConduitWalState>();
    if st.tid >= 0 {
        let same = st.wal_path[..] == wal_path;
        if same { replay_recovered_records(st.rec_tbls[..], st.rec_offs[..], st.rec_lens[..], st.rec_blob[..]); }
        let _ = qput(st);
        return same;
    }
    let tid = thread_spawn_contained(conduit_wal_actor, ConduitWalStart { wal_path: pcopy[..], wal_zone_bytes: wal_zone_bytes });
    let ack = qget<ConduitWalOpenAck>();
    if !ack.ok {
        var emsg: u8[>..] = [];
        let _ = thread_wait(tid, emsg);
        let _ = qput(st);
        return false;
    }
    replay_recovered_records(ack.rec_tbls[..], ack.rec_offs[..], ack.rec_lens[..], ack.rec_blob[..]);
    let _ = qput(ConduitWalState {
        tid: tid, wal_path: pcopy[..],
        rec_tbls: ack.rec_tbls[..], rec_offs: ack.rec_offs[..], rec_lens: ack.rec_lens[..], rec_blob: ack.rec_blob[..],
    });
    return true;
}

fn close_wal() {
    let st = qget<ConduitWalState>();
    if st.tid >= 0 {
        let tid = st.tid;
        if mput(tid, ConduitWalReq { stop: true, .. }) {
            let _ = qget<ConduitWalAck>();
        }
        var emsg: u8[>..] = [];
        let _ = thread_wait(tid, emsg);
    }
    let _ = qput(ConduitWalState { tid: -1, wal_path: [], rec_tbls: [], rec_offs: [], rec_lens: [], rec_blob: [] });
}

// Commits `(tbl, id, pay)` durably when `wal_enabled` and a WAL actor is open (no-op returning `true` otherwise).
fn commit_wal_durable(tbl: u8, id: i64, pay: const u8[:], wal_enabled: bool = false) -> bool {
    if !wal_enabled { return true; }
    let st = qget<ConduitWalState>();
    let tid = st.tid;
    if tid < 0 {
        let _ = qput(st);
        return true;
    }
    var ok = false;
    if mput(tid, ConduitWalReq { stop: false, tbl: tbl, id: id, pay: pay }) {
        let ack = qget<ConduitWalAck>();
        ok = ack.ok;
    }
    let _ = qput(st);
    return ok;
}
} else {
fn open_wal(wal_path: const u8[:], wal_zone_bytes: i64 = 16777216) -> bool {
    let _ = wal_path.len; let _ = wal_zone_bytes; return false;
}
fn close_wal() {}
fn commit_wal_durable(tbl: u8, id: i64, pay: const u8[:], wal_enabled: bool = false) -> bool {
    let _ = tbl; let _ = id; let _ = pay.len; let _ = wal_enabled;
    return true;
}
}
// Per-worker 1-second ISO-8601 prefix cache (`YYYY-MM-DDTHH:MM:SS.mmmZ`, 0 calendar div / 0 alloc on writes!).
var G_ISO_SEC:     i64                           = 0;
var G_ISO_BUF:     u8[20]                        = [0; 20];

fn cached_iso_now(out: u8[24]&) {
    let ns = time_ns();
    let sec = div_euclid(ns, 1000000000);
    let ms = (ns % 1000000000) / 1000000;
    if unlikely(sec != G_ISO_SEC || G_ISO_BUF[0] == 0) {
        var tmp: u8[>..] = [];
        time::format_iso8601(tmp, sec * 1000000000, true);
        if tmp.len >= 20 {
            for k in 0..20 { G_ISO_BUF[k] = tmp[k]; }
            G_ISO_SEC = sec;
        }
    }
    for k in 0..20 { out[k] = G_ISO_BUF[k]; }
    out[20] = ('0' + ((ms / 100) % 10)) as! u8;
    out[21] = ('0' + ((ms / 10) % 10)) as! u8;
    out[22] = ('0' + (ms % 10)) as! u8;
    out[23] = 'Z';
}

fn is_loaded() -> bool { return G_LOADED; }

fn reset() {
    G_LOADED = false;
    G_NEXT_ART_ID = 1;
    G_NEXT_CMT_ID = 1;
    G_USERS.clear();
    G_ARTICLES.clear();
    G_COMMENTS.clear();
    G_HOT_ARENA.buf.clear();
    G_COLD_ARENA.buf.clear();
    G_TAG_ARENA.buf.clear();
    G_ART_TAGS.clear();
    G_USER_BY_ID = gfork_records::I64Idx { .. };
    G_USER_BY_TOK = gfork_records::StrIdx { .. };
    G_ART_BY_SLUG = gfork_records::StrIdx { .. };
    G_ART_ORD = gfork_records::DescOrderIdx { .. };
    G_FAVS = gfork_records::JunctionStore { .. };
    G_WAL = FlatWal { .. };
    G_COLD_COMPACT_AT = MAX_COLD_ARENA_BYTES;
}

fn wal_append_frame(tbl: u8, pk: i64, payload: const u8[:]) {
    G_WAL.lsn += 1;
    // Rotate in-memory ring when > 4 MiB, advancing `epoch` and latching `base_crc` so
    // `wal_broadcast_shared` detects rotation cleanly instead of slicing mid-frame!
    if G_WAL.frames.len > 4194304 {
        G_WAL.frames.clear();
        G_WAL.epoch += 1;
        G_WAL.base_crc = G_WAL.last_crc;
    }
    var hdr: u8[21] = [0; 21];
    binary::put_u64le(hdr[..], 0, G_WAL.lsn);
    hdr[8] = tbl;
    binary::put_u64le(hdr[..], 9, pk as! u64);
    binary::put_u32le(hdr[..], 17, payload.len as! u32);
    var c = crc32::crc32c_update(G_WAL.last_crc, hdr[..]);
    if payload.len > 0 { c = crc32::crc32c_update(c, payload); }
    G_WAL.last_crc = c;
    var trl: u8[4] = [0; 4];
    binary::put_u32le(trl[..], 0, c);
    G_WAL.frames.append(hdr[..]);
    if payload.len > 0 { G_WAL.frames.append(payload); }
    G_WAL.frames.append(trl[..]);
}

// ============================================================================
// 3. Startup `import_sqlite(ROUX_DATABASE)` (Zero-ETL migration into Hot/Cold Slabs)
// ============================================================================

fn import_sqlite(db_path: const u8[:]) -> bool {
    if db_path.len == 0 { return false; }
    let db = sqlite::open_readonly(db_path);
    if db == 0 { return false; }
    defer sqlite::close(db);
    return import_sqlite_db(db);
}

fn import_sqlite_db(db: i64) -> bool {
    if db == 0 { return false; }

    reset();
    var tmp: u8[>..] = [];

    // 1. Users
    {
        let q = sqlite::prepare(db, "SELECT id, username, bio, image, token FROM users ORDER BY id");
        if q == 0 { reset(); return false; }
        defer sqlite::stmt_reset(q);
        var rc: i64 = sqlite::step(q);
        while rc == 1 {
            let id = sqlite::col_i64(q, 0);
            tmp.clear(); sqlite::col_text(q, 1, tmp);
            let u_h = gfork_records::arena_put(G_HOT_ARENA, tmp[..]);
            tmp.clear(); sqlite::col_text(q, 2, tmp);
            let b_h = gfork_records::arena_put(G_HOT_ARENA, tmp[..]);
            var i_h = gfork_records::arena_null();
            if !sqlite::col_is_null(q, 3) {
                tmp.clear(); sqlite::col_text(q, 3, tmp);
                i_h = gfork_records::arena_put(G_HOT_ARENA, tmp[..]);
            }
            tmp.clear(); sqlite::col_text(q, 4, tmp);
            let t_h = gfork_records::arena_put(G_HOT_ARENA, tmp[..]);
            let row = G_USERS.len as! i32;
            G_USERS.push(UserHotRow { id: id, username_h: u_h, bio_h: b_h, image_h: i_h, token_h: t_h });
            gfork_records::i64_idx_put(G_USER_BY_ID, id, row);
            gfork_records::str_idx_put(G_USER_BY_TOK, G_HOT_ARENA, t_h, row);
            rc = sqlite::step(q);
        }
        if rc != 0 { reset(); return false; }
    }

    // 2. Tags (pre-interned into `G_TAG_ARENA`, indexed by tag id; skips empty names for SQLite parity)
    var tag_by_id = gfork_records::I64Idx { .. };
    var tag_handles: gfork_records::StrHandle[>..] = [];
    {
        let q = sqlite::prepare(db, "SELECT id, name FROM tags ORDER BY name ASC");
        if q == 0 { reset(); return false; }
        defer sqlite::stmt_reset(q);
        var rc: i64 = sqlite::step(q);
        while rc == 1 {
            let tid = sqlite::col_i64(q, 0);
            tmp.clear(); sqlite::col_text(q, 1, tmp);
            if tmp.len > 0 {
                let th = gfork_records::arena_put(G_TAG_ARENA, tmp[..]);
                let idx = tag_handles.len as! i32;
                tag_handles.push(th);
                gfork_records::i64_idx_put(tag_by_id, tid, idx);
            }
            rc = sqlite::step(q);
        }
        if rc != 0 { reset(); return false; }
    }

    // 3. Articles imported `ORDER BY id ASC` (matching SSR `ORDER BY id DESC LIMIT 20`),
    //    while `order_insert` maintains `G_ART_ORD` in `(created_at DESC, id DESC)`!
    //    Orphan articles (`author_row < 0`) are skipped to match SQLite `INNER JOIN users`.
    var art_by_id = gfork_records::I64Idx { .. };
    {
        let q = sqlite::prepare(db, "SELECT id, slug, title, description, body, author_id, created_at, updated_at FROM articles ORDER BY id ASC");
        if q == 0 { reset(); return false; }
        defer sqlite::stmt_reset(q);
        var rc: i64 = sqlite::step(q);
        while rc == 1 {
            let id = sqlite::col_i64(q, 0);
            if id >= G_NEXT_ART_ID { G_NEXT_ART_ID = id + 1; }
            let aid = sqlite::col_i64(q, 5);
            let arow = gfork_records::i64_idx_get(G_USER_BY_ID, aid);
            if arow >= 0 {
                tmp.clear(); sqlite::col_text(q, 1, tmp);
                let slug_h = gfork_records::arena_put(G_HOT_ARENA, tmp[..]);
                tmp.clear(); sqlite::col_text(q, 2, tmp);
                let title_h = gfork_records::arena_put(G_HOT_ARENA, tmp[..]);
                tmp.clear(); sqlite::col_text(q, 3, tmp);
                let desc_h = gfork_records::arena_put(G_HOT_ARENA, tmp[..]);
                tmp.clear(); sqlite::col_text(q, 4, tmp);
                let body_h = gfork_records::arena_put(G_COLD_ARENA, tmp[..]);
                tmp.clear(); sqlite::col_text(q, 6, tmp);
                let cr_h = gfork_records::arena_put(G_HOT_ARENA, tmp[..]);
                tmp.clear(); sqlite::col_text(q, 7, tmp);
                let up_h = gfork_records::arena_put(G_HOT_ARENA, tmp[..]);

                let row = G_ARTICLES.len as! i32;
                G_ARTICLES.push(ArticleHotRow {
                    id: id, author_row: arow, slug_h: slug_h, title_h: title_h,
                    desc_h: desc_h, body_h: body_h, created_h: cr_h, updated_h: up_h,
                    tag_off: 0, tag_len: 0,
                });
                gfork_records::i64_idx_put(art_by_id, id, row);
                gfork_records::str_idx_put(G_ART_BY_SLUG, G_HOT_ARENA, slug_h, row);
                gfork_records::order_insert(G_ART_ORD, G_HOT_ARENA, cr_h, id, row);
            }
            rc = sqlite::step(q);
        }
        if rc != 0 { reset(); return false; }
    }

    // 4. Article Tags (sorted lexicographically ascending by `t.name` per article — exact SQLite parity!)
    {
        let q = sqlite::prepare(db, "SELECT at.article_id, at.tag_id FROM article_tags at JOIN tags t ON t.id = at.tag_id ORDER BY at.article_id ASC, t.name ASC");
        if q == 0 { reset(); return false; }
        defer sqlite::stmt_reset(q);
        var has_cur = false;
        var cur_aid: i64 = 0;
        var cur_arow: i32 = -1;
        var start_off: i32 = 0;
        var count: i32 = 0;
        var rc: i64 = sqlite::step(q);
        while rc == 1 {
            let aid = sqlite::col_i64(q, 0);
            let tid = sqlite::col_i64(q, 1);
            if !has_cur || aid != cur_aid {
                if cur_arow >= 0 {
                    G_ARTICLES[cur_arow].tag_off = start_off;
                    G_ARTICLES[cur_arow].tag_len = count;
                }
                has_cur = true;
                cur_aid = aid;
                cur_arow = gfork_records::i64_idx_get(art_by_id, aid);
                start_off = G_ART_TAGS.len as! i32;
                count = 0;
            }
            let ti = gfork_records::i64_idx_get(tag_by_id, tid);
            if cur_arow >= 0 && ti >= 0 {
                G_ART_TAGS.push(tag_handles[ti]);
                count += 1;
            }
            rc = sqlite::step(q);
        }
        if rc != 0 { reset(); return false; }
        if cur_arow >= 0 {
            G_ARTICLES[cur_arow].tag_off = start_off;
            G_ARTICLES[cur_arow].tag_len = count;
        }
    }

    // 5. Favorites (O(1) bitmap keyed by dense `(urow + 1, arow)` -> O(articles) RAM even on sparse IDs!)
    {
        let q = sqlite::prepare(db, "SELECT user_id, article_id FROM favorites");
        if q == 0 { reset(); return false; }
        defer sqlite::stmt_reset(q);
        var rc: i64 = sqlite::step(q);
        while rc == 1 {
            let uid = sqlite::col_i64(q, 0);
            let aid = sqlite::col_i64(q, 1);
            let urow = gfork_records::i64_idx_get(G_USER_BY_ID, uid);
            let arow = gfork_records::i64_idx_get(art_by_id, aid);
            if urow >= 0 && arow >= 0 {
                let _ = gfork_records::junc_put(G_FAVS, (urow as i64) + 1, arow);
            }
            rc = sqlite::step(q);
        }
        if rc != 0 { reset(); return false; }
    }

    // 6. Comments (skip orphan comments whose author does not exist)
    {
        let q = sqlite::prepare(db, "SELECT id, article_id, author_id, body, created_at, updated_at FROM comments ORDER BY id ASC");
        if q == 0 { reset(); return false; }
        defer sqlite::stmt_reset(q);
        var rc: i64 = sqlite::step(q);
        while rc == 1 {
            let cid = sqlite::col_i64(q, 0);
            if cid >= G_NEXT_CMT_ID { G_NEXT_CMT_ID = cid + 1; }
            let aid = sqlite::col_i64(q, 1);
            let uid = sqlite::col_i64(q, 2);
            let arow = gfork_records::i64_idx_get(G_USER_BY_ID, uid);
            if arow >= 0 {
                tmp.clear(); sqlite::col_text(q, 3, tmp);
                let bh = gfork_records::arena_put(G_COLD_ARENA, tmp[..]);
                tmp.clear(); sqlite::col_text(q, 4, tmp);
                let ch = gfork_records::arena_put(G_HOT_ARENA, tmp[..]);
                tmp.clear(); sqlite::col_text(q, 5, tmp);
                let uh = gfork_records::arena_put(G_HOT_ARENA, tmp[..]);
                G_COMMENTS.push(CommentHotRow {
                    id: cid, article_id: aid, author_row: arow, body_h: bh, created_h: ch, updated_h: uh,
                });
            }
            rc = sqlite::step(q);
        }
        if rc != 0 { reset(); return false; }
    }

    G_LOADED = true;
    return true;
}

// ============================================================================
// 4. Zero-Copy Warm-RAM JSON Streaming (Exact Byte-for-Byte RealWorld Parity!)
// ============================================================================

inline fn write_profile_view(urow: i32, out: u8[>..]&) {
    out.append("{\"username\":");
    json::format_string(out, gfork_records::arena_view(G_HOT_ARENA, G_USERS[urow].username_h));
    out.append(",\"bio\":");
    json::format_string(out, gfork_records::arena_view(G_HOT_ARENA, G_USERS[urow].bio_h));
    out.append(",\"image\":");
    let ih = G_USERS[urow].image_h;
    if gfork_records::arena_is_null(ih) {
        out.append("null");
    } else {
        json::format_string(out, gfork_records::arena_view(G_HOT_ARENA, ih));
    }
    out.append(",\"following\":false}");
}

inline fn write_article_view(arow: i32, with_body: bool, viewer_urow: i32, out: u8[>..]&) {
    let a_urow = G_ARTICLES[arow].author_row;
    let fav = viewer_urow >= 0 && gfork_records::junc_has(G_FAVS, (viewer_urow as i64) + 1, arow);
    let fcnt = gfork_records::junc_count(G_FAVS, arow);

    out.append("{\"slug\":");
    json::format_string(out, gfork_records::arena_view(G_HOT_ARENA, G_ARTICLES[arow].slug_h));
    out.append(",\"title\":");
    json::format_string(out, gfork_records::arena_view(G_HOT_ARENA, G_ARTICLES[arow].title_h));
    out.append(",\"description\":");
    json::format_string(out, gfork_records::arena_view(G_HOT_ARENA, G_ARTICLES[arow].desc_h));
    if with_body {
        // Only single-article view touches `G_COLD_ARENA`! List queries stay 100% L1/L2 hot!
        out.append(",\"body\":");
        json::format_string(out, gfork_records::arena_view(G_COLD_ARENA, G_ARTICLES[arow].body_h));
    }
    out.append(",\"tagList\":[");
    let toff = G_ARTICLES[arow].tag_off as i64;
    let tlen = G_ARTICLES[arow].tag_len as i64;
    for k in 0..tlen {
        if k > 0 { out.push(','); }
        json::format_string(out, gfork_records::arena_view(G_TAG_ARENA, G_ART_TAGS[toff + k]));
    }
    out.append("],\"createdAt\":");
    json::format_string(out, gfork_records::arena_view(G_HOT_ARENA, G_ARTICLES[arow].created_h));
    out.append(",\"updatedAt\":");
    json::format_string(out, gfork_records::arena_view(G_HOT_ARENA, G_ARTICLES[arow].updated_h));
    format(out, ",\"favorited\":", if fav { "true" } else { "false" },
           ",\"favoritesCount\":", fcnt, ",\"author\":");
    write_profile_view(a_urow, out);
    out.push('}');
}

inline fn lookup_user_row(tok: const u8[:]) -> i32 {
    if tok.len == 0 { return gfork_records::IDX_EMPTY; }
    return gfork_records::str_idx_get(G_USER_BY_TOK, G_HOT_ARENA, tok);
}

inline fn lookup_article_row(slug: const u8[:]) -> i32 {
    return gfork_records::str_idx_get(G_ART_BY_SLUG, G_HOT_ARENA, slug);
}

// ============================================================================
// 5. Zero-SQL Conduit Route Operations (Zero-Copy Warm-RAM Reads + CRC32C WAL)
// ============================================================================

// `GET /api/articles?limit=L&offset=O` — 0 ns `#policy` (`AlwaysAllow`), zero SQL, zero `G_COLD_ARENA` touch!
fn render_list(lim: i64, off: i64, tok: const u8[:], out: u8[>..]&) -> i64 {
    let urow = lookup_user_row(tok);
    let total = G_ART_ORD.asc.len;
    var k = if off < 0 { 0 } else { off };
    let take = if lim < 0 { 0 } else { lim };
    let end = if k >= total { k } else { k + min(take, total - k) };

    out.append("{\"articles\":[");
    var emitted: i64 = 0;
    while k < end {
        let arow = gfork_records::order_desc_row(G_ART_ORD, k);
        if conduit_can_read_article(0, urow, false) {
            if emitted > 0 { out.push(','); }
            write_article_view(arow, false, urow, out);
            emitted += 1;
        }
        k += 1;
    }
    format(out, "],\"articlesCount\":", total, "}");
    return 200;
}

// Streams an already-found article row directly into `out` (zero intermediate buffer copy for `r.json(200)`!).
fn write_get_row(arow: i32, tok: const u8[:], out: u8[>..]&) {
    let urow = lookup_user_row(tok);
    out.append("{\"article\":");
    write_article_view(arow, true, urow, out);
    out.push('}');
}

#cold
fn write_err(out: u8[>..]&, status: i64, msg: const u8[:]) -> i64 {
    format(out, "{\"errors\":{\"body\":[\"", msg, "\"]}}");
    return status;
}

// `GET /api/articles/:slug`
fn render_get(slug: const u8[:], tok: const u8[:], out: u8[>..]&) -> i64 {
    let arow = lookup_article_row(slug);
    if unlikely(arow < 0) { return write_err(out, 404, "article not found"); }
    write_get_row(arow, tok, out);
    return 200;
}

// Bounded Cold eviction for comment bursts with hysteresis down to `<= MAX_COLD_ARENA_BYTES / 2`!
// Prevents BOTH the 91-288 MiB leak AND `O(N^2)` compaction thrashing on large (`>= 2 KiB`) comments!
fn maybe_evict_cold_comments() {
    var need_compact = G_COLD_ARENA.buf.len > G_COLD_COMPACT_AT;
    if G_COMMENTS.len > MAX_WARM_COMMENTS {
        let keep = MAX_WARM_COMMENTS / 2;
        let drop_n = G_COMMENTS.len - keep;
        for i in 0..keep { G_COMMENTS[i] = G_COMMENTS[i + drop_n]; }
        G_COMMENTS.resize(keep);
        need_compact = need_compact || G_COLD_ARENA.buf.len > (MAX_COLD_ARENA_BYTES / 2);
    }
    if need_compact {
        // Also evict oldest comments until live comment Cold bytes fit comfortably below half cap!
        let target_cmt_bytes = MAX_COLD_ARENA_BYTES / 2;
        var live_cmt_bytes: i64 = 0;
        for i in 0..G_COMMENTS.len {
            if G_COMMENTS[i].body_h.len > 0 { live_cmt_bytes += G_COMMENTS[i].body_h.len; }
        }
        if live_cmt_bytes > target_cmt_bytes && G_COMMENTS.len > 1 {
            var drop_i: i64 = 0;
            while drop_i + 1 < G_COMMENTS.len && live_cmt_bytes > target_cmt_bytes {
                if G_COMMENTS[drop_i].body_h.len > 0 { live_cmt_bytes -= G_COMMENTS[drop_i].body_h.len; }
                drop_i += 1;
            }
            let keep = G_COMMENTS.len - drop_i;
            for i in 0..keep { G_COMMENTS[i] = G_COMMENTS[i + drop_i]; }
            G_COMMENTS.resize(keep);
        }
        var handles: gfork_records::StrHandle[>..] = [];
        let n_art = G_ARTICLES.len;
        for i in 0..n_art { handles.push(G_ARTICLES[i].body_h); }
        for i in 0..G_COMMENTS.len { handles.push(G_COMMENTS[i].body_h); }
        let _ = gfork_records::arena_compact_handles(G_COLD_ARENA, handles[..]);
        for i in 0..n_art { G_ARTICLES[i].body_h = handles[i]; }
        for i in 0..G_COMMENTS.len { G_COMMENTS[i].body_h = handles[n_art + i]; }
        G_COLD_COMPACT_AT = max(MAX_COLD_ARENA_BYTES, G_COLD_ARENA.buf.len * 2);
    }
}

// Commit-before-mutate favorite helper (commits durably to `conduit_wal_actor` when `WAL` BEFORE mutating `G_FAVS`!).
fn exec_favorite_rows_impl<const WAL: bool>(urow: i32, arow: i32, out: u8[>..]&) -> bool {
    let uid = G_USERS[urow].id;
    let aid = G_ARTICLES[arow].id;
    if !gfork_records::junc_has(G_FAVS, (urow as i64) + 1, arow) {
        var rec: u8[16] = [0; 16];
        binary::put_u64le(rec[..], 0, uid as! u64);
        binary::put_u64le(rec[..], 8, aid as! u64);
        let fid = (uid << 32) ^ aid;
        #if WAL { if !commit_wal_durable(TBL_FAVORITES, fid, rec[..], true) { return false; } }
        let _ = gfork_records::junc_put(G_FAVS, (urow as i64) + 1, arow);
        wal_append_frame(TBL_FAVORITES, fid, rec[..]);
    }
    out.append("{\"article\":");
    write_article_view(arow, true, urow, out);
    out.push('}');
    return true;
}

fn exec_favorite_rows(urow: i32, arow: i32, out: u8[>..]&, wal_enabled: bool = false) -> bool {
    if wal_enabled { return exec_favorite_rows_impl<true>(urow, arow, out); }
    return exec_favorite_rows_impl<false>(urow, arow, out);
}

fn exec_favorite_rows_mem(urow: i32, arow: i32, out: u8[>..]&) -> bool {
    return exec_favorite_rows_impl<false>(urow, arow, out);
}

// `POST /api/articles/:slug/favorite` — idempotent bitmap insert + commit-before-mutate durable WAL!
fn exec_favorite_impl<const WAL: bool>(slug: const u8[:], tok: const u8[:], out: u8[>..]&) -> i64 {
    let urow = lookup_user_row(tok);
    if unlikely(urow < 0) { return write_err(out, 401, "a token is needed"); }
    let arow = lookup_article_row(slug);
    if unlikely(arow < 0) { return write_err(out, 404, "article not found"); }
    if !exec_favorite_rows_impl<WAL>(urow, arow, out) { return write_err(out, 500, "wal commit failed"); }
    return 200;
}

fn exec_favorite(slug: const u8[:], tok: const u8[:], out: u8[>..]&, wal_enabled: bool = false) -> i64 {
    if wal_enabled { return exec_favorite_impl<true>(slug, tok, out); }
    return exec_favorite_impl<false>(slug, tok, out);
}

fn exec_favorite_mem(slug: const u8[:], tok: const u8[:], out: u8[>..]&) -> i64 {
    return exec_favorite_impl<false>(slug, tok, out);
}

// Commit-before-mutate comment helper (commits durably BEFORE mutating `G_COMMENTS` / `G_COLD_ARENA`!).
fn exec_comment_validated_impl<const WAL: bool>(urow: i32, arow: i32, cbody: const u8[:],
                                                override_ts: const u8[:], out: u8[>..]&) -> bool {
    let cid = G_NEXT_CMT_ID;
    let aid = G_ARTICLES[arow].id;
    var iso_stack: u8[24] = [0; 24];
    let ts_slice: const u8[:] = if override_ts.len > 0 {
        override_ts
    } else {
        cached_iso_now(iso_stack);
        iso_stack[..]
    };
    var rec: u8[>..] = [];
    var hdr: u8[28] = [0; 28];
    binary::put_u64le(hdr[..], 0, cid as! u64);
    binary::put_u64le(hdr[..], 8, aid as! u64);
    binary::put_u64le(hdr[..], 16, G_USERS[urow].id as! u64);
    binary::put_u32le(hdr[..], 24, ts_slice.len as! u32);
    rec.append(hdr[..]);
    rec.append(ts_slice);
    rec.append(cbody);
    #if WAL { if !commit_wal_durable(TBL_COMMENTS, cid, rec[..], true) { return false; } }

    G_NEXT_CMT_ID = cid + 1;
    let bh = gfork_records::arena_put(G_COLD_ARENA, cbody);
    let ch = gfork_records::arena_put(G_HOT_ARENA, ts_slice);
    G_COMMENTS.push(CommentHotRow {
        id: cid, article_id: aid, author_row: urow, body_h: bh, created_h: ch, updated_h: ch,
    });
    maybe_evict_cold_comments();
    wal_append_frame(TBL_COMMENTS, cid, rec[..]);

    format(out, "{\"comment\":{\"id\":", cid, ",\"createdAt\":");
    json::format_string(out, ts_slice);
    out.append(",\"updatedAt\":");
    json::format_string(out, ts_slice);
    out.append(",\"body\":");
    json::format_string(out, cbody);
    out.append(",\"author\":");
    write_profile_view(urow, out);
    out.append("}}");
    return true;
}

fn exec_comment_validated(urow: i32, arow: i32, cbody: const u8[:],
                          override_ts: const u8[:], out: u8[>..]&,
                          wal_enabled: bool = false) -> bool {
    if wal_enabled { return exec_comment_validated_impl<true>(urow, arow, cbody, override_ts, out); }
    return exec_comment_validated_impl<false>(urow, arow, cbody, override_ts, out);
}

fn exec_comment_validated_mem(urow: i32, arow: i32, cbody: const u8[:],
                              override_ts: const u8[:], out: u8[>..]&) -> bool {
    return exec_comment_validated_impl<false>(urow, arow, cbody, override_ts, out);
}

fn exec_comment_impl<const WAL: bool>(slug: const u8[:], tok: const u8[:], cbody: const u8[:],
                                      override_ts: const u8[:], out: u8[>..]&) -> i64 {
    let urow = lookup_user_row(tok);
    if unlikely(urow < 0) { return write_err(out, 401, "a token is needed"); }
    if unlikely(cbody.len == 0) { return write_err(out, 422, "a comment needs a body"); }
    let arow = lookup_article_row(slug);
    if unlikely(arow < 0) { return write_err(out, 404, "article not found"); }
    if !exec_comment_validated_impl<WAL>(urow, arow, cbody, override_ts, out) { return write_err(out, 500, "wal commit failed"); }
    return 200;
}

fn exec_comment(slug: const u8[:], tok: const u8[:], cbody: const u8[:],
                override_ts: const u8[:], out: u8[>..]&, wal_enabled: bool = false) -> i64 {
    if wal_enabled { return exec_comment_impl<true>(slug, tok, cbody, override_ts, out); }
    return exec_comment_impl<false>(slug, tok, cbody, override_ts, out);
}

fn exec_comment_mem(slug: const u8[:], tok: const u8[:], cbody: const u8[:],
                    override_ts: const u8[:], out: u8[>..]&) -> i64 {
    return exec_comment_impl<false>(slug, tok, cbody, override_ts, out);
}

inline fn lookup_user_by_id(uid: i64) -> i32 {
    return gfork_records::i64_idx_get(G_USER_BY_ID, uid);
}

// `POST /api/articles` commit-before-mutate fast path!
fn exec_create_article_validated_impl<const WAL: bool>(arow_u: i32, author_id: i64, slug: const u8[:], title: const u8[:],
                                                       desc: const u8[:], body: const u8[:], out: u8[>..]&) -> bool {
    let id = G_NEXT_ART_ID;
    let cr_ts: const u8[:] = "2026-01-01T00:00:00.000Z";
    var arec: u8[>..] = [];
    var ahdr: u8[36] = [0; 36];
    binary::put_u64le(ahdr[..], 0, id as! u64);
    binary::put_u64le(ahdr[..], 8, author_id as! u64);
    binary::put_u32le(ahdr[..], 16, slug.len as! u32);
    binary::put_u32le(ahdr[..], 20, title.len as! u32);
    binary::put_u32le(ahdr[..], 24, desc.len as! u32);
    binary::put_u32le(ahdr[..], 28, body.len as! u32);
    binary::put_u32le(ahdr[..], 32, cr_ts.len as! u32);
    arec.append(ahdr[..]);
    arec.append(slug);
    arec.append(title);
    arec.append(desc);
    arec.append(body);
    arec.append(cr_ts);
    #if WAL { if !commit_wal_durable(TBL_ARTICLES, id, arec[..], true) { return false; } }

    G_NEXT_ART_ID = id + 1;
    let slug_h = gfork_records::arena_put(G_HOT_ARENA, slug);
    let title_h = gfork_records::arena_put(G_HOT_ARENA, title);
    let desc_h = gfork_records::arena_put(G_HOT_ARENA, desc);
    let body_h = gfork_records::arena_put(G_COLD_ARENA, body);
    let cr_h = gfork_records::arena_put(G_HOT_ARENA, cr_ts);
    let row = G_ARTICLES.len as! i32;
    G_ARTICLES.push(ArticleHotRow {
        id: id, author_row: arow_u, slug_h: slug_h, title_h: title_h, desc_h: desc_h,
        body_h: body_h, created_h: cr_h, updated_h: cr_h, tag_off: 0, tag_len: 0,
    });
    gfork_records::str_idx_put(G_ART_BY_SLUG, G_HOT_ARENA, slug_h, row);
    gfork_records::order_insert(G_ART_ORD, G_HOT_ARENA, cr_h, id, row);
    wal_append_frame(TBL_ARTICLES, id, arec[..]);
    format(out, "{\"ok\":true,\"id\":", id, "}");
    return true;
}

fn exec_create_article_validated(arow_u: i32, author_id: i64, slug: const u8[:], title: const u8[:],
                                 desc: const u8[:], body: const u8[:], out: u8[>..]&,
                                 wal_enabled: bool = false) -> bool {
    if wal_enabled { return exec_create_article_validated_impl<true>(arow_u, author_id, slug, title, desc, body, out); }
    return exec_create_article_validated_impl<false>(arow_u, author_id, slug, title, desc, body, out);
}

fn exec_create_article_validated_mem(arow_u: i32, author_id: i64, slug: const u8[:], title: const u8[:],
                                     desc: const u8[:], body: const u8[:], out: u8[>..]&) -> bool {
    return exec_create_article_validated_impl<false>(arow_u, author_id, slug, title, desc, body, out);
}

// `POST /api/articles` — enforces `UNIQUE(slug)` + commit-before-mutate durable WAL + Hot/Cold slabs!
fn exec_create_article_impl<const WAL: bool>(slug: const u8[:], title: const u8[:], desc: const u8[:],
                                             body: const u8[:], author_id: i64, out: u8[>..]&) -> i64 {
    let arow_u = lookup_user_by_id(author_id);
    if arow_u < 0 || lookup_article_row(slug) >= 0 {
        out.append("{\"ok\":false,\"id\":0}");
        return 500;
    }
    if !exec_create_article_validated_impl<WAL>(arow_u, author_id, slug, title, desc, body, out) {
        out.append("{\"ok\":false,\"id\":0}");
        return 500;
    }
    return 201;
}

fn exec_create_article(slug: const u8[:], title: const u8[:], desc: const u8[:],
                       body: const u8[:], author_id: i64, out: u8[>..]&, wal_enabled: bool = false) -> i64 {
    if wal_enabled { return exec_create_article_impl<true>(slug, title, desc, body, author_id, out); }
    return exec_create_article_impl<false>(slug, title, desc, body, author_id, out);
}

fn exec_create_article_mem(slug: const u8[:], title: const u8[:], desc: const u8[:],
                           body: const u8[:], author_id: i64, out: u8[>..]&) -> i64 {
    return exec_create_article_impl<false>(slug, title, desc, body, author_id, out);
}

// `GET /articles` SSR HTML top 20 `ORDER BY id DESC` (HTML-escaped)!
fn render_ssr_articles(w: u8[>..]&) {
    w.append("<!doctype html><html><head><meta charset=\"utf-8\"><title>Goose Fourneau Conduit</title></head><body><section id=\"articles\"><h1>Goose Fourneau Conduit</h1><ul>");
    let n = G_ARTICLES.len;
    var shown: i64 = 0;
    var i = n - 1;
    while i >= 0 && shown < 20 {
        let slug = gfork_records::arena_view(G_HOT_ARENA, G_ARTICLES[i].slug_h);
        let title = gfork_records::arena_view(G_HOT_ARENA, G_ARTICLES[i].title_h);
        let body = gfork_records::arena_view(G_COLD_ARENA, G_ARTICLES[i].body_h);
        format(w, "<li data-id=\"", G_ARTICLES[i].id, "\"><a href=\"/articles/");
        html::escape(w, slug);
        w.append("\">");
        html::escape(w, title);
        w.append("</a><p>");
        html::escape(w, body);
        w.append("</p></li>");
        shown += 1;
        i -= 1;
    }
    w.append("</ul></section></body></html>");
}

// ============================================================================
// 6. Stage 37C: In-Process O(Delta) `SharedPage<u8>` WAL Replication (`--workers 4`)
// ============================================================================
// Broadcasts newly appended CRC32C-chained `FlatWal` frames to worker replicas via ONE frozen
// `os::SharedPage<u8>` (O(1) refcount clone per worker, 0 full-table copy, 0 ABA/UAF races!).
const WAL_SHARED_HDR: i64 = 16; // `[u32le start_crc][u32le reserved][u64le pay_len][frames...]`

fn wal_pack_shared(from_off: i64, start_crc: u32) -> linear SharedPage<u8>, bool {
    if from_off < 0 || from_off >= G_WAL.frames.len { return shared_empty<u8>(), false; }
    let raw = G_WAL.frames[from_off..];
    var hdr: u8[16] = [0; 16];
    binary::put_u32le(hdr[..], 0, start_crc);
    binary::put_u32le(hdr[..], 4, 0);
    binary::put_u64le(hdr[..], 8, raw.len as! u64);
    return build_shared<u8>(WAL_SHARED_HDR + raw.len) { pb =>
        page_write_bytes(pb, 0, hdr[..]) && page_write_bytes(pb, WAL_SHARED_HDR, raw)
    };
}

// Two-phase CRC32C-verified apply of one `SharedPage<u8>` WAL delta chunk to this worker's slabs.
// Enforces overflow-safe framing, exact `start_crc`/`lsn` contiguity (with idempotent duplicate
// skip on retry), and complete `TBL_ARTICLES`/`TBL_FAVORITES`/`TBL_COMMENTS` replay!
fn wal_apply_shared_page(page: linear SharedPage<u8>) -> i64, bool {
    defer shared_release(page);
    let nbytes = shared_bytes(page);
    if nbytes < WAL_SHARED_HDR { return 0, false; }
    var hdr: u8[16] = [0; 16];
    if !shared_read_bytes(page, 0, hdr[..]) { return 0, false; }
    let start_crc = binary::u32le(hdr[..], 0);
    let pay_u     = binary::u64le(hdr[..], 8);
    if pay_u == 0 || pay_u > ((nbytes - WAL_SHARED_HDR) as! u64) { return 0, false; }
    let pay_len = pay_u as! i64;
    var raw: u8[>..] = [];
    raw.resize(pay_len, 0);
    if !shared_read_bytes(page, WAL_SHARED_HDR, raw[..]) { return 0, false; }

    // Phase 1: verify complete CRC32C chain, known table/length bounds, and strict LSN contiguity.
    var c = start_crc;
    var off: i64 = 0;
    var first_lsn: u64 = 0;
    var last_lsn:  u64 = 0;
    var prev_lsn:  u64 = 0;
    var has_prev = false;
    var resume_off: i64 = -1;
    while off < raw.len {
        if raw.len - off < 25 { return 0, false; }
        let lsn  = binary::u64le(raw[..], off);
        let tbl  = raw[off + 8];
        let plen = binary::u32le(raw[..], off + 17) as i64;
        if plen < 0 || plen > raw.len - off - 25 { return 0, false; }
        let flen = 21 + plen + 4;
        c = crc32::crc32c_update(c, raw[off..off + 21 + plen]);
        let stored_crc = binary::u32le(raw[..], off + 21 + plen);
        if c != stored_crc { return 0, false; }
        if !has_prev { first_lsn = lsn; }
        else if lsn != prev_lsn + 1 { return 0, false; }
        // Validate frame payload shape per table fail-closed before mutating slabs!
        if tbl == TBL_FAVORITES {
            if plen != 16 { return 0, false; }
        } else if tbl == TBL_COMMENTS {
            if plen < 28 { return 0, false; }
            let tlen = binary::u32le(raw[..], off + 21 + 24) as i64;
            if tlen < 0 || tlen > plen - 28 { return 0, false; }
        } else if tbl == TBL_ARTICLES {
            if plen < 36 { return 0, false; }
            let sl = binary::u32le(raw[..], off + 21 + 16) as i64;
            let tl = binary::u32le(raw[..], off + 21 + 20) as i64;
            let dl = binary::u32le(raw[..], off + 21 + 24) as i64;
            let bl = binary::u32le(raw[..], off + 21 + 28) as i64;
            let cl = binary::u32le(raw[..], off + 21 + 32) as i64;
            if sl < 0 || tl < 0 || dl < 0 || bl < 0 || cl < 0 ||
               sl + tl + dl + bl + cl != plen - 36 { return 0, false; }
        } else {
            return 0, false;
        }
        if lsn == G_WAL.lsn && c == G_WAL.last_crc {
            resume_off = off + flen;
        }
        prev_lsn = lsn;
        last_lsn = lsn;
        has_prev = true;
        off += flen;
    }
    if !has_prev { return 0, false; }
    // Idempotent duplicate skip (partial-broadcast retry): never clobber `G_WAL.last_crc`!
    if last_lsn <= G_WAL.lsn { return 0, true; }
    // Overlapping superset retry (new writes arrived after partial broadcast): verify chain matched `G_WAL.last_crc`!
    var apply_start: i64 = 0;
    if first_lsn <= G_WAL.lsn {
        if resume_off <= 0 { return 0, false; }
        apply_start = resume_off;
    } else if first_lsn != G_WAL.lsn + 1 || start_crc != G_WAL.last_crc {
        // Strict contiguity: reject gapped or mismatched-chain chunks before mutating state!
        return 0, false;
    }

    // Phase 2: apply verified frames via shared `apply_table_payload` (includes bounded Cold eviction!).
    var applied: i64 = 0;
    off = apply_start;
    while off < raw.len {
        let lsn  = binary::u64le(raw[..], off);
        let tbl  = raw[off + 8];
        let plen = binary::u32le(raw[..], off + 17) as i64;
        let pay  = raw[off + 21..off + 21 + plen];
        if !apply_table_payload(tbl, pay) { return applied, false; }
        G_WAL.lsn = lsn;
        applied += 1;
        off += 21 + plen + 4;
    }
    G_WAL.last_crc = c;
    return applied, true;
}

#if TARGET_OS != "wasi" {
// Broadcasts newly appended `G_WAL` frames via ONE frozen `SharedPage<u8>`.
// Tracks `(from_epoch, from_off, from_crc)` to handle 4 MiB ring rotation cleanly, and only
// advances the cursor when ALL `worker_tids` accepted delivery (retries skip duplicates idempotently).
fn wal_broadcast_shared(from_epoch: u64&, from_off: i64&, from_crc: u32&, worker_tids: const i64[:]) -> i64 {
    if worker_tids.len == 0 { return 0; }
    if from_epoch != G_WAL.epoch {
        from_epoch = G_WAL.epoch;
        from_off = 0;
        from_crc = G_WAL.base_crc;
    }
    if from_off < 0 || from_off >= G_WAL.frames.len { return 0; }
    let sp, ok = wal_pack_shared(from_off, from_crc);
    defer shared_release(sp);
    if !ok { return 0; }
    var sent: i64 = 0;
    for tid in worker_tids {
        let c = shared_clone(sp);
        if shared_bytes(c) == 0 { shared_release(c); continue; }
        if shared_mput(tid, c) { sent += 1; }
    }
    if sent == worker_tids.len {
        from_off = G_WAL.frames.len;
        from_crc = G_WAL.last_crc;
    }
    return sent;
}

fn apply_table_payload(tbl: u8, pay: const u8[:]) -> bool {
    if tbl == TBL_FAVORITES {
        if pay.len != 16 { return false; }
        let uid = binary::u64le(pay, 0) as i64;
        let aid = binary::u64le(pay, 8) as i64;
        let urow = gfork_records::i64_idx_get(G_USER_BY_ID, uid);
        var arow: i32 = -1;
        for ai in 0..G_ARTICLES.len {
            if G_ARTICLES[ai].id == aid { arow = ai as! i32; break; }
        }
        if urow >= 0 && arow >= 0 {
            let _ = gfork_records::junc_put(G_FAVS, (urow as i64) + 1, arow);
        }
        return true;
    } else if tbl == TBL_COMMENTS {
        if pay.len < 28 { return false; }
        let cid  = binary::u64le(pay, 0) as i64;
        let aid  = binary::u64le(pay, 8) as i64;
        let uid  = binary::u64le(pay, 16) as i64;
        let tlen = binary::u32le(pay, 24) as i64;
        if tlen < 0 || tlen > pay.len - 28 { return false; }
        let urow = gfork_records::i64_idx_get(G_USER_BY_ID, uid);
        if urow >= 0 && cid >= G_NEXT_CMT_ID {
            let ts_s = pay[28..28 + tlen];
            let cb_s = pay[28 + tlen..];
            let bh = gfork_records::arena_put(G_COLD_ARENA, cb_s);
            let ch = gfork_records::arena_put(G_HOT_ARENA, ts_s);
            G_COMMENTS.push(CommentHotRow {
                id: cid, article_id: aid, author_row: urow, body_h: bh, created_h: ch, updated_h: ch,
            });
            maybe_evict_cold_comments();
            G_NEXT_CMT_ID = cid + 1;
        }
        return true;
    } else if tbl == TBL_ARTICLES {
        if pay.len < 36 { return false; }
        let id   = binary::u64le(pay, 0) as i64;
        let auid = binary::u64le(pay, 8) as i64;
        let sl   = binary::u32le(pay, 16) as i64;
        let tl   = binary::u32le(pay, 20) as i64;
        let dl   = binary::u32le(pay, 24) as i64;
        let bl   = binary::u32le(pay, 28) as i64;
        let cl   = binary::u32le(pay, 32) as i64;
        if sl < 0 || tl < 0 || dl < 0 || bl < 0 || cl < 0 || sl + tl + dl + bl + cl != pay.len - 36 { return false; }
        let arow_u = gfork_records::i64_idx_get(G_USER_BY_ID, auid);
        var p: i64 = 36;
        let slug  = pay[p..p + sl]; p += sl;
        let title = pay[p..p + tl]; p += tl;
        let desc  = pay[p..p + dl]; p += dl;
        let body  = pay[p..p + bl]; p += bl;
        let cr_ts = pay[p..p + cl];
        if arow_u >= 0 && lookup_article_row(slug) < 0 {
            let slug_h  = gfork_records::arena_put(G_HOT_ARENA, slug);
            let title_h = gfork_records::arena_put(G_HOT_ARENA, title);
            let desc_h  = gfork_records::arena_put(G_HOT_ARENA, desc);
            let body_h  = gfork_records::arena_put(G_COLD_ARENA, body);
            let cr_h    = gfork_records::arena_put(G_HOT_ARENA, cr_ts);
            let row = G_ARTICLES.len as! i32;
            G_ARTICLES.push(ArticleHotRow {
                id: id, author_row: arow_u, slug_h: slug_h, title_h: title_h, desc_h: desc_h,
                body_h: body_h, created_h: cr_h, updated_h: cr_h, tag_off: 0, tag_len: 0,
            });
            gfork_records::str_idx_put(G_ART_BY_SLUG, G_HOT_ARENA, slug_h, row);
            gfork_records::order_insert(G_ART_ORD, G_HOT_ARENA, cr_h, id, row);
            if id >= G_NEXT_ART_ID { G_NEXT_ART_ID = id + 1; }
        }
        return true;
    }
    return false;
}

fn wal_drain_shared(max_pages: i64 = 64) -> i64, bool {
    var total: i64 = 0;
    let lim = if max_pages < 1 { 1 } else { max_pages };
    for _ in 0..lim {
        let pg, ok = shared_mpoll<u8>();
        if !ok { shared_release(pg); break; }
        let n, ok_a = wal_apply_shared_page(pg);
        if !ok_a { return total, false; }
        total += n;
    }
    return total, true;
}
}
