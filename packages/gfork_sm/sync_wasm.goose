// Stage 47D: Single-Codebase Local-First Verified Sync (`packages/gfork_sm/sync_wasm.goose`).
// Compiles identically to BOTH native server (`GforkCore` + `DirectIoRing`/`SimBlockDev`) AND
// `<200 KiB` browser `wasm32` (`GforkCore` + `OpfsBlockDev`), reconciling offline WAL deltas
// via clamped-HLC monotone CRDT join (CALM Concern #8) or strict server-LSN optimistic rebase,
// while maintaining O(Δ) incremental DBSP `#view` counters with zero full scans.
namespace sync_wasm;

import sim, binary, blake3, storage_sim, gfork_core;
import gfork_crdt from "../gfork_crdt";

const TODO_TABLE_ID:   u8  = 1;
const DELTA_MAGIC:     u32 = 0x44474653; // "SFGD" LE
const MAX_DELTA_ITEMS: i64 = 16384;
const MAX_TITLE_BYTES: i64 = 512;

struct TodoItem {
    id:      u64 = 0,
    hlc:     u64 = 0,
    replica: u16 = 0,
    done:    u8  = 0,
    deleted: u8  = 0,
    t_off:   i64 = 0,
    t_len:   i64 = 0,
    lsn:     u64 = 0,
}

// Incremental O(Δ) DBSP `#view` projection maintained on every local write or synced delta.
struct TodoViewDelta {
    total_live: i64 = 0,
    active_cnt: i64 = 0,
    done_cnt:   i64 = 0,
    delta_ops:  i64 = 0,
}

root struct LocalSyncState {
    hlc:          u64           = 0,
    server_lsn:   u64           = 0,
    replica_id:   u16           = 1,
    items:        TodoItem[>..] = [],
    titles:       u8[>..]       = [],
    view:         TodoViewDelta = TodoViewDelta {},
    rebased_cnt:  i64           = 0,
    rejected_hlc: i64           = 0,
}

pure fn hlc_wins(new_hlc: u64, new_rep: u16, cur_hlc: u64, cur_rep: u16) -> bool {
    if new_hlc > cur_hlc { return true; }
    if new_hlc < cur_hlc { return false; }
    return new_rep > cur_rep;
}

fn find_item(e: const LocalSyncState&, id: u64) -> i64 {
    for i in 0..e.items.len {
        if e.items[i].id == id { return i; }
    }
    return -1;
}

fn encode_todo_key(id: u64, out: u8[>..]&) {
    out.clear();
    out.append("t:");
    var b: u8[8] = [0; 8];
    binary::put_u64le(b[..], 0, id);
    out.append(b[..]);
}

fn encode_todo_val(it: TodoItem, title: const u8[:], out: u8[>..]&) {
    out.clear();
    var hdr: u8[16] = [0; 16];
    binary::put_u64le(hdr[..], 0, it.hlc);
    binary::put_u16le(hdr[..], 8, it.replica);
    hdr[10] = it.done;
    hdr[11] = it.deleted;
    binary::put_u32le(hdr[..], 12, title.len as! u32);
    out.append(hdr[..]);
    out.append(title);
}

fn decode_todo_val(raw: const u8[:], out: TodoItem&, title_out: u8[>..]&) -> bool {
    if raw.len < 16 { return false; }
    out.hlc = binary::u64le(raw, 0);
    out.replica = binary::u16le(raw, 8);
    out.done = raw[10];
    out.deleted = raw[11];
    let tlen = binary::u32le(raw, 12) as i64;
    if tlen < 0 || tlen > MAX_TITLE_BYTES || 16 + tlen != raw.len { return false; }
    title_out.clear();
    title_out.append(raw[16..16 + tlen]);
    return true;
}

// Incremental O(Δ) DBSP view maintenance: adjusts active/done/live counts in O(1) per transition.
fn view_apply_transition(v: TodoViewDelta&, had_prev: bool, prev_del: u8, prev_done: u8,
                         new_del: u8, new_done: u8) {
    if had_prev && prev_del == 0 {
        v.total_live -= 1;
        if prev_done != 0 { v.done_cnt -= 1; } else { v.active_cnt -= 1; }
    }
    if new_del == 0 {
        v.total_live += 1;
        if new_done != 0 { v.done_cnt += 1; } else { v.active_cnt += 1; }
    }
    v.delta_ops += 1;
}

fn reset_state(e: LocalSyncState&, replica_id: u16) {
    e.replica_id = if replica_id == 0 { 1 } else { replica_id };
    e.hlc = 0;
    e.server_lsn = 0;
    e.rebased_cnt = 0;
    e.rejected_hlc = 0;
    e.items.clear();
    e.titles.clear();
    e.view = TodoViewDelta {};
}

fn apply_recovered_kv(e: LocalSyncState&, k: const u8[:], v: const u8[:], lsn: u64, tmp_t: u8[>..]&) {
    if k.len != 10 || k[0] != 't' || k[1] != ':' { return; }
    let id = binary::u64le(k, 2);
    var it = TodoItem { id: id, lsn: lsn };
    if !decode_todo_val(v, it, tmp_t) { return; }
    let idx = find_item(e, id);
    if idx >= 0 {
        let cur = e.items[idx];
        if !hlc_wins(it.hlc, it.replica, cur.hlc, cur.replica) { return; }
        view_apply_transition(e.view, true, cur.deleted, cur.done, it.deleted, it.done);
    } else {
        view_apply_transition(e.view, false, 1, 0, it.deleted, it.done);
    }
    it.t_off = e.titles.len;
    it.t_len = tmp_t.len;
    e.titles.append(tmp_t[..]);
    if it.hlc > e.hlc { e.hlc = it.hlc; }
    if idx >= 0 { e.items[idx] = it; }
    else { e.items.push(it); }
}

fn rebuild_index_from_core<D>(e: LocalSyncState&, core: const gfork_core::GforkCore&, dev: D&, s: sim::Sim&) {
    e.items.clear();
    e.titles.clear();
    e.view = TodoViewDelta {};
    var tmp_t: u8[>..] = [];
    // 1. Replay BLAKE3-verified Cold segments first so post-WAL-rotation durable todo items are always recovered!
    if core.cold_segs.len > 0 {
        var seg_buf: u8[>..] = [];
        var c_recs: gfork_core::KvRec[>..] = [];
        var c_arena: u8[>..] = [];
        for seg in core.cold_segs {
            let r = gfork_core::bio_read(dev, s, seg.disk_off as i64, seg.disk_len, seg_buf);
            if !storage_sim::io_ok(r) { continue; }
            if !gfork_core::decode_cold_segment(seg_buf[..], seg.digest, c_recs, c_arena) { continue; }
            for rec in c_recs {
                if rec.table_id == TODO_TABLE_ID && !rec.deleted {
                    let k = c_arena[rec.k_off..rec.k_off + rec.k_len];
                    let v = c_arena[rec.v_off..rec.v_off + rec.v_len];
                    apply_recovered_kv(e, k, v, rec.lsn, tmp_t);
                }
            }
        }
    }
    // 2. Replay Hot RAM nodes recovered from the active WAL tail!
    for slot in core.hot_nodes {
        if !slot.active || slot.deleted || slot.table_id != TODO_TABLE_ID { continue; }
        let k = core.kv_arena[slot.k_off..slot.k_off + slot.k_len];
        let v = core.kv_arena[slot.v_off..slot.v_off + slot.v_len];
        apply_recovered_kv(e, k, v, slot.lsn, tmp_t);
    }
}

fn open_opfs(e: LocalSyncState&, core: gfork_core::GforkCore&, dev: storage_sim::OpfsBlockDev&,
             s: sim::Sim&, replica_id: u16, create_fresh: bool = true,
             in_ram_fallback: bool = false, disk_cap_bytes: i64 = 4194304,
             wal_zone_bytes: i64 = 1048576) -> bool {
    reset_state(e, replica_id);
    let cfg = gfork_core::CoreConfig {
        wal_zone_bytes: wal_zone_bytes,
        disk_cap_bytes: disk_cap_bytes,
        n_workers: 1,
        ..
    };
    if !gfork_core::open_opfs(core, dev, s, 0, cfg, create_fresh, in_ram_fallback) {
        return false;
    }
    if !create_fresh {
        rebuild_index_from_core(e, core, dev, s);
    }
    return true;
}

fn ensure_wal_room<D>(core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&) -> bool {
    if core.wal_tail_off as i64 >= (core.cfg.wal_zone_bytes * 5) / 8 {
        gfork_core::freeze_warm(core);
        if !gfork_core::flush_cold(core, dev, s) { return false; }
        if !gfork_core::rotate_wal(core, dev, s) { return false; }
    }
    return true;
}

fn apply_record_internal<D>(e: LocalSyncState&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                            id: u64, title: const u8[:], done: u8, deleted: u8,
                            rec_hlc: u64, rec_rep: u16, persist: bool) -> u64, bool {
    if title.len > MAX_TITLE_BYTES { return 0, false; }
    let idx = find_item(e, id);
    if idx >= 0 {
        let cur = e.items[idx];
        if !hlc_wins(rec_hlc, rec_rep, cur.hlc, cur.replica) {
            return cur.lsn, true;
        }
    }

    var it = TodoItem {
        id: id,
        hlc: rec_hlc,
        replica: rec_rep,
        done: done,
        deleted: deleted,
        t_off: 0,
        t_len: title.len,
        lsn: core.bounds.tail,
    };

    // Persist FIRST before mutating in-memory `e.view`, `e.titles`, or `e.items` (no partial-failure view corruption!).
    var lsn: u64 = core.bounds.tail;
    if persist {
        if !ensure_wal_room(core, dev, s) { return 0, false; }
        var kb: u8[>..] = [];
        var vb: u8[>..] = [];
        encode_todo_key(id, kb);
        encode_todo_val(it, title, vb);
        let new_lsn, ok = gfork_core::put(core, dev, s, TODO_TABLE_ID, kb[..], vb[..], rec_hlc);
        if !ok { return 0, false; }
        lsn = new_lsn;
        it.lsn = new_lsn;
    }

    if idx >= 0 {
        let cur = e.items[idx];
        view_apply_transition(e.view, true, cur.deleted, cur.done, deleted, done);
    } else {
        view_apply_transition(e.view, false, 1, 0, deleted, done);
    }
    it.t_off = e.titles.len;
    e.titles.append(title);
    if idx >= 0 { e.items[idx] = it; }
    else { e.items.push(it); }
    return lsn, true;
}

fn upsert_local<D>(e: LocalSyncState&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                   id: u64, title: const u8[:], done: bool, deleted: bool, phys_ms: u64) -> u64, bool {
    let next_hlc, ok_t = gfork_crdt::hlc_tick(e.hlc, phys_ms);
    if !ok_t { return 0, false; }
    e.hlc = next_hlc;
    return apply_record_internal(e, core, dev, s, id, title, if done { 1 } else { 0 },
                                 if deleted { 1 } else { 0 }, next_hlc, e.replica_id, true);
}

// Export all records modified after `since_lsn` into a deterministic binary delta frame.
fn export_delta(e: const LocalSyncState&, committed_lsn: u64, since_lsn: u64, out: u8[>..]&) -> i64 {
    out.clear();
    var cnt: i64 = 0;
    for it in e.items {
        if it.lsn > since_lsn { cnt += 1; }
    }
    var hdr: u8[16] = [0; 16];
    binary::put_u32le(hdr[..], 0, DELTA_MAGIC);
    binary::put_u32le(hdr[..], 4, cnt as! u32);
    binary::put_u64le(hdr[..], 8, committed_lsn);
    out.append(hdr[..]);

    var rec: u8[24] = [0; 24];
    for it in e.items {
        if it.lsn <= since_lsn { continue; }
        binary::put_u64le(rec[..], 0, it.id);
        binary::put_u64le(rec[..], 8, it.hlc);
        binary::put_u16le(rec[..], 16, it.replica);
        rec[18] = it.done;
        rec[19] = it.deleted;
        binary::put_u32le(rec[..], 20, it.t_len as! u32);
        out.append(rec[..]);
        out.append(e.titles[it.t_off..it.t_off + it.t_len]);
    }
    return cnt;
}

// Reconcile remote delta frame (rejecting poisoned future HLCs > +5s via `gfork_crdt::hlc_recv`).
fn apply_delta<D>(e: LocalSyncState&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                  delta: const u8[:], phys_ms: u64) -> i64, bool {
    if delta.len < 16 { return 0, false; }
    if binary::u32le(delta, 0) != DELTA_MAGIC { return 0, false; }
    let cnt = binary::u32le(delta, 4) as i64;
    let remote_lsn = binary::u64le(delta, 8);
    if cnt < 0 || cnt > MAX_DELTA_ITEMS { return 0, false; }

    var off: i64 = 16;
    var applied: i64 = 0;
    for _ in 0..cnt {
        if off + 24 > delta.len { return applied, false; }
        let id = binary::u64le(delta, off);
        let r_hlc = binary::u64le(delta, off + 8);
        let r_rep = binary::u16le(delta, off + 16);
        let done = delta[off + 18];
        let deleted = delta[off + 19];
        let tlen = binary::u32le(delta, off + 20) as i64;
        off += 24;
        if tlen < 0 || tlen > MAX_TITLE_BYTES || off + tlen > delta.len { return applied, false; }
        let title = delta[off..off + tlen];
        off += tlen;

        let new_hlc, hlc_ok = gfork_crdt::hlc_recv(e.hlc, r_hlc, phys_ms);
        if !hlc_ok {
            e.rejected_hlc += 1;
            continue;
        }
        e.hlc = new_hlc;
        let _, ok = apply_record_internal(e, core, dev, s, id, title, done, deleted, r_hlc, r_rep, true);
        if !ok { return applied, false; }
        applied += 1;
    }
    if remote_lsn > e.server_lsn { e.server_lsn = remote_lsn; }
    return applied, true;
}

fn rebase_against_server<D>(e: LocalSyncState&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                            server_delta: const u8[:], phys_ms: u64) -> i64, bool {
    let applied, ok = apply_delta(e, core, dev, s, server_delta, phys_ms);
    if !ok { return 0, false; }
    e.rebased_cnt += 1;
    return applied, true;
}

// Order-independent canonical BLAKE3-64 state digest (sorts by `id`) proving 0 divergence!
fn state_hash(e: const LocalSyncState&) -> u64 {
    var order: i64[>..] = [];
    for i in 0..e.items.len { order.push(i); }
    for i in 1..order.len {
        let key_idx = order[i];
        let key_id = e.items[key_idx].id;
        var j = i - 1;
        while j >= 0 && e.items[order[j]].id > key_id {
            order[j + 1] = order[j];
            j -= 1;
        }
        order[j + 1] = key_idx;
    }
    var buf: u8[>..] = [];
    var rec: u8[24] = [0; 24];
    for idx in order {
        let it = e.items[idx];
        binary::put_u64le(rec[..], 0, it.id);
        binary::put_u64le(rec[..], 8, it.hlc);
        binary::put_u16le(rec[..], 16, it.replica);
        rec[18] = it.done;
        rec[19] = it.deleted;
        binary::put_u32le(rec[..], 20, it.t_len as! u32);
        buf.append(rec[..]);
        buf.append(e.titles[it.t_off..it.t_off + it.t_len]);
    }
    let h = blake3::hash(buf[..]);
    return binary::u64le(h[..], 0);
}
