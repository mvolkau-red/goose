// Stage 47D: Single-Codebase Local-First Verified Todo & KV Engine (`examples/local_first_todo_sync/todo_engine.goose`).
// Compiles identically to BOTH native server AND `<200 KiB` browser `wasm32` reactor (`--target wasm32-wasi --shared --flat-c-abi`)!
// Backed by `GforkCore` over `OpfsBlockDev` (`FileSystemSyncAccessHandle`, 0 IndexedDB, 0 COOP/COEP).
import std, os, sim, dictionary, storage_sim, gfork_core, gfork_sm.sync_wasm;

var g_state = sync_wasm::LocalSyncState {};
var g_core = gfork_core::GforkCore {};
var g_dev = storage_sim::OpfsBlockDev {};
var g_sim = sim::Sim {};
var g_out_buf: u8[>..] = [];
var g_delta_buf: u8[>..] = [];

pure fn clamp_disk_kib(kib: i64) -> i64
ensures result >= 1 && result <= 1048576 {
    return if kib <= 0 { 4096 } else if kib > 1048576 { 1048576 } else { kib };
}

export fn db_open(replica_id: u32, create_fresh: bool, in_ram_fallback: bool, disk_cap_kib: i64) -> bool {
    let clamped_kib = clamp_disk_kib(disk_cap_kib);
    let cap = clamped_kib * 1024;
    let wal = if cap >= 4194304 { cap / 2 } else if cap >= 1048576 { 524288 } else { 131072 };
    return sync_wasm::open_opfs(g_state, g_core, g_dev, g_sim, replica_id as! u16, create_fresh, in_ram_fallback, cap, wal);
}

fn maybe_rotate_wal() -> bool {
    if g_core.wal_tail_off as i64 >= (g_core.cfg.wal_zone_bytes * 5) / 8 {
        // NEVER skip fsync barriers during Cold flush + WAL rotation (prevents zeroed-WAL data loss)!
        let prev_defer = g_dev.defer_flush;
        g_dev.defer_flush = false;
        if !storage_sim::io_ok(storage_sim::opfs_fsync_force(g_dev, g_sim)) {
            g_dev.defer_flush = prev_defer;
            return false;
        }
        gfork_core::freeze_warm(g_core);
        if !gfork_core::flush_cold(g_core, g_dev, g_sim) {
            g_dev.defer_flush = prev_defer;
            return false;
        }
        if !gfork_core::rotate_wal(g_core, g_dev, g_sim) {
            g_dev.defer_flush = prev_defer;
            return false;
        }
        g_dev.defer_flush = prev_defer;
    }
    return true;
}

export fn db_is_ram_fallback() -> bool {
    return g_dev.in_ram_fallback;
}

export fn db_put(key: const u8[:], val: const u8[:]) -> u64 {
    if !maybe_rotate_wal() { return 0; }
    let lsn, ok = gfork_core::put(g_core, g_dev, g_sim, 0, key, val, 0);
    return if ok { lsn } else { 0 };
}

export fn db_get(key: const u8[:]) -> const u8[:] {
    g_out_buf.clear();
    let found, ok = gfork_core::get(g_core, g_dev, g_sim, 0, key, g_out_buf);
    return if found && ok { g_out_buf[..] } else { "" };
}

// Group-commit durable batch ingest of `count` KV rows (coalesces OPFS flush to ONE durable barrier!).
export fn db_put_batch_n(base_id: i64, count: i64) -> u64 {
    if count <= 0 { return g_core.bounds.tail; }
    var done: i64 = 0;
    var kbuf: u8[>..] = [];
    var vbuf: u8[>..] = [];
    let prev_defer = g_dev.defer_flush;
    g_dev.defer_flush = true;
    while done < count {
        if !maybe_rotate_wal() { g_dev.defer_flush = prev_defer; return 0; }
        let chunk = if count - done > 60 { 60 } else { count - done };
        for i in 0..chunk {
            let id = base_id + done + i;
            kbuf.clear();
            format(kbuf, "k:", id);
            vbuf.clear();
            format(vbuf, "payload-row-", id, "-v1");
            if !gfork_core::enqueue_put(g_core, 0, 0, kbuf[..], vbuf[..], id as! u64) {
                g_dev.defer_flush = prev_defer;
                return 0;
            }
        }
        let cr = gfork_core::commit_batch(g_core, g_dev, g_sim);
        if !cr.ok { g_dev.defer_flush = prev_defer; return 0; }
        done += chunk;
    }
    g_dev.defer_flush = prev_defer;
    if !storage_sim::io_ok(storage_sim::opfs_fsync_force(g_dev, g_sim)) { return 0; }
    return g_core.bounds.tail;
}

// Fast in-WASM point-get benchmark helper (zero per-call postMessage IPC overhead!).
export fn db_get_bench_n(count: i64, mod_n: i64) -> i64 {
    if count <= 0 || mod_n <= 0 { return 0; }
    var kbuf: u8[>..] = [];
    var vbuf: u8[>..] = [];
    var hits: i64 = 0;
    for i in 0..count {
        kbuf.clear();
        format(kbuf, "k:", (i * 7) % mod_n);
        vbuf.clear();
        let found, ok = gfork_core::get(g_core, g_dev, g_sim, 0, kbuf[..], vbuf);
        if found && ok && vbuf.len > 0 { hits += 1; }
    }
    return hits;
}

export fn db_set_defer_flush(defer_on: bool) {
    g_dev.defer_flush = defer_on;
}

export fn db_flush_now() -> bool {
    return storage_sim::io_ok(storage_sim::opfs_fsync_force(g_dev, g_sim));
}

// Fast range/prefix scan over live KV entries in table 0 (Hot + Warm + Cold segments!).
export fn db_scan_count(prefix: const u8[:]) -> i64 {
    var n: i64 = 0;
    for slot in g_core.hot_nodes {
        if !slot.active || slot.deleted || slot.table_id != 0 { continue; }
        if prefix.len == 0 {
            n += 1;
        } else if slot.k_len >= prefix.len {
            let k = g_core.kv_arena[slot.k_off..slot.k_off + prefix.len];
            if k == prefix { n += 1; }
        }
    }
    if g_core.cold_segs.len > 0 {
        // Scan Cold segments newest-to-oldest, deduplicating keys & respecting Hot/Cold tombstones!
        var seen_cold: dictionary<u64, bool> = dictionary<u64, bool> {};
        var seg_buf: u8[>..] = [];
        var c_recs: gfork_core::KvRec[>..] = [];
        var c_arena: u8[>..] = [];
        var si = g_core.cold_segs.len - 1;
        while si >= 0 {
            let seg = g_core.cold_segs[si];
            si -= 1;
            let r = storage_sim::opfs_read_block(g_dev, g_sim, seg.disk_off as i64, seg.disk_len, seg_buf);
            if !storage_sim::io_ok(r) { continue; }
            if !gfork_core::decode_cold_segment(seg_buf[..], seg.digest, c_recs, c_arena) { continue; }
            var ri = c_recs.len - 1;
            while ri >= 0 {
                let rec = c_recs[ri];
                ri -= 1;
                if rec.table_id != 0 { continue; }
                let k = c_arena[rec.k_off..rec.k_off + rec.k_len];
                // Check Hot (including deleted tombstones!) first
                if gfork_core::arena_index_find(g_core.hot_buckets, g_core.hot_nodes[..], g_core.kv_arena[..], 0, k, true) >= 0 {
                    continue;
                }
                let kh = gfork_core::key_hash64(0, k);
                if ::get(seen_cold, kh) != null { continue; }
                let _ = seen_cold.insert(kh, true);
                if !rec.deleted && (prefix.len == 0 || (k.len >= prefix.len && k[..prefix.len] == prefix)) {
                    n += 1;
                }
            }
        }
    }
    return n;
}

export fn todo_upsert(id: u64, title: const u8[:], done: bool, deleted: bool, phys_ms: u64) -> u64 {
    if !maybe_rotate_wal() { return 0; }
    let lsn, ok = sync_wasm::upsert_local(g_state, g_core, g_dev, g_sim, id, title, done, deleted, phys_ms);
    return if ok { lsn } else { 0 };
}

export fn todo_export_delta(since_lsn: u64) -> const u8[:] {
    let _ = sync_wasm::export_delta(g_state, g_core.bounds.tail, since_lsn, g_delta_buf);
    return g_delta_buf[..];
}

export fn todo_apply_delta(delta: const u8[:], phys_ms: u64) -> i64 {
    let prev_defer = g_dev.defer_flush;
    g_dev.defer_flush = false;
    if prev_defer && !storage_sim::io_ok(storage_sim::opfs_fsync_force(g_dev, g_sim)) {
        g_dev.defer_flush = prev_defer;
        return -1;
    }
    if !maybe_rotate_wal() {
        g_dev.defer_flush = prev_defer;
        return -1;
    }
    let applied, ok = sync_wasm::apply_delta(g_state, g_core, g_dev, g_sim, delta, phys_ms);
    g_dev.defer_flush = prev_defer;
    return if ok { applied } else { -1 };
}

export fn db_view_active() -> i64 { return g_state.view.active_cnt; }
export fn db_view_done() -> i64 { return g_state.view.done_cnt; }
export fn db_view_total() -> i64 { return g_state.view.total_live; }
export fn todo_state_hash() -> u64 { return sync_wasm::state_hash(g_state); }
export fn db_stats_lsn() -> u64 { return g_core.bounds.tail; }
export fn db_stats_writes() -> i64 { return g_dev.writes; }
export fn db_stats_flushes() -> i64 { return g_dev.flushes; }
