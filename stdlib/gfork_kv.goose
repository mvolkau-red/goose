// Stage 34B: Share-Nothing Sharded `GforkKV` Engine (`stdlib/gfork_kv.goose`).
//
// Starts with 1 VSR group = 1 scalar monotonic `lsn: u64` (90% single-group default) and
// scales cleanly to 1..60 `#align(128)` CachePadded Virtual Shards (1:1 mapped to GforkCore
// table IDs 1..60) over `GforkCore`'s 3-Zone Hybrid Log (Hot -> Warm -> Cold `O_DIRECT`
// BLAKE3 segments), with:
//   - Power-of-two flat open-addressed hash table + zero-copy hot `const u8[:]` arena reads
//     and 8-in-flight `ilp::prefetch_pipeline` MLP `mget` batch lookups
//   - Optional `ordered = true` sorted key-index (`select`/cmov binary search, 0 value duplication)
//   - Tunable `Durability::{ QuorumSync, AsyncWal, Volatile }` (default `QuorumSync`)
//   - Opt-in `tamper_evident = true` (`merkle_log` `kv_get_verified` / `kv_verify_consistency`)
//   - `StrPat`-style pattern pub/sub `kv_watch_pattern("orders/$${region}/$${id}", from_lsn)`
//   - Durable `_cursors/<group>`, thin `_dlq/<group>/<lsn>` poison-pill quarantine/replay,
//     and `_idem/<key>` atomic idempotency-key helpers
//   - Cross-shard Durable-Intent 2PC (`gfork_2pc`) with monotone Lamport `commit_ts`
//   - Total-Cluster-Annihilation PITR DR with authenticated WAL chain + witnessed MMR root
import std, os, sim, binary, blake3, storage_sim, gfork_core, merkle_log, gfork_2pc, ilp;

namespace gfork_kv;

const MAX_SHARDS:  i64 = 60; // Exact 1:1 mapping to GforkCore table IDs 1..60 (61=stream, 62=2PC, 63=cursors)
const HASH_EMPTY:  u64 = 0;
const TX_TABLE_ID: u8  = gfork_core::TX_TABLE_ID;

enum Durability {
    QuorumSync,  // Durable CRC32C WAL fsync (+ VSR quorum in multi-node clusters)
    AsyncWal,    // shortcut: single-node V1 uses fsync-per-batch WAL; Stage 34C/35 batches async group-commit
    Volatile,    // Pure in-memory Hot RAM cache (0 disk I/O)
    S3BatchSync, // Opt-in durable local WAL + synchronous S3 micro-batch replication (`packages/gfork_cluster/s3_dr.goose`)
}

struct KvConfig {
    n_shards:       i64        = 1,
    durability:     Durability = Durability.QuorumSync,
    ordered:        bool       = false,
    tamper_evident: bool       = false,
    wal_zone_bytes:   i64        = 131072,
    disk_cap_bytes:   i64        = 524288,
    pin_cores:        bool       = false,
    max_watch_events: i64        = 4096, // Bounded watch ring cap on WAL rotation (0 = prune strictly to `min_retained_lsn`)
}

// Each virtual shard header occupies its own 128-byte cache-line pair (zero false sharing).
#align(128)
struct ShardHeader {
    shard_id:   i64 = 0,
    shard_lsn:  u64 = 0,
    commit_ts:  u64 = 0,
    puts:       i64 = 0,
    gets:       i64 = 0,
    hits:       i64 = 0,
    cold_reads: i64 = 0,
    tx_commits: i64 = 0,
    tx_aborts:  i64 = 0,
}

struct KvEntry {
    shard_id:  i64  = 0,
    key_off:   i64  = 0,
    key_len:   i64  = 0,
    val_off:   i64  = 0,
    val_len:   i64  = 0,
    lsn:       u64  = 0,
    commit_ts: u64  = 0,
    hash:      u64  = 0,
    tomb:           bool = false,
    is_cold:        bool = false,
    prep_tx:        u64  = 0, // Non-zero while locked by an active 2PC Preparing transaction
    expire_wall_ns: i64  = 0, // Optional lazy key TTL (0 = never expires; 0% tax on non-TTL keys)
}

struct KvBatchOp {
    is_del:  bool = false,
    key_off: i64  = 0,
    key_len: i64  = 0,
    val_off: i64  = 0,
    val_len: i64  = 0,
}

root struct KvBatch {
    ops: KvBatchOp[>..] = [],
    buf: u8[>..]        = [],
}

fn batch_clear(b: KvBatch&) {
    b.ops.clear();
    b.buf.clear();
}

fn batch_put(b: KvBatch&, key: const u8[:], val: const u8[:]) {
    let ko = b.buf.len;
    b.buf.append(key);
    let vo = b.buf.len;
    b.buf.append(val);
    b.ops.push(KvBatchOp { is_del: false, key_off: ko, key_len: key.len, val_off: vo, val_len: val.len });
}

fn batch_del(b: KvBatch&, key: const u8[:]) {
    let ko = b.buf.len;
    b.buf.append(key);
    b.ops.push(KvBatchOp { is_del: true, key_off: ko, key_len: key.len, val_off: 0, val_len: 0 });
}

// ============================================================================
// Core Helpers: Hashing, Sharding, Pattern Matching, Branchless Comparison
// ============================================================================

pure fn kv_hash64(key: const u8[:]) -> u64 {
    var h: u64 = 14695981039346656037;
    for b in key {
        h ^= b;
        h *= 1099511628211;
    }
    return if h == HASH_EMPTY { 1 } else { h };
}

pure fn kv_shard_of(key: const u8[:], n_shards: i64) -> i64 {
    if n_shards <= 1 { return 0; }
    let h = kv_hash64(key);
    return (h % (n_shards as! u64)) as i64;
}

pure fn kv_table_id(shard_id: i64) -> u8 {
    let clamped = clamp(shard_id, 0, MAX_SHARDS - 1);
    return (clamped + 1) as! u8;
}

pure fn bytes_cmp(a: const u8[:], b: const u8[:]) -> i64 {
    let n = min(a.len, b.len);
    for i in 0..n {
        if a[i] != b[i] { return (a[i] as i64) - b[i]; }
    }
    return a.len - b.len;
}

pure fn kv_match_pattern(pattern: const u8[:], key: const u8[:]) -> bool {
    var pi: i64 = 0;
    var ki: i64 = 0;
    while pi < pattern.len {
        if pattern[pi] == '*' && pi + 1 == pattern.len { return true; }
        if pi + 2 < pattern.len && pattern[pi] == '$' && pattern[pi + 1] == '{' {
            var pe = pi + 2;
            while pe < pattern.len && pattern[pe] != '}' { pe += 1; }
            if pe >= pattern.len { return false; }
            let delim: u8 = if pe + 1 < pattern.len { pattern[pe + 1] } else { '/' };
            let ks = ki;
            while ki < key.len && key[ki] != delim { ki += 1; }
            if ki == ks { return false; }
            pi = pe + 1;
            continue;
        }
        if ki >= key.len || pattern[pi] != key[ki] { return false; }
        pi += 1;
        ki += 1;
    }
    return ki == key.len;
}

// ============================================================================
// Main `GforkKV` State Structure (Idiomatic Non-Nested Root Struct)
// ============================================================================

root struct GforkKV {
    cfg:        KvConfig                   = KvConfig {},
    hdrs:       ShardHeader[60]            = [ShardHeader {}; 60],
    global_lsn:    u64                        = 0,
    lamport_ts:    u64                        = 0,
    s3_synced_lsn: u64                        = 0,
    now_wall_ns:   i64                        = 0,
    // Hot power-of-two flat open-addressed SwissTable-style index
    tab_cap:    i64                        = 0,
    tab_mask:   i64                        = 0,
    tab_used:   i64                        = 0,
    tab_h:      u64[>..]                   = [],
    tab_ent:    i64[>..]                   = [],
    // Dense KV entry table + grow-only byte arena (zero-copy Hot/Warm reads + watermark compaction!)
    ents:             KvEntry[>..]         = [],
    arena:            u8[>..]              = [],
    live_arena_bytes: i64                  = 0,
    arena_gen:        u64                  = 0,
    // Optional 2-level ordered index (`ordered == true`: L1 sorted dir + L2 128-slot leaf blocks!)
    ord_dir_blk:      i64[>..]             = [],
    ord_dir_min:      i64[>..]             = [],
    ord_leaf_len:     i64[>..]             = [],
    ord_leaf_ents:    i64[>..]             = [],
    // Event ring for `kv_watch_pattern`: stores `(lsn, entry_idx)` in commit order
    ev_lsn:     u64[>..]                   = [],
    ev_ent:     i64[>..]                   = [],
    // Tamper-evident leaf digests aligned 1:1 with `MerkleLog` leaf indices
    leaf_dig:   u8[32][>..]                = [],
    // Staged 2PC writes (at most 1 active prepared txn staged per KV instance)
    staged_tx:  u64                        = 0,
    staged_idx: i64                        = -1,
    staged_ops: KvBatchOp[>..]             = [],
    staged_buf: u8[>..]                    = [],
}

fn kv_reset_mem(kv: GforkKV&, cfg_in: KvConfig, init_cap: i64 = 256) {
    var cfg = cfg_in;
    cfg.n_shards = clamp(cfg.n_shards, 1, MAX_SHARDS);
    kv.cfg = cfg;
    for i in 0..MAX_SHARDS {
        kv.hdrs[i] = ShardHeader { shard_id: i };
    }
    kv.global_lsn = 0;
    kv.lamport_ts = 0;
    kv.s3_synced_lsn = 0;
    kv.now_wall_ns = 0;
    var cap: i64 = 64;
    while cap < init_cap { cap <<= 1; }
    kv.tab_cap = cap;
    kv.tab_mask = cap - 1;
    kv.tab_used = 0;
    kv.tab_h.clear();
    kv.tab_h.resize(cap, HASH_EMPTY);
    kv.tab_ent.clear();
    kv.tab_ent.resize(cap, -1);
    kv.ents.clear();
    kv.arena.clear();
    kv.live_arena_bytes = 0;
    kv.arena_gen += 1;
    kv.ord_dir_blk.clear();
    kv.ord_dir_min.clear();
    kv.ord_leaf_len.clear();
    kv.ord_leaf_ents.clear();
    kv.ev_lsn.clear();
    kv.ev_ent.clear();
    kv.leaf_dig.clear();
    kv.staged_tx = 0;
    kv.staged_idx = -1;
    kv.staged_ops.clear();
    kv.staged_buf.clear();
    if cfg.pin_cores { let _ = pin_thread(0); }
}

// ============================================================================
// Hot Flat SwissTable Index & Optional Ordered Range Index (`select`/cmov)
// ============================================================================

pure fn entry_key(kv: const GforkKV&, ei: i64) -> const u8[:] {
    let e = kv.ents[ei];
    return kv.arena[e.key_off..e.key_off + e.key_len];
}

pure fn entry_val(kv: const GforkKV&, ei: i64) -> const u8[:] {
    let e = kv.ents[ei];
    return kv.arena[e.val_off..e.val_off + e.val_len];
}

fn kv_rehash(kv: GforkKV&, new_cap: i64) {
    let mask = new_cap - 1;
    var nh: u64[>..] = [];
    var ne: i64[>..] = [];
    nh.resize(new_cap, HASH_EMPTY);
    ne.resize(new_cap, -1);
    var used: i64 = 0;
    for i in 0..kv.tab_cap {
        let h = kv.tab_h[i];
        if h != HASH_EMPTY {
            let ei = kv.tab_ent[i];
            var slot = (h as! i64) & mask;
            while nh[slot] != HASH_EMPTY { slot = (slot + 1) & mask; }
            nh[slot] = h;
            ne[slot] = ei;
            used += 1;
        }
    }
    kv.tab_cap = new_cap;
    kv.tab_mask = mask;
    kv.tab_used = used;
    kv.tab_h.clear();
    kv.tab_h.append(nh[..]);
    kv.tab_ent.clear();
    kv.tab_ent.append(ne[..]);
}

fn kv_find_slot(kv: const GforkKV&, key: const u8[:], h: u64) -> i64 {
    let mask = kv.tab_mask;
    var slot = (h as! i64) & mask;
    for _ in 0..kv.tab_cap {
        let th = kv.tab_h[slot];
        if th == HASH_EMPTY { return -1; }
        if th == h {
            let ei = kv.tab_ent[slot];
            if ei >= 0 && entry_key(kv, ei) == key { return slot; }
        }
        slot = (slot + 1) & mask;
    }
    return -1;
}

const ORD_LEAF_CAP: i64 = 128;

// Level-1 directory search: rightmost block whose `min_key <= key` (clamped to 0).
pure fn kv_ord_find_dir(kv: const GforkKV&, key: const u8[:]) -> i64 {
    let n = kv.ord_dir_min.len;
    if n <= 1 { return 0; }
    var lo: i64 = 0;
    var hi: i64 = n;
    while lo < hi {
        let mid = lo + ((hi - lo) >> 1);
        let le = bytes_cmp(entry_key(kv, kv.ord_dir_min[mid]), key) <= 0;
        lo = select(le, mid + 1, lo);
        hi = select(le, hi, mid);
    }
    return if lo > 0 { lo - 1 } else { 0 };
}

// Branchless binary search inside one L2 leaf block `[base..base + len)` using `select` (`cmov`).
pure fn kv_ord_leaf_lb(kv: const GforkKV&, bi: i64, key: const u8[:]) -> i64 {
    let base = bi * ORD_LEAF_CAP;
    var lo: i64 = 0;
    var hi: i64 = kv.ord_leaf_len[bi];
    while lo < hi {
        let mid = lo + ((hi - lo) >> 1);
        let lt = bytes_cmp(entry_key(kv, kv.ord_leaf_ents[base + mid]), key) < 0;
        lo = select(lt, mid + 1, lo);
        hi = select(lt, hi, mid);
    }
    return lo;
}

fn kv_ord_alloc_leaf(kv: GforkKV&) -> i64 {
    let bi = kv.ord_leaf_len.len;
    kv.ord_leaf_len.push(0);
    let old = kv.ord_leaf_ents.len;
    kv.ord_leaf_ents.resize(old + ORD_LEAF_CAP, -1);
    return bi;
}

fn kv_ordered_insert(kv: GforkKV&, ei: i64) {
    if !kv.cfg.ordered { return; }
    if kv.ord_dir_blk.len == 0 {
        let bi = kv_ord_alloc_leaf(kv);
        kv.ord_leaf_ents[bi * ORD_LEAF_CAP] = ei;
        kv.ord_leaf_len[bi] = 1;
        kv.ord_dir_blk.push(bi);
        kv.ord_dir_min.push(ei);
        return;
    }
    let key = entry_key(kv, ei);
    let di = kv_ord_find_dir(kv, key);
    let bi = kv.ord_dir_blk[di];
    let base = bi * ORD_LEAF_CAP;
    let blen = kv.ord_leaf_len[bi];
    let pos = kv_ord_leaf_lb(kv, bi, key);
    if pos < blen && entry_key(kv, kv.ord_leaf_ents[base + pos]) == key {
        kv.ord_leaf_ents[base + pos] = ei;
        if pos == 0 { kv.ord_dir_min[di] = ei; }
        return;
    }
    if blen < ORD_LEAF_CAP {
        var i = blen;
        while i > pos {
            kv.ord_leaf_ents[base + i] = kv.ord_leaf_ents[base + i - 1];
            i -= 1;
        }
        kv.ord_leaf_ents[base + pos] = ei;
        kv.ord_leaf_len[bi] = blen + 1;
        if pos == 0 { kv.ord_dir_min[di] = ei; }
        return;
    }
    // Split full 128-entry leaf into two 64-entry halves, then insert into the matching half.
    let half = ORD_LEAF_CAP >> 1;
    let nbi = kv_ord_alloc_leaf(kv);
    let nbase = nbi * ORD_LEAF_CAP;
    for j in 0..half {
        kv.ord_leaf_ents[nbase + j] = kv.ord_leaf_ents[base + half + j];
    }
    kv.ord_leaf_len[bi] = half;
    kv.ord_leaf_len[nbi] = blen - half;
    if pos <= half {
        var i = half;
        while i > pos {
            kv.ord_leaf_ents[base + i] = kv.ord_leaf_ents[base + i - 1];
            i -= 1;
        }
        kv.ord_leaf_ents[base + pos] = ei;
        kv.ord_leaf_len[bi] = half + 1;
        if pos == 0 { kv.ord_dir_min[di] = ei; }
    } else {
        let rpos = pos - half;
        var i = kv.ord_leaf_len[nbi];
        while i > rpos {
            kv.ord_leaf_ents[nbase + i] = kv.ord_leaf_ents[nbase + i - 1];
            i -= 1;
        }
        kv.ord_leaf_ents[nbase + rpos] = ei;
        kv.ord_leaf_len[nbi] += 1;
    }
    let nmin = kv.ord_leaf_ents[nbase];
    kv.ord_dir_blk.push(nbi);
    kv.ord_dir_min.push(nmin);
    var k = kv.ord_dir_blk.len - 1;
    while k > di + 1 {
        kv.ord_dir_blk[k] = kv.ord_dir_blk[k - 1];
        kv.ord_dir_min[k] = kv.ord_dir_min[k - 1];
        k -= 1;
    }
    kv.ord_dir_blk[di + 1] = nbi;
    kv.ord_dir_min[di + 1] = nmin;
}

// Reclaims dead/overwritten and Cold-evicted (`is_cold == true`) value bytes from `kv.arena`
// while preserving all `ents` indices (O(1) hash table, 2-level ordered index & events stay intact).
fn kv_compact_arena(kv: GforkKV&) -> i64 {
    let old_len = kv.arena.len;
    if old_len == 0 { return 0; }
    var na: u8[>..] = [];
    for i in 0..kv.ents.len {
        let e = kv.ents[i];
        let ko = na.len;
        if e.key_len > 0 { na.append(kv.arena[e.key_off..e.key_off + e.key_len]); }
        kv.ents[i].key_off = ko;
        if !e.tomb && !e.is_cold && e.val_len > 0 {
            let vo = na.len;
            na.append(kv.arena[e.val_off..e.val_off + e.val_len]);
            kv.ents[i].val_off = vo;
        } else {
            kv.ents[i].val_off = 0;
            kv.ents[i].val_len = 0;
        }
    }
    secure_zero(kv.arena[..]);
    kv.arena.clear();
    kv.arena.append(na[..]);
    kv.live_arena_bytes = kv.arena.len;
    kv.arena_gen += 1;
    return if old_len > kv.arena.len { old_len - kv.arena.len } else { 0 };
}

fn kv_upsert_mem_hinted(kv: GforkKV&, shard_id: i64, key: const u8[:], val: const u8[:],
                        lsn: u64, commit_ts: u64, is_del: bool, h: u64, emit_event: bool = true) -> i64 {
    if (kv.tab_used + 1) * 10 >= kv.tab_cap * 7 {
        kv_rehash(kv, kv.tab_cap * 2);
    }
    let mask = kv.tab_mask;
    var slot = (h as! i64) & mask;
    var found_slot: i64 = -1;
    for _ in 0..kv.tab_cap {
        let th = kv.tab_h[slot];
        if th == HASH_EMPTY { break; }
        if th == h {
            let ei = kv.tab_ent[slot];
            if ei >= 0 && entry_key(kv, ei) == key {
                found_slot = slot;
                break;
            }
        }
        slot = (slot + 1) & mask;
    }
    let vo = kv.arena.len;
    let new_vlen = if is_del { 0 } else { val.len };
    if new_vlen > 0 { kv.arena.append(val); }
    var ei: i64 = -1;
    if found_slot >= 0 {
        ei = kv.tab_ent[found_slot];
        let old_vlen = if !kv.ents[ei].tomb && !kv.ents[ei].is_cold { kv.ents[ei].val_len } else { 0 };
        kv.live_arena_bytes = max(0, kv.live_arena_bytes - old_vlen) + new_vlen;
        kv.ents[ei].val_off = vo;
        kv.ents[ei].val_len = new_vlen;
        kv.ents[ei].lsn = lsn;
        kv.ents[ei].commit_ts = commit_ts;
        kv.ents[ei].tomb = is_del;
        kv.ents[ei].is_cold = false;
        kv.ents[ei].expire_wall_ns = 0;
        if !is_del { kv_ordered_insert(kv, ei); }
    } else {
        let ko = kv.arena.len;
        kv.arena.append(key);
        kv.live_arena_bytes += key.len + new_vlen;
        ei = kv.ents.len;
        kv.ents.push(KvEntry {
            shard_id:  shard_id,
            key_off:   ko,
            key_len:   key.len,
            val_off:   vo,
            val_len:   new_vlen,
            lsn:       lsn,
            commit_ts: commit_ts,
            hash:      h,
            tomb:           is_del,
            is_cold:        false,
            prep_tx:        0,
            expire_wall_ns: 0,
        });
        kv.tab_h[slot] = h;
        kv.tab_ent[slot] = ei;
        kv.tab_used += 1;
        if !is_del { kv_ordered_insert(kv, ei); }
    }
    if emit_event {
        kv.ev_lsn.push(lsn);
        kv.ev_ent.push(ei);
    }
    if kv.arena.len >= 65536 && kv.live_arena_bytes * 2 <= kv.arena.len {
        let _ = kv_compact_arena(kv);
    }
    return ei;
}

fn kv_upsert_mem(kv: GforkKV&, shard_id: i64, key: const u8[:], val: const u8[:],
                 lsn: u64, commit_ts: u64, is_del: bool, emit_event: bool = true) -> i64 {
    return kv_upsert_mem_hinted(kv, shard_id, key, val, lsn, commit_ts, is_del, kv_hash64(key), emit_event);
}

// Shared helper for rebuilding in-memory KV state from Hot + Cold segments (skips internal tables >= 61).
fn kv_rebuild_from_core(kv: GforkKV&, core: const gfork_core::GforkCore&) {
    let cap = max(kv.tab_cap, 256);
    kv.tab_cap = cap;
    kv.tab_mask = cap - 1;
    kv.tab_used = 0;
    kv.tab_h.clear();
    kv.tab_h.resize(cap, HASH_EMPTY);
    kv.tab_ent.clear();
    kv.tab_ent.resize(cap, -1);
    kv.ents.clear();
    kv.arena.clear();
    kv.live_arena_bytes = 0;
    kv.arena_gen += 1;
    kv.ord_dir_blk.clear();
    kv.ord_dir_min.clear();
    kv.ord_leaf_len.clear();
    kv.ord_leaf_ents.clear();
    kv.ev_lsn.clear();
    kv.ev_ent.clear();
    kv.leaf_dig.clear();
    kv.staged_tx = 0;
    kv.staged_idx = -1;
    kv.staged_ops.clear();
    kv.staged_buf.clear();
    for i in 0..MAX_SHARDS { kv.hdrs[i] = ShardHeader { shard_id: i }; }
    kv.global_lsn = core.bounds.tail;
    kv.lamport_ts = core.bounds.tail;
    kv.s3_synced_lsn = core.s3_acked_lsn;
    for i in 0..core.hot_nodes.len {
        let n = core.hot_nodes[i];
        if !n.active || n.table_id >= gfork_core::STREAM_TABLE_ID { continue; }
        let k = core.kv_arena[n.k_off..n.k_off + n.k_len];
        let v = core.kv_arena[n.v_off..n.v_off + n.v_len];
        let sid = kv_shard_of(k, kv.cfg.n_shards);
        let cts = max(n.lsn, n.ts);
        let _ = kv_upsert_mem(kv, sid, k, v, n.lsn, cts, n.deleted);
        if n.lsn > kv.global_lsn { kv.global_lsn = n.lsn; }
        if cts > kv.lamport_ts { kv.lamport_ts = cts; }
        if n.lsn > kv.hdrs[sid].shard_lsn { kv.hdrs[sid].shard_lsn = n.lsn; }
        if cts > kv.hdrs[sid].commit_ts { kv.hdrs[sid].commit_ts = cts; }
    }
}

fn kv_load_cold_segs<D>(kv: GforkKV&, core: const gfork_core::GforkCore&, dev: D&, s: sim::Sim&) -> bool {
    for si in 0..core.cold_segs.len {
        let seg = core.cold_segs[si];
        var raw: u8[>..] = [];
        let r = gfork_core::bio_read(dev, s, seg.disk_off as! i64, seg.disk_len, raw);
        if r.status != storage_sim::IoStatus.Ok { return false; }
        var recs: gfork_core::KvRec[>..] = [];
        var seg_arena: u8[>..] = [];
        if !gfork_core::decode_cold_segment(raw[..], seg.digest, recs, seg_arena) { return false; }
        for ri in 0..recs.len {
            let rec = recs[ri];
            if rec.table_id >= gfork_core::STREAM_TABLE_ID { continue; }
            let k = seg_arena[rec.k_off..rec.k_off + rec.k_len];
            let v = seg_arena[rec.v_off..rec.v_off + rec.v_len];
            let sl = kv_find_slot(kv, k, kv_hash64(k));
            if sl < 0 || kv.ents[kv.tab_ent[sl]].lsn < rec.lsn {
                let sid = kv_shard_of(k, kv.cfg.n_shards);
                let cts = max(rec.lsn, rec.ts);
                let _ = kv_upsert_mem(kv, sid, k, v, rec.lsn, cts, rec.deleted);
                if rec.lsn > kv.global_lsn { kv.global_lsn = rec.lsn; }
                if cts > kv.lamport_ts { kv.lamport_ts = cts; }
                if rec.lsn > kv.hdrs[sid].shard_lsn { kv.hdrs[sid].shard_lsn = rec.lsn; }
                if cts > kv.hdrs[sid].commit_ts { kv.hdrs[sid].commit_ts = cts; }
            }
        }
    }
    return true;
}

fn kv_open_sim(kv: GforkKV&, core: gfork_core::GforkCore&, dev: storage_sim::SimBlockDev&,
               s: sim::Sim&, cfg: KvConfig) -> bool {
    kv_reset_mem(kv, cfg);
    let ccfg = gfork_core::CoreConfig {
        wal_zone_bytes: cfg.wal_zone_bytes,
        disk_cap_bytes: if dev.durable.len > 0 { dev.durable.len } else { cfg.disk_cap_bytes },
    };
    return gfork_core::open_sim(core, dev, s, ccfg);
}

fn kv_open_direct(kv: GforkKV&, core: gfork_core::GforkCore&, dev: storage_sim::DirectIoRing&,
                  s: sim::Sim&, cfg: KvConfig, dir_path: const u8[:], file_path: const u8[:],
                  create_fresh: bool = true) -> bool {
    kv_reset_mem(kv, cfg);
    let ccfg = gfork_core::CoreConfig {
        wal_zone_bytes: cfg.wal_zone_bytes,
        disk_cap_bytes: cfg.disk_cap_bytes,
    };
    if !gfork_core::open_direct(core, dev, s, dir_path, file_path, ccfg, create_fresh) { return false; }
    if !create_fresh {
        kv_rebuild_from_core(kv, core);
        if !kv_load_cold_segs(kv, core, dev, s) {
            storage_sim::direct_close(dev);
            return false;
        }
    }
    return true;
}

fn kv_flush_cold<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&, evict_ram: bool = false) -> bool {
    if kv.cfg.durability == Durability.Volatile { return true; }
    gfork_core::freeze_warm(core);
    let ok = gfork_core::flush_cold(core, dev, s);
    if !ok { return false; }
    if evict_ram {
        let flushed = core.bounds.flushed;
        for i in 0..kv.ents.len {
            if !kv.ents[i].tomb && kv.ents[i].lsn <= flushed {
                kv.ents[i].is_cold = true;
            }
        }
        let _ = kv_compact_arena(kv);
    }
    return true;
}

fn kv_recover<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&) -> bool {
    if !gfork_core::recover(core, dev, s) { return false; }
    kv_rebuild_from_core(kv, core);
    return kv_load_cold_segs(kv, core, dev, s);
}

// Prunes watch-ring entries with `lsn < min_lsn` (and optional `max_events` cap) in place.
fn kv_prune_events(kv: GforkKV&, min_lsn: u64, max_events: i64 = 0) -> i64 {
    let n = kv.ev_lsn.len;
    if n == 0 { return 0; }
    var drop: i64 = 0;
    while drop < n && kv.ev_lsn[drop] < min_lsn { drop += 1; }
    if max_events > 0 && (n - drop) > max_events {
        drop = n - max_events;
    }
    if drop <= 0 { return 0; }
    let rem = n - drop;
    for i in 0..rem {
        kv.ev_lsn[i] = kv.ev_lsn[i + drop];
        kv.ev_ent[i] = kv.ev_ent[i + drop];
    }
    kv.ev_lsn.pop_n(drop);
    kv.ev_ent.pop_n(drop);
    return drop;
}

// Shared WAL space guard used by EVERY durable write path (put, del, cursor, 2PC intent/apply).
fn kv_ensure_wal_space<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                          need_bytes: i64 = 4096) -> bool {
    if kv.cfg.durability == Durability.Volatile { return true; }
    let wal_cap = gfork_core::effective_wal_cap(core);
    if need_bytes <= 0 || need_bytes > wal_cap { return false; }
    if (core.wal_tail_off as i64) + need_bytes <= wal_cap { return true; }
    if !kv_flush_cold(kv, core, dev, s, false) { return false; }
    if !gfork_core::rotate_wal(core, dev, s) { return false; }
    if kv.cfg.max_watch_events > 0 {
        let _ = kv_prune_events(kv, 0, kv.cfg.max_watch_events);
    } else {
        let _ = kv_prune_events(kv, core.min_retained_lsn, 0);
    }
    return true;
}

// Domain-separated length-prefixed BLAKE3 record digest (immune to NUL-byte key collisions).
fn kv_merkle_digest(lsn: u64, is_del: bool, key: const u8[:], val: const u8[:]) -> u8[32] {
    var rec: u8[>..] = [];
    rec.resize(17, 0);
    for b in 0..8 { rec[b] = ((lsn >> (b * 8)) & 255) as! u8; }
    rec[8] = if is_del { 2 } else { 1 };
    let kl = key.len as! u32;
    let vl = if is_del { 0 as u32 } else { val.len as! u32 };
    for b in 0..4 { rec[9 + b] = ((kl >> (b * 8)) & 255) as! u8; }
    for b in 0..4 { rec[13 + b] = ((vl >> (b * 8)) & 255) as! u8; }
    rec.append(key);
    if !is_del { rec.append(val); }
    return blake3::hash(rec[..]);
}

fn kv_merkle_record(kv: GforkKV&, mlog: merkle_log::MerkleLog&, lsn: u64,
                    key: const u8[:], val: const u8[:], is_del: bool) {
    if !kv.cfg.tamper_evident { return; }
    let dig = kv_merkle_digest(lsn, is_del, key, val);
    let _ = merkle_log::append_leaf_digest(mlog, dig, lsn);
    kv.leaf_dig.push(dig);
}

// ============================================================================
// Public KV Operations: Put / Del / Get / Zero-Copy View / MLP MGet / Range Scan
// ============================================================================

fn kv_put<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
             key: const u8[:], val: const u8[:]) -> u64, bool {
    let h = kv_hash64(key);
    let sid = if kv.cfg.n_shards <= 1 { 0 } else { (h % (kv.cfg.n_shards as! u64)) as i64 };
    let existing = kv_find_slot(kv, key, h);
    if existing >= 0 && kv.ents[kv.tab_ent[existing]].prep_tx != 0 {
        return 0, false;
    }
    var lsn: u64 = 0;
    if kv.cfg.durability == Durability.Volatile {
        kv.global_lsn += 1;
        lsn = kv.global_lsn;
    } else {
        let fbytes = gfork_core::WAL_REC_HDR + key.len + val.len;
        if key.len > 65535 || fbytes > gfork_core::MAX_WAL_FRAME_BYTES - gfork_core::WAL_PAGE_HDR {
            return 0, false;
        }
        let need_bytes = gfork_core::align_page_up(gfork_core::WAL_PAGE_HDR + fbytes);
        if !kv_ensure_wal_space(kv, core, dev, s, need_bytes) { return 0, false; }
        let tid = kv_table_id(sid);
        let clsn, ok = gfork_core::put(core, dev, s, tid, key, val, kv.lamport_ts + 1);
        if !ok { return 0, false; }
        lsn = clsn;
        if lsn > kv.global_lsn { kv.global_lsn = lsn; }
    }
    kv.lamport_ts += 1;
    let cts = kv.lamport_ts;
    let _ = kv_upsert_mem_hinted(kv, sid, key, val, lsn, cts, false, h);
    kv.hdrs[sid].shard_lsn = lsn;
    kv.hdrs[sid].commit_ts = cts;
    kv.hdrs[sid].puts += 1;
    return lsn, true;
}

fn kv_set_wall_ns(kv: GforkKV&, now_wall_ns: i64) {
    kv.now_wall_ns = now_wall_ns;
}

pure fn kv_is_expired(kv: const GforkKV&, e: const KvEntry&) -> bool {
    return e.expire_wall_ns > 0 && kv.now_wall_ns > 0 && kv.now_wall_ns >= e.expire_wall_ns;
}

// Writes `key -> val` with optional lazy wall-clock expiry `expire_wall_ns` (`0` = no expiry).
// shortcut: RAM-only lazy TTL (not persisted across `kv_recover`; use `kv_del` for durable expiry).
fn kv_put_ttl<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                 key: const u8[:], val: const u8[:], expire_wall_ns: i64) -> u64, bool {
    let lsn, ok = kv_put(kv, core, dev, s, key, val);
    if !ok { return 0, false; }
    if expire_wall_ns > 0 {
        let sl = kv_find_slot(kv, key, kv_hash64(key));
        if sl >= 0 { kv.ents[kv.tab_ent[sl]].expire_wall_ns = expire_wall_ns; }
    }
    return lsn, true;
}

fn kv_put_merkle<D>(kv: GforkKV&, core: gfork_core::GforkCore&, mlog: merkle_log::MerkleLog&,
                    dev: D&, s: sim::Sim&, key: const u8[:], val: const u8[:]) -> u64, bool {
    let lsn, ok = kv_put(kv, core, dev, s, key, val);
    if !ok { return 0, false; }
    kv_merkle_record(kv, mlog, lsn, key, val, false);
    return lsn, true;
}

fn kv_del<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&, key: const u8[:]) -> u64, bool {
    let sid = kv_shard_of(key, kv.cfg.n_shards);
    let existing = kv_find_slot(kv, key, kv_hash64(key));
    if existing >= 0 && kv.ents[kv.tab_ent[existing]].prep_tx != 0 {
        return 0, false;
    }
    var lsn: u64 = 0;
    if kv.cfg.durability == Durability.Volatile {
        kv.global_lsn += 1;
        lsn = kv.global_lsn;
    } else {
        let fbytes = gfork_core::WAL_REC_HDR + key.len;
        if key.len > 65535 { return 0, false; }
        let need_bytes = gfork_core::align_page_up(gfork_core::WAL_PAGE_HDR + fbytes);
        if !kv_ensure_wal_space(kv, core, dev, s, need_bytes) { return 0, false; }
        let tid = kv_table_id(sid);
        let clsn, ok = gfork_core::del(core, dev, s, tid, key, kv.lamport_ts + 1);
        if !ok { return 0, false; }
        lsn = clsn;
        if lsn > kv.global_lsn { kv.global_lsn = lsn; }
    }
    kv.lamport_ts += 1;
    let cts = kv.lamport_ts;
    let _ = kv_upsert_mem(kv, sid, key, "", lsn, cts, true);
    kv.hdrs[sid].shard_lsn = lsn;
    kv.hdrs[sid].commit_ts = cts;
    kv.hdrs[sid].puts += 1;
    return lsn, true;
}

fn kv_del_merkle<D>(kv: GforkKV&, core: gfork_core::GforkCore&, mlog: merkle_log::MerkleLog&,
                    dev: D&, s: sim::Sim&, key: const u8[:]) -> u64, bool {
    let lsn, ok = kv_del(kv, core, dev, s, key);
    if !ok { return 0, false; }
    kv_merkle_record(kv, mlog, lsn, key, "", true);
    return lsn, true;
}

// Stage 43B: Zero-copy crash-atomic multi-key WAL commit directly from caller's `buf` + `ops` view
// (0 intermediate `KvBatch.buf` memcpy — used directly by `gfork_wire` pipelined `OP_SET`!).
fn kv_batch_commit_view<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                           buf: const u8[:], ops: const KvBatchOp[:]) -> u64, bool {
    if ops.len == 0 { return 0, false; }
    let blen = buf.len;
    var op_hashes: u64[>..] = [];
    for op in ops {
        if op.key_off < 0 || op.key_len < 0 || op.key_off > blen - op.key_len { return 0, false; }
        if !op.is_del && (op.val_off < 0 || op.val_len < 0 || op.val_off > blen - op.val_len) { return 0, false; }
        let k = buf[op.key_off..op.key_off + op.key_len];
        let h = kv_hash64(k);
        op_hashes.push(h);
        let existing = kv_find_slot(kv, k, h);
        if existing >= 0 && kv.ents[kv.tab_ent[existing]].prep_tx != 0 { return 0, false; }
    }
    let cts = kv.lamport_ts + 1;
    var applied_lsns: u64[>..] = [];
    var last_lsn: u64 = 0;
    if kv.cfg.durability == Durability.Volatile {
        for _ in 0..ops.len {
            kv.global_lsn += 1;
            applied_lsns.push(kv.global_lsn);
            last_lsn = kv.global_lsn;
        }
    } else {
        if ops.len > gfork_core::WORKER_RING_CAP || core.n_workers <= 0 ||
           core.w_heads.len < core.n_workers || core.w_tails.len < core.n_workers {
            return 0, false;
        }
        // Never clobber or mis-assign LSNs when any worker ring already has pending ops!
        for wi in 0..core.n_workers {
            if core.w_heads[wi].val != core.w_tails[wi].val { return 0, false; }
        }
        let max_rec = gfork_core::MAX_WAL_FRAME_BYTES - gfork_core::WAL_PAGE_HDR;
        var cur_used = gfork_core::WAL_PAGE_HDR;
        var needed_bytes: i64 = 0;
        for op in ops {
            let vlen = if op.is_del { 0 } else { op.val_len };
            let fbytes = gfork_core::WAL_REC_HDR + op.key_len + vlen;
            if op.key_len > 65535 || fbytes > max_rec {
                return 0, false;
            }
            if cur_used > gfork_core::WAL_PAGE_HDR && cur_used + fbytes > gfork_core::PAGE_SIZE {
                needed_bytes += gfork_core::align_page_up(cur_used);
                cur_used = gfork_core::WAL_PAGE_HDR;
            }
            cur_used += fbytes;
            if cur_used > gfork_core::PAGE_SIZE {
                needed_bytes += gfork_core::align_page_up(cur_used);
                cur_used = gfork_core::WAL_PAGE_HDR;
            }
        }
        if cur_used > gfork_core::WAL_PAGE_HDR {
            needed_bytes += gfork_core::align_page_up(cur_used);
        }
        let wal_cap = gfork_core::effective_wal_cap(core);
        if needed_bytes > wal_cap { return 0, false; }
        if (core.wal_tail_off as i64) + needed_bytes > wal_cap {
            if !kv_flush_cold(kv, core, dev, s, false) || !gfork_core::rotate_wal(core, dev, s) {
                return 0, false;
            }
            if kv.cfg.max_watch_events > 0 {
                let _ = kv_prune_events(kv, 0, kv.cfg.max_watch_events);
            } else {
                let _ = kv_prune_events(kv, core.min_retained_lsn, 0);
            }
            if (core.wal_tail_off as i64) + needed_bytes > wal_cap { return 0, false; }
        }
        for oi in 0..ops.len {
            let op = ops[oi];
            let k = buf[op.key_off..op.key_off + op.key_len];
            let v = if op.is_del { "" } else { buf[op.val_off..op.val_off + op.val_len] };
            let sid = if kv.cfg.n_shards <= 1 { 0 } else { (op_hashes[oi] % (kv.cfg.n_shards as! u64)) as i64 };
            let tid = kv_table_id(sid);
            let enq_ok = if op.is_del {
                gfork_core::enqueue_del(core, 0, tid, k, cts)
            } else {
                gfork_core::enqueue_put(core, 0, tid, k, v, cts)
            };
            if !enq_ok {
                gfork_core::init_workers(core);
                return 0, false;
            }
        }
        let cr = gfork_core::commit_batch(core, dev, s);
        if !cr.ok || cr.count != ops.len { return 0, false; }
        if cr.last_lsn > kv.global_lsn { kv.global_lsn = cr.last_lsn; }
        last_lsn = cr.last_lsn;
        for oi in 0..ops.len {
            applied_lsns.push(cr.first_lsn + (oi as u64));
        }
    }
    kv.lamport_ts = cts;
    for oi in 0..ops.len {
        let op = ops[oi];
        let k = buf[op.key_off..op.key_off + op.key_len];
        let v = if op.is_del { "" } else { buf[op.val_off..op.val_off + op.val_len] };
        let h = op_hashes[oi];
        let sid = if kv.cfg.n_shards <= 1 { 0 } else { (h % (kv.cfg.n_shards as! u64)) as i64 };
        let lsn = applied_lsns[oi];
        let _ = kv_upsert_mem_hinted(kv, sid, k, v, lsn, cts, op.is_del, h);
        kv.hdrs[sid].shard_lsn = lsn;
        kv.hdrs[sid].commit_ts = cts;
        kv.hdrs[sid].puts += 1;
    }
    return last_lsn, true;
}

// Single-node crash-atomic multi-key WAL commit (one `GforkCore` batch, all-or-nothing!).
fn kv_batch_commit<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                      batch: const KvBatch&) -> u64, bool {
    return kv_batch_commit_view(kv, core, dev, s, batch.buf[..], batch.ops[..]);
}

// Atomic delete + post-commit RAM scrub across BOTH `kv.arena` and `core.kv_arena`:
// wipes plaintext DEK bytes ONLY AFTER `kv_del` succeeds (never leaves an active all-zero key on failure!).
fn kv_shred_del<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                   key: const u8[:]) -> bool {
    let kv_gen0 = kv.arena_gen;
    let core_gen0 = core.arena_gen;
    var kv_off: i64 = -1;
    var kv_len: i64 = 0;
    let slot = kv_find_slot(kv, key, kv_hash64(key));
    if slot >= 0 {
        let e = kv.ents[kv.tab_ent[slot]];
        if !e.tomb && e.val_len > 0 && e.val_off >= 0 && e.val_off + e.val_len <= kv.arena.len {
            kv_off = e.val_off;
            kv_len = e.val_len;
        }
    }
    var c_off: i64 = -1;
    var c_len: i64 = 0;
    let tid = kv_table_id(kv_shard_of(key, kv.cfg.n_shards));
    let ci = gfork_core::arena_index_find(core.hot_buckets, core.hot_nodes[..], core.kv_arena[..], tid, key, false);
    if ci >= 0 && ci < core.hot_nodes.len {
        let cn = core.hot_nodes[ci];
        if !cn.deleted && cn.v_len > 0 && cn.v_off >= 0 && cn.v_off + cn.v_len <= core.kv_arena.len {
            c_off = cn.v_off;
            c_len = cn.v_len;
        }
    }
    let _, ok = kv_del(kv, core, dev, s, key);
    if !ok { return false; }
    // If compaction ran inside `kv_del`, it already excluded & scrubbed the deleted value bytes;
    // only scrub at the cached offset when `arena_gen` is unchanged so live bytes are never touched!
    if kv.arena_gen == kv_gen0 && kv_off >= 0 && kv_off + kv_len <= kv.arena.len {
        secure_zero(kv.arena[kv_off..kv_off + kv_len]);
    }
    if core.arena_gen == core_gen0 && c_off >= 0 && c_off + c_len <= core.kv_arena.len {
        secure_zero(core.kv_arena[c_off..c_off + c_len]);
    }
    return true;
}

// Returns whether `key` exists (whether Hot, Warm, or Cold).
fn kv_exists(kv: const GforkKV&, key: const u8[:]) -> bool {
    let slot = kv_find_slot(kv, key, kv_hash64(key));
    if slot < 0 { return false; }
    let e = kv.ents[kv.tab_ent[slot]];
    return !e.tomb && !kv_is_expired(kv, e);
}

// Zero-copy Hot/Warm RAM embedded read (10-30 ns, zero allocations!).
fn kv_get_view(kv: const GforkKV&, key: const u8[:]) -> const u8[:], bool {
    let h = kv_hash64(key);
    let slot = kv_find_slot(kv, key, h);
    if slot < 0 { return "", false; }
    let ei = kv.tab_ent[slot];
    let e = kv.ents[ei];
    if e.tomb || e.is_cold || kv_is_expired(kv, e) { return "", false; }
    return entry_val(kv, ei), true;
}

// Full Hybrid-Log read: Hot/Warm zero-copy fast path + Cold `O_DIRECT` BLAKE3 fallback.
fn kv_get<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
             key: const u8[:], out: u8[>..]&) -> bool, bool {
    let sid = kv_shard_of(key, kv.cfg.n_shards);
    kv.hdrs[sid].gets += 1;
    let h = kv_hash64(key);
    let slot = kv_find_slot(kv, key, h);
    if slot < 0 { return false, true; }
    let ei = kv.tab_ent[slot];
    let e = kv.ents[ei];
    if e.tomb || kv_is_expired(kv, e) { return false, true; }
    if !e.is_cold {
        out.clear();
        out.append(entry_val(kv, ei));
        kv.hdrs[sid].hits += 1;
        return true, true;
    }
    kv.hdrs[sid].cold_reads += 1;
    let tid = kv_table_id(sid);
    let found, ok = gfork_core::get(core, dev, s, tid, key, out);
    if found && ok { kv.hdrs[sid].hits += 1; }
    return found, ok;
}

struct KvMgetCoro {
    qi:     i64 = 0,
    h:      u64 = 0,
    slot:   i64 = 0,
    probes: i64 = 0,
    ei:     i64 = -1,
    stage:  i64 = 0, // 0 = probe tab_h/tab_ent, 1 = prefetch arena[key_off], 2 = exact key compare
}

// Track 37C-Perf-3: 3-stage AMAC batched `mget` powered by `ilp::interleave_coros`!
// Hides dependent LLC misses across `tab_h -> ents[ei] -> arena[key_off]` with 0 heap scratch.
fn kv_mget_indices(kv: const GforkKV&, keys_buf: const u8[:], key_offs: const i64[:], key_lens: const i64[:],
                   out_ents: i64[>..]&) {
    let n = key_offs.len;
    out_ents.clear();
    out_ents.resize(n, -1);
    if n == 0 || key_lens.len != n || kv.tab_cap == 0 { return; }
    let mask = kv.tab_mask;
    let cap = kv.tab_cap;
    let tab_h = kv.tab_h[..];
    let tab_ent = kv.tab_ent[..];
    let arena = kv.arena[..];
    ilp::interleave_coros<KvMgetCoro>(n, 8) { qi, is_init, c, keep =>
        if is_init {
            let k = keys_buf[key_offs[qi]..key_offs[qi] + key_lens[qi]];
            let h = kv_hash64(k);
            c.qi = qi;
            c.h = h;
            c.slot = (h as! i64) & mask;
            c.probes = 0;
            c.ei = -1;
            c.stage = 0;
            prefetch_read(tab_h[c.slot], 3);
            prefetch_read(tab_ent[c.slot], 3);
        } else if c.stage == 0 {
            let cur = tab_h[c.slot];
            if cur == HASH_EMPTY {
                keep = false;
            } else if cur == c.h {
                let ei = tab_ent[c.slot];
                if ei >= 0 && ei < kv.ents.len {
                    c.ei = ei;
                    c.stage = 1;
                    prefetch_read(kv.ents[ei], 3);
                } else {
                    keep = false;
                }
            } else {
                c.probes += 1;
                if c.probes >= cap {
                    keep = false;
                } else {
                    c.slot = (c.slot + 1) & mask;
                    prefetch_read(tab_h[c.slot], 3);
                    prefetch_read(tab_ent[c.slot], 3);
                }
            }
        } else if c.stage == 1 {
            let e = kv.ents[c.ei];
            let klen = key_lens[c.qi];
            if e.key_len == klen {
                if e.key_len > 0 && e.key_off >= 0 && e.key_off < arena.len {
                    prefetch_read(arena[e.key_off], 3);
                }
                c.stage = 2;
            } else {
                c.probes += 1;
                if c.probes >= cap {
                    keep = false;
                } else {
                    c.slot = (c.slot + 1) & mask;
                    c.stage = 0;
                    prefetch_read(tab_h[c.slot], 3);
                    prefetch_read(tab_ent[c.slot], 3);
                }
            }
        } else {
            let e = kv.ents[c.ei];
            let k = keys_buf[key_offs[c.qi]..key_offs[c.qi] + key_lens[c.qi]];
            if arena[e.key_off..e.key_off + e.key_len] == k {
                if !e.tomb && !kv_is_expired(kv, e) { out_ents[c.qi] = c.ei; }
                keep = false;
            } else {
                c.probes += 1;
                if c.probes >= cap {
                    keep = false;
                } else {
                    c.slot = (c.slot + 1) & mask;
                    c.stage = 0;
                    prefetch_read(tab_h[c.slot], 3);
                    prefetch_read(tab_ent[c.slot], 3);
                }
            }
        }
    };
}

// Track 37C-Perf-3: Zero-copy fused `scan_range_filter_agg` evaluating prefix/value-length
// predicate + count & byte-sum directly over `kv.arena` slices (0 allocations, 0 key/value copies!).
struct RangeAggResult {
    matched:     i64 = 0,
    total_bytes: i64 = 0,
    scanned:     i64 = 0,
}

fn kv_scan_range_filter_agg(kv: const GforkKV&, start_key: const u8[:], end_key: const u8[:],
                            val_prefix: const u8[:], min_val_len: i64) -> RangeAggResult {
    var r = RangeAggResult {};
    if !kv.cfg.ordered || kv.ord_dir_blk.len == 0 { return r; }
    var di = kv_ord_find_dir(kv, start_key);
    var pos = kv_ord_leaf_lb(kv, kv.ord_dir_blk[di], start_key);
    let p_len = val_prefix.len;
    while di < kv.ord_dir_blk.len {
        let bi = kv.ord_dir_blk[di];
        let base = bi * ORD_LEAF_CAP;
        let blen = kv.ord_leaf_len[bi];
        while pos < blen {
            let ei = kv.ord_leaf_ents[base + pos];
            let e = kv.ents[ei];
            if end_key.len > 0 && bytes_cmp(kv.arena[e.key_off..e.key_off + e.key_len], end_key) >= 0 {
                return r;
            }
            r.scanned += 1;
            if !e.tomb && !e.is_cold && !kv_is_expired(kv, e) && e.val_len >= min_val_len && e.val_len >= p_len {
                let v = kv.arena[e.val_off..e.val_off + e.val_len];
                if p_len == 0 || v[0..p_len] == val_prefix {
                    r.matched += 1;
                    r.total_bytes += e.val_len;
                }
            }
            pos += 1;
        }
        di += 1;
        pos = 0;
    }
    return r;
}

// Exports split-32-bit `(tab_hi, tab_lo, tab_ent)` snapshot for portable Vulkan/CUDA `hash_probe_bulk_gpu`,
// and verifies candidate indices against exact `kv.arena` key bytes on CPU (0 AoS/u64 Vulkan bindings!).
fn kv_export_hash_snap32(kv: const GforkKV&, out_hi: u32[>..]&, out_lo: u32[>..]&, out_ent: u32[>..]&) -> u32 {
    out_hi.clear();
    out_lo.clear();
    out_ent.clear();
    let cap = kv.tab_cap;
    if cap <= 0 { return 0; }
    assert(cap <= 0x80000000);
    out_hi.resize(cap, 0);
    out_lo.resize(cap, 0);
    out_ent.resize(cap, 0xFFFFFFFF);
    for i in 0..cap {
        let h = kv.tab_h[i];
        out_hi[i] = (h >> 32) as! u32;
        out_lo[i] = (h & 0xFFFFFFFF) as! u32;
        let ei = kv.tab_ent[i];
        out_ent[i] = if ei >= 0 { ei as! u32 } else { 0xFFFFFFFF };
    }
    return kv.tab_mask as! u32;
}

fn kv_verify_gpu_mget(kv: const GforkKV&, keys_buf: const u8[:],
                      key_offs: const i64[:], key_lens: const i64[:],
                      cand_ents: const u32[:], out_ents: i64[>..]&) {
    let n = key_offs.len;
    out_ents.clear();
    out_ents.resize(n, -1);
    if n == 0 || key_lens.len != n || cand_ents.len != n { return; }
    for i in 0..n {
        let ce = cand_ents[i];
        if ce == 0xFFFFFFFF { continue; }
        let k = keys_buf[key_offs[i]..key_offs[i] + key_lens[i]];
        if ce != 0xFFFFFFFE {
            let ei: i64 = ce;
            if ei >= 0 && ei < kv.ents.len && !kv.ents[ei].tomb && !kv_is_expired(kv, kv.ents[ei]) && entry_key(kv, ei) == k {
                out_ents[i] = ei;
                continue;
            }
        }
        // Probe-cap overflow (0xFFFFFFFE) or hash collision fallback: exact CPU probe guarantees 100% parity!
        let sl = kv_find_slot(kv, k, kv_hash64(k));
        if sl >= 0 && !kv.ents[kv.tab_ent[sl]].tomb && !kv_is_expired(kv, kv.ents[kv.tab_ent[sl]]) { out_ents[i] = kv.tab_ent[sl]; }
    }
}

// Ordered range scan `[start_key, end_key)` over the 2-level ordered index (requires `cfg.ordered == true`).
fn kv_scan_range(kv: const GforkKV&, start_key: const u8[:], end_key: const u8[:],
                 limit: i64, out_ents: i64[>..]&) {
    out_ents.clear();
    if !kv.cfg.ordered || limit <= 0 || kv.ord_dir_blk.len == 0 { return; }
    var di = kv_ord_find_dir(kv, start_key);
    var pos = kv_ord_leaf_lb(kv, kv.ord_dir_blk[di], start_key);
    while di < kv.ord_dir_blk.len && out_ents.len < limit {
        let bi = kv.ord_dir_blk[di];
        let base = bi * ORD_LEAF_CAP;
        let blen = kv.ord_leaf_len[bi];
        while pos < blen && out_ents.len < limit {
            let ei = kv.ord_leaf_ents[base + pos];
            if end_key.len > 0 && bytes_cmp(entry_key(kv, ei), end_key) >= 0 { return; }
            if !kv.ents[ei].tomb && !kv_is_expired(kv, kv.ents[ei]) { out_ents.push(ei); }
            pos += 1;
        }
        di += 1;
        pos = 0;
    }
}

// ============================================================================
// Pattern Pub/Sub, Durable `_cursors/<group>`, `_dlq/<group>/<lsn>`, `_idem/<key>`
// ============================================================================

// Stage 43B (`CP-103`): O(log E + K) binary search over monotonic `ev_lsn` ring (replaces O(E) scan!).
fn kv_watch_pattern(kv: const GforkKV&, pattern: const u8[:], from_lsn: u64, out_ents: i64[>..]&) {
    out_ents.clear();
    let n = kv.ev_lsn.len;
    if n == 0 { return; }
    var lo: i64 = 0;
    var hi: i64 = n;
    while lo < hi {
        let mid = lo + ((hi - lo) >> 1);
        let le = kv.ev_lsn[mid] <= from_lsn;
        lo = select(le, mid + 1, lo);
        hi = select(le, hi, mid);
    }
    for i in lo..n {
        let ei = kv.ev_ent[i];
        if kv_match_pattern(pattern, entry_key(kv, ei)) {
            out_ents.push(ei);
        }
    }
}

fn kv_cursor_advance<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                        group: const u8[:], acked_lsn: u64, ts_ms: u64 = 0) -> u64, bool {
    if kv.cfg.durability == Durability.Volatile {
        gfork_core::apply_cursor_update(core.cursors, group, acked_lsn, ts_ms);
        return acked_lsn, true;
    }
    if !kv_ensure_wal_space(kv, core, dev, s) { return 0, false; }
    let clsn, ok = gfork_core::advance_cursor(core, dev, s, group, acked_lsn, ts_ms);
    if ok && clsn > kv.global_lsn { kv.global_lsn = clsn; }
    return clsn, ok;
}

pure fn kv_cursor_lsn(core: const gfork_core::GforkCore&, group: const u8[:]) -> u64 {
    for c in core.cursors {
        if gfork_core::cursor_name(c) == group { return c.acked_lsn; }
    }
    return 0;
}

fn kv_dlq_push<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                  group: const u8[:], orig_lsn: u64, reason: const u8[:], payload: const u8[:]) -> u64, bool {
    let dlq_key = str("_dlq/", group, "/", orig_lsn);
    let dlq_val = str(reason, "|", payload);
    let lsn, ok = kv_put(kv, core, dev, s, dlq_key[..], dlq_val[..]);
    if !ok { return 0, false; }
    let _, cok = kv_cursor_advance(kv, core, dev, s, group, orig_lsn, 0);
    return lsn, cok;
}

fn kv_dlq_list(kv: const GforkKV&, group: const u8[:], out_ents: i64[>..]&) {
    out_ents.clear();
    let pref = str("_dlq/", group, "/");
    for i in 0..kv.ents.len {
        if kv.ents[i].tomb { continue; }
        let k = entry_key(kv, i);
        if starts_with(k, pref[..]) { out_ents.push(i); }
    }
}

fn kv_dlq_replay<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                    group: const u8[:], orig_lsn: u64, target_key: const u8[:]) -> u64, bool {
    let dlq_key = str("_dlq/", group, "/", orig_lsn);
    var raw: u8[>..] = [];
    let found, ok = kv_get(kv, core, dev, s, dlq_key[..], raw);
    if !ok || !found { return 0, false; }
    var sep: i64 = -1;
    for i in 0..raw.len {
        if raw[i] == '|' { sep = i; break; }
    }
    let payload = if sep >= 0 { raw[sep + 1..] } else { raw[..] };
    let lsn, pok = kv_put(kv, core, dev, s, target_key, payload);
    if !pok { return 0, false; }
    let _, dok = kv_del(kv, core, dev, s, dlq_key[..]);
    return lsn, dok;
}

fn kv_idem_claim<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                    idem_key: const u8[:], response_payload: const u8[:], cached_out: u8[>..]&) -> bool, bool {
    let full_key = str("_idem/", idem_key);
    cached_out.clear();
    let found, gok = kv_get(kv, core, dev, s, full_key[..], cached_out);
    if !gok { return false, false; }
    if found { return false, true; }
    let _, pok = kv_put(kv, core, dev, s, full_key[..], response_payload);
    if !pok { return false, false; }
    cached_out.clear();
    cached_out.append(response_payload);
    return true, true;
}

// ============================================================================
// Opt-In Tamper-Evident Reads & Consistency Verification (0% Tax When Off)
// ============================================================================

fn kv_get_verified(kv: const GforkKV&, mlog: const merkle_log::MerkleLog&,
                   leaf_idx: i64, out_proof: u8[32][>..]&) -> bool {
    if !kv.cfg.tamper_evident { return false; }
    if leaf_idx < 0 || leaf_idx >= kv.leaf_dig.len { return false; }
    let sz = mlog.leaf_count;
    if !merkle_log::prove_inclusion(mlog, leaf_idx, sz, out_proof) { return false; }
    let root = merkle_log::root(mlog);
    return merkle_log::verify_inclusion(leaf_idx, sz, kv.leaf_dig[leaf_idx], out_proof[..], root);
}

fn kv_verify_consistency(kv: const GforkKV&, mlog: const merkle_log::MerkleLog&,
                         old_size: i64, old_root: const u8[32]&) -> bool {
    if !kv.cfg.tamper_evident { return false; }
    var proof: u8[32][>..] = [];
    let new_sz = mlog.leaf_count;
    if !merkle_log::prove_consistency(mlog, old_size, new_sz, proof) { return false; }
    let new_root = merkle_log::root(mlog);
    return merkle_log::verify_consistency(old_size, new_sz, old_root, new_root, proof[..]);
}

// ============================================================================
// Cross-Shard Durable-Intent 2PC Transactions (Zero Indefinite Prepared Locks!)
// ============================================================================

fn kv_tx_release_locks(kv: GforkKV&, tx_id: u64) {
    for i in 0..kv.ents.len {
        if kv.ents[i].prep_tx == tx_id { kv.ents[i].prep_tx = 0; }
    }
}

fn kv_encode_staged_batch(batch: const KvBatch&, out: u8[>..]&) {
    out.clear();
    out.resize(4, 0);
    binary::put_u32le(out[..], 0, batch.ops.len as! u32);
    for op in batch.ops {
        let p = out.len;
        out.resize(p + 9, 0);
        out[p] = if op.is_del { 1 } else { 0 };
        binary::put_u32le(out[..], p + 1, op.key_len as! u32);
        binary::put_u32le(out[..], p + 5, (if op.is_del { 0 } else { op.val_len }) as! u32);
        out.append(batch.buf[op.key_off..op.key_off + op.key_len]);
        if !op.is_del && op.val_len > 0 {
            out.append(batch.buf[op.val_off..op.val_off + op.val_len]);
        }
    }
}

fn kv_decode_staged_batch(raw: const u8[:], ops_out: KvBatchOp[>..]&, buf_out: u8[>..]&) -> bool {
    ops_out.clear();
    buf_out.clear();
    if raw.len < 4 { return false; }
    let nops = binary::u32le(raw, 0) as i64;
    if nops <= 0 || nops > gfork_core::WORKER_RING_CAP { return false; }
    var pos: i64 = 4;
    for _ in 0..nops {
        if pos + 9 > raw.len { return false; }
        let is_del = raw[pos] != 0;
        let klen = binary::u32le(raw, pos + 1) as i64;
        let vlen = binary::u32le(raw, pos + 5) as i64;
        pos += 9;
        if klen < 0 || vlen < 0 || (is_del && vlen != 0) || pos + klen + vlen > raw.len { return false; }
        let ko = buf_out.len;
        buf_out.append(raw[pos..pos + klen]);
        pos += klen;
        let vo = buf_out.len;
        if !is_del && vlen > 0 {
            buf_out.append(raw[pos..pos + vlen]);
            pos += vlen;
        }
        ops_out.push(KvBatchOp { is_del: is_del, key_off: ko, key_len: klen, val_off: vo, val_len: if is_del { 0 } else { vlen } });
    }
    return pos == raw.len;
}

fn kv_tx_persist_abort<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                          it: const gfork_2pc::TxIntent&, ikey: const u8[:], skey: const u8[:]) {
    if kv.cfg.durability != Durability.Volatile && kv_ensure_wal_space(kv, core, dev, s) {
        var ibytes: u8[>..] = [];
        gfork_2pc::encode_intent(it, ibytes);
        if gfork_core::enqueue_put(core, 0, TX_TABLE_ID, ikey, ibytes[..], it.commit_ts) &&
           gfork_core::enqueue_del(core, 0, TX_TABLE_ID, skey, it.commit_ts) {
            let _ = gfork_core::commit_batch(core, dev, s);
        } else {
            gfork_core::init_workers(core);
        }
    }
}

fn kv_tx_prepare_staged<D>(kv: GforkKV&, core: gfork_core::GforkCore&, coord: gfork_2pc::TwoPcCoordinator&,
                           dev: D&, s: sim::Sim&, batch: const KvBatch&) -> i64, u64, bool {
    if batch.ops.len == 0 || kv.staged_tx != 0 || coord.crashed { return -1, 0, false; }
    var sbytes: u8[>..] = [];
    if kv.cfg.durability != Durability.Volatile {
        if batch.ops.len + 2 > gfork_core::WORKER_RING_CAP { return -1, 0, false; }
        let max_rec = gfork_core::PAGE_SIZE - gfork_core::WAL_PAGE_HDR;
        for op in batch.ops {
            let vlen = if op.is_del { 0 } else { op.val_len };
            if op.key_len > 65535 || gfork_core::WAL_REC_HDR + op.key_len + vlen > max_rec {
                return -1, 0, false;
            }
        }
        kv_encode_staged_batch(batch, sbytes);
        if gfork_core::WAL_REC_HDR + 32 + sbytes.len > gfork_core::MAX_WAL_FRAME_BYTES - gfork_core::WAL_PAGE_HDR {
            return -1, 0, false;
        }
    }
    var sids: i64[8] = [0; 8];
    var n_parts: i64 = 0;
    for op in batch.ops {
        let k = batch.buf[op.key_off..op.key_off + op.key_len];
        // Check participant key lock conflicts BEFORE writing any durable `Preparing` intent!
        let sl = kv_find_slot(kv, k, kv_hash64(k));
        if sl >= 0 && kv.ents[kv.tab_ent[sl]].prep_tx != 0 { return -1, 0, false; }
        let sid = kv_shard_of(k, kv.cfg.n_shards);
        var seen = false;
        for j in 0..n_parts {
            if sids[j] == sid { seen = true; break; }
        }
        if !seen {
            if n_parts >= 8 { return -1, 0, false; }
            sids[n_parts] = sid;
            n_parts += 1;
        }
    }
    let idx, tx_id = gfork_2pc::coord_begin(coord, n_parts, sids);
    if idx < 0 || tx_id == 0 { return -1, 0, false; }
    // Persist durable `TxIntent` (`Preparing`) AND encoded `staged_ops` atomically in `TX_TABLE_ID = 62`
    // BEFORE locking participant keys so full-process crash + reboot can recover & commit/abort!
    var ibytes: u8[>..] = [];
    gfork_2pc::encode_intent(coord.intents[idx], ibytes);
    let ikey = str("_2pc/intent/", tx_id);
    let skey = str("_2pc/staged/", tx_id);
    if kv.cfg.durability != Durability.Volatile {
        let need_p = gfork_core::align_page_up(gfork_core::WAL_PAGE_HDR + gfork_core::WAL_REC_HDR + ikey.len + ibytes.len) +
                     gfork_core::align_page_up(gfork_core::WAL_PAGE_HDR + gfork_core::WAL_REC_HDR + skey.len + sbytes.len);
        if !kv_ensure_wal_space(kv, core, dev, s, need_p) {
            let _ = gfork_2pc::coord_abort(coord, idx);
            return idx, tx_id, false;
        }
        let ok_e1 = gfork_core::enqueue_put(core, 0, TX_TABLE_ID, ikey[..], ibytes[..], coord.lamport_ts);
        let ok_e2 = ok_e1 && gfork_core::enqueue_put(core, 0, TX_TABLE_ID, skey[..], sbytes[..], coord.lamport_ts);
        if !ok_e2 {
            gfork_core::init_workers(core);
            let _ = gfork_2pc::coord_abort(coord, idx);
            return idx, tx_id, false;
        }
        let crp = gfork_core::commit_batch(core, dev, s);
        if !crp.ok {
            let _ = gfork_2pc::coord_abort(coord, idx);
            return idx, tx_id, false;
        }
    }
    // Acquire participant key locks (placeholders do NOT emit watch events or pollute ordered index!).
    for op in batch.ops {
        let k = batch.buf[op.key_off..op.key_off + op.key_len];
        let sid = kv_shard_of(k, kv.cfg.n_shards);
        let sl = kv_find_slot(kv, k, kv_hash64(k));
        if sl >= 0 {
            kv.ents[kv.tab_ent[sl]].prep_tx = tx_id;
        } else {
            let ei = kv_upsert_mem(kv, sid, k, "", kv.global_lsn, kv.lamport_ts, true, false);
            kv.ents[ei].prep_tx = tx_id;
        }
    }
    for pi in 0..n_parts {
        let sid = sids[pi];
        let pts = kv.hdrs[sid].commit_ts + 1;
        if !gfork_2pc::coord_record_prepare(coord, idx, pi, pts) {
            kv_tx_release_locks(kv, tx_id);
            let _ = gfork_2pc::coord_abort(coord, idx);
            kv_tx_persist_abort(kv, core, dev, s, coord.intents[idx], ikey[..], skey[..]);
            return idx, tx_id, false;
        }
    }
    kv.staged_tx = tx_id;
    kv.staged_idx = idx;
    kv.staged_ops.clear();
    for op in batch.ops { kv.staged_ops.push(op); }
    kv.staged_buf.clear();
    kv.staged_buf.append(batch.buf[..]);
    return idx, tx_id, true;
}

fn kv_tx_enqueue_commit_batch(kv: const GforkKV&, core: gfork_core::GforkCore&,
                              ikey: const u8[:], ibytes: const u8[:], skey: const u8[:], cts: u64) -> bool {
    if kv.staged_ops.len + 2 > gfork_core::WORKER_RING_CAP { return false; }
    if !gfork_core::enqueue_put(core, 0, TX_TABLE_ID, ikey, ibytes, cts) { return false; }
    for op in kv.staged_ops {
        let k = kv.staged_buf[op.key_off..op.key_off + op.key_len];
        let v = if op.is_del { "" } else { kv.staged_buf[op.val_off..op.val_off + op.val_len] };
        let tid = kv_table_id(kv_shard_of(k, kv.cfg.n_shards));
        let ok = if op.is_del {
            gfork_core::enqueue_del(core, 0, tid, k, cts)
        } else {
            gfork_core::enqueue_put(core, 0, tid, k, v, cts)
        };
        if !ok { return false; }
    }
    return gfork_core::enqueue_del(core, 0, TX_TABLE_ID, skey, cts);
}

fn kv_tx_finish_staged<D>(kv: GforkKV&, core: gfork_core::GforkCore&, coord: gfork_2pc::TwoPcCoordinator&,
                          dev: D&, s: sim::Sim&) -> u64, bool {
    if coord.crashed { return 0, false; }
    let idx = kv.staged_idx;
    let tx_id = kv.staged_tx;
    if idx < 0 || idx >= coord.intents.len || tx_id == 0 { return 0, false; }
    let it = coord.intents[idx];
    let ikey = str("_2pc/intent/", tx_id);
    let skey = str("_2pc/staged/", tx_id);
    if it.status == gfork_2pc::TxStatus.Aborted {
        // Persist Aborted intent + delete durable staged payload atomically if durable, then release locks.
        kv_tx_persist_abort(kv, core, dev, s, it, ikey[..], skey[..]);
        kv_tx_release_locks(kv, tx_id);
        for pi in 0..it.n_parts {
            let sid = it.shard_ids[pi];
            kv.hdrs[sid].tx_aborts += 1;
            gfork_2pc::coord_ack_part(coord, idx, pi);
        }
        kv.staged_tx = 0;
        kv.staged_idx = -1;
        kv.staged_ops.clear();
        kv.staged_buf.clear();
        return 0, false;
    }
    var cts = it.commit_ts;
    if it.status == gfork_2pc::TxStatus.Preparing {
        let nc, cok = gfork_2pc::coord_commit(coord, idx);
        if !cok {
            let _ = gfork_2pc::coord_abort(coord, idx);
            kv_tx_persist_abort(kv, core, dev, s, coord.intents[idx], ikey[..], skey[..]);
            kv_tx_release_locks(kv, tx_id);
            kv.staged_tx = 0;
            kv.staged_idx = -1;
            kv.staged_ops.clear();
            kv.staged_buf.clear();
            return 0, false;
        }
        cts = nc;
    }
    // Commit `Committed` intent + ALL participant ops in ONE crash-atomic WAL `commit_batch`!
    var applied_lsns: u64[>..] = [];
    if kv.cfg.durability == Durability.Volatile {
        for _ in 0..kv.staged_ops.len {
            kv.global_lsn += 1;
            applied_lsns.push(kv.global_lsn);
        }
    } else {
        if !kv_ensure_wal_space(kv, core, dev, s) { return 0, false; }
        var ibytes: u8[>..] = [];
        gfork_2pc::encode_intent(coord.intents[idx], ibytes);
        if !kv_tx_enqueue_commit_batch(kv, core, ikey[..], ibytes[..], skey[..], cts) {
            gfork_core::init_workers(core);
            return 0, false;
        }
        var cr = gfork_core::commit_batch(core, dev, s);
        if !cr.ok {
            // WAL zone may lack contiguous space for a multi-page batch: flush Cold + rotate + retry once!
            if !kv_flush_cold(kv, core, dev, s, false) || !gfork_core::rotate_wal(core, dev, s) {
                return 0, false;
            }
            if kv.cfg.max_watch_events > 0 {
                let _ = kv_prune_events(kv, 0, kv.cfg.max_watch_events);
            } else {
                let _ = kv_prune_events(kv, core.min_retained_lsn, 0);
            }
            if !kv_tx_enqueue_commit_batch(kv, core, ikey[..], ibytes[..], skey[..], cts) {
                gfork_core::init_workers(core);
                return 0, false;
            }
            cr = gfork_core::commit_batch(core, dev, s);
            if !cr.ok { return 0, false; }
        }
        if cr.last_lsn > kv.global_lsn { kv.global_lsn = cr.last_lsn; }
        for oi in 0..kv.staged_ops.len {
            applied_lsns.push(cr.first_lsn + 1 + (oi as u64));
        }
    }
    if cts > kv.lamport_ts { kv.lamport_ts = cts; }
    for oi in 0..kv.staged_ops.len {
        let op = kv.staged_ops[oi];
        let k = kv.staged_buf[op.key_off..op.key_off + op.key_len];
        let v = if op.is_del { "" } else { kv.staged_buf[op.val_off..op.val_off + op.val_len] };
        let sid = kv_shard_of(k, kv.cfg.n_shards);
        let lsn = applied_lsns[oi];
        let _ = kv_upsert_mem(kv, sid, k, v, lsn, cts, op.is_del);
        kv.hdrs[sid].shard_lsn = lsn;
        kv.hdrs[sid].commit_ts = cts;
    }
    // Release prepared locks ONLY AFTER the entire atomic batch committed!
    kv_tx_release_locks(kv, tx_id);
    for pi in 0..it.n_parts {
        let sid = it.shard_ids[pi];
        kv.hdrs[sid].tx_commits += 1;
        gfork_2pc::coord_ack_part(coord, idx, pi);
    }
    kv.staged_tx = 0;
    kv.staged_idx = -1;
    kv.staged_ops.clear();
    kv.staged_buf.clear();
    return cts, true;
}

fn kv_tx_exec<D>(kv: GforkKV&, core: gfork_core::GforkCore&, coord: gfork_2pc::TwoPcCoordinator&,
                 dev: D&, s: sim::Sim&, batch: const KvBatch&) -> u64, bool {
    let _, _, pok = kv_tx_prepare_staged(kv, core, coord, dev, s, batch);
    if !pok { return 0, false; }
    return kv_tx_finish_staged(kv, core, coord, dev, s);
}

fn kv_tx_crash_and_recover<D>(kv: GforkKV&, core: gfork_core::GforkCore&, coord: gfork_2pc::TwoPcCoordinator&,
                              dev: D&, s: sim::Sim&, force_abort: bool = false) -> u64, bool {
    coord.crashed = true;
    let _ = gfork_2pc::coord_recover_after_crash(coord, force_abort);
    return kv_tx_finish_staged(kv, core, coord, dev, s);
}

// Full-process crash recovery of a prepared 2PC transaction directly from durable `TX_TABLE_ID = 62`
// (`_2pc/intent/<tx_id>` + `_2pc/staged/<tx_id>`) after `kv_recover` wiped all volatile RAM!
fn kv_tx_recover_staged<D>(kv: GforkKV&, core: gfork_core::GforkCore&, coord: gfork_2pc::TwoPcCoordinator&,
                           dev: D&, s: sim::Sim&, tx_id: u64, force_abort: bool = false) -> u64, bool {
    if tx_id == 0 || kv.staged_tx != 0 { return 0, false; }
    let ikey = str("_2pc/intent/", tx_id);
    var ibytes: u8[>..] = [];
    let fi, iok = gfork_core::get(core, dev, s, TX_TABLE_ID, ikey[..], ibytes);
    if !iok || !fi { return 0, false; }
    let it, dok = gfork_2pc::decode_intent(ibytes[..]);
    if !dok || it.tx_id != tx_id { return 0, false; }
    // Terminal intents return idempotently BEFORE looking up `_2pc/staged/<tx_id>` (already deleted on finish!).
    if it.status == gfork_2pc::TxStatus.Committed || it.status == gfork_2pc::TxStatus.Aborted {
        return it.commit_ts, it.status == gfork_2pc::TxStatus.Committed;
    }
    let skey = str("_2pc/staged/", tx_id);
    var sbytes: u8[>..] = [];
    let fs, sok = gfork_core::get(core, dev, s, TX_TABLE_ID, skey[..], sbytes);
    if !sok || !fs { return 0, false; }
    var ops: KvBatchOp[>..] = [];
    var buf: u8[>..] = [];
    if !kv_decode_staged_batch(sbytes[..], ops, buf) { return 0, false; }
    coord.crashed = false;
    if it.tx_id >= coord.next_tx_id { coord.next_tx_id = it.tx_id + 1; }
    if it.commit_ts > coord.lamport_ts { coord.lamport_ts = it.commit_ts; }
    let idx = coord.intents.len;
    coord.intents.push(it);
    if force_abort {
        let _ = gfork_2pc::coord_abort(coord, idx);
    } else {
        for pi in 0..it.n_parts {
            let _ = gfork_2pc::coord_record_prepare(coord, idx, pi, kv.lamport_ts + 1);
        }
    }
    kv.staged_tx = tx_id;
    kv.staged_idx = idx;
    kv.staged_ops.clear();
    for op in ops { kv.staged_ops.push(op); }
    kv.staged_buf.clear();
    kv.staged_buf.append(buf[..]);
    return kv_tx_finish_staged(kv, core, coord, dev, s);
}

// ============================================================================
// Total-Cluster-Annihilation PITR DR (Authenticated WAL Chain + Witnessed MMR)
// ============================================================================

root struct DrArchive {
    wal_frames:  u8[>..]                      = [],
    wal_count:   i64                          = 0,
    wal_chain:   u8[32]                       = [0; 32], // Running BLAKE3-256 chain over all archived frames
    snap_hash:   u8[32]                       = [0; 32], // Cryptographically binds `snap.manifest_hash` to witness signature!
    base_lsn:    u64                          = 0,
    max_lsn:     u64                          = 0,
    has_merkle:  bool                         = false,
    merkle_n:    i64                          = 0,
    merkle_root: u8[32]                       = [0; 32],
    merkle_cp:   merkle_log::SignedCheckpoint = merkle_log::SignedCheckpoint {},
    sealed_sig:  u8[64]                       = [0; 64], // Witness sig over (base_lsn, max_lsn, wal_count, merkle_n, wal_chain, mmr_root, snap_hash)
    is_sealed:   bool                         = false,
}

fn dr_chain_step(prev: const u8[32]&, frame: const u8[:]) -> u8[32] {
    var buf: u8[>..] = [];
    buf.append(prev[..]);
    buf.append(frame);
    return blake3::hash(buf[..]);
}

fn dr_seal_payload(arch: const DrArchive&, out: u8[128]&) {
    for b in 0..8 { out[b] = ((arch.base_lsn >> (b * 8)) & 255) as! u8; }
    for b in 0..8 { out[8 + b] = ((arch.max_lsn >> (b * 8)) & 255) as! u8; }
    let wc = arch.wal_count as! u64;
    for b in 0..8 { out[16 + b] = ((wc >> (b * 8)) & 255) as! u8; }
    let mn = arch.merkle_n as! u64;
    for b in 0..8 { out[24 + b] = ((mn >> (b * 8)) & 255) as! u8; }
    for i in 0..32 { out[32 + i] = arch.wal_chain[i]; }
    for i in 0..32 { out[64 + i] = arch.merkle_root[i]; }
    for i in 0..32 { out[96 + i] = arch.snap_hash[i]; }
}

fn kv_dr_seal_archive<S>(arch: DrArchive&, mlog: const merkle_log::MerkleLog&,
                         signer: const S&, witness_id: u64) {
    if arch.has_merkle {
        arch.merkle_n = mlog.leaf_count;
        arch.merkle_root = merkle_log::root(mlog);
        arch.merkle_cp = merkle_log::make_checkpoint(mlog, signer, witness_id);
    }
    var payload: u8[128] = [0; 128];
    dr_seal_payload(arch, payload);
    arch.sealed_sig = merkle_log::sign_bytes(signer, payload[..]);
    arch.is_sealed = true;
}

fn kv_dr_backup_obj<D, C, S>(kv: GforkKV&, core: gfork_core::GforkCore&, mlog: const merkle_log::MerkleLog&,
                             dev: D&, s: sim::Sim&, signer: const S&, witness_id: u64,
                             snap: gfork_core::SnapshotManifest&, store: C&,
                             arch: DrArchive&) -> bool {
    arch.wal_frames.clear();
    arch.wal_count = 0;
    arch.wal_chain = blake3::hash("gfork.dr.wal.v1");
    arch.is_sealed = false;
    if !kv_flush_cold(kv, core, dev, s, false) { return false; }
    let ok = gfork_core::create_snapshot_obj(core, dev, s, store, snap);
    if !ok { return false; }
    arch.snap_hash = snap.manifest_hash;
    arch.base_lsn = snap.base_lsn;
    arch.max_lsn = max(snap.base_lsn, kv.global_lsn);
    arch.has_merkle = kv.cfg.tamper_evident;
    kv_dr_seal_archive(arch, mlog, signer, witness_id);
    return true;
}

fn kv_dr_backup<D, S>(kv: GforkKV&, core: gfork_core::GforkCore&, mlog: const merkle_log::MerkleLog&,
                      dev: D&, s: sim::Sim&, signer: const S&, witness_id: u64,
                      snap: gfork_core::SnapshotManifest&, store: gfork_core::ContentStore&,
                      arch: DrArchive&) -> bool {
    return kv_dr_backup_obj(kv, core, mlog, dev, s, signer, witness_id, snap, store, arch);
}

fn kv_dr_archive_frame(arch: DrArchive&, lsn: u64, op: u8, shard_id: i64, key: const u8[:], val: const u8[:]) {
    let base = arch.wal_frames.len;
    arch.wal_frames.resize(base + 18, 0);
    for b in 0..8 { arch.wal_frames[base + b] = ((lsn >> (b * 8)) & 255) as! u8; }
    arch.wal_frames[base + 8] = op; // 1=put, 2=del
    arch.wal_frames[base + 9] = kv_table_id(shard_id);
    for b in 0..4 { arch.wal_frames[base + 10 + b] = (((key.len as! u32) >> (b * 8)) & 255) as! u8; }
    for b in 0..4 { arch.wal_frames[base + 14 + b] = (((val.len as! u32) >> (b * 8)) & 255) as! u8; }
    arch.wal_frames.append(key);
    if op == 1 && val.len > 0 { arch.wal_frames.append(val); }
    arch.wal_chain = dr_chain_step(arch.wal_chain, arch.wal_frames[base..]);
    arch.wal_count += 1;
    if lsn > arch.max_lsn { arch.max_lsn = lsn; }
    arch.is_sealed = false; // Must re-seal archive with witness after appending frames
}

fn kv_dr_archive_put(arch: DrArchive&, lsn: u64, shard_id: i64, key: const u8[:], val: const u8[:]) {
    kv_dr_archive_frame(arch, lsn, 1, shard_id, key, val);
}

fn kv_dr_archive_del(arch: DrArchive&, lsn: u64, shard_id: i64, key: const u8[:]) {
    kv_dr_archive_frame(arch, lsn, 2, shard_id, key, "");
}

// Commits pending local writes to `<C>` ObjectStore as a durable micro-batch (for `Durability::S3BatchSync`).
fn kv_sync_s3_batch<D, C>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                          store: C&, snap_out: gfork_core::SnapshotManifest&) -> bool {
    if !kv_flush_cold(kv, core, dev, s, false) { return false; }
    if !gfork_core::create_snapshot_obj(core, dev, s, store, snap_out) { return false; }
    if snap_out.base_lsn > kv.s3_synced_lsn { kv.s3_synced_lsn = snap_out.base_lsn; }
    gfork_core::set_s3_acked_lsn(core, snap_out.base_lsn);
    return true;
}

// Real synchronous `S3BatchSync` single-key commit: writes local WAL + replicates to `<C>` ObjectStore before acking!
fn kv_put_s3_sync<D, C>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                        store: C&, key: const u8[:], val: const u8[:],
                        snap_out: gfork_core::SnapshotManifest&) -> u64, bool {
    let lsn, ok = kv_put(kv, core, dev, s, key, val);
    if !ok { return 0, false; }
    if kv.cfg.durability == Durability.S3BatchSync {
        if !kv_sync_s3_batch(kv, core, dev, s, store, snap_out) { return 0, false; }
    }
    return lsn, true;
}

// Real synchronous `S3BatchSync` multi-key batch commit!
fn kv_batch_commit_s3_sync<D, C>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                                 store: C&, batch: const KvBatch&,
                                 snap_out: gfork_core::SnapshotManifest&) -> u64, bool {
    let lsn, ok = kv_batch_commit(kv, core, dev, s, batch);
    if !ok { return 0, false; }
    if kv.cfg.durability == Durability.S3BatchSync {
        if !kv_sync_s3_batch(kv, core, dev, s, store, snap_out) { return 0, false; }
    }
    return lsn, true;
}

// Publishes worst-case local WAL pressure + S3 replication lag permille onto a shared `ilp::DbrRope`.
fn kv_update_dbr_rope(kv: const GforkKV&, core: const gfork_core::GforkCore&,
                      rope: ilp::DbrRope&, max_s3_lag_lsn: u64 = 256) -> i64 {
    let wal_p = gfork_core::wal_pressure_permille(core);
    let s3_p = if kv.cfg.durability == Durability.S3BatchSync || core.require_s3_ack_for_rotate {
        gfork_core::s3_lag_permille(core, max_s3_lag_lsn)
    } else {
        0
    };
    let worst = max(wal_p, s3_p);
    ilp::dbr_publish_permille(rope, worst);
    return worst;
}

pure fn kv_is_s3_durable(kv: const GforkKV&, lsn: u64) -> bool {
    return lsn == 0 || kv.s3_synced_lsn >= lsn;
}

// Shared pre-verification for DR restore: verifies witness signature, optional Merkle checkpoint,
// full BLAKE3 WAL chain, strictly increasing LSNs, and restores snapshot via `<C>` ObjectStore.
fn kv_dr_preverify<C, S>(cfg: KvConfig, snap: const gfork_core::SnapshotManifest&, store: C&,
                         arch: const DrArchive&, signer: const S&,
                         expected_min_lsn: u64, expected_min_leaves: i64,
                         restored_snap: gfork_core::TempSnap&) -> bool {
    if !arch.is_sealed || arch.max_lsn < expected_min_lsn || arch.base_lsn != snap.base_lsn {
        return false;
    }
    if !blake3::digest_eq(arch.snap_hash, snap.manifest_hash) { return false; }
    var payload: u8[128] = [0; 128];
    dr_seal_payload(arch, payload);
    if !merkle_log::verify_bytes(signer, payload[..], arch.sealed_sig) { return false; }
    if cfg.tamper_evident {
        if !arch.has_merkle || arch.merkle_n < expected_min_leaves { return false; }
        if !merkle_log::verify_checkpoint(signer, arch.merkle_cp) { return false; }
        if !blake3::digest_eq(arch.merkle_cp.mmr_root, arch.merkle_root) { return false; }
        if arch.merkle_cp.tree_size != arch.merkle_n { return false; }
    }
    var vpos: i64 = 0;
    var vcnt: i64 = 0;
    var vchain = blake3::hash("gfork.dr.wal.v1");
    var last_lsn = snap.base_lsn;
    while vpos < arch.wal_frames.len {
        if vpos + 18 > arch.wal_frames.len { return false; }
        let flsn = load_le64(arch.wal_frames[..], vpos);
        let fop = arch.wal_frames[vpos + 8];
        let klen = (load_le32(arch.wal_frames[..], vpos + 10) as! u32) as i64;
        let vlen = (load_le32(arch.wal_frames[..], vpos + 14) as! u32) as i64;
        if (fop != 1 && fop != 2) || klen < 0 || vlen < 0 || (fop == 2 && vlen != 0) { return false; }
        let flen = 18 + klen + (if fop == 1 { vlen } else { 0 });
        if vpos + flen > arch.wal_frames.len { return false; }
        if flsn <= last_lsn { return false; }
        vchain = dr_chain_step(vchain, arch.wal_frames[vpos..vpos + flen]);
        last_lsn = flsn;
        vcnt += 1;
        vpos += flen;
    }
    if vcnt != arch.wal_count || !blake3::digest_eq(vchain, arch.wal_chain) {
        return false;
    }
    if arch.wal_count > 0 && (last_lsn != arch.max_lsn || last_lsn < expected_min_lsn) { return false; }
    return gfork_core::restore_until_obj(snap.base_lsn, snap, store, "", restored_snap);
}

fn kv_dr_flush_batch<D>(kv_out: GforkKV&, core_out: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                        batch: KvBatch&, est_bytes: i64&) -> bool {
    if batch.ops.len == 0 { return true; }
    let _, ok = kv_batch_commit(kv_out, core_out, dev, s, batch);
    batch_clear(batch);
    est_bytes = 0;
    return ok;
}

fn kv_dr_apply_verified<D>(cfg: KvConfig, dev: D&, s: sim::Sim&,
                           snap: const gfork_core::SnapshotManifest&,
                           arch: const DrArchive&, restored_snap: const gfork_core::TempSnap&,
                           kv_out: GforkKV&, core_out: gfork_core::GforkCore&) -> bool {
    kv_reset_mem(kv_out, cfg);
    let max_batch_bytes = min(gfork_core::MAX_WAL_FRAME_BYTES, gfork_core::effective_wal_cap(core_out));
    var batch = KvBatch {};
    var est_bytes: i64 = 0;
    for i in 0..restored_snap.recs.len {
        let n = restored_snap.recs[i];
        if n.table_id >= gfork_core::STREAM_TABLE_ID || n.deleted { continue; }
        let k = restored_snap.arena[n.k_off..n.k_off + n.k_len];
        let v = restored_snap.arena[n.v_off..n.v_off + n.v_len];
        let op_est = gfork_core::align_page_up(gfork_core::WAL_PAGE_HDR + gfork_core::WAL_REC_HDR + k.len + v.len);
        if batch.ops.len >= gfork_core::WORKER_RING_CAP || (batch.ops.len > 0 && est_bytes + op_est > max_batch_bytes) {
            if !kv_dr_flush_batch(kv_out, core_out, dev, s, batch, est_bytes) { return false; }
        }
        batch_put(batch, k, v);
        est_bytes += op_est;
    }
    var pos: i64 = 0;
    while pos < arch.wal_frames.len {
        let fop = arch.wal_frames[pos + 8];
        let klen = (load_le32(arch.wal_frames[..], pos + 10) as! u32) as i64;
        let vlen = (load_le32(arch.wal_frames[..], pos + 14) as! u32) as i64;
        pos += 18;
        let k = arch.wal_frames[pos..pos + klen];
        if fop == 1 {
            let v = arch.wal_frames[pos + klen..pos + klen + vlen];
            pos += klen + vlen;
            let op_est = gfork_core::align_page_up(gfork_core::WAL_PAGE_HDR + gfork_core::WAL_REC_HDR + k.len + v.len);
            if batch.ops.len >= gfork_core::WORKER_RING_CAP || (batch.ops.len > 0 && est_bytes + op_est > max_batch_bytes) {
                if !kv_dr_flush_batch(kv_out, core_out, dev, s, batch, est_bytes) { return false; }
            }
            batch_put(batch, k, v);
            est_bytes += op_est;
        } else {
            pos += klen;
            let op_est = gfork_core::align_page_up(gfork_core::WAL_PAGE_HDR + gfork_core::WAL_REC_HDR + k.len);
            if batch.ops.len >= gfork_core::WORKER_RING_CAP || (batch.ops.len > 0 && est_bytes + op_est > max_batch_bytes) {
                if !kv_dr_flush_batch(kv_out, core_out, dev, s, batch, est_bytes) { return false; }
            }
            batch_del(batch, k);
            est_bytes += op_est;
        }
    }
    if !kv_dr_flush_batch(kv_out, core_out, dev, s, batch, est_bytes) { return false; }
    for c in snap.cursors {
        let _, cok = kv_cursor_advance(kv_out, core_out, dev, s, gfork_core::cursor_name(c), c.acked_lsn, c.updated_ms);
        if !cok { return false; }
    }
    if arch.max_lsn > core_out.bounds.tail {
        if !kv_flush_cold(kv_out, core_out, dev, s, false) { return false; }
        if !gfork_core::advance_lsn_floor(core_out, dev, s, arch.max_lsn) { return false; }
    }
    if arch.max_lsn > kv_out.global_lsn { kv_out.global_lsn = arch.max_lsn; }
    if arch.max_lsn > kv_out.lamport_ts { kv_out.lamport_ts = arch.max_lsn; }
    return true;
}

// Generic `<D, C, S>` fail-closed PITR DR restore onto any freshly opened empty block device `D`
// (`SimBlockDev` or `DirectIoRing`) from any `<C>` `ObjectStore` (`ContentStore`, `SimS3`, `s3::S3Client`).
fn kv_dr_restore_verified_obj<D, C, S>(cfg: KvConfig, dev: D&, s: sim::Sim&,
                                       snap: const gfork_core::SnapshotManifest&, store: C&,
                                       arch: const DrArchive&, signer: const S&,
                                       expected_min_lsn: u64, expected_min_leaves: i64,
                                       kv_out: GforkKV&, core_out: gfork_core::GforkCore&) -> bool {
    // Fail closed if `core_out` is not a freshly opened empty target device (prevents silent merge!).
    if core_out.bounds.tail != 0 || core_out.cold_segs.len != 0 ||
       core_out.cursors.len != 0 || core_out.cfg.disk_cap_bytes == 0 {
        return false;
    }
    var restored_snap = gfork_core::TempSnap {};
    if !kv_dr_preverify(cfg, snap, store, arch, signer, expected_min_lsn, expected_min_leaves, restored_snap) {
        return false;
    }
    return kv_dr_apply_verified(cfg, dev, s, snap, arch, restored_snap, kv_out, core_out);
}

// Fail-closed Total-Cluster-Annihilation PITR DR restore on `SimBlockDev` + `ContentStore` (zeroes target disk first).
fn kv_dr_restore_verified<S>(cfg: KvConfig, dev: storage_sim::SimBlockDev&, s: sim::Sim&,
                             snap: const gfork_core::SnapshotManifest&, store: gfork_core::ContentStore&,
                             arch: const DrArchive&, signer: const S&,
                             expected_min_lsn: u64, expected_min_leaves: i64,
                             kv_out: GforkKV&, core_out: gfork_core::GforkCore&) -> bool {
    var restored_snap = gfork_core::TempSnap {};
    if !kv_dr_preverify(cfg, snap, store, arch, signer, expected_min_lsn, expected_min_leaves, restored_snap) {
        return false;
    }
    for i in 0..dev.durable.len { dev.durable[i] = 0; }
    dev.pending.clear();
    dev.pending_data.clear();
    let ccfg = gfork_core::CoreConfig {
        wal_zone_bytes: cfg.wal_zone_bytes,
        disk_cap_bytes: if dev.durable.len > 0 { dev.durable.len } else { cfg.disk_cap_bytes },
    };
    if !gfork_core::open_sim(core_out, dev, s, ccfg) { return false; }
    return kv_dr_apply_verified(cfg, dev, s, snap, arch, restored_snap, kv_out, core_out);
}

// ============================================================================
// Pluggable `trace_ir` Inspector Card for `tools/gfork_dash.goose`
// ============================================================================

fn inspect_html(kv: const GforkKV&, core: const gfork_core::GforkCore&, out: u8[>..]&) {
    var live: i64 = 0;
    var cold: i64 = 0;
    for e in kv.ents {
        if !e.tomb {
            live += 1;
            if e.is_cold { cold += 1; }
        }
    }
    format(out, "<div class=\"card\"><h3>GforkKV</h3>",
           "<p>shards=", kv.cfg.n_shards, " lsn=", kv.global_lsn,
           " lamport_ts=", kv.lamport_ts, " live_keys=", live, " cold_keys=", cold,
           " ordered=", kv.cfg.ordered, " tamper_evident=", kv.cfg.tamper_evident,
           " cursors=", core.cursors.len, "</p></div>");
}

// ============================================================================
// Stage 38B 95/5 Zero-Config Scoped Embedded Opener (`kv_open`)
// Hides the 4-handle `(kv, core, dev, sim)` setup/config/teardown ceremony for
// 95% embedded callers: auto create-or-recover, 16 MiB WAL / 256 MiB disk,
// `evict_ram = true`, 0 sim fault injection, and RAII `defer direct_close`.
// ============================================================================

fn kv_open<F>(path: const u8[:],
              wal_zone_bytes: i64 = 16777216,
              disk_cap_bytes: i64 = 268435456,
              evict_ram: bool = true) -> bool {
    if path.len == 0 { return false; }
    var sl: i64 = path.len - 1;
    while sl >= 0 && path[sl] != '/' && path[sl] != '\\' { sl -= 1; }
    let dir_path: const u8[:] = if sl == 0 { "/" }
                                else if sl == 2 && path[1] == ':' { path[..3] }
                                else if sl > 0 { path[..sl] }
                                else { "." };
    var kv = GforkKV {};
    var core = gfork_core::GforkCore {};
    var dev = storage_sim::DirectIoRing {};
    var s = sim::Sim {};
    sim::init_seed(s, 1, 1000000);
    s.buggify_on = false;
    s.check_cov = false;
    let create_fresh = !file_exists(path);
    let cfg = KvConfig {
        wal_zone_bytes: wal_zone_bytes,
        disk_cap_bytes: disk_cap_bytes,
        ..
    };
    if !kv_open_direct(kv, core, dev, s, cfg, dir_path, path, create_fresh) { return false; }
    defer {
        if evict_ram && (core.hot_log.len > 0 || core.warm_log.len > 0) {
            let _ = kv_flush_cold(kv, core, dev, s, false);
        }
        storage_sim::direct_close(dev);
    }
    F(kv, core, dev, s);
    return true;
}

// 95/5 zero-config in-memory (Volatile) opener & 2-arg put/del without dummy `GforkCore`/`SimBlockDev`/`Sim`!
fn kv_open_mem(kv: GforkKV&, ordered: bool = false, init_cap: i64 = 256) {
    kv_reset_mem(kv, KvConfig { durability: Durability.Volatile, ordered: ordered, .. }, init_cap);
}

fn kv_write_mem(kv: GforkKV&, key: const u8[:], val: const u8[:], is_del: bool) -> u64, bool {
    if kv.cfg.durability != Durability.Volatile || kv.tab_cap <= 0 ||
       kv.tab_h.len < kv.tab_cap || kv.tab_ent.len < kv.tab_cap || kv.cfg.n_shards <= 0 {
        return 0, false;
    }
    let sid = kv_shard_of(key, kv.cfg.n_shards);
    let existing = kv_find_slot(kv, key, kv_hash64(key));
    if existing >= 0 && kv.ents[kv.tab_ent[existing]].prep_tx != 0 { return 0, false; }
    kv.global_lsn += 1;
    let lsn = kv.global_lsn;
    kv.lamport_ts += 1;
    let cts = kv.lamport_ts;
    let _ = kv_upsert_mem(kv, sid, key, val, lsn, cts, is_del);
    kv.hdrs[sid].shard_lsn = lsn;
    kv.hdrs[sid].commit_ts = cts;
    kv.hdrs[sid].puts += 1;
    return lsn, true;
}

fn kv_put_mem(kv: GforkKV&, key: const u8[:], val: const u8[:]) -> u64, bool {
    return kv_write_mem(kv, key, val, false);
}

fn kv_del_mem(kv: GforkKV&, key: const u8[:]) -> u64, bool {
    return kv_write_mem(kv, key, "", true);
}
