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
import std, os, fs, sim, binary, blake3, bits, law, vsimd, storage_sim, gfork_core, merkle_log, gfork_2pc, ilp, json;

namespace gfork_kv;

const MAX_SHARDS:   i64 = 60; // Exact 1:1 mapping to GforkCore table IDs 1..60 (61=stream, 62=2PC, 63=cursors)
const HASH_EMPTY:   u64 = 0;
const SWISS_EMPTY:  u8  = 0x80; // Top bit = 1 => empty; occupied slots store 7-bit H2 tag (`0..127`)
const HOT_FL_TOMB:  u32 = 1;
const HOT_FL_COLD:  u32 = 2;
const HOT_FL_TTL:   u32 = 4;
const HOT_FL_BIG:   u32 = 8;
const TX_TABLE_ID:  u8  = gfork_core::TX_TABLE_ID;

// Compact 24 B hot metadata aligned 1:1 with `ents[]` (2.67 entries/CL vs 104 B `KvEntry`, `CP-210a`!).
struct KvHotMeta {
    key_off: u32 = 0,
    key_len: u32 = 0,
    val_off: u32 = 0,
    val_len: u32 = 0,
    hash_lo: u32 = 0,
    flags:   u32 = 0,
}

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
    max_memory_bytes: i64        = 0,    // Optional `maxmemory` LRU cap in bytes (`0` = unlimited)
    hash_seed:        u64        = 0,    // HashDoS defense: 0 = auto `random_seed()` (non-zero = fixed seed for deterministic VOPR/sim)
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
    prep_tx:          u64  = 0, // Non-zero while locked by an active 2PC Preparing transaction
    expire_wall_ns:   i64  = 0, // Optional key TTL (0 = never expires; 0% tax on non-TTL keys)
    last_access_tick: u64  = 0, // Monotonic LRU touch tick for `max_memory_bytes` eviction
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

pure fn kv_hash64(key: const u8[:], seed: u64 = 0) -> u64 {
    // Stage 43D/53B: 8B-word-mixed `std::hash` + per-instance HashDoS seed + avalanche finalizer (never 0!).
    var h = hash(key) ^ seed;
    h ^= h >> 33;
    h *= 0xFF51AFD7ED558CCD;
    h ^= h >> 33;
    return if h == HASH_EMPTY { 1 } else { h };
}

pure inline fn kv_key_hash(kv: const GforkKV&, key: const u8[:]) -> u64 {
    return kv_hash64(key, kv.hash_seed);
}

pure inline fn kv_h2(h: u64) -> u8 {
    return ((h >> 57) & 0x7F) as! u8;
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

pure inline fn bytes_cmp(a: const u8[:], b: const u8[:]) -> i64 {
    return compare(a, b);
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
    // Stage 43D (`CP-210a`): 5 B/slot SIMD SwissTable (`1 B tab_ctrl` + `4 B tab_ent`, +16 mirrored tail!)
    tab_cap:    i64                        = 0,
    tab_mask:   i64                        = 0,
    tab_used:   i64                        = 0,
    tab_ctrl:   u8[>..]                    = [],
    tab_ent:    i32[>..]                   = [],
    // Dense KV entry table + compact 24 B hot lookup slice + grow-only byte arena
    ents:             KvEntry[>..]         = [],
    hot_meta:         KvHotMeta[>..]       = [],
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
    staged_tx:       u64                   = 0,
    staged_idx:      i64                   = -1,
    prep_lock_cnt:   i64                   = 0,
    staged_ops:      KvBatchOp[>..]        = [],
    staged_buf:      u8[>..]               = [],
    // Stage 43C: O(log N) TTL min-heap, LRU eviction, non-blocking AsyncWal, BinaryFuse8 cold filters & OCC versionstamp
    access_tick:     u64                   = 0,
    evictions:       i64                   = 0,
    ttl_heap_exp:    i64[>..]              = [],
    ttl_heap_ent:    i64[>..]              = [],
    async_ops:               KvBatchOp[>..]           = [],
    async_buf:               u8[>..]                  = [],
    async_last_flush_ns:     i64                      = 0,       // CP-203: bounded flush timer for `AsyncWal`
    async_flush_interval_ns: i64                      = 5000000, // 5 ms max durability window for `AsyncWal`
    cold_fuse_descs: bits::BinaryFuseDesc[>..] = [],
    cold_fuse_fp:    u8[>..]                  = [],
    cold_fuse_segs:  i64                      = 0,
    cold_fuse_skips: i64                      = 0,
    versionstamp:    u64                      = 0,
    hash_seed:       u64                      = 0,
    lru_cursor:      u64                      = 0x9E3779B97F4A7C15,
}

fn kv_reset_mem(kv: GforkKV&, cfg_in: KvConfig, init_cap: i64 = 256) {
    var cfg = cfg_in;
    cfg.n_shards = clamp(cfg.n_shards, 1, MAX_SHARDS);
    kv.cfg = cfg;
    kv.hash_seed = if cfg.hash_seed != 0 { cfg.hash_seed } else { random_seed() };
    kv.lru_cursor = 0x9E3779B97F4A7C15;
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
    kv.tab_ctrl.clear();
    kv.tab_ctrl.resize(cap + 16, SWISS_EMPTY);
    kv.tab_ent.clear();
    kv.tab_ent.resize(cap, -1);
    kv.ents.clear();
    kv.hot_meta.clear();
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
    kv.prep_lock_cnt = 0;
    kv.staged_ops.clear();
    kv.staged_buf.clear();
    kv.access_tick = 0;
    kv.evictions = 0;
    kv.ttl_heap_exp.clear();
    kv.ttl_heap_ent.clear();
    kv.async_ops.clear();
    kv.async_buf.clear();
    kv.cold_fuse_descs.clear();
    kv.cold_fuse_fp.clear();
    kv.cold_fuse_segs = 0;
    kv.cold_fuse_skips = 0;
    kv.versionstamp = 0;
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

inline fn kv_sync_hot_meta(kv: GforkKV&, ei: i64) {
    let e = kv.ents[ei];
    var fl: u32 = 0;
    if e.tomb { fl |= HOT_FL_TOMB; }
    if e.is_cold { fl |= HOT_FL_COLD; }
    if e.expire_wall_ns > 0 { fl |= HOT_FL_TTL; }
    if e.key_off > 0x7FFFFFFF || e.val_off > 0x7FFFFFFF || e.key_len > 0x7FFFFFFF || e.val_len > 0x7FFFFFFF {
        fl |= HOT_FL_BIG;
    }
    let hm = KvHotMeta {
        key_off: e.key_off as! u32,
        key_len: e.key_len as! u32,
        val_off: e.val_off as! u32,
        val_len: e.val_len as! u32,
        hash_lo: (e.hash & 0xFFFFFFFF) as! u32,
        flags:   fl,
    };
    if ei < kv.hot_meta.len { kv.hot_meta[ei] = hm; } else { kv.hot_meta.push(hm); }
}

inline fn kv_ctrl_set(ctrl: u8[:], cap: i64, slot: i64, c: u8) {
    ctrl[slot] = c;
    if slot < 16 { ctrl[cap + slot] = c; }
}

fn kv_rehash(kv: GforkKV&, new_cap: i64) {
    let mask = new_cap - 1;
    var nc: u8[>..] = [];
    var ne: i32[>..] = [];
    nc.resize(new_cap + 16, SWISS_EMPTY);
    ne.resize(new_cap, -1);
    let vemp = vsimd::splat_u8x16(SWISS_EMPTY);
    var used: i64 = 0;
    for i in 0..kv.tab_cap {
        if kv.tab_ctrl[i] != SWISS_EMPTY {
            let ei = kv.tab_ent[i];
            let h = kv.ents[ei].hash;
            let h2 = kv_h2(h);
            var pos = (h as! i64) & mask;
            loop {
                let g = vsimd::load_u8x16(nc[..], pos);
                let em = vsimd::movemask_u8x16(vsimd::cmpeq_u8x16(g, vemp)) as u64;
                if em != 0 {
                    let sl = (pos + ctz(em)) & mask;
                    kv_ctrl_set(nc[..], new_cap, sl, h2);
                    ne[sl] = ei;
                    used += 1;
                    break;
                }
                pos = (pos + 16) & mask;
            }
        }
    }
    kv.tab_cap = new_cap;
    kv.tab_mask = mask;
    kv.tab_used = used;
    kv.tab_ctrl.clear();
    kv.tab_ctrl.append(nc[..]);
    kv.tab_ent.clear();
    kv.tab_ent.append(ne[..]);
}

// 16-wide SIMD SwissTable lookup (`5 B/slot`, 0 wrap-around branches via +16 mirrored ctrl tail!).
fn kv_find_slot(kv: const GforkKV&, key: const u8[:], h: u64) -> i64 {
    let cap = kv.tab_cap;
    if cap <= 0 { return -1; }
    let mask = kv.tab_mask;
    let h2 = kv_h2(h);
    let vh2 = vsimd::splat_u8x16(h2);
    let vemp = vsimd::splat_u8x16(SWISS_EMPTY);
    var pos = (h as! i64) & mask;
    var probed: i64 = 0;
    let h_lo = h as! u32;
    let klen = key.len;
    let hot_n = kv.hot_meta.len;
    while probed < cap {
        let g = vsimd::load_u8x16(kv.tab_ctrl[..], pos);
        var m = vsimd::movemask_u8x16(vsimd::cmpeq_u8x16(g, vh2)) as u64;
        while m != 0 {
            let bit = ctz(m);
            m &= m - 1;
            let sl = (pos + bit) & mask;
            let ei = kv.tab_ent[sl];
            if ei >= 0 {
                // CP-200 (`S5c`): 24 B `KvHotMeta` filter-first probe (avoids touching 104 B `KvEntry` on misses!).
                if ei < hot_n {
                    let hm = kv.hot_meta[ei];
                    if (hm.flags & HOT_FL_BIG) == 0 {
                        if hm.hash_lo == h_lo && hm.key_len == klen {
                            let ko: i64 = hm.key_off;
                            if kv.arena[ko..ko + klen] == key { return sl; }
                        }
                        continue;
                    }
                }
                if kv.ents[ei].hash == h && entry_key(kv, ei) == key {
                    return sl;
                }
            }
        }
        if vsimd::movemask_u8x16(vsimd::cmpeq_u8x16(g, vemp)) != 0 {
            return -1;
        }
        pos = (pos + 16) & mask;
        probed += 16;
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

// Stage 43C: Prunes tombstoned/evicted entry `ei` from `ord_leaf_ents` so ordered scans never walk dead tombstones!
fn kv_ordered_remove(kv: GforkKV&, ei: i64) {
    if !kv.cfg.ordered || kv.ord_dir_blk.len == 0 { return; }
    let key = entry_key(kv, ei);
    let di = kv_ord_find_dir(kv, key);
    let bi = kv.ord_dir_blk[di];
    let base = bi * ORD_LEAF_CAP;
    let blen = kv.ord_leaf_len[bi];
    let pos = kv_ord_leaf_lb(kv, bi, key);
    if pos >= blen || kv.ord_leaf_ents[base + pos] != ei { return; }
    for i in pos..(blen - 1) {
        kv.ord_leaf_ents[base + i] = kv.ord_leaf_ents[base + i + 1];
    }
    let nlen = blen - 1;
    kv.ord_leaf_len[bi] = nlen;
    if nlen == 0 {
        for j in di..(kv.ord_dir_blk.len - 1) {
            kv.ord_dir_blk[j] = kv.ord_dir_blk[j + 1];
            kv.ord_dir_min[j] = kv.ord_dir_min[j + 1];
        }
        let _ = kv.ord_dir_blk.pop();
        let _ = kv.ord_dir_min.pop();
    } else if pos == 0 {
        kv.ord_dir_min[di] = kv.ord_leaf_ents[base];
    }
}

// Stage 43C: O(log N) min-heap TTL helpers + `max_memory_bytes` LRU eviction!
fn kv_ttl_heap_push(kv: GforkKV&, exp_ns: i64, ei: i64) {
    var i = kv.ttl_heap_exp.len;
    kv.ttl_heap_exp.push(exp_ns);
    kv.ttl_heap_ent.push(ei);
    while i > 0 {
        let p = (i - 1) >> 1;
        if kv.ttl_heap_exp[p] <= kv.ttl_heap_exp[i] { break; }
        let te = kv.ttl_heap_exp[p]; kv.ttl_heap_exp[p] = kv.ttl_heap_exp[i]; kv.ttl_heap_exp[i] = te;
        let ti = kv.ttl_heap_ent[p]; kv.ttl_heap_ent[p] = kv.ttl_heap_ent[i]; kv.ttl_heap_ent[i] = ti;
        i = p;
    }
}

fn kv_expire_due(kv: GforkKV&, now_wall_ns: i64) -> i64 {
    kv.now_wall_ns = now_wall_ns;
    var expired: i64 = 0;
    while kv.ttl_heap_exp.len > 0 && kv.ttl_heap_exp[0] <= now_wall_ns {
        let exp0 = kv.ttl_heap_exp[0];
        let ei = kv.ttl_heap_ent[0];
        let last_e = kv.ttl_heap_exp.pop();
        let last_i = kv.ttl_heap_ent.pop();
        if kv.ttl_heap_exp.len > 0 {
            kv.ttl_heap_exp[0] = last_e;
            kv.ttl_heap_ent[0] = last_i;
            var p: i64 = 0;
            let n = kv.ttl_heap_exp.len;
            loop {
                let l = p * 2 + 1;
                if l >= n { break; }
                var sm = l;
                if l + 1 < n && kv.ttl_heap_exp[l + 1] < kv.ttl_heap_exp[l] { sm = l + 1; }
                if kv.ttl_heap_exp[p] <= kv.ttl_heap_exp[sm] { break; }
                let te = kv.ttl_heap_exp[p]; kv.ttl_heap_exp[p] = kv.ttl_heap_exp[sm]; kv.ttl_heap_exp[sm] = te;
                let ti = kv.ttl_heap_ent[p]; kv.ttl_heap_ent[p] = kv.ttl_heap_ent[sm]; kv.ttl_heap_ent[sm] = ti;
                p = sm;
            }
        }
        if ei >= 0 && ei < kv.ents.len && !kv.ents[ei].tomb &&
           kv.ents[ei].expire_wall_ns == exp0 && kv.ents[ei].prep_tx == 0 {
            let old_vlen = if !kv.ents[ei].is_cold { kv.ents[ei].val_len } else { 0 };
            kv.live_arena_bytes = max(0, kv.live_arena_bytes - old_vlen);
            kv.ents[ei].tomb = true;
            kv.ents[ei].val_len = 0;
            kv.ents[ei].expire_wall_ns = 0;
            kv_sync_hot_meta(kv, ei);
            kv_ordered_remove(kv, ei);
            expired += 1;
        }
    }
    return expired;
}

fn kv_evict_lru_to_budget(kv: GforkKV&, keep_ei: i64) {
    let cap = kv.cfg.max_memory_bytes;
    if cap <= 0 { return; }
    // Durable modes (`QuorumSync`/`S3BatchSync`) spill via `kv_flush_cold` rather than RAM-only tombs (0 resurrection!).
    if kv.cfg.durability != Durability.Volatile && kv.cfg.durability != Durability.AsyncWal { return; }
    let n = kv.ents.len;
    if n == 0 { return; }
    while kv.live_arena_bytes > cap {
        var victim: i64 = -1;
        var min_tick: u64 = 0xFFFFFFFFFFFFFFFF;
        if n <= 32 {
            for i in 0..n {
                if i == keep_ei { continue; }
                let e = kv.ents[i];
                if !e.tomb && !e.is_cold && e.prep_tx == 0 && e.val_len > 0 && e.last_access_tick < min_tick {
                    min_tick = e.last_access_tick;
                    victim = i;
                }
            }
        } else {
            // O(1) Redis-style 16-sample LRU eviction (avoids O(N^2) full-table scan under memory pressure!).
            for _ in 0..16 {
                kv.lru_cursor ^= kv.lru_cursor >> 12;
                kv.lru_cursor ^= kv.lru_cursor << 25;
                kv.lru_cursor ^= kv.lru_cursor >> 27;
                let idx = ((kv.lru_cursor * 0x2545F4914F6CDD1D) % (n as! u64)) as i64;
                if idx == keep_ei { continue; }
                let e = kv.ents[idx];
                if !e.tomb && !e.is_cold && e.prep_tx == 0 && e.val_len > 0 && e.last_access_tick < min_tick {
                    min_tick = e.last_access_tick;
                    victim = idx;
                }
            }
            if victim < 0 {
                // Rare sparse-live fallback: probe linearly from cursor to find any remaining live victim.
                let start = (kv.lru_cursor % (n as! u64)) as i64;
                for step in 0..n {
                    let i = (start + step) % n;
                    if i == keep_ei { continue; }
                    let e = kv.ents[i];
                    if !e.tomb && !e.is_cold && e.prep_tx == 0 && e.val_len > 0 {
                        victim = i;
                        break;
                    }
                }
            }
        }
        if victim < 0 { break; }
        let vlen = kv.ents[victim].val_len;
        kv.live_arena_bytes = max(0, kv.live_arena_bytes - vlen);
        kv.ents[victim].tomb = true;
        kv.ents[victim].val_len = 0;
        kv.ents[victim].expire_wall_ns = 0;
        kv_sync_hot_meta(kv, victim);
        kv_ordered_remove(kv, victim);
        kv.evictions += 1;
        if kv.cfg.durability == Durability.AsyncWal {
            let ko = kv.async_buf.len;
            kv.async_buf.append(entry_key(kv, victim));
            kv.async_ops.push(KvBatchOp { is_del: true, key_off: ko, key_len: kv.ents[victim].key_len, val_off: 0, val_len: 0 });
        }
    }
}

// Appends 1 `BinaryFuse8` filter directly from RAM `core.warm_log` keys (0 disk reads on `kv_flush_cold`!).
fn kv_collect_warm_fuse_keys(core: const gfork_core::GforkCore&, khs_out: u64[>..]&) {
    khs_out.clear();
    for rec in core.warm_log {
        if rec.table_id < gfork_core::STREAM_TABLE_ID {
            khs_out.push(gfork_core::key_hash64(rec.table_id, core.kv_arena[rec.k_off..rec.k_off + rec.k_len]));
        }
    }
}

fn kv_append_cold_fuse_from_khs(kv: GforkKV&, khs: const u64[:]) {
    if khs.len > 0 {
        if !bits::bf8_append_slab(khs, kv.cold_fuse_descs, kv.cold_fuse_fp) {
            kv.cold_fuse_descs.push(bits::BinaryFuseDesc {});
        }
    }
}

fn kv_rebuild_cold_fuses<D>(kv: GforkKV&, core: const gfork_core::GforkCore&, dev: D&, s: sim::Sim&) {
    kv.cold_fuse_descs.clear();
    kv.cold_fuse_fp.clear();
    kv.cold_fuse_segs = core.cold_segs.len;
    var seg_raw: u8[>..] = [];
    var recs: gfork_core::KvRec[>..] = [];
    var seg_arena: u8[>..] = [];
    var khs: u64[>..] = [];
    for si in 0..core.cold_segs.len {
        let seg = core.cold_segs[si];
        seg_raw.clear();
        let r = gfork_core::bio_read(dev, s, seg.disk_off as! i64, seg.disk_len, seg_raw);
        if r.status == storage_sim::IoStatus.Ok &&
           gfork_core::decode_cold_segment(seg_raw[..], seg.digest, recs, seg_arena) {
            khs.clear();
            for rec in recs {
                if rec.table_id < gfork_core::STREAM_TABLE_ID {
                    khs.push(gfork_core::key_hash64(rec.table_id, seg_arena[rec.k_off..rec.k_off + rec.k_len]));
                }
            }
            kv_append_cold_fuse_from_khs(kv, khs[..]);
        } else {
            // Fail-open sentinel only on read/decode error (never on empty non-KV segments!).
            kv.cold_fuse_descs.push(bits::BinaryFuseDesc {});
        }
    }
}

// Shared incremental 1-seg RAM flush + BinaryFuse8 update (rebuilds on `gc_cold_extents` reclamation!).
fn kv_flush_core_and_fuse<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                             rotate: bool = false) -> bool {
    gfork_core::freeze_warm(core);
    let prev_segs = core.cold_segs.len;
    let prev_gc = core.cold_gc_reclaimed_segs;
    var warm_khs: u64[>..] = [];
    kv_collect_warm_fuse_keys(core, warm_khs);
    if !gfork_core::flush_cold(core, dev, s) { return false; }
    // Update fuses immediately after committed `flush_cold` so a subsequent `rotate_wal` EIO never drops keys!
    if core.cold_gc_reclaimed_segs == prev_gc &&
       core.cold_segs.len == prev_segs + 1 &&
       kv.cold_fuse_segs == prev_segs {
        kv_append_cold_fuse_from_khs(kv, warm_khs[..]);
        kv.cold_fuse_segs = core.cold_segs.len;
    } else if core.cold_gc_reclaimed_segs != prev_gc || core.cold_segs.len != prev_segs {
        kv_rebuild_cold_fuses(kv, core, dev, s);
    }
    if !rotate { return true; }
    let gc_before_rot = core.cold_gc_reclaimed_segs;
    let ok_rot = gfork_core::rotate_wal(core, dev, s);
    if core.cold_gc_reclaimed_segs != gc_before_rot {
        kv_rebuild_cold_fuses(kv, core, dev, s);
    } else {
        // Any segment appended by `rotate_wal` holds only internal metadata (`CURSOR_TABLE_ID = 63`), 0 KV keys.
        kv.cold_fuse_segs = core.cold_segs.len;
    }
    return ok_rot;
}

pure fn kv_cold_fuses_may_contain(kv: const GforkKV&, tid: u8, key: const u8[:]) -> bool {
    if kv.cold_fuse_descs.len == 0 { return true; }
    let kh = gfork_core::key_hash64(tid, key);
    for fi in 0..kv.cold_fuse_descs.len {
        let d = kv.cold_fuse_descs[fi];
        if d.fp_len == 0 || bits::bf8_slab_contains(d, kv.cold_fuse_fp[..], kh) {
            return true;
        }
    }
    return false;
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
        kv_sync_hot_meta(kv, i);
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
    let cap = kv.tab_cap;
    let mask = kv.tab_mask;
    let h2 = kv_h2(h);
    let vh2 = vsimd::splat_u8x16(h2);
    let vemp = vsimd::splat_u8x16(SWISS_EMPTY);
    var pos = (h as! i64) & mask;
    var found_slot: i64 = -1;
    var ins_slot: i64 = -1;
    var probed: i64 = 0;
    while probed < cap {
        let g = vsimd::load_u8x16(kv.tab_ctrl[..], pos);
        var m = vsimd::movemask_u8x16(vsimd::cmpeq_u8x16(g, vh2)) as u64;
        while m != 0 {
            let bit = ctz(m);
            m &= m - 1;
            let sl = (pos + bit) & mask;
            let ei_cand = kv.tab_ent[sl];
            if ei_cand >= 0 && kv.ents[ei_cand].hash == h && entry_key(kv, ei_cand) == key {
                found_slot = sl;
                break;
            }
        }
        if found_slot >= 0 { break; }
        let em = vsimd::movemask_u8x16(vsimd::cmpeq_u8x16(g, vemp)) as u64;
        if em != 0 {
            ins_slot = (pos + ctz(em)) & mask;
            break;
        }
        pos = (pos + 16) & mask;
        probed += 16;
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
        kv.access_tick += 1;
        kv.ents[ei].last_access_tick = kv.access_tick;
        kv_sync_hot_meta(kv, ei);
        if is_del { kv_ordered_remove(kv, ei); } else { kv_ordered_insert(kv, ei); }
    } else {
        let ko = kv.arena.len;
        kv.arena.append(key);
        kv.live_arena_bytes += key.len + new_vlen;
        ei = kv.ents.len;
        kv.access_tick += 1;
        kv.ents.push(KvEntry {
            shard_id:  shard_id,
            key_off:   ko,
            key_len:   key.len,
            val_off:   vo,
            val_len:   new_vlen,
            lsn:       lsn,
            commit_ts: commit_ts,
            hash:      h,
            tomb:             is_del,
            is_cold:          false,
            prep_tx:          0,
            expire_wall_ns:   0,
            last_access_tick: kv.access_tick,
        });
        kv_sync_hot_meta(kv, ei);
        kv_ctrl_set(kv.tab_ctrl[..], kv.tab_cap, ins_slot, h2);
        kv.tab_ent[ins_slot] = ei as! i32;
        kv.tab_used += 1;
        if !is_del { kv_ordered_insert(kv, ei); }
    }
    if emit_event {
        kv.ev_lsn.push(lsn);
        kv.ev_ent.push(ei);
    }
    if !is_del && kv.cfg.max_memory_bytes > 0 && kv.live_arena_bytes > kv.cfg.max_memory_bytes {
        kv_evict_lru_to_budget(kv, ei);
    }
    if kv.arena.len >= 65536 && kv.live_arena_bytes * 2 <= kv.arena.len {
        let _ = kv_compact_arena(kv);
    }
    return ei;
}

fn kv_upsert_mem(kv: GforkKV&, shard_id: i64, key: const u8[:], val: const u8[:],
                 lsn: u64, commit_ts: u64, is_del: bool, emit_event: bool = true) -> i64 {
    return kv_upsert_mem_hinted(kv, shard_id, key, val, lsn, commit_ts, is_del, kv_key_hash(kv, key), emit_event);
}

// Shared helper for rebuilding in-memory KV state from Hot + Cold segments (skips internal tables >= 61).
fn kv_rebuild_from_core(kv: GforkKV&, core: const gfork_core::GforkCore&) {
    if kv.hash_seed == 0 {
        kv.hash_seed = if kv.cfg.hash_seed != 0 { kv.cfg.hash_seed } else { random_seed() };
    }
    let cap = max(kv.tab_cap, 256);
    kv.tab_cap = cap;
    kv.tab_mask = cap - 1;
    kv.tab_used = 0;
    kv.tab_ctrl.clear();
    kv.tab_ctrl.resize(cap + 16, SWISS_EMPTY);
    kv.tab_ent.clear();
    kv.tab_ent.resize(cap, -1);
    kv.ents.clear();
    kv.hot_meta.clear();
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
    kv.prep_lock_cnt = 0;
    kv.staged_ops.clear();
    kv.staged_buf.clear();
    kv.ttl_heap_exp.clear();
    kv.ttl_heap_ent.clear();
    kv.async_ops.clear();
    kv.async_buf.clear();
    kv.cold_fuse_descs.clear();
    kv.cold_fuse_fp.clear();
    kv.cold_fuse_segs = 0;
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

// Stage 53B (`53B-STORAGE-HARDEN`): Single-pass Cold hydration (fuses Cold load + TTL restore
// + `BinaryFuse8` rebuild -> 1x Cold disk read on boot/recovery instead of 3x!).
fn kv_hydrate_cold_1pass<D>(kv: GforkKV&, core: const gfork_core::GforkCore&, dev: D&, s: sim::Sim&) -> bool {
    kv.cold_fuse_descs.clear();
    kv.cold_fuse_fp.clear();
    kv.cold_fuse_segs = 0;
    var raw: u8[>..] = [];
    var recs: gfork_core::KvRec[>..] = [];
    var seg_arena: u8[>..] = [];
    var khs: u64[>..] = [];
    var ttl_kbuf: u8[>..] = [];
    var ttl_koff: i64[>..] = [];
    var ttl_klen: i64[>..] = [];
    var ttl_lsn:  u64[>..] = [];
    var ttl_exp:  i64[>..] = [];
    for si in 0..core.cold_segs.len {
        let seg = core.cold_segs[si];
        raw.clear();
        let r = gfork_core::bio_read(dev, s, seg.disk_off as! i64, seg.disk_len, raw);
        if r.status != storage_sim::IoStatus.Ok { return false; }
        if !gfork_core::decode_cold_segment(raw[..], seg.digest, recs, seg_arena) { return false; }
        khs.clear();
        for rec in recs {
            if rec.table_id < gfork_core::STREAM_TABLE_ID {
                let k = seg_arena[rec.k_off..rec.k_off + rec.k_len];
                let v = seg_arena[rec.v_off..rec.v_off + rec.v_len];
                khs.push(gfork_core::key_hash64(rec.table_id, k));
                let sl = kv_find_slot(kv, k, kv_key_hash(kv, k));
                if sl < 0 || kv.ents[kv.tab_ent[sl]].lsn < rec.lsn {
                    let sid = kv_shard_of(k, kv.cfg.n_shards);
                    let cts = max(rec.lsn, rec.ts);
                    let _ = kv_upsert_mem(kv, sid, k, v, rec.lsn, cts, rec.deleted);
                    if rec.lsn > kv.global_lsn { kv.global_lsn = rec.lsn; }
                    if cts > kv.lamport_ts { kv.lamport_ts = cts; }
                    if rec.lsn > kv.hdrs[sid].shard_lsn { kv.hdrs[sid].shard_lsn = rec.lsn; }
                    if cts > kv.hdrs[sid].commit_ts { kv.hdrs[sid].commit_ts = cts; }
                }
            } else if rec.table_id == TX_TABLE_ID && rec.k_len > 5 {
                let tk = seg_arena[rec.k_off..rec.k_off + rec.k_len];
                if starts_with(tk, "_ttl/") {
                    let uk = tk[5..];
                    ttl_koff.push(ttl_kbuf.len);
                    ttl_klen.push(uk.len);
                    ttl_kbuf.append(uk);
                    ttl_lsn.push(rec.lsn);
                    var exp_v: i64 = 0;
                    if !rec.deleted && rec.v_len == 8 {
                        let e64 = binary::u64le(seg_arena[..], rec.v_off) as! i64;
                        if e64 > 0 { exp_v = e64; }
                    }
                    ttl_exp.push(exp_v);
                }
            }
        }
        kv_append_cold_fuse_from_khs(kv, khs[..]);
        kv.cold_fuse_segs += 1;
    }
    var best_lsn: u64[>..] = [];
    best_lsn.resize(kv.ents.len, 0);
    for ti in 0..ttl_koff.len {
        let uk = ttl_kbuf[ttl_koff[ti]..ttl_koff[ti] + ttl_klen[ti]];
        let sl = kv_find_slot(kv, uk, kv_key_hash(kv, uk));
        if sl < 0 { continue; }
        let ei = kv.tab_ent[sl];
        let lsn = ttl_lsn[ti];
        if lsn < kv.ents[ei].lsn || lsn < best_lsn[ei] { continue; }
        best_lsn[ei] = lsn;
        kv.ents[ei].expire_wall_ns = ttl_exp[ti];
    }
    for i in 0..core.hot_nodes.len {
        let n = core.hot_nodes[i];
        if !n.active || n.table_id != TX_TABLE_ID || n.k_len <= 5 { continue; }
        let tk = core.kv_arena[n.k_off..n.k_off + n.k_len];
        if !starts_with(tk, "_ttl/") { continue; }
        let uk = tk[5..];
        let sl = kv_find_slot(kv, uk, kv_key_hash(kv, uk));
        if sl < 0 { continue; }
        let ei = kv.tab_ent[sl];
        if n.lsn < kv.ents[ei].lsn || n.lsn < best_lsn[ei] { continue; }
        best_lsn[ei] = n.lsn;
        if !n.deleted && n.v_len == 8 {
            let exp_ns = binary::u64le(core.kv_arena[..], n.v_off) as! i64;
            kv.ents[ei].expire_wall_ns = if exp_ns > 0 { exp_ns } else { 0 };
        } else {
            kv.ents[ei].expire_wall_ns = 0;
        }
    }
    kv.ttl_heap_exp.clear();
    kv.ttl_heap_ent.clear();
    for ei in 0..kv.ents.len {
        if !kv.ents[ei].tomb && kv.ents[ei].expire_wall_ns > 0 {
            kv_ttl_heap_push(kv, kv.ents[ei].expire_wall_ns, ei);
        }
        kv_sync_hot_meta(kv, ei);
    }
    return true;
}

fn kv_open_sim(kv: GforkKV&, core: gfork_core::GforkCore&, dev: storage_sim::SimBlockDev&,
               s: sim::Sim&, cfg: KvConfig) -> bool {
    var scfg = cfg;
    if scfg.hash_seed == 0 { scfg.hash_seed = 0x517CC1B727220A95; } // Deterministic default in VOPR/sim!
    kv_reset_mem(kv, scfg);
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
        if !kv_hydrate_cold_1pass(kv, core, dev, s) {
            storage_sim::direct_close(dev);
            return false;
        }
    }
    return true;
}

fn kv_flush_cold<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&, evict_ram: bool = false) -> bool {
    if kv.cfg.durability == Durability.Volatile { return true; }
    if kv.async_ops.len > 0 {
        if !kv_flush_async_wal(kv, core, dev, s) { return false; }
    }
    if !kv_flush_core_and_fuse(kv, core, dev, s, false) { return false; }
    if evict_ram {
        let flushed = core.bounds.flushed;
        for i in 0..kv.ents.len {
            if !kv.ents[i].tomb && kv.ents[i].lsn <= flushed {
                kv.ents[i].is_cold = true;
                kv_sync_hot_meta(kv, i);
            }
        }
        let _ = kv_compact_arena(kv);
    }
    return true;
}

// Flushes pending non-blocking `Durability.AsyncWal` group-commit buffer to durable WAL.
// Drops already-committed chunks incrementally so a mid-flush I/O error never replays prior ops!
fn kv_flush_async_wal<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&) -> bool {
    if kv.async_ops.len == 0 { return true; }
    var off: i64 = 0;
    let total = kv.async_ops.len;
    while off < total {
        let end = min(off + gfork_core::WORKER_RING_CAP, total);
        var need_bytes: i64 = 0;
        var cur_used = gfork_core::WAL_PAGE_HDR;
        for i in off..end {
            let op = kv.async_ops[i];
            let fbytes = gfork_core::WAL_REC_HDR + op.key_len + op.val_len;
            if cur_used > gfork_core::WAL_PAGE_HDR && cur_used + fbytes > gfork_core::PAGE_SIZE {
                need_bytes += gfork_core::align_page_up(cur_used);
                cur_used = gfork_core::WAL_PAGE_HDR;
            }
            cur_used += fbytes;
            if cur_used > gfork_core::PAGE_SIZE {
                need_bytes += gfork_core::align_page_up(cur_used);
                cur_used = gfork_core::WAL_PAGE_HDR;
            }
        }
        if cur_used > gfork_core::WAL_PAGE_HDR { need_bytes += gfork_core::align_page_up(cur_used); }
        let wal_cap = gfork_core::effective_wal_cap(core);
        var step_ok = need_bytes <= wal_cap;
        if step_ok && (core.wal_tail_off as! i64) + need_bytes > wal_cap {
            step_ok = kv_flush_core_and_fuse(kv, core, dev, s, true);
        }
        if step_ok {
            for i in off..end {
                let op = kv.async_ops[i];
                let k = kv.async_buf[op.key_off..op.key_off + op.key_len];
                let tid = kv_table_id(kv_shard_of(k, kv.cfg.n_shards));
                let ok_e = if op.is_del {
                    gfork_core::enqueue_del(core, 0, tid, k, kv.lamport_ts)
                } else {
                    let v = kv.async_buf[op.val_off..op.val_off + op.val_len];
                    gfork_core::enqueue_put(core, 0, tid, k, v, kv.lamport_ts)
                };
                if !ok_e {
                    gfork_core::init_workers(core);
                    step_ok = false;
                    break;
                }
            }
        }
        if step_ok {
            let cr = gfork_core::commit_batch(core, dev, s);
            if cr.ok {
                if cr.last_lsn > kv.global_lsn { kv.global_lsn = cr.last_lsn; }
                off = end;
                continue;
            }
        }
        // Preserve ONLY uncommitted tail `[off..total)` so retries never replay committed prefixes!
        if off > 0 {
            var rem_ops: KvBatchOp[>..] = [];
            var rem_buf: u8[>..] = [];
            for i in off..total {
                let op = kv.async_ops[i];
                let nko = rem_buf.len;
                rem_buf.append(kv.async_buf[op.key_off..op.key_off + op.key_len]);
                let nvo = rem_buf.len;
                if !op.is_del && op.val_len > 0 {
                    rem_buf.append(kv.async_buf[op.val_off..op.val_off + op.val_len]);
                }
                rem_ops.push(KvBatchOp {
                    is_del: op.is_del, key_off: nko, key_len: op.key_len, val_off: nvo, val_len: op.val_len,
                });
            }
            kv.async_ops.clear(); for ro in rem_ops { kv.async_ops.push(ro); }
            kv.async_buf.clear(); kv.async_buf.append(rem_buf[..]);
        }
        return false;
    }
    kv.async_ops.clear();
    kv.async_buf.clear();
    if kv.now_wall_ns > 0 { kv.async_last_flush_ns = kv.now_wall_ns; }
    return true;
}

// CP-203: Bounded timer tick for `Durability.AsyncWal` — guarantees queued ops flush within
// `async_flush_interval_ns` (default 5 ms) even under low write traffic!
fn kv_tick_async_wal<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&, now_ns: i64) -> bool {
    if kv.cfg.durability != Durability.AsyncWal || kv.async_ops.len == 0 { return true; }
    if kv.async_flush_interval_ns <= 0 { return kv_flush_async_wal(kv, core, dev, s); }
    if kv.async_last_flush_ns == 0 {
        kv.async_last_flush_ns = now_ns;
        return true;
    }
    if now_ns - kv.async_last_flush_ns >= kv.async_flush_interval_ns {
        let ok = kv_flush_async_wal(kv, core, dev, s);
        if ok { kv.async_last_flush_ns = now_ns; }
        return ok;
    }
    return true;
}

fn kv_restore_prep_locks<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&) -> bool {
    var tx_ids: u64[>..] = [];
    for i in 0..core.hot_nodes.len {
        let n = core.hot_nodes[i];
        if !n.active || n.deleted || n.table_id != TX_TABLE_ID || n.k_len <= 12 { continue; }
        let k = core.kv_arena[n.k_off..n.k_off + n.k_len];
        if k[0..12] != "_2pc/intent/" { continue; }
        let tid_v, ok_p = parse_int(k[12..]);
        if !ok_p || tid_v <= 0 { continue; }
        let raw_i = core.kv_arena[n.v_off..n.v_off + n.v_len];
        let dec_i, ok_d = gfork_2pc::decode_intent(raw_i);
        if !ok_d || dec_i.status != gfork_2pc::TxStatus.Preparing { continue; }
        tx_ids.push(tid_v as! u64);
    }
    var sraw: u8[>..] = [];
    var s_ops: KvBatchOp[>..] = [];
    var s_buf: u8[>..] = [];
    for tid in tx_ids {
        let skey = str("_2pc/staged/", tid);
        sraw.clear();
        let found, ok_g = gfork_core::get(core, dev, s, TX_TABLE_ID, skey[..], sraw);
        if !ok_g { return false; }
        if !found { continue; }
        if !kv_decode_staged_batch(sraw[..], s_ops, s_buf) { continue; }
        for op in s_ops {
            let k = s_buf[op.key_off..op.key_off + op.key_len];
            let sid = kv_shard_of(k, kv.cfg.n_shards);
            let sl = kv_find_slot(kv, k, kv_key_hash(kv, k));
            if sl >= 0 {
                let ei = kv.tab_ent[sl];
                if kv.ents[ei].prep_tx == 0 { kv.prep_lock_cnt += 1; }
                kv.ents[ei].prep_tx = tid;
            } else {
                let ei = kv_upsert_mem(kv, sid, k, "", kv.global_lsn, kv.lamport_ts, true, false);
                kv.ents[ei].prep_tx = tid;
                kv.prep_lock_cnt += 1;
            }
        }
    }
    return true;
}

fn kv_recover<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&) -> bool {
    if !gfork_core::recover(core, dev, s) { return false; }
    kv_rebuild_from_core(kv, core);
    if !kv_hydrate_cold_1pass(kv, core, dev, s) { return false; }
    if !kv_restore_prep_locks(kv, core, dev, s) { return false; }
    return true;
}

// `53C-TEST-STORY-SCENARIO-STORAGE-RECIPES`: Exhaustive 4-mode crash-boundary checker over a
// recorded `SimBlockDev` (`sim_dev_begin_record` after `kv_open_sim` .. `sim_dev_end_record`).
// Materializes EVERY write/fsync boundary (before-write, torn-prefix, torn-suffix, reorder-latest),
// runs full `kv_recover`, and verifies caller invariant `F(rec_kv, rec_core, d, rs) -> bool`.
fn kv_check_all_crash_boundaries<F>(dev: const storage_sim::SimBlockDev&,
                                    cfg: KvConfig = KvConfig {}) -> storage_sim::BoundaryReport {
    var scratch = storage_sim::SimBlockDev {};
    var rec_kv = GforkKV {};
    var rec_core = gfork_core::GforkCore {};
    var rs = sim::Sim {};
    var scfg = cfg;
    scfg.pin_cores = false;
    if scfg.hash_seed == 0 { scfg.hash_seed = 0x517CC1B727220A95; }
    var rep = storage_sim::sim_dev_check_all_boundaries(dev, scratch) { d =>
        sim::init_seed(rs, 1, 100000);
        kv_reset_mem(rec_kv, scfg);
        let ccfg = gfork_core::CoreConfig {
            wal_zone_bytes: cfg.wal_zone_bytes,
            disk_cap_bytes: if d.capacity > 0 { d.capacity } else { cfg.disk_cap_bytes },
            tamper_evident: cfg.tamper_evident,
        };
        gfork_core::reset_core_state(rec_core, ccfg);
        if !kv_recover(rec_kv, rec_core, d, rs) { false }
        else { F(rec_kv, rec_core, d, rs) }
    };
    if rep.total_checked == 0 { rep.ok = false; }
    return rep;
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
    let h = kv_key_hash(kv, key);
    let sid = kv_shard_of(key, kv.cfg.n_shards);
    if kv.staged_tx != 0 || kv.prep_lock_cnt > 0 {
        let existing = kv_find_slot(kv, key, h);
        if existing >= 0 && kv.ents[kv.tab_ent[existing]].prep_tx != 0 {
            return 0, false;
        }
    }
    var lsn: u64 = 0;
    if kv.cfg.durability == Durability.Volatile {
        kv.global_lsn += 1;
        lsn = kv.global_lsn;
    } else if kv.cfg.durability == Durability.AsyncWal {
        let fbytes = gfork_core::WAL_REC_HDR + key.len + val.len;
        if key.len > 65535 || fbytes > gfork_core::MAX_WAL_FRAME_BYTES - gfork_core::WAL_PAGE_HDR {
            return 0, false;
        }
        let timer_due = kv.async_ops.len > 0 && kv.now_wall_ns > 0 &&
                        kv.async_last_flush_ns > 0 && kv.async_flush_interval_ns > 0 &&
                        (kv.now_wall_ns - kv.async_last_flush_ns) >= kv.async_flush_interval_ns;
        if kv.async_ops.len >= 32 || timer_due {
            if !kv_flush_async_wal(kv, core, dev, s) { return 0, false; }
        }
        if kv.async_ops.len == 0 && kv.now_wall_ns > 0 { kv.async_last_flush_ns = kv.now_wall_ns; }
        kv.global_lsn += 1;
        lsn = kv.global_lsn;
        let ako = kv.async_buf.len; kv.async_buf.append(key);
        let avo = kv.async_buf.len; kv.async_buf.append(val);
        kv.async_ops.push(KvBatchOp { is_del: false, key_off: ako, key_len: key.len, val_off: avo, val_len: val.len });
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
    // Durable `max_memory_bytes`: spill cold instead of RAM-only eviction (0 data loss / 0 resurrection!).
    if kv.cfg.max_memory_bytes > 0 && kv.live_arena_bytes > kv.cfg.max_memory_bytes &&
       kv.cfg.durability != Durability.Volatile && kv.cfg.durability != Durability.AsyncWal {
        let _ = kv_flush_cold(kv, core, dev, s, true);
    }
    return lsn, true;
}

fn kv_set_wall_ns(kv: GforkKV&, now_wall_ns: i64) {
    kv.now_wall_ns = now_wall_ns;
}

pure fn kv_is_expired(kv: const GforkKV&, e: const KvEntry&) -> bool {
    return e.expire_wall_ns > 0 && kv.now_wall_ns > 0 && kv.now_wall_ns >= e.expire_wall_ns;
}

// Writes `key -> val` with durable O(log N) min-heap wall-clock expiry `expire_wall_ns` (`0` = no expiry).
// In durable sync modes (`QuorumSync`/`S3BatchSync`), fuses `(key -> val, _ttl/<key> -> exp)` into ONE
// crash-atomic WAL `commit_batch` (1 `fdatasync`, 1 WAL page, 0 immortal-key crash window!).
fn kv_put_ttl<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                 key: const u8[:], val: const u8[:], expire_wall_ns: i64) -> u64, bool {
    if expire_wall_ns > 0 && kv.cfg.durability != Durability.Volatile && kv.cfg.durability != Durability.AsyncWal {
        let h = kv_key_hash(kv, key);
        let sid = kv_shard_of(key, kv.cfg.n_shards);
        if kv.staged_tx != 0 || kv.prep_lock_cnt > 0 {
            let existing = kv_find_slot(kv, key, h);
            if existing >= 0 && kv.ents[kv.tab_ent[existing]].prep_tx != 0 { return 0, false; }
        }
        var tk: u8[>..] = [];
        tk.append("_ttl/");
        tk.append(key);
        if key.len > 65535 || tk.len > 65535 { return 0, false; }
        let f1 = gfork_core::WAL_REC_HDR + key.len + val.len;
        let f2 = gfork_core::WAL_REC_HDR + tk.len + 8;
        if f1 > gfork_core::MAX_WAL_FRAME_BYTES - gfork_core::WAL_PAGE_HDR { return 0, false; }
        let need = if gfork_core::WAL_PAGE_HDR + f1 + f2 <= gfork_core::PAGE_SIZE {
            gfork_core::PAGE_SIZE
        } else {
            gfork_core::align_page_up(gfork_core::WAL_PAGE_HDR + f1) + gfork_core::align_page_up(gfork_core::WAL_PAGE_HDR + f2)
        };
        if !kv_ensure_wal_space(kv, core, dev, s, need) { return 0, false; }
        var tv: u8[8] = [0; 8];
        binary::put_u64le(tv[..], 0, expire_wall_ns as! u64);
        let tid = kv_table_id(sid);
        let cts = kv.lamport_ts + 1;
        let ok1 = gfork_core::enqueue_put(core, 0, tid, key, val, cts);
        let ok2 = ok1 && gfork_core::enqueue_put(core, 0, TX_TABLE_ID, tk[..], tv[..], cts);
        if !ok2 { gfork_core::init_workers(core); return 0, false; }
        let cr = gfork_core::commit_batch(core, dev, s);
        if !cr.ok { return 0, false; }
        let key_lsn = cr.first_lsn;
        if cr.last_lsn > kv.global_lsn { kv.global_lsn = cr.last_lsn; }
        kv.lamport_ts = cts;
        let ei = kv_upsert_mem_hinted(kv, sid, key, val, key_lsn, cts, false, h);
        kv.ents[ei].expire_wall_ns = expire_wall_ns;
        kv_sync_hot_meta(kv, ei);
        kv_ttl_heap_push(kv, expire_wall_ns, ei);
        kv.hdrs[sid].shard_lsn = cr.last_lsn;
        kv.hdrs[sid].commit_ts = cts;
        kv.hdrs[sid].puts += 1;
        if kv.cfg.max_memory_bytes > 0 && kv.live_arena_bytes > kv.cfg.max_memory_bytes {
            let _ = kv_flush_cold(kv, core, dev, s, true);
        }
        return key_lsn, true;
    }
    let lsn, ok = kv_put(kv, core, dev, s, key, val);
    if !ok { return 0, false; }
    if expire_wall_ns > 0 {
        if kv.cfg.durability == Durability.AsyncWal {
            if kv.async_ops.len > 0 && !kv_flush_async_wal(kv, core, dev, s) { return 0, false; }
            var tk: u8[>..] = [];
            tk.append("_ttl/");
            tk.append(key);
            if tk.len > 65535 { return 0, false; }
            var tv: u8[8] = [0; 8];
            binary::put_u64le(tv[..], 0, expire_wall_ns as! u64);
            let need = gfork_core::align_page_up(gfork_core::WAL_PAGE_HDR + gfork_core::WAL_REC_HDR + tk.len + 8);
            if !kv_ensure_wal_space(kv, core, dev, s, need) { return 0, false; }
            let tlsn, tok = gfork_core::put(core, dev, s, TX_TABLE_ID, tk[..], tv[..], kv.lamport_ts);
            if !tok { return 0, false; }
            if tlsn > kv.global_lsn { kv.global_lsn = tlsn; }
        }
        let sl = kv_find_slot(kv, key, kv_key_hash(kv, key));
        if sl >= 0 {
            let ei = kv.tab_ent[sl];
            kv.ents[ei].expire_wall_ns = expire_wall_ns;
            kv_sync_hot_meta(kv, ei);
            kv_ttl_heap_push(kv, expire_wall_ns, ei);
        }
    }
    return lsn, true;
}

fn kv_ttl_remaining_ms(kv: const GforkKV&, key: const u8[:]) -> i64 {
    let sl = kv_find_slot(kv, key, kv_key_hash(kv, key));
    if sl < 0 { return -2; } // key does not exist (Valkey/Redis convention)
    let e = kv.ents[kv.tab_ent[sl]];
    if e.tomb || kv_is_expired(kv, e) { return -2; }
    if e.expire_wall_ns <= 0 { return -1; } // persistent (no TTL)
    if kv.now_wall_ns <= 0 { return e.expire_wall_ns / 1000000; }
    let rem = e.expire_wall_ns - kv.now_wall_ns;
    return if rem <= 0 { -2 } else { (rem + 999999) / 1000000 };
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
    if kv.staged_tx != 0 || kv.prep_lock_cnt > 0 {
        let existing = kv_find_slot(kv, key, kv_key_hash(kv, key));
        if existing >= 0 && kv.ents[kv.tab_ent[existing]].prep_tx != 0 {
            return 0, false;
        }
    }
    var lsn: u64 = 0;
    if kv.cfg.durability == Durability.Volatile {
        kv.global_lsn += 1;
        lsn = kv.global_lsn;
    } else if kv.cfg.durability == Durability.AsyncWal {
        if key.len > 65535 { return 0, false; }
        let timer_due = kv.async_ops.len > 0 && kv.now_wall_ns > 0 &&
                        kv.async_last_flush_ns > 0 && kv.async_flush_interval_ns > 0 &&
                        (kv.now_wall_ns - kv.async_last_flush_ns) >= kv.async_flush_interval_ns;
        if kv.async_ops.len >= 32 || timer_due {
            if !kv_flush_async_wal(kv, core, dev, s) { return 0, false; }
        }
        if kv.async_ops.len == 0 && kv.now_wall_ns > 0 { kv.async_last_flush_ns = kv.now_wall_ns; }
        kv.global_lsn += 1;
        lsn = kv.global_lsn;
        let ako = kv.async_buf.len; kv.async_buf.append(key);
        kv.async_ops.push(KvBatchOp { is_del: true, key_off: ako, key_len: key.len, val_off: 0, val_len: 0 });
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
        let h = kv_key_hash(kv, k);
        op_hashes.push(h);
        if kv.staged_tx != 0 || kv.prep_lock_cnt > 0 {
            let existing = kv_find_slot(kv, k, h);
            if existing >= 0 && kv.ents[kv.tab_ent[existing]].prep_tx != 0 { return 0, false; }
        }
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
        // Preserve strict WAL ordering under `Durability.AsyncWal`: flush buffered puts/dels BEFORE batch commit!
        if kv.async_ops.len > 0 {
            if !kv_flush_async_wal(kv, core, dev, s) { return 0, false; }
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
            let sid = kv_shard_of(k, kv.cfg.n_shards);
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
        let sid = kv_shard_of(k, kv.cfg.n_shards);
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
    let slot = kv_find_slot(kv, key, kv_key_hash(kv, key));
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
    let slot = kv_find_slot(kv, key, kv_key_hash(kv, key));
    if slot < 0 { return false; }
    let e = kv.ents[kv.tab_ent[slot]];
    return !e.tomb && !kv_is_expired(kv, e);
}

// Zero-copy Hot/Warm RAM embedded read (10-30 ns, zero allocations, 24 B `KvHotMeta` fast path!).
fn kv_get_view(kv: const GforkKV&, key: const u8[:]) -> const u8[:], bool {
    let h = kv_key_hash(kv, key);
    let slot = kv_find_slot(kv, key, h);
    if slot < 0 { return "", false; }
    let ei = kv.tab_ent[slot];
    if ei < kv.hot_meta.len {
        let hm = kv.hot_meta[ei];
        if hm.flags == 0 {
            let vo = hm.val_off as i64;
            let vl = hm.val_len as i64;
            return kv.arena[vo..vo + vl], true;
        }
    }
    let e = kv.ents[ei];
    if e.tomb || e.is_cold || kv_is_expired(kv, e) { return "", false; }
    return entry_val(kv, ei), true;
}

// Full Hybrid-Log read: Hot/Warm zero-copy fast path + Cold `O_DIRECT` BLAKE3 fallback.
fn kv_get<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
             key: const u8[:], out: u8[>..]&) -> bool, bool {
    let sid = kv_shard_of(key, kv.cfg.n_shards);
    kv.hdrs[sid].gets += 1;
    let h = kv_key_hash(kv, key);
    let slot = kv_find_slot(kv, key, h);
    if slot < 0 { return false, true; }
    let ei = kv.tab_ent[slot];
    let e = kv.ents[ei];
    if e.tomb || kv_is_expired(kv, e) { return false, true; }
    if !e.is_cold {
        kv.access_tick += 1;
        kv.ents[ei].last_access_tick = kv.access_tick;
        out.clear();
        out.append(entry_val(kv, ei));
        kv.hdrs[sid].hits += 1;
        return true, true;
    }
    let tid = kv_table_id(sid);
    if !kv_cold_fuses_may_contain(kv, tid, key) {
        kv.cold_fuse_skips += 1;
        return false, true;
    }
    kv.hdrs[sid].cold_reads += 1;
    let found, ok = gfork_core::get(core, dev, s, tid, key, out);
    if found && ok {
        kv.access_tick += 1;
        kv.ents[ei].last_access_tick = kv.access_tick;
        kv.hdrs[sid].hits += 1;
    }
    return found, ok;
}

struct KvMgetCoro {
    qi:     i64 = 0,
    h:      u64 = 0,
    pos:    i64 = 0,
    probes: i64 = 0,
    match_m: u64 = 0,
    has_emp: bool = false,
    ei:     i64 = -1,
    stage:  i64 = 0, // 0 = SIMD SwissTable 16-tag group probe, 1 = prefetch arena[key_off], 2 = exact key compare
}

// Track 37C-Perf-3 + Stage 43D (`CP-210a`): 3-stage AMAC batched `mget` over 5 B/slot SIMD SwissTable!
fn kv_mget_indices(kv: const GforkKV&, keys_buf: const u8[:], key_offs: const i64[:], key_lens: const i64[:],
                   out_ents: i64[>..]&) {
    let n = key_offs.len;
    out_ents.clear();
    out_ents.resize(n, -1);
    if n == 0 || key_lens.len != n || kv.tab_cap == 0 { return; }
    let mask = kv.tab_mask;
    let cap = kv.tab_cap;
    let tab_ctrl = kv.tab_ctrl[..];
    let tab_ent = kv.tab_ent[..];
    let arena = kv.arena[..];
    let vemp = vsimd::splat_u8x16(SWISS_EMPTY);
    ilp::interleave_coros<KvMgetCoro>(n, 16) { qi, is_init, c, keep =>
        if is_init {
            let k = keys_buf[key_offs[qi]..key_offs[qi] + key_lens[qi]];
            let h = kv_key_hash(kv, k);
            c.qi = qi;
            c.h = h;
            c.pos = (h as! i64) & mask;
            c.probes = 0;
            c.match_m = 0;
            c.has_emp = false;
            c.ei = -1;
            c.stage = 0;
            prefetch_read(tab_ctrl[c.pos], 3);
            prefetch_read(tab_ent[c.pos], 3);
        } else if c.stage == 0 {
            if c.match_m == 0 {
                let g = vsimd::load_u8x16(tab_ctrl, c.pos);
                c.match_m = vsimd::movemask_u8x16(vsimd::cmpeq_u8x16(g, vsimd::splat_u8x16(kv_h2(c.h)))) as u64;
                c.has_emp = vsimd::movemask_u8x16(vsimd::cmpeq_u8x16(g, vemp)) != 0;
            }
            if c.match_m != 0 {
                let bit = ctz(c.match_m);
                c.match_m &= c.match_m - 1;
                let sl = (c.pos + bit) & mask;
                let ei = tab_ent[sl];
                if ei >= 0 && ei < kv.ents.len {
                    c.ei = ei;
                    c.stage = 1;
                    if ei < kv.hot_meta.len { prefetch_read(kv.hot_meta[ei], 3); }
                    else { prefetch_read(kv.ents[ei], 3); }
                } else {
                    keep = false;
                }
            } else if c.has_emp {
                keep = false;
            } else {
                c.probes += 16;
                if c.probes >= cap {
                    keep = false;
                } else {
                    c.pos = (c.pos + 16) & mask;
                    prefetch_read(tab_ctrl[c.pos], 3);
                    prefetch_read(tab_ent[c.pos], 3);
                }
            }
        } else if c.stage == 1 {
            let klen = key_lens[c.qi];
            var match_meta = false;
            var koff_pf: i64 = -1;
            if c.ei < kv.hot_meta.len {
                let hm = kv.hot_meta[c.ei];
                if (hm.flags & HOT_FL_BIG) == 0 {
                    if hm.hash_lo == (c.h as! u32) && (hm.key_len as i64) == klen {
                        match_meta = true;
                        koff_pf = hm.key_off;
                    }
                } else {
                    let e = kv.ents[c.ei];
                    if e.hash == c.h && e.key_len == klen {
                        match_meta = true;
                        koff_pf = e.key_off;
                    }
                }
            } else {
                let e = kv.ents[c.ei];
                if e.hash == c.h && e.key_len == klen {
                    match_meta = true;
                    koff_pf = e.key_off;
                }
            }
            if match_meta {
                if klen > 0 && koff_pf >= 0 && koff_pf < arena.len {
                    prefetch_read(arena[koff_pf], 3);
                }
                c.stage = 2;
            } else {
                c.stage = 0;
                if c.match_m == 0 {
                    if c.has_emp {
                        keep = false;
                    } else {
                        c.probes += 16;
                        if c.probes >= cap { keep = false; }
                        else {
                            c.pos = (c.pos + 16) & mask;
                            prefetch_read(tab_ctrl[c.pos], 3);
                            prefetch_read(tab_ent[c.pos], 3);
                        }
                    }
                }
            }
        } else {
            let e = kv.ents[c.ei];
            let k = keys_buf[key_offs[c.qi]..key_offs[c.qi] + key_lens[c.qi]];
            if arena[e.key_off..e.key_off + e.key_len] == k {
                if !e.tomb && !kv_is_expired(kv, e) { out_ents[c.qi] = c.ei; }
                keep = false;
            } else {
                c.stage = 0;
                if c.match_m == 0 {
                    if c.has_emp {
                        keep = false;
                    } else {
                        c.probes += 16;
                        if c.probes >= cap { keep = false; }
                        else {
                            c.pos = (c.pos + 16) & mask;
                            prefetch_read(tab_ctrl[c.pos], 3);
                            prefetch_read(tab_ent[c.pos], 3);
                        }
                    }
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

// Cold-aware ordered range scan + prefix filter + aggregate (hydrates `e.is_cold` values instead of skipping them!).
fn kv_scan_range_filter_agg_cold<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                                    start_key: const u8[:], end_key: const u8[:],
                                    val_prefix: const u8[:], min_val_len: i64 = 0) -> RangeAggResult, bool {
    var r = RangeAggResult {};
    if !kv.cfg.ordered || kv.ord_dir_blk.len == 0 { return r, true; }
    var di = kv_ord_find_dir(kv, start_key);
    var pos = kv_ord_leaf_lb(kv, kv.ord_dir_blk[di], start_key);
    let p_len = val_prefix.len;
    var cold_val: u8[>..] = [];
    while di < kv.ord_dir_blk.len {
        let bi = kv.ord_dir_blk[di];
        let base = bi * ORD_LEAF_CAP;
        let blen = kv.ord_leaf_len[bi];
        while pos < blen {
            let ei = kv.ord_leaf_ents[base + pos];
            let e = kv.ents[ei];
            let kb = kv.arena[e.key_off..e.key_off + e.key_len];
            if end_key.len > 0 && bytes_cmp(kb, end_key) >= 0 {
                return r, true;
            }
            r.scanned += 1;
            if !e.tomb && !kv_is_expired(kv, e) {
                if !e.is_cold {
                    if e.val_len >= min_val_len && e.val_len >= p_len {
                        let v = kv.arena[e.val_off..e.val_off + e.val_len];
                        if p_len == 0 || v[0..p_len] == val_prefix {
                            r.matched += 1;
                            r.total_bytes += e.val_len;
                        }
                    }
                } else {
                    cold_val.clear();
                    let found, ok = kv_get(kv, core, dev, s, kb, cold_val);
                    if !ok { return r, false; }
                    if found && cold_val.len >= min_val_len && cold_val.len >= p_len {
                        if p_len == 0 || cold_val[0..p_len] == val_prefix {
                            r.matched += 1;
                            r.total_bytes += cold_val.len;
                        }
                    }
                }
            }
            pos += 1;
        }
        di += 1;
        pos = 0;
    }
    return r, true;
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
    let mask = kv.tab_mask;
    out_hi.resize(cap, 0);
    out_lo.resize(cap, 0);
    out_ent.resize(cap, 0xFFFFFFFF);
    // Emit linear-probed `(out_hi, out_lo, out_ent)` for GPU `k_hybrid_hash_probe_u32` compatibility!
    for i in 0..cap {
        if kv.tab_ctrl[i] != SWISS_EMPTY {
            let ei = kv.tab_ent[i];
            if ei >= 0 && ei < kv.ents.len {
                // Export deterministic unseeded `kv_hash64` for GPU bulk probe compatibility!
                let h = kv_hash64(entry_key(kv, ei));
                var sl = (h as! i64) & mask;
                for _ in 0..cap {
                    if out_hi[sl] == 0 && out_lo[sl] == 0 {
                        out_hi[sl] = (h >> 32) as! u32;
                        out_lo[sl] = (h & 0xFFFFFFFF) as! u32;
                        out_ent[sl] = ei as! u32;
                        break;
                    }
                    sl = (sl + 1) & mask;
                }
            }
        }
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
        let sl = kv_find_slot(kv, k, kv_key_hash(kv, k));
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
        if kv.ents[i].prep_tx == tx_id {
            kv.ents[i].prep_tx = 0;
            kv.prep_lock_cnt = max(0, kv.prep_lock_cnt - 1);
        }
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
        let sl = kv_find_slot(kv, k, kv_key_hash(kv, k));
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
        let sl = kv_find_slot(kv, k, kv_key_hash(kv, k));
        if sl >= 0 {
            let ei = kv.tab_ent[sl];
            if kv.ents[ei].prep_tx == 0 { kv.prep_lock_cnt += 1; }
            kv.ents[ei].prep_tx = tx_id;
        } else {
            let ei = kv_upsert_mem(kv, sid, k, "", kv.global_lsn, kv.lamport_ts, true, false);
            kv.ents[ei].prep_tx = tx_id;
            kv.prep_lock_cnt += 1;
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
       kv.tab_ctrl.len < kv.tab_cap + 16 || kv.tab_ent.len < kv.tab_cap || kv.cfg.n_shards <= 0 {
        return 0, false;
    }
    let sid = kv_shard_of(key, kv.cfg.n_shards);
    if kv.staged_tx != 0 || kv.prep_lock_cnt > 0 {
        let existing = kv_find_slot(kv, key, kv_key_hash(kv, key));
        if existing >= 0 && kv.ents[kv.tab_ent[existing]].prep_tx != 0 { return 0, false; }
    }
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

// ============================================================================
// Stage 43C Primitive 1: Z3-Proved Order-Preserving Tuple / Subspace Codec,
// 16-Key SIMD B-Tree (`SimdBTree16`), Cold-Safe Reverse/Cursor Range Scans,
// Point-Key `KvTx` OCC (`kv_cas`, `versionstamp`), `kv_tx_recover_all_staged`,
// & Chunked `>4 MiB` `kv_put_large` / `kv_get_large`!
// ============================================================================

const TUPLE_TAG_BYTES: u8 = 0x01;
const TUPLE_TAG_I64:   u8 = 0x14;
const TUPLE_TAG_U64:   u8 = 0x15;
const TUPLE_TAG_F64:   u8 = 0x16;

// Z3-proved via `@law::order_preserving`: XOR sign bit maps signed `i64` strictly monotonically to `u64`!
@law::order_preserving
pure fn tuple_i64_to_u64(v: i64) -> u64 {
    return (v as! u64) ^ 0x8000000000000000;
}

pure fn tuple_u64_to_i64(u: u64) -> i64 {
    return (u ^ 0x8000000000000000) as! i64;
}

// IEEE-754 order-preserving `f64 -> u64` mapping (negative flips all bits; non-negative flips sign bit).
pure fn tuple_f64_to_u64(v: f64) -> u64 {
    let b = binary::bits_of_f64(v);
    return if (b >> 63) != 0 { ~b } else { b ^ 0x8000000000000000 };
}

pure fn tuple_u64_to_f64(u: u64) -> f64 {
    let b = if (u >> 63) != 0 { u ^ 0x8000000000000000 } else { ~u };
    return binary::f64_of_bits(b);
}

fn tuple_append_i64(out: u8[>..]&, v: i64) {
    out.push(TUPLE_TAG_I64);
    binary::write_u64be(out, tuple_i64_to_u64(v));
}

// Stage 52B (`CP-205`): Wide-Col Descending tuple encoders (bitwise-inverted big-endian -> lexicographical DESC!).
fn tuple_append_i64_desc(out: u8[>..]&, v: i64) {
    out.push(TUPLE_TAG_I64);
    binary::write_u64be(out, ~tuple_i64_to_u64(v));
}

fn tuple_decode_i64_desc(buf: const u8[:], pos: i64&) -> i64, bool {
    if pos < 0 || buf.len - pos < 9 || buf[pos] != TUPLE_TAG_I64 { return 0, false; }
    let u = ~binary::u64be(buf, pos + 1);
    pos += 9;
    return tuple_u64_to_i64(u), true;
}

fn tuple_decode_i64(buf: const u8[:], pos: i64&) -> i64, bool {
    if pos < 0 || buf.len - pos < 9 || buf[pos] != TUPLE_TAG_I64 { return 0, false; }
    let u = binary::u64be(buf, pos + 1);
    pos += 9;
    return tuple_u64_to_i64(u), true;
}

fn tuple_append_u64(out: u8[>..]&, v: u64) {
    out.push(TUPLE_TAG_U64);
    binary::write_u64be(out, v);
}

fn tuple_append_u64_desc(out: u8[>..]&, v: u64) {
    out.push(TUPLE_TAG_U64);
    binary::write_u64be(out, ~v);
}

fn tuple_decode_u64_desc(buf: const u8[:], pos: i64&) -> u64, bool {
    if pos < 0 || buf.len - pos < 9 || buf[pos] != TUPLE_TAG_U64 { return 0, false; }
    let u = ~binary::u64be(buf, pos + 1);
    pos += 9;
    return u, true;
}

fn tuple_decode_u64(buf: const u8[:], pos: i64&) -> u64, bool {
    if pos < 0 || buf.len - pos < 9 || buf[pos] != TUPLE_TAG_U64 { return 0, false; }
    let u = binary::u64be(buf, pos + 1);
    pos += 9;
    return u, true;
}

fn tuple_append_f64(out: u8[>..]&, v: f64) {
    out.push(TUPLE_TAG_F64);
    binary::write_u64be(out, tuple_f64_to_u64(v));
}

fn tuple_append_f64_desc(out: u8[>..]&, v: f64) {
    out.push(TUPLE_TAG_F64);
    binary::write_u64be(out, ~tuple_f64_to_u64(v));
}

fn tuple_decode_f64_desc(buf: const u8[:], pos: i64&) -> f64, bool {
    if pos < 0 || buf.len - pos < 9 || buf[pos] != TUPLE_TAG_F64 { return 0.0, false; }
    let u = ~binary::u64be(buf, pos + 1);
    pos += 9;
    return tuple_u64_to_f64(u), true;
}

fn tuple_decode_f64(buf: const u8[:], pos: i64&) -> f64, bool {
    if pos < 0 || buf.len - pos < 9 || buf[pos] != TUPLE_TAG_F64 { return 0.0, false; }
    let u = binary::u64be(buf, pos + 1);
    pos += 9;
    return tuple_u64_to_f64(u), true;
}

// FoundationDB-style order-preserving byte-string encoding: `0x00 -> 0x00 0xFF`, terminated by `0x00 0x00`.
fn tuple_append_bytes(out: u8[>..]&, s: const u8[:]) {
    out.push(TUPLE_TAG_BYTES);
    for b in s {
        if b == 0 {
            out.push(0);
            out.push(0xFF);
        } else {
            out.push(b);
        }
    }
    out.push(0);
    out.push(0);
}

// Descending order-preserving byte-string encoding (bitwise-inverted bytes, `0xFF -> 0xFF 0x00`, terminated `0xFF 0xFF`).
fn tuple_append_bytes_desc(out: u8[>..]&, s: const u8[:]) {
    out.push(TUPLE_TAG_BYTES);
    for b in s {
        let inv = ~b;
        if inv == 0xFF {
            out.push(0xFF);
            out.push(0x00);
        } else {
            out.push(inv);
        }
    }
    out.push(0xFF);
    out.push(0xFF);
}

fn tuple_decode_bytes_desc(buf: const u8[:], pos: i64&, out: u8[>..]&) -> bool {
    out.clear();
    if pos < 0 || pos >= buf.len || buf[pos] != TUPLE_TAG_BYTES { return false; }
    var p = pos + 1;
    while p < buf.len {
        let b = buf[p];
        p += 1;
        if b == 0xFF {
            if p >= buf.len { return false; }
            let nxt = buf[p];
            p += 1;
            if nxt == 0xFF { pos = p; return true; }
            if nxt == 0x00 { out.push(0x00); } else { return false; }
        } else {
            out.push(~b);
        }
    }
    return false;
}

fn tuple_decode_bytes(buf: const u8[:], pos: i64&, out: u8[>..]&) -> bool {
    out.clear();
    if pos < 0 || pos >= buf.len || buf[pos] != TUPLE_TAG_BYTES { return false; }
    var p = pos + 1;
    while p < buf.len {
        let b = buf[p];
        p += 1;
        if b == 0 {
            if p >= buf.len { return false; }
            let nxt = buf[p];
            p += 1;
            if nxt == 0 {
                pos = p;
                return true;
            }
            if nxt == 0xFF {
                out.push(0);
                continue;
            }
            return false; // non-canonical escape
        }
        out.push(b);
    }
    return false;
}

// Exclusive upper bound for subspace prefix range scans (`strinc`: increment rightmost non-0xFF byte).
fn tuple_subspace_end(prefix: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var i = prefix.len;
    while i > 0 {
        i -= 1;
        if prefix[i] < 0xFF {
            out.append(prefix[..i]);
            out.push(prefix[i] + 1);
            return true;
        }
    }
    return false;
}

// ---- Shared Pure-Goose 16-Key SIMD B-Tree Backbone (`SimdBTree16`) ----
// Shared by `GforkKV` ordered scans & `#record` non-unique/range secondary indexes!
const BT16_CAP: i64 = 16;

#align(64)
struct Bt16Node {
    is_leaf:   bool    = true,
    n:         i32     = 0,
    next_leaf: i32     = -1,
    prev_leaf: i32     = -1,
    keys:      i64[16] = [0; 16],
    vals:      i64[16] = [0; 16], // payload value (leaf) or tie-break secondary key
    children:  i32[17] = [-1; 17],
}

struct SimdBTree16 {
    root_idx: i32          = -1,
    len:      i64          = 0,
    nodes:    Bt16Node[>..] = [],
}

fn bt16_init(bt: SimdBTree16&) {
    bt.nodes.clear();
    bt.nodes.push(Bt16Node { is_leaf: true, n: 0, next_leaf: -1, prev_leaf: -1 });
    bt.root_idx = 0;
    bt.len = 0;
}

// Branchless 16-key count-less-than search (`sum_{i<n} (keys[i] < key)`): inline for outer `simd fn`s!
pure inline fn bt16_lower_bound_in(keys: const i64[16]&, n: i32, key: i64) -> i32 {
    var lt: i32 = 0;
    for i in 0..16 {
        if i < n && keys[i] < key { lt += 1; }
    }
    return lt;
}

pure inline fn bt16_upper_bound_in(keys: const i64[16]&, n: i32, key: i64) -> i32 {
    var le: i32 = 0;
    for i in 0..16 {
        if i < n && keys[i] <= key { le += 1; }
    }
    return le;
}

simd fn bt16_lower_bound(keys: const i64[16]&, n: i32, key: i64) -> i32 {
    return bt16_lower_bound_in(keys, n, key);
}

simd fn bt16_upper_bound(keys: const i64[16]&, n: i32, key: i64) -> i32 {
    return bt16_upper_bound_in(keys, n, key);
}

pure inline fn bt16_upper_bound_kv(keys: const i64[16]&, vals: const i64[16]&, n: i32, key: i64, val: i64) -> i32 {
    var le: i32 = 0;
    for i in 0..16 {
        if i < n && (keys[i] < key || (keys[i] == key && vals[i] <= val)) { le += 1; }
    }
    return le;
}

inline fn bt16_find_leaf_in(bt: const SimdBTree16&, key: i64) -> i32 {
    var cur = bt.root_idx;
    if cur < 0 { return -1; }
    while !bt.nodes[cur].is_leaf {
        let pos = bt16_upper_bound_in(bt.nodes[cur].keys, bt.nodes[cur].n, key);
        cur = bt.nodes[cur].children[pos];
    }
    return cur;
}

simd fn bt16_find_leaf(bt: const SimdBTree16&, key: i64) -> i32 {
    return bt16_find_leaf_in(bt, key);
}

simd fn bt16_get(bt: const SimdBTree16&, key: i64) -> i64, bool {
    var li = bt16_find_leaf_in(bt, key);
    if li < 0 { return 0, false; }
    // Skip left past any empty leaves or duplicate-key leaf boundary!
    while bt.nodes[li].prev_leaf >= 0 {
        let pl = bt.nodes[li].prev_leaf;
        if bt.nodes[pl].n == 0 || bt.nodes[pl].keys[bt.nodes[pl].n - 1] >= key { li = pl; }
        else { break; }
    }
    while li >= 0 {
        let nn = bt.nodes[li].n;
        if nn > 0 {
            let pos = bt16_lower_bound_in(bt.nodes[li].keys, nn, key);
            if pos < nn && bt.nodes[li].keys[pos] == key { return bt.nodes[li].vals[pos], true; }
            if bt.nodes[li].keys[nn - 1] > key { break; }
        }
        li = bt.nodes[li].next_leaf;
    }
    return 0, false;
}

// Inserts `(key, val)`; when `allow_dup == false`, overwrites matching `key` in place.
// Uses composite `(key, val)` separators in internal nodes when `allow_dup == true` for strict total order!
fn bt16_insert(bt: SimdBTree16&, key: i64, val: i64, allow_dup: bool = false) {
    if bt.root_idx < 0 || bt.nodes.len == 0 { bt16_init(bt); }
    var path: i32[32] = [-1; 32];
    var depth: i64 = 0;
    var cur = bt.root_idx;
    while !bt.nodes[cur].is_leaf {
        assert(depth < 32);
        path[depth] = cur;
        depth += 1;
        let pos = if allow_dup {
            bt16_upper_bound_kv(bt.nodes[cur].keys, bt.nodes[cur].vals, bt.nodes[cur].n, key, val)
        } else {
            bt16_upper_bound(bt.nodes[cur].keys, bt.nodes[cur].n, key)
        };
        cur = bt.nodes[cur].children[pos];
    }
    var n = bt.nodes[cur].n;
    var pos = bt16_lower_bound(bt.nodes[cur].keys, n, key);
    if !allow_dup && pos < n && bt.nodes[cur].keys[pos] == key {
        bt.nodes[cur].vals[pos] = val;
        return;
    }
    if allow_dup {
        // Order duplicate keys deterministically by `(key, val)`.
        while pos < n && bt.nodes[cur].keys[pos] == key && bt.nodes[cur].vals[pos] < val { pos += 1; }
        if pos < n && bt.nodes[cur].keys[pos] == key && bt.nodes[cur].vals[pos] == val { return; }
    }
    if n < 16 {
        var j = n;
        while j > pos {
            bt.nodes[cur].keys[j] = bt.nodes[cur].keys[j - 1];
            bt.nodes[cur].vals[j] = bt.nodes[cur].vals[j - 1];
            j -= 1;
        }
        bt.nodes[cur].keys[pos] = key;
        bt.nodes[cur].vals[pos] = val;
        bt.nodes[cur].n = n + 1;
        bt.len += 1;
        return;
    }
    // Leaf full (16 keys): split into 8 + 9 and propagate promoted `(sep_k, sep_v)` up `path`.
    var tk: i64[17] = [0; 17];
    var tv: i64[17] = [0; 17];
    for i in 0..pos { tk[i] = bt.nodes[cur].keys[i]; tv[i] = bt.nodes[cur].vals[i]; }
    tk[pos] = key; tv[pos] = val;
    for i in pos..16 { tk[i + 1] = bt.nodes[cur].keys[i]; tv[i + 1] = bt.nodes[cur].vals[i]; }
    let r_idx = bt.nodes.len as! i32;
    let old_next = bt.nodes[cur].next_leaf;
    var rnode = Bt16Node { is_leaf: true, n: 9, next_leaf: old_next, prev_leaf: cur };
    for i in 0..8 { bt.nodes[cur].keys[i] = tk[i]; bt.nodes[cur].vals[i] = tv[i]; }
    bt.nodes[cur].n = 8;
    for i in 0..9 { rnode.keys[i] = tk[8 + i]; rnode.vals[i] = tv[8 + i]; }
    bt.nodes[cur].next_leaf = r_idx;
    if old_next >= 0 { bt.nodes[old_next].prev_leaf = r_idx; }
    bt.nodes.push(rnode);
    bt.len += 1;

    var sep_k = bt.nodes[r_idx].keys[0];
    var sep_v = bt.nodes[r_idx].vals[0];
    var left_c = cur;
    var right_c = r_idx;
    while depth > 0 {
        depth -= 1;
        let par = path[depth];
        let pn = bt.nodes[par].n;
        var cpos: i32 = 0;
        while cpos <= pn && bt.nodes[par].children[cpos] != left_c { cpos += 1; }
        if pn < 16 {
            var j = pn;
            while j > cpos {
                bt.nodes[par].keys[j] = bt.nodes[par].keys[j - 1];
                bt.nodes[par].vals[j] = bt.nodes[par].vals[j - 1];
                bt.nodes[par].children[j + 1] = bt.nodes[par].children[j];
                j -= 1;
            }
            bt.nodes[par].keys[cpos] = sep_k;
            bt.nodes[par].vals[cpos] = sep_v;
            bt.nodes[par].children[cpos + 1] = right_c;
            bt.nodes[par].n = pn + 1;
            return;
        }
        // Internal node full: split 8 / promoted / 8
        var ik: i64[17] = [0; 17];
        var iv: i64[17] = [0; 17];
        var ic: i32[18] = [-1; 18];
        for i in 0..cpos { ik[i] = bt.nodes[par].keys[i]; iv[i] = bt.nodes[par].vals[i]; }
        ik[cpos] = sep_k; iv[cpos] = sep_v;
        for i in cpos..16 { ik[i + 1] = bt.nodes[par].keys[i]; iv[i + 1] = bt.nodes[par].vals[i]; }
        for i in 0..(cpos + 1) { ic[i] = bt.nodes[par].children[i]; }
        ic[cpos + 1] = right_c;
        for i in (cpos + 1)..17 { ic[i + 1] = bt.nodes[par].children[i]; }
        let new_in = bt.nodes.len as! i32;
        var inode = Bt16Node { is_leaf: false, n: 8 };
        for i in 0..8 { bt.nodes[par].keys[i] = ik[i]; bt.nodes[par].vals[i] = iv[i]; }
        for i in 0..9 { bt.nodes[par].children[i] = ic[i]; }
        bt.nodes[par].n = 8;
        for i in 0..8 { inode.keys[i] = ik[9 + i]; inode.vals[i] = iv[9 + i]; }
        for i in 0..9 { inode.children[i] = ic[9 + i]; }
        bt.nodes.push(inode);
        sep_k = ik[8];
        sep_v = iv[8];
        left_c = par;
        right_c = new_in;
    }
    let nr = bt.nodes.len as! i32;
    var root_nd = Bt16Node { is_leaf: false, n: 1 };
    root_nd.keys[0] = sep_k;
    root_nd.vals[0] = sep_v;
    root_nd.children[0] = left_c;
    root_nd.children[1] = right_c;
    bt.nodes.push(root_nd);
    bt.root_idx = nr;
}

fn bt16_delete(bt: SimdBTree16&, key: i64, val: i64 = 0, match_val: bool = false) -> bool {
    var li = bt16_find_leaf(bt, key);
    if li < 0 { return false; }
    // Walk left past empty leaves (`n == 0`) AND duplicate-key leaf boundaries!
    while bt.nodes[li].prev_leaf >= 0 {
        let pl = bt.nodes[li].prev_leaf;
        if bt.nodes[pl].n == 0 || bt.nodes[pl].keys[bt.nodes[pl].n - 1] >= key { li = pl; }
        else { break; }
    }
    while li >= 0 {
        let n = bt.nodes[li].n;
        if n > 0 {
            var pos = bt16_lower_bound(bt.nodes[li].keys, n, key);
            while pos < n && bt.nodes[li].keys[pos] == key {
                if !match_val || bt.nodes[li].vals[pos] == val {
                    for j in pos..(n - 1) {
                        bt.nodes[li].keys[j] = bt.nodes[li].keys[j + 1];
                        bt.nodes[li].vals[j] = bt.nodes[li].vals[j + 1];
                    }
                    bt.nodes[li].n = n - 1;
                    bt.len = max(0, bt.len - 1);
                    return true;
                }
                pos += 1;
            }
            if bt.nodes[li].keys[n - 1] > key { break; }
        }
        li = bt.nodes[li].next_leaf;
    }
    return false;
}

// Range scan `[lo, hi]` inclusive (forward or reverse) over `SimdBTree16` (empty-leaf safe!).
fn bt16_range(bt: const SimdBTree16&, lo: i64, hi: i64, limit: i64, reverse: bool,
              out_keys: i64[>..]&, out_vals: i64[>..]&) {
    out_keys.clear();
    out_vals.clear();
    if limit <= 0 || bt.root_idx < 0 || lo > hi { return; }
    if !reverse {
        var li = bt16_find_leaf(bt, lo);
        while li >= 0 && bt.nodes[li].prev_leaf >= 0 {
            let pl = bt.nodes[li].prev_leaf;
            if bt.nodes[pl].n == 0 || bt.nodes[pl].keys[bt.nodes[pl].n - 1] >= lo { li = pl; }
            else { break; }
        }
        while li >= 0 && out_keys.len < limit {
            let nn = bt.nodes[li].n;
            for i in 0..nn {
                let k = bt.nodes[li].keys[i];
                if k > hi { return; }
                if k >= lo {
                    out_keys.push(k);
                    out_vals.push(bt.nodes[li].vals[i]);
                    if out_keys.len >= limit { return; }
                }
            }
            li = bt.nodes[li].next_leaf;
        }
    } else {
        var li = bt16_find_leaf(bt, hi);
        while li >= 0 && bt.nodes[li].next_leaf >= 0 {
            let nl = bt.nodes[li].next_leaf;
            if bt.nodes[nl].n == 0 || bt.nodes[nl].keys[0] <= hi { li = nl; }
            else { break; }
        }
        while li >= 0 && out_keys.len < limit {
            var i = bt.nodes[li].n - 1;
            while i >= 0 {
                let k = bt.nodes[li].keys[i];
                if k < lo { return; }
                if k <= hi {
                    out_keys.push(k);
                    out_vals.push(bt.nodes[li].vals[i]);
                    if out_keys.len >= limit { return; }
                }
                i -= 1;
            }
            li = bt.nodes[li].prev_leaf;
        }
    }
}

// ---- Cold-Safe Reverse & Cursor Ordered Range Scans ----

fn kv_scan_range_rev(kv: const GforkKV&, start_key: const u8[:], end_key: const u8[:],
                     limit: i64, out_ents: i64[>..]&) {
    out_ents.clear();
    if !kv.cfg.ordered || limit <= 0 || kv.ord_dir_blk.len == 0 { return; }
    var di = if end_key.len > 0 { kv_ord_find_dir(kv, end_key) } else { kv.ord_dir_blk.len - 1 };
    while di >= 0 && out_ents.len < limit {
        let bi = kv.ord_dir_blk[di];
        let base = bi * ORD_LEAF_CAP;
        var pos = kv.ord_leaf_len[bi] - 1;
        while pos >= 0 && out_ents.len < limit {
            let ei = kv.ord_leaf_ents[base + pos];
            let ek = entry_key(kv, ei);
            if start_key.len > 0 && bytes_cmp(ek, start_key) < 0 { return; }
            if (end_key.len == 0 || bytes_cmp(ek, end_key) < 0) &&
               !kv.ents[ei].tomb && !kv_is_expired(kv, kv.ents[ei]) {
                out_ents.push(ei);
            }
            pos -= 1;
        }
        di -= 1;
    }
}

// Flat zero-copy cursor-paginated ordered scan over `[start_key, end_key)` resuming strictly after/before `cursor_key`,
// merging Cold `O_DIRECT` segments with Hot RAM (value-retaining: 0 N+1 `kv_get` Cold storm + collision-safe dedup!).
fn kv_scan_cursor_flat<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                          start_key: const u8[:], end_key: const u8[:], cursor_key: const u8[:],
                          limit: i64, reverse: bool,
                          k_buf: u8[>..]&, k_offs: i64[>..]&, k_lens: i64[>..]&,
                          v_buf: u8[>..]&, v_offs: i64[>..]&, v_lens: i64[>..]&) -> bool {
    k_buf.clear(); k_offs.clear(); k_lens.clear();
    v_buf.clear(); v_offs.clear(); v_lens.clear();
    if limit <= 0 { return true; }
    var cand_k: u8[>..] = [];
    var ck_off: i64[>..] = [];
    var ck_len: i64[>..] = [];
    var ck_lsn: u64[>..] = [];
    var ck_del: bool[>..] = [];
    var ck_next: i64[>..] = [];
    var cand_v: u8[>..] = [];
    var cv_off: i64[>..] = [];
    var cv_len: i64[>..] = [];
    var seen_idx = dictionary<u64, i64> {};

    fn consider_kv(k: const u8[:], v: const u8[:], has_val: bool, lsn: u64, deleted: bool) {
        if start_key.len > 0 && bytes_cmp(k, start_key) < 0 { return; }
        if end_key.len > 0 && bytes_cmp(k, end_key) >= 0 { return; }
        if cursor_key.len > 0 {
            let cc = bytes_cmp(k, cursor_key);
            if !reverse && cc <= 0 { return; }
            if reverse && cc >= 0 { return; }
        }
        let k_tid = kv_table_id(kv_shard_of(k, kv.cfg.n_shards));
        let eff_del = deleted || gfork_core::is_range_deleted(core, k_tid, k, lsn);
        let kh = gfork_core::key_hash64(k_tid, k);
        let prev_opt = ::get(seen_idx, kh);
        var head: i64 = -1;
        if prev_opt != null {
            head = prev_opt;
            var pi = head;
            while pi >= 0 {
                if cand_k[ck_off[pi]..ck_off[pi] + ck_len[pi]] == k {
                    if lsn >= ck_lsn[pi] {
                        let strictly_newer = lsn > ck_lsn[pi];
                        ck_lsn[pi] = lsn;
                        ck_del[pi] = eff_del;
                        if eff_del {
                            cv_off[pi] = -1;
                            cv_len[pi] = 0;
                        } else if has_val {
                            cv_off[pi] = cand_v.len;
                            cv_len[pi] = v.len;
                            cand_v.append(v);
                        } else if strictly_newer {
                            // Newer `OP_DELTA` or `is_cold` supersedes older full value -> fold via `kv_get`!
                            cv_off[pi] = -1;
                            cv_len[pi] = 0;
                        }
                    }
                    return;
                }
                pi = ck_next[pi];
            }
        }
        let ni = ck_off.len;
        ck_off.push(cand_k.len);
        cand_k.append(k);
        ck_len.push(k.len);
        ck_lsn.push(lsn);
        ck_del.push(eff_del);
        ck_next.push(head);
        if !eff_del && has_val {
            cv_off.push(cand_v.len);
            cv_len.push(v.len);
            cand_v.append(v);
        } else {
            cv_off.push(-1);
            cv_len.push(0);
        }
        let _ = seen_idx.insert(kh, ni);
    }

    var seg_buf: u8[>..] = [];
    var recs: gfork_core::KvRec[>..] = [];
    var s_arena: u8[>..] = [];
    for si in 0..core.cold_segs.len {
        let desc = core.cold_segs[si];
        if si < core.cold_meta.len && core.cold_meta[si].seg_id == desc.seg_id {
            let cm = core.cold_meta[si];
            if end_key.len > 0 && cm.min_k_len > 0 {
                if bytes_cmp(core.cold_meta_arena[cm.min_k_off..cm.min_k_off + cm.min_k_len], end_key) >= 0 { continue; }
            }
            if start_key.len > 0 && cm.max_k_len > 0 {
                if bytes_cmp(core.cold_meta_arena[cm.max_k_off..cm.max_k_off + cm.max_k_len], start_key) < 0 { continue; }
            }
        }
        let rr = gfork_core::bio_read(dev, s, desc.disk_off as i64, desc.disk_len as i64, seg_buf);
        if !storage_sim::io_ok(rr) || rr.bytes < (desc.disk_len as i64) { return false; }
        if !gfork_core::decode_cold_segment(seg_buf[..], desc.digest, recs, s_arena) { return false; }
        for e in recs {
            if e.table_id < 1 || e.table_id > (kv.cfg.n_shards as! u8) { continue; }
            let hv = !e.deleted && !e.is_delta;
            let ev = if hv { s_arena[e.v_off..e.v_off + e.v_len] } else { "" };
            consider_kv(s_arena[e.k_off..e.k_off + e.k_len], ev, hv, e.lsn, e.deleted);
        }
    }
    for e in core.warm_log {
        if e.table_id < 1 || e.table_id > (kv.cfg.n_shards as! u8) { continue; }
        let hv = !e.deleted && !e.is_delta;
        let ev = if hv { core.kv_arena[e.v_off..e.v_off + e.v_len] } else { "" };
        consider_kv(core.kv_arena[e.k_off..e.k_off + e.k_len], ev, hv, e.lsn, e.deleted);
    }
    for e in core.hot_nodes {
        if !e.active || e.table_id < 1 || e.table_id > (kv.cfg.n_shards as! u8) { continue; }
        let hv = !e.deleted && !e.is_delta;
        let ev = if hv { core.kv_arena[e.v_off..e.v_off + e.v_len] } else { "" };
        consider_kv(core.kv_arena[e.k_off..e.k_off + e.k_len], ev, hv, e.lsn, e.deleted);
    }
    if kv.cfg.ordered {
        // Scan past tombstones & range-deleted keys so `limit` is never truncated!
        let scan_cap = max(limit + 1, kv.ents.len);
        var ents: i64[>..] = [];
        if !reverse {
            let lo = if cursor_key.len > 0 && bytes_cmp(cursor_key, start_key) >= 0 { cursor_key } else { start_key };
            kv_scan_range(kv, lo, end_key, scan_cap, ents);
        } else {
            let hi = if cursor_key.len > 0 && (end_key.len == 0 || bytes_cmp(cursor_key, end_key) < 0) { cursor_key } else { end_key };
            kv_scan_range_rev(kv, start_key, hi, scan_cap, ents);
        }
        for ei in ents {
            let ek = entry_key(kv, ei);
            let ent = kv.ents[ei];
            let has_v = !ent.tomb && !ent.is_cold;
            let ev = if has_v { entry_val(kv, ei) } else { "" };
            consider_kv(ek, ev, has_v, ent.lsn, ent.tomb);
        }
    }
    var live: i64[>..] = [];
    for i in 0..ck_off.len {
        if !ck_del[i] { live.push(i); }
    }
    let nl = live.len;
    var gap = nl >> 1;
    while gap > 0 {
        for i in gap..nl {
            let cur = live[i];
            let ck = cand_k[ck_off[cur]..ck_off[cur] + ck_len[cur]];
            var j = i;
            while j >= gap {
                let pv = live[j - gap];
                let pk = cand_k[ck_off[pv]..ck_off[pv] + ck_len[pv]];
                let cmp = bytes_cmp(pk, ck);
                if (!reverse && cmp > 0) || (reverse && cmp < 0) {
                    live[j] = pv;
                    j -= gap;
                } else { break; }
            }
            live[j] = cur;
        }
        gap >>= 1;
    }
    var vb: u8[>..] = [];
    for idx in live {
        if k_offs.len >= limit { break; }
        let ek = cand_k[ck_off[idx]..ck_off[idx] + ck_len[idx]];
        // Respect TTL expiry & RAM tombstones without triggering an N+1 Cold `kv_get` storm!
        let sl = kv_find_slot(kv, ek, kv_key_hash(kv, ek));
        if sl >= 0 {
            let ent = kv.ents[kv.tab_ent[sl]];
            if ent.tomb || kv_is_expired(kv, ent) { continue; }
            if !ent.is_cold && ent.lsn >= ck_lsn[idx] {
                let ev = entry_val(kv, kv.tab_ent[sl]);
                k_offs.push(k_buf.len); k_lens.push(ek.len); k_buf.append(ek);
                v_offs.push(v_buf.len); v_lens.push(ev.len); v_buf.append(ev);
                continue;
            }
        }
        if cv_off[idx] >= 0 {
            let ev = cand_v[cv_off[idx]..cv_off[idx] + cv_len[idx]];
            k_offs.push(k_buf.len); k_lens.push(ek.len); k_buf.append(ek);
            v_offs.push(v_buf.len); v_lens.push(ev.len); v_buf.append(ev);
            continue;
        }
        vb.clear();
        let found, ok = kv_get(kv, core, dev, s, ek, vb);
        if !ok { return false; }
        if !found { continue; }
        k_offs.push(k_buf.len); k_lens.push(ek.len); k_buf.append(ek);
        v_offs.push(v_buf.len); v_lens.push(vb.len); v_buf.append(vb[..]);
    }
    return true;
}

fn kv_scan_cursor<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                     start_key: const u8[:], end_key: const u8[:], cursor_key: const u8[:],
                     limit: i64, reverse: bool,
                     out_keys: u8[][>..]&, out_vals: u8[][>..]&) -> bool {
    out_keys.clear();
    out_vals.clear();
    var k_buf: u8[>..] = []; var k_offs: i64[>..] = []; var k_lens: i64[>..] = [];
    var v_buf: u8[>..] = []; var v_offs: i64[>..] = []; var v_lens: i64[>..] = [];
    if !kv_scan_cursor_flat(kv, core, dev, s, start_key, end_key, cursor_key, limit, reverse,
                            k_buf, k_offs, k_lens, v_buf, v_offs, v_lens) {
        return false;
    }
    for i in 0..k_offs.len {
        var kb: u8[>..] = []; kb.append(k_buf[k_offs[i]..k_offs[i] + k_lens[i]]);
        var vb: u8[>..] = []; vb.append(v_buf[v_offs[i]..v_offs[i] + v_lens[i]]);
        out_keys.push(kb[..]);
        out_vals.push(vb[..]);
    }
    return true;
}

// Stage 52B (`CP-205`, `C1`): Fixed-RAM (`1,736 B`) Cone-0 `CompactMmr` KV put + AKMT `state_root` builder!
fn kv_put_compact_mmr<D>(kv: GforkKV&, core: gfork_core::GforkCore&, mmr: blake3::CompactMmr&,
                         dev: D&, s: sim::Sim&, key: const u8[:], val: const u8[:], ts: u64 = 0) -> u64, bool {
    if ts > kv.lamport_ts { kv.lamport_ts = ts; }
    let lsn, ok = kv_put(kv, core, dev, s, key, val);
    if !ok { return 0, false; }
    var h = blake3::Hasher {};
    blake3::init(h);
    var hdr: u8[16] = [0; 16];
    binary::put_u64le(hdr[..], 0, lsn);
    binary::put_u64le(hdr[..], 8, key.len as u64);
    blake3::update(h, hdr[..]);
    blake3::update(h, key);
    blake3::update(h, val);
    var dig: u8[32] = [0; 32];
    blake3::finalize(h, dig);
    let _ = blake3::mmr_append(mmr, dig);
    return lsn, true;
}

// Builds an 8-way Sorted-Key Epoch AKMT `state_root` across all live Cold + Hot keys in `kv`/`core`!
fn kv_build_akmt<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                    out_tree: merkle_log::AkmtTree&) -> u8[32], bool {
    merkle_log::akmt_clear(out_tree);
    var k_flat: u8[>..] = []; var k_offs: i64[>..] = []; var k_lens: i64[>..] = [];
    var v_flat: u8[>..] = []; var v_offs: i64[>..] = []; var v_lens: i64[>..] = [];
    if !kv_scan_cursor_flat(kv, core, dev, s, "", "", "", 1000000, false,
                            k_flat, k_offs, k_lens, v_flat, v_offs, v_lens) {
        return merkle_log::empty_root(), false;
    }
    for i in 0..k_offs.len {
        let k = k_flat[k_offs[i]..k_offs[i] + k_lens[i]];
        let v = v_flat[v_offs[i]..v_offs[i] + v_lens[i]];
        let vdig = blake3::hash(v);
        var lsn: u64 = 0;
        var prev_lsn: u64 = 0;
        let k_tid = kv_table_id(kv_shard_of(k, kv.cfg.n_shards));
        let hi = gfork_core::arena_index_find(core.hot_buckets, core.hot_nodes[..], core.kv_arena[..], k_tid, k, false);
        if hi >= 0 {
            lsn = core.hot_nodes[hi].lsn;
            prev_lsn = core.hot_nodes[hi].prev_lsn;
        }
        merkle_log::akmt_add(out_tree, k, vdig, lsn, prev_lsn, false);
    }
    return merkle_log::akmt_seal(out_tree), true;
}

// ---- Point-Key `KvTx` OCC (`read_set` + `write_set` + `kv_cas` + monotonic `versionstamp`) ----

struct KvTxRead {
    k_off:    i64 = 0,
    k_len:    i64 = 0,
    read_lsn: u64 = 0, // 0 if key was absent/tomb/expired when read
}

root struct KvTx {
    active:   bool           = false,
    start_lsn: u64           = 0,
    reads:    KvTxRead[>..]  = [],
    w_ops:    KvBatchOp[>..] = [],
    w_buf:    u8[>..]        = [],
    read_buf: u8[>..]        = [],
}

fn kv_tx_begin(kv: const GforkKV&, tx: KvTx&) {
    tx.active = true;
    tx.start_lsn = kv.global_lsn;
    tx.reads.clear();
    tx.w_ops.clear();
    tx.w_buf.clear();
    tx.read_buf.clear();
}

fn kv_tx_abort(tx: KvTx&) {
    tx.active = false;
    tx.reads.clear();
    tx.w_ops.clear();
    tx.w_buf.clear();
    tx.read_buf.clear();
}

fn kv_tx_get<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                tx: KvTx&, key: const u8[:], out: u8[>..]&) -> bool, bool {
    out.clear();
    if !tx.active { return false, false; }
    // Read-your-own-writes from local `tx.w_ops` first!
    var wi = tx.w_ops.len - 1;
    while wi >= 0 {
        let op = tx.w_ops[wi];
        if tx.w_buf[op.key_off..op.key_off + op.key_len] == key {
            if op.is_del { return false, true; }
            out.append(tx.w_buf[op.val_off..op.val_off + op.val_len]);
            return true, true;
        }
        wi -= 1;
    }
    let sl = kv_find_slot(kv, key, kv_key_hash(kv, key));
    var r_lsn: u64 = 0;
    if sl >= 0 {
        let e = kv.ents[kv.tab_ent[sl]];
        if e.prep_tx != 0 || e.lsn > tx.start_lsn {
            // Strict OCC snapshot check: key was modified after `tx.start_lsn` or is 2PC-locked!
            kv_tx_abort(tx);
            kv.hdrs[0].tx_aborts += 1;
            return false, false;
        }
        if !e.tomb && !kv_is_expired(kv, e) { r_lsn = e.lsn; }
    }
    let ko = tx.read_buf.len;
    tx.read_buf.append(key);
    tx.reads.push(KvTxRead { k_off: ko, k_len: key.len, read_lsn: r_lsn });
    if r_lsn == 0 { return false, true; }
    return kv_get(kv, core, dev, s, key, out);
}

fn kv_tx_put(tx: KvTx&, key: const u8[:], val: const u8[:]) -> bool {
    if !tx.active { return false; }
    let ko = tx.w_buf.len; tx.w_buf.append(key);
    let vo = tx.w_buf.len; tx.w_buf.append(val);
    tx.w_ops.push(KvBatchOp { is_del: false, key_off: ko, key_len: key.len, val_off: vo, val_len: val.len });
    return true;
}

fn kv_tx_del(tx: KvTx&, key: const u8[:]) -> bool {
    if !tx.active { return false; }
    let ko = tx.w_buf.len; tx.w_buf.append(key);
    tx.w_ops.push(KvBatchOp { is_del: true, key_off: ko, key_len: key.len, val_off: 0, val_len: 0 });
    return true;
}

// Validates ALL `tx.reads` against live `ents[ei].lsn` (strict serializable OCC!) and commits `tx.w_ops`
// atomically in ONE WAL batch, returning `(versionstamp, committed)`.
fn kv_tx_commit<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                   tx: KvTx&) -> u64, bool {
    if !tx.active { return 0, false; }
    // Validate every read key (abort on any concurrent modification or 2PC lock!).
    for r in tx.reads {
        let rk = tx.read_buf[r.k_off..r.k_off + r.k_len];
        let sl = kv_find_slot(kv, rk, kv_key_hash(kv, rk));
        var cur_lsn: u64 = 0;
        if sl >= 0 {
            let e = kv.ents[kv.tab_ent[sl]];
            if e.prep_tx != 0 {
                kv_tx_abort(tx);
                kv.hdrs[0].tx_aborts += 1;
                return 0, false;
            }
            if !e.tomb && !kv_is_expired(kv, e) { cur_lsn = e.lsn; }
        }
        if cur_lsn != r.read_lsn || (r.read_lsn == 0 && sl >= 0 && kv.ents[kv.tab_ent[sl]].lsn > tx.start_lsn) {
            kv_tx_abort(tx);
            kv.hdrs[0].tx_aborts += 1;
            return 0, false;
        }
    }
    if tx.w_ops.len == 0 {
        kv_tx_abort(tx);
        kv.versionstamp += 1;
        kv.hdrs[0].tx_commits += 1;
        return kv.versionstamp, true;
    }
    if tx.w_ops.len > gfork_core::WORKER_RING_CAP {
        kv_tx_abort(tx);
        kv.hdrs[0].tx_aborts += 1;
        return 0, false;
    }
    let last_lsn, ok = kv_batch_commit_view(kv, core, dev, s, tx.w_buf[..], tx.w_ops[..]);
    kv_tx_abort(tx);
    if !ok {
        kv.hdrs[0].tx_aborts += 1;
        return 0, false;
    }
    kv.versionstamp = max(kv.versionstamp + 1, last_lsn);
    kv.hdrs[0].tx_commits += 1;
    return kv.versionstamp, true;
}

// Single-key atomic compare-and-swap (`has_expected == false` means insert-if-absent `NX`!).
fn kv_cas<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
             key: const u8[:], expected: const u8[:], has_expected: bool,
             new_val: const u8[:]) -> u64, bool {
    var tx = KvTx {};
    kv_tx_begin(kv, tx);
    var cur: u8[>..] = [];
    let found, ok_g = kv_tx_get(kv, core, dev, s, tx, key, cur);
    if !ok_g { kv_tx_abort(tx); return 0, false; }
    if has_expected {
        if !found || cur[..] != expected { kv_tx_abort(tx); return 0, false; }
    } else {
        if found { kv_tx_abort(tx); return 0, false; }
    }
    let _ = kv_tx_put(tx, key, new_val);
    return kv_tx_commit(kv, core, dev, s, tx);
}

pure fn parse_u64_dec(s: const u8[:]) -> u64, bool {
    if s.len == 0 || s.len > 20 { return 0, false; }
    var v: u64 = 0;
    for b in s {
        if b < '0' || b > '9' { return 0, false; }
        let d = (b - '0') as u64;
        if v > (0xFFFFFFFFFFFFFFFF - d) / 10 { return 0, false; }
        v = v * 10 + d;
    }
    return v, true;
}

// Crash-recovery sweep: discovers ALL active `TX_TABLE_ID` `"_2pc/intent/"` entries across hot+cold
// and resolves any in `TxStatus.Preparing` via `kv_tx_recover_staged`!
fn kv_tx_recover_all_staged<D>(kv: GforkKV&, core: gfork_core::GforkCore&, coord: gfork_2pc::TwoPcCoordinator&,
                               dev: D&, s: sim::Sim&, force_abort: bool = true) -> i64, bool {
    var tx_ids: u64[>..] = [];
    for n in core.hot_nodes {
        if !n.active || n.deleted || n.table_id != TX_TABLE_ID || n.k_len <= 12 { continue; }
        let k = core.kv_arena[n.k_off..n.k_off + n.k_len];
        if !starts_with(k, "_2pc/intent/") { continue; }
        let u, ok_p = parse_u64_dec(k[12..]);
        if !ok_p || u == 0 { continue; }
        var dup = false;
        for ex in tx_ids { if ex == u { dup = true; break; } }
        if !dup { tx_ids.push(u); }
    }
    var seg_raw: u8[>..] = [];
    var recs: gfork_core::KvRec[>..] = [];
    var seg_arena: u8[>..] = [];
    for seg in core.cold_segs {
        seg_raw.clear();
        let r = gfork_core::bio_read(dev, s, seg.disk_off as! i64, seg.disk_len, seg_raw);
        if r.status != storage_sim::IoStatus.Ok { return 0, false; }
        if !gfork_core::decode_cold_segment(seg_raw[..], seg.digest, recs, seg_arena) { return 0, false; }
        for rec in recs {
            if rec.deleted || rec.table_id != TX_TABLE_ID || rec.k_len <= 12 { continue; }
            let k = seg_arena[rec.k_off..rec.k_off + rec.k_len];
            if !starts_with(k, "_2pc/intent/") { continue; }
            let u, ok_p = parse_u64_dec(k[12..]);
            if !ok_p || u == 0 { continue; }
            var dup = false;
            for ex in tx_ids { if ex == u { dup = true; break; } }
            if !dup { tx_ids.push(u); }
        }
    }
    var recovered: i64 = 0;
    for tx_id in tx_ids {
        var raw: u8[>..] = [];
        let found, iok = gfork_core::get(core, dev, s, TX_TABLE_ID, str("_2pc/intent/", tx_id)[..], raw);
        if !iok { return recovered, false; }
        if !found { continue; }
        let intent, dok = gfork_2pc::decode_intent(raw[..]);
        if dok && intent.status == gfork_2pc::TxStatus.Preparing {
            let _, rok = kv_tx_recover_staged(kv, core, coord, dev, s, tx_id, force_abort);
            // Note: `force_abort == true` intentionally returns `rok == false` after aborting cleanly;
            // re-read intent to confirm terminal transition (`Committed` or `Aborted`)!
            let _ = rok;
            var post_raw: u8[>..] = [];
            let pf, piok = gfork_core::get(core, dev, s, TX_TABLE_ID, str("_2pc/intent/", tx_id)[..], post_raw);
            if !piok || !pf { return recovered, false; }
            let post_it, pdok = gfork_2pc::decode_intent(post_raw[..]);
            if !pdok || post_it.status == gfork_2pc::TxStatus.Preparing { return recovered, false; }
            recovered += 1;
        }
    }
    return recovered, true;
}

// ---- Large-Object Support (`kv_put_large` / `kv_get_large` / `kv_del_large`) ----
// Stage 53B (`53B-STORAGE-HARDEN`, Kill Rule `X3a`): Rewired onto pipelined `BlobWriter` OOB extents (`"GBOB"`)
// so bulk payloads NEVER pass through the OLTP WAL (1 WAL manifest commit instead of N WAL chunk commits!).
const BLOB_MANIFEST_MAGIC: u32 = 0x424C4247; // legacy "GBLB" (read/delete backward-compat only)
const BLOB_MANIFEST_BYTES: i64 = 28;

fn kv_put_large<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                   key: const u8[:], val: const u8[:], chunk_sz_in: i64 = 65536) -> u64, bool {
    let part_sz = clamp(chunk_sz_in, 4096, BLOB_MAX_PART_BYTES);
    let lsn, _, ok = blob_put_pipelined(kv, core, dev, s, key, val, part_sz);
    return lsn, ok;
}

fn kv_get_large<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                   key: const u8[:], out: u8[>..]&) -> bool, bool {
    out.clear();
    var man: u8[>..] = [];
    let found, ok = kv_get(kv, core, dev, s, key, man);
    if !ok || !found { return false, ok; }
    // Fast path: `"GBOB"` OOB extent manifest (BLAKE3-verified direct OOB reads!).
    if man.len >= 48 && binary::u32le(man[..], 0) == BLOB_OOB_MAGIC {
        var total_len: i64 = 0;
        var whole_dig: u8[32] = [0; 32];
        var exts: BlobExtentRef[>..] = [];
        if !blob_parse_manifest(man[..], total_len, whole_dig, exts) { return false, false; }
        var ebuf: u8[>..] = [];
        var h = blake3::Hasher {};
        blake3::init(h);
        for ex in exts {
            let elen = ex.raw_len as i64;
            if !gfork_core::oob_read_extent(dev, s, ex.disk_off, elen, ebuf) { out.clear(); return false, false; }
            let got_d = blake3::hash(ebuf[..]);
            if !blake3::digest_eq(got_d, ex.digest) { out.clear(); return false, false; }
            blake3::update(h, ebuf[..]);
            out.append(ebuf[..]);
        }
        var got_whole: u8[32] = [0; 32];
        blake3::finalize(h, got_whole);
        if out.len != total_len || !blake3::digest_eq(got_whole, whole_dig) { out.clear(); return false, false; }
        return true, true;
    }
    // Legacy `"GBLB"` read compatibility.
    if man.len != BLOB_MANIFEST_BYTES || binary::u32le(man[..], 0) != BLOB_MANIFEST_MAGIC {
        out.append(man[..]);
        return true, true;
    }
    let gen = binary::u64le(man[..], 4);
    let total_len = binary::u64le(man[..], 12) as! i64;
    let n_chunks = binary::u32le(man[..], 20) as i64;
    let chunk_sz = binary::u32le(man[..], 24) as i64;
    if total_len < 0 || n_chunks < 0 || chunk_sz < 1024 || n_chunks > 1048576 { return false, false; }
    let expect_chunks = if total_len == 0 { 0 } else { (total_len + chunk_sz - 1) / chunk_sz };
    if n_chunks != expect_chunks { return false, false; }
    let kh = blake3::hash(key);
    var khex: u8[>..] = [];
    blake3::to_hex(kh, khex);
    var cbuf: u8[>..] = [];
    for ci in 0..n_chunks {
        let ckey = str("_blob/", khex[..16], "/", gen, "/", ci);
        let cf, cok = kv_get(kv, core, dev, s, ckey[..], cbuf);
        if !cok || !cf { out.clear(); return false, false; }
        out.append(cbuf[..]);
    }
    if out.len != total_len { out.clear(); return false, false; }
    return true, true;
}

// Deletes a `"GBOB"` OOB or legacy `"GBLB"` large-blob manifest AND decrements/removes all referenced extents!
fn kv_del_large<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                   key: const u8[:]) -> bool {
    var man: u8[>..] = [];
    let found, ok = kv_get(kv, core, dev, s, key, man);
    if !ok { return false; }
    if !found { return true; }
    if man.len >= 48 && binary::u32le(man[..], 0) == BLOB_OOB_MAGIC {
        return blob_delete(kv, core, dev, s, key);
    }
    let _, dok = kv_del(kv, core, dev, s, key);
    if !dok { return false; }
    if man.len == BLOB_MANIFEST_BYTES && binary::u32le(man[..], 0) == BLOB_MANIFEST_MAGIC {
        let gen = binary::u64le(man[..], 4);
        let n_chunks = binary::u32le(man[..], 20) as i64;
        if n_chunks > 0 && n_chunks <= 1048576 {
            let kh = blake3::hash(key);
            var khex: u8[>..] = [];
            blake3::to_hex(kh, khex);
            for ci in 0..n_chunks {
                let ckey = str("_blob/", khex[..16], "/", gen, "/", ci);
                let _, _ = kv_del(kv, core, dev, s, ckey[..]);
            }
        }
    }
    return true;
}

// ============================================================================
// Stage 52B (`CP-207a`, `X2`/`X3a`/`C2`/`C3`): JSONB `OP_DELTA` Patch, O(1)
// `expected_lsn` `kv_patch_cas`, Same-WAL Secondary Indexes & Streaming OOB `BlobWriter`!
// ============================================================================

// Returns current live LSN of `key` (`0` if absent/tomb/expired) in O(1) without reading value bytes!
fn kv_key_lsn(kv: const GforkKV&, key: const u8[:]) -> u64 {
    let sl = kv_find_slot(kv, key, kv_key_hash(kv, key));
    if sl < 0 { return 0; }
    let e = kv.ents[kv.tab_ent[sl]];
    if e.tomb || kv_is_expired(kv, e) { return 0; }
    return e.lsn;
}

// Applies a nested RFC 7396 Merge Patch (`is_rfc6902 == false`) or RFC 6902 single-path op via
// compact `OP_DELTA=4` (`DELTA_KIND_JSONB`) WAL record (never rewrites full 512 KiB doc to WAL!).
fn kv_patch_jsonb<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                     key: const u8[:], patch_doc: const u8[:],
                     is_rfc6902: bool = false, op6902: u8 = 0, path6902: const u8[:] = "") -> u64, bool {
    var base: u8[>..] = [];
    var found, iok = kv_get(kv, core, dev, s, key, base);
    if !iok { return 0, false; }
    // Fall back to Cold `core::get` ONLY when `kv` has no slot (never resurrect expired-TTL or tombstoned keys!).
    if !found && kv.cfg.durability != Durability.Volatile && kv_find_slot(kv, key, kv_key_hash(kv, key)) < 0 {
        let k_tid = kv_table_id(kv_shard_of(key, kv.cfg.n_shards));
        found, iok = gfork_core::get(core, dev, s, k_tid, key, base);
        if !iok { return 0, false; }
    }
    if !found { return 0, false; }
    var next_doc: u8[>..] = [];
    var delta_pay: u8[>..] = [];
    delta_pay.push(gfork_core::DELTA_KIND_JSONB);
    if !is_rfc6902 {
        if !json::jsonb_merge_patch(base[..], patch_doc, next_doc) { return 0, false; }
        delta_pay.push(0);
        delta_pay.append(patch_doc);
    } else {
        if path6902.len > 65535 { return 0, false; }
        if !json::jsonb_apply_patch_op(base[..], op6902, path6902, patch_doc, next_doc) { return 0, false; }
        delta_pay.push(1);
        delta_pay.push(op6902);
        binary::write_u16le(delta_pay, path6902.len as! u16);
        delta_pay.append(path6902);
        delta_pay.append(patch_doc);
    }
    var lsn: u64 = kv.global_lsn + 1;
    if kv.cfg.durability != Durability.Volatile {
        let k_tid = kv_table_id(kv_shard_of(key, kv.cfg.n_shards));
        let dlsn, dok = gfork_core::put_delta(core, dev, s, k_tid, key, delta_pay[..]);
        if !dok { return 0, false; }
        lsn = dlsn;
    }
    if lsn > kv.global_lsn { kv.global_lsn = lsn; }
    let sid = kv_shard_of(key, kv.cfg.n_shards);
    let _ = kv_upsert_mem(kv, sid, key, next_doc[..], lsn, kv.lamport_ts, false, true);
    return lsn, true;
}

// O(1) `expected_lsn` CAS JSONB patch (falls back to Cold `gfork_core::get_lsn` on Cold-evicted/recovered keys!).
fn kv_patch_cas<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                   key: const u8[:], expected_lsn: u64, patch_doc: const u8[:],
                   is_rfc6902: bool = false, op6902: u8 = 0, path6902: const u8[:] = "") -> u64, bool {
    var cur_lsn = kv_key_lsn(kv, key);
    if cur_lsn == 0 && kv.cfg.durability != Durability.Volatile && kv_find_slot(kv, key, kv_key_hash(kv, key)) < 0 {
        let k_tid = kv_table_id(kv_shard_of(key, kv.cfg.n_shards));
        let cl, iok = gfork_core::get_lsn(core, dev, s, k_tid, key);
        if !iok { return 0, false; }
        cur_lsn = cl;
    }
    if cur_lsn == 0 || cur_lsn != expected_lsn { return 0, false; }
    return kv_patch_jsonb(kv, core, dev, s, key, patch_doc, is_rfc6902, op6902, path6902);
}

fn kv_idx_encode_val_key(coll: const u8[:], idx_name: const u8[:], val_v: const u8[:], pk: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    out.append("_idx/");
    out.append(coll);
    out.push('/');
    out.append(idx_name);
    out.push('/');
    var ks: u8[>..] = [];
    if !json::jsonb_encode_keyset(val_v, pk, ks) { return false; }
    out.append(ks[..]);
    return true;
}

struct KvDocIndexAudit {
    total_keys:      i64 = 0,
    null_keys:       i64 = 0,
    est_waste_bytes: i64 = 0,
}

pure fn kv_idx_valid_seg(s: const u8[:]) -> bool {
    return s.len > 0 && find_byte(s, '/') < 0;
}

pure fn kv_doc_valid_idx_args(coll: const u8[:], pk: const u8[:],
                              idx_names: const u8[:][:], idx_paths: const u8[:][:]) -> bool {
    if !kv_idx_valid_seg(coll) || pk.len == 0 || idx_names.len != idx_paths.len { return false; }
    for nm in idx_names { if !kv_idx_valid_seg(nm) { return false; } }
    return true;
}

// Resolves existing secondary index key for `old_doc` at `idx_path`. Always probes `kv_get` when
// `ov` is `JSONB_NULL` so both `skip_nulls=false->true` AND `true->false` transitions agree with
// actual KV state (zero silent missing index entries, zero spurious WAL tombstones).
fn kv_doc_old_idx_key<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                         coll: const u8[:], idx_name: const u8[:], idx_path: const u8[:],
                         old_doc: const u8[:], pk: const u8[:],
                         old_ik: u8[>..]&, probe_v: u8[>..]&) -> bool, bool {
    let ov, ok_o = json::jsonb_get_path(old_doc, idx_path);
    if !ok_o || !kv_idx_encode_val_key(coll, idx_name, ov, pk, old_ik) { return false, true; }
    if json::jsonb_val_is_null(ov) {
        probe_v.clear();
        return kv_get(kv, core, dev, s, old_ik[..], probe_v);
    }
    return true, true;
}

// Durable same-WAL Document + Secondary Index (`_idx/<coll>/<idx>/<val>/<pk>`) atomic upsert!
// `53C-KV-SPARSE-IDX`: defaults `skip_nulls = true` (95/5 default; `false` = 5% unblock) so explicit
// `JSONB_NULL` fields are omitted from `_idx/` instead of bloating WAL/RAM/SST, while probing actual
// `_idx/` existence on old `JSONB_NULL` values so both `false->true` and `true->false` transitions are exact.
fn kv_doc_put_indexed<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                         coll: const u8[:], pk: const u8[:], doc_jsonb: const u8[:],
                         idx_names: const u8[:][:], idx_paths: const u8[:][:],
                         skip_nulls: bool = true) -> u64, bool {
    if !kv_doc_valid_idx_args(coll, pk, idx_names, idx_paths) { return 0, false; }
    let dkey = str("_doc/", coll, "/", pk);
    var old_doc: u8[>..] = [];
    let had_old, ok_g = kv_get(kv, core, dev, s, dkey[..], old_doc);
    if !ok_g { return 0, false; }

    var wbuf: u8[>..] = [];
    var wops: KvBatchOp[>..] = [];
    let dko = wbuf.len; wbuf.append(dkey[..]);
    let dvo = wbuf.len; wbuf.append(doc_jsonb);
    wops.push(KvBatchOp { is_del: false, key_off: dko, key_len: dkey.len, val_off: dvo, val_len: doc_jsonb.len });

    var old_ik: u8[>..] = [];
    var new_ik: u8[>..] = [];
    var probe_v: u8[>..] = [];
    for i in 0..idx_names.len {
        var has_old = false;
        if had_old {
            let ho, ok_o = kv_doc_old_idx_key(kv, core, dev, s, coll, idx_names[i], idx_paths[i],
                                              old_doc[..], pk, old_ik, probe_v);
            if !ok_o { return 0, false; }
            has_old = ho;
        }
        var has_new = false;
        let nv, ok_n = json::jsonb_get_path(doc_jsonb, idx_paths[i]);
        if ok_n && !(skip_nulls && json::jsonb_val_is_null(nv)) &&
           kv_idx_encode_val_key(coll, idx_names[i], nv, pk, new_ik) {
            has_new = true;
        }
        if has_old && has_new && old_ik[..] == new_ik[..] { continue; }
        if has_old {
            let ko = wbuf.len; wbuf.append(old_ik[..]);
            wops.push(KvBatchOp { is_del: true, key_off: ko, key_len: old_ik.len, val_off: 0, val_len: 0 });
        }
        if has_new {
            let ko = wbuf.len; wbuf.append(new_ik[..]);
            let vo = wbuf.len; wbuf.append(pk);
            wops.push(KvBatchOp { is_del: false, key_off: ko, key_len: new_ik.len, val_off: vo, val_len: pk.len });
        }
    }
    return kv_batch_commit_view(kv, core, dev, s, wbuf[..], wops[..]);
}

// Durable same-WAL Document + Secondary Index atomic delete (cleans up any non-null or legacy null
// `_idx/` entries without emitting spurious tombstones for already-skipped sparse nulls).
fn kv_doc_del_indexed<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                         coll: const u8[:], pk: const u8[:],
                         idx_names: const u8[:][:], idx_paths: const u8[:][:]) -> u64, bool {
    if !kv_doc_valid_idx_args(coll, pk, idx_names, idx_paths) { return 0, false; }
    let dkey = str("_doc/", coll, "/", pk);
    var old_doc: u8[>..] = [];
    let had_old, ok_g = kv_get(kv, core, dev, s, dkey[..], old_doc);
    if !ok_g { return 0, false; }
    if !had_old { return 0, true; }

    var wbuf: u8[>..] = [];
    var wops: KvBatchOp[>..] = [];
    let dko = wbuf.len; wbuf.append(dkey[..]);
    wops.push(KvBatchOp { is_del: true, key_off: dko, key_len: dkey.len, val_off: 0, val_len: 0 });

    var old_ik: u8[>..] = [];
    var probe_v: u8[>..] = [];
    for i in 0..idx_names.len {
        let has_old, ok_o = kv_doc_old_idx_key(kv, core, dev, s, coll, idx_names[i], idx_paths[i],
                                               old_doc[..], pk, old_ik, probe_v);
        if !ok_o { return 0, false; }
        if has_old {
            let ko = wbuf.len; wbuf.append(old_ik[..]);
            wops.push(KvBatchOp { is_del: true, key_off: ko, key_len: old_ik.len, val_off: 0, val_len: 0 });
        }
    }
    return kv_batch_commit_view(kv, core, dev, s, wbuf[..], wops[..]);
}

// Scans durable secondary index `_idx/<coll>/<idx>/` in sorted keyset order (optional `after_key` cursor!).
fn kv_doc_scan_index<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                        coll: const u8[:], idx_name: const u8[:], after_key: const u8[:],
                        limit: i64, out_pks: u8[][>..]&, out_idx_keys: u8[][>..]&) -> bool {
    if !kv_idx_valid_seg(coll) || !kv_idx_valid_seg(idx_name) { return false; }
    let pfx = str("_idx/", coll, "/", idx_name, "/");
    var end_k: u8[>..] = [];
    tuple_subspace_end(pfx[..], end_k);
    return kv_scan_cursor(kv, core, dev, s, pfx[..], end_k[..], after_key, limit, false, out_idx_keys, out_pks);
}

// Audits `_idx/<coll>/<idx_name>/` in bounded 256-key cursor pages, reporting `(total_keys, null_keys,
// est_waste_bytes)` where null entries have `jsonb_encode_keyset` type tag `0` right after the prefix.
fn kv_doc_index_audit<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                         coll: const u8[:], idx_name: const u8[:]) -> KvDocIndexAudit, bool {
    var res = KvDocIndexAudit {};
    if !kv_idx_valid_seg(coll) || !kv_idx_valid_seg(idx_name) { return res, false; }
    let pfx = str("_idx/", coll, "/", idx_name, "/");
    var end_k: u8[>..] = [];
    tuple_subspace_end(pfx[..], end_k);
    var cursor: u8[>..] = [];
    var k_buf: u8[>..] = []; var k_offs: i64[>..] = []; var k_lens: i64[>..] = [];
    var v_buf: u8[>..] = []; var v_offs: i64[>..] = []; var v_lens: i64[>..] = [];
    const PAGE_LIM: i64 = 256;
    loop {
        if !kv_scan_cursor_flat(kv, core, dev, s, pfx[..], end_k[..], cursor[..], PAGE_LIM, false,
                                k_buf, k_offs, k_lens, v_buf, v_offs, v_lens) {
            return res, false;
        }
        let n = k_offs.len;
        for i in 0..n {
            res.total_keys += 1;
            let ko = k_offs[i];
            let kl = k_lens[i];
            if kl > pfx.len && k_buf[ko + pfx.len] == 0 {
                res.null_keys += 1;
                res.est_waste_bytes += kl + v_lens[i] + 32;
            }
        }
        if n < PAGE_LIM { break; }
        let last = n - 1;
        cursor.clear();
        cursor.append(k_buf[k_offs[last]..k_offs[last] + k_lens[last]]);
    }
    return res, true;
}

// ---- Streaming Multipart `BlobWriter` (`<= 4 MiB` Fixed RAM, BLAKE3 OOB Extents `>64 KiB`, Refcount GC) ----
const BLOB_OOB_MAGIC:      u32 = 0x424F4247; // "GBOB"
const BLOB_OOB_THRESHOLD:  i64 = 65536;      // Kill Rule `X3a`: `>64 KiB` NEVER written into OLTP WAL!
const BLOB_MAX_PART_BYTES: i64 = 1048576;    // 1 MiB default/max part buffer (strictly `<= 4 MiB` fixed RAM!)
const BLOB_EXT_ENT_BYTES:  i64 = 48;         // `[digest:32][disk_off:8][raw_len:4][aligned_len:4]`

struct BlobExtentRef {
    digest:      u8[32] = [0; 32],
    disk_off:    u64    = 0,
    raw_len:     u32    = 0,
    aligned_len: u32    = 0,
}

root struct BlobWriter {
    active:      bool                 = false,
    upload_id:   u64                  = 0,
    part_sz:     i64                  = BLOB_OOB_THRESHOLD,
    total_len:   i64                  = 0,
    key:         u8[>..]              = [],
    buf:         u8[>..]              = [],
    hasher:      blake3::Hasher       = blake3::Hasher {},
    exts:        BlobExtentRef[>..]   = [],
    stage_key:   u8[>..]              = [],
}

fn blob_ext_meta_key(dig: const u8[32]&, out: u8[>..]&) {
    out.clear();
    out.append("_oob/ext/");
    var hx: u8[>..] = [];
    blake3::to_hex(dig, hx);
    out.append(hx[..]); // Full 256-bit (64 hex chars) collision resistance!
}

// Prepares updated 32 B extent refcount record into `rec_out` without writing (for atomic `kv_batch_commit_view`!).
fn blob_ext_prepare_ref<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                           eref: const BlobExtentRef&, delta: i64, retire_epoch: u64,
                           mkey_out: u8[>..]&, rec_out: u8[32]&) -> bool {
    blob_ext_meta_key(eref.digest, mkey_out);
    var cur: u8[>..] = [];
    let found, ok = kv_get(kv, core, dev, s, mkey_out[..], cur);
    if !ok { return false; }
    var rc: i64 = 0;
    var doff = eref.disk_off;
    var rlen = eref.raw_len;
    var alen = eref.aligned_len;
    var rep: u64 = retire_epoch;
    if found && cur.len == 32 {
        rc = binary::u64le(cur[..], 0) as! i64;
        doff = binary::u64le(cur[..], 8);
        rlen = binary::u32le(cur[..], 16);
        alen = binary::u32le(cur[..], 20);
        rep = binary::u64le(cur[..], 24);
    }
    rc += delta;
    if rc < 0 { rc = 0; }
    if rc == 0 && retire_epoch > rep { rep = retire_epoch; }
    if rc > 0 { rep = 0; }
    binary::put_u64le(rec_out[..], 0, rc as! u64);
    binary::put_u64le(rec_out[..], 8, doff);
    binary::put_u32le(rec_out[..], 16, rlen);
    binary::put_u32le(rec_out[..], 20, alen);
    binary::put_u64le(rec_out[..], 24, rep);
    return true;
}

// Adjusts content-addressed extent refcount (`[refcnt:u64][disk_off:u64][raw_len:u32][aligned_len:u32][retire_epoch:u64]`).
fn blob_ext_adjust_ref<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                          eref: const BlobExtentRef&, delta: i64, retire_epoch: u64 = 0) -> bool {
    var mkey: u8[>..] = [];
    var rec: u8[32] = [0; 32];
    if !blob_ext_prepare_ref(kv, core, dev, s, eref, delta, retire_epoch, mkey, rec) { return false; }
    let _, pok = kv_put(kv, core, dev, s, mkey[..], rec[..]);
    return pok;
}

// Aggregates decrements by unique extent digest and appends refcount updates into `(wbuf, wops)` for 1-WAL atomicity!
fn blob_append_ext_decrements<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                                 exts: const BlobExtentRef[:], retire_epoch: u64,
                                 wbuf: u8[>..]&, wops: KvBatchOp[>..]&) -> bool {
    var u_exts: BlobExtentRef[>..] = [];
    var u_cnts: i64[>..] = [];
    for ex in exts {
        var found: i64 = -1;
        for j in 0..u_exts.len {
            if blake3::digest_eq(u_exts[j].digest, ex.digest) { found = j; break; }
        }
        if found >= 0 { u_cnts[found] += 1; }
        else { u_exts.push(ex); u_cnts.push(1); }
    }
    var mkey: u8[>..] = [];
    var rec: u8[32] = [0; 32];
    for j in 0..u_exts.len {
        if !blob_ext_prepare_ref(kv, core, dev, s, u_exts[j], -u_cnts[j], retire_epoch, mkey, rec) {
            return false;
        }
        let ko = wbuf.len; wbuf.append(mkey[..]);
        let vo = wbuf.len; wbuf.append(rec[..]);
        wops.push(KvBatchOp { is_del: false, key_off: ko, key_len: mkey.len, val_off: vo, val_len: 32 });
    }
    return true;
}

fn blob_writer_begin<D>(bw: BlobWriter&, kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                        key: const u8[:], part_sz_in: i64 = 65536) -> bool {
    bw.active = false;
    bw.key.clear(); bw.key.append(key);
    bw.buf.clear();
    bw.exts.clear();
    bw.total_len = 0;
    bw.part_sz = clamp(part_sz_in, 4096, BLOB_MAX_PART_BYTES);
    bw.upload_id = max(kv.lamport_ts, core.bounds.tail) + 1;
    kv.lamport_ts = bw.upload_id;
    blake3::init(bw.hasher);
    bw.stage_key.clear();
    bw.stage_key.append(str("_oob/stage/", bw.upload_id)[..]);
    // Write durable STAGING marker before writing any OOB extents so crashes are 100% sweepable!
    var st: u8[8] = [0; 8];
    binary::put_u64le(st[..], 0, bw.upload_id);
    let _, ok = kv_put(kv, core, dev, s, bw.stage_key[..], st[..]);
    if !ok { return false; }
    bw.active = true;
    return true;
}

fn blob_writer_flush_part<D>(bw: BlobWriter&, kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&) -> bool {
    if bw.buf.len == 0 { return true; }
    let dig = blake3::hash(bw.buf[..]);
    var mkey: u8[>..] = [];
    blob_ext_meta_key(dig, mkey);
    var cur: u8[>..] = [];
    let found, gok = kv_get(kv, core, dev, s, mkey[..], cur);
    if !gok { return false; }
    var eref = BlobExtentRef { digest: dig, disk_off: 0, raw_len: bw.buf.len as! u32, aligned_len: 0 };
    if found && cur.len == 32 && binary::u64le(cur[..], 0) > 0 {
        // Content-addressed BLAKE3 dedup hit: zero duplicate OOB disk write!
        eref.disk_off = binary::u64le(cur[..], 8);
        eref.raw_len = binary::u32le(cur[..], 16);
        eref.aligned_len = binary::u32le(cur[..], 20);
    } else {
        let doff, alen, wok = gfork_core::oob_write_extent(core, dev, s, bw.buf[..]);
        if !wok { return false; }
        eref.disk_off = doff;
        eref.aligned_len = alen as! u32;
    }
    // Atomically commit BOTH `_oob/stage/<upload_id>` AND `_oob/ext/<dig>` refcount increment in 1 WAL batch!
    var ext_rec: u8[32] = [0; 32];
    if !blob_ext_prepare_ref(kv, core, dev, s, eref, 1, 0, mkey, ext_rec) { return false; }
    var srec: u8[>..] = [];
    binary::write_u64le(srec, bw.upload_id);
    binary::write_u32le(srec, (bw.exts.len + 1) as! u32);
    for ex in bw.exts {
        srec.append(ex.digest[..]);
        binary::write_u64le(srec, ex.disk_off);
        binary::write_u32le(srec, ex.raw_len);
        binary::write_u32le(srec, ex.aligned_len);
    }
    srec.append(eref.digest[..]);
    binary::write_u64le(srec, eref.disk_off);
    binary::write_u32le(srec, eref.raw_len);
    binary::write_u32le(srec, eref.aligned_len);
    var wbuf: u8[>..] = [];
    var wops: KvBatchOp[>..] = [];
    let sko = wbuf.len; wbuf.append(bw.stage_key[..]);
    let svo = wbuf.len; wbuf.append(srec[..]);
    wops.push(KvBatchOp { is_del: false, key_off: sko, key_len: bw.stage_key.len, val_off: svo, val_len: srec.len });
    let eko = wbuf.len; wbuf.append(mkey[..]);
    let evo = wbuf.len; wbuf.append(ext_rec[..]);
    wops.push(KvBatchOp { is_del: false, key_off: eko, key_len: mkey.len, val_off: evo, val_len: 32 });
    let _, sok = kv_batch_commit_view(kv, core, dev, s, wbuf[..], wops[..]);
    if !sok { return false; }
    bw.exts.push(eref);
    bw.buf.clear();
    return true;
}

// Streams arbitrarily large uploads in `<= 4 MiB` fixed RAM (`bw.buf.len <= bw.part_sz <= 1 MiB`)!
fn blob_writer_write<D>(bw: BlobWriter&, kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                        chunk: const u8[:]) -> bool {
    if !bw.active { return false; }
    if chunk.len == 0 { return true; }
    blake3::update(bw.hasher, chunk);
    bw.total_len += chunk.len;
    var pos: i64 = 0;
    while pos < chunk.len {
        let room = bw.part_sz - bw.buf.len;
        let take = min(room, chunk.len - pos);
        bw.buf.append(chunk[pos..pos + take]);
        pos += take;
        if bw.buf.len >= bw.part_sz {
            if !blob_writer_flush_part(bw, kv, core, dev, s) { return false; }
        }
    }
    return true;
}

// Parses a `"GBOB"` manifest's extent list (used for overwrite ref-decrement, range read & delete).
fn blob_parse_manifest(man: const u8[:], total_len_out: i64&, digest_out: u8[32]&,
                       exts_out: BlobExtentRef[>..]&) -> bool {
    exts_out.clear();
    if man.len < 48 || binary::u32le(man, 0) != BLOB_OOB_MAGIC { return false; }
    let tlen = binary::u64le(man, 4) as! i64;
    let nexts = binary::u32le(man, 12) as i64;
    if tlen < 0 || nexts < 0 || 48 + nexts * BLOB_EXT_ENT_BYTES != man.len { return false; }
    for k in 0..32 { digest_out[k] = man[16 + k]; }
    var pos: i64 = 48;
    for _ in 0..nexts {
        var d: u8[32] = [0; 32];
        for k in 0..32 { d[k] = man[pos + k]; }
        let doff = binary::u64le(man, pos + 32);
        let rlen = binary::u32le(man, pos + 40);
        let alen = binary::u32le(man, pos + 44);
        exts_out.push(BlobExtentRef { digest: d, disk_off: doff, raw_len: rlen, aligned_len: alen });
        pos += BLOB_EXT_ENT_BYTES;
    }
    total_len_out = tlen;
    return true;
}

fn blob_writer_commit<D>(bw: BlobWriter&, kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                         retire_epoch: u64 = 1) -> u64, u8[32], bool {
    var zdig: u8[32] = [0; 32];
    if !bw.active { return 0, zdig, false; }
    if !blob_writer_flush_part(bw, kv, core, dev, s) { return 0, zdig, false; }
    var whole_dig: u8[32] = [0; 32];
    blake3::finalize(bw.hasher, whole_dig);

    // Check prior manifest (if overwriting) to decrement old extents cleanly (curing old-gen `_blob/` leak!).
    var old_man: u8[>..] = [];
    let had_old, gok = kv_get(kv, core, dev, s, bw.key[..], old_man);
    if !gok { return 0, zdig, false; }

    var man: u8[>..] = [];
    binary::write_u32le(man, BLOB_OOB_MAGIC);
    binary::write_u64le(man, bw.total_len as! u64);
    binary::write_u32le(man, bw.exts.len as! u32);
    man.append(whole_dig[..]);
    for ex in bw.exts {
        man.append(ex.digest[..]);
        binary::write_u64le(man, ex.disk_off);
        binary::write_u32le(man, ex.raw_len);
        binary::write_u32le(man, ex.aligned_len);
    }
    // Atomic 1-WAL commit: publish manifest + clear staging marker + decrement old manifest extents together!
    var wbuf: u8[>..] = [];
    var wops: KvBatchOp[>..] = [];
    let ko = wbuf.len; wbuf.append(bw.key[..]);
    let vo = wbuf.len; wbuf.append(man[..]);
    wops.push(KvBatchOp { is_del: false, key_off: ko, key_len: bw.key.len, val_off: vo, val_len: man.len });
    let sko = wbuf.len; wbuf.append(bw.stage_key[..]);
    wops.push(KvBatchOp { is_del: true, key_off: sko, key_len: bw.stage_key.len, val_off: 0, val_len: 0 });
    var old_exts: BlobExtentRef[>..] = [];
    var has_old_man = false;
    if had_old {
        var old_tl: i64 = 0;
        var old_d: u8[32] = [0; 32];
        if blob_parse_manifest(old_man[..], old_tl, old_d, old_exts) { has_old_man = true; }
    }
    var fused_old = false;
    if has_old_man && old_exts.len + 2 <= gfork_core::WORKER_RING_CAP {
        if !blob_append_ext_decrements(kv, core, dev, s, old_exts[..], retire_epoch, wbuf, wops) {
            return 0, zdig, false;
        }
        fused_old = true;
    }
    let lsn, cok = kv_batch_commit_view(kv, core, dev, s, wbuf[..], wops[..]);
    bw.active = false;
    if !cok { return 0, zdig, false; }
    if has_old_man && !fused_old {
        for ox in old_exts {
            let _ = blob_ext_adjust_ref(kv, core, dev, s, ox, -1, retire_epoch);
        }
    }
    return lsn, whole_dig, true;
}

// Atomically deletes a `"GBOB"` blob manifest AND decrements all referenced OOB extent refcounts in 1 WAL batch!
fn blob_delete<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                  key: const u8[:], retire_epoch: u64 = 1) -> bool {
    var old_man: u8[>..] = [];
    let found, gok = kv_get(kv, core, dev, s, key, old_man);
    if !gok { return false; }
    if !found { return true; }
    var old_tl: i64 = 0;
    var old_d: u8[32] = [0; 32];
    var old_exts: BlobExtentRef[>..] = [];
    let parsed = blob_parse_manifest(old_man[..], old_tl, old_d, old_exts);
    var wbuf: u8[>..] = [];
    var wops: KvBatchOp[>..] = [];
    let ko = wbuf.len; wbuf.append(key);
    wops.push(KvBatchOp { is_del: true, key_off: ko, key_len: key.len, val_off: 0, val_len: 0 });
    var fused = false;
    if parsed && old_exts.len + 1 <= gfork_core::WORKER_RING_CAP {
        if !blob_append_ext_decrements(kv, core, dev, s, old_exts[..], retire_epoch, wbuf, wops) { return false; }
        fused = true;
    }
    let _, cok = kv_batch_commit_view(kv, core, dev, s, wbuf[..], wops[..]);
    if !cok { return false; }
    if parsed && !fused {
        for ox in old_exts { let _ = blob_ext_adjust_ref(kv, core, dev, s, ox, -1, retire_epoch); }
    }
    return true;
}

// Byte-range read (`HTTP 206 Range`!) reading ONLY overlapping BLAKE3-verified OOB extents!
fn blob_read_range<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                      key: const u8[:], off: i64, req_len: i64, out: u8[>..]&) -> bool {
    out.clear();
    if off < 0 || req_len < 0 { return false; }
    var man: u8[>..] = [];
    let found, gok = kv_get(kv, core, dev, s, key, man);
    if !gok || !found { return false; }
    var total_len: i64 = 0;
    var whole_dig: u8[32] = [0; 32];
    var exts: BlobExtentRef[>..] = [];
    if !blob_parse_manifest(man[..], total_len, whole_dig, exts) { return false; }
    if off >= total_len || req_len == 0 { return true; }
    let end_req = min(total_len, off + req_len);
    var cur_pos: i64 = 0;
    var ebuf: u8[>..] = [];
    for ex in exts {
        let elen = ex.raw_len as i64;
        let next_pos = cur_pos + elen;
        if next_pos > off && cur_pos < end_req {
            if !gfork_core::oob_read_extent(dev, s, ex.disk_off, elen, ebuf) { out.clear(); return false; }
            let got_d = blake3::hash(ebuf[..]);
            if !blake3::digest_eq(got_d, ex.digest) { out.clear(); return false; }
            let lo = max(0, off - cur_pos);
            let hi = min(elen, end_req - cur_pos);
            out.append(ebuf[lo..hi]);
        }
        cur_pos = next_pos;
        if cur_pos >= end_req { break; }
    }
    return true;
}

// Sweeps crashed/aborted `_oob/stage/*` uploads, decrementing their staged extent refcounts!
fn blob_sweep_staging<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                         retire_epoch: u64 = 1) -> i64 {
    let pfx = "_oob/stage/";
    var end_k: u8[>..] = [];
    tuple_subspace_end(pfx, end_k);
    var skeys: u8[][>..] = [];
    var svals: u8[][>..] = [];
    if !kv_scan_cursor(kv, core, dev, s, pfx, end_k[..], "", 4096, false, skeys, svals) { return 0; }
    var swept: i64 = 0;
    for sv in svals {
        if sv.len >= 12 {
            let nexts = binary::u32le(sv[..], 8) as i64;
            if 12 + nexts * BLOB_EXT_ENT_BYTES == sv.len {
                var pos: i64 = 12;
                for _ in 0..nexts {
                    var d: u8[32] = [0; 32];
                    for k in 0..32 { d[k] = sv[pos + k]; }
                    let eref = BlobExtentRef {
                        digest: d,
                        disk_off: binary::u64le(sv[..], pos + 32),
                        raw_len: binary::u32le(sv[..], pos + 40),
                        aligned_len: binary::u32le(sv[..], pos + 44),
                    };
                    let _ = blob_ext_adjust_ref(kv, core, dev, s, eref, -1, retire_epoch);
                    pos += BLOB_EXT_ENT_BYTES;
                }
            }
        }
    }
    for sk in skeys {
        let _, _ = kv_del(kv, core, dev, s, sk[..]);
        swept += 1;
    }
    return swept;
}

// Epoch-gated refcount GC: deletes `_oob/ext/*` metadata entries with `refcnt == 0 && retire_epoch <= safe_epoch`!
fn blob_gc_epoch<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                    safe_epoch: u64) -> i64 {
    let pfx = "_oob/ext/";
    var end_k: u8[>..] = [];
    tuple_subspace_end(pfx, end_k);
    var ekeys: u8[][>..] = [];
    var evals: u8[][>..] = [];
    if !kv_scan_cursor(kv, core, dev, s, pfx, end_k[..], "", 4096, false, ekeys, evals) { return 0; }
    var elig: bool[>..] = [];
    for ev in evals {
        var ok_gc = false;
        if ev.len == 32 {
            let rc = binary::u64le(ev[..], 0);
            let rep = binary::u64le(ev[..], 24);
            if rc == 0 && rep <= safe_epoch { ok_gc = true; }
        }
        elig.push(ok_gc);
    }
    var reclaimed: i64 = 0;
    var idx: i64 = 0;
    for ek in ekeys {
        if idx < elig.len && elig[idx] {
            let _, dok = kv_del(kv, core, dev, s, ek[..]);
            if dok { reclaimed += 1; }
        }
        idx += 1;
    }
    return reclaimed;
}

// Pipelined single-batch OOB blob writer (`X3a`: 0 bulk bytes in OLTP WAL, 1 WAL manifest commit!).
// Falls back cleanly to streaming `BlobWriter` when extent count exceeds single-batch WAL ring capacity.
fn blob_put_pipelined<D>(kv: GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                         key: const u8[:], val: const u8[:], part_sz_in: i64 = 65536,
                         retire_epoch: u64 = 1) -> u64, u8[32], bool {
    var zdig: u8[32] = [0; 32];
    let part_sz = clamp(part_sz_in, 4096, BLOB_MAX_PART_BYTES);
    let n_parts = if val.len == 0 { 0 } else { (val.len + part_sz - 1) / part_sz };
    if n_parts > 30 {
        var bw = BlobWriter {};
        if !blob_writer_begin(bw, kv, core, dev, s, key, max(part_sz, 262144)) { return 0, zdig, false; }
        if !blob_writer_write(bw, kv, core, dev, s, val) { return 0, zdig, false; }
        return blob_writer_commit(bw, kv, core, dev, s, retire_epoch);
    }
    var exts: BlobExtentRef[>..] = [];
    var u_exts: BlobExtentRef[>..] = [];
    var u_cnts: i64[>..] = [];
    var mkey: u8[>..] = [];
    var cur: u8[>..] = [];
    var whole_h = blake3::Hasher {};
    blake3::init(whole_h);
    var pos: i64 = 0;
    while pos < val.len {
        let end = min(pos + part_sz, val.len);
        let chunk = val[pos..end];
        blake3::update(whole_h, chunk);
        let dig = blake3::hash(chunk);
        var eref = BlobExtentRef { digest: dig, disk_off: 0, raw_len: chunk.len as! u32, aligned_len: 0 };
        var ui: i64 = -1;
        for j in 0..u_exts.len {
            if blake3::digest_eq(u_exts[j].digest, dig) { ui = j; break; }
        }
        if ui >= 0 {
            eref = u_exts[ui];
            u_cnts[ui] += 1;
        } else {
            blob_ext_meta_key(dig, mkey);
            let found, gok = kv_get(kv, core, dev, s, mkey[..], cur);
            if !gok { return 0, zdig, false; }
            if found && cur.len == 32 && binary::u64le(cur[..], 0) > 0 {
                eref.disk_off = binary::u64le(cur[..], 8);
                eref.raw_len = binary::u32le(cur[..], 16);
                eref.aligned_len = binary::u32le(cur[..], 20);
            } else {
                let doff, alen, wok = gfork_core::oob_write_extent(core, dev, s, chunk);
                if !wok { return 0, zdig, false; }
                eref.disk_off = doff;
                eref.aligned_len = alen as! u32;
            }
            u_exts.push(eref);
            u_cnts.push(1);
        }
        exts.push(eref);
        pos = end;
    }
    var whole_dig: u8[32] = [0; 32];
    blake3::finalize(whole_h, whole_dig);
    var old_man: u8[>..] = [];
    let had_old, ogok = kv_get(kv, core, dev, s, key, old_man);
    if !ogok { return 0, zdig, false; }
    var old_exts: BlobExtentRef[>..] = [];
    if had_old {
        var old_tl: i64 = 0;
        var old_d: u8[32] = [0; 32];
        let _ = blob_parse_manifest(old_man[..], old_tl, old_d, old_exts);
    }
    // Fold net refcount deltas across new (+) and overwritten (-) extents so duplicate keys never collide in 1 batch!
    for ox in old_exts {
        var ui: i64 = -1;
        for j in 0..u_exts.len {
            if blake3::digest_eq(u_exts[j].digest, ox.digest) { ui = j; break; }
        }
        if ui >= 0 { u_cnts[ui] -= 1; }
        else { u_exts.push(ox); u_cnts.push(-1); }
    }
    var man: u8[>..] = [];
    binary::write_u32le(man, BLOB_OOB_MAGIC);
    binary::write_u64le(man, val.len as! u64);
    binary::write_u32le(man, exts.len as! u32);
    man.append(whole_dig[..]);
    for ex in exts {
        man.append(ex.digest[..]);
        binary::write_u64le(man, ex.disk_off);
        binary::write_u32le(man, ex.raw_len);
        binary::write_u32le(man, ex.aligned_len);
    }
    var wbuf: u8[>..] = [];
    var wops: KvBatchOp[>..] = [];
    let ko = wbuf.len; wbuf.append(key);
    let vo = wbuf.len; wbuf.append(man[..]);
    wops.push(KvBatchOp { is_del: false, key_off: ko, key_len: key.len, val_off: vo, val_len: man.len });
    var rec: u8[32] = [0; 32];
    var spill_idx: i64 = u_exts.len;
    for j in 0..u_exts.len {
        if u_cnts[j] == 0 { continue; }
        if wops.len >= gfork_core::WORKER_RING_CAP { spill_idx = j; break; }
        if !blob_ext_prepare_ref(kv, core, dev, s, u_exts[j], u_cnts[j], retire_epoch, mkey, rec) {
            return 0, zdig, false;
        }
        let eko = wbuf.len; wbuf.append(mkey[..]);
        let evo = wbuf.len; wbuf.append(rec[..]);
        wops.push(KvBatchOp { is_del: false, key_off: eko, key_len: mkey.len, val_off: evo, val_len: 32 });
    }
    let lsn, cok = kv_batch_commit_view(kv, core, dev, s, wbuf[..], wops[..]);
    if !cok { return 0, zdig, false; }
    for j in spill_idx..u_exts.len {
        if u_cnts[j] != 0 { let _ = blob_ext_adjust_ref(kv, core, dev, s, u_exts[j], u_cnts[j], retire_epoch); }
    }
    return lsn, whole_dig, true;
}

// Stage 53A/53B: Crash-safe single-call checkpoint / out-of-core spill helpers (superseding `stdlib/gfork_ckpt.goose`).
// Uses `kv_open_direct` + pipelined OOB `kv_put_large`/`kv_get_large` (0 bulk bytes in OLTP WAL!).
fn kv_ckpt_cfg(min_disk_cap: i64 = 4194304) -> KvConfig {
    return KvConfig {
        n_shards:       1,
        durability:     Durability.QuorumSync,
        ordered:        false,
        tamper_evident: false,
        wal_zone_bytes: 262144,
        disk_cap_bytes: max(4194304, min_disk_cap),
    };
}

fn kv_ckpt_put_at(dir: const u8[:], name: const u8[:], key: const u8[:], val: const u8[:]) -> bool {
    if dir.len == 0 || name.len == 0 || key.len == 0 || key.len > 256 { return false; }
    if !fs::make_dirs(dir) { return false; }
    let path = str(dir, "/", name, ".gforkkv");
    var s = sim::Sim {};
    sim::init_seed(s, 1, 10000);
    var dev = storage_sim::DirectIoRing {};
    var kv = GforkKV {};
    var core = gfork_core::GforkCore {};
    let existed = file_exists(path[..]);
    let cfg = kv_ckpt_cfg(val.len * 3 + 524288);
    if !kv_open_direct(kv, core, dev, s, cfg, dir, path[..], !existed) {
        storage_sim::direct_close(dev);
        return false;
    }
    let need_cap = (core.cold_next_off as i64) + val.len * 2 + 524288;
    if need_cap > core.cfg.disk_cap_bytes { core.cfg.disk_cap_bytes = need_cap; }
    let _, ok = kv_put_large(kv, core, dev, s, key, val);
    storage_sim::direct_close(dev);
    return ok;
}

fn kv_ckpt_get_at(dir: const u8[:], name: const u8[:], key: const u8[:], out: u8[>..]&) -> bool, bool {
    out.clear();
    if dir.len == 0 || name.len == 0 || key.len == 0 || key.len > 256 { return false, false; }
    let path = str(dir, "/", name, ".gforkkv");
    if !file_exists(path[..]) { return false, true; }
    var s = sim::Sim {};
    sim::init_seed(s, 1, 10000);
    var dev = storage_sim::DirectIoRing {};
    var kv = GforkKV {};
    var core = gfork_core::GforkCore {};
    if !kv_open_direct(kv, core, dev, s, kv_ckpt_cfg(), dir, path[..], false) {
        storage_sim::direct_close(dev);
        return false, false;
    }
    let found, ok = kv_get_large(kv, core, dev, s, key, out);
    storage_sim::direct_close(dev);
    return found, ok;
}
