// Phase 34A1: Single-Node Verified `GforkCore` Storage Substrate.
//
// Combines:
//   - Double-buffered 4 KiB A/B superblocks + CRC32C + `O_DIRECT` + parent-dir `fsync`
//   - Zero-overhead static dispatch across `storage_sim::SimBlockDev` and `storage_sim::DirectIoRing`
//   - Per-worker lock-free SPSC WAL rings + CRC32C hash-chained group-commit WAL (`#bits` codec)
//   - FASTER/WiscKey 3-Zone Hybrid Log (`sealed struct HybridLogBounds`: Hot -> Warm -> Cold `O_DIRECT`
//     BLAKE3-256 immutable segments — NEVER `mmap` cold DB files!)
//   - Shared flat zero-allocation KV byte arena + short-lived MVCC epoch reclamation
//   - BLAKE3-256 content-addressed online incremental snapshots + continuous WAL archiving + PITR
//   - Unified Reactive WAL Watch (`CommitNotice` + two-tier `>16`-key overflow filter + `sealed struct SubRingState`),
//     transactional named `_cursors/<group>` with `max_lag_lsn`/`max_lag_ms` bounds, and unpinned
//     temporal `snap_as_of(lsn)` (never pins Hot/Warm MVCC epochs)
//   - Extracted `@spec::model` formal specs live in `stdlib/specs/gfork_core_spec.goose`
import std, os, sim, binary, dictionary, storage_sim, blake3, bits, ilp, trace_ir, json, crc32;

namespace gfork_core;

const PAGE_SIZE:        i64 = 4096;
const SB_SLOT_A_OFF:    i64 = 0;
const SB_SLOT_B_OFF:    i64 = 4096;
const WAL_START_OFF:    i64 = 8192;
const DEFAULT_WAL_ZONE: i64 = 131072; // 128 KiB (32 pages)
const DEFAULT_DISK_CAP: i64 = 524288; // 512 KiB default sim/test image
const WORKER_RING_CAP:  i64 = 4096;   // CP-203: 64 -> 4096 power-of-2 per-worker SPSC ring capacity (1M+ msg/s!)

const SB_MAGIC:       u32 = 0x47465342; // "GFSB"
const SB_VERSION:     u32 = 1;
const SB_SEG_BYTES:   i64 = 72;
const SB_MAX_SEGS:    i64 = 48; // 60 + 48*72 = 3516 == SB_CUR_OFF

const WAL_PAGE_MAGIC:      u32 = 0x47465750; // "GFWP"
const WAL_PAGE_HDR:        i64 = 16;
const WAL_REC_MAGIC:       u32 = 0x47465746; // "GFWF"
const WAL_REC_HDR:         i64 = 36;
const MAX_WAL_FRAME_BYTES: i64 = 4194304; // Stage 39A: 4 MiB multi-page WAL batch span ceiling

const COLD_SEG_MAGIC: u32 = 0x47464353; // "GFCS"
const COLD_SEG_HDR:   i64 = 24;

const OP_PUT:            u8 = 1;
const OP_DEL:            u8 = 2;
const OP_CURSOR_ADVANCE: u8 = 3;
const OP_DELTA:          u8 = 4; // Stage 52B: 16-48 B physiological delta WAL (`512x` WA cut, bounded chain `<=16`)
const OP_RANGE_DEL:      u8 = 5; // Stage 52B: `[start_key, end_key)` tombstone range span + O(1) Cold extent drop
const MEM_TBL_EDGES:     u8 = 2; // Stage 52B: Reserved table id for durable `PropGraph` Dual-CSR edges
const MAX_DELTA_CHAIN:   i64 = 16;
const DELTA_KIND_ADD_I64:    u8 = 1; // `[1][delta:i64le]`
const DELTA_KIND_SPLICE:     u8 = 2; // `[2][off:u32le][del_len:u32le][ins_bytes...]`
const DELTA_KIND_JSONB:      u8 = 3; // `[3][jsonb_patch_bytes...]` (folded by `gfork_kv`)
const DELTA_KIND_BITSET_XOR: u8 = 4; // `[4][word_idx:u32le][xor_mask:u64le]`
const STREAM_TABLE_ID:      u8  = 61;         // Reserved internal table id for `gfork_stream` WAL frames.
const TX_TABLE_ID:          u8  = 62;         // Reserved internal table id for 2PC intents/staged ops & DR metadata.
const CURSOR_TABLE_ID:      u8  = 63;         // Reserved internal table id for `_cursors/<group>`.
const SHARED_WAL_MAGIC:     u32 = 0x4C415747; // "GWAL" tag disambiguating WAL deltas from SSE SharedPages
const SHARED_WAL_HDR_BYTES: i64 = 28;         // `[magic:4][base_lsn:u64le][start_pos:u64le][raw_len:u64le]`

const BLOOM_OVERFLOW_THRESHOLD: i64 = 16;
const BLOOM_OVERFLOW_SENTINEL:  u64 = 18446744073709551615;
const U64_MAX:                  u64 = 18446744073709551615;

// ============================================================================
// 1. Sealed Invariants & Core Types
// ============================================================================

// FASTER/WiscKey 3-Zone Hybrid Log monotonic boundary invariant:
//   flushed <= head <= ro <= tail
//   - (ro, tail]  : Hot Mutable RAM
//   - (head, ro]  : Warm Read-Only Immutable RAM
//   - [1, head]   : Cold O_DIRECT BLAKE3-256 segments (durable <= flushed)
sealed struct HybridLogBounds invariant self.flushed <= self.head && self.head <= self.ro && self.ro <= self.tail {
    flushed: u64 = 0,
    head:    u64 = 0,
    ro:      u64 = 0,
    tail:    u64 = 0,
}

fn bounds_advance_tail(b: HybridLogBounds&, new_tail: u64) -> bool {
    if new_tail < b.tail { return false; }
    b = HybridLogBounds { flushed: b.flushed, head: b.head, ro: b.ro, tail: new_tail };
    return true;
}

fn bounds_freeze_warm(b: HybridLogBounds&) {
    b = HybridLogBounds { flushed: b.flushed, head: b.head, ro: b.tail, tail: b.tail };
}

fn bounds_flush_cold(b: HybridLogBounds&, new_head: u64) -> bool {
    if new_head < b.head || new_head > b.ro { return false; }
    b = HybridLogBounds { flushed: new_head, head: new_head, ro: b.ro, tail: b.tail };
    return true;
}

// On recovery, replayed WAL records (`flushed_lsn < lsn <= committed_lsn`) land in Hot RAM
// `(ro, tail]` with `ro = fl`, so subsequent `freeze_warm` + `flush_cold` flush them cleanly.
fn bounds_recover(b: HybridLogBounds&, flushed_lsn: u64, committed_lsn: u64) {
    let fl = if flushed_lsn <= committed_lsn { flushed_lsn } else { committed_lsn };
    b = HybridLogBounds { flushed: fl, head: fl, ro: fl, tail: committed_lsn };
}

// Slow-client-isolated bounded ring indices (32-byte sealed struct; backing slots mutated in place).
sealed struct SubRingState invariant self.cap > 0 && self.cap <= 64 && self.head <= self.tail && (self.tail - self.head) <= self.cap {
    cap:      i64  = 64,
    head:     i64  = 0,
    tail:     i64  = 0,
    evicted:  bool = false,
    last_lsn: u64  = 0,
}

struct SubRing {
    state:      SubRingState = SubRingState {},
    table_mask: u64          = U64_MAX,
    key_filter: u64          = 0,
    notices:    i64[64]      = [-1; 64],
}

fn sub_new(cap: i64 = 64, table_mask: u64 = U64_MAX, key_filter: u64 = 0) -> SubRing {
    let c = if cap < 2 { 2 } else if cap > 64 { 64 } else { cap };
    return SubRing {
        state: SubRingState { cap: c, head: 0, tail: 0, evicted: false, last_lsn: 0 },
        table_mask: table_mask,
        key_filter: key_filter,
        notices: [-1; 64],
    };
}

fn sub_push_notice(s: SubRing&, notice_idx: i64) -> bool {
    let st = s.state;
    if st.evicted { return false; }
    if (st.tail - st.head) >= st.cap {
        s.state = SubRingState { cap: st.cap, head: st.head, tail: st.tail, evicted: true, last_lsn: st.last_lsn };
        return false;
    }
    s.notices[st.tail % st.cap] = notice_idx;
    s.state = SubRingState { cap: st.cap, head: st.head, tail: st.tail + 1, evicted: false, last_lsn: st.last_lsn };
    return true;
}

fn sub_pop_notice(s: SubRing&, out_idx: i64&) -> bool {
    let st = s.state;
    if st.head >= st.tail { return false; }
    out_idx = s.notices[st.head % st.cap];
    s.state = SubRingState { cap: st.cap, head: st.head + 1, tail: st.tail, evicted: st.evicted, last_lsn: st.last_lsn };
    return true;
}

fn sub_set_last_lsn(s: SubRing&, lsn: u64) {
    let st = s.state;
    s.state = SubRingState { cap: st.cap, head: st.head, tail: st.tail, evicted: st.evicted, last_lsn: lsn };
}

fn sub_reset_after_resync(s: SubRing&, synced_lsn: u64) {
    let st = s.state;
    s.state = SubRingState { cap: st.cap, head: 0, tail: 0, evicted: false, last_lsn: synced_lsn };
}

// ============================================================================
// 2. Little-Endian Helpers & `#bits` Zero-Bounds-Check Codecs
// ============================================================================

pure fn key_hash64(table_id: u8, key: const u8[:], seed: u64 = 0) -> u64 {
    // Stage 43D (`CP-121`) + Stage 53B (Seeded HashDoS): 8B-word-mixed `std::hash` + table_id + per-instance seed (pure, CTFE-safe, never 0!).
    let base: u64 = ((table_id as u64) * 0x9E3779B97F4A7C15) ^ 0x517CC1B727220A95 ^ seed;
    var h = hash(key) ^ base;
    h ^= h >> 33;
    h *= 0xFF51AFD7ED558CCD;
    h ^= h >> 33;
    return if h == 0 { 1 } else { h };
}

struct ColdSegDesc {
    seg_id:    u64    = 0,
    min_lsn:   u64    = 0,
    max_lsn:   u64    = 0,
    disk_off:  u64    = 0,
    disk_len:  u32    = 0,
    rec_count: u32    = 0,
    digest:    u8[32] = [0; 32],
}

// In-memory Cold segment metadata for O(1) TTL / `drop_chunks` / `OP_RANGE_DEL` extent pruning
// (keeps `ColdSegDesc` on-disk 72B superblock ABI 100% unchanged!).
struct ColdSegMeta {
    seg_id:        u64  = 0,
    min_ts:        u64  = 0,
    max_ts:        u64  = 0,
    max_expire_ts: u64  = 0,     // 0 = no TTL expiration set
    has_permanent: bool = false, // true iff >=1 record in segment has `expire_ts == 0`
    table_mask:    u64  = 0,     // bitmask of `table_id`s present in this Cold segment
    min_k_off:     i64  = 0,
    min_k_len:     i64  = 0,
    max_k_off:     i64  = 0,
    max_k_len:     i64  = 0,
}

// Durable `OP_RANGE_DEL` tombstone span covering `[start_key, end_key)` at `lsn`.
struct RangeDelSpan {
    table_id: u8  = 0,
    lsn:      u64 = 0,
    s_off:    i64 = 0,
    s_len:    i64 = 0,
    e_off:    i64 = 0,
    e_len:    i64 = 0,
}

// Folds one physiological `OP_DELTA` payload onto `base` into `out` (returns `true` if folded natively).
fn fold_delta_payload(base: const u8[:], delta: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if delta.len < 1 { return false; }
    let kind = delta[0];
    if kind == DELTA_KIND_ADD_I64 && delta.len == 9 {
        let cur: i64 = if base.len >= 8 { binary::u64le(base, 0) as! i64 } else { 0 };
        let inc: i64 = binary::u64le(delta, 1) as! i64;
        out.resize(8, 0);
        binary::put_u64le(out[..], 0, (cur + inc) as! u64);
        return true;
    }
    if kind == DELTA_KIND_SPLICE && delta.len >= 9 {
        let off = binary::u32le(delta, 1) as i64;
        let dlen = binary::u32le(delta, 5) as i64;
        let coff = min(off, base.len);
        let cend = min(coff + dlen, base.len);
        if coff > 0 { out.append(base[0..coff]); }
        if delta.len > 9 { out.append(delta[9..]); }
        if cend < base.len { out.append(base[cend..]); }
        return true;
    }
    if kind == DELTA_KIND_BITSET_XOR && delta.len == 13 {
        let wi = binary::u32le(delta, 1) as i64;
        let xmask = binary::u64le(delta, 5);
        if wi < 0 || wi > 8192 { return false; }
        let need = (wi + 1) * 8;
        out.append(base);
        if out.len < need { out.resize(need, 0); }
        let cur = binary::u64le(out[..], wi * 8);
        binary::put_u64le(out[..], wi * 8, cur ^ xmask);
        return true;
    }
    if kind == DELTA_KIND_JSONB && delta.len >= 2 {
        let mode = delta[1];
        if mode == 0 {
            return json::jsonb_merge_patch(base, delta[2..], out);
        }
        if mode == 1 && delta.len >= 5 {
            let op = delta[2];
            let plen = binary::u16le(delta, 3) as i64;
            if 5 + plen <= delta.len {
                return json::jsonb_apply_patch_op(base, op, delta[5..5 + plen], delta[5 + plen..], out);
            }
        }
        return false;
    }
    // Unknown/external delta kind: pass through delta bytes for upper-layer fold.
    out.append(delta);
    return false;
}

// In-memory 128-bit Bloom + BinaryFuse8 (>=32 keys, 0.39% FPR), Eytzinger directory, & per-4KiB page CRC32C table.
// Keeps `ColdSegDesc` on-disk 72B superblock ABI 100% unchanged while enabling 4KiB partial CRC32C point reads!
struct ColdSegIndex {
    seg_id:       u64                  = 0,
    bloom_lo:     u64                  = 0,
    bloom_hi:     u64                  = 0,
    dir_off:      i64                  = 0,
    dir_len:      i64                  = 0,
    eyt_off:      i64                  = -1, // >= 0 iff 1-based Eytzinger layout (`dir_len + 1` slots) built in `cold_dir_eyt_*`
    fuse:         bits::BinaryFuseDesc = bits::BinaryFuseDesc {}, // BinaryFuse8 (>=32 keys, 0.39% FPR vs 128b Bloom)
    page_crc_off: i64                  = -1, // >= 0 iff per-4KiB page CRC32Cs built in `cold_page_crcs`
    page_cnt:     i64                  = 0,
}

pure fn cold_bloom_bits(kh: u64) -> u64, u64 {
    let h2 = (kh ^ (kh >> 33)) * 0xff51afd7ed558ccd;
    let h3 = (h2 ^ (h2 >> 33)) * 0xc4ceb9fe1a85ec53;
    let b_lo = ((1 as u64) << (kh & 63)) | ((1 as u64) << ((h2 >> 6) & 63));
    let b_hi = ((1 as u64) << (h2 & 63)) | ((1 as u64) << ((h3 >> 6) & 63));
    return b_lo, b_hi;
}

// Binary search returning `[lo, hi)` of entries in `hashes[dir_off..dir_off + dir_len]` matching `kh`.
pure fn cold_dir_find_range(hashes: const u64[:], dir_off: i64, dir_len: i64, kh: u64) -> i64, i64 {
    if dir_len <= 0 { return dir_off, dir_off; }
    var lo = dir_off;
    var hi = dir_off + dir_len;
    while lo < hi {
        let mid = lo + ((hi - lo) >> 1);
        let lt = hashes[mid] < kh;
        lo = select(lt, mid + 1, lo);
        hi = select(lt, hi, mid);
    }
    let start = lo;
    var end = start;
    let lim = dir_off + dir_len;
    while end < lim && hashes[end] == kh { end += 1; }
    return start, end;
}

// Branchless Eytzinger lower_bound (`1.74x-1.94x` vs binary search, `k*16` prefetch) for segments with `dir_len >= 32`.
fn cold_dir_find_range_idx(hashes: const u64[:], eyt_h: const u64[:], eyt_idx: const u32[:],
                           idx: ColdSegIndex, kh: u64) -> i64, i64 {
    if idx.eyt_off >= 0 && idx.dir_len >= 32 {
        let eo = idx.eyt_off;
        let k = eytzinger_lower_bound_u64(eyt_h[eo..eo + idx.dir_len + 1], kh);
        if k == 0 { return idx.dir_off + idx.dir_len, idx.dir_off + idx.dir_len; }
        let start = idx.dir_off + eyt_idx[eo + k];
        var end = start;
        let lim = idx.dir_off + idx.dir_len;
        while end < lim && hashes[end] == kh { end += 1; }
        return start, end;
    }
    return cold_dir_find_range(hashes, idx.dir_off, idx.dir_len, kh);
}

struct SuperblockData {
    valid:          bool   = false,
    gen:            u64    = 0,
    committed_lsn:  u64    = 0,
    flushed_lsn:    u64    = 0,
    wal_tail_off:   u64    = 0,
    last_crc:       u32    = 0,
    cold_seg_count: u32    = 0,
    cold_next_off:  u64    = 0,
    schema_ver:     u32    = 1,
    ind_magic:      u32    = 0,
    ind_off:        u64    = 0,
    ind_len:        u32    = 0,
    ind_digest:     u8[32] = [0; 32],
    wal_zone_bytes: u64    = 0,
    s3_acked_lsn:   u64    = 0,
    mmr_leaf_count:    u64    = 0,
    mmr_root:          u8[32] = [0; 32],
    tamper_evident:    bool   = false,
    has_internal_meta: bool   = false,
}

const SB_CUR_OFF:      i64 = 3516; // 60 + SB_MAX_SEGS(48) * SB_SEG_BYTES(72)
const SB_CUR_END:      i64 = 3988; // 472 bytes for crash-atomic durable cursors
const SB_MMR_OFF:      i64 = 3988; // 40 bytes: `mmr_leaf_count:u64le` + `mmr_root:u8[32]` (SIGKILL MMR recovery!)
const SB_WAL_ZONE_OFF: i64 = 4028; // 8 bytes: pinned `wal_zone_bytes` (u64le; 0 on legacy v1 pages)
const SB_S3_ACK_OFF:   i64 = 4036; // 8 bytes: durable `s3_acked_lsn` floor (u64le)
const SB_IND_OFF:      i64 = 4044; // 48 bytes for indirect BLAKE3 overflow manifest pointer
const SB_IND_MAGIC:    u32 = 0x58444E49; // "INDX"

fn encode_superblock(sb: const SuperblockData&, segs: const ColdSegDesc[:],
                     cursors: const DurableCursor[:], page_out: u8[>..]&) -> bool {
    let nsegs = if segs.len > SB_MAX_SEGS { SB_MAX_SEGS } else { segs.len };
    page_out.clear();
    page_out.resize(PAGE_SIZE, 0);
    binary::put_u32le(page_out[..], 0, SB_MAGIC);
    binary::put_u32le(page_out[..], 4, SB_VERSION);
    binary::put_u64le(page_out[..], 8, sb.gen);
    binary::put_u64le(page_out[..], 16, sb.committed_lsn);
    binary::put_u64le(page_out[..], 24, sb.flushed_lsn);
    binary::put_u64le(page_out[..], 32, sb.wal_tail_off);
    binary::put_u32le(page_out[..], 40, sb.last_crc);
    binary::put_u32le(page_out[..], 44, nsegs as! u32);
    binary::put_u64le(page_out[..], 48, sb.cold_next_off);
    for i in 0..nsegs {
        let base = 60 + i * SB_SEG_BYTES;
        binary::put_u64le(page_out[..], base + 0, segs[i].seg_id);
        binary::put_u64le(page_out[..], base + 8, segs[i].min_lsn);
        binary::put_u64le(page_out[..], base + 16, segs[i].max_lsn);
        binary::put_u64le(page_out[..], base + 24, segs[i].disk_off);
        binary::put_u32le(page_out[..], base + 32, segs[i].disk_len);
        binary::put_u32le(page_out[..], base + 36, segs[i].rec_count);
        for j in 0..32 { page_out[base + 40 + j] = segs[i].digest[j]; }
    }
    // Crash-atomic durable cursor persistence inside the CRC32C-protected superblock page!
    binary::put_u32le(page_out[..], SB_CUR_OFF, cursors.len as! u32);
    var cpos = SB_CUR_OFF + 4;
    for cur in cursors {
        let gl = cur.group_len;
        if gl <= 0 || gl > 64 || cpos + 17 + gl > SB_CUR_END { return false; }
        page_out[cpos] = gl as! u8;
        cpos += 1;
        for b in 0..gl { page_out[cpos + b] = cur.group[b]; }
        cpos += gl;
        binary::put_u64le(page_out[..], cpos, cur.acked_lsn);
        binary::put_u64le(page_out[..], cpos + 8, cur.updated_ms);
        cpos += 16;
    }
    // Stage 52B: Persist `CompactMmr` `(leaf_count | tamper_bit | meta_bit, root)` inside CRC32C-protected A/B superblock!
    let t_bit: u64 = if sb.tamper_evident { 0x8000000000000000 } else { 0 };
    let m_bit: u64 = if sb.has_internal_meta { 0x4000000000000000 } else { 0 };
    let tagged_mmr_cnt = (sb.mmr_leaf_count & 0x3FFFFFFFFFFFFFFF) | t_bit | m_bit;
    binary::put_u64le(page_out[..], SB_MMR_OFF, tagged_mmr_cnt);
    for j in 0..32 { page_out[SB_MMR_OFF + 8 + j] = sb.mmr_root[j]; }
    // Pinned WAL zone geometry + durable S3 replication floor (already inside CRC32C range `SB_CUR_OFF..4096`).
    binary::put_u64le(page_out[..], SB_WAL_ZONE_OFF, sb.wal_zone_bytes);
    binary::put_u64le(page_out[..], SB_S3_ACK_OFF, sb.s3_acked_lsn);
    // Indirect BLAKE3 cold-segment overflow manifest pointer (lifts SB_MAX_SEGS=48 ceiling).
    binary::put_u32le(page_out[..], SB_IND_OFF + 0, sb.ind_magic);
    binary::put_u64le(page_out[..], SB_IND_OFF + 4, sb.ind_off);
    binary::put_u32le(page_out[..], SB_IND_OFF + 12, sb.ind_len);
    for j in 0..32 { page_out[SB_IND_OFF + 16 + j] = sb.ind_digest[j]; }
    binary::put_u32le(page_out[..], 4092, sb.schema_ver);
    var crc = storage_sim::crc32c_chain(page_out[0..56], 0);
    if nsegs > 0 {
        crc = storage_sim::crc32c_chain(page_out[60..60 + nsegs * SB_SEG_BYTES], crc);
    }
    crc = storage_sim::crc32c_chain(page_out[SB_CUR_OFF..4096], crc);
    binary::put_u32le(page_out[..], 56, crc);
    return true;
}

// Encodes overflow cold-segment descriptors `[SB_MAX_SEGS..]` into a 4 KiB-aligned page + BLAKE3 digest.
fn encode_indirect_manifest(extra_segs: const ColdSegDesc[:], out_buf: u8[>..]&, digest_out: u8[32]&) {
    out_buf.clear();
    let raw_len = 8 + extra_segs.len * SB_SEG_BYTES;
    let aligned_len = ((raw_len + PAGE_SIZE - 1) / PAGE_SIZE) * PAGE_SIZE;
    out_buf.resize(aligned_len, 0);
    binary::put_u32le(out_buf[..], 0, SB_IND_MAGIC);
    binary::put_u32le(out_buf[..], 4, extra_segs.len as! u32);
    for i in 0..extra_segs.len {
        let base = 8 + i * SB_SEG_BYTES;
        binary::put_u64le(out_buf[..], base + 0, extra_segs[i].seg_id);
        binary::put_u64le(out_buf[..], base + 8, extra_segs[i].min_lsn);
        binary::put_u64le(out_buf[..], base + 16, extra_segs[i].max_lsn);
        binary::put_u64le(out_buf[..], base + 24, extra_segs[i].disk_off);
        binary::put_u32le(out_buf[..], base + 32, extra_segs[i].disk_len);
        binary::put_u32le(out_buf[..], base + 36, extra_segs[i].rec_count);
        binary::copy_bytes(out_buf[base + 40..base + 72], extra_segs[i].digest[..]);
    }
    digest_out = blake3::hash(out_buf[..]);
}

fn decode_indirect_manifest(buf: const u8[:], expected_digest: const u8[32]&, segs_out: ColdSegDesc[>..]&) -> bool {
    segs_out.clear();
    if buf.len < PAGE_SIZE { return false; }
    let actual = blake3::hash(buf);
    if !blake3::digest_eq(actual, expected_digest) { return false; }
    let cur = binary::open_single_read(buf);
    let hdr_sp, hok, cur1 = binary::open_single_read_span<8>(buf, cur);
    if !hok { let _ = binary::close_single_read(cur1); return false; }
    let magic = binary::span_u32le(hdr_sp, 0);
    let cnt = binary::span_u32le(hdr_sp, 4) as i64;
    if magic != SB_IND_MAGIC || cnt < 0 || 8 + cnt * SB_SEG_BYTES > buf.len {
        let _ = binary::close_single_read(cur1);
        return false;
    }
    var c_loop: linear binary::SingleReadCursor = cur1;
    for _ in 0..cnt {
        let seg_sp, sok, c_next = binary::open_single_read_span<72>(buf, c_loop);
        c_loop = c_next;
        if !sok {
            let _ = binary::close_single_read(c_loop);
            segs_out.clear();
            return false;
        }
        var d = ColdSegDesc {
            seg_id:    binary::span_u64le(seg_sp, 0),
            min_lsn:   binary::span_u64le(seg_sp, 8),
            max_lsn:   binary::span_u64le(seg_sp, 16),
            disk_off:  binary::span_u64le(seg_sp, 24),
            disk_len:  binary::span_u32le(seg_sp, 32),
            rec_count: binary::span_u32le(seg_sp, 36),
        };
        binary::copy_bytes(d.digest[..], binary::span_bytes(seg_sp, 40, 32));
        segs_out.push(d);
    }
    let _ = binary::close_single_read(c_loop);
    return true;
}

// Decodes & verifies a 4 KiB superblock page using Stage 32D `#bits` (single bounds check).
fn decode_superblock(page: const u8[:], segs_out: ColdSegDesc[>..]&,
                     cursors_out: DurableCursor[>..]&) -> SuperblockData {
    segs_out.clear();
    cursors_out.clear();
    if page.len < PAGE_SIZE { return SuperblockData { .. }; }
    var parsed = match page[0..60] {
        #bits(magic: u32le, ver: u32le, gen: u64le, clsn: u64le, flsn: u64le,
              wtail: u64le, lcrc: u32le, nsegs: u32le, cnext: u64le, stored_crc: u32le) => {
            if magic != SB_MAGIC || ver != SB_VERSION || nsegs > SB_MAX_SEGS || flsn > clsn {
                SuperblockData { .. }
            } else {
                var calc = storage_sim::crc32c_chain(page[0..56], 0);
                let ns: i64 = nsegs;
                if ns > 0 {
                    calc = storage_sim::crc32c_chain(page[60..60 + ns * SB_SEG_BYTES], calc);
                }
                calc = storage_sim::crc32c_chain(page[SB_CUR_OFF..4096], calc);
                let sver = match page[4092..4096] {
                    #bits(sv: u32le) => sv,
                    _ => 1 as u32,
                };
                if calc != stored_crc {
                    SuperblockData { .. }
                } else {
                    SuperblockData {
                        valid: true,
                        gen: gen,
                        committed_lsn: clsn,
                        flushed_lsn: flsn,
                        wal_tail_off: wtail,
                        last_crc: lcrc,
                        cold_seg_count: nsegs,
                        cold_next_off: cnext,
                        schema_ver: if sver == 0 { 1 } else { sver },
                    }
                }
            }
        },
        _ => SuperblockData { .. },
    };
    if !parsed.valid { return parsed; }
    let raw_mmr_cnt = binary::u64le(page, SB_MMR_OFF);
    parsed.tamper_evident = (raw_mmr_cnt & 0x8000000000000000) != 0;
    parsed.has_internal_meta = (raw_mmr_cnt & 0x4000000000000000) != 0;
    parsed.mmr_leaf_count = raw_mmr_cnt & 0x3FFFFFFFFFFFFFFF;
    binary::copy_bytes(parsed.mmr_root[..], page[SB_MMR_OFF + 8..SB_MMR_OFF + 40]);
    parsed.wal_zone_bytes = binary::u64le(page, SB_WAL_ZONE_OFF);
    parsed.s3_acked_lsn = binary::u64le(page, SB_S3_ACK_OFF);
    parsed.ind_magic = binary::u32le(page, SB_IND_OFF + 0);
    parsed.ind_off = binary::u64le(page, SB_IND_OFF + 4);
    parsed.ind_len = binary::u32le(page, SB_IND_OFF + 12);
    binary::copy_bytes(parsed.ind_digest[..], page[SB_IND_OFF + 16..SB_IND_OFF + 48]);
    for i in 0..(parsed.cold_seg_count as i64) {
        let base = 60 + i * SB_SEG_BYTES;
        var d = match page[base..base + 40] {
            #bits(sid: u64le, minl: u64le, maxl: u64le, doff: u64le, dlen: u32le, rcnt: u32le) =>
                ColdSegDesc { seg_id: sid, min_lsn: minl, max_lsn: maxl, disk_off: doff, disk_len: dlen, rec_count: rcnt, .. },
            _ => ColdSegDesc { .. },
        };
        binary::copy_bytes(d.digest[..], page[base + 40..base + 72]);
        segs_out.push(d);
    }
    let ncurs = (load_le32(page, SB_CUR_OFF) as! u32) as i64;
    var cpos = SB_CUR_OFF + 4;
    for _ in 0..ncurs {
        if cpos + 1 > SB_CUR_END { return SuperblockData { .. }; }
        let gl = page[cpos] as i64;
        cpos += 1;
        if gl <= 0 || gl > 64 || cpos + gl + 16 > SB_CUR_END { return SuperblockData { .. }; }
        var dc = DurableCursor { group_len: gl, .. };
        for b in 0..gl { dc.group[b] = page[cpos + b]; }
        cpos += gl;
        dc.acked_lsn = load_le64(page, cpos);
        dc.updated_ms = load_le64(page, cpos + 8);
        cpos += 16;
        cursors_out.push(dc);
    }
    return parsed;
}

struct DecodedWalFrame {
    ok:        bool = false,
    op:        u8   = 0,
    table_id:  u8   = 0,
    key_len:   i64  = 0,
    val_len:   i64  = 0,
    lsn:       u64  = 0,
    ts:        u64  = 0,
    prev_crc:  u32  = 0,
    frame_crc: u32  = 0,
    total_len: i64  = 0,
}

fn encode_wal_frame(op: u8, table_id: u8, key: const u8[:], val: const u8[:],
                    lsn: u64, ts: u64, prev_crc: u32, out: u8[>..]&) -> u32 {
    let start = out.len;
    out.resize(start + WAL_REC_HDR, 0);
    binary::put_u32le(out[..], start + 0, WAL_REC_MAGIC);
    out[start + 4] = op;
    out[start + 5] = table_id;
    binary::put_u16le(out[..], start + 6, key.len as! u16);
    binary::put_u32le(out[..], start + 8, val.len as! u32);
    binary::put_u64le(out[..], start + 12, lsn);
    binary::put_u64le(out[..], start + 20, ts);
    binary::put_u32le(out[..], start + 28, prev_crc);
    out.append(key);
    out.append(val);
    var crc = storage_sim::crc32c_chain(out[start..start + 32], prev_crc);
    crc = storage_sim::crc32c_chain(key, crc);
    crc = storage_sim::crc32c_chain(val, crc);
    binary::put_u32le(out[..], start + 32, crc);
    return crc;
}

// Parses & validates a CRC32C hash-chained WAL frame using Stage 32D `#bits`.
fn decode_wal_frame(buf: const u8[:], expected_prev_crc: u32) -> DecodedWalFrame {
    if buf.len < WAL_REC_HDR { return DecodedWalFrame { .. }; }
    return match buf[0..WAL_REC_HDR] {
        #bits(magic: u32le, op: u8, tid: u8, klen: u16le, vlen: u32le,
              lsn: u64le, ts: u64le, pcrc: u32le, fcrc: u32le) => {
            let kl: i64 = klen;
            let vl: i64 = vlen;
            let tot = WAL_REC_HDR + kl + vl;
            if magic != WAL_REC_MAGIC || pcrc != expected_prev_crc || tot > buf.len {
                DecodedWalFrame { .. }
            } else {
                var calc = storage_sim::crc32c_chain(buf[0..32], pcrc);
                calc = storage_sim::crc32c_chain(buf[WAL_REC_HDR..WAL_REC_HDR + kl], calc);
                calc = storage_sim::crc32c_chain(buf[WAL_REC_HDR + kl..tot], calc);
                if calc != fcrc {
                    DecodedWalFrame { .. }
                } else {
                    DecodedWalFrame {
                        ok: true,
                        op: op,
                        table_id: tid,
                        key_len: kl,
                        val_len: vl,
                        lsn: lsn,
                        ts: ts,
                        prev_crc: pcrc,
                        frame_crc: fcrc,
                        total_len: tot,
                    }
                }
            }
        },
        _ => DecodedWalFrame { .. },
    };
}

// Stage 43B: Zero-CRC Pass-2 WAL frame header decoder (call ONLY on bytes already CRC32C-verified in Pass 1!).
pure fn decode_wal_frame_hdr(buf: const u8[:]) -> DecodedWalFrame {
    if buf.len < WAL_REC_HDR { return DecodedWalFrame { .. }; }
    return match buf[0..WAL_REC_HDR] {
        #bits(magic: u32le, op: u8, tid: u8, klen: u16le, vlen: u32le,
              lsn: u64le, ts: u64le, pcrc: u32le, fcrc: u32le) => {
            let kl: i64 = klen;
            let vl: i64 = vlen;
            let tot = WAL_REC_HDR + kl + vl;
            if magic != WAL_REC_MAGIC || tot > buf.len {
                DecodedWalFrame { .. }
            } else {
                DecodedWalFrame {
                    ok: true,
                    op: op,
                    table_id: tid,
                    key_len: kl,
                    val_len: vl,
                    lsn: lsn,
                    ts: ts,
                    prev_crc: pcrc,
                    frame_crc: fcrc,
                    total_len: tot,
                }
            }
        },
        _ => DecodedWalFrame { .. },
    };
}

// ============================================================================
// 3. Flat-Arena Data Structures & Static BlockIo Dispatch
// ============================================================================

struct CoreConfig {
    wal_zone_bytes:          i64 = DEFAULT_WAL_ZONE,
    disk_cap_bytes:          i64 = DEFAULT_DISK_CAP,
    max_unflushed_wal_bytes: i64 = 0, // 0 = safe 75% default of wal_zone_bytes; -1 = unlimited; >0 = explicit cap
    max_wal_archive_bytes:   i64  = 0, // Stage 39A: 0 = unlimited; >0 = bounded frame-aligned wal_archive truncation
    tamper_evident:          bool = false,
    n_workers:               i64 = 4,
    max_lag_lsn:             u64 = 256,
    max_lag_ms:              u64  = 30000,
    schema_ver:              u32  = 1,
    wal_ab_zones:            bool = false, // CP-203: double-buffered A/B WAL zone for async Cold flush (<10 ms p99!)
}

struct ByteSpan {
    off: i64 = 0,
    len: i64 = 0,
}

// POD KV entry indexing into a flat byte arena (zero per-entry heap allocations!).
struct KvRec {
    table_id:    u8   = 0,
    deleted:     bool = false,
    is_delta:        bool = false, // Stage 52B: true iff `v_off..v_len` holds an unfolded `OP_DELTA` chain over Cold base
    delta_chain:     u8   = 0,     // Delta chain length (saturates at 255; never drops deltas!)
    lsn:             u64  = 0,
    first_delta_lsn: u64  = 0,     // Earliest LSN covered by a chained `hot_nodes` delta (prevents double-apply!)
    prev_lsn:        u64  = 0,     // Stage 52B: per-key version chain link for `History(k, limit)`
    ts:          u64  = 0,
    expire_ts:   u64  = 0,     // Stage 52B: optional per-key TTL deadline (0 = never expires)
    epoch:       u64  = 0,
    k_off:       i64  = 0,
    k_len:       i64  = 0,
    v_off:       i64  = 0,
    v_len:       i64  = 0,
    next:        i64  = -1,
    active:      bool = true,
}

// Shared flat-arena intrusive hash index helper (reused by both `GforkCore` and `TempSnap`).
// Searches exact `(table_id, key)` match; when `include_inactive` is true, also finds evicted
// slots so subsequent writes reuse the slot in place with zero zombie chain growth.
fn arena_index_find(buckets: const dictionary<u64, i64>&, nodes: const KvRec[:], arena: const u8[:],
                    table_id: u8, key: const u8[:], include_inactive: bool, seed: u64 = 0) -> i64 {
    let kh = key_hash64(table_id, key, seed);
    let head_opt = ::get(buckets, kh);
    if head_opt == null { return -1; }
    var idx = head_opt;
    while idx >= 0 {
        let r = nodes[idx];
        if (include_inactive || r.active) && r.table_id == table_id && arena[r.k_off..r.k_off + r.k_len] == key {
            return idx;
        }
        idx = r.next;
    }
    return -1;
}

// Inserts or updates `(table_id, key)` in place using ONE single hash probe (`with_entry`),
// returning `(rec, was_active)` so `apply_entry_mem` needs zero redundant pre-put lookups (`CP-121`)!
fn arena_index_put_status(buckets: dictionary<u64, i64>&, nodes: KvRec[>..]&, arena: u8[>..]&,
                          table_id: u8, deleted: bool, lsn: u64, ts: u64, epoch: u64,
                          key: const u8[:], val: const u8[:], monotonic: bool, seed: u64 = 0) -> KvRec, bool {
    let kh = key_hash64(table_id, key, seed);
    var out_rec = KvRec {};
    var was_active = false;
    buckets.with_entry(kh, -1) { head, _ =>
        var existing: i64 = -1;
        var idx = head;
        while idx >= 0 {
            let r = nodes[idx];
            if r.table_id == table_id && arena[r.k_off..r.k_off + r.k_len] == key {
                existing = idx;
                break;
            }
            idx = r.next;
        }
        was_active = existing >= 0 && nodes[existing].active;
        if monotonic && was_active && lsn < nodes[existing].lsn {
            out_rec = nodes[existing];
        } else {
            let ko = arena.len;
            arena.append(key);
            let vo = arena.len;
            arena.append(val);
            let prev_l: u64 = if existing >= 0 { nodes[existing].lsn } else { 0 };
            var rec = KvRec {
                table_id: table_id,
                deleted: deleted,
                lsn: lsn,
                prev_lsn: prev_l,
                ts: ts,
                epoch: epoch,
                k_off: ko,
                k_len: key.len,
                v_off: vo,
                v_len: val.len,
                next: -1,
                active: true,
            };
            if existing >= 0 {
                rec.next = nodes[existing].next;
                nodes[existing] = rec;
            } else {
                rec.next = head;
                let ni = nodes.len;
                nodes.push(rec);
                head = ni;
            }
            out_rec = rec;
        }
    };
    return out_rec, was_active;
}

fn arena_index_put(buckets: dictionary<u64, i64>&, nodes: KvRec[>..]&, arena: u8[>..]&,
                   table_id: u8, deleted: bool, lsn: u64, ts: u64, epoch: u64,
                   key: const u8[:], val: const u8[:], monotonic: bool, seed: u64 = 0) -> KvRec {
    let rec, _ = arena_index_put_status(buckets, nodes, arena, table_id, deleted, lsn, ts, epoch, key, val, monotonic, seed);
    return rec;
}

struct WalReq {
    op:        u8  = OP_PUT,
    table_id:  u8  = 0,
    worker_id: i64 = 0,
    ts:        u64 = 0,
    k_off:     i64 = 0,
    k_len:     i64 = 0,
    v_off:     i64 = 0,
    v_len:     i64 = 0,
}

struct KeyRef {
    table_id: u8  = 0,
    key_hash: u64 = 0,
}

struct CommitNotice {
    lsn:          u64 = 0,
    table_mask:   u64 = 0,
    key_bloom_64: u64 = 0,
    overflow_off: i64 = 0,
    overflow_len: i64 = 0,
}

enum WatchStatus {
    Ok,
    Empty,
    NeedResync,
}

struct DurableCursor {
    acked_lsn:  u64    = 0,
    updated_ms: u64    = 0,
    unhealthy:  bool   = false,
    group_len:  i64    = 0,
    group:      u8[64] = [0; 64],
}

pure fn cursor_name(cur: const DurableCursor&) -> const u8[:] {
    return cur.group[..cur.group_len];
}

struct ChunkKey {
    digest: u8[32],
}

struct ContentObjEntry {
    alive:     bool = false,
    k_off:     i64  = 0,
    k_len:     i64  = 0,
    v_off:     i64  = 0,
    v_len:     i64  = 0,
    ver:       u64  = 0,
    mtime_sec: i64  = 0,
}

root struct ContentStore {
    chunks:   dictionary<ChunkKey, ByteSpan> = dictionary<ChunkKey, ByteSpan> {},
    data:     u8[>..]                        = [],
    objs:     ContentObjEntry[>..]           = [],
    next_ver: u64                            = 1,
    now_sec:  i64                            = 0,
}

// Shared `<C>` ObjectStore ADL implementation for in-memory `ContentStore` (0 external deps!).
fn cs_find_obj(st: const ContentStore&, key: const u8[:]) -> i64 {
    for i in 0..st.objs.len {
        let e = st.objs[i];
        if e.alive && e.k_len == key.len && st.data[e.k_off..e.k_off + e.k_len] == key {
            return i;
        }
    }
    return -1;
}

fn cs_fmt_etag(ver: u64, out: u8[>..]&) {
    out.clear();
    out.append("\"cs-");
    format(out, ver);
    out.push('"');
}

fn cs_hex_nib(b: u8) -> i64 { ascii::hex_value(b) }

fn cs_parse_chunk_key(key: const u8[:], dig_out: u8[32]&) -> bool {
    if key.len != 71 || key[..7] != "chunks/" { return false; }
    for i in 0..32 {
        let hi = cs_hex_nib(key[7 + i * 2]);
        let lo = cs_hex_nib(key[7 + i * 2 + 1]);
        if hi < 0 || lo < 0 { return false; }
        dig_out[i] = ((hi << 4) | lo) as! u8;
    }
    return true;
}

fn cs_put_raw(st: ContentStore&, idx: i64, key: const u8[:], data: const u8[:]) -> u64 {
    let ver = st.next_ver;
    st.next_ver += 1;
    let voff = st.data.len;
    st.data.append(data);
    if idx >= 0 {
        st.objs[idx].alive = true;
        st.objs[idx].v_off = voff;
        st.objs[idx].v_len = data.len;
        st.objs[idx].ver = ver;
        st.objs[idx].mtime_sec = st.now_sec;
    } else {
        let koff = st.data.len;
        st.data.append(key);
        st.objs.push(ContentObjEntry {
            alive: true, k_off: koff, k_len: key.len, v_off: voff, v_len: data.len, ver: ver, mtime_sec: st.now_sec,
        });
    }
    // Keep `st.chunks` mirror in sync for `"chunks/<64hex>"` keys (zero split-brain with `store.chunks.count`).
    var dig: u8[32] = [0; 32];
    if cs_parse_chunk_key(key, dig) {
        let _ = st.chunks.insert(ChunkKey { digest: dig }, ByteSpan { off: voff, len: data.len });
    }
    return ver;
}

fn ::obj_has(st: gfork_core::ContentStore&, key: const u8[:]) -> bool {
    return gfork_core::cs_find_obj(st, key) >= 0;
}

fn ::obj_put(st: gfork_core::ContentStore&, key: const u8[:], data: const u8[:], etag_out: u8[>..]&) -> bool {
    let idx = gfork_core::cs_find_obj(st, key);
    let ver = gfork_core::cs_put_raw(st, idx, key, data);
    gfork_core::cs_fmt_etag(ver, etag_out);
    return true;
}

fn ::obj_put_if_absent(st: gfork_core::ContentStore&, key: const u8[:], data: const u8[:], etag_out: u8[>..]&) -> i64 {
    etag_out.clear();
    if gfork_core::cs_find_obj(st, key) >= 0 { return storage_sim::OBJ_412; }
    let ver = gfork_core::cs_put_raw(st, -1, key, data);
    gfork_core::cs_fmt_etag(ver, etag_out);
    return storage_sim::OBJ_OK;
}

fn ::obj_put_cas(st: gfork_core::ContentStore&, key: const u8[:], expected_etag: const u8[:],
                 data: const u8[:], etag_out: u8[>..]&) -> i64 {
    etag_out.clear();
    let idx = gfork_core::cs_find_obj(st, key);
    if idx < 0 { return storage_sim::OBJ_412; }
    var cur_et: u8[>..] = [];
    gfork_core::cs_fmt_etag(st.objs[idx].ver, cur_et);
    if cur_et[..] != expected_etag { return storage_sim::OBJ_412; }
    let ver = gfork_core::cs_put_raw(st, idx, key, data);
    gfork_core::cs_fmt_etag(ver, etag_out);
    return storage_sim::OBJ_OK;
}

fn ::obj_get_status(st: gfork_core::ContentStore&, key: const u8[:], out: u8[>..]&, etag_out: u8[>..]&) -> i64 {
    out.clear();
    etag_out.clear();
    let idx = gfork_core::cs_find_obj(st, key);
    if idx < 0 { return storage_sim::OBJ_404; }
    let e = st.objs[idx];
    out.append(st.data[e.v_off..e.v_off + e.v_len]);
    gfork_core::cs_fmt_etag(e.ver, etag_out);
    return storage_sim::OBJ_OK;
}

fn ::obj_get(st: gfork_core::ContentStore&, key: const u8[:], out: u8[>..]&, etag_out: u8[>..]&) -> bool {
    return ::obj_get_status(st, key, out, etag_out) == storage_sim::OBJ_OK;
}

fn ::obj_get(st: gfork_core::ContentStore&, key: const u8[:], out: u8[>..]&) -> bool {
    var etag_ig: u8[>..] = [];
    return ::obj_get(st, key, out, etag_ig);
}

fn ::obj_get_range(st: gfork_core::ContentStore&, key: const u8[:], off: i64, len: i64, out: u8[>..]&) -> bool {
    out.clear();
    if off < 0 || len <= 0 { return false; }
    let idx = gfork_core::cs_find_obj(st, key);
    if idx < 0 { return false; }
    let e = st.objs[idx];
    if off >= e.v_len { return false; }
    var avail = e.v_len - off;
    if avail > len { avail = len; }
    out.append(st.data[e.v_off + off..e.v_off + off + avail]);
    return true;
}

fn ::obj_size(st: gfork_core::ContentStore&, key: const u8[:]) -> i64 {
    let idx = gfork_core::cs_find_obj(st, key);
    if idx < 0 { return -1; }
    return st.objs[idx].v_len;
}

fn ::obj_get_suffix(st: gfork_core::ContentStore&, key: const u8[:], suffix_len: i64,
                    out: u8[>..]&, total_size_out: i64&) -> bool {
    out.clear();
    total_size_out = 0;
    if suffix_len <= 0 { return false; }
    let idx = gfork_core::cs_find_obj(st, key);
    if idx < 0 { return false; }
    let e = st.objs[idx];
    total_size_out = e.v_len;
    let avail = min(suffix_len, e.v_len);
    let start = e.v_len - avail;
    out.append(st.data[e.v_off + start..e.v_off + e.v_len]);
    return true;
}

fn ::obj_del(st: gfork_core::ContentStore&, key: const u8[:]) -> bool {
    let idx = gfork_core::cs_find_obj(st, key);
    if idx < 0 { return true; } // Idempotent S3 DELETE semantics
    st.objs[idx].alive = false;
    var dig: u8[32] = [0; 32];
    if gfork_core::cs_parse_chunk_key(key, dig) {
        let _ = st.chunks.remove(gfork_core::ChunkKey { digest: dig });
    }
    return true;
}

fn ::obj_list(st: gfork_core::ContentStore&, prefix: const u8[:], keys_out: u8[][>..]&) -> bool {
    keys_out.clear();
    for e in st.objs {
        if !e.alive { continue; }
        let k = st.data[e.k_off..e.k_off + e.k_len];
        if k.len >= prefix.len && k[..prefix.len] == prefix {
            keys_out.push(str(k));
        }
    }
    return true;
}

fn ::obj_mtime(st: gfork_core::ContentStore&, key: const u8[:]) -> i64 {
    let idx = gfork_core::cs_find_obj(st, key);
    if idx < 0 { return -1; }
    return st.objs[idx].mtime_sec;
}

root struct SnapshotManifest {
    base_lsn:      u64                = 0,
    manifest_hash: u8[32]             = [0; 32],
    segs:          ColdSegDesc[>..]   = [],
    cursors:       DurableCursor[>..] = [],
}

// Unpinned historical point-in-time snapshot (`snap_as_of` & `restore_until`).
root struct TempSnap {
    as_of_lsn: u64                  = 0,
    valid:     bool                 = false,
    hash_seed: u64                  = 0,
    arena:     u8[>..]              = [],
    recs:      KvRec[>..]           = [],
    buckets:   dictionary<u64, i64> = dictionary<u64, i64> {},
    cursors:   DurableCursor[>..]   = [],
}

struct EpochManager {
    current_epoch:    u64      = 1,
    active_readers:   i64      = 0,
    min_pinned_epoch: u64      = 0,
    reclaimed_count:  i64      = 0,
    pinned_epochs:    u64[>..] = [],
}

fn pin_epoch(em: EpochManager&) -> u64 {
    let ep = em.current_epoch;
    em.pinned_epochs.push(ep);
    em.active_readers += 1;
    if em.min_pinned_epoch == 0 || ep < em.min_pinned_epoch {
        em.min_pinned_epoch = ep;
    }
    return ep;
}

fn unpin_epoch(em: EpochManager&, ep: u64) {
    for i in 0..em.pinned_epochs.len {
        if em.pinned_epochs[i] == ep {
            let last = em.pinned_epochs.len - 1;
            em.pinned_epochs[i] = em.pinned_epochs[last];
            em.pinned_epochs.pop();
            break;
        }
    }
    em.active_readers = em.pinned_epochs.len;
    var m: u64 = 0;
    for p in em.pinned_epochs {
        if m == 0 || p < m { m = p; }
    }
    em.min_pinned_epoch = m;
}

root struct GforkCore {
    cfg:              CoreConfig                 = CoreConfig { .. },
    dir_path:         u8[>..]                    = [],
    dir_synced:       bool                       = false,

    // Hybrid Log bounds & WAL durability metadata (rotatable page-aligned WAL zone).
    bounds:           HybridLogBounds            = HybridLogBounds {},
    sb_gen:           u64                        = 0,
    wal_tail_off:     u64                        = 0,
    wal_page_seq:     u64                        = 1,
    last_crc:         u32                        = 0,
    cold_next_off:    u64                        = 0,
    next_seg_id:      u64                        = 1,
    min_retained_lsn: u64                        = 1,

    // Per-worker lock-free SPSC WAL ingestion rings (#align(128) CachePadded heads/tails + isolated per-worker arenas!).
    n_workers:        i64                        = 4,
    w_heads:          CachePadded<i64>[>..]      = [],
    w_tails:          CachePadded<i64>[>..]      = [],
    w_slots:          WalReq[>..]                = [],
    w_arena:          u8[>..]                    = [],
    w_arena_len:      CachePadded<i64>[>..]      = [],
    w_arena_stride:   i64                        = 16384,

    // Hot Mutable RAM & Warm Read-Only Immutable RAM backed by flat byte arena.
    kv_arena:         u8[>..]                    = [],
    arena_gen:        u64                        = 0,
    hash_seed:        u64                        = 0, // Stage 53B: per-instance HashDoS seed (deterministic in `open_sim`)
    hot_buckets:      dictionary<u64, i64>       = dictionary<u64, i64> {},
    hot_nodes:        KvRec[>..]                 = [],
    hot_active_count: i64                        = 0,
    hot_log:          KvRec[>..]                 = [],
    warm_log:         KvRec[>..]                 = [],
    deferred_evict:   KvRec[>..]                 = [],
    cold_segs:        ColdSegDesc[>..]           = [],
    cold_idx:         ColdSegIndex[>..]          = [],
    cold_meta:        ColdSegMeta[>..]           = [],
    cold_meta_arena:  u8[>..]                    = [],
    cold_dir_hash:    u64[>..]                   = [],
    cold_dir_off:     u32[>..]                   = [],
    cold_dir_eyt_h:   u64[>..]                   = [],
    cold_dir_eyt_idx: u32[>..]                   = [],
    cold_fuse_fp:     u8[>..]                    = [],
    cold_page_crcs:   u32[>..]                   = [],
    cold_page_cache:  ilp::ScanBlindCache4Way    = ilp::ScanBlindCache4Way {},
    cold_page_slab:   u8[>..]                    = [],
    cold_bloom_skips: i64                        = 0,
    cold_disk_reads:  i64                        = 0,
    cold_page_reads:  i64                        = 0,
    cold_page_hits:   i64                        = 0,
    range_dels:       RangeDelSpan[>..]          = [],
    range_del_arena:  u8[>..]                    = [],
    // Stage 52B (`C1`, `1,736 B` fixed RAM): Cone-0 `CompactMmr` persisted in A/B Superblock!
    tamper_evident:    bool                       = false,
    has_internal_meta: bool                       = false,
    mmr:               blake3::CompactMmr         = blake3::CompactMmr {},
    oob_high_water:   u64                        = 0, // protects committed OOB extents from Cold GC rewind!
    epochs:           EpochManager               = EpochManager { .. },

    // Continuous WAL archive for PITR `restore_until` & unpinned `snap_as_of`.
    // Resets on `rotate_wal` with `wal_archive_base_lsn = bounds.flushed` (Cold segments cover <= base).
    wal_archive:          u8[>..]                = [],
    wal_archive_base_lsn: u64                    = 0,
    wal_archive_base_crc: u32                    = 0,
    // Monotonic SharedPage WAL stream cursor (reset ONLY on `rotate_wal`, never on `truncate_wal_archive`).
    wal_stream_base_lsn:  u64                    = 0,
    wal_stream_pos:       i64                    = 0,

    // Reactive WAL watch notices + two-tier overflow exact-key ring + durable named cursors
    // (notices/overflow are pruned on `rotate_wal`, advancing `min_retained_lsn`).
    notices:          CommitNotice[>..]          = [],
    notice_overflow:  KeyRef[>..]                = [],
    cursors:          DurableCursor[>..]         = [],
    // Cached indirect manifest pointer keyed by epoch + content fingerprint (immune to same-count compaction!).
    cold_segs_epoch:         u64        = 0,
    ind_seg_count:           i64        = 0,
    ind_epoch:               u64        = 0,
    ind_sig:                 u64        = 0,
    ind_off:                 u64        = 0,
    ind_len:                 u32        = 0,
    ind_digest:              u8[32]     = [0; 32],
    // S3 replication durability floor & post-commit SharedPage + io_ring::wake push hooks (0% tax when empty).
    s3_acked_lsn:            u64        = 0,
    require_s3_ack_for_rotate: bool     = false,
    wal_sub_tids:            i64[>..]   = [],
    wake_rings:              i64[>..]   = [],
    last_pub_frames:         u8[>..]    = [],
    last_pub_base_lsn:       u64        = 0,
    last_pub_start_pos:      i64        = 0,
    shared_pages_published:  i64        = 0,
    shared_mput_drops:       i64        = 0,
    now_ms:                  u64        = 0,
    // CP-203 + Stage 52B: Reusable zero-alloc WAL staging buffer (`wal_frames_buf` double-copy deleted!), A/B zone & GC counters.
    wal_stage_buf:           u8[>..]    = [],
    wal_zone_idx:            u8         = 0,
    wal_torn_tail_truncated: i64        = 0,
    cold_gc_reclaimed_segs:  i64        = 0,
    cold_gc_reclaimed_bytes: i64        = 0,
}

// Fast zero-alloc content fingerprint for overflow cold segments `[SB_MAX_SEGS..]`.
pure fn cold_overflow_sig(extra_segs: const ColdSegDesc[:]) -> u64 {
    var h: u64 = 14695981039346656037 ^ (extra_segs.len as u64);
    for d in extra_segs {
        h = (h ^ d.seg_id) * 1099511628211;
        h = (h ^ d.min_lsn) * 1099511628211;
        h = (h ^ d.max_lsn) * 1099511628211;
        h = (h ^ d.disk_off) * 1099511628211;
        h = (h ^ d.disk_len) * 1099511628211;
        h = (h ^ d.rec_count) * 1099511628211;
        for b in d.digest { h = (h ^ b) * 1099511628211; }
    }
    return if h == 0 { 1 } else { h };
}

fn set_s3_acked_lsn(c: GforkCore&, lsn: u64) {
    if lsn > c.s3_acked_lsn { c.s3_acked_lsn = lsn; }
}

pure fn s3_lag_permille(c: const GforkCore&, max_lag_lsn: u64 = 256) -> i64 {
    if c.bounds.tail <= c.s3_acked_lsn { return 0; }
    if max_lag_lsn == 0 { return 1000; }
    let lag = c.bounds.tail - c.s3_acked_lsn;
    if lag >= max_lag_lsn { return 1000; }
    if lag <= 9000000000000000 { return ((lag * 1000) / max_lag_lsn) as i64; }
    return (((lag / 1000) * 1000) / max(1, max_lag_lsn / 1000)) as i64;
}

fn register_wal_subscriber(c: GforkCore&, tid: i64, ring_h: i64 = -1) {
    if tid >= -1 {
        var found = false;
        for x in c.wal_sub_tids { if x == tid { found = true; break; } }
        if !found { c.wal_sub_tids.push(tid); }
    }
    if ring_h > 0 {
        var found_r = false;
        for rh in c.wake_rings { if rh == ring_h { found_r = true; break; } }
        if !found_r { c.wake_rings.push(ring_h); }
    }
}

fn unregister_wal_subscriber(c: GforkCore&, tid: i64, ring_h: i64 = -1) {
    if tid >= -1 {
        for i in 0..c.wal_sub_tids.len {
            if c.wal_sub_tids[i] == tid {
                let last = c.wal_sub_tids.len - 1;
                c.wal_sub_tids[i] = c.wal_sub_tids[last];
                c.wal_sub_tids.pop();
                break;
            }
        }
    }
    if ring_h > 0 {
        for i in 0..c.wake_rings.len {
            if c.wake_rings[i] == ring_h {
                let last = c.wake_rings.len - 1;
                c.wake_rings[i] = c.wake_rings[last];
                c.wake_rings.pop();
                break;
            }
        }
    }
}

// Packs raw encoded WAL frames into ONE immutable `linear SharedPage<u8>` with 28B `"GWAL"` wire header.
fn pack_shared_wal_delta(raw: const u8[:], base_lsn: u64, start_pos: i64) -> linear SharedPage<u8>, bool {
    if raw.len <= 0 || start_pos < 0 { return shared_empty<u8>(), false; }
    var hdr: u8[28] = [0; 28];
    binary::put_u32le(hdr[..], 0, SHARED_WAL_MAGIC);
    binary::put_u64le(hdr[..], 4, base_lsn);
    binary::put_u64le(hdr[..], 12, start_pos as! u64);
    binary::put_u64le(hdr[..], 20, raw.len as! u64);
    return build_shared<u8>(SHARED_WAL_HDR_BYTES + raw.len) { pb =>
        page_write_bytes(pb, 0, hdr[..]) && page_write_bytes(pb, SHARED_WAL_HDR_BYTES, raw)
    };
}

// Monomorphized zero-overhead BlockIo dispatch (`SimBlockDev`, `DirectIoRing`, `OpfsBlockDev`, or external ADL `<D>` like `SimPosixBlockDev`).
fn bio_write<D>(dev: D&, s: sim::Sim&, off: i64, data: const u8[:]) -> storage_sim::IoResult {
    const if same<D, storage_sim::SimBlockDev> { return storage_sim::sim_dev_write_block(dev, s, off, data); }
    else const if same<D, storage_sim::DirectIoRing> { return storage_sim::direct_write_block(dev, off, data); }
    else const if same<D, storage_sim::OpfsBlockDev> { return storage_sim::opfs_write_block(dev, s, off, data); }
    else { return ::bio_write(dev, s, off, data); }
}

fn bio_read<D>(dev: D&, s: sim::Sim&, off: i64, len: i64, out: u8[>..]&) -> storage_sim::IoResult {
    const if same<D, storage_sim::SimBlockDev> { return storage_sim::sim_dev_read_block(dev, s, off, len, out); }
    else const if same<D, storage_sim::DirectIoRing> { return storage_sim::direct_read_block(dev, off, len, out); }
    else const if same<D, storage_sim::OpfsBlockDev> { return storage_sim::opfs_read_block(dev, s, off, len, out); }
    else { return ::bio_read(dev, s, off, len, out); }
}

// `53C-IO-READ-PIPELINE`: Monomorphized multi-page batch read (`DirectIoRing` 1-copy `IORING_OP_READ_FIXED` / IOCP;
// exact deterministic serial `bio_read` loop on `SimBlockDev`, `OpfsBlockDev`, & external ADL `<D>`).
fn bio_read_batch<D>(dev: D&, s: sim::Sim&, offsets: const i64[:], lens: const i64[:],
                     out: u8[>..]&) -> storage_sim::IoResult {
    const if same<D, storage_sim::DirectIoRing> {
        let _ = s.now_ms;
        return storage_sim::direct_read_batch(dev, offsets, lens, out);
    } else {
        out.clear();
        if offsets.len != lens.len { return storage_sim::IoResult { status: storage_sim::IoStatus.Eio, bytes: -1 }; }
        var total: i64 = 0;
        var tmp: u8[>..] = [];
        for i in 0..offsets.len {
            let rr = bio_read(dev, s, offsets[i], lens[i], tmp);
            if !storage_sim::io_ok(rr) || rr.bytes != lens[i] || tmp.len != lens[i] {
                out.clear();
                return storage_sim::IoResult { status: storage_sim::IoStatus.Eio, bytes: -1 };
            }
            out.append(tmp[..]);
            total += rr.bytes;
        }
        return storage_sim::IoResult { status: storage_sim::IoStatus.Ok, bytes: total };
    }
}

// `53C-IO-READ-PIPELINE`: Monomorphized QD=4 async read pipeline (`DirectIoRing` NVMe-DMA/CPU overlap;
// exact deterministic serial `bio_read` loop on `SimBlockDev`, `OpfsBlockDev`, & external ADL `<D>`).
fn bio_read_pipeline<D, F>(dev: D&, s: sim::Sim&, offsets: const i64[:], lens: const i64[:],
                           qd: i64 = 4) -> storage_sim::IoResult {
    const if same<D, storage_sim::DirectIoRing> {
        let _ = s.now_ms;
        return storage_sim::direct_read_pipeline(dev, offsets, lens, qd) { i, buf => F(i, buf) };
    } else {
        if offsets.len != lens.len { return storage_sim::IoResult { status: storage_sim::IoStatus.Eio, bytes: -1 }; }
        var total: i64 = 0;
        var buf: u8[>..] = [];
        for i in 0..offsets.len {
            let rr = bio_read(dev, s, offsets[i], lens[i], buf);
            if !storage_sim::io_ok(rr) || rr.bytes != lens[i] || buf.len != lens[i] {
                return storage_sim::IoResult { status: storage_sim::IoStatus.Eio, bytes: -1 };
            }
            total += rr.bytes;
            if !F(i, buf[..]) { break; }
        }
        return storage_sim::IoResult { status: storage_sim::IoStatus.Ok, bytes: total };
    }
}

fn bio_fsync<D>(dev: D&, s: sim::Sim&) -> storage_sim::IoResult {
    const if same<D, storage_sim::SimBlockDev> { return storage_sim::sim_dev_fsync(dev, s); }
    else const if same<D, storage_sim::DirectIoRing> { return storage_sim::direct_fsync(dev, true); }
    else const if same<D, storage_sim::OpfsBlockDev> { return storage_sim::opfs_fsync(dev, s); }
    else { return ::bio_fsync(dev, s); }
}

fn bio_write_sync<D>(dev: D&, s: sim::Sim&, off: i64, data: const u8[:]) -> storage_sim::IoResult {
    const if same<D, storage_sim::SimBlockDev> {
        let wr = storage_sim::sim_dev_write_block(dev, s, off, data);
        if !storage_sim::io_ok(wr) { return wr; }
        return storage_sim::sim_dev_fsync(dev, s);
    } else const if same<D, storage_sim::DirectIoRing> {
        return storage_sim::direct_write_sync(dev, off, data, true);
    } else const if same<D, storage_sim::OpfsBlockDev> {
        return storage_sim::opfs_write_sync(dev, s, off, data);
    } else {
        return ::bio_write_sync(dev, s, off, data);
    }
}

fn bio_write_sync_overlap<D, F>(dev: D&, s: sim::Sim&, off: i64, data: const u8[:]) -> storage_sim::IoResult {
    const if same<D, storage_sim::SimBlockDev> {
        let wr = storage_sim::sim_dev_write_block(dev, s, off, data);
        if !storage_sim::io_ok(wr) { return wr; }
        F();
        return storage_sim::sim_dev_fsync(dev, s);
    } else const if same<D, storage_sim::DirectIoRing> {
        return storage_sim::direct_write_sync_overlap(dev, off, data, true) { F(); };
    } else const if same<D, storage_sim::OpfsBlockDev> {
        let wr = storage_sim::opfs_write_block(dev, s, off, data);
        if !storage_sim::io_ok(wr) { return wr; }
        F();
        return storage_sim::opfs_fsync(dev, s);
    } else {
        let wr = ::bio_write(dev, s, off, data);
        if !storage_sim::io_ok(wr) { return wr; }
        F();
        return ::bio_fsync(dev, s);
    }
}

fn bio_dir_fsync<D>(dev: D&, s: sim::Sim&, dir_path: const u8[:]) -> bool {
    const if same<D, storage_sim::SimBlockDev> { return storage_sim::sim_dev_dir_fsync(dev, s); }
    else const if same<D, storage_sim::DirectIoRing> { return storage_sim::direct_dir_fsync(dir_path); }
    else const if same<D, storage_sim::OpfsBlockDev> { let _ = dir_path; return storage_sim::io_ok(storage_sim::opfs_fsync(dev, s)); }
    else { return ::bio_dir_fsync(dev, s, dir_path); }
}

fn bio_clear_lse<D>(dev: D&, sector: i64) {
    const if same<D, storage_sim::SimBlockDev> { storage_sim::sim_dev_clear_lse(dev, sector); }
    else const if same<D, storage_sim::DirectIoRing> { let _ = dev.fd; let _ = sector; }
    else const if same<D, storage_sim::OpfsBlockDev> { let _ = dev.fd; let _ = sector; }
    else { ::bio_clear_lse(dev, sector); }
}

pure fn align_page_up(n: i64) -> i64 {
    if n <= PAGE_SIZE { return PAGE_SIZE; }
    let max_safe: i64 = 9223372036854771712; // I64_MAX rounded down to 4096
    let clamped = if n > max_safe { max_safe } else { n };
    return ((clamped + PAGE_SIZE - 1) / PAGE_SIZE) * PAGE_SIZE;
}

fn init_workers(c: GforkCore&) {
    let nw = if c.cfg.n_workers < 1 { 1 } else { c.cfg.n_workers };
    c.n_workers = nw;
    c.w_heads.clear();
    c.w_tails.clear();
    c.w_slots.clear();
    c.w_arena_len.clear();
    c.w_heads.resize(nw, CachePadded<i64> { val: 0 });
    c.w_tails.resize(nw, CachePadded<i64> { val: 0 });
    c.w_slots.resize(nw * WORKER_RING_CAP, WalReq { .. });
    c.w_arena_len.resize(nw, CachePadded<i64> { val: 0 });
    c.w_arena_stride = 16384;
    c.w_arena.clear();
    c.w_arena.resize(nw * c.w_arena_stride, 0);
}

fn reset_core_state(c: GforkCore&, cfg_in: CoreConfig) {
    var cfg = cfg_in;
    cfg.wal_zone_bytes = align_page_up(cfg.wal_zone_bytes);
    let min_cap = WAL_START_OFF + cfg.wal_zone_bytes + PAGE_SIZE;
    cfg.disk_cap_bytes = align_page_up(if cfg.disk_cap_bytes < min_cap { min_cap } else { cfg.disk_cap_bytes });
    c.cfg = cfg;
    c.bounds = HybridLogBounds {};
    c.sb_gen = 0;
    c.wal_tail_off = 0;
    c.wal_page_seq = 1;
    c.last_crc = 0;
    c.cold_next_off = (WAL_START_OFF + cfg.wal_zone_bytes) as u64;
    c.next_seg_id = 1;
    c.min_retained_lsn = 1;
    init_workers(c);
    c.kv_arena.clear();
    c.hot_buckets.clear();
    let rs = random_seed();
    c.hash_seed = if rs != 0 { rs } else { 0x9E3779B97F4A7C15 };
    c.hot_nodes.clear();
    c.hot_active_count = 0;
    c.hot_log.clear();
    c.warm_log.clear();
    c.deferred_evict.clear();
    c.cold_segs.clear();
    c.cold_idx.clear();
    c.cold_meta.clear();
    c.cold_meta_arena.clear();
    c.cold_dir_hash.clear();
    c.cold_dir_off.clear();
    c.cold_dir_eyt_h.clear();
    c.cold_dir_eyt_idx.clear();
    c.cold_fuse_fp.clear();
    c.cold_page_crcs.clear();
    ilp::cache4_clear(c.cold_page_cache);
    c.range_dels.clear();
    c.range_del_arena.clear();
    blake3::mmr_init(c.mmr);
    c.tamper_evident = c.cfg.tamper_evident;
    c.has_internal_meta = false;
    c.oob_high_water = 0;
    c.cold_bloom_skips = 0;
    c.cold_disk_reads = 0;
    c.cold_page_reads = 0;
    c.cold_page_hits = 0;
    c.arena_gen += 1;
    c.epochs = EpochManager { .. };
    c.wal_archive.clear();
    c.wal_archive_base_lsn = 0;
    c.wal_archive_base_crc = 0;
    c.wal_stream_base_lsn = 0;
    c.wal_stream_pos = 0;
    c.notices.clear();
    c.notice_overflow.clear();
    c.cursors.clear();
    c.cold_segs_epoch = 0;
    c.ind_seg_count = 0;
    c.ind_epoch = 0;
    c.ind_sig = 0;
    c.ind_off = 0;
    c.ind_len = 0;
    c.ind_digest = [0; 32];
    c.s3_acked_lsn = 0;
    c.require_s3_ack_for_rotate = false;
    c.wal_sub_tids.clear();
    c.wake_rings.clear();
    c.last_pub_frames.clear();
    c.last_pub_base_lsn = 0;
    c.last_pub_start_pos = 0;
    c.shared_pages_published = 0;
    c.shared_mput_drops = 0;
}

fn write_superblock_durable<D>(c: GforkCore&, dev: D&, s: sim::Sim&) -> bool {
    let next_gen = c.sb_gen + 1;
    // Validate cursor fit BEFORE issuing any indirect-manifest disk write.
    var cpos = SB_CUR_OFF + 4;
    for cur in c.cursors {
        let gl = cur.group_len;
        if gl <= 0 || gl > 64 || cpos + 17 + gl > SB_CUR_END { return false; }
        cpos += 17 + gl;
    }
    var sb = SuperblockData {
        valid: true,
        gen: next_gen,
        committed_lsn: c.bounds.tail,
        flushed_lsn: c.bounds.flushed,
        wal_tail_off: c.wal_tail_off,
        last_crc: c.last_crc,
        cold_seg_count: (if c.cold_segs.len > SB_MAX_SEGS { SB_MAX_SEGS } else { c.cold_segs.len }) as! u32,
        cold_next_off: c.cold_next_off,
        schema_ver: c.cfg.schema_ver,
        wal_zone_bytes: c.cfg.wal_zone_bytes as u64,
        s3_acked_lsn: c.s3_acked_lsn,
        mmr_leaf_count: c.mmr.leaf_count,
        mmr_root: if c.mmr.leaf_count > 0 { blake3::mmr_root(c.mmr) } else { [0; 32] },
        tamper_evident: c.tamper_evident,
        has_internal_meta: c.has_internal_meta,
    };
    // Spill segments `[SB_MAX_SEGS..]` into a BLAKE3-verified indirect manifest page on disk.
    // Reuse the cached indirect page ONLY when count, epoch, AND overflow content fingerprint ALL match!
    var cur_ind_sig: u64 = 0;
    if c.cold_segs.len > SB_MAX_SEGS {
        cur_ind_sig = cold_overflow_sig(c.cold_segs[SB_MAX_SEGS..]);
        if c.ind_seg_count == c.cold_segs.len && c.ind_epoch == c.cold_segs_epoch &&
           c.ind_sig == cur_ind_sig && c.ind_len >= (PAGE_SIZE as! u32) {
            sb.ind_magic = SB_IND_MAGIC;
            sb.ind_off = c.ind_off;
            sb.ind_len = c.ind_len;
            sb.ind_digest = c.ind_digest;
        } else {
            var ind_buf: u8[>..] = [];
            var ind_dig: u8[32] = [0; 32];
            encode_indirect_manifest(c.cold_segs[SB_MAX_SEGS..], ind_buf, ind_dig);
            if (c.cold_next_off as i64) + ind_buf.len > c.cfg.disk_cap_bytes { return false; }
            let ind_off = c.cold_next_off;
            c.cold_next_off += (ind_buf.len as u64);
            let iwr = bio_write(dev, s, ind_off as i64, ind_buf[..]);
            if !storage_sim::io_ok(iwr) { return false; }
            let ifr = bio_fsync(dev, s);
            if !storage_sim::io_ok(ifr) { return false; }
            sb.cold_next_off = c.cold_next_off;
            sb.ind_magic = SB_IND_MAGIC;
            sb.ind_off = ind_off;
            sb.ind_len = ind_buf.len as! u32;
            sb.ind_digest = ind_dig;
        }
    }
    var page: u8[>..] = [];
    if !encode_superblock(sb, c.cold_segs[..], c.cursors[..], page) { return false; }
    let slot_off = if (next_gen & 1) == 1 { SB_SLOT_A_OFF } else { SB_SLOT_B_OFF };
    let wr = bio_write(dev, s, slot_off, page[..]);
    if !storage_sim::io_ok(wr) { return false; }
    let fr = bio_fsync(dev, s);
    if !storage_sim::io_ok(fr) { return false; }
    if !c.dir_synced {
        if !bio_dir_fsync(dev, s, c.dir_path[..]) { return false; }
        c.dir_synced = true;
    }
    c.sb_gen = next_gen;
    if sb.ind_magic == SB_IND_MAGIC {
        c.ind_seg_count = c.cold_segs.len;
        c.ind_epoch = c.cold_segs_epoch;
        c.ind_sig = cur_ind_sig;
        c.ind_off = sb.ind_off;
        c.ind_len = sb.ind_len;
        c.ind_digest = sb.ind_digest;
    } else {
        c.ind_seg_count = 0;
        c.ind_epoch = c.cold_segs_epoch;
        c.ind_sig = 0;
        c.ind_off = 0;
        c.ind_len = 0;
        c.ind_digest = [0; 32];
    }
    return true;
}

fn open_sim(c: GforkCore&, dev: storage_sim::SimBlockDev&, s: sim::Sim&,
            cfg: CoreConfig = CoreConfig { .. },
            faults: storage_sim::FaultConfig = storage_sim::FaultConfig { .. }) -> bool {
    c.dir_path.clear();
    c.dir_synced = false;
    reset_core_state(c, cfg);
    c.hash_seed = 0x9E3779B97F4A7C15; // Deterministic seed for DST / `open_sim` reproducibility
    storage_sim::sim_dev_init(dev, c.cfg.disk_cap_bytes, faults, true, storage_sim::SECTOR_SIZE);
    return write_superblock_durable(c, dev, s);
}

fn open_direct(c: GforkCore&, dev: storage_sim::DirectIoRing&, s: sim::Sim&,
               dir_path: const u8[:], file_path: const u8[:],
               cfg: CoreConfig = CoreConfig { .. }, create_fresh: bool = true) -> bool {
    c.dir_path.clear();
    c.dir_path.append(dir_path);
    c.dir_synced = !create_fresh;
    let io_chunk = if cfg.wal_zone_bytes >= 1048576 { 262144 } else { 65536 };
    if !storage_sim::direct_open(dev, file_path, true, create_fresh, io_chunk, PAGE_SIZE) {
        return false;
    }
    reset_core_state(c, cfg);
    var ok = false;
    if create_fresh {
        var zeros: u8[>..] = [];
        zeros.resize(PAGE_SIZE, 0);
        if storage_sim::io_ok(bio_write(dev, s, SB_SLOT_B_OFF, zeros[..])) {
            ok = write_superblock_durable(c, dev, s);
        }
    } else {
        ok = recover(c, dev, s);
    }
    if !ok { storage_sim::direct_close(dev); }
    return ok;
}

// Stage 47D: Open `GforkCore` over browser `OpfsBlockDev` (`FileSystemSyncAccessHandle`, 0 IndexedDB, 0 COOP/COEP!).
// Automatically falls back to in-RAM `SimBlockDev` in restricted private/incognito sessions.
// Fails closed on non-virgin corrupt images when `create_fresh == false` (NEVER silently wipes user data!).
fn is_all_zero_bytes(b: const u8[:]) -> bool {
    for x in b { if x != 0 { return false; } }
    return true;
}

fn open_opfs(c: GforkCore&, dev: storage_sim::OpfsBlockDev&, s: sim::Sim&,
             slot: i32 = 0, cfg: CoreConfig = CoreConfig { .. },
             create_fresh: bool = true, in_ram_fallback: bool = false) -> bool {
    c.dir_path.clear();
    c.dir_synced = !create_fresh;
    if !storage_sim::opfs_open(dev, slot, cfg.disk_cap_bytes, in_ram_fallback, storage_sim::SECTOR_SIZE) {
        return false;
    }
    reset_core_state(c, cfg);
    var ok = false;
    if create_fresh || dev.in_ram_fallback {
        var zeros: u8[>..] = [];
        zeros.resize(PAGE_SIZE, 0);
        if storage_sim::io_ok(bio_write(dev, s, SB_SLOT_B_OFF, zeros[..])) {
            ok = write_superblock_durable(c, dev, s);
        }
    } else {
        ok = recover(c, dev, s);
        if !ok {
            // ONLY initialize blank A/B superblocks if BOTH superblock pages A & B are provably virgin (all-zero)!
            // Any non-zero corrupt/mismatched image fails closed to prevent silent data loss.
            var sb_a: u8[>..] = [];
            var sb_b: u8[>..] = [];
            let ra = bio_read(dev, s, SB_SLOT_A_OFF, PAGE_SIZE, sb_a);
            let rb = bio_read(dev, s, SB_SLOT_B_OFF, PAGE_SIZE, sb_b);
            if storage_sim::io_ok(ra) && storage_sim::io_ok(rb)
                && is_all_zero_bytes(sb_a[..]) && is_all_zero_bytes(sb_b[..]) {
                var zeros: u8[>..] = [];
                zeros.resize(PAGE_SIZE, 0);
                if storage_sim::io_ok(bio_write(dev, s, SB_SLOT_B_OFF, zeros[..])) {
                    ok = write_superblock_durable(c, dev, s);
                }
            }
        }
    }
    if !ok { storage_sim::opfs_close(dev); }
    return ok;
}

// ============================================================================
// 4. Per-Worker Lock-Free SPSC Enqueue & Group-Commit WAL Flusher
// ============================================================================

fn enqueue_req(c: GforkCore&, worker_id: i64, op: u8, table_id: u8,
               key: const u8[:], val: const u8[:], ts: u64 = 0) -> bool {
    if worker_id < 0 || worker_id >= c.n_workers { return false; }
    if op == OP_CURSOR_ADVANCE {
        if table_id != CURSOR_TABLE_ID || key.len == 0 || key.len > 64 || val.len != 8 { return false; }
    } else if (op != OP_PUT && op != OP_DEL && op != OP_DELTA && op != OP_RANGE_DEL) || table_id >= CURSOR_TABLE_ID {
        return false;
    }
    let frame_bytes = WAL_REC_HDR + key.len + val.len;
    if key.len > 65535 || frame_bytes > MAX_WAL_FRAME_BYTES - WAL_PAGE_HDR ||
       align_page_up(WAL_PAGE_HDR + frame_bytes) > effective_wal_cap(c) {
        return false;
    }
    let h = c.w_heads[worker_id].val;
    let t = c.w_tails[worker_id].val;
    if (t - h) >= WORKER_RING_CAP { return false; }
    // Stage 52B (`CP-203r`): Write into worker `worker_id`'s isolated slice `[wi * stride ..]` when it fits,
    // spilling cleanly into tail of `c.w_arena` only for jumbo >16 KiB frames!
    let need = key.len + val.len;
    var k_off: i64 = 0;
    var v_off: i64 = 0;
    let w_used = c.w_arena_len[worker_id].val;
    if w_used + need <= c.w_arena_stride {
        let base = worker_id * c.w_arena_stride + w_used;
        k_off = base;
        if key.len > 0 { binary::copy_bytes(c.w_arena[base..base + key.len], key); }
        v_off = base + key.len;
        if val.len > 0 { binary::copy_bytes(c.w_arena[v_off..v_off + val.len], val); }
        c.w_arena_len[worker_id].val = w_used + need;
    } else {
        k_off = c.w_arena.len;
        c.w_arena.append(key);
        v_off = c.w_arena.len;
        c.w_arena.append(val);
    }
    let slot = worker_id * WORKER_RING_CAP + (t & (WORKER_RING_CAP - 1));
    c.w_slots[slot] = WalReq {
        op: op,
        table_id: table_id,
        worker_id: worker_id,
        ts: ts,
        k_off: k_off,
        k_len: key.len,
        v_off: v_off,
        v_len: val.len,
    };
    c.w_tails[worker_id].val = t + 1;
    return true;
}

fn enqueue_put(c: GforkCore&, worker_id: i64, table_id: u8,
               key: const u8[:], val: const u8[:], ts: u64 = 0) -> bool {
    return enqueue_req(c, worker_id, OP_PUT, table_id, key, val, ts);
}

fn enqueue_del(c: GforkCore&, worker_id: i64, table_id: u8,
               key: const u8[:], ts: u64 = 0) -> bool {
    return enqueue_req(c, worker_id, OP_DEL, table_id, key, "", ts);
}

fn enqueue_delta(c: GforkCore&, worker_id: i64, table_id: u8,
                 key: const u8[:], delta_val: const u8[:], ts: u64 = 0) -> bool {
    return enqueue_req(c, worker_id, OP_DELTA, table_id, key, delta_val, ts);
}

fn enqueue_range_del(c: GforkCore&, worker_id: i64, table_id: u8,
                     start_key: const u8[:], end_key: const u8[:], ts: u64 = 0) -> bool {
    if binary::bytes_cmp(start_key, end_key) >= 0 { return false; }
    return enqueue_req(c, worker_id, OP_RANGE_DEL, table_id, start_key, end_key, ts);
}

fn enqueue_cursor_advance(c: GforkCore&, worker_id: i64, group: const u8[:],
                          acked_lsn: u64, ts_ms: u64 = 0) -> bool {
    var payload: u8[8] = [0; 8];
    binary::put_u64le(payload[..], 0, acked_lsn);
    return enqueue_req(c, worker_id, OP_CURSOR_ADVANCE, CURSOR_TABLE_ID, group, payload[..], ts_ms);
}

fn apply_cursor_update(cursors: DurableCursor[>..]&, group: const u8[:], acked_lsn: u64, ts_ms: u64) {
    if group.len == 0 || group.len > 64 { return; }
    for i in 0..cursors.len {
        if cursor_name(cursors[i]) == group {
            if acked_lsn > cursors[i].acked_lsn {
                cursors[i].acked_lsn = acked_lsn;
                if ts_ms > cursors[i].updated_ms { cursors[i].updated_ms = ts_ms; }
                cursors[i].unhealthy = false;
            }
            return;
        }
    }
    var nc = DurableCursor { acked_lsn: acked_lsn, updated_ms: ts_ms, unhealthy: false, group_len: group.len, .. };
    for j in 0..group.len { nc.group[j] = group[j]; }
    cursors.push(nc);
}

pure fn is_range_deleted(c: const GforkCore&, table_id: u8, key: const u8[:], rec_lsn: u64) -> bool {
    var i = c.range_dels.len - 1;
    while i >= 0 {
        let rd = c.range_dels[i];
        if rd.table_id == table_id && rd.lsn > rec_lsn {
            let sk = c.range_del_arena[rd.s_off..rd.s_off + rd.s_len];
            let ek = c.range_del_arena[rd.e_off..rd.e_off + rd.e_len];
            if binary::bytes_cmp(key, sk) >= 0 && binary::bytes_cmp(key, ek) < 0 { return true; }
        }
        i -= 1;
    }
    return false;
}

fn apply_entry_mem(c: GforkCore&, op: u8, table_id: u8, key: const u8[:], val: const u8[:],
                   lsn: u64, ts: u64) {
    if op == OP_CURSOR_ADVANCE {
        if val.len >= 8 {
            let ack = match val[0..8] {
                #bits(v: u64le) => v,
                _ => 0 as u64,
            };
            apply_cursor_update(c.cursors, key, ack, ts);
        }
        return;
    }
    if op == OP_RANGE_DEL {
        let so = c.range_del_arena.len;
        c.range_del_arena.append(key);
        let eo = c.range_del_arena.len;
        c.range_del_arena.append(val);
        c.range_dels.push(RangeDelSpan {
            table_id: table_id, lsn: lsn, s_off: so, s_len: key.len, e_off: eo, e_len: val.len,
        });
        // Mark any Hot RAM entries covered by `[key, val)` as tombstoned at `lsn`.
        for i in 0..c.hot_nodes.len {
            let r = c.hot_nodes[i];
            if !r.active || r.deleted || r.table_id != table_id || r.lsn >= lsn { continue; }
            let rk = c.kv_arena[r.k_off..r.k_off + r.k_len];
            if binary::bytes_cmp(rk, key) >= 0 && binary::bytes_cmp(rk, val) < 0 {
                c.hot_nodes[i].deleted = true;
                c.hot_nodes[i].is_delta = false;
                c.hot_nodes[i].prev_lsn = r.lsn;
                c.hot_nodes[i].lsn = lsn;
                c.hot_nodes[i].ts = ts;
            }
        }
        return;
    }
    if op == OP_DELTA {
        // Fold directly into Hot RAM base when present and not evicted; otherwise chain onto `hot_nodes`
        // while pushing ONLY the single delta `[len][val]` into `hot_log` (zero double-apply across Cold flush!).
        let hi = arena_index_find(c.hot_buckets, c.hot_nodes[..], c.kv_arena[..], table_id, key, false, c.hash_seed);
        if hi >= 0 && !c.hot_nodes[hi].is_delta {
            let cur_r = c.hot_nodes[hi];
            let base_v: const u8[:] = if cur_r.deleted { "" } else { c.kv_arena[cur_r.v_off..cur_r.v_off + cur_r.v_len] };
            var folded: u8[>..] = [];
            if fold_delta_payload(base_v, val, folded) {
                let rec, was_active = arena_index_put_status(c.hot_buckets, c.hot_nodes, c.kv_arena,
                                                             table_id, false, lsn, ts, c.epochs.current_epoch, key, folded[..], false, c.hash_seed);
                if !was_active { c.hot_active_count += 1; }
                c.hot_log.push(rec);
                return;
            }
        }
        var dchain: u8 = 1;
        var first_dlsn: u64 = lsn;
        var pay: u8[>..] = [];
        if hi >= 0 && c.hot_nodes[hi].is_delta {
            let cur_r = c.hot_nodes[hi];
            dchain = if cur_r.delta_chain < 255 { cur_r.delta_chain + 1 } else { 255 };
            first_dlsn = if cur_r.first_delta_lsn > 0 { cur_r.first_delta_lsn } else { cur_r.lsn };
            pay.append(c.kv_arena[cur_r.v_off..cur_r.v_off + cur_r.v_len]);
        }
        var single: u8[>..] = [];
        single.resize(4, 0);
        binary::put_u32le(single[..], 0, val.len as! u32);
        single.append(val);
        pay.append(single[..]);

        let rec0, was_active = arena_index_put_status(c.hot_buckets, c.hot_nodes, c.kv_arena,
                                                      table_id, false, lsn, ts, c.epochs.current_epoch, key, pay[..], false, c.hash_seed);
        let nidx = arena_index_find(c.hot_buckets, c.hot_nodes[..], c.kv_arena[..], table_id, key, false, c.hash_seed);
        if nidx >= 0 {
            c.hot_nodes[nidx].is_delta = true;
            c.hot_nodes[nidx].delta_chain = dchain;
            c.hot_nodes[nidx].first_delta_lsn = first_dlsn;
        }
        if !was_active { c.hot_active_count += 1; }
        // Push ONLY the single delta frame `[val.len][val]` into `hot_log` so `warm_log`/Cold never duplicate prior deltas!
        let s_voff = c.kv_arena.len;
        c.kv_arena.append(single[..]);
        var rec_log = rec0;
        rec_log.is_delta = true;
        rec_log.delta_chain = 1;
        rec_log.first_delta_lsn = lsn;
        rec_log.v_off = s_voff;
        rec_log.v_len = single.len;
        c.hot_log.push(rec_log);
        return;
    }
    let rec, was_active = arena_index_put_status(c.hot_buckets, c.hot_nodes, c.kv_arena,
                                                 table_id, op == OP_DEL, lsn, ts, c.epochs.current_epoch, key, val, false, c.hash_seed);
    if !was_active { c.hot_active_count += 1; }
    c.hot_log.push(rec);
}

// Applies a length-prefixed chain of folded `OP_DELTA` segments (`[len:u32le][delta]...`) onto `base_in`.
fn apply_delta_chain(base_in: const u8[:], chain: const u8[:], out: u8[>..]&) {
    var cur: u8[>..] = [];
    cur.append(base_in);
    var tmp: u8[>..] = [];
    var pos: i64 = 0;
    while pos + 4 <= chain.len {
        let dlen = binary::u32le(chain, pos) as i64;
        pos += 4;
        if dlen <= 0 || pos + dlen > chain.len { break; }
        if fold_delta_payload(cur[..], chain[pos..pos + dlen], tmp) {
            cur.clear();
            cur.append(tmp[..]);
        }
        pos += dlen;
    }
    out.clear();
    out.append(cur[..]);
}

struct CommitResult {
    ok:        bool = false,
    count:     i64  = 0,
    first_lsn: u64  = 0,
    last_lsn:  u64  = 0,
}

// Stage 38B 95/5 safe WAL backpressure cap:
//   - `max_unflushed_wal_bytes == 0`  -> default 75% of `wal_zone_bytes` (aligned down to 4 KiB, min 4 KiB)
//   - `max_unflushed_wal_bytes < 0`   -> explicit opt-out (full `wal_zone_bytes`)
//   - `max_unflushed_wal_bytes > 0`   -> explicit user cap clamped to `wal_zone_bytes`
pure fn wal_zone_span(c: const GforkCore&) -> i64 {
    if !c.cfg.wal_ab_zones { return c.cfg.wal_zone_bytes; }
    let half = (c.cfg.wal_zone_bytes / 2) & (~4095);
    return if half >= PAGE_SIZE { half } else { c.cfg.wal_zone_bytes };
}

pure fn wal_zone_base(c: const GforkCore&) -> i64 {
    if !c.cfg.wal_ab_zones || c.wal_zone_idx == 0 { return WAL_START_OFF; }
    return WAL_START_OFF + wal_zone_span(c);
}

// CP-203: Swaps the active A/B WAL zone (`0 <-> 1`), zeroes + fsyncs page 0 of the new zone so stale
// frames from a prior cycle can never replay, and resets active zone cursors for `<1 ms` commit tails!
fn wal_ab_swap_zone<D>(c: GforkCore&, dev: D&, s: sim::Sim&) -> bool {
    if !c.cfg.wal_ab_zones { return false; }
    let next_idx: u8 = if c.wal_zone_idx == 0 { 1 } else { 0 };
    let next_base = if next_idx == 0 { WAL_START_OFF } else { WAL_START_OFF + wal_zone_span(c) };
    var zero_page: u8[4096] = [0; 4096];
    let wr = bio_write(dev, s, next_base, zero_page[..]);
    if !storage_sim::io_ok(wr) { return false; }
    let fr = bio_fsync(dev, s);
    if !storage_sim::io_ok(fr) { return false; }
    c.wal_zone_idx = next_idx;
    c.wal_tail_off = 0;
    c.last_crc = 0;
    c.wal_page_seq = 1;
    return true;
}

pure fn effective_wal_cap(c: const GforkCore&) -> i64 {
    let zone = wal_zone_span(c);
    if c.cfg.max_unflushed_wal_bytes < 0 { return zone; }
    if c.cfg.max_unflushed_wal_bytes > 0 {
        return if c.cfg.max_unflushed_wal_bytes < zone {
            c.cfg.max_unflushed_wal_bytes
        } else {
            zone
        };
    }
    let def75 = ((zone * 3) / 4) & (~4095);
    return if def75 >= 4096 { def75 } else { zone };
}

// Reports WAL Drum buffer penetration in permille (`0..1000`) for cross-stage `ilp::DbrRope`.
pure fn wal_pressure_permille(c: const GforkCore&) -> i64 {
    let wal_cap = effective_wal_cap(c);
    if c.wal_tail_off == 0 { return 0; }
    if wal_cap <= 0 || c.wal_tail_off >= (wal_cap as u64) { return 1000; }
    let used = c.wal_tail_off as! i64;
    if used <= 9000000000000000 { return (used * 1000) / wal_cap; }
    return ((used / 1000) * 1000) / max(1, wal_cap / 1000);
}

// Seals one WAL page or multi-page frame span (`[magic:4][used:4][seq:8][frames...][0-pad]`)
// directly in-place at `page_start` inside `pages` (zero intermediate `cur_page` copy!).
fn seal_wal_span(pages: u8[>..]&, page_start: i64, seq: u64) {
    let used = pages.len - page_start;
    let span = align_page_up(used);
    binary::put_u32le(pages[..], page_start + 0, WAL_PAGE_MAGIC);
    binary::put_u32le(pages[..], page_start + 4, used as! u32);
    binary::put_u64le(pages[..], page_start + 8, seq);
    if span > used { pages.resize(page_start + span, 0); }
}

// Group-commits all queued worker SPSC writes into CRC32C hash-chained WAL pages + `fsync`,
// overlapping `F()` on CPU while async NVMe `WRITE_FIXED -> FDATASYNC` is in flight!
fn commit_batch_overlap<D, F>(c: GforkCore&, dev: D&, s: sim::Sim&) -> CommitResult {
    var batch: WalReq[>..] = [];
    for wi in 0..c.n_workers {
        var h = c.w_heads[wi].val;
        let t = c.w_tails[wi].val;
        while h < t {
            batch.push(c.w_slots[wi * WORKER_RING_CAP + (h & (WORKER_RING_CAP - 1))]);
            h += 1;
        }
        c.w_heads[wi].val = t;
    }
    if batch.len == 0 {
        return CommitResult { ok: true, count: 0, first_lsn: c.bounds.tail, last_lsn: c.bounds.tail };
    }

    // Stage 52B (`CP-203r`): Zero double-copy! Encode directly into `c.wal_stage_buf` (`wal_frames_buf` deleted!).
    c.wal_stage_buf.clear();
    var page_start: i64 = 0;
    var page_spans_s: i64[>..] = [];
    var page_spans_e: i64[>..] = [];
    c.wal_stage_buf.resize(WAL_PAGE_HDR, 0);
    var cur_crc = c.last_crc;
    var next_lsn = c.bounds.tail;
    let first_lsn = next_lsn + 1;
    var seq = c.wal_page_seq;

    for i in 0..batch.len {
        let req = batch[i];
        let key = c.w_arena[req.k_off..req.k_off + req.k_len];
        let val = c.w_arena[req.v_off..req.v_off + req.v_len];
        let fbytes = WAL_REC_HDR + key.len + val.len;
        let cur_used = c.wal_stage_buf.len - page_start;
        if cur_used > WAL_PAGE_HDR && cur_used + fbytes > PAGE_SIZE {
            seal_wal_span(c.wal_stage_buf, page_start, seq);
            page_spans_s.push(page_start);
            page_spans_e.push(c.wal_stage_buf.len);
            seq += 1;
            page_start = c.wal_stage_buf.len;
            c.wal_stage_buf.resize(page_start + WAL_PAGE_HDR, 0);
        }
        next_lsn += 1;
        cur_crc = encode_wal_frame(req.op, req.table_id, key, val, next_lsn, req.ts, cur_crc, c.wal_stage_buf);
        if c.wal_stage_buf.len - page_start > PAGE_SIZE {
            seal_wal_span(c.wal_stage_buf, page_start, seq);
            page_spans_s.push(page_start);
            page_spans_e.push(c.wal_stage_buf.len);
            seq += 1;
            page_start = c.wal_stage_buf.len;
            c.wal_stage_buf.resize(page_start + WAL_PAGE_HDR, 0);
        }
    }
    if c.wal_stage_buf.len - page_start > WAL_PAGE_HDR {
        seal_wal_span(c.wal_stage_buf, page_start, seq);
        page_spans_s.push(page_start);
        page_spans_e.push(c.wal_stage_buf.len);
        seq += 1;
    } else if c.wal_stage_buf.len > page_start {
        c.wal_stage_buf.pop_n(c.wal_stage_buf.len - page_start);
    }

    fn reset_worker_arenas() {
        for wi in 0..c.n_workers { c.w_arena_len[wi].val = 0; }
        let base_sz = c.n_workers * c.w_arena_stride;
        if c.w_arena.len > base_sz { c.w_arena.pop_n(c.w_arena.len - base_sz); }
    }

    let wal_cap = effective_wal_cap(c);
    if c.wal_stage_buf.len > wal_cap - (c.wal_tail_off as i64) {
        reset_worker_arenas();
        return CommitResult { ok: false, .. };
    }

    let disk_off = wal_zone_base(c) + (c.wal_tail_off as i64);
    let wr = bio_write_sync_overlap(dev, s, disk_off, c.wal_stage_buf[..]) { F(); };
    if !storage_sim::io_ok(wr) { reset_worker_arenas(); return CommitResult { ok: false, .. }; }

    // Durable! Now apply to RAM, archive, HybridLog bounds, and reactive CommitNotice.
    c.wal_tail_off += (c.wal_stage_buf.len as u64);
    c.wal_page_seq = seq;
    c.last_crc = cur_crc;
    c.epochs.current_epoch += 1;
    let _ = bounds_advance_tail(c.bounds, next_lsn);
    if c.tamper_evident {
        // Append ONE MMR leaf per sealed WAL page span (1:1 identical to `recover()` per-page replay!).
        for pi in 0..page_spans_s.len {
            let dig = blake3::hash(c.wal_stage_buf[page_spans_s[pi]..page_spans_e[pi]]);
            let _ = blake3::mmr_append(c.mmr, dig);
        }
    }

    var table_mask: u64 = 0;
    var bloom: u64 = 0;
    var ov_off: i64 = c.notice_overflow.len;
    var ov_len: i64 = 0;
    let is_overflow = batch.len > BLOOM_OVERFLOW_THRESHOLD;

    for i in 0..batch.len {
        let req = batch[i];
        let key = c.w_arena[req.k_off..req.k_off + req.k_len];
        let val = c.w_arena[req.v_off..req.v_off + req.v_len];
        let lsn = first_lsn + (i as u64);
        apply_entry_mem(c, req.op, req.table_id, key, val, lsn, req.ts);
        let tid = req.table_id;
        if tid < 64 { table_mask |= (1 as u64) << tid; }
        let kh = key_hash64(tid, key);
        if is_overflow {
            c.notice_overflow.push(KeyRef { table_id: tid, key_hash: kh });
            ov_len += 1;
        } else {
            bloom |= (1 as u64) << (kh & 63);
        }
    }
    reset_worker_arenas();
    if is_overflow {
        bloom = BLOOM_OVERFLOW_SENTINEL;
    } else {
        ov_off = 0;
    }

    let pre_stream_base = c.wal_stream_base_lsn;
    let pre_stream_pos = c.wal_stream_pos;
    let has_subs = c.wal_sub_tids.len > 0;
    if has_subs { c.last_pub_frames.clear(); }
    var sp: i64 = 0;
    while sp + WAL_PAGE_HDR <= c.wal_stage_buf.len {
        let used = binary::u32le(c.wal_stage_buf[..], sp + 4) as i64;
        if used <= WAL_PAGE_HDR || sp + used > c.wal_stage_buf.len { break; }
        let fslice = c.wal_stage_buf[sp + WAL_PAGE_HDR..sp + used];
        c.wal_stream_pos += fslice.len;
        c.wal_archive.append(fslice);
        if has_subs { c.last_pub_frames.append(fslice); }
        sp += align_page_up(used);
    }
    if c.cfg.max_wal_archive_bytes > 0 && c.wal_archive.len > c.cfg.max_wal_archive_bytes {
        truncate_wal_archive(c, c.cfg.max_wal_archive_bytes);
    }

    // Publish post-commit reactive `CommitNotice` strictly AFTER fsync (0 phantom pushes!).
    c.notices.push(CommitNotice {
        lsn: next_lsn,
        table_mask: table_mask,
        key_bloom_64: bloom,
        overflow_off: ov_off,
        overflow_len: ov_len,
    });

    if has_subs && c.last_pub_frames.len > 0 {
        c.last_pub_base_lsn = pre_stream_base;
        c.last_pub_start_pos = pre_stream_pos;
    }
    return CommitResult { ok: true, count: batch.len, first_lsn: first_lsn, last_lsn: next_lsn };
}

fn commit_batch<D>(c: GforkCore&, dev: D&, s: sim::Sim&) -> CommitResult {
    return commit_batch_overlap(c, dev, s) {};
}

// Publishes the latest committed WAL delta as a single frozen `"GWAL"` `SharedPage<u8>` to all
// registered live CQRS worker threads and rings their `io_ring::wake` doorbells (live non-`@sim` path!).
fn flush_wal_subscribers(c: GforkCore&) {
    #if TARGET_OS != "wasi" {
        if c.wal_sub_tids.len > 0 && c.last_pub_frames.len > 0 {
            let sp, ok_sp = pack_shared_wal_delta(c.last_pub_frames[..], c.last_pub_base_lsn, c.last_pub_start_pos);
            defer shared_release(sp);
            if ok_sp {
                c.shared_pages_published += 1;
                for tid in c.wal_sub_tids {
                    let cl = shared_clone(sp);
                    if shared_bytes(cl) == 0 {
                        shared_release(cl);
                        c.shared_mput_drops += 1;
                        continue;
                    }
                    if !shared_mput(tid, cl) {
                        c.shared_mput_drops += 1;
                    }
                }
            }
            c.last_pub_frames.clear();
        }
    }
}

// Stage 39A Ceiling 4: Frame-aligned bounded `wal_archive` truncation advancing both
// `wal_archive_base_lsn` and `wal_archive_base_crc` so CRC32C chain continuity is preserved!
fn truncate_wal_archive(c: GforkCore&, max_bytes: i64) {
    if max_bytes <= 0 || c.wal_archive.len <= max_bytes { return; }
    let need_drop = c.wal_archive.len - max_bytes;
    var off: i64 = 0;
    var last_dropped_lsn = c.wal_archive_base_lsn;
    var last_dropped_crc = c.wal_archive_base_crc;
    while off < need_drop && off + WAL_REC_HDR <= c.wal_archive.len {
        let magic = binary::u32le(c.wal_archive[..], off + 0);
        if magic != WAL_REC_MAGIC { break; }
        let klen = binary::u16le(c.wal_archive[..], off + 6) as i64;
        let vlen = binary::u32le(c.wal_archive[..], off + 8) as i64;
        let flen = WAL_REC_HDR + klen + vlen;
        if flen <= 0 || off + flen > c.wal_archive.len { break; }
        let flsn = binary::u64le(c.wal_archive[..], off + 12);
        if c.require_s3_ack_for_rotate && flsn > c.s3_acked_lsn { break; }
        last_dropped_lsn = flsn;
        last_dropped_crc = binary::u32le(c.wal_archive[..], off + 32);
        off += flen;
    }
    if off <= 0 { return; }
    let rem = c.wal_archive.len - off;
    if rem > 0 {
        copy_from(c.wal_archive[..rem], c.wal_archive[off..off + rem]);
    }
    c.wal_archive.pop_n(off);
    c.wal_archive_base_lsn = last_dropped_lsn;
    c.wal_archive_base_crc = last_dropped_crc;
}

fn put<D>(c: GforkCore&, dev: D&, s: sim::Sim&, table_id: u8, key: const u8[:], val: const u8[:], ts: u64 = 0) -> u64, bool {
    if !enqueue_put(c, 0, table_id, key, val, ts) { return 0, false; }
    let r = commit_batch(c, dev, s);
    return r.last_lsn, r.ok;
}

fn put_overlap<D, F>(c: GforkCore&, dev: D&, s: sim::Sim&, table_id: u8, key: const u8[:], val: const u8[:], ts: u64 = 0) -> u64, bool {
    if !enqueue_put(c, 0, table_id, key, val, ts) { return 0, false; }
    let r = commit_batch_overlap(c, dev, s) { F(); };
    return r.last_lsn, r.ok;
}

fn del<D>(c: GforkCore&, dev: D&, s: sim::Sim&, table_id: u8, key: const u8[:], ts: u64 = 0) -> u64, bool {
    if !enqueue_del(c, 0, table_id, key, ts) { return 0, false; }
    let r = commit_batch(c, dev, s);
    return r.last_lsn, r.ok;
}

fn advance_cursor<D>(c: GforkCore&, dev: D&, s: sim::Sim&, group: const u8[:], acked_lsn: u64, ts_ms: u64 = 0) -> u64, bool {
    if !enqueue_cursor_advance(c, 0, group, acked_lsn, ts_ms) { return 0, false; }
    let r = commit_batch(c, dev, s);
    return r.last_lsn, r.ok;
}

// ============================================================================
// 5. 3-Zone Hybrid Log Transitions (Hot -> Warm -> Cold O_DIRECT BLAKE3)
// ============================================================================

fn freeze_warm(c: GforkCore&) {
    for e in c.hot_log { c.warm_log.push(e); }
    c.hot_log.clear();
    bounds_freeze_warm(c.bounds);
}

fn encode_cold_segment(seg_id: u64, entries: const KvRec[:], arena: const u8[:], out: u8[>..]&) -> ColdSegDesc {
    out.clear();
    out.resize(COLD_SEG_HDR, 0);
    var min_lsn: u64 = 0;
    var max_lsn: u64 = 0;
    for e in entries {
        if min_lsn == 0 || e.lsn < min_lsn { min_lsn = e.lsn; }
        if e.lsn > max_lsn { max_lsn = e.lsn; }
        let p = out.len;
        out.resize(p + 24, 0);
        out[p + 0] = e.table_id;
        out[p + 1] = ((if e.deleted { 1 } else { 0 }) | (if e.is_delta { 2 } else { 0 })) as! u8;
        binary::put_u16le(out[..], p + 2, e.k_len as! u16);
        binary::put_u32le(out[..], p + 4, e.v_len as! u32);
        binary::put_u64le(out[..], p + 8, e.lsn);
        binary::put_u64le(out[..], p + 16, e.ts);
        out.append(arena[e.k_off..e.k_off + e.k_len]);
        out.append(arena[e.v_off..e.v_off + e.v_len]);
    }
    let payload_len = out.len;
    binary::put_u32le(out[..], 0, COLD_SEG_MAGIC);
    binary::put_u32le(out[..], 4, entries.len as! u32);
    binary::put_u64le(out[..], 8, seg_id);
    binary::put_u64le(out[..], 16, payload_len as u64);
    let aligned_len = ((payload_len + PAGE_SIZE - 1) / PAGE_SIZE) * PAGE_SIZE;
    // Stage 52B (`52B-NT1`): Stream BLAKE3 via `blake3::Hasher` in 64 KiB cache-warm chunks + zero-pad tail!
    var h = blake3::Hasher {};
    blake3::init(h);
    var off: i64 = 0;
    while off < payload_len {
        let take = min(65536, payload_len - off);
        blake3::update(h, out[off..off + take]);
        off += take;
    }
    if aligned_len > payload_len {
        out.resize(aligned_len, 0);
        blake3::update(h, out[payload_len..aligned_len]);
    }
    var digest: u8[32] = [0; 32];
    blake3::finalize(h, digest);
    return ColdSegDesc {
        seg_id: seg_id,
        min_lsn: min_lsn,
        max_lsn: max_lsn,
        disk_off: 0,
        disk_len: aligned_len as! u32,
        rec_count: entries.len as! u32,
        digest: digest,
    };
}

// Verifies BLAKE3-256 digest of a raw Cold segment and decodes entries into `out_recs` + `out_arena`.
fn decode_cold_segment(raw: const u8[:], expected_digest: const u8[32]&,
                       out_recs: KvRec[>..]&, out_arena: u8[>..]&) -> bool {
    out_recs.clear();
    out_arena.clear();
    if raw.len < COLD_SEG_HDR { return false; }
    let actual = blake3::hash(raw);
    if !blake3::digest_eq(actual, expected_digest) { return false; }
    var ok_hdr = false;
    var nrecs: i64 = 0;
    var payload_len: i64 = 0;
    match raw[0..COLD_SEG_HDR] {
        #bits(magic: u32le, n: u32le, sid: u64le, plen: u64le) => {
            ok_hdr = magic == COLD_SEG_MAGIC && (plen as i64) <= raw.len && (plen as i64) >= COLD_SEG_HDR;
            nrecs = n;
            payload_len = plen as i64;
        },
        _ => {},
    };
    if !ok_hdr { return false; }
    var pos: i64 = COLD_SEG_HDR;
    for _ in 0..nrecs {
        if pos + 24 > payload_len { return false; }
        var tid: u8 = 0;
        var del_b: u8 = 0;
        var kl: i64 = 0;
        var vl: i64 = 0;
        var lsn: u64 = 0;
        var ts: u64 = 0;
        match raw[pos..pos + 24] {
            #bits(t: u8, d: u8, k: u16le, v: u32le, l: u64le, tm: u64le) => {
                tid = t;
                del_b = d;
                kl = k;
                vl = v;
                lsn = l;
                ts = tm;
            },
            _ => { return false; },
        };
        pos += 24;
        if pos + kl + vl > payload_len { return false; }
        let ko = out_arena.len;
        out_arena.append(raw[pos..pos + kl]);
        pos += kl;
        let vo = out_arena.len;
        out_arena.append(raw[pos..pos + vl]);
        pos += vl;
        out_recs.push(KvRec {
            table_id: tid,
            deleted: (del_b & 1) != 0,
            is_delta: (del_b & 2) != 0,
            lsn: lsn,
            ts: ts,
            epoch: 0,
            k_off: ko,
            k_len: kl,
            v_off: vo,
            v_len: vl,
            next: -1,
            active: true,
        });
    }
    return true;
}

// Direct offset probe inside a BLAKE3-verified Cold segment buffer (`0` full-segment decode).
// Returns `(matched, deleted, is_delta, lsn)`; appends value/delta into `out_val` when `matched && !deleted`.
fn cold_probe_record_at_ext(raw: const u8[:], off: i64, table_id: u8, key: const u8[:],
                            out_val: u8[>..]&) -> bool, bool, bool, u64 {
    if off < COLD_SEG_HDR || off + 24 > raw.len { return false, false, false, 0; }
    var tid: u8 = 0;
    var del_b: u8 = 0;
    var kl: i64 = 0;
    var vl: i64 = 0;
    var lsn: u64 = 0;
    match raw[off..off + 24] {
        #bits(t: u8, d: u8, k: u16le, v: u32le, l: u64le, _tm: u64le) => {
            tid = t;
            del_b = d;
            kl = k;
            vl = v;
            lsn = l;
        },
        _ => { return false, false, false, 0; },
    };
    let kstart = off + 24;
    if kstart + kl + vl > raw.len { return false, false, false, 0; }
    if tid != table_id || kl != key.len { return false, false, false, 0; }
    if raw[kstart..kstart + kl] != key { return false, false, false, 0; }
    if (del_b & 1) != 0 { return true, true, false, lsn; }
    if vl > 0 { out_val.append(raw[kstart + kl..kstart + kl + vl]); }
    return true, false, (del_b & 2) != 0, lsn;
}

fn cold_probe_record_at(raw: const u8[:], off: i64, table_id: u8, key: const u8[:],
                        out_val: u8[>..]&) -> bool, bool {
    let m, d, _, _ = cold_probe_record_at_ext(raw, off, table_id, key, out_val);
    return m, d;
}

// Records 128-bit Bloom + BinaryFuse8 (>=32 keys), Eytzinger directory, per-4KiB page CRC32Cs, & `ColdSegMeta`.
fn cold_index_record(c: GforkCore&, si: i64, seg_id: u64, entries: const KvRec[:], arena: const u8[:],
                     raw_seg: const u8[:] = "") {
    if si < 0 || seg_id == 0 { return; }
    if c.cold_idx.len <= si {
        c.cold_idx.resize(si + 1, ColdSegIndex {});
    }
    if c.cold_meta.len <= si {
        c.cold_meta.resize(si + 1, ColdSegMeta {});
    }
    var blo: u64 = 0;
    var bhi: u64 = 0;
    let n = entries.len;
    var hs: u64[>..] = [];
    var os: u32[>..] = [];
    var pos: i64 = COLD_SEG_HDR;
    var min_ts: u64 = 0;
    var max_ts: u64 = 0;
    var max_exp: u64 = 0;
    var has_perm = false;
    var tmask: u64 = 0;
    var min_k_i: i64 = -1;
    var max_k_i: i64 = -1;
    for i in 0..n {
        if pos > 4294967295 { return; }
        let e = entries[i];
        let ek = arena[e.k_off..e.k_off + e.k_len];
        tmask |= (1 as u64) << (e.table_id & 63);
        if e.expire_ts == 0 { has_perm = true; }
        if min_ts == 0 || e.ts < min_ts { min_ts = e.ts; }
        if e.ts > max_ts { max_ts = e.ts; }
        if e.expire_ts > max_exp { max_exp = e.expire_ts; }
        if min_k_i < 0 || binary::bytes_cmp(ek, arena[entries[min_k_i].k_off..entries[min_k_i].k_off + entries[min_k_i].k_len]) < 0 { min_k_i = i; }
        if max_k_i < 0 || binary::bytes_cmp(ek, arena[entries[max_k_i].k_off..entries[max_k_i].k_off + entries[max_k_i].k_len]) > 0 { max_k_i = i; }
        let kh = key_hash64(e.table_id, ek);
        let b0, b1 = cold_bloom_bits(kh);
        blo |= b0;
        bhi |= b1;
        hs.push(kh);
        os.push(pos as! u32);
        pos += 24 + e.k_len + e.v_len;
    }
    var mko: i64 = 0; var mkl: i64 = 0;
    var xko: i64 = 0; var xkl: i64 = 0;
    if min_k_i >= 0 {
        let me = entries[min_k_i];
        mko = c.cold_meta_arena.len; mkl = me.k_len;
        c.cold_meta_arena.append(arena[me.k_off..me.k_off + me.k_len]);
    }
    if max_k_i >= 0 {
        let xe = entries[max_k_i];
        xko = c.cold_meta_arena.len; xkl = xe.k_len;
        c.cold_meta_arena.append(arena[xe.k_off..xe.k_off + xe.k_len]);
    }
    c.cold_meta[si] = ColdSegMeta {
        seg_id: seg_id, min_ts: min_ts, max_ts: max_ts, max_expire_ts: max_exp,
        has_permanent: has_perm, table_mask: tmask,
        min_k_off: mko, min_k_len: mkl, max_k_off: xko, max_k_len: xkl,
    };
    // Shell sort `(hs, os)` by `(hash asc, offset asc)` so equal-hash lookups scan newest offset first.
    var gap = n >> 1;
    while gap > 0 {
        for i in gap..n {
            let kh = hs[i];
            let of = os[i];
            var j = i;
            while j >= gap && (hs[j - gap] > kh || (hs[j - gap] == kh && os[j - gap] > of)) {
                hs[j] = hs[j - gap];
                os[j] = os[j - gap];
                j -= gap;
            }
            hs[j] = kh;
            os[j] = of;
        }
        gap >>= 1;
    }
    let dir_off = c.cold_dir_hash.len;
    for i in 0..n {
        c.cold_dir_hash.push(hs[i]);
        c.cold_dir_off.push(os[i]);
    }
    var eyt_off: i64 = -1;
    var fuse_desc = bits::BinaryFuseDesc {};
    if n >= 32 {
        eyt_off = c.cold_dir_eyt_h.len;
        c.cold_dir_eyt_h.resize(eyt_off + n + 1, 0);
        c.cold_dir_eyt_idx.resize(eyt_off + n + 1, 0);
        var e_idx: i64 = 0;
        eytzinger_place_u64_idx(
            hs[..],
            c.cold_dir_eyt_h[eyt_off..eyt_off + n + 1],
            c.cold_dir_eyt_idx[eyt_off..eyt_off + n + 1],
            1, e_idx
        );
        // Build BinaryFuse8 (`0.39%` FPR vs saturating 128b Bloom); `bf8_append_slab` deduplicates internally.
        var tmp_fd: bits::BinaryFuseDesc[>..] = [];
        if bits::bf8_append_slab(hs[..], tmp_fd, c.cold_fuse_fp) && tmp_fd.len == 1 {
            fuse_desc = tmp_fd[0];
        }
    }
    var pcrc_off: i64 = -1;
    var pcnt: i64 = 0;
    if raw_seg.len >= PAGE_SIZE && (raw_seg.len & (PAGE_SIZE - 1)) == 0 {
        pcnt = raw_seg.len / PAGE_SIZE;
        pcrc_off = c.cold_page_crcs.len;
        for pg in 0..pcnt {
            let p0 = pg * PAGE_SIZE;
            c.cold_page_crcs.push(crc32c(raw_seg[p0..p0 + PAGE_SIZE], 0));
        }
    }
    c.cold_idx[si] = ColdSegIndex {
        seg_id: seg_id,
        bloom_lo: blo,
        bloom_hi: bhi,
        dir_off: dir_off,
        dir_len: n,
        eyt_off: eyt_off,
        fuse: fuse_desc,
        page_crc_off: pcrc_off,
        page_cnt: pcnt,
    };
}

pure fn cold_idx_may_contain(c: const GforkCore&, idx: const ColdSegIndex&,
                             kh: u64, b_lo: u64, b_hi: u64) -> bool {
    if (idx.bloom_lo & b_lo) != b_lo || (idx.bloom_hi & b_hi) != b_hi { return false; }
    if idx.fuse.fp_len > 0 {
        return bits::bf8_slab_contains(idx.fuse, c.cold_fuse_fp[..], kh);
    }
    return true;
}

// 53C-CROSS-PILLAR-TRANSPLANTS (T4): Folds per-page 4 KiB CRC32Cs into the full segment
// CRC32C in O(pages) (`<10 ns/page`) via GF(2) `crc32::crc32c_combine_4k` (0 raw-segment re-read!).
pure fn cold_seg_crc32c_from_pages(c: const GforkCore&, idx: const ColdSegIndex&) -> u32, bool {
    if idx.page_crc_off < 0 || idx.page_cnt <= 0 || idx.page_crc_off > c.cold_page_crcs.len ||
       idx.page_cnt > c.cold_page_crcs.len - idx.page_crc_off {
        return 0, false;
    }
    var acc = c.cold_page_crcs[idx.page_crc_off];
    for p in 1..idx.page_cnt {
        acc = crc32::crc32c_combine_4k(acc, c.cold_page_crcs[idx.page_crc_off + p]);
    }
    return acc, true;
}

pure inline fn cold_page_key(seg_id: u64, page_idx: i64) -> u64 {
    return (seg_id << 24) | ((page_idx as! u64) & 0xFFFFFF);
}

// Reads ONE 4 KiB Cold page via `ScanBlindCache4Way` + CRC32C verify (512x fewer bytes & 1,158x faster verify!).
// Gates cache lookup/admit strictly to injective `(seg_id < 2^40, page_idx < 2^24)` domain (0 cross-seg collisions!).
fn cold_read_page<D>(c: GforkCore&, dev: D&, s: sim::Sim&, desc: const ColdSegDesc&,
                     idx: const ColdSegIndex&, page_idx: i64, pg_out: u8[>..]&) -> bool {
    pg_out.clear();
    if idx.page_crc_off < 0 || page_idx < 0 || page_idx >= idx.page_cnt ||
       idx.page_crc_off + page_idx >= c.cold_page_crcs.len { return false; }
    let cacheable = desc.seg_id < ((1 as u64) << 40) && page_idx < 16777216;
    if cacheable {
        if c.cold_page_cache.capacity == 0 {
            ilp::cache4_init(c.cold_page_cache, 64);
        }
        let need_slab = c.cold_page_cache.capacity * PAGE_SIZE;
        if c.cold_page_slab.len < need_slab { c.cold_page_slab.resize(need_slab, 0); }
        let pkey = cold_page_key(desc.seg_id, page_idx);
        let hit_slot = ilp::cache4_lookup(c.cold_page_cache, pkey);
        if hit_slot >= 0 {
            let base = hit_slot * PAGE_SIZE;
            pg_out.append(c.cold_page_slab[base..base + PAGE_SIZE]);
            c.cold_page_hits += 1;
            return true;
        }
    }
    c.cold_page_reads += 1;
    let rr = bio_read(dev, s, (desc.disk_off as i64) + page_idx * PAGE_SIZE, PAGE_SIZE, pg_out);
    if !storage_sim::io_ok(rr) || rr.bytes != PAGE_SIZE || pg_out.len != PAGE_SIZE { pg_out.clear(); return false; }
    if crc32c(pg_out[..], 0) != c.cold_page_crcs[idx.page_crc_off + page_idx] {
        pg_out.clear();
        return false;
    }
    if cacheable {
        let pkey = cold_page_key(desc.seg_id, page_idx);
        let aslot = ilp::cache4_admit(c.cold_page_cache, pkey);
        if aslot >= 0 {
            let base = aslot * PAGE_SIZE;
            for b in 0..PAGE_SIZE { c.cold_page_slab[base + b] = pg_out[b]; }
        }
    }
    return true;
}

// Serves 4 KiB Cold page `page_idx` from a pre-verified batched slab (`batch_pgs` sorted ascending) with 0 extra I/O,
// falling back to `cold_read_page` for pre-cached pages or multi-page continuation pages.
fn cold_read_page_or_batch<D>(c: GforkCore&, dev: D&, s: sim::Sim&, desc: const ColdSegDesc&,
                              idx: const ColdSegIndex&, page_idx: i64,
                              batch_pgs: const i64[:], batch_slab: const u8[:],
                              pg_out: u8[>..]&) -> bool {
    if batch_pgs.len > 0 {
        var lo: i64 = 0;
        var hi: i64 = batch_pgs.len;
        while lo < hi {
            let mid = lo + ((hi - lo) >> 1);
            if batch_pgs[mid] < page_idx { lo = mid + 1; } else { hi = mid; }
        }
        if lo < batch_pgs.len && batch_pgs[lo] == page_idx {
            let base = lo * PAGE_SIZE;
            if base + PAGE_SIZE <= batch_slab.len {
                pg_out.clear();
                pg_out.append(batch_slab[base..base + PAGE_SIZE]);
                return true;
            }
        }
    }
    return cold_read_page(c, dev, s, desc, idx, page_idx, pg_out);
}

// Per-4 KiB CRC32C partial point probe at byte offset `off` inside Cold segment `desc` (handles page-straddling records!).
// Optional pre-verified `batch_pgs`/`batch_slab` eliminates redundant reads on uncached `mget` pages even under scan-blind cache eviction.
// Returns `(matched, deleted, is_delta, lsn, io_ok)`.
fn cold_probe_record_partial_batched<D>(c: GforkCore&, dev: D&, s: sim::Sim&, desc: const ColdSegDesc&,
                                        idx: const ColdSegIndex&, off: i64, table_id: u8, key: const u8[:],
                                        batch_pgs: const i64[:], batch_slab: const u8[:],
                                        out_val: u8[>..]&) -> bool, bool, bool, u64, bool {
    let seg_len = desc.disk_len as i64;
    if off < COLD_SEG_HDR || off + 24 > seg_len { return false, false, false, 0, false; }
    let first_pg = off / PAGE_SIZE;
    let pg_rel = off - first_pg * PAGE_SIZE;
    var pg0: u8[>..] = [];
    if !cold_read_page_or_batch(c, dev, s, desc, idx, first_pg, batch_pgs, batch_slab, pg0) {
        return false, false, false, 0, false;
    }
    var pg1: u8[>..] = [];
    var have_pg1 = false;
    var hdr24: u8[24] = [0; 24];
    if pg_rel + 24 <= PAGE_SIZE {
        for b in 0..24 { hdr24[b] = pg0[pg_rel + b]; }
    } else {
        if !cold_read_page_or_batch(c, dev, s, desc, idx, first_pg + 1, batch_pgs, batch_slab, pg1) {
            return false, false, false, 0, false;
        }
        have_pg1 = true;
        let p0_take = PAGE_SIZE - pg_rel;
        for b in 0..p0_take { hdr24[b] = pg0[pg_rel + b]; }
        for b in 0..(24 - p0_take) { hdr24[p0_take + b] = pg1[b]; }
    }
    var tid: u8 = 0;
    var del_b: u8 = 0;
    var kl: i64 = 0;
    var vl: i64 = 0;
    var lsn: u64 = 0;
    match hdr24[..] {
        #bits(t: u8, d: u8, k: u16le, v: u32le, l: u64le, _tm: u64le) => {
            tid = t; del_b = d; kl = k; vl = v; lsn = l;
        },
        _ => { return false, false, false, 0, false; },
    };
    if tid != table_id || kl != key.len { return false, false, false, 0, true; }
    let rec_end = off + 24 + kl + vl;
    if rec_end > seg_len { return false, false, false, 0, false; }
    // Fast 1-page path (99% of OLTP records: 1 single 4 KiB read/cache-hit, 0 extra allocations!).
    if pg_rel + 24 + kl + vl <= PAGE_SIZE {
        let ks = pg_rel + 24;
        if pg0[ks..ks + kl] != key { return false, false, false, 0, true; }
        if (del_b & 1) != 0 { return true, true, false, lsn, true; }
        if vl > 0 { out_val.append(pg0[ks + kl..ks + kl + vl]); }
        return true, false, (del_b & 2) != 0, lsn, true;
    }
    // Multi-page record path: assemble across verified 4 KiB pages `[first_pg..=end_pg]`.
    let end_pg = (rec_end - 1) / PAGE_SIZE;
    var span: u8[>..] = [];
    span.append(pg0[pg_rel..]);
    var pgn = first_pg + 1;
    var ptmp: u8[>..] = [];
    while pgn <= end_pg {
        if pgn == first_pg + 1 && have_pg1 {
            span.append(pg1[..]);
        } else {
            if !cold_read_page_or_batch(c, dev, s, desc, idx, pgn, batch_pgs, batch_slab, ptmp) {
                return false, false, false, 0, false;
            }
            span.append(ptmp[..]);
        }
        pgn += 1;
    }
    if span[24..24 + kl] != key { return false, false, false, 0, true; }
    if (del_b & 1) != 0 { return true, true, false, lsn, true; }
    if vl > 0 { out_val.append(span[24 + kl..24 + kl + vl]); }
    return true, false, (del_b & 2) != 0, lsn, true;
}

fn cold_probe_record_partial<D>(c: GforkCore&, dev: D&, s: sim::Sim&, desc: const ColdSegDesc&,
                                idx: const ColdSegIndex&, off: i64, table_id: u8, key: const u8[:],
                                out_val: u8[>..]&) -> bool, bool, bool, u64, bool {
    let empty_pgs: i64[0] = [];
    let empty_slab: u8[0] = [];
    return cold_probe_record_partial_batched(c, dev, s, desc, idx, off, table_id, key,
                                             empty_pgs[..], empty_slab[..], out_val);
}

// Compacts surviving `ColdSegIndex`, `ColdSegMeta`, Eytzinger, `BinaryFuse8`, and page-CRC tables in place
// so `gc_cold_extents`, `gc_cold_extents_by_meta`, & `recover` NEVER wipe surviving segment metadata!
fn cold_compact_indexes(c: GforkCore&, kept_old_idxs: const i64[:]) {
    let n_new = kept_old_idxs.len;
    var n_idx: ColdSegIndex[>..] = [];
    var n_meta: ColdSegMeta[>..] = [];
    var n_marena: u8[>..] = [];
    var n_dhash: u64[>..] = [];
    var n_doff: u32[>..] = [];
    var n_eyth: u64[>..] = [];
    var n_eyti: u32[>..] = [];
    var n_ffp: u8[>..] = [];
    var n_pcrcs: u32[>..] = [];
    n_idx.resize(n_new, ColdSegIndex {});
    n_meta.resize(n_new, ColdSegMeta {});
    for ni in 0..n_new {
        let oi = kept_old_idxs[ni];
        if oi < 0 { continue; }
        if oi < c.cold_meta.len && c.cold_meta[oi].seg_id != 0 {
            var m = c.cold_meta[oi];
            if m.min_k_len > 0 && m.min_k_off >= 0 && m.min_k_off + m.min_k_len <= c.cold_meta_arena.len {
                let nmo = n_marena.len;
                n_marena.append(c.cold_meta_arena[m.min_k_off..m.min_k_off + m.min_k_len]);
                m.min_k_off = nmo;
            } else { m.min_k_off = 0; m.min_k_len = 0; }
            if m.max_k_len > 0 && m.max_k_off >= 0 && m.max_k_off + m.max_k_len <= c.cold_meta_arena.len {
                let nxo = n_marena.len;
                n_marena.append(c.cold_meta_arena[m.max_k_off..m.max_k_off + m.max_k_len]);
                m.max_k_off = nxo;
            } else { m.max_k_off = 0; m.max_k_len = 0; }
            n_meta[ni] = m;
        }
        if oi < c.cold_idx.len && c.cold_idx[oi].seg_id != 0 {
            var ix = c.cold_idx[oi];
            if ix.dir_len > 0 && ix.dir_off >= 0 && ix.dir_off + ix.dir_len <= c.cold_dir_hash.len {
                let ndo = n_dhash.len;
                for k in 0..ix.dir_len {
                    n_dhash.push(c.cold_dir_hash[ix.dir_off + k]);
                    n_doff.push(c.cold_dir_off[ix.dir_off + k]);
                }
                ix.dir_off = ndo;
            } else { ix.dir_off = 0; ix.dir_len = 0; }
            if ix.eyt_off >= 0 && ix.dir_len > 0 && ix.eyt_off + ix.dir_len + 1 <= c.cold_dir_eyt_h.len {
                let neo = n_eyth.len;
                for k in 0..(ix.dir_len + 1) {
                    n_eyth.push(c.cold_dir_eyt_h[ix.eyt_off + k]);
                    n_eyti.push(c.cold_dir_eyt_idx[ix.eyt_off + k]);
                }
                ix.eyt_off = neo;
            } else { ix.eyt_off = -1; }
            if ix.fuse.fp_len > 0 && ix.fuse.fp_off >= 0 && ix.fuse.fp_off + ix.fuse.fp_len <= c.cold_fuse_fp.len {
                let nfo = n_ffp.len;
                n_ffp.append(c.cold_fuse_fp[ix.fuse.fp_off..ix.fuse.fp_off + ix.fuse.fp_len]);
                ix.fuse.fp_off = nfo;
            } else { ix.fuse = bits::BinaryFuseDesc {}; }
            if ix.page_crc_off >= 0 && ix.page_cnt > 0 && ix.page_crc_off + ix.page_cnt <= c.cold_page_crcs.len {
                let npo = n_pcrcs.len;
                for k in 0..ix.page_cnt { n_pcrcs.push(c.cold_page_crcs[ix.page_crc_off + k]); }
                ix.page_crc_off = npo;
            } else { ix.page_crc_off = -1; ix.page_cnt = 0; }
            n_idx[ni] = ix;
        }
    }
    c.cold_idx.clear(); for x in n_idx { c.cold_idx.push(x); }
    c.cold_meta.clear(); for x in n_meta { c.cold_meta.push(x); }
    c.cold_meta_arena.clear(); c.cold_meta_arena.append(n_marena[..]);
    c.cold_dir_hash.clear(); for x in n_dhash { c.cold_dir_hash.push(x); }
    c.cold_dir_off.clear(); for x in n_doff { c.cold_dir_off.push(x); }
    c.cold_dir_eyt_h.clear(); for x in n_eyth { c.cold_dir_eyt_h.push(x); }
    c.cold_dir_eyt_idx.clear(); for x in n_eyti { c.cold_dir_eyt_idx.push(x); }
    c.cold_fuse_fp.clear(); c.cold_fuse_fp.append(n_ffp[..]);
    c.cold_page_crcs.clear(); for x in n_pcrcs { c.cold_page_crcs.push(x); }
    ilp::cache4_clear(c.cold_page_cache);
}

// Evaluates Stardust-style `max_lag_lsn` / `max_lag_ms` health bounds for named cursors
// and returns the effective retention watermark (unhealthy lagging cursors are shed!).
fn update_cursor_health_and_pin(c: GforkCore&) -> u64 {
    var pin = c.bounds.tail;
    for i in 0..c.cursors.len {
        let lag_lsn = if c.bounds.tail > c.cursors[i].acked_lsn { c.bounds.tail - c.cursors[i].acked_lsn } else { 0 };
        let lag_ms = if c.now_ms > c.cursors[i].updated_ms { c.now_ms - c.cursors[i].updated_ms } else { 0 };
        if lag_lsn > c.cfg.max_lag_lsn || lag_ms > c.cfg.max_lag_ms {
            c.cursors[i].unhealthy = true;
        } else {
            c.cursors[i].unhealthy = false;
            if c.cursors[i].acked_lsn < pin { pin = c.cursors[i].acked_lsn; }
        }
    }
    return pin;
}

fn compact_rec_log(recs: KvRec[>..]&, old_arena: const u8[:], na: u8[>..]&) {
    for i in 0..recs.len {
        let r = recs[i];
        let ko = na.len;
        if r.k_len > 0 { na.append(old_arena[r.k_off..r.k_off + r.k_len]); }
        let vo = na.len;
        if r.v_len > 0 { na.append(old_arena[r.v_off..r.v_off + r.v_len]); }
        recs[i].k_off = ko;
        recs[i].v_off = vo;
    }
}

// Reclaims Cold-flushed Hot nodes whose LIVE epoch is strictly older than active MVCC readers,
// and compacts `kv_arena`/`hot_nodes` via live-watermark compaction once unpinned.
fn compact_arena(c: GforkCore&, min_bytes: i64 = 4096) -> i64 {
    if c.epochs.active_readers != 0 || c.kv_arena.len < min_bytes { return 0; }
    var live_bytes: i64 = 0;
    for r in c.hot_nodes {
        if r.active { live_bytes += r.k_len + r.v_len; }
    }
    for r in c.hot_log { live_bytes += r.k_len + r.v_len; }
    for r in c.warm_log { live_bytes += r.k_len + r.v_len; }
    for r in c.deferred_evict { live_bytes += r.k_len + r.v_len; }
    if live_bytes * 2 > c.kv_arena.len { return 0; }
    let old_len = c.kv_arena.len;
    var na: u8[>..] = [];
    var new_hot: KvRec[>..] = [];
    c.hot_buckets.clear();
    for i in 0..c.hot_nodes.len {
        var r = c.hot_nodes[i];
        if !r.active { continue; }
        let ko = na.len;
        if r.k_len > 0 { na.append(c.kv_arena[r.k_off..r.k_off + r.k_len]); }
        let vo = na.len;
        if r.v_len > 0 { na.append(c.kv_arena[r.v_off..r.v_off + r.v_len]); }
        r.k_off = ko;
        r.v_off = vo;
        let kh = key_hash64(r.table_id, na[ko..ko + r.k_len], c.hash_seed);
        let idx = new_hot.len;
        c.hot_buckets.with_entry(kh, -1) { head, _ =>
            r.next = head;
            head = idx;
        };
        new_hot.push(r);
    }
    c.hot_nodes.clear();
    for r in new_hot { c.hot_nodes.push(r); }
    compact_rec_log(c.hot_log, c.kv_arena[..], na);
    compact_rec_log(c.warm_log, c.kv_arena[..], na);
    compact_rec_log(c.deferred_evict, c.kv_arena[..], na);
    secure_zero(c.kv_arena[..]);
    if old_len > 65536 && na.len * 4 <= old_len {
        c.kv_arena = copy(na);
    } else {
        c.kv_arena.clear();
        c.kv_arena.append(na[..]);
    }
    c.arena_gen += 1;
    return if old_len > c.kv_arena.len { old_len - c.kv_arena.len } else { 0 };
}

fn reclaim_epochs(c: GforkCore&) {
    let evict_before = if c.epochs.active_readers == 0 {
        c.epochs.current_epoch + 1
    } else {
        c.epochs.min_pinned_epoch
    };
    var still_pinned: KvRec[>..] = [];
    for e in c.deferred_evict {
        let hi = arena_index_find(c.hot_buckets, c.hot_nodes[..], c.kv_arena[..],
                                  e.table_id, c.kv_arena[e.k_off..e.k_off + e.k_len], false, c.hash_seed);
        if hi < 0 || c.hot_nodes[hi].lsn > c.bounds.head { continue; }
        if c.hot_nodes[hi].epoch < evict_before {
            c.hot_nodes[hi].active = false;
            if c.hot_active_count > 0 { c.hot_active_count -= 1; }
            c.epochs.reclaimed_count += 1;
        } else {
            still_pinned.push(e);
        }
    }
    c.deferred_evict.clear();
    for e in still_pinned { c.deferred_evict.push(e); }

    if c.hot_active_count == 0 && c.hot_log.len == 0 && c.warm_log.len == 0 &&
       c.deferred_evict.len == 0 && c.epochs.active_readers == 0 {
        if c.kv_arena.len > 0 {
            secure_zero(c.kv_arena[..]);
            c.kv_arena.clear();
            c.arena_gen += 1;
        }
        c.hot_nodes.clear();
        c.hot_buckets.clear();
        return;
    }
    let _ = compact_arena(c, 4096);
}

// Flushes Warm Read-Only Immutable RAM to a Cold `O_DIRECT` BLAKE3-256 segment, flips the A/B
// CP-203: Crash-atomic Cold-extent GC behind `s3_acked_lsn` — NEVER overwrites live superblock-
// referenced disk extents! Drops leading segments with `max_lsn <= c.s3_acked_lsn` atomically via
// A/B superblock flip, resetting `cold_next_off = cold_base` once all Cold segments are reclaimed.
fn gc_cold_extents<D>(c: GforkCore&, dev: D&, s: sim::Sim&) -> i64 {
    if c.s3_acked_lsn == 0 || c.cold_segs.len == 0 { return 0; }
    let cold_base = (WAL_START_OFF + c.cfg.wal_zone_bytes) as u64;
    var drop_n: i64 = 0;
    var freed_bytes: i64 = 0;
    while drop_n < c.cold_segs.len && c.cold_segs[drop_n].max_lsn <= c.s3_acked_lsn {
        freed_bytes += c.cold_segs[drop_n].disk_len as i64;
        drop_n += 1;
    }
    if drop_n == 0 { return 0; }
    let rem_n = c.cold_segs.len - drop_n;
    var saved_segs: ColdSegDesc[>..] = [];
    for seg in c.cold_segs { saved_segs.push(seg); }
    let saved_next = c.cold_next_off;
    let saved_epoch = c.cold_segs_epoch;
    if rem_n == 0 {
        c.cold_segs.clear();
        c.cold_next_off = max(cold_base, c.oob_high_water);
    } else {
        // Crash-safe: drop only reclaimed prefix metadata without overwriting surviving live extents!
        var kept: ColdSegDesc[>..] = [];
        for si in drop_n..c.cold_segs.len { kept.push(c.cold_segs[si]); }
        c.cold_segs.clear();
        for seg in kept { c.cold_segs.push(seg); }
    }
    c.cold_segs_epoch += 1;
    if !write_superblock_durable(c, dev, s) {
        c.cold_segs.clear();
        for seg in saved_segs { c.cold_segs.push(seg); }
        c.cold_next_off = saved_next;
        c.cold_segs_epoch = saved_epoch;
        return 0;
    }
    var kept_old: i64[>..] = [];
    for si in drop_n..saved_segs.len { kept_old.push(si); }
    cold_compact_indexes(c, kept_old[..]);
    c.cold_gc_reclaimed_segs += drop_n;
    c.cold_gc_reclaimed_bytes += freed_bytes;
    return drop_n;
}

// Stage 52B (`CP-205`): O(1) TTL / `drop_chunks` / `OP_RANGE_DEL` Cold extent reclamation!
// Drops any Cold segment whose `(max_expire_ts > 0 && max_expire_ts <= now_ts)`, `max_ts < cutoff_ts`,
// or `[min_key, max_key]` is strictly covered by an `OP_RANGE_DEL` with `rd.lsn > seg.max_lsn`!
fn gc_cold_extents_by_meta<D>(c: GforkCore&, dev: D&, s: sim::Sim&,
                              now_ts: u64, drop_before_ts: u64, table_id_rd: u8 = 0) -> i64 {
    if c.cold_segs.len == 0 { return 0; }
    var keep: ColdSegDesc[>..] = [];
    var keep_old: i64[>..] = [];
    var dropped: i64 = 0;
    var freed_bytes: i64 = 0;
    for si in 0..c.cold_segs.len {
        let seg = c.cold_segs[si];
        var should_drop = false;
        if si < c.cold_meta.len && c.cold_meta[si].seg_id == seg.seg_id {
            let cm = c.cold_meta[si];
            let has_internal = (cm.table_mask & ((1 as u64) << (CURSOR_TABLE_ID as u64))) != 0;
            if !has_internal {
                // TTL drop ONLY when NO permanent (`expire_ts == 0`) key resides in the segment!
                if now_ts > 0 && !cm.has_permanent && cm.max_expire_ts > 0 && cm.max_expire_ts <= now_ts { should_drop = true; }
                if !should_drop && drop_before_ts > 0 && cm.max_ts > 0 && cm.max_ts < drop_before_ts { should_drop = true; }
                if !should_drop && cm.min_k_len > 0 && cm.max_k_len > 0 {
                    let mink = c.cold_meta_arena[cm.min_k_off..cm.min_k_off + cm.min_k_len];
                    let maxk = c.cold_meta_arena[cm.max_k_off..cm.max_k_off + cm.max_k_len];
                    for rd in c.range_dels {
                        // Cross-table safety: ONLY drop iff the segment contains EXCLUSIVELY `rd.table_id` keys!
                        let only_rd_tbl = cm.table_mask == ((1 as u64) << ((rd.table_id & 63) as u64));
                        if only_rd_tbl && rd.table_id == table_id_rd && rd.lsn > seg.max_lsn {
                            let sk = c.range_del_arena[rd.s_off..rd.s_off + rd.s_len];
                            let ek = c.range_del_arena[rd.e_off..rd.e_off + rd.e_len];
                            if binary::bytes_cmp(mink, sk) >= 0 && binary::bytes_cmp(maxk, ek) < 0 {
                                should_drop = true;
                                break;
                            }
                        }
                    }
                }
            }
        }
        if should_drop {
            dropped += 1;
            freed_bytes += seg.disk_len as i64;
        } else {
            keep.push(seg);
            keep_old.push(si);
        }
    }
    if dropped == 0 { return 0; }
    var saved_segs: ColdSegDesc[>..] = [];
    for seg in c.cold_segs { saved_segs.push(seg); }
    let saved_next = c.cold_next_off;
    let saved_epoch = c.cold_segs_epoch;
    let cold_base = (WAL_START_OFF + c.cfg.wal_zone_bytes) as u64;
    c.cold_segs.clear();
    for seg in keep { c.cold_segs.push(seg); }
    if c.cold_segs.len == 0 { c.cold_next_off = max(cold_base, c.oob_high_water); }
    c.cold_segs_epoch += 1;
    if !write_superblock_durable(c, dev, s) {
        c.cold_segs.clear();
        for seg in saved_segs { c.cold_segs.push(seg); }
        c.cold_next_off = saved_next;
        c.cold_segs_epoch = saved_epoch;
        return 0;
    }
    cold_compact_indexes(c, keep_old[..]);
    c.cold_gc_reclaimed_segs += dropped;
    c.cold_gc_reclaimed_bytes += freed_bytes;
    return dropped;
}

// superblock durably, advances `flushed = head = ro`, and evicts unpinned cold entries from RAM!
fn flush_cold<D>(c: GforkCore&, dev: D&, s: sim::Sim&) -> bool {
    if c.warm_log.len == 0 {
        let saved_bounds = c.bounds;
        if c.bounds.head < c.bounds.ro {
            let _ = bounds_flush_cold(c.bounds, c.bounds.ro);
        }
        if !write_superblock_durable(c, dev, s) {
            c.bounds = saved_bounds;
            return false;
        }
        reclaim_epochs(c);
        let cursor_pin = update_cursor_health_and_pin(c);
        let new_ret = min(cursor_pin, c.bounds.head);
        if new_ret > c.min_retained_lsn { c.min_retained_lsn = new_ret; }
        return true;
    }
    var seg_bytes: u8[>..] = [];
    var desc = encode_cold_segment(c.next_seg_id, c.warm_log[..], c.kv_arena[..], seg_bytes);
    if (c.cold_next_off as i64) + seg_bytes.len > c.cfg.disk_cap_bytes {
        let _ = gc_cold_extents(c, dev, s);
        if (c.cold_next_off as i64) + seg_bytes.len > c.cfg.disk_cap_bytes {
            return false;
        }
    }
    desc.disk_off = c.cold_next_off;

    let wr = bio_write(dev, s, desc.disk_off as i64, seg_bytes[..]);
    if !storage_sim::io_ok(wr) { return false; }
    let fr = bio_fsync(dev, s);
    if !storage_sim::io_ok(fr) { return false; }

    let saved_bounds = c.bounds;
    let saved_seg_id = c.next_seg_id;
    let saved_epoch = c.cold_segs_epoch;
    c.cold_segs.push(desc);
    c.cold_segs_epoch += 1;
    c.cold_next_off += (seg_bytes.len as u64);
    c.next_seg_id += 1;
    let _ = bounds_flush_cold(c.bounds, c.bounds.ro);
    if !write_superblock_durable(c, dev, s) {
        c.cold_segs.pop();
        c.cold_segs_epoch = saved_epoch;
        c.bounds = saved_bounds;
        c.next_seg_id = saved_seg_id;
        return false;
    }

    cold_index_record(c, c.cold_segs.len - 1, desc.seg_id, c.warm_log[..], c.kv_arena[..], seg_bytes[..]);
    for e in c.warm_log { c.deferred_evict.push(e); }
    c.warm_log.clear();
    reclaim_epochs(c);

    let cursor_pin = update_cursor_health_and_pin(c);
    let new_ret = min(cursor_pin, c.bounds.head);
    if new_ret > c.min_retained_lsn { c.min_retained_lsn = new_ret; }
    return true;
}

// Crash-safe WAL zone rotation (Stage 34B):
// Precondition: caller has flushed all committed records to Cold (`bounds.flushed == bounds.tail`).
// Persists the superblock with `wal_tail_off = 0, last_crc = 0` AND all active durable cursors
// atomically inside the CRC32C-protected A/B superblock page FIRST, resets `wal_archive`/notices,
// then zeroes WAL page 0 + fsync. Strictly crash-atomic across every power-loss boundary!
// Persists active `CompactMmr` peaks (`"_mmr/peaks"`) and `OP_RANGE_DEL` tombstones (`"_rdel/spans"`)
// into a durable Cold segment on `CURSOR_TABLE_ID` (63) BEFORE `rotate_wal` zeroes the WAL zone!
fn persist_internal_cold_meta<D>(c: GforkCore&, dev: D&, s: sim::Sim&) -> bool {
    let need_mmr = c.tamper_evident && c.mmr.leaf_count > 0;
    let need_rd = c.range_dels.len > 0;
    if !need_mmr && !need_rd { return true; }
    var arena: u8[>..] = [];
    var recs: KvRec[>..] = [];
    if need_mmr {
        var peaks_buf: u8[>..] = [];
        blake3::mmr_encode_compact(c.mmr, peaks_buf);
        let ko = arena.len; arena.append("_mmr/peaks");
        let vo = arena.len; arena.append(peaks_buf[..]);
        recs.push(KvRec { table_id: CURSOR_TABLE_ID, lsn: c.bounds.tail, k_off: ko, k_len: 10, v_off: vo, v_len: peaks_buf.len, .. });
    }
    if need_rd {
        var rdbuf: u8[>..] = [];
        binary::write_u32le(rdbuf, c.range_dels.len as! u32);
        for rd in c.range_dels {
            rdbuf.push(rd.table_id);
            binary::write_u64le(rdbuf, rd.lsn);
            binary::write_u32le(rdbuf, rd.s_len as! u32);
            rdbuf.append(c.range_del_arena[rd.s_off..rd.s_off + rd.s_len]);
            binary::write_u32le(rdbuf, rd.e_len as! u32);
            rdbuf.append(c.range_del_arena[rd.e_off..rd.e_off + rd.e_len]);
        }
        let ko = arena.len; arena.append("_rdel/spans");
        let vo = arena.len; arena.append(rdbuf[..]);
        recs.push(KvRec { table_id: CURSOR_TABLE_ID, lsn: c.bounds.tail, k_off: ko, k_len: 11, v_off: vo, v_len: rdbuf.len, .. });
    }
    var seg_bytes: u8[>..] = [];
    var desc = encode_cold_segment(c.next_seg_id, recs[..], arena[..], seg_bytes);
    if (c.cold_next_off as i64) + seg_bytes.len > c.cfg.disk_cap_bytes { return false; }
    desc.disk_off = c.cold_next_off;
    let wr = bio_write(dev, s, desc.disk_off as i64, seg_bytes[..]);
    if !storage_sim::io_ok(wr) { return false; }
    let fr = bio_fsync(dev, s);
    if !storage_sim::io_ok(fr) { return false; }
    c.cold_segs.push(desc);
    c.cold_segs_epoch += 1;
    c.cold_next_off += seg_bytes.len as u64;
    c.next_seg_id += 1;
    c.has_internal_meta = true;
    cold_index_record(c, c.cold_segs.len - 1, desc.seg_id, recs[..], arena[..], seg_bytes[..]);
    return true;
}

fn rotate_wal<D>(c: GforkCore&, dev: D&, s: sim::Sim&) -> bool {
    if c.bounds.flushed < c.bounds.tail { return false; }
    if c.require_s3_ack_for_rotate && c.s3_acked_lsn < c.bounds.tail { return false; }
    let saved_segs_len = c.cold_segs.len;
    let saved_cold_next = c.cold_next_off;
    let saved_next_sid = c.next_seg_id;
    let saved_cold_ep = c.cold_segs_epoch;
    let saved_meta_flag = c.has_internal_meta;
    if !persist_internal_cold_meta(c, dev, s) { return false; }
    let saved_tail = c.wal_tail_off;
    let saved_crc = c.last_crc;
    let saved_seq = c.wal_page_seq;
    c.wal_tail_off = 0;
    c.last_crc = 0;
    c.wal_page_seq = 1;
    // Persist superblock with `wal_tail_off = 0` + all active cursors FIRST!
    if !write_superblock_durable(c, dev, s) {
        c.wal_tail_off = saved_tail;
        c.last_crc = saved_crc;
        c.wal_page_seq = saved_seq;
        if c.cold_segs.len > saved_segs_len {
            let _ = c.cold_segs.pop();
            if c.cold_idx.len > saved_segs_len { let _ = c.cold_idx.pop(); }
            if c.cold_meta.len > saved_segs_len { let _ = c.cold_meta.pop(); }
        }
        c.cold_next_off = saved_cold_next;
        c.next_seg_id = saved_next_sid;
        c.cold_segs_epoch = saved_cold_ep;
        c.has_internal_meta = saved_meta_flag;
        return false;
    }
    // Superblock committed durably -> immediately reset in-memory archive & prune notices so even
    // a subsequent zero-page I/O failure cannot mix pre-rotation and post-rotation archive frames!
    c.wal_archive.clear();
    c.wal_archive_base_lsn = c.bounds.flushed;
    c.wal_archive_base_crc = 0;
    c.wal_stream_base_lsn = c.bounds.flushed;
    c.wal_stream_pos = 0;
    c.notices.clear();
    c.notice_overflow.clear();
    if c.bounds.tail < U64_MAX && c.bounds.tail + 1 > c.min_retained_lsn {
        c.min_retained_lsn = c.bounds.tail + 1;
    }
    var zero_page: u8[4096] = [0; 4096];
    let wr = bio_write(dev, s, wal_zone_base(c), zero_page[..]);
    if !storage_sim::io_ok(wr) { return false; }
    let fr = bio_fsync(dev, s);
    return storage_sim::io_ok(fr);
}

// Durably advances the HybridLog LSN floor (e.g., after DR restore) without LSN regression.
// Precondition: all committed records are flushed to Cold (`bounds.flushed == bounds.tail`).
fn advance_lsn_floor<D>(c: GforkCore&, dev: D&, s: sim::Sim&, min_lsn: u64) -> bool {
    if min_lsn <= c.bounds.tail { return true; }
    if c.bounds.flushed < c.bounds.tail { return false; }
    let saved = c.bounds;
    let saved_gen = c.sb_gen;
    c.bounds = HybridLogBounds { flushed: min_lsn, head: min_lsn, ro: min_lsn, tail: min_lsn };
    if !rotate_wal(c, dev, s) {
        if c.sb_gen == saved_gen { c.bounds = saved; }
        return false;
    }
    return true;
}

// Point lookup across Hot -> Warm -> Cold `O_DIRECT` (BLAKE3-verified, never `mmap`!).
// Folds `OP_DELTA` chains onto evicted Cold bases & respects `OP_RANGE_DEL` tombstones!
// Returns `(found, io_ok)`: `io_ok == false` if a Cold segment failed BLAKE3 or disk read.
fn get<D>(c: GforkCore&, dev: D&, s: sim::Sim&, table_id: u8, key: const u8[:], out_val: u8[>..]&) -> bool, bool {
    out_val.clear();
    var pending_chains: u8[>..] = [];
    var pending_offs: i64[>..] = [];
    var pending_lens: i64[>..] = [];
    var found_hot_delta = false;
    var hot_delta_lsn: u64 = 0;

    let ep = pin_epoch(c.epochs);
    let hi = arena_index_find(c.hot_buckets, c.hot_nodes[..], c.kv_arena[..], table_id, key, false, c.hash_seed);
    if hi >= 0 {
        let rec = c.hot_nodes[hi];
        if is_range_deleted(c, table_id, key, rec.lsn) {
            unpin_epoch(c.epochs, ep);
            return false, true;
        }
        if !rec.is_delta {
            if !rec.deleted { out_val.append(c.kv_arena[rec.v_off..rec.v_off + rec.v_len]); }
            unpin_epoch(c.epochs, ep);
            return !rec.deleted, true;
        }
        pending_offs.push(pending_chains.len);
        pending_chains.append(c.kv_arena[rec.v_off..rec.v_off + rec.v_len]);
        pending_lens.push(rec.v_len);
        found_hot_delta = true;
        hot_delta_lsn = if rec.first_delta_lsn > 0 { rec.first_delta_lsn } else { rec.lsn };
    }
    var wi = c.warm_log.len - 1;
    while wi >= 0 {
        let e = c.warm_log[wi];
        if e.table_id == table_id && c.kv_arena[e.k_off..e.k_off + e.k_len] == key {
            if found_hot_delta && e.lsn >= hot_delta_lsn { wi -= 1; continue; }
            if is_range_deleted(c, table_id, key, e.lsn) {
                unpin_epoch(c.epochs, ep);
                if !found_hot_delta { return false, true; }
                break;
            }
            if !e.is_delta {
                var base_v: u8[>..] = [];
                if !e.deleted { base_v.append(c.kv_arena[e.v_off..e.v_off + e.v_len]); }
                unpin_epoch(c.epochs, ep);
                if found_hot_delta {
                    var folded: u8[>..] = [];
                    folded.append(base_v[..]);
                    var ci = pending_offs.len - 1;
                    while ci >= 0 {
                        var nxt: u8[>..] = [];
                        apply_delta_chain(folded[..], pending_chains[pending_offs[ci]..pending_offs[ci] + pending_lens[ci]], nxt);
                        folded.clear();
                        folded.append(nxt[..]);
                        ci -= 1;
                    }
                    out_val.append(folded[..]);
                    return true, true;
                }
                if !e.deleted { out_val.append(base_v[..]); }
                return !e.deleted, true;
            }
            pending_offs.push(pending_chains.len);
            pending_chains.append(c.kv_arena[e.v_off..e.v_off + e.v_len]);
            pending_lens.push(e.v_len);
            found_hot_delta = true;
            hot_delta_lsn = e.lsn;
        }
        wi -= 1;
    }
    unpin_epoch(c.epochs, ep);

    // Cold O_DIRECT read (newest segment to oldest) with 128-bit Bloom skip + O(log N) offset seek,
    // preserving full BLAKE3-256 verification on every disk read.
    let kh = key_hash64(table_id, key);
    let b_lo, b_hi = cold_bloom_bits(kh);
    var si = c.cold_segs.len - 1;
    var seg_buf: u8[>..] = [];
    var recs: KvRec[>..] = [];
    var s_arena: u8[>..] = [];
    var base_found = false;
    var base_buf: u8[>..] = [];
    while si >= 0 && !base_found {
        let desc = c.cold_segs[si];
        let has_idx = si < c.cold_idx.len && c.cold_idx[si].seg_id == desc.seg_id;
        if has_idx {
            let idx = c.cold_idx[si];
            if !cold_idx_may_contain(c, idx, kh, b_lo, b_hi) {
                c.cold_bloom_skips += 1;
                si -= 1;
                continue;
            }
            let lo, hi = cold_dir_find_range_idx(c.cold_dir_hash[..], c.cold_dir_eyt_h[..], c.cold_dir_eyt_idx[..], idx, kh);
            if lo >= hi {
                c.cold_bloom_skips += 1;
                si -= 1;
                continue;
            }
            let use_partial = idx.page_crc_off >= 0;
            if !use_partial {
                c.cold_disk_reads += 1;
                let rr = bio_read(dev, s, desc.disk_off as i64, desc.disk_len as i64, seg_buf);
                if !storage_sim::io_ok(rr) || rr.bytes < (desc.disk_len as i64) {
                    return false, false;
                }
                let actual = blake3::hash(seg_buf[..]);
                if !blake3::digest_eq(actual, desc.digest) { return false, false; }
            }
            var p = hi - 1;
            while p >= lo {
                let off = c.cold_dir_off[p] as i64;
                var tmp_v: u8[>..] = [];
                var matched = false; var deleted = false; var is_d = false; var r_lsn: u64 = 0;
                if use_partial {
                    let m, d, idl, lsn, iok = cold_probe_record_partial(c, dev, s, desc, idx, off, table_id, key, tmp_v);
                    if !iok { return false, false; }
                    matched = m; deleted = d; is_d = idl; r_lsn = lsn;
                } else {
                    let m, d, idl, lsn = cold_probe_record_at_ext(seg_buf[..], off, table_id, key, tmp_v);
                    matched = m; deleted = d; is_d = idl; r_lsn = lsn;
                }
                if matched {
                    if found_hot_delta && r_lsn >= hot_delta_lsn { p -= 1; continue; }
                    if is_range_deleted(c, table_id, key, r_lsn) {
                        base_found = true;
                        break;
                    }
                    if is_d {
                        pending_offs.push(pending_chains.len);
                        pending_chains.append(tmp_v[..]);
                        pending_lens.push(tmp_v.len);
                        found_hot_delta = true;
                        hot_delta_lsn = r_lsn;
                    } else {
                        if !deleted { base_buf.append(tmp_v[..]); }
                        base_found = true;
                        if !found_hot_delta {
                            if !deleted { out_val.append(base_buf[..]); }
                            return !deleted, true;
                        }
                        break;
                    }
                }
                p -= 1;
            }
            si -= 1;
            continue;
        }
        c.cold_disk_reads += 1;
        let rr = bio_read(dev, s, desc.disk_off as i64, desc.disk_len as i64, seg_buf);
        if !storage_sim::io_ok(rr) || rr.bytes < (desc.disk_len as i64) {
            return false, false;
        }
        if !decode_cold_segment(seg_buf[..], desc.digest, recs, s_arena) {
            return false, false;
        }
        cold_index_record(c, si, desc.seg_id, recs[..], s_arena[..], seg_buf[..]);
        var ei = recs.len - 1;
        while ei >= 0 {
            let e = recs[ei];
            if e.table_id == table_id && s_arena[e.k_off..e.k_off + e.k_len] == key {
                if found_hot_delta && e.lsn >= hot_delta_lsn { ei -= 1; continue; }
                if is_range_deleted(c, table_id, key, e.lsn) {
                    base_found = true;
                    break;
                }
                if e.is_delta {
                    pending_offs.push(pending_chains.len);
                    pending_chains.append(s_arena[e.v_off..e.v_off + e.v_len]);
                    pending_lens.push(e.v_len);
                    found_hot_delta = true;
                    hot_delta_lsn = e.lsn;
                } else {
                    if !e.deleted { base_buf.append(s_arena[e.v_off..e.v_off + e.v_len]); }
                    base_found = true;
                    if !found_hot_delta {
                        if !e.deleted { out_val.append(base_buf[..]); }
                        return !e.deleted, true;
                    }
                    break;
                }
            }
            ei -= 1;
        }
        si -= 1;
    }
    if found_hot_delta {
        var folded: u8[>..] = [];
        folded.append(base_buf[..]);
        var ci = pending_offs.len - 1;
        while ci >= 0 {
            var nxt: u8[>..] = [];
            apply_delta_chain(folded[..], pending_chains[pending_offs[ci]..pending_offs[ci] + pending_lens[ci]], nxt);
            folded.clear();
            folded.append(nxt[..]);
            ci -= 1;
        }
        out_val.append(folded[..]);
        return true, true;
    }
    return false, true;
}

// Returns the latest live LSN for `(table_id, key)` across Hot -> Warm -> Cold (`0` if absent/deleted/range-deleted).
fn get_lsn<D>(c: GforkCore&, dev: D&, s: sim::Sim&, table_id: u8, key: const u8[:]) -> u64, bool {
    let hi = arena_index_find(c.hot_buckets, c.hot_nodes[..], c.kv_arena[..], table_id, key, false, c.hash_seed);
    if hi >= 0 {
        let e = c.hot_nodes[hi];
        if e.deleted || is_range_deleted(c, table_id, key, e.lsn) { return 0, true; }
        return e.lsn, true;
    }
    var wi = c.warm_log.len - 1;
    while wi >= 0 {
        let e = c.warm_log[wi];
        if e.table_id == table_id && c.kv_arena[e.k_off..e.k_off + e.k_len] == key {
            if e.deleted || is_range_deleted(c, table_id, key, e.lsn) { return 0, true; }
            return e.lsn, true;
        }
        wi -= 1;
    }
    var seg_buf: u8[>..] = [];
    var recs: KvRec[>..] = [];
    var s_arena: u8[>..] = [];
    var dummy_v: u8[>..] = [];
    let kh = key_hash64(table_id, key);
    let b0, b1 = cold_bloom_bits(kh);
    var si = c.cold_segs.len - 1;
    while si >= 0 {
        let desc = c.cold_segs[si];
        if si < c.cold_idx.len && c.cold_idx[si].seg_id == desc.seg_id {
            let ci = c.cold_idx[si];
            if !cold_idx_may_contain(c, ci, kh, b0, b1) { c.cold_bloom_skips += 1; si -= 1; continue; }
            let lo, hi_i = cold_dir_find_range_idx(c.cold_dir_hash[..], c.cold_dir_eyt_h[..], c.cold_dir_eyt_idx[..], ci, kh);
            if lo >= hi_i { c.cold_bloom_skips += 1; si -= 1; continue; }
            let use_partial = ci.page_crc_off >= 0;
            if !use_partial {
                c.cold_disk_reads += 1;
                let rr = bio_read(dev, s, desc.disk_off as i64, desc.disk_len as i64, seg_buf);
                if !storage_sim::io_ok(rr) || rr.bytes < (desc.disk_len as i64) { return 0, false; }
                let actual = blake3::hash(seg_buf[..]);
                if !blake3::digest_eq(actual, desc.digest) { return 0, false; }
            }
            var di = hi_i - 1;
            while di >= lo {
                dummy_v.clear();
                var m = false; var del = false; var rlsn: u64 = 0;
                if use_partial {
                    let pm, pd, _, pl, iok = cold_probe_record_partial(c, dev, s, desc, ci, c.cold_dir_off[di] as i64, table_id, key, dummy_v);
                    if !iok { return 0, false; }
                    m = pm; del = pd; rlsn = pl;
                } else {
                    let pm, pd, _, pl = cold_probe_record_at_ext(seg_buf[..], c.cold_dir_off[di] as i64, table_id, key, dummy_v);
                    m = pm; del = pd; rlsn = pl;
                }
                if m {
                    if del || is_range_deleted(c, table_id, key, rlsn) { return 0, true; }
                    return rlsn, true;
                }
                di -= 1;
            }
            si -= 1;
            continue;
        }
        c.cold_disk_reads += 1;
        let rr = bio_read(dev, s, desc.disk_off as i64, desc.disk_len as i64, seg_buf);
        if !storage_sim::io_ok(rr) || rr.bytes < (desc.disk_len as i64) { return 0, false; }
        if !decode_cold_segment(seg_buf[..], desc.digest, recs, s_arena) { return 0, false; }
        cold_index_record(c, si, desc.seg_id, recs[..], s_arena[..], seg_buf[..]);
        var ei = recs.len - 1;
        while ei >= 0 {
            let e = recs[ei];
            if e.table_id == table_id && s_arena[e.k_off..e.k_off + e.k_len] == key {
                if e.deleted || is_range_deleted(c, table_id, key, e.lsn) { return 0, true; }
                return e.lsn, true;
            }
            ei -= 1;
        }
        si -= 1;
    }
    return 0, true;
}

// Convenience durable `OP_DELTA` & `OP_RANGE_DEL` single-op committers (`52B`).
fn put_delta<D>(c: GforkCore&, dev: D&, s: sim::Sim&, table_id: u8,
                key: const u8[:], delta_val: const u8[:], ts: u64 = 0) -> u64, bool {
    if !enqueue_delta(c, 0, table_id, key, delta_val, ts) { return 0, false; }
    let cr = commit_batch(c, dev, s);
    return cr.last_lsn, cr.ok;
}

fn range_del<D>(c: GforkCore&, dev: D&, s: sim::Sim&, table_id: u8,
                start_key: const u8[:], end_key: const u8[:], ts: u64 = 0) -> u64, bool {
    if !enqueue_range_del(c, 0, table_id, start_key, end_key, ts) { return 0, false; }
    let cr = commit_batch(c, dev, s);
    return cr.last_lsn, cr.ok;
}

// Per-key `History(k, limit)`: walks newest-to-oldest versions across Cold segments + `wal_archive`!
// Stage 52B (`CP-207a`, `X3a`): Out-of-Band (`>64 KiB`) Content-Addressed Extent I/O directly over `bio_*`
// (NEVER writes `>64 KiB` blobs through the OLTP WAL!).
fn oob_write_extent<D>(c: GforkCore&, dev: D&, s: sim::Sim&, payload: const u8[:]) -> u64, i64, bool {
    if payload.len <= 0 { return 0, 0, false; }
    let aligned = align_page_up(payload.len);
    if (c.cold_next_off as i64) + aligned > c.cfg.disk_cap_bytes {
        let _ = gc_cold_extents(c, dev, s);
        if (c.cold_next_off as i64) + aligned > c.cfg.disk_cap_bytes {
            return 0, 0, false;
        }
    }
    let off = c.cold_next_off;
    var pbuf: u8[>..] = [];
    pbuf.append(payload);
    if pbuf.len < aligned { pbuf.resize(aligned, 0); }
    let wr = bio_write(dev, s, off as i64, pbuf[..]);
    if !storage_sim::io_ok(wr) { return 0, 0, false; }
    let fr = bio_fsync(dev, s);
    if !storage_sim::io_ok(fr) { return 0, 0, false; }
    let saved_next = c.cold_next_off;
    let saved_oob = c.oob_high_water;
    c.cold_next_off += aligned as u64;
    if c.cold_next_off > c.oob_high_water { c.oob_high_water = c.cold_next_off; }
    // Persist updated `cold_next_off` in A/B superblock so `SIGKILL` can NEVER overwrite committed OOB extents!
    if !write_superblock_durable(c, dev, s) {
        c.cold_next_off = saved_next;
        c.oob_high_water = saved_oob;
        return 0, 0, false;
    }
    return off, aligned, true;
}

fn oob_read_extent<D>(dev: D&, s: sim::Sim&, disk_off: u64, raw_len: i64, out: u8[>..]&) -> bool {
    out.clear();
    if raw_len <= 0 { return false; }
    let aligned = align_page_up(raw_len);
    var pbuf: u8[>..] = [];
    let rr = bio_read(dev, s, disk_off as i64, aligned, pbuf);
    if !storage_sim::io_ok(rr) || pbuf.len < raw_len { return false; }
    out.append(pbuf[0..raw_len]);
    return true;
}

// Stage 53B (`53B-EYTZINGER-BATCH`): Batched Cold SST `mget` wired to lockstep `ilp::eytzinger_batch_search`
// (`K=8` cross-CPU default, `K=12` Zen2/DRAM), `BinaryFuse8` filtering, & 4 KiB CRC32C partial page reads!
fn mget<D>(c: GforkCore&, dev: D&, s: sim::Sim&, table_id: u8,
           keys_flat: const u8[:], k_offs: const i64[:], k_lens: const i64[:],
           vals_out: u8[>..]&, v_offs: i64[>..]&, v_lens: i64[>..]&,
           found_out: bool[>..]&, eyt_width: i64 = 8) -> bool {
    vals_out.clear();
    v_offs.clear();
    v_lens.clear();
    found_out.clear();
    let qn = k_offs.len;
    if qn == 0 { return true; }
    if k_lens.len != qn { return false; }
    for qi in 0..qn {
        if k_offs[qi] < 0 || k_lens[qi] < 0 || k_offs[qi] > keys_flat.len || k_lens[qi] > keys_flat.len - k_offs[qi] {
            return false;
        }
    }
    v_offs.resize(qn, 0);
    v_lens.resize(qn, 0);
    found_out.resize(qn, false);

    var resolved: bool[>..] = [];
    resolved.resize(qn, false);
    var has_delta: bool[>..] = [];
    has_delta.resize(qn, false);
    var khs: u64[>..] = [];
    var blos: u64[>..] = [];
    var bhis: u64[>..] = [];
    khs.resize(qn, 0);
    blos.resize(qn, 0);
    bhis.resize(qn, 0);

    // 1. Fast Hot RAM check; any key with `OP_DELTA` or Warm hit falls through to exact `get()`.
    let ep = pin_epoch(c.epochs);
    var unresolved_n: i64 = 0;
    for qi in 0..qn {
        let key = keys_flat[k_offs[qi]..k_offs[qi] + k_lens[qi]];
        let kh = key_hash64(table_id, key);
        khs[qi] = kh;
        let b0, b1 = cold_bloom_bits(kh);
        blos[qi] = b0;
        bhis[qi] = b1;
        let hi = arena_index_find(c.hot_buckets, c.hot_nodes[..], c.kv_arena[..], table_id, key, false, c.hash_seed);
        if hi >= 0 {
            let rec = c.hot_nodes[hi];
            if is_range_deleted(c, table_id, key, rec.lsn) {
                resolved[qi] = true;
                found_out[qi] = false;
                continue;
            }
            if !rec.is_delta {
                resolved[qi] = true;
                found_out[qi] = !rec.deleted;
                if !rec.deleted && rec.v_len > 0 {
                    v_offs[qi] = vals_out.len;
                    v_lens[qi] = rec.v_len;
                    vals_out.append(c.kv_arena[rec.v_off..rec.v_off + rec.v_len]);
                }
                continue;
            }
            has_delta[qi] = true;
        }
        unresolved_n += 1;
    }
    if unresolved_n > 0 && c.warm_log.len > 0 {
        for qi in 0..qn {
            if resolved[qi] || has_delta[qi] { continue; }
            let key = keys_flat[k_offs[qi]..k_offs[qi] + k_lens[qi]];
            var wi = c.warm_log.len - 1;
            while wi >= 0 {
                let e = c.warm_log[wi];
                if e.table_id == table_id && c.kv_arena[e.k_off..e.k_off + e.k_len] == key {
                    if is_range_deleted(c, table_id, key, e.lsn) {
                        resolved[qi] = true;
                        found_out[qi] = false;
                        unresolved_n -= 1;
                    } else if e.is_delta {
                        has_delta[qi] = true;
                    } else {
                        resolved[qi] = true;
                        found_out[qi] = !e.deleted;
                        if !e.deleted && e.v_len > 0 {
                            v_offs[qi] = vals_out.len;
                            v_lens[qi] = e.v_len;
                            vals_out.append(c.kv_arena[e.v_off..e.v_off + e.v_len]);
                        }
                        unresolved_n -= 1;
                    }
                    break;
                }
                wi -= 1;
            }
        }
    }
    unpin_epoch(c.epochs, ep);
    if unresolved_n == 0 { return true; }

    // Fold any `OP_DELTA` queries via exact `get()` so Cold batch loop stays zero-branch for standard puts/dels.
    var tmp_v: u8[>..] = [];
    for qi in 0..qn {
        if resolved[qi] || !has_delta[qi] { continue; }
        let key = keys_flat[k_offs[qi]..k_offs[qi] + k_lens[qi]];
        let f, iok = get(c, dev, s, table_id, key, tmp_v);
        if !iok { return false; }
        resolved[qi] = true;
        found_out[qi] = f;
        if f && tmp_v.len > 0 {
            v_offs[qi] = vals_out.len;
            v_lens[qi] = tmp_v.len;
            vals_out.append(tmp_v[..]);
        }
        unresolved_n -= 1;
    }
    if unresolved_n == 0 { return true; }

    // 2. Batched Cold SST scan (newest -> oldest) with lockstep `ilp::eytzinger_batch_search` & 4 KiB CRC32C pages!
    let tbit = (1 as u64) << ((table_id & 63) as u64);
    var cand_qi: i64[>..] = [];
    var cand_kh: u64[>..] = [];
    var eyt_ks:  i64[>..] = [];
    var seg_buf: u8[>..] = [];
    var recs:       KvRec[>..] = [];
    var s_arena:    u8[>..]    = [];
    var cand_lo:    i64[>..]   = [];
    var cand_hi:    i64[>..]   = [];
    var need_pgs:   i64[>..]   = [];
    var batch_pgs:  i64[>..]   = [];
    var batch_slab: u8[>..]    = [];
    var b_offs:     i64[>..]   = [];
    var b_lens:     i64[>..]   = [];
    var wave_buf:   u8[>..]    = [];
    var si = c.cold_segs.len - 1;
    while si >= 0 && unresolved_n > 0 {
        let desc = c.cold_segs[si];
        if si < c.cold_meta.len && c.cold_meta[si].seg_id == desc.seg_id && (c.cold_meta[si].table_mask & tbit) == 0 {
            c.cold_bloom_skips += unresolved_n;
            si -= 1;
            continue;
        }
        let has_idx = si < c.cold_idx.len && c.cold_idx[si].seg_id == desc.seg_id;
        var loaded_full = false;
        if !has_idx {
            c.cold_disk_reads += 1;
            let rr = bio_read(dev, s, desc.disk_off as i64, desc.disk_len as i64, seg_buf);
            if !storage_sim::io_ok(rr) || rr.bytes < (desc.disk_len as i64) { return false; }
            if !decode_cold_segment(seg_buf[..], desc.digest, recs, s_arena) { return false; }
            cold_index_record(c, si, desc.seg_id, recs[..], s_arena[..], seg_buf[..]);
            loaded_full = true;
        }
        if si >= c.cold_idx.len || c.cold_idx[si].seg_id != desc.seg_id { return false; }
        let idx = c.cold_idx[si];
        cand_qi.clear();
        cand_kh.clear();
        for qi in 0..qn {
            if resolved[qi] { continue; }
            if !cold_idx_may_contain(c, idx, khs[qi], blos[qi], bhis[qi]) {
                c.cold_bloom_skips += 1;
                continue;
            }
            cand_qi.push(qi);
            cand_kh.push(khs[qi]);
        }
        if cand_qi.len == 0 { si -= 1; continue; }

        let use_batch_eyt = idx.eyt_off >= 0 && idx.dir_len >= 32;
        if use_batch_eyt {
            let eo = idx.eyt_off;
            ilp::eytzinger_batch_search(c.cold_dir_eyt_h[eo..eo + idx.dir_len + 1], cand_kh[..], eyt_ks, eyt_width);
        }
        // `53C-IO-READ-PIPELINE`: Resolve all candidate directory ranges first, then batch-read all unique
        // uncached 4 KiB Cold pages via 1-copy `bio_read_batch` (QD=16..32), verifying CRC32C per page!
        cand_lo.clear(); cand_lo.resize(cand_qi.len, 0);
        cand_hi.clear(); cand_hi.resize(cand_qi.len, 0);
        need_pgs.clear();
        let seg_len_i = desc.disk_len as i64;
        let use_partial = !loaded_full && idx.page_crc_off >= 0;
        let cacheable_seg = desc.seg_id < ((1 as u64) << 40);
        if use_partial && cacheable_seg {
            if c.cold_page_cache.capacity == 0 { ilp::cache4_init(c.cold_page_cache, 64); }
            let need_slab = c.cold_page_cache.capacity * PAGE_SIZE;
            if c.cold_page_slab.len < need_slab { c.cold_page_slab.resize(need_slab, 0); }
        }
        for ci in 0..cand_qi.len {
            let kh = cand_kh[ci];
            var lo: i64 = 0;
            var hi: i64 = 0;
            if use_batch_eyt {
                let k = eyt_ks[ci];
                if k == 0 { c.cold_bloom_skips += 1; continue; }
                let start = idx.dir_off + c.cold_dir_eyt_idx[idx.eyt_off + k];
                var end = start;
                let lim = idx.dir_off + idx.dir_len;
                while end < lim && c.cold_dir_hash[end] == kh { end += 1; }
                lo = start; hi = end;
            } else {
                let l0, h0 = cold_dir_find_range(c.cold_dir_hash[..], idx.dir_off, idx.dir_len, kh);
                lo = l0; hi = h0;
            }
            if lo >= hi { c.cold_bloom_skips += 1; continue; }
            cand_lo[ci] = lo;
            cand_hi[ci] = hi;
            if use_partial {
                var p = hi - 1;
                while p >= lo {
                    let off = c.cold_dir_off[p] as i64;
                    if off >= COLD_SEG_HDR && off + 24 <= seg_len_i {
                        let pg0 = off / PAGE_SIZE;
                        if pg0 >= 0 && pg0 < idx.page_cnt && idx.page_crc_off + pg0 < c.cold_page_crcs.len {
                            let hit0 = cacheable_seg && pg0 < 16777216 &&
                                       ilp::cache4_lookup(c.cold_page_cache, cold_page_key(desc.seg_id, pg0)) >= 0;
                            if !hit0 { need_pgs.push(pg0); }
                            let pg_rel = off - pg0 * PAGE_SIZE;
                            if pg_rel + 24 > PAGE_SIZE && pg0 + 1 < idx.page_cnt &&
                               idx.page_crc_off + pg0 + 1 < c.cold_page_crcs.len {
                                let pg1 = pg0 + 1;
                                let hit1 = cacheable_seg && pg1 < 16777216 &&
                                           ilp::cache4_lookup(c.cold_page_cache, cold_page_key(desc.seg_id, pg1)) >= 0;
                                if !hit1 { need_pgs.push(pg1); }
                            }
                        }
                    }
                    p -= 1;
                }
            }
        }
        batch_pgs.clear();
        batch_slab.clear();
        if use_partial && need_pgs.len > 0 {
            if need_pgs.len > 1 {
                sort(need_pgs[..]) { a, b => a < b };
            }
            for k in 0..need_pgs.len {
                if batch_pgs.len == 0 || need_pgs[k] != batch_pgs[batch_pgs.len - 1] {
                    batch_pgs.push(need_pgs[k]);
                }
            }
            var wi: i64 = 0;
            while wi < batch_pgs.len {
                let take = min(32, batch_pgs.len - wi);
                b_offs.clear(); b_lens.clear();
                for j in 0..take {
                    b_offs.push((desc.disk_off as i64) + batch_pgs[wi + j] * PAGE_SIZE);
                    b_lens.push(PAGE_SIZE);
                }
                c.cold_page_reads += take;
                let br = bio_read_batch(dev, s, b_offs[..], b_lens[..], wave_buf);
                if !storage_sim::io_ok(br) || br.bytes != take * PAGE_SIZE || wave_buf.len != take * PAGE_SIZE {
                    return false;
                }
                for j in 0..take {
                    let pg_i = batch_pgs[wi + j];
                    let pg_s = wave_buf[j * PAGE_SIZE..(j + 1) * PAGE_SIZE];
                    if crc32c(pg_s, 0) != c.cold_page_crcs[idx.page_crc_off + pg_i] {
                        return false;
                    }
                    if cacheable_seg && pg_i < 16777216 {
                        let aslot = ilp::cache4_admit(c.cold_page_cache, cold_page_key(desc.seg_id, pg_i));
                        if aslot >= 0 {
                            let cbase = aslot * PAGE_SIZE;
                            c.cold_page_slab[cbase..cbase + PAGE_SIZE].copy_from(pg_s);
                        }
                    }
                }
                batch_slab.append(wave_buf[..]);
                wi += take;
            }
        }
        for ci in 0..cand_qi.len {
            let lo = cand_lo[ci];
            let hi = cand_hi[ci];
            if lo >= hi { continue; }
            let qi = cand_qi[ci];
            let key = keys_flat[k_offs[qi]..k_offs[qi] + k_lens[qi]];
            var p = hi - 1;
            while p >= lo {
                let off = c.cold_dir_off[p] as i64;
                tmp_v.clear();
                var matched = false; var deleted = false; var is_d = false; var r_lsn: u64 = 0;
                if use_partial {
                    let m, d, idl, lsn, iok = cold_probe_record_partial_batched(
                        c, dev, s, desc, idx, off, table_id, key, batch_pgs[..], batch_slab[..], tmp_v);
                    if !iok { return false; }
                    matched = m; deleted = d; is_d = idl; r_lsn = lsn;
                } else {
                    if !loaded_full {
                        c.cold_disk_reads += 1;
                        let rr = bio_read(dev, s, desc.disk_off as i64, desc.disk_len as i64, seg_buf);
                        if !storage_sim::io_ok(rr) || rr.bytes < (desc.disk_len as i64) { return false; }
                        let actual = blake3::hash(seg_buf[..]);
                        if !blake3::digest_eq(actual, desc.digest) { return false; }
                        loaded_full = true;
                    }
                    let m, d, idl, lsn = cold_probe_record_at_ext(seg_buf[..], off, table_id, key, tmp_v);
                    matched = m; deleted = d; is_d = idl; r_lsn = lsn;
                }
                if matched {
                    if is_d {
                        // Cold-resident delta chain: fold cleanly via exact `get()`.
                        let f, iok = get(c, dev, s, table_id, key, tmp_v);
                        if !iok { return false; }
                        resolved[qi] = true;
                        found_out[qi] = f;
                        if f && tmp_v.len > 0 {
                            v_offs[qi] = vals_out.len;
                            v_lens[qi] = tmp_v.len;
                            vals_out.append(tmp_v[..]);
                        }
                        unresolved_n -= 1;
                        break;
                    }
                    resolved[qi] = true;
                    let live = !deleted && !is_range_deleted(c, table_id, key, r_lsn);
                    found_out[qi] = live;
                    if live && tmp_v.len > 0 {
                        v_offs[qi] = vals_out.len;
                        v_lens[qi] = tmp_v.len;
                        vals_out.append(tmp_v[..]);
                    }
                    unresolved_n -= 1;
                    break;
                }
                p -= 1;
            }
        }
        si -= 1;
    }
    return true;
}

// Canonical single-pass Cold segment iterator (prunes by `table_mask`, `min_lsn`, `max_lsn`, verifies BLAKE3,
// lazily warms `ColdSegIndex`/`ColdSegMeta`/4KiB page CRCs, & uses `QD=4` `bio_read_pipeline` on `DirectIoRing`!).
// Callback returns `false` to stop early.
fn cold_for_each_seg<D, F>(c: GforkCore&, dev: D&, s: sim::Sim&,
                           table_mask: u64, min_lsn: u64, max_lsn: u64, reverse: bool) -> bool {
    let n = c.cold_segs.len;
    if n == 0 { return true; }
    var want_si:    i64[>..] = [];
    var skip_bef:   i64[>..] = [];
    var offs:       i64[>..] = [];
    var lens:       i64[>..] = [];
    var pend_skips: i64 = 0;
    for step in 0..n {
        let si = if reverse { n - 1 - step } else { step };
        let desc = c.cold_segs[si];
        if min_lsn > 0 && desc.max_lsn > 0 && desc.max_lsn < min_lsn { continue; }
        if max_lsn > 0 && desc.min_lsn > max_lsn { continue; }
        if table_mask != 0xFFFFFFFFFFFFFFFF && si < c.cold_meta.len && c.cold_meta[si].seg_id == desc.seg_id {
            if (c.cold_meta[si].table_mask & table_mask) == 0 {
                pend_skips += 1;
                continue;
            }
        }
        want_si.push(si);
        skip_bef.push(pend_skips);
        pend_skips = 0;
        offs.push(desc.disk_off as i64);
        lens.push(desc.disk_len as i64);
    }
    if want_si.len == 0 {
        c.cold_bloom_skips += pend_skips;
        return true;
    }
    var recs: KvRec[>..] = [];
    var s_arena: u8[>..] = [];
    var decode_ok = true;
    var early_stopped = false;
    let pr = bio_read_pipeline(dev, s, offs[..], lens[..], 4) { idx_i, raw =>
        let si = want_si[idx_i];
        let desc = c.cold_segs[si];
        c.cold_bloom_skips += skip_bef[idx_i];
        c.cold_disk_reads += 1;
        var cont = true;
        if !decode_cold_segment(raw, desc.digest, recs, s_arena) {
            decode_ok = false;
            cont = false;
        } else {
            if si >= c.cold_idx.len || c.cold_idx[si].seg_id != desc.seg_id || c.cold_idx[si].page_crc_off < 0 {
                cold_index_record(c, si, desc.seg_id, recs[..], s_arena[..], raw);
            }
            let skip_post = table_mask != 0xFFFFFFFFFFFFFFFF && si < c.cold_meta.len &&
                            c.cold_meta[si].seg_id == desc.seg_id && (c.cold_meta[si].table_mask & table_mask) == 0;
            if !skip_post {
                if !F(si, desc, recs[..], s_arena[..]) {
                    early_stopped = true;
                    cont = false;
                }
            }
        }
        cont
    };
    if !early_stopped && decode_ok && storage_sim::io_ok(pr) { c.cold_bloom_skips += pend_skips; }
    return storage_sim::io_ok(pr) && decode_ok;
}

// Fail-closed key version history (`-1` on Cold I/O or CRC32C/BLAKE3 error; folds Cold & WAL `OP_DELTA` chains!).
fn key_history<D>(c: GforkCore&, dev: D&, s: sim::Sim&, table_id: u8, key: const u8[:], limit: i64,
                  out_lsns: u64[>..]&, out_vals: u8[>..]&, out_offs: i64[>..]&, out_lens: i64[>..]&) -> i64 {
    out_lsns.clear();
    out_vals.clear();
    out_offs.clear();
    out_lens.clear();
    if limit <= 0 { return 0; }
    var all_lsns: u64[>..] = [];
    var all_vals: u8[>..] = [];
    var all_offs: i64[>..] = [];
    var all_lens: i64[>..] = [];
    var cur_base: u8[>..] = [];
    var folded:   u8[>..] = [];
    var last_cold_lsn: u64 = 0;
    let kh = key_hash64(table_id, key);
    let b_lo, b_hi = cold_bloom_bits(kh);
    let tbit = (1 as u64) << ((table_id & 63) as u64);
    var seg_buf: u8[>..] = [];
    var recs: KvRec[>..] = [];
    var s_arena: u8[>..] = [];
    var tmp_v: u8[>..] = [];
    for si in 0..c.cold_segs.len {
        let desc = c.cold_segs[si];
        if si < c.cold_meta.len && c.cold_meta[si].seg_id == desc.seg_id && (c.cold_meta[si].table_mask & tbit) == 0 {
            c.cold_bloom_skips += 1;
            continue;
        }
        let has_idx = si < c.cold_idx.len && c.cold_idx[si].seg_id == desc.seg_id;
        if has_idx {
            let idx = c.cold_idx[si];
            if !cold_idx_may_contain(c, idx, kh, b_lo, b_hi) {
                c.cold_bloom_skips += 1;
                continue;
            }
            let lo, hi = cold_dir_find_range_idx(c.cold_dir_hash[..], c.cold_dir_eyt_h[..], c.cold_dir_eyt_idx[..], idx, kh);
            if lo >= hi {
                c.cold_bloom_skips += 1;
                continue;
            }
            if idx.page_crc_off >= 0 {
                for p in lo..hi {
                    let off = c.cold_dir_off[p] as i64;
                    tmp_v.clear();
                    let matched, deleted, is_d, r_lsn, iok = cold_probe_record_partial(c, dev, s, desc, idx, off, table_id, key, tmp_v);
                    if !iok { return -1; }
                    if matched {
                        if r_lsn > last_cold_lsn { last_cold_lsn = r_lsn; }
                        if deleted {
                            cur_base.clear();
                        } else if is_d {
                            folded.clear();
                            apply_delta_chain(cur_base[..], tmp_v[..], folded);
                            cur_base.clear(); cur_base.append(folded[..]);
                            all_lsns.push(r_lsn);
                            all_offs.push(all_vals.len);
                            all_vals.append(folded[..]);
                            all_lens.push(folded.len);
                        } else {
                            cur_base.clear(); cur_base.append(tmp_v[..]);
                            all_lsns.push(r_lsn);
                            all_offs.push(all_vals.len);
                            all_vals.append(tmp_v[..]);
                            all_lens.push(tmp_v.len);
                        }
                    }
                }
                continue;
            }
        }
        let rr = bio_read(dev, s, desc.disk_off as i64, desc.disk_len as i64, seg_buf);
        if !storage_sim::io_ok(rr) || rr.bytes < (desc.disk_len as i64) { return -1; }
        if !decode_cold_segment(seg_buf[..], desc.digest, recs, s_arena) { return -1; }
        if !has_idx { cold_index_record(c, si, desc.seg_id, recs[..], s_arena[..], seg_buf[..]); }
        for e in recs {
            if e.table_id == table_id && s_arena[e.k_off..e.k_off + e.k_len] == key {
                if e.lsn > last_cold_lsn { last_cold_lsn = e.lsn; }
                if e.deleted {
                    cur_base.clear();
                } else if e.is_delta {
                    folded.clear();
                    apply_delta_chain(cur_base[..], s_arena[e.v_off..e.v_off + e.v_len], folded);
                    cur_base.clear(); cur_base.append(folded[..]);
                    all_lsns.push(e.lsn);
                    all_offs.push(all_vals.len);
                    all_vals.append(folded[..]);
                    all_lens.push(folded.len);
                } else {
                    let ev = s_arena[e.v_off..e.v_off + e.v_len];
                    cur_base.clear(); cur_base.append(ev);
                    all_lsns.push(e.lsn);
                    all_offs.push(all_vals.len);
                    all_vals.append(ev);
                    all_lens.push(e.v_len);
                }
            }
        }
    }
    var pos: i64 = 0;
    while pos < c.wal_archive.len {
        let fr = decode_wal_frame_hdr(c.wal_archive[pos..]);
        if !fr.ok { break; }
        if fr.lsn > last_cold_lsn && (fr.op == OP_PUT || fr.op == OP_DELTA || fr.op == OP_DEL) && fr.table_id == table_id {
            let k = c.wal_archive[pos + WAL_REC_HDR..pos + WAL_REC_HDR + fr.key_len];
            if k == key {
                if fr.op == OP_DEL {
                    cur_base.clear();
                } else {
                    let v = c.wal_archive[pos + WAL_REC_HDR + fr.key_len..pos + fr.total_len];
                    all_lsns.push(fr.lsn);
                    all_offs.push(all_vals.len);
                    if fr.op == OP_DELTA {
                        folded.clear();
                        if fold_delta_payload(cur_base[..], v, folded) {
                            cur_base.clear(); cur_base.append(folded[..]);
                            all_vals.append(folded[..]);
                            all_lens.push(folded.len);
                        } else {
                            cur_base.clear(); cur_base.append(v);
                            all_vals.append(v);
                            all_lens.push(v.len);
                        }
                    } else {
                        cur_base.clear(); cur_base.append(v);
                        all_vals.append(v);
                        all_lens.push(v.len);
                    }
                }
            }
        }
        pos += fr.total_len;
    }
    var i = all_lsns.len - 1;
    while i >= 0 && out_lsns.len < limit {
        out_lsns.push(all_lsns[i]);
        out_offs.push(out_vals.len);
        out_vals.append(all_vals[all_offs[i]..all_offs[i] + all_lens[i]]);
        out_lens.push(all_lens[i]);
        i -= 1;
    }
    return out_lsns.len;
}

// ============================================================================
// 6. Crash Recovery (Double A/B Superblock + CRC32C Chained WAL Replay)
// ============================================================================

fn try_load_indirect<D>(sb: const SuperblockData&, c: const GforkCore&, dev: D&, s: sim::Sim&,
                        extra_segs: ColdSegDesc[>..]&) -> bool {
    extra_segs.clear();
    if sb.ind_magic == 0 { return true; }
    if sb.ind_magic != SB_IND_MAGIC { return false; }
    if (sb.cold_seg_count as i64) != SB_MAX_SEGS { return false; }
    let ind_len_u64 = sb.ind_len as u64;
    let wz = if sb.wal_zone_bytes >= (PAGE_SIZE as u64) && (sb.wal_zone_bytes & 4095) == 0 &&
                sb.wal_zone_bytes <= (0x7FFFFFFFFFFFFFFF as u64) - (WAL_START_OFF as u64) {
        sb.wal_zone_bytes as i64
    } else {
        c.cfg.wal_zone_bytes
    };
    let cold_base = (WAL_START_OFF + wz) as u64;
    if sb.ind_len < (PAGE_SIZE as! u32) ||
       (sb.ind_off & 4095) != 0 || (sb.ind_len & 4095) != 0 ||
       sb.ind_off < cold_base ||
       sb.ind_off > (0x7FFFFFFFFFFFFFFF as u64) - ind_len_u64 ||
       (sb.ind_off as i64) + (sb.ind_len as i64) > c.cfg.disk_cap_bytes {
        return false;
    }
    var ind_buf: u8[>..] = [];
    let irr = bio_read(dev, s, sb.ind_off as i64, sb.ind_len as i64, ind_buf);
    if !storage_sim::io_ok(irr) || ind_buf.len < (sb.ind_len as i64) { return false; }
    return decode_indirect_manifest(ind_buf[..], sb.ind_digest, extra_segs);
}

fn recover<D>(c: GforkCore&, dev: D&, s: sim::Sim&) -> bool {
    var page_a: u8[>..] = [];
    var page_b: u8[>..] = [];
    var segs_a: ColdSegDesc[>..] = [];
    var segs_b: ColdSegDesc[>..] = [];
    var curs_a: DurableCursor[>..] = [];
    var curs_b: DurableCursor[>..] = [];

    let ra = bio_read(dev, s, SB_SLOT_A_OFF, PAGE_SIZE, page_a);
    let rb = bio_read(dev, s, SB_SLOT_B_OFF, PAGE_SIZE, page_b);
    let sba = if storage_sim::io_ok(ra) && page_a.len >= PAGE_SIZE {
        decode_superblock(page_a[..], segs_a, curs_a)
    } else {
        SuperblockData { .. }
    };
    let sbb = if storage_sim::io_ok(rb) && page_b.len >= PAGE_SIZE {
        decode_superblock(page_b[..], segs_b, curs_b)
    } else {
        SuperblockData { .. }
    };
    if !sba.valid && !sbb.valid { return false; }

    var use_a = sba.valid && (!sbb.valid || sba.gen >= sbb.gen);
    var extra_segs: ColdSegDesc[>..] = [];
    if !try_load_indirect(if use_a { sba } else { sbb }, c, dev, s, extra_segs) {
        // Fall back to the other valid A/B superblock slot if the newer slot's indirect manifest failed!
        let alt_valid = if use_a { sbb.valid } else { sba.valid };
        if !alt_valid { return false; }
        use_a = !use_a;
        if !try_load_indirect(if use_a { sba } else { sbb }, c, dev, s, extra_segs) { return false; }
    }
    let sb = if use_a { sba } else { sbb };

    c.sb_gen = sb.gen;
    c.cfg.schema_ver = sb.schema_ver;
    if sb.wal_zone_bytes != 0 {
        if sb.wal_zone_bytes < (PAGE_SIZE as u64) || (sb.wal_zone_bytes & 4095) != 0 ||
           sb.wal_zone_bytes > (0x7FFFFFFFFFFFFFFF as u64) - (WAL_START_OFF as u64) ||
           WAL_START_OFF + (sb.wal_zone_bytes as i64) > c.cfg.disk_cap_bytes {
            return false;
        }
        c.cfg.wal_zone_bytes = sb.wal_zone_bytes as i64;
    }
    c.s3_acked_lsn = sb.s3_acked_lsn;
    // Preserve surviving `ColdSegIndex`/`ColdSegMeta` across `recover` when matching segments already exist in RAM!
    var prev_segs: ColdSegDesc[>..] = [];
    for ps in c.cold_segs { prev_segs.push(ps); }
    c.cold_segs.clear();
    c.range_dels.clear();
    c.range_del_arena.clear();
    blake3::mmr_init(c.mmr);
    c.tamper_evident = sb.tamper_evident || sb.mmr_leaf_count > 0;
    c.cfg.tamper_evident = c.tamper_evident;
    c.has_internal_meta = sb.has_internal_meta;
    c.cold_bloom_skips = 0;
    c.cold_disk_reads = 0;
    c.cold_page_reads = 0;
    c.cold_page_hits = 0;
    c.arena_gen += 1;
    var max_seg_id: u64 = 0;
    if use_a {
        for d in segs_a {
            c.cold_segs.push(d);
            if d.seg_id > max_seg_id { max_seg_id = d.seg_id; }
        }
    } else {
        for d in segs_b {
            c.cold_segs.push(d);
            if d.seg_id > max_seg_id { max_seg_id = d.seg_id; }
        }
    }
    for d in extra_segs {
        c.cold_segs.push(d);
        if d.seg_id > max_seg_id { max_seg_id = d.seg_id; }
    }
    var rec_keep: i64[>..] = [];
    for d in c.cold_segs {
        var hit: i64 = -1;
        for oi in 0..prev_segs.len {
            let ps = prev_segs[oi];
            if ps.seg_id == d.seg_id && ps.disk_off == d.disk_off &&
               ps.disk_len == d.disk_len && blake3::digest_eq(ps.digest, d.digest) {
                hit = oi;
                break;
            }
        }
        rec_keep.push(hit);
    }
    cold_compact_indexes(c, rec_keep[..]);
    c.cold_segs_epoch += 1;
    if sb.ind_magic == SB_IND_MAGIC {
        c.ind_seg_count = c.cold_segs.len;
        c.ind_epoch = c.cold_segs_epoch;
        c.ind_sig = if c.cold_segs.len > SB_MAX_SEGS { cold_overflow_sig(c.cold_segs[SB_MAX_SEGS..]) } else { 0 };
        c.ind_off = sb.ind_off;
        c.ind_len = sb.ind_len;
        c.ind_digest = sb.ind_digest;
    } else {
        c.ind_seg_count = 0;
        c.ind_epoch = c.cold_segs_epoch;
        c.ind_sig = 0;
        c.ind_off = 0;
        c.ind_len = 0;
        c.ind_digest = [0; 32];
    }
    c.cold_next_off = sb.cold_next_off;
    c.next_seg_id = max_seg_id + 1;
    c.min_retained_lsn = 1;
    // Protect committed OOB extents past the last Cold segment from Cold GC `cold_next_off` rewind!
    var max_seg_end = (WAL_START_OFF + c.cfg.wal_zone_bytes) as u64;
    for seg in c.cold_segs {
        let se = seg.disk_off + (seg.disk_len as u64);
        if se > max_seg_end { max_seg_end = se; }
    }
    c.oob_high_water = if sb.cold_next_off > max_seg_end { sb.cold_next_off } else { 0 };
    // Restore durable pre-rotation `CompactMmr` peaks (`_mmr/peaks`) & `OP_RANGE_DEL` tombstones (`_rdel/spans`)
    // ONLY when `sb.has_internal_meta` is set (O(WAL) zero-Cold-scan boot for standard DBs!).
    if sb.has_internal_meta {
        var meta_seg_buf: u8[>..] = [];
        var meta_recs: KvRec[>..] = [];
        var meta_arena: u8[>..] = [];
        var restored_mmr = !c.tamper_evident;
        var restored_rdel = false;
        var msi = c.cold_segs.len - 1;
        while msi >= 0 && (!restored_mmr || !restored_rdel) {
            let desc = c.cold_segs[msi];
            let rr_m = bio_read(dev, s, desc.disk_off as i64, desc.disk_len as i64, meta_seg_buf);
            if storage_sim::io_ok(rr_m) && rr_m.bytes >= (desc.disk_len as i64) &&
               decode_cold_segment(meta_seg_buf[..], desc.digest, meta_recs, meta_arena) {
                if msi >= c.cold_idx.len || c.cold_idx[msi].seg_id != desc.seg_id {
                    cold_index_record(c, msi, desc.seg_id, meta_recs[..], meta_arena[..], meta_seg_buf[..]);
                }
                for mr in meta_recs {
                    if mr.table_id != CURSOR_TABLE_ID { continue; }
                    let mk = meta_arena[mr.k_off..mr.k_off + mr.k_len];
                    let mv = meta_arena[mr.v_off..mr.v_off + mr.v_len];
                    if !restored_mmr && c.tamper_evident && mk == "_mmr/peaks" {
                        if blake3::mmr_decode_compact(mv, c.mmr) { restored_mmr = true; }
                    } else if !restored_rdel && mk == "_rdel/spans" && mv.len >= 4 {
                        let rcnt = binary::u32le(mv, 0) as i64;
                        var rp: i64 = 4;
                        var ok_rd = true;
                        for _ in 0..rcnt {
                            if rp + 13 > mv.len { ok_rd = false; break; }
                            let rtid = mv[rp];
                            let rlsn = binary::u64le(mv, rp + 1);
                            let slen = binary::u32le(mv, rp + 9) as i64;
                            rp += 13;
                            if slen < 0 || rp + slen + 4 > mv.len { ok_rd = false; break; }
                            let so = c.range_del_arena.len;
                            c.range_del_arena.append(mv[rp..rp + slen]);
                            rp += slen;
                            let elen = binary::u32le(mv, rp) as i64;
                            rp += 4;
                            if elen < 0 || rp + elen > mv.len { ok_rd = false; break; }
                            let eo = c.range_del_arena.len;
                            c.range_del_arena.append(mv[rp..rp + elen]);
                            rp += elen;
                            c.range_dels.push(RangeDelSpan { table_id: rtid, lsn: rlsn, s_off: so, s_len: slen, e_off: eo, e_len: elen });
                        }
                        if ok_rd { restored_rdel = true; }
                    }
                }
            }
            msi -= 1;
        }
    }

    c.kv_arena.clear();
    c.hot_buckets.clear();
    const if same<D, storage_sim::SimBlockDev> {
        c.hash_seed = 0x9E3779B97F4A7C15;
    } else {
        let rs = random_seed();
        c.hash_seed = if rs != 0 { rs } else { 0x9E3779B97F4A7C15 };
    }
    c.hot_nodes.clear();
    c.hot_active_count = 0;
    c.hot_log.clear();
    c.warm_log.clear();
    c.deferred_evict.clear();
    c.epochs = EpochManager { .. };
    c.wal_archive.clear();
    c.cursors.clear();
    if use_a {
        for dc in curs_a { c.cursors.push(dc); }
    } else {
        for dc in curs_b { c.cursors.push(dc); }
    }
    c.notices.clear();
    c.notice_overflow.clear();
    init_workers(c);

    var cur_crc: u32 = 0;
    var cur_lsn: u64 = if sb.wal_tail_off == 0 && sb.last_crc == 0 { sb.flushed_lsn } else { 0 };
    var archive_base_lsn: u64 = if sb.wal_tail_off == 0 && sb.last_crc == 0 { sb.flushed_lsn } else { 0 };
    var saw_first_frame = false;
    var valid_tail_off: u64 = 0;
    var cur_seq: u64 = 1;
    var matched_sb_crc = sb.wal_tail_off == 0 && sb.last_crc == 0;
    var sb_tail_reached = sb.wal_tail_off == 0;

    var page_buf: u8[>..] = [];
    var tmp_ops: u8[>..] = [];
    var tmp_tids: u8[>..] = [];
    var tmp_lsns: u64[>..] = [];
    var tmp_ts: u64[>..] = [];
    var tmp_fstart: i64[>..] = [];
    var tmp_flen: i64[>..] = [];
    var tmp_ko: i64[>..] = [];
    var tmp_kl: i64[>..] = [];
    var tmp_vo: i64[>..] = [];
    var tmp_vl: i64[>..] = [];

    // CP-203: When `wal_ab_zones` is enabled, scan BOTH Zone A and Zone B ordered by their first
    // valid frame LSN so commits across an A/B zone swap are never lost on crash recovery!
    let zspan = wal_zone_span(c);
    var zone_order: u8[2] = [0, 1];
    var n_zones: i64 = 1;
    if c.cfg.wal_ab_zones && zspan < c.cfg.wal_zone_bytes {
        n_zones = 2;
        var lsn0: u64 = U64_MAX;
        var lsn1: u64 = U64_MAX;
        var peek_buf: u8[>..] = [];
        for zi in 0..2 {
            let zbase = if zi == 0 { WAL_START_OFF } else { WAL_START_OFF + zspan };
            let rrp = bio_read(dev, s, zbase, PAGE_SIZE, peek_buf);
            if rrp.status == storage_sim::IoStatus.Eio { return false; }
            if storage_sim::io_ok(rrp) && peek_buf.len >= WAL_PAGE_HDR + WAL_REC_HDR {
                let pm = binary::u32le(peek_buf[..], 0);
                let pu = binary::u32le(peek_buf[..], 4) as i64;
                let pseq = binary::u64le(peek_buf[..], 8);
                if pm == WAL_PAGE_MAGIC && pu >= WAL_PAGE_HDR + WAL_REC_HDR && pu <= MAX_WAL_FRAME_BYTES && pseq == 1 {
                    // Stage 52B (`C0` fix): Multi-page first frames (`pu > PAGE_SIZE`) MUST read full `align_page_up(pu)`
                    // before calling `decode_wal_frame`, otherwise A/B zone ordering silently fails on >4 KiB frames!
                    let need_span = align_page_up(pu);
                    var peek_ok = true;
                    if need_span > PAGE_SIZE {
                        if need_span > zspan {
                            peek_ok = false;
                        } else {
                            var extra_p: u8[>..] = [];
                            let rrp2 = bio_read(dev, s, zbase + PAGE_SIZE, need_span - PAGE_SIZE, extra_p);
                            if rrp2.status == storage_sim::IoStatus.Eio { return false; }
                            if !storage_sim::io_ok(rrp2) || extra_p.len < need_span - PAGE_SIZE {
                                peek_ok = false;
                            } else {
                                peek_buf.append(extra_p[..]);
                            }
                        }
                    }
                    if peek_ok && pu <= peek_buf.len {
                        let f0 = decode_wal_frame(peek_buf[WAL_PAGE_HDR..pu], 0);
                        if f0.ok {
                            if zi == 0 { lsn0 = f0.lsn; } else { lsn1 = f0.lsn; }
                        }
                    }
                }
            }
        }
        if lsn1 < lsn0 { zone_order[0] = 1; zone_order[1] = 0; }
    }
    var active_zone: u8 = 0;
    var tail_buf: u8[>..] = [];
    for zidx in 0..n_zones {
        let cur_z = zone_order[zidx];
        let zbase = if cur_z == 0 { WAL_START_OFF } else { WAL_START_OFF + zspan };
        let zlimit = if c.cfg.wal_ab_zones { zspan } else { c.cfg.wal_zone_bytes };
        var poff: i64 = 0;
        var z_crc: u32 = if zidx == 0 { cur_crc } else { 0 };
        var z_seq: u64 = 1;
        var z_tail: u64 = 0;
        var z_had_valid = false;
        while poff + PAGE_SIZE <= zlimit {
            let rr = bio_read(dev, s, zbase + poff, PAGE_SIZE, page_buf);
            if rr.status == storage_sim::IoStatus.Eio { return false; }
            if !storage_sim::io_ok(rr) || page_buf.len < PAGE_SIZE { break; }
            var ok_hdr = false;
            var used: i64 = 0;
            match page_buf[0..WAL_PAGE_HDR] {
                #bits(magic: u32le, u: u32le, seq: u64le) => {
                    ok_hdr = magic == WAL_PAGE_MAGIC && (u as i64) > WAL_PAGE_HDR &&
                             (u as i64) <= MAX_WAL_FRAME_BYTES && seq == z_seq;
                    used = u as i64;
                },
                _ => {},
            };
            if !ok_hdr { break; }
            let span_bytes = align_page_up(used);
            if span_bytes > zlimit - poff {
                if sb_tail_reached || poff >= (sb.wal_tail_off as i64) {
                    var has_next_seq = false;
                    var p_off = poff + PAGE_SIZE;
                    while p_off + PAGE_SIZE <= zlimit {
                        var nxt_pg: u8[>..] = [];
                        let rrn = bio_read(dev, s, zbase + p_off, PAGE_SIZE, nxt_pg);
                        if rrn.status == storage_sim::IoStatus.Eio { return false; }
                        if storage_sim::io_ok(rrn) && nxt_pg.len >= WAL_PAGE_HDR {
                            match nxt_pg[0..WAL_PAGE_HDR] {
                                #bits(nm: u32le, nu: u32le, nseq: u64le) => {
                                    if nm == WAL_PAGE_MAGIC && (nu as i64) > WAL_PAGE_HDR && nseq == z_seq + 1 {
                                        has_next_seq = true;
                                    }
                                },
                                _ => {},
                            };
                        }
                        if has_next_seq { break; }
                        p_off += PAGE_SIZE;
                    }
                    if !has_next_seq {
                        c.wal_torn_tail_truncated += 1;
                        break;
                    }
                }
                return false;
            }
            if span_bytes > PAGE_SIZE {
                tail_buf.clear();
                let rr2 = bio_read(dev, s, zbase + poff + PAGE_SIZE, span_bytes - PAGE_SIZE, tail_buf);
                if rr2.status == storage_sim::IoStatus.Eio { return false; }
                if !storage_sim::io_ok(rr2) || tail_buf.len < span_bytes - PAGE_SIZE {
                    if sb_tail_reached || poff >= (sb.wal_tail_off as i64) {
                        c.wal_torn_tail_truncated += 1;
                        break;
                    }
                    return false;
                }
                page_buf.append(tail_buf[..]);
            }
            var pos: i64 = WAL_PAGE_HDR;
            var page_ok = true;
            var page_crc = z_crc;
            var page_lsn = cur_lsn;
            tmp_ops.clear();
            tmp_tids.clear();
            tmp_lsns.clear();
            tmp_ts.clear();
            tmp_fstart.clear();
            tmp_flen.clear();
            tmp_ko.clear();
            tmp_kl.clear();
            tmp_vo.clear();
            tmp_vl.clear();
            while pos < used {
                let fr = decode_wal_frame(page_buf[pos..used], page_crc);
                let rotated_first = poff == 0 && pos == WAL_PAGE_HDR && sb.wal_tail_off > 0 &&
                                    sb.flushed_lsn > 0 && fr.lsn >= 1 && fr.lsn <= sb.flushed_lsn + 1;
                if !fr.ok || (!rotated_first && fr.lsn != page_lsn + 1) {
                    page_ok = false;
                    break;
                }
                if !saw_first_frame {
                    archive_base_lsn = fr.lsn - 1;
                    saw_first_frame = true;
                }
                tmp_ops.push(fr.op);
                tmp_tids.push(fr.table_id);
                tmp_lsns.push(fr.lsn);
                tmp_ts.push(fr.ts);
                tmp_fstart.push(pos);
                tmp_flen.push(fr.total_len);
                tmp_ko.push(pos + WAL_REC_HDR);
                tmp_kl.push(fr.key_len);
                tmp_vo.push(pos + WAL_REC_HDR + fr.key_len);
                tmp_vl.push(fr.val_len);
                page_crc = fr.frame_crc;
                page_lsn = fr.lsn;
                pos += fr.total_len;
            }
            if !page_ok {
                if (sb_tail_reached || poff >= (sb.wal_tail_off as i64)) && sb.flushed_lsn > 0 && used >= WAL_PAGE_HDR + WAL_REC_HDR {
                    let stale_pcrc = binary::u32le(page_buf[..], WAL_PAGE_HDR + 28);
                    let sfr = decode_wal_frame(page_buf[WAL_PAGE_HDR..used], stale_pcrc);
                    if sfr.ok && sfr.lsn <= sb.flushed_lsn {
                        break;
                    }
                }
                // CP-203 (`P5b` Landmine #1): Probe every page boundary in `[poff+4K .. poff+span_bytes]`
                // for a valid subsequent `seq == z_seq + 1` (so inflated `used` or mid-WAL bitflips ALWAYS fail closed,
                // and `-EIO` ALWAYS fails closed, while genuine torn uncommitted tails cleanly truncate!).
                if sb_tail_reached || poff >= (sb.wal_tail_off as i64) {
                    var has_next_seq = false;
                    let probe_end = min(poff + span_bytes, zlimit - PAGE_SIZE);
                    var p_off = poff + PAGE_SIZE;
                    while p_off <= probe_end {
                        var nxt_pg: u8[>..] = [];
                        let rrn = bio_read(dev, s, zbase + p_off, PAGE_SIZE, nxt_pg);
                        if rrn.status == storage_sim::IoStatus.Eio { return false; }
                        if storage_sim::io_ok(rrn) && nxt_pg.len >= WAL_PAGE_HDR {
                            match nxt_pg[0..WAL_PAGE_HDR] {
                                #bits(nm: u32le, nu: u32le, nseq: u64le) => {
                                    if nm == WAL_PAGE_MAGIC && (nu as i64) > WAL_PAGE_HDR && nseq == z_seq + 1 {
                                        has_next_seq = true;
                                    }
                                },
                                _ => {},
                            };
                        }
                        if has_next_seq { break; }
                        p_off += PAGE_SIZE;
                    }
                    if !has_next_seq {
                        c.wal_torn_tail_truncated += 1;
                        break;
                    }
                }
                return false;
            }
            if c.tamper_evident {
                let dig = blake3::hash(page_buf[0..span_bytes]);
                let _ = blake3::mmr_append(c.mmr, dig);
            }
            for i in 0..tmp_ops.len {
                c.wal_archive.append(page_buf[tmp_fstart[i]..tmp_fstart[i] + tmp_flen[i]]);
                if tmp_lsns[i] > sb.flushed_lsn || tmp_ops[i] == OP_CURSOR_ADVANCE || tmp_ops[i] == OP_RANGE_DEL {
                    let k = page_buf[tmp_ko[i]..tmp_ko[i] + tmp_kl[i]];
                    let v = page_buf[tmp_vo[i]..tmp_vo[i] + tmp_vl[i]];
                    apply_entry_mem(c, tmp_ops[i], tmp_tids[i], k, v, tmp_lsns[i], tmp_ts[i]);
                }
            }
            z_crc = page_crc;
            cur_lsn = page_lsn;
            z_tail = (poff + span_bytes) as u64;
            z_had_valid = true;
            if z_tail >= sb.wal_tail_off { sb_tail_reached = true; }
            if z_tail == sb.wal_tail_off && z_crc == sb.last_crc {
                matched_sb_crc = true;
                sb_tail_reached = true;
            }
            z_seq += 1;
            poff += span_bytes;
        }
        if z_had_valid {
            active_zone = cur_z;
            cur_crc = z_crc;
            cur_seq = z_seq;
            valid_tail_off = z_tail;
        }
    }
    c.wal_zone_idx = active_zone;

    // Fail closed if committed superblock WAL watermark or CRC chain is missing/corrupt!
    if cur_lsn < sb.committed_lsn || cur_lsn < sb.flushed_lsn || !sb_tail_reached || !matched_sb_crc {
        return false;
    }

    bounds_recover(c.bounds, sb.flushed_lsn, cur_lsn);
    c.wal_tail_off = valid_tail_off;
    c.wal_page_seq = cur_seq;
    c.last_crc = cur_crc;
    c.wal_archive_base_lsn = archive_base_lsn;
    c.wal_archive_base_crc = 0;
    c.wal_stream_base_lsn = archive_base_lsn;
    c.wal_stream_pos = c.wal_archive.len;
    if c.cfg.max_wal_archive_bytes > 0 && c.wal_archive.len > c.cfg.max_wal_archive_bytes {
        truncate_wal_archive(c, c.cfg.max_wal_archive_bytes);
    }
    // Verify recovered `CompactMmr` against superblock root when no post-SB WAL tail extended it!
    if c.tamper_evident && sb.mmr_leaf_count > 0 {
        if c.mmr.leaf_count < sb.mmr_leaf_count { return false; }
        if c.mmr.leaf_count == sb.mmr_leaf_count {
            let rec_root = blake3::mmr_root(c.mmr);
            if !blake3::digest_eq(rec_root, sb.mmr_root) { return false; }
        }
    }
    // Notices are not rebuilt on recovery, so any subscriber behind `cur_lsn` must resync.
    c.min_retained_lsn = if cur_lsn == U64_MAX { U64_MAX } else { cur_lsn + 1 };
    return true;
}

// ============================================================================
// 7. BLAKE3-256 Incremental Snapshots & PITR `restore_until`
// ============================================================================

fn compute_manifest_hash(base_lsn: u64, segs: const ColdSegDesc[:],
                         cursors: const DurableCursor[:], out: u8[32]&) {
    var mh = blake3::Hasher { .. };
    var hdr_b: u8[24] = [0; 24];
    binary::put_u64le(hdr_b[..], 0, base_lsn);
    binary::put_u64le(hdr_b[..], 8, segs.len as u64);
    binary::put_u64le(hdr_b[..], 16, cursors.len as u64);
    blake3::update(mh, hdr_b[..]);
    for desc in segs {
        blake3::update(mh, desc.digest[..]);
    }
    var cb: u8[24] = [0; 24];
    for cur in cursors {
        binary::put_u64le(cb[..], 0, cur.acked_lsn);
        binary::put_u64le(cb[..], 8, cur.updated_ms);
        binary::put_u64le(cb[..], 16, cur.group_len as u64);
        blake3::update(mh, cb[..]);
        blake3::update(mh, cursor_name(cur));
    }
    blake3::finalize(mh, out);
}

fn create_snapshot<D>(c: GforkCore&, dev: D&, s: sim::Sim&,
                      store: ContentStore&, man_out: SnapshotManifest&) -> bool {
    return create_snapshot_obj(c, dev, s, store, man_out);
}

// PITR: restores exact KV state & durable cursors as of `target_lsn` from a BLAKE3-256
// snapshot + continuous WAL archive (fails closed on tampered manifest, chunk, CRC chain, or truncated WAL!).
fn restore_until(target_lsn: u64, snap: const SnapshotManifest&, store: ContentStore&,
                 wal_archive: const u8[:], out: TempSnap&) -> bool {
    return restore_until_obj(target_lsn, snap, store, wal_archive, out);
}

// Generic `<C>` ObjectStore chunk key formatting (`chunks/<64hex>`).
fn chunk_obj_key(digest: const u8[32]&, out: u8[>..]&) {
    out.clear();
    out.append("chunks/");
    binary::append_hex(out, digest[..]);
}

// Monomorphized `<D, C>` snapshot upload over ANY `ObjectStore` (`ContentStore`, `SimS3`, `S3Client`).
fn create_snapshot_obj<D, C>(c: GforkCore&, dev: D&, s: sim::Sim&,
                             store: C&, man_out: SnapshotManifest&) -> bool {
    man_out.base_lsn = 0;
    man_out.segs.clear();
    man_out.cursors.clear();
    freeze_warm(c);
    if !flush_cold(c, dev, s) { return false; }
    man_out.base_lsn = c.bounds.flushed;
    var kbuf: u8[>..] = [];
    var etag: u8[>..] = [];
    var vbuf: u8[>..] = [];
    var miss_idx: i64[>..] = [];
    var miss_offs: i64[>..] = [];
    var miss_lens: i64[>..] = [];
    for si in 0..c.cold_segs.len {
        let desc = c.cold_segs[si];
        chunk_obj_key(desc.digest, kbuf);
        if !::obj_has(store, kbuf[..]) {
            miss_idx.push(si);
            miss_offs.push(desc.disk_off as i64);
            miss_lens.push(desc.disk_len as i64);
        }
        man_out.segs.push(desc);
    }
    if miss_idx.len > 0 {
        var upload_ok = true;
        let pr = bio_read_pipeline(dev, s, miss_offs[..], miss_lens[..], 4) { mi, raw =>
            let desc = c.cold_segs[miss_idx[mi]];
            chunk_obj_key(desc.digest, kbuf);
            let actual = blake3::hash(raw);
            var seg_ok = false;
            if blake3::digest_eq(actual, desc.digest) {
                for _ in 0..3 {
                    let rc = ::obj_put_if_absent(store, kbuf[..], raw, etag);
                    if rc == storage_sim::OBJ_OK { seg_ok = true; break; }
                    // Reconcile 412 or AmbiguousPut by reading back and verifying exact BLAKE3 digest!
                    if ::obj_get(store, kbuf[..], vbuf, etag) {
                        let vdig = blake3::hash(vbuf[..]);
                        if blake3::digest_eq(vdig, desc.digest) { seg_ok = true; break; }
                        seg_ok = false;
                        break;
                    }
                }
            }
            if !seg_ok { upload_ok = false; }
            seg_ok
        };
        if !storage_sim::io_ok(pr) || !upload_ok { return false; }
    }
    for cur in c.cursors { man_out.cursors.push(cur); }
    compute_manifest_hash(man_out.base_lsn, man_out.segs[..], man_out.cursors[..], man_out.manifest_hash);
    return true;
}

// Monomorphized `<C>` PITR restore over ANY `ObjectStore` (`ContentStore`, `SimS3`, `S3Client`).
fn restore_until_obj<C>(target_lsn: u64, snap: const SnapshotManifest&, store: C&,
                        wal_archive: const u8[:], out: TempSnap&, base_crc: u32 = 0) -> bool {
    out.as_of_lsn = target_lsn;
    out.valid = false;
    let rs_obj = random_seed();
    out.hash_seed = if rs_obj != 0 { rs_obj } else { 0x9E3779B97F4A7C15 };
    out.arena.clear();
    out.recs.clear();
    out.buckets.clear();
    out.cursors.clear();
    if target_lsn < snap.base_lsn { return false; }
    var expected_mh: u8[32] = [0; 32];
    compute_manifest_hash(snap.base_lsn, snap.segs[..], snap.cursors[..], expected_mh);
    if !blake3::digest_eq(expected_mh, snap.manifest_hash) { return false; }

    var recs: KvRec[>..] = [];
    var s_arena: u8[>..] = [];
    var kbuf: u8[>..] = [];
    var cbuf: u8[>..] = [];
    var etag: u8[>..] = [];
    for desc in snap.segs {
        chunk_obj_key(desc.digest, kbuf);
        if !::obj_get(store, kbuf[..], cbuf, etag) { return false; }
        if !decode_cold_segment(cbuf[..], desc.digest, recs, s_arena) { return false; }
        for e in recs {
            if e.table_id == CURSOR_TABLE_ID { continue; }
            if e.lsn <= target_lsn {
                let ek = s_arena[e.k_off..e.k_off + e.k_len];
                let ev = s_arena[e.v_off..e.v_off + e.v_len];
                if e.is_delta {
                    let ei = arena_index_find(out.buckets, out.recs[..], out.arena[..], e.table_id, ek, false, out.hash_seed);
                    var base_v: u8[>..] = [];
                    if ei >= 0 && !out.recs[ei].deleted {
                        base_v.append(out.arena[out.recs[ei].v_off..out.recs[ei].v_off + out.recs[ei].v_len]);
                    }
                    var folded: u8[>..] = [];
                    apply_delta_chain(base_v[..], ev, folded);
                    let _ = arena_index_put(out.buckets, out.recs, out.arena,
                                            e.table_id, false, e.lsn, e.ts, 0,
                                            ek, folded[..], true, out.hash_seed);
                } else {
                    let _ = arena_index_put(out.buckets, out.recs, out.arena,
                                            e.table_id, e.deleted, e.lsn, e.ts, 0,
                                            ek, ev, true, out.hash_seed);
                }
            }
        }
    }
    for cur in snap.cursors { out.cursors.push(cur); }
    if target_lsn > snap.base_lsn {
        var pos: i64 = 0;
        var cur_crc: u32 = base_crc;
        var prev_lsn: u64 = 0;
        while prev_lsn < target_lsn && pos < wal_archive.len {
            let fr = decode_wal_frame(wal_archive[pos..], cur_crc);
            let rotated_first = pos == 0 && fr.lsn >= 1 && fr.lsn <= snap.base_lsn + 1;
            if !fr.ok || (!rotated_first && fr.lsn != prev_lsn + 1) { return false; }
            cur_crc = fr.frame_crc;
            prev_lsn = fr.lsn;
            if fr.lsn > snap.base_lsn {
                let key = wal_archive[pos + WAL_REC_HDR..pos + WAL_REC_HDR + fr.key_len];
                let val = wal_archive[pos + WAL_REC_HDR + fr.key_len..pos + fr.total_len];
                if fr.op == OP_CURSOR_ADVANCE {
                    if val.len >= 8 {
                        let ack = match val[0..8] { #bits(v: u64le) => v, _ => 0 as u64 };
                        apply_cursor_update(out.cursors, key, ack, fr.ts);
                    }
                } else if fr.op == OP_RANGE_DEL {
                    for ri in 0..out.recs.len {
                        let rr = out.recs[ri];
                        if rr.active && !rr.deleted && rr.table_id == fr.table_id && rr.lsn < fr.lsn {
                            let rk = out.arena[rr.k_off..rr.k_off + rr.k_len];
                            if binary::bytes_cmp(rk, key) >= 0 && binary::bytes_cmp(rk, val) < 0 {
                                out.recs[ri].deleted = true;
                                out.recs[ri].lsn = fr.lsn;
                            }
                        }
                    }
                } else if fr.op == OP_DELTA {
                    let ei = arena_index_find(out.buckets, out.recs[..], out.arena[..], fr.table_id, key, false, out.hash_seed);
                    var base_v: u8[>..] = [];
                    if ei >= 0 && !out.recs[ei].deleted {
                        base_v.append(out.arena[out.recs[ei].v_off..out.recs[ei].v_off + out.recs[ei].v_len]);
                    }
                    var folded: u8[>..] = [];
                    let _ = fold_delta_payload(base_v[..], val, folded);
                    let _ = arena_index_put(out.buckets, out.recs, out.arena,
                                            fr.table_id, false, fr.lsn, fr.ts, 0,
                                            key, folded[..], true, out.hash_seed);
                } else {
                    let _ = arena_index_put(out.buckets, out.recs, out.arena,
                                            fr.table_id, fr.op == OP_DEL, fr.lsn, fr.ts, 0,
                                            key, val, true, out.hash_seed);
                }
            }
            pos += fr.total_len;
        }
        if prev_lsn < target_lsn { return false; }
    }
    out.valid = true;
    return true;
}

// ============================================================================
// 8. Unified Reactive WAL Watch & Unpinned Temporal `snap_as_of`
// ============================================================================

pure fn notice_matches(c: const GforkCore&, n: const CommitNotice&, table_mask: u64, key_filter: u64) -> bool {
    if (n.table_mask & table_mask) == 0 { return false; }
    if key_filter == 0 { return true; }
    if n.key_bloom_64 != BLOOM_OVERFLOW_SENTINEL {
        let bit = (1 as u64) << (key_filter & 63);
        return (n.key_bloom_64 & bit) != 0;
    }
    for i in n.overflow_off..n.overflow_off + n.overflow_len {
        let kr = c.notice_overflow[i];
        if kr.key_hash == key_filter && (kr.table_id < 64 && ((table_mask & ((1 as u64) << kr.table_id)) != 0)) {
            return true;
        }
    }
    return false;
}

// Reconnectable gap-free WAL watch wired through `SubRing`: enforces `min_retained_lsn`
// compaction bounds and `sub.state.cap` slow-client eviction isolation.
fn watch_from(c: const GforkCore&, sub: SubRing&, last_lsn: u64, min_lsn: u64,
              out: CommitNotice[>..]&) -> WatchStatus {
    out.clear();
    if sub.state.evicted { return WatchStatus.NeedResync; }
    let start_after = if min_lsn > 0 && (min_lsn - 1) > last_lsn { min_lsn - 1 } else { last_lsn };
    let want_next = if start_after == U64_MAX { U64_MAX } else { start_after + 1 };
    if want_next < c.min_retained_lsn {
        return WatchStatus.NeedResync;
    }
    // Binary-search monotonic `c.notices` for first `lsn > start_after` (kills O(N) scan!).
    var lo_n: i64 = 0;
    var hi_n = c.notices.len;
    while lo_n < hi_n {
        let mid = lo_n + ((hi_n - lo_n) >> 1);
        if c.notices[mid].lsn <= start_after { lo_n = mid + 1; } else { hi_n = mid; }
    }
    // Enqueue all matching notices after `start_after` into `sub`; overflow triggers slow-client eviction.
    for ni in lo_n..c.notices.len {
        let n = c.notices[ni];
        if notice_matches(c, n, sub.table_mask, sub.key_filter) {
            if !sub_push_notice(sub, ni) {
                return WatchStatus.NeedResync;
            }
        }
    }
    var nidx: i64 = -1;
    while sub_pop_notice(sub, nidx) {
        if nidx >= 0 && nidx < c.notices.len {
            let n = c.notices[nidx];
            out.push(n);
            if n.lsn > sub.state.last_lsn { sub_set_last_lsn(sub, n.lsn); }
        }
    }
    return if out.len > 0 { WatchStatus.Ok } else { WatchStatus.Empty };
}

// Unified Temporal `snap_as_of(lsn)`: reads Cold O_DIRECT segments (BLAKE3 verified, skipping segments
// excluded by `table_mask` or `min_lsn > target_lsn`) + WAL archive WITHOUT pinning Hot/Warm MVCC epochs!
fn snap_as_of<D>(c: GforkCore&, dev: D&, s: sim::Sim&, target_lsn: u64, out: TempSnap&,
                 table_mask: u64 = 0xFFFFFFFFFFFFFFFF) -> bool {
    out.as_of_lsn = target_lsn;
    out.valid = false;
    out.hash_seed = c.hash_seed;
    out.arena.clear();
    out.recs.clear();
    out.buckets.clear();
    out.cursors.clear();
    if target_lsn > c.bounds.tail { return false; }

    if target_lsn > 0 {
        let ok_cold = cold_for_each_seg(c, dev, s, table_mask, 0, target_lsn, false) { _si, _desc, recs, s_arena =>
            for e in recs {
                if e.lsn <= target_lsn && (table_mask == 0xFFFFFFFFFFFFFFFF || (table_mask & ((1 as u64) << ((e.table_id & 63) as u64))) != 0) {
                    let ek = s_arena[e.k_off..e.k_off + e.k_len];
                    let ev = s_arena[e.v_off..e.v_off + e.v_len];
                    if e.is_delta {
                        let ei = arena_index_find(out.buckets, out.recs[..], out.arena[..], e.table_id, ek, false, out.hash_seed);
                        var base_v: u8[>..] = [];
                        if ei >= 0 && !out.recs[ei].deleted {
                            base_v.append(out.arena[out.recs[ei].v_off..out.recs[ei].v_off + out.recs[ei].v_len]);
                        }
                        var folded: u8[>..] = [];
                        apply_delta_chain(base_v[..], ev, folded);
                        let _ = arena_index_put(out.buckets, out.recs, out.arena, e.table_id, false, e.lsn, e.ts, 0, ek, folded[..], true, out.hash_seed);
                    } else {
                        let _ = arena_index_put(out.buckets, out.recs, out.arena, e.table_id, e.deleted, e.lsn, e.ts, 0, ek, ev, true, out.hash_seed);
                    }
                }
            }
            true
        };
        if !ok_cold { return false; }
    }

    if target_lsn > 0 {
        // Fail closed if `truncate_wal_archive` dropped unflushed LSNs `[bounds.flushed+1..wal_archive_base_lsn]`.
        if c.bounds.flushed < c.wal_archive_base_lsn && target_lsn > c.bounds.flushed {
            return false;
        }
        var pos: i64 = 0;
        var cur_crc: u32 = c.wal_archive_base_crc;
        var prev_lsn: u64 = c.wal_archive_base_lsn;
        while prev_lsn < target_lsn && pos < c.wal_archive.len {
            let fr = decode_wal_frame(c.wal_archive[pos..], cur_crc);
            if !fr.ok || fr.lsn != prev_lsn + 1 { return false; }
            cur_crc = fr.frame_crc;
            prev_lsn = fr.lsn;
            let key = c.wal_archive[pos + WAL_REC_HDR..pos + WAL_REC_HDR + fr.key_len];
            let val = c.wal_archive[pos + WAL_REC_HDR + fr.key_len..pos + fr.total_len];
            if fr.op == OP_CURSOR_ADVANCE {
                if val.len >= 8 {
                    let ack = match val[0..8] { #bits(v: u64le) => v, _ => 0 as u64 };
                    apply_cursor_update(out.cursors, key, ack, fr.ts);
                }
            } else if table_mask != 0xFFFFFFFFFFFFFFFF && (table_mask & ((1 as u64) << ((fr.table_id & 63) as u64))) == 0 {
                // Skip WAL frame for tables excluded by `table_mask`.
            } else if fr.op == OP_RANGE_DEL {
                for ri in 0..out.recs.len {
                    let rr_i = out.recs[ri];
                    if !rr_i.active || rr_i.deleted || rr_i.table_id != fr.table_id || rr_i.lsn >= fr.lsn { continue; }
                    let rk = out.arena[rr_i.k_off..rr_i.k_off + rr_i.k_len];
                    if binary::bytes_cmp(rk, key) >= 0 && binary::bytes_cmp(rk, val) < 0 {
                        out.recs[ri].deleted = true;
                        out.recs[ri].lsn = fr.lsn;
                    }
                }
            } else if fr.op == OP_DELTA {
                // Stage 52B (`T3` per-key `cold_lsn` fix!): NEVER skip WAL frames using a global scalar `max_cold_lsn`!
                let ei = arena_index_find(out.buckets, out.recs[..], out.arena[..], fr.table_id, key, false, out.hash_seed);
                if ei < 0 || fr.lsn > out.recs[ei].lsn {
                    var base_v: u8[>..] = [];
                    if ei >= 0 && !out.recs[ei].deleted {
                        base_v.append(out.arena[out.recs[ei].v_off..out.recs[ei].v_off + out.recs[ei].v_len]);
                    }
                    var folded: u8[>..] = [];
                    let _ = fold_delta_payload(base_v[..], val, folded);
                    let _ = arena_index_put(out.buckets, out.recs, out.arena, fr.table_id, false, fr.lsn, fr.ts, 0, key, folded[..], true, out.hash_seed);
                }
            } else {
                // Stage 52B (`T3` per-key `cold_lsn` fix!): `monotonic = true` enforces per-key `lsn >= existing.lsn`!
                let _ = arena_index_put(out.buckets, out.recs, out.arena,
                                        fr.table_id, fr.op == OP_DEL, fr.lsn, fr.ts, 0,
                                        key, val, true, out.hash_seed);
            }
            pos += fr.total_len;
        }
        if target_lsn > c.wal_archive_base_lsn && prev_lsn < target_lsn { return false; }
    }
    out.valid = true;
    return true;
}

fn temp_snap_get(snap: TempSnap&, table_id: u8, key: const u8[:], out_val: u8[>..]&) -> bool {
    out_val.clear();
    let idx = arena_index_find(snap.buckets, snap.recs[..], snap.arena[..], table_id, key, false, snap.hash_seed);
    if idx < 0 { return false; }
    let rec = snap.recs[idx];
    if rec.deleted { return false; }
    out_val.append(snap.arena[rec.v_off..rec.v_off + rec.v_len]);
    return true;
}

// Pluggable `inspect_html` view hook (M3 integration for `gfork_dash`).
fn inspect_html(c: const GforkCore&, out: u8[>..]&) {
    let ks: (const u8[:])[6] = ["flushed_lsn", "head_lsn", "ro_lsn", "tail_lsn", "cold_segments", "active_epochs"];
    let v0 = str(c.bounds.flushed);
    let v1 = str(c.bounds.head);
    let v2 = str(c.bounds.ro);
    let v3 = str(c.bounds.tail);
    let v4 = str(c.cold_segs.len);
    let v5 = str(c.epochs.active_readers);
    let vs: (const u8[:])[6] = [v0[..], v1[..], v2[..], v3[..], v4[..], v5[..]];
    trace_ir::inspect_card_html("GforkCore HybridLog", ks[..], vs[..], out);
}
