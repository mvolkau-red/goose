// Stage 37A-3: Unified Native Streams, Competing-Consumer Work Queues & Delayed Jobs.
// - Immutable partitioned S3-tiered cold logs (`watch_from<C>` tails Cold S3 -> Hot in strict offset order).
// - Exact-once producer sequence deduplication (`producer_id -> last_seq`).
// - Competing-consumer leases (`claim` / `ack` / `nack` / `extend_lease`) with `MonoNs` visibility timeout,
//   strictly monotonic `fence_token: u64` fencing stale workers, and automatic dead-letter routing (`dlq`).
// - Delayed / scheduled visibility (`visible_at_wall_ns`, folding `_sched/` cleanly into streams).
// - Formal `@spec::model("gfork_stream")` verified by exhaustive exact BFS (including `TEMP_INEVITABLE`).
namespace gfork_stream;

import std, sim, time, binary, blake3, spec, storage_sim, gfork_core, shard_router, gfork_pack.pac;

const MAX_LEASE_MS: i64 = 31536000000; // 1 year cap prevents `MonoNs` i64 overflow
const PRIO_P0:      u8  = 0;           // Highest priority lane
const PRIO_P1:      u8  = 1;
const PRIO_P2:      u8  = 2;           // Default priority lane
const PRIO_P3:      u8  = 3;           // Background / bulk lane
const READY_OFF_MASK: u64 = 0x03FFFFFFFFFFFFFF; // Lower 58 bits = offset; upper 2 bits (58..59) = prio (0..3)

pure fn pack_ready_key(prio: u8, offset: u64) -> u64 {
    let p: u64 = prio & 3;
    return (p << 58) | (offset & READY_OFF_MASK);
}

pure fn unpack_ready_offset(k: u64) -> u64 {
    return k & READY_OFF_MASK;
}

// Capped exponential retry backoff in nanoseconds (`base_ms * 2^(deliveries - 1)` clamped to `max_ms`).
pure fn backoff_delay_ns(deliveries: i32, base_ms: i64 = 100, max_ms: i64 = 30000) -> i64 {
    let b = if base_ms < 1 { 1 } else { base_ms };
    let cap = if max_ms < b { b } else if max_ms > MAX_LEASE_MS { MAX_LEASE_MS } else { max_ms };
    let sh = if deliveries <= 1 { 0 } else if deliveries > 20 { 20 } else { (deliveries - 1) as i64 };
    var d = b;
    for _ in 0..sh {
        if d > cap / 2 { d = cap; break; }
        d *= 2;
    }
    return d * time::NS_PER_MS;
}

enum MsgStatus {
    Ready,
    Leased,
    Acked,
    Dlq,
}

struct StreamMsg {
    offset:             u64          = 0,
    producer_id:        u64          = 0,
    producer_seq:       u64          = 0,
    visible_at_wall_ns: i64          = 0,
    status:             MsgStatus    = MsgStatus.Ready,
    fence_token:        u64          = 0,
    deliveries:         i32          = 0,
    prio:               u8           = 0,
    lease_until:        time::MonoNs = time::MonoNs { ns: 0 },
    p_off:              i64          = 0,
    p_len:              i64          = 0,
}

struct ColdStreamSeg {
    seg_id:          u64    = 0,
    first_offset:    u64    = 0,
    last_offset:     u64    = 0,
    sealed_wall_sec: i64    = 0,
    digest:          u8[32] = [0; 32],
}

const DEFAULT_MAX_PRODUCERS: i64 = 4096;

struct ProducerSeq {
    producer_id:   u64 = 0,
    last_seq:      u64 = 0,
    last_seen_off: u64 = 0,
    lru_prev:      i32 = -1,
    lru_next:      i32 = -1,
    alive:         bool = true,
}

struct DelayNode {
    visible_at_wall_ns: i64 = 0,
    offset:             u64 = 0,
}

struct LeaseNode {
    lease_until_ns: i64 = 0,
    offset:         u64 = 0,
    fence_token:    u64 = 0,
}

root struct StreamPartition {
    name:             u8[>..]             = "default",
    part_hash64:      u64                 = 0, // CP-203: hoisted `blake3::hash(name)` computed once in `partition_init`!
    next_offset:      u64                 = 1,
    first_hot_offset: u64                 = 1,
    next_fence:       u64                 = 1,
    max_deliveries:   i32                 = 3,
    next_seg_id:      u64                 = 1,
    first_active:     i64                 = 0,
    max_producers:    i64                 = DEFAULT_MAX_PRODUCERS,
    hot_bytes:        i64                 = 0,
    lru_head:         i32                 = -1,
    lru_tail:         i32                 = -1,
    prod_live:        i64                 = 0,
    prod_tombstones:  i64                 = 0,
    msgs:             StreamMsg[>..]      = [],
    payload_arena:    u8[>..]             = [],
    producers:        ProducerSeq[>..]    = [],
    prod_free:        i32[>..]            = [],
    prod_tab:         i64[>..]            = [],
    ready_heap:       u64[>..]            = [],
    delay_heap:       DelayNode[>..]      = [],
    lease_heap:       LeaseNode[>..]      = [],
    cold_segs:        ColdStreamSeg[>..]  = [],
    dlq_offsets:      u64[>..]            = [],
    wal_backed:       bool                = false,
}

pure fn prod_mix(id: u64) -> u64 {
    var x = id ^ (id >> 33);
    x *= 0xFF51AFD7ED558CCD;
    x ^= x >> 33;
    return x;
}

fn prod_rehash(p: StreamPartition&, cap: i64) {
    p.prod_tab.clear();
    p.prod_tab.resize(cap, -1);
    p.prod_tombstones = 0;
    let mask = cap - 1;
    for i in 0..p.producers.len {
        if !p.producers[i].alive { continue; }
        var sl = (prod_mix(p.producers[i].producer_id) as! i64) & mask;
        while p.prod_tab[sl] >= 0 { sl = (sl + 1) & mask; }
        p.prod_tab[sl] = i;
    }
}

fn prod_find_idx(p: const StreamPartition&, producer_id: u64) -> i64 {
    if p.prod_tab.len == 0 { return -1; }
    let mask = p.prod_tab.len - 1;
    var sl = (prod_mix(producer_id) as! i64) & mask;
    for _ in 0..p.prod_tab.len {
        let idx = p.prod_tab[sl];
        if idx == -1 { return -1; }
        if idx >= 0 && p.producers[idx].alive && p.producers[idx].producer_id == producer_id { return idx; }
        sl = (sl + 1) & mask;
    }
    return -1;
}

fn prod_lru_unlink(p: StreamPartition&, idx: i32) {
    let pr = p.producers[idx].lru_prev;
    let nx = p.producers[idx].lru_next;
    if pr >= 0 { p.producers[pr].lru_next = nx; } else if p.lru_head == idx { p.lru_head = nx; }
    if nx >= 0 { p.producers[nx].lru_prev = pr; } else if p.lru_tail == idx { p.lru_tail = pr; }
    p.producers[idx].lru_prev = -1;
    p.producers[idx].lru_next = -1;
}

fn prod_lru_push_head(p: StreamPartition&, idx: i32) {
    p.producers[idx].lru_prev = -1;
    p.producers[idx].lru_next = p.lru_head;
    if p.lru_head >= 0 { p.producers[p.lru_head].lru_prev = idx; }
    p.lru_head = idx;
    if p.lru_tail < 0 { p.lru_tail = idx; }
}

fn prod_tab_tombstone(p: StreamPartition&, producer_id: u64) {
    if p.prod_tab.len == 0 { return; }
    let mask = p.prod_tab.len - 1;
    var sl = (prod_mix(producer_id) as! i64) & mask;
    for _ in 0..p.prod_tab.len {
        let idx = p.prod_tab[sl];
        if idx == -1 { return; }
        if idx >= 0 && p.producers[idx].producer_id == producer_id {
            p.prod_tab[sl] = -2;
            p.prod_tombstones += 1;
            return;
        }
        sl = (sl + 1) & mask;
    }
}

fn prod_tab_insert(p: StreamPartition&, producer_id: u64, slot: i64) {
    if p.prod_tab.len == 0 || (p.prod_live + p.prod_tombstones + 1) * 2 > p.prod_tab.len {
        var ncap: i64 = if p.prod_tab.len == 0 { 16 } else { p.prod_tab.len };
        while (p.prod_live + 1) * 2 > ncap { ncap *= 2; }
        prod_rehash(p, ncap);
        return;
    }
    let mask = p.prod_tab.len - 1;
    var sl = (prod_mix(producer_id) as! i64) & mask;
    while p.prod_tab[sl] >= 0 { sl = (sl + 1) & mask; }
    if p.prod_tab[sl] == -2 && p.prod_tombstones > 0 { p.prod_tombstones -= 1; }
    p.prod_tab[sl] = slot;
}

// Evicts LRU tail producers whose `last_seen_off` is older than `max_idle_offsets` behind the latest offset.
fn evict_stale_producers(p: StreamPartition&, max_idle_offsets: u64) -> i64 {
    if p.next_offset <= 1 { return 0; }
    let last_off = p.next_offset - 1;
    var evicted: i64 = 0;
    while p.lru_tail >= 0 {
        let idx = p.lru_tail;
        let seen = p.producers[idx].last_seen_off;
        if seen >= last_off || (last_off - seen) <= max_idle_offsets { break; }
        prod_lru_unlink(p, idx);
        prod_tab_tombstone(p, p.producers[idx].producer_id);
        p.producers[idx].alive = false;
        p.prod_free.push(idx);
        p.prod_live -= 1;
        evicted += 1;
    }
    return evicted;
}

pure fn delay_before(a: DelayNode, b: DelayNode) -> bool {
    return a.visible_at_wall_ns < b.visible_at_wall_ns ||
           (a.visible_at_wall_ns == b.visible_at_wall_ns && a.offset < b.offset);
}

pure fn lease_before(a: LeaseNode, b: LeaseNode) -> bool {
    return a.lease_until_ns < b.lease_until_ns ||
           (a.lease_until_ns == b.lease_until_ns && a.offset < b.offset);
}

fn push_ready_or_delay(p: StreamPartition&, off: u64, visible_at_wall_ns: i64, prio: u8 = 0) {
    if visible_at_wall_ns > 0 {
        heap_push(p.delay_heap, DelayNode { visible_at_wall_ns: visible_at_wall_ns, offset: off }) { a, b => delay_before(a, b) };
    } else {
        heap_push(p.ready_heap, pack_ready_key(prio, off)) { a, b => a < b };
    }
}

pure fn valid_partition_name(name: const u8[:]) -> bool {
    if name.len == 0 || name.len > 64 { return false; }
    for b in name {
        let ok = (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') ||
                 (b >= '0' && b <= '9') || b == '_' || b == '-';
        if !ok { return false; }
    }
    return true;
}

fn partition_init(p: StreamPartition&, name: const u8[:], max_deliveries: i32 = 3,
                  max_producers: i64 = DEFAULT_MAX_PRODUCERS) -> bool {
    if !valid_partition_name(name) { return false; }
    p.name.clear();
    p.name.append(name);
    p.part_hash64 = stream_part_hash64(name);
    p.next_offset = 1;
    p.first_hot_offset = 1;
    p.next_fence = 1;
    p.max_deliveries = if max_deliveries < 1 { 1 } else { max_deliveries };
    p.next_seg_id = 1;
    p.first_active = 0;
    p.max_producers = if max_producers < 1 { 1 } else { max_producers };
    p.hot_bytes = 0;
    p.lru_head = -1;
    p.lru_tail = -1;
    p.prod_live = 0;
    p.prod_tombstones = 0;
    p.msgs.clear();
    p.payload_arena.clear();
    p.producers.clear();
    p.prod_free.clear();
    p.prod_tab.clear();
    p.ready_heap.clear();
    p.delay_heap.clear();
    p.lease_heap.clear();
    p.cold_segs.clear();
    p.dlq_offsets.clear();
    p.wal_backed = false;
    return true;
}

// 1-line zero-config WAL-backed stream opener (`table_id = gfork_core::STREAM_TABLE_ID = 61`, 0 RAM payload copy!).
fn stream_open(p: StreamPartition&, name: const u8[:], max_deliveries: i32 = 3,
               max_producers: i64 = DEFAULT_MAX_PRODUCERS) -> bool {
    if !partition_init(p, name, max_deliveries, max_producers) { return false; }
    p.wal_backed = true;
    return true;
}

// Stage 43B (`A4-dedup`): Fixed 16 B binary WAL key `[part_hash64:8][offset:8]` (bit 63 = 1 for
// 24 B status-delta WAL frames — cuts write amplification from 3x payload rewrites to ~1.01x!).
const STREAM_STATUS_BIT:    u64 = 0x8000000000000000;
const STREAM_STATUS_BYTES:  i64 = 32;
const STREAM_STATUS_BYTES_V1: i64 = 24;
const STREAM_META_MAGIC:    u32 = 0x4D545347; // "GSTM"

fn stream_part_hash64(name: const u8[:]) -> u64 {
    let dig = blake3::hash(name);
    let h = binary::u64le(dig[..], 0);
    return if h == 0 { 1 } else { h };
}

// Encodes `off_b` in big-endian so payload keys (`bit 63 = 0`) and status keys (`bit 63 = 1`)
// are strictly lexicographically ordered by `offset` (enabling O(1) `OP_RANGE_DEL` GC!).
fn stream_wal_key16_hashed(part_hash: u64, offset: u64, is_status: bool) -> u8[16] {
    var out: u8[16] = [0; 16];
    let off_b = if is_status { offset | STREAM_STATUS_BIT } else { offset & (~STREAM_STATUS_BIT) };
    binary::put_u64le(out[..], 0, part_hash);
    binary::put_u64be(out[..], 8, off_b);
    return out;
}

fn stream_wal_key_bin_hashed(part_hash: u64, offset: u64, is_status: bool, out: u8[>..]&) {
    let k = stream_wal_key16_hashed(part_hash, offset, is_status);
    out.clear();
    out.append(k[..]);
}

fn stream_wal_key16(part_name: const u8[:], offset: u64, is_status: bool) -> u8[16] {
    return stream_wal_key16_hashed(stream_part_hash64(part_name), offset, is_status);
}

fn stream_wal_key_bin(part_name: const u8[:], offset: u64, is_status: bool, out: u8[>..]&) {
    let k = stream_wal_key16(part_name, offset, is_status);
    out.clear();
    out.append(k[..]);
}

fn stream_wal_key(part_name: const u8[:], offset: u64, out: u8[>..]&) {
    stream_wal_key_bin(part_name, offset, false, out);
}

fn stream_meta_key(part_name: const u8[:], out: u8[>..]&) {
    out.clear();
    out.append("_sm/");
    out.append(part_name);
}

fn encode_status_delta(m: const StreamMsg&, out: u8[32]&) {
    let st_b: u8 = match m.status {
        .Ready  => 0,
        .Leased => 1,
        .Acked  => 2,
        .Dlq    => 3,
    };
    out[0] = st_b;
    out[1] = m.prio & 3;
    out[2] = 0;
    out[3] = 0;
    binary::put_u32le(out[..], 4, (if m.deliveries > 0 { m.deliveries } else { 0 }) as! u32);
    binary::put_u64le(out[..], 8, if m.visible_at_wall_ns > 0 { m.visible_at_wall_ns as! u64 } else { 0 });
    binary::put_u64le(out[..], 16, m.producer_seq);
    binary::put_u64le(out[..], 24, m.fence_token);
}

struct DecodedStatusDelta {
    ok:                 bool      = false,
    status:             MsgStatus = MsgStatus.Ready,
    prio:               u8        = 0,
    deliveries:         i32       = 0,
    visible_at_wall_ns: i64       = 0,
    producer_seq:       u64       = 0,
    fence_token:        u64       = 0,
}

fn decode_status_delta(raw: const u8[:]) -> DecodedStatusDelta {
    if raw.len != STREAM_STATUS_BYTES && raw.len != STREAM_STATUS_BYTES_V1 { return DecodedStatusDelta {}; }
    let st_b = raw[0];
    let prio = raw[1];
    if st_b > 3 || prio > 3 { return DecodedStatusDelta {}; }
    let del_u = binary::u32le(raw, 4);
    let vis_u = binary::u64le(raw, 8);
    let pseq = binary::u64le(raw, 16);
    let ftok: u64 = if raw.len == STREAM_STATUS_BYTES { binary::u64le(raw, 24) } else { 0 };
    if del_u > 0x7FFFFFFF || vis_u > 0x7FFFFFFFFFFFFFFF { return DecodedStatusDelta {}; }
    let st = if st_b == 0 { MsgStatus.Ready }
             else if st_b == 1 { MsgStatus.Leased }
             else if st_b == 2 { MsgStatus.Acked }
             else { MsgStatus.Dlq };
    return DecodedStatusDelta {
        ok: true,
        status: st,
        prio: prio,
        deliveries: del_u as! i32,
        visible_at_wall_ns: vis_u as! i64,
        producer_seq: pseq,
        fence_token: ftok,
    };
}

const STREAM_META_PROD_MAGIC:  u32 = 0x444F5250; // "PROD" persisted producer dedup tail
const STREAM_META_FENCE_MAGIC: u32 = 0x45434E46; // "FNCE" persisted monotonic `next_fence` tail (Stage 52B C0!)

fn persist_partition_meta<D>(p: const StreamPartition&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&) -> bool {
    var mkey: u8[>..] = [];
    stream_meta_key(p.name[..], mkey);
    var mval: u8[>..] = [];
    let hdr_len: i64 = 32;
    let seg_stride: i64 = 64; // seg_id:8, first:8, last:8, sealed:8, digest:32
    mval.resize(hdr_len + p.cold_segs.len * seg_stride, 0);
    binary::put_u32le(mval[..], 0, STREAM_META_MAGIC);
    binary::put_u32le(mval[..], 4, p.cold_segs.len as! u32);
    binary::put_u64le(mval[..], 8, p.first_hot_offset);
    binary::put_u64le(mval[..], 16, p.next_offset);
    binary::put_u64le(mval[..], 24, p.next_seg_id);
    for i in 0..p.cold_segs.len {
        let seg = p.cold_segs[i];
        let o = hdr_len + i * seg_stride;
        binary::put_u64le(mval[..], o + 0, seg.seg_id);
        binary::put_u64le(mval[..], o + 8, seg.first_offset);
        binary::put_u64le(mval[..], o + 16, seg.last_offset);
        binary::put_u64le(mval[..], o + 24, if seg.sealed_wall_sec > 0 { seg.sealed_wall_sec as! u64 } else { 0 });
        copy_from(mval[o + 32..o + 64], seg.digest[..]);
    }
    var live_prods: i64[>..] = [];
    for pi in 0..p.producers.len {
        if p.producers[pi].alive && p.producers[pi].producer_id != 0 {
            live_prods.push(pi);
        }
    }
    let max_p = min(live_prods.len, 4096);
    binary::write_u32le(mval, STREAM_META_PROD_MAGIC);
    binary::write_u32le(mval, max_p as! u32);
    for k in 0..max_p {
        let pr = p.producers[live_prods[k]];
        binary::write_u64le(mval, pr.producer_id);
        binary::write_u64le(mval, pr.last_seq);
        binary::write_u64le(mval, pr.last_seen_off);
    }
    // Stage 52B (`C0` zombie-fence fix!): ALWAYS persist monotonic `next_fence` across `SIGKILL`!
    binary::write_u32le(mval, STREAM_META_FENCE_MAGIC);
    binary::write_u64le(mval, p.next_fence);
    let need = gfork_core::align_page_up(gfork_core::WAL_PAGE_HDR + gfork_core::WAL_REC_HDR + mkey.len + mval.len);
    if !stream_ensure_wal_space(core, dev, s, need) { return false; }
    let _, ok = gfork_core::put(core, dev, s, gfork_core::STREAM_TABLE_ID, mkey[..], mval[..], p.next_offset);
    return ok;
}

fn load_partition_meta<D>(p: StreamPartition&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&) -> bool, bool {
    var mkey: u8[>..] = [];
    stream_meta_key(p.name[..], mkey);
    var raw: u8[>..] = [];
    let found, iok = gfork_core::get(core, dev, s, gfork_core::STREAM_TABLE_ID, mkey[..], raw);
    if !iok { return false, false; }
    if !found { return false, true; }
    if raw.len < 32 || binary::u32le(raw[..], 0) != STREAM_META_MAGIC { return false, false; }
    let n_segs = binary::u32le(raw[..], 4) as i64;
    let base_len = 32 + n_segs * 64;
    if raw.len < base_len { return false, false; }
    p.first_hot_offset = binary::u64le(raw[..], 8);
    if p.first_hot_offset == 0 { p.first_hot_offset = 1; }
    let meta_next = binary::u64le(raw[..], 16);
    if meta_next > p.next_offset { p.next_offset = meta_next; }
    let meta_sid = binary::u64le(raw[..], 24);
    if meta_sid > p.next_seg_id { p.next_seg_id = meta_sid; }
    p.cold_segs.clear();
    for i in 0..n_segs {
        let o = 32 + i * 64;
        var dig: u8[32] = [0; 32];
        copy_from(dig[..], raw[o + 32..o + 64]);
        p.cold_segs.push(ColdStreamSeg {
            seg_id:          binary::u64le(raw[..], o + 0),
            first_offset:    binary::u64le(raw[..], o + 8),
            last_offset:     binary::u64le(raw[..], o + 16),
            sealed_wall_sec: binary::u64le(raw[..], o + 24) as! i64,
            digest:          dig,
        });
    }
    var cur_pos = base_len;
    if cur_pos < raw.len && binary::u32le(raw[..], cur_pos) == STREAM_META_PROD_MAGIC {
        if cur_pos + 8 > raw.len { return false, false; }
        let n_prods = binary::u32le(raw[..], cur_pos + 4) as i64;
        cur_pos += 8;
        if cur_pos + n_prods * 24 > raw.len { return false, false; }
        for _ in 0..n_prods {
            let pid = binary::u64le(raw[..], cur_pos);
            let lseq = binary::u64le(raw[..], cur_pos + 8);
            let loff = binary::u64le(raw[..], cur_pos + 16);
            cur_pos += 24;
            prod_record_commit(p, pid, lseq, loff);
        }
    }
    if cur_pos < raw.len {
        if cur_pos + 12 != raw.len || binary::u32le(raw[..], cur_pos) != STREAM_META_FENCE_MAGIC {
            return false, false;
        }
        let meta_fence = binary::u64le(raw[..], cur_pos + 4);
        if meta_fence > p.next_fence { p.next_fence = meta_fence; }
    }
    return true, true;
}

fn encode_stream_wal_val(producer_id: u64, producer_seq: u64, visible_at_wall_ns: i64,
                         status: MsgStatus, deliveries: i32, prio: u8,
                         payload: const u8[:], out: u8[>..]&) {
    out.clear();
    let st_b: u64 = match status {
        .Ready  => 0,
        .Leased => 1,
        .Acked  => 2,
        .Dlq    => 3,
    };
    binary::write_uleb128(out, producer_id);
    binary::write_uleb128(out, producer_seq);
    binary::write_uleb128(out, if visible_at_wall_ns > 0 { visible_at_wall_ns as! u64 } else { 0 });
    binary::write_uleb128(out, st_b);
    binary::write_uleb128(out, if deliveries > 0 { deliveries as! u64 } else { 0 });
    binary::write_uleb128(out, prio & 3);
    binary::write_uleb128(out, payload.len as! u64);
    if payload.len > 0 { out.append(payload); }
}

struct DecodedStreamWalVal {
    ok:                 bool      = false,
    producer_id:        u64       = 0,
    producer_seq:       u64       = 0,
    visible_at_wall_ns: i64       = 0,
    status:             MsgStatus = MsgStatus.Ready,
    deliveries:         i32       = 0,
    prio:               u8        = 0,
    pay_off:            i64       = 0,
    pay_len:            i64       = 0,
}

fn decode_stream_wal_val(raw: const u8[:]) -> DecodedStreamWalVal {
    var rd = binary::reader(raw);
    let pid, ok1 = binary::read_uleb128(rd);
    let pseq, ok2 = binary::read_uleb128(rd);
    let vis_u, ok3 = binary::read_uleb128(rd);
    let st_u, ok4 = binary::read_uleb128(rd);
    let del_u, ok5 = binary::read_uleb128(rd);
    let prio_u, ok6 = binary::read_uleb128(rd);
    let plen_u, ok7 = binary::read_uleb128(rd);
    let pos = rd.pos;
    if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || !ok7 || st_u > 3 || prio_u > 3 {
        return DecodedStreamWalVal {};
    }
    if vis_u > 0x7FFFFFFFFFFFFFFF || del_u > 0x7FFFFFFF || plen_u > ((raw.len - pos) as! u64) {
        return DecodedStreamWalVal {};
    }
    let plen = plen_u as! i64;
    if pos + plen != raw.len { return DecodedStreamWalVal {}; }
    let st = if st_u == 0 { MsgStatus.Ready }
             else if st_u == 1 { MsgStatus.Leased }
             else if st_u == 2 { MsgStatus.Acked }
             else { MsgStatus.Dlq };
    return DecodedStreamWalVal {
        ok: true,
        producer_id: pid,
        producer_seq: pseq,
        visible_at_wall_ns: vis_u as! i64,
        status: st,
        deliveries: del_u as! i32,
        prio: prio_u as! u8,
        pay_off: pos,
        pay_len: plen,
    };
}

// Shared bounded-LRU producer sequence commit helper (reused by `produce`, `produce_wal`, `recover_stream_wal`, `flow`).
fn prod_record_commit(p: StreamPartition&, producer_id: u64, producer_seq: u64, off: u64) {
    if producer_id == 0 || producer_seq == 0 { return; }
    let pi = prod_find_idx(p, producer_id);
    if pi >= 0 {
        if producer_seq > p.producers[pi].last_seq { p.producers[pi].last_seq = producer_seq; }
        p.producers[pi].last_seen_off = off;
        prod_lru_unlink(p, pi as! i32);
        prod_lru_push_head(p, pi as! i32);
        return;
    }
    var slot: i32 = -1;
    if p.prod_live >= p.max_producers && p.lru_tail >= 0 {
        slot = p.lru_tail;
        prod_lru_unlink(p, slot);
        prod_tab_tombstone(p, p.producers[slot].producer_id);
        p.prod_live -= 1;
    } else if p.prod_free.len > 0 {
        slot = p.prod_free.pop();
    }
    if slot >= 0 {
        p.producers[slot] = ProducerSeq {
            producer_id: producer_id, last_seq: producer_seq, last_seen_off: off, alive: true,
        };
    } else {
        slot = p.producers.len as! i32;
        p.producers.push(ProducerSeq {
            producer_id: producer_id, last_seq: producer_seq, last_seen_off: off, alive: true,
        });
    }
    p.prod_live += 1;
    prod_lru_push_head(p, slot);
    prod_tab_insert(p, producer_id, slot);
}

// Ensures contiguous WAL space in `GforkCore` before stream WAL writes (auto-flushes Cold + rotates WAL!).
fn stream_ensure_wal_space<D>(core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&, need_bytes: i64) -> bool {
    let wal_cap = gfork_core::effective_wal_cap(core);
    if need_bytes <= 0 || need_bytes > wal_cap { return false; }
    if (core.wal_tail_off as i64) + need_bytes <= wal_cap { return true; }
    gfork_core::freeze_warm(core);
    if !gfork_core::flush_cold(core, dev, s) { return false; }
    return gfork_core::rotate_wal(core, dev, s);
}

// Appends a message with exact-once producer sequence check (`producer_id == 0` disables dedup).
// Set `visible_at_wall_ns > now_wall_ns` for delayed / scheduled jobs (O(log N) min-heap).
// Returns `(offset, appended, duplicate)`: duplicate returns `(0, false, true)` cleanly without error!
fn produce(p: StreamPartition&, producer_id: u64, producer_seq: u64, payload: const u8[:],
           visible_at_wall_ns: i64 = 0, prio: u8 = 0) -> u64, bool, bool {
    if p.wal_backed || payload.len > 0xFFFFFFFF { return 0, false, false; }
    let off = p.next_offset;
    if producer_id != 0 {
        if producer_seq == 0 { return 0, false, false; }
        let pi = prod_find_idx(p, producer_id);
        if pi >= 0 {
            if producer_seq <= p.producers[pi].last_seq { return 0, false, true; } // Idempotent dup!
            if producer_seq != p.producers[pi].last_seq + 1 { return 0, false, false; } // Gap rejected!
        } else if producer_seq != 1 {
            return 0, false, false;
        }
        prod_record_commit(p, producer_id, producer_seq, off);
    }
    p.next_offset += 1;
    let poff = p.payload_arena.len;
    p.payload_arena.append(payload);
    p.msgs.push(StreamMsg {
        offset:             off,
        producer_id:        producer_id,
        producer_seq:       producer_seq,
        visible_at_wall_ns: visible_at_wall_ns,
        status:             MsgStatus.Ready,
        fence_token:        0,
        deliveries:         0,
        prio:               prio & 3,
        lease_until:        time::MonoNs { ns: 0 },
        p_off:              poff,
        p_len:              payload.len,
    });
    push_ready_or_delay(p, off, visible_at_wall_ns, prio & 3);
    return off, true, false;
}

// Durable WAL-backed `produce_wal`: writes payload strictly to `GforkCore` (`STREAM_TABLE_ID = 61`,
// leaving `p.payload_arena.len == 0`!) with exact-once producer dedup & 4-band priority lanes!
fn produce_wal<D>(p: StreamPartition&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                  producer_id: u64, producer_seq: u64, payload: const u8[:],
                  visible_at_wall_ns: i64 = 0, prio: u8 = 0) -> u64, bool, bool {
    if (!p.wal_backed && p.msgs.len > 0) || payload.len > 0xFFFFFFFF { return 0, false, false; }
    let off = p.next_offset;
    // Validate producer sequence BEFORE committing WAL frame (0 phantom WAL writes on dup/gap!).
    if producer_id != 0 {
        if producer_seq == 0 { return 0, false, false; }
        let pi = prod_find_idx(p, producer_id);
        if pi >= 0 {
            if producer_seq <= p.producers[pi].last_seq { return 0, false, true; }
            if producer_seq != p.producers[pi].last_seq + 1 { return 0, false, false; }
        } else if producer_seq != 1 {
            return 0, false, false;
        }
    }
    let ph = if p.part_hash64 != 0 { p.part_hash64 } else { stream_part_hash64(p.name[..]) };
    let wkey = stream_wal_key16_hashed(ph, off, false);
    var wval: u8[>..] = [];
    encode_stream_wal_val(producer_id, producer_seq, visible_at_wall_ns, MsgStatus.Ready, 0, prio & 3, payload, wval);
    let need = gfork_core::align_page_up(gfork_core::WAL_PAGE_HDR + gfork_core::WAL_REC_HDR + 16 + wval.len);
    if !stream_ensure_wal_space(core, dev, s, need) { return 0, false, false; }
    let _, ok_w = gfork_core::put(core, dev, s, gfork_core::STREAM_TABLE_ID, wkey[..], wval[..], off);
    if !ok_w { return 0, false, false; }

    // Commit producer dedup entry & in-memory index ONLY AFTER durable WAL fsync!
    prod_record_commit(p, producer_id, producer_seq, off);
    p.wal_backed = true;
    p.next_offset += 1;
    p.hot_bytes += payload.len;
    p.msgs.push(StreamMsg {
        offset:             off,
        producer_id:        producer_id,
        producer_seq:       producer_seq,
        visible_at_wall_ns: visible_at_wall_ns,
        status:             MsgStatus.Ready,
        fence_token:        0,
        deliveries:         0,
        prio:               prio & 3,
        lease_until:        time::MonoNs { ns: 0 },
        p_off:              0,
        p_len:              payload.len,
    });
    push_ready_or_delay(p, off, visible_at_wall_ns, prio & 3);
    return off, true, false;
}

// Stage 43B (`A4-dedup`): Group-commit batch producer — writes N messages (up to `WORKER_RING_CAP`)
// under ONE single `GforkCore` `commit_batch` (`1` `fdatasync`!).
fn produce_wal_batch<D>(p: StreamPartition&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                        producer_id: u64, first_seq: u64,
                        pay_buf: const u8[:], pay_offs: const i64[:], pay_lens: const i64[:],
                        prios: const u8[:], first_off_out: u64&) -> i64, bool {
    first_off_out = 0;
    let n = pay_offs.len;
    if n <= 0 || pay_lens.len != n || n > gfork_core::WORKER_RING_CAP { return 0, false; }
    if !p.wal_backed && p.msgs.len > 0 { return 0, false; }
    for wi in 0..core.w_heads.len {
        if core.w_heads[wi].val != core.w_tails[wi].val { return 0, false; }
    }
    if producer_id != 0 {
        if first_seq == 0 { return 0, false; }
        let pi = prod_find_idx(p, producer_id);
        if pi >= 0 {
            if first_seq != p.producers[pi].last_seq + 1 { return 0, false; }
        } else if first_seq != 1 {
            return 0, false;
        }
    }
    let first_off = p.next_offset;
    var wkey: u8[>..] = [];
    var wval: u8[>..] = [];
    var cur_used = gfork_core::WAL_PAGE_HDR;
    var need_bytes: i64 = 0;
    for i in 0..n {
        let po = pay_offs[i];
        let pl = pay_lens[i];
        if po < 0 || pl < 0 || po > pay_buf.len || pl > pay_buf.len - po { return 0, false; }
        let fbytes = gfork_core::WAL_REC_HDR + 16 + pl + 48;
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
    if !stream_ensure_wal_space(core, dev, s, need_bytes) { return 0, false; }
    let ph = if p.part_hash64 != 0 { p.part_hash64 } else { stream_part_hash64(p.name[..]) };
    for i in 0..n {
        let off = first_off + (i as u64);
        let pseq = if producer_id != 0 { first_seq + (i as u64) } else { 0 as u64 };
        let pr = if i < prios.len { prios[i] & 3 } else { 0 as u8 };
        let pay = pay_buf[pay_offs[i]..pay_offs[i] + pay_lens[i]];
        stream_wal_key_bin_hashed(ph, off, false, wkey);
        encode_stream_wal_val(producer_id, pseq, 0, MsgStatus.Ready, 0, pr, pay, wval);
        if !gfork_core::enqueue_put(core, 0, gfork_core::STREAM_TABLE_ID, wkey[..], wval[..], off) {
            gfork_core::init_workers(core);
            return 0, false;
        }
    }
    let cr = gfork_core::commit_batch(core, dev, s);
    if !cr.ok || cr.count != n { return 0, false; }
    p.wal_backed = true;
    for i in 0..n {
        let off = first_off + (i as u64);
        let pseq = if producer_id != 0 { first_seq + (i as u64) } else { 0 as u64 };
        let pr = if i < prios.len { prios[i] & 3 } else { 0 as u8 };
        let pl = pay_lens[i];
        p.hot_bytes += pl;
        p.msgs.push(StreamMsg {
            offset:             off,
            producer_id:        producer_id,
            producer_seq:       pseq,
            visible_at_wall_ns: 0,
            status:             MsgStatus.Ready,
            fence_token:        0,
            deliveries:         0,
            prio:               pr,
            lease_until:        time::MonoNs { ns: 0 },
            p_off:              0,
            p_len:              pl,
        });
        push_ready_or_delay(p, off, 0, pr);
    }
    if producer_id != 0 {
        prod_record_commit(p, producer_id, first_seq + ((n - 1) as u64), first_off + ((n - 1) as u64));
    }
    p.next_offset = first_off + (n as u64);
    first_off_out = first_off;
    return n, true;
}

struct ClaimedMsg {
    offset:      u64     = 0,
    fence_token: u64     = 0,
    deliveries:  i32     = 0,
    payload:     u8[>..] = [],
}

fn transition_retry_or_dlq(p: StreamPartition&, idx: i64) {
    if p.msgs[idx].deliveries >= p.max_deliveries {
        p.msgs[idx].status = MsgStatus.Dlq;
        p.dlq_offsets.push(p.msgs[idx].offset);
    } else {
        p.msgs[idx].status = MsgStatus.Ready;
        push_ready_or_delay(p, p.msgs[idx].offset, p.msgs[idx].visible_at_wall_ns, p.msgs[idx].prio);
    }
}

fn advance_first_active(p: StreamPartition&) {
    while p.first_active < p.msgs.len &&
          (p.msgs[p.first_active].status == MsgStatus.Acked || p.msgs[p.first_active].status == MsgStatus.Dlq) {
        p.first_active += 1;
    }
}

// Reaps expired leases in O(k log N) via `lease_heap` -> returns to `Ready` or routes to `Dlq`.
fn reap_expired_leases(p: StreamPartition&, now_mono: time::MonoNs) -> i64 {
    var reaped: i64 = 0;
    while p.lease_heap.len > 0 && p.lease_heap[0].lease_until_ns <= now_mono.ns {
        let nd = heap_pop(p.lease_heap) { a, b => lease_before(a, b) };
        let idx = find_msg_idx(p, nd.offset);
        if idx < 0 { continue; }
        if p.msgs[idx].status != MsgStatus.Leased ||
           p.msgs[idx].fence_token != nd.fence_token ||
           p.msgs[idx].lease_until.ns != nd.lease_until_ns {
            continue; // Stale entry (already acked, nacked, or extended).
        }
        transition_retry_or_dlq(p, idx);
        reaped += 1;
    }
    advance_first_active(p);
    return reaped;
}

// Competing-consumer lease acquisition in O(log N) via `delay_heap` + `ready_heap`.
fn claim(p: StreamPartition&, now_mono: time::MonoNs, now_wall_ns: i64,
         visibility_ms: i64, out: ClaimedMsg&) -> bool {
    out.offset = 0;
    out.fence_token = 0;
    out.deliveries = 0;
    out.payload.clear();
    let _ = reap_expired_leases(p, now_mono);
    while p.delay_heap.len > 0 && p.delay_heap[0].visible_at_wall_ns <= now_wall_ns {
        let dn = heap_pop(p.delay_heap) { a, b => delay_before(a, b) };
        let idx = find_msg_idx(p, dn.offset);
        if idx >= 0 && p.msgs[idx].status == MsgStatus.Ready &&
           p.msgs[idx].visible_at_wall_ns <= now_wall_ns {
            heap_push(p.ready_heap, pack_ready_key(p.msgs[idx].prio, dn.offset)) { a, b => a < b };
        }
    }
    let vis_ms = clamp(visibility_ms, 1, MAX_LEASE_MS);
    while p.ready_heap.len > 0 {
        let rkey = heap_pop(p.ready_heap) { a, b => a < b };
        let off = unpack_ready_offset(rkey);
        let i = find_msg_idx(p, off);
        if i < 0 || p.msgs[i].status != MsgStatus.Ready { continue; }
        if p.msgs[i].visible_at_wall_ns > now_wall_ns {
            heap_push(p.delay_heap, DelayNode { visible_at_wall_ns: p.msgs[i].visible_at_wall_ns, offset: off }) { a, b => delay_before(a, b) };
            continue;
        }
        let ft = p.next_fence;
        p.next_fence += 1;
        p.msgs[i].status = MsgStatus.Leased;
        p.msgs[i].fence_token = ft;
        p.msgs[i].deliveries += 1;
        p.msgs[i].lease_until = time::mono_add_ms(now_mono, vis_ms);
        heap_push(p.lease_heap, LeaseNode {
            lease_until_ns: p.msgs[i].lease_until.ns, offset: off, fence_token: ft,
        }) { a, b => lease_before(a, b) };
        out.offset = off;
        out.fence_token = ft;
        out.deliveries = p.msgs[i].deliveries;
        if !p.wal_backed && p.msgs[i].p_off + p.msgs[i].p_len <= p.payload_arena.len {
            out.payload.append(p.payload_arena[p.msgs[i].p_off..p.msgs[i].p_off + p.msgs[i].p_len]);
        }
        return true;
    }
    return false;
}

// WAL-backed `reap_expired_leases_wal`: persists expired-lease `Ready`/`Dlq` transitions durably to WAL!
fn reap_expired_leases_wal<D>(p: StreamPartition&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                              now_mono: time::MonoNs) -> i64 {
    var reaped: i64 = 0;
    while p.lease_heap.len > 0 && p.lease_heap[0].lease_until_ns <= now_mono.ns {
        let nd = heap_pop(p.lease_heap) { a, b => lease_before(a, b) };
        let idx = find_msg_idx(p, nd.offset);
        if idx < 0 { continue; }
        if p.msgs[idx].status != MsgStatus.Leased ||
           p.msgs[idx].fence_token != nd.fence_token ||
           p.msgs[idx].lease_until.ns != nd.lease_until_ns {
            continue;
        }
        let saved = p.msgs[idx];
        if p.msgs[idx].deliveries >= p.max_deliveries {
            p.msgs[idx].status = MsgStatus.Dlq;
        } else {
            p.msgs[idx].status = MsgStatus.Ready;
        }
        if p.wal_backed && !persist_wal_status(p, core, dev, s, idx) {
            p.msgs[idx] = saved;
            heap_push(p.lease_heap, nd) { a, b => lease_before(a, b) };
            break;
        }
        if p.msgs[idx].status == MsgStatus.Dlq {
            p.dlq_offsets.push(p.msgs[idx].offset);
        } else {
            push_ready_or_delay(p, p.msgs[idx].offset, p.msgs[idx].visible_at_wall_ns, p.msgs[idx].prio);
        }
        reaped += 1;
    }
    advance_first_active(p);
    return reaped;
}

// WAL-backed `claim_wal`: reaps expired leases durably, persists incremented `deliveries` to WAL (preventing
// crash-looping poison pills from resetting `deliveries` to 0!), and rolls back cleanly on I/O failure!
fn claim_wal<D>(p: StreamPartition&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                now_mono: time::MonoNs, now_wall_ns: i64, visibility_ms: i64, out: ClaimedMsg&) -> bool {
    if p.wal_backed {
        let _ = reap_expired_leases_wal(p, core, dev, s, now_mono);
        // Fail closed if WAL persistence failed during expired-lease reaping (never fall through to RAM-only reap!).
        if p.lease_heap.len > 0 && p.lease_heap[0].lease_until_ns <= now_mono.ns { return false; }
    }
    let saved_fence = p.next_fence;
    if !claim(p, now_mono, now_wall_ns, visibility_ms, out) { return false; }
    if p.wal_backed {
        let idx = find_msg_idx(p, out.offset);
        if idx < 0 { return false; }
        let ph = if p.part_hash64 != 0 { p.part_hash64 } else { stream_part_hash64(p.name[..]) };
        let wkey = stream_wal_key16_hashed(ph, out.offset, false);
        var raw: u8[>..] = [];
        let found, iok = gfork_core::get(core, dev, s, gfork_core::STREAM_TABLE_ID, wkey[..], raw);
        let dec = if iok && found { decode_stream_wal_val(raw[..]) } else { DecodedStreamWalVal {} };
        if !dec.ok || !persist_wal_status(p, core, dev, s, idx) {
            // Roll back in-memory claim cleanly on I/O or decode failure!
            p.msgs[idx].status = MsgStatus.Ready;
            p.msgs[idx].fence_token = 0;
            if p.msgs[idx].deliveries > 0 { p.msgs[idx].deliveries -= 1; }
            p.msgs[idx].lease_until = time::MonoNs { ns: 0 };
            p.next_fence = saved_fence;
            push_ready_or_delay(p, out.offset, p.msgs[idx].visible_at_wall_ns, p.msgs[idx].prio);
            out.offset = 0;
            out.fence_token = 0;
            out.deliveries = 0;
            out.payload.clear();
            return false;
        }
        out.payload.clear();
        out.payload.append(raw[dec.pay_off..dec.pay_off + dec.pay_len]);
    }
    return true;
}

// Stage 43B (`A4-dedup`): O(1) 32-byte status-delta WAL transition (ZERO payload read/rewrite, persists `fence_token`!).
fn persist_wal_status<D>(p: const StreamPartition&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                         idx: i64) -> bool {
    let m = p.msgs[idx];
    let ph = if p.part_hash64 != 0 { p.part_hash64 } else { stream_part_hash64(p.name[..]) };
    let skey = stream_wal_key16_hashed(ph, m.offset, true);
    var sval: u8[32] = [0; 32];
    encode_status_delta(m, sval);
    let need = gfork_core::align_page_up(gfork_core::WAL_PAGE_HDR + gfork_core::WAL_REC_HDR + 16 + STREAM_STATUS_BYTES);
    if !stream_ensure_wal_space(core, dev, s, need) { return false; }
    let _, pok = gfork_core::put(core, dev, s, gfork_core::STREAM_TABLE_ID, skey[..], sval[..], m.offset);
    return pok;
}

// Backward-compatible wrapper delegating to 24-byte status-delta persistence.
fn persist_wal_status_payload<D>(p: const StreamPartition&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                                 idx: i64, _wkey: const u8[:], _payload: const u8[:]) -> bool {
    return persist_wal_status(p, core, dev, s, idx);
}

fn ack_wal<D>(p: StreamPartition&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
              offset: u64, fence_token: u64, now_mono: time::MonoNs) -> bool {
    let idx = active_lease_idx(p, offset, fence_token, now_mono);
    if idx < 0 { return false; }
    let saved = p.msgs[idx];
    p.msgs[idx].status = MsgStatus.Acked;
    if p.wal_backed && !persist_wal_status(p, core, dev, s, idx) {
        p.msgs[idx] = saved;
        return false;
    }
    advance_first_active(p);
    return true;
}

// Negative-acknowledges a leased message with optional capped exponential backoff, persisting to WAL when `wal_backed`.
fn nack_wal<D>(p: StreamPartition&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
               offset: u64, fence_token: u64, now_mono: time::MonoNs, now_wall_ns: i64,
               base_backoff_ms: i64 = 100, max_backoff_ms: i64 = 30000) -> bool {
    let idx = active_lease_idx(p, offset, fence_token, now_mono);
    if idx < 0 { return false; }
    let saved = p.msgs[idx];
    let delay_ns = backoff_delay_ns(p.msgs[idx].deliveries, base_backoff_ms, max_backoff_ms);
    let next_vis = if now_wall_ns > 0 { now_wall_ns + delay_ns } else { 0 };
    if next_vis > p.msgs[idx].visible_at_wall_ns { p.msgs[idx].visible_at_wall_ns = next_vis; }
    if p.msgs[idx].deliveries >= p.max_deliveries {
        p.msgs[idx].status = MsgStatus.Dlq;
    } else {
        p.msgs[idx].status = MsgStatus.Ready;
    }
    if p.wal_backed && !persist_wal_status(p, core, dev, s, idx) {
        p.msgs[idx] = saved;
        return false;
    }
    if p.msgs[idx].status == MsgStatus.Dlq {
        p.dlq_offsets.push(offset);
    } else {
        push_ready_or_delay(p, offset, p.msgs[idx].visible_at_wall_ns, p.msgs[idx].prio);
    }
    advance_first_active(p);
    return true;
}

// Redrives a dead-lettered message back to `Ready` (resets deliveries=0, optional `prio` override).
fn dlq_redrive(p: StreamPartition&, offset: u64, new_visible_wall_ns: i64 = 0, prio: u8 = 255) -> bool {
    let idx = find_msg_idx(p, offset);
    if idx < 0 || p.msgs[idx].status != MsgStatus.Dlq { return false; }
    p.msgs[idx].status = MsgStatus.Ready;
    p.msgs[idx].deliveries = 0;
    p.msgs[idx].fence_token = 0;
    p.msgs[idx].visible_at_wall_ns = new_visible_wall_ns;
    if prio <= PRIO_P3 { p.msgs[idx].prio = prio; }
    for di in 0..p.dlq_offsets.len {
        if p.dlq_offsets[di] == offset {
            let last = p.dlq_offsets.len - 1;
            p.dlq_offsets[di] = p.dlq_offsets[last];
            p.dlq_offsets.pop();
            break;
        }
    }
    if idx < p.first_active { p.first_active = idx; }
    push_ready_or_delay(p, offset, new_visible_wall_ns, p.msgs[idx].prio);
    return true;
}

fn dlq_redrive_wal<D>(p: StreamPartition&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                      offset: u64, new_visible_wall_ns: i64 = 0, prio: u8 = 255) -> bool {
    let idx = find_msg_idx(p, offset);
    if idx < 0 || p.msgs[idx].status != MsgStatus.Dlq { return false; }
    let saved = p.msgs[idx];
    p.msgs[idx].status = MsgStatus.Ready;
    p.msgs[idx].deliveries = 0;
    p.msgs[idx].fence_token = 0;
    p.msgs[idx].visible_at_wall_ns = new_visible_wall_ns;
    if prio <= PRIO_P3 { p.msgs[idx].prio = prio; }
    // Persist new `Ready` state to WAL BEFORE mutating `dlq_offsets`/`first_active`/heaps!
    if p.wal_backed && !persist_wal_status(p, core, dev, s, idx) {
        p.msgs[idx] = saved;
        return false;
    }
    for di in 0..p.dlq_offsets.len {
        if p.dlq_offsets[di] == offset {
            let last = p.dlq_offsets.len - 1;
            p.dlq_offsets[di] = p.dlq_offsets[last];
            p.dlq_offsets.pop();
            break;
        }
    }
    if idx < p.first_active { p.first_active = idx; }
    push_ready_or_delay(p, offset, new_visible_wall_ns, p.msgs[idx].prio);
    return true;
}

// Stage 52B (`C0` fixes): Rebuilds a WAL-backed `StreamPartition` after `SIGKILL` via ONE sequential
// Cold+Warm+Hot scan (replacing O(N*S) point-`get`s!), restores persisted `next_fence` + bumps past
// any pre-crash fence (curing zombie-fence re-issue!), AND merges 24 B status deltas!
fn recover_stream_wal<D>(p: StreamPartition&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                         name: const u8[:], max_deliveries: i32 = 3,
                         max_producers: i64 = DEFAULT_MAX_PRODUCERS) -> bool {
    if !stream_open(p, name, max_deliveries, max_producers) { return false; }
    let _, meta_ok = load_partition_meta(p, core, dev, s);
    if !meta_ok { return false; }
    let ph = p.part_hash64;
    var msg_map = dictionary<u64, i64> {};
    var st_map = dictionary<u64, i64> {};
    var rec_arena: u8[>..] = [];
    var rec_offs: i64[>..] = [];
    var rec_lens: i64[>..] = [];
    var rec_lsns: u64[>..] = [];
    var max_seen_off: u64 = 0;

    fn ingest_stream_rec(k: const u8[:], v: const u8[:], lsn: u64, deleted: bool) {
        if k.len != 16 || binary::u64le(k, 0) != ph { return; }
        let raw_off = binary::u64be(k, 8);
        let is_st = (raw_off & STREAM_STATUS_BIT) != 0;
        let off = raw_off & (~STREAM_STATUS_BIT);
        if off < p.first_hot_offset { return; }
        if deleted || gfork_core::is_range_deleted(core, gfork_core::STREAM_TABLE_ID, k, lsn) { return; }
        if !is_st && off > max_seen_off { max_seen_off = off; }
        let slot_i = rec_offs.len;
        rec_offs.push(rec_arena.len);
        rec_arena.append(v);
        rec_lens.push(v.len);
        rec_lsns.push(lsn);
        if is_st {
            let prev = ::get(st_map, off);
            if prev == null || lsn >= rec_lsns[prev] { let _ = st_map.insert(off, slot_i); }
        } else {
            let prev = ::get(msg_map, off);
            if prev == null || lsn >= rec_lsns[prev] { let _ = msg_map.insert(off, slot_i); }
        }
    }

    var seg_buf: u8[>..] = [];
    var crecs: gfork_core::KvRec[>..] = [];
    var carena: u8[>..] = [];
    for desc in core.cold_segs {
        let rr = gfork_core::bio_read(dev, s, desc.disk_off as i64, desc.disk_len as i64, seg_buf);
        if !storage_sim::io_ok(rr) || rr.bytes < (desc.disk_len as i64) { return false; }
        if !gfork_core::decode_cold_segment(seg_buf[..], desc.digest, crecs, carena) { return false; }
        for e in crecs {
            if e.table_id == gfork_core::STREAM_TABLE_ID {
                ingest_stream_rec(carena[e.k_off..e.k_off + e.k_len], carena[e.v_off..e.v_off + e.v_len], e.lsn, e.deleted);
            }
        }
    }
    for e in core.warm_log {
        if e.table_id == gfork_core::STREAM_TABLE_ID {
            ingest_stream_rec(core.kv_arena[e.k_off..e.k_off + e.k_len], core.kv_arena[e.v_off..e.v_off + e.v_len], e.lsn, e.deleted);
        }
    }
    for e in core.hot_nodes {
        if e.active && e.table_id == gfork_core::STREAM_TABLE_ID {
            ingest_stream_rec(core.kv_arena[e.k_off..e.k_off + e.k_len], core.kv_arena[e.v_off..e.v_off + e.v_len], e.lsn, e.deleted);
        }
    }

    var max_fence_seen: u64 = if p.next_fence > 0 { p.next_fence - 1 } else { 0 };
    var off: u64 = p.first_hot_offset;
    while off <= max_seen_off {
        let mi_opt = ::get(msg_map, off);
        if mi_opt == null { break; }
        let mi = mi_opt;
        let raw = rec_arena[rec_offs[mi]..rec_offs[mi] + rec_lens[mi]];
        let dec = decode_stream_wal_val(raw);
        if !dec.ok { return false; }
        var eff_st = dec.status;
        var eff_del = dec.deliveries;
        var eff_vis = dec.visible_at_wall_ns;
        var eff_prio = dec.prio;
        let si_opt = ::get(st_map, off);
        if si_opt != null {
            let si = si_opt;
            let sdec = decode_status_delta(rec_arena[rec_offs[si]..rec_offs[si] + rec_lens[si]]);
            if !sdec.ok { return false; }
            eff_st = sdec.status;
            eff_del = sdec.deliveries;
            eff_vis = sdec.visible_at_wall_ns;
            eff_prio = sdec.prio;
            if sdec.fence_token > max_fence_seen { max_fence_seen = sdec.fence_token; }
        }
        if (eff_del as u64) > max_fence_seen { max_fence_seen = eff_del as u64; }
        let rec_st = if eff_st == MsgStatus.Leased {
            if eff_del >= p.max_deliveries { MsgStatus.Dlq } else { MsgStatus.Ready }
        } else {
            eff_st
        };
        p.hot_bytes += dec.pay_len;
        p.msgs.push(StreamMsg {
            offset:             off,
            producer_id:        dec.producer_id,
            producer_seq:       dec.producer_seq,
            visible_at_wall_ns: eff_vis,
            status:             rec_st,
            fence_token:        0,
            deliveries:         eff_del,
            prio:               eff_prio,
            lease_until:        time::MonoNs { ns: 0 },
            p_off:              0,
            p_len:              dec.pay_len,
        });
        if rec_st == MsgStatus.Ready {
            push_ready_or_delay(p, off, eff_vis, eff_prio);
        } else if rec_st == MsgStatus.Dlq {
            p.dlq_offsets.push(off);
        }
        prod_record_commit(p, dec.producer_id, dec.producer_seq, off);
        off += 1;
    }
    if off > p.next_offset { p.next_offset = off; }
    if max_fence_seen + 1 > p.next_fence { p.next_fence = max_fence_seen + 1; }
    advance_first_active(p);
    return true;
}

// ---- Multi-Partition `StreamTopic` (via `shard_router::shard_of_key`) & Consumer-Group Cursors ----

struct TopicProdSeq {
    part_id:     i64 = 0,
    producer_id: u64 = 0,
    last_seq:    u64 = 0,
}

root struct StreamTopic {
    name:           u8[>..]           = [],
    n_partitions:   i64               = 1,
    wal_backed:     bool              = true,
    max_deliveries: i32               = 3,
    next_offsets:   u64[>..]          = [],
    prod_seqs:      TopicProdSeq[>..] = [],
}

fn topic_part_name(topic_name: const u8[:], pid: i64, out: u8[>..]&) {
    out.clear();
    format(out, topic_name, "_p", pid);
}

fn topic_init(t: StreamTopic&, name: const u8[:], n_partitions: i64,
              wal_backed: bool = true, max_deliveries: i32 = 3) -> bool {
    if !valid_partition_name(name) || n_partitions < 1 || n_partitions > 64 { return false; }
    t.name.clear();
    t.name.append(name);
    t.n_partitions = n_partitions;
    t.wal_backed = wal_backed;
    t.max_deliveries = if max_deliveries < 1 { 1 } else { max_deliveries };
    t.next_offsets.clear();
    t.next_offsets.resize(n_partitions, 1);
    t.prod_seqs.clear();
    return true;
}

pure fn topic_find_prod(t: const StreamTopic&, pid: i64, producer_id: u64) -> i64 {
    for i in 0..t.prod_seqs.len {
        if t.prod_seqs[i].part_id == pid && t.prod_seqs[i].producer_id == producer_id { return i; }
    }
    return -1;
}

// Recovers all partition offsets & exact-once producer sequences for `StreamTopic` from `GforkCore` after reboot!
fn topic_recover_wal<D>(t: StreamTopic&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&) -> bool {
    if t.n_partitions <= 0 || t.next_offsets.len < t.n_partitions { return false; }
    t.prod_seqs.clear();
    var pname: u8[>..] = [];
    var wkey: u8[>..] = [];
    var raw: u8[>..] = [];
    for pid in 0..t.n_partitions {
        topic_part_name(t.name[..], pid, pname);
        var tmp_p = StreamPartition {};
        if !stream_open(tmp_p, pname[..], t.max_deliveries) { return false; }
        let _, mok = load_partition_meta(tmp_p, core, dev, s);
        if !mok { return false; }
        // Stage 52B (`C0` fix!): Preserve cold-sealed producer dedup table from `tmp_p.producers`!
        for pr in tmp_p.producers {
            if pr.alive && pr.producer_id != 0 && pr.last_seq > 0 {
                let pi = topic_find_prod(t, pid, pr.producer_id);
                if pi >= 0 {
                    if pr.last_seq > t.prod_seqs[pi].last_seq { t.prod_seqs[pi].last_seq = pr.last_seq; }
                } else {
                    t.prod_seqs.push(TopicProdSeq { part_id: pid, producer_id: pr.producer_id, last_seq: pr.last_seq });
                }
            }
        }
        var off: u64 = tmp_p.first_hot_offset;
        loop {
            stream_wal_key_bin(pname[..], off, false, wkey);
            let found, iok = gfork_core::get(core, dev, s, gfork_core::STREAM_TABLE_ID, wkey[..], raw);
            if !iok { return false; }
            if !found { break; }
            let dec = decode_stream_wal_val(raw[..]);
            if !dec.ok { return false; }
            if dec.producer_id != 0 && dec.producer_seq > 0 {
                let pi = topic_find_prod(t, pid, dec.producer_id);
                if pi >= 0 {
                    if dec.producer_seq > t.prod_seqs[pi].last_seq { t.prod_seqs[pi].last_seq = dec.producer_seq; }
                } else {
                    t.prod_seqs.push(TopicProdSeq { part_id: pid, producer_id: dec.producer_id, last_seq: dec.producer_seq });
                }
            }
            off += 1;
        }
        t.next_offsets[pid] = if off > tmp_p.next_offset { off } else { tmp_p.next_offset };
    }
    return true;
}

pure fn topic_partition_of(t: const StreamTopic&, routing_key: const u8[:]) -> i64 {
    return shard_router::shard_of_key(routing_key, t.n_partitions);
}

fn topic_produce_wal<D>(t: StreamTopic&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                        routing_key: const u8[:], producer_id: u64, producer_seq: u64,
                        payload: const u8[:], visible_at_wall_ns: i64 = 0, prio: u8 = 0) -> i64, u64, bool, bool {
    if t.n_partitions <= 0 || t.next_offsets.len < t.n_partitions { return -1, 0, false, false; }
    let pid = topic_partition_of(t, routing_key);
    if producer_id != 0 {
        if producer_seq == 0 { return pid, 0, false, false; }
        let pi = topic_find_prod(t, pid, producer_id);
        if pi >= 0 {
            if producer_seq <= t.prod_seqs[pi].last_seq { return pid, 0, false, true; }
            if producer_seq != t.prod_seqs[pi].last_seq + 1 { return pid, 0, false, false; }
        } else if producer_seq != 1 {
            return pid, 0, false, false;
        }
    }
    let off = t.next_offsets[pid];
    var pname: u8[>..] = [];
    topic_part_name(t.name[..], pid, pname);
    var wkey: u8[>..] = [];
    var wval: u8[>..] = [];
    stream_wal_key(pname[..], off, wkey);
    encode_stream_wal_val(producer_id, producer_seq, visible_at_wall_ns, MsgStatus.Ready, 0, prio & 3, payload, wval);
    let need = gfork_core::align_page_up(gfork_core::WAL_PAGE_HDR + gfork_core::WAL_REC_HDR + wkey.len + wval.len);
    if !stream_ensure_wal_space(core, dev, s, need) { return pid, 0, false, false; }
    let _, ok_w = gfork_core::put(core, dev, s, gfork_core::STREAM_TABLE_ID, wkey[..], wval[..], off);
    if !ok_w { return pid, 0, false, false; }
    if producer_id != 0 {
        let pi = topic_find_prod(t, pid, producer_id);
        if pi >= 0 { t.prod_seqs[pi].last_seq = producer_seq; }
        else { t.prod_seqs.push(TopicProdSeq { part_id: pid, producer_id: producer_id, last_seq: producer_seq }); }
    }
    t.next_offsets[pid] = off + 1;
    return pid, off, true, false;
}

fn topic_open_partition_wal<D>(t: const StreamTopic&, pid: i64, core: gfork_core::GforkCore&,
                               dev: D&, s: sim::Sim&, out: StreamPartition&) -> bool {
    if pid < 0 || pid >= t.n_partitions { return false; }
    var pname: u8[>..] = [];
    topic_part_name(t.name[..], pid, pname);
    return recover_stream_wal(out, core, dev, s, pname[..], t.max_deliveries);
}

// Stage 43B: Stores consumer-group cursors in `STREAM_TABLE_ID` (`_cg/<group>/<part>`) instead of the
// 508 B superblock cursor table — scales cleanly to 1,000+ consumer groups & partitions with zero SB overflow!
fn commit_group_cursor<D>(core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                          group: const u8[:], part_name: const u8[:],
                          acked_offset: u64, now_ms: u64 = 0) -> u64, bool {
    let ckey = str("_cg/", group, "/", part_name);
    var cval: u8[16] = [0; 16];
    binary::put_u64le(cval[..], 0, acked_offset);
    binary::put_u64le(cval[..], 8, now_ms);
    let need = gfork_core::align_page_up(gfork_core::WAL_PAGE_HDR + gfork_core::WAL_REC_HDR + ckey.len + 16);
    if !stream_ensure_wal_space(core, dev, s, need) { return 0, false; }
    return gfork_core::put(core, dev, s, gfork_core::STREAM_TABLE_ID, ckey[..], cval[..], acked_offset);
}

// Hot O(1) in-memory cursor lookup via `arena_index_find` + stack key buffer (0 heap allocs for <=128 B keys!).
fn load_group_cursor(core: const gfork_core::GforkCore&, group: const u8[:], part_name: const u8[:]) -> u64 {
    let clen = 4 + group.len + 1 + part_name.len;
    var kstack: u8[128] = [0; 128];
    var kheap: u8[>..] = [];
    if clen <= 128 {
        kstack[0] = '_'; kstack[1] = 'c'; kstack[2] = 'g'; kstack[3] = '/';
        if group.len > 0 { kstack[4..4 + group.len].copy_from(group); }
        kstack[4 + group.len] = '/';
        if part_name.len > 0 { kstack[5 + group.len..clen].copy_from(part_name); }
    } else {
        kheap.append("_cg/");
        kheap.append(group);
        kheap.push('/');
        kheap.append(part_name);
    }
    let ckey = if clen <= 128 { kstack[0..clen] } else { kheap[..] };
    let idx = gfork_core::arena_index_find(core.hot_buckets, core.hot_nodes[..], core.kv_arena[..],
                                           gfork_core::STREAM_TABLE_ID, ckey, false);
    if idx >= 0 {
        let n = core.hot_nodes[idx];
        if n.active && !n.deleted && n.v_len == 16 {
            return binary::u64le(core.kv_arena[..], n.v_off);
        }
    }
    // Backward-compatible fallback for legacy superblock cursors (uses ckey[4..] == "<group>/<part>").
    let want = ckey[4..];
    for cur in core.cursors {
        if gfork_core::cursor_name(cur) == want { return cur.acked_lsn; }
    }
    return 0;
}

fn load_group_cursor_wal<D>(core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                            group: const u8[:], part_name: const u8[:]) -> u64, bool {
    let ckey = str("_cg/", group, "/", part_name);
    var raw: u8[>..] = [];
    let found, iok = gfork_core::get(core, dev, s, gfork_core::STREAM_TABLE_ID, ckey[..], raw);
    if !iok { return 0, false; }
    if found && raw.len == 16 { return binary::u64le(raw[..], 0), true; }
    return load_group_cursor(core, group, part_name), true;
}

// O(1) offset lookup (hot `p.msgs` holds strictly consecutive monotonic offsets).
pure fn find_msg_idx(p: const StreamPartition&, offset: u64) -> i64 {
    if p.msgs.len == 0 { return -1; }
    let first = p.msgs[0].offset;
    if offset < first { return -1; }
    let diff = offset - first;
    if diff >= (p.msgs.len as u64) { return -1; }
    let idx = diff as i64;
    if p.msgs[idx].offset == offset { return idx; }
    return -1;
}

pure fn active_lease_idx(p: const StreamPartition&, offset: u64, fence_token: u64,
                         now_mono: time::MonoNs) -> i64 {
    let idx = find_msg_idx(p, offset);
    if idx < 0 { return -1; }
    if p.msgs[idx].status != MsgStatus.Leased ||
       p.msgs[idx].fence_token != fence_token ||
       time::mono_ge(now_mono, p.msgs[idx].lease_until) {
        return -1;
    }
    return idx;
}

// Acknowledges a leased message ONLY if `fence_token` matches and lease has not expired!
fn ack(p: StreamPartition&, offset: u64, fence_token: u64, now_mono: time::MonoNs) -> bool {
    let idx = active_lease_idx(p, offset, fence_token, now_mono);
    if idx < 0 { return false; }
    p.msgs[idx].status = MsgStatus.Acked;
    advance_first_active(p);
    return true;
}

// Negative-acknowledges a leased message (requeues with optional `visible_at_wall_ns` or routes to DLQ).
fn nack(p: StreamPartition&, offset: u64, fence_token: u64, now_mono: time::MonoNs,
        visible_at_wall_ns: i64 = 0) -> bool {
    let idx = active_lease_idx(p, offset, fence_token, now_mono);
    if idx < 0 { return false; }
    if visible_at_wall_ns > p.msgs[idx].visible_at_wall_ns {
        p.msgs[idx].visible_at_wall_ns = visible_at_wall_ns;
    }
    transition_retry_or_dlq(p, idx);
    advance_first_active(p);
    return true;
}

// Extends an active lease ONLY if `fence_token` matches and lease has not expired (never shortens)!
fn extend_lease(p: StreamPartition&, offset: u64, fence_token: u64,
                now_mono: time::MonoNs, extra_ms: i64) -> bool {
    if extra_ms < 1 { return false; }
    let idx = active_lease_idx(p, offset, fence_token, now_mono);
    if idx < 0 { return false; }
    let capped = clamp(extra_ms, 1, MAX_LEASE_MS);
    let cand = time::mono_add_ms(now_mono, capped);
    if cand.ns > p.msgs[idx].lease_until.ns {
        p.msgs[idx].lease_until = cand;
        heap_push(p.lease_heap, LeaseNode {
            lease_until_ns: cand.ns, offset: offset, fence_token: fence_token,
        }) { a, b => lease_before(a, b) };
    }
    return true;
}

// ---- S3-Tiered Immutable Cold Log Segments & Seamless `watch_from<C>` ----

fn stream_seg_key(part: const u8[:], seg_id: u64, out: u8[>..]&) {
    out.clear();
    out.append("streams/");
    out.append(part);
    out.append("/seg-");
    format(out, seg_id);
}

// Seals terminal (`Acked`/`Dlq`) prefix messages up to `up_to_offset` into an immutable
// BLAKE3-verified S3 object and compacts BOTH `p.msgs` and `p.payload_arena`!
// Fails closed if any message `<= up_to_offset` is still `Ready` or `Leased`, or if S3 upload
// cannot be verified by exact BLAKE3 digest.
fn seal_cold_segment<C>(p: StreamPartition&, store: C&, up_to_offset: u64,
                        now_wall: time::WallSec = time::WallSec { sec: 0 }) -> bool {
    if p.wal_backed || !valid_partition_name(p.name[..]) { return false; }
    var count: i64 = 0;
    var first_off: u64 = 0;
    var last_off: u64 = 0;
    var buf: u8[>..] = [];
    buf.append("GST1");
    var hdr: u8[4] = [0; 4];
    buf.append(hdr[..]);
    var rec_hdr: u8[12] = [0; 12];
    for m in p.msgs {
        if m.offset <= up_to_offset {
            if m.status == MsgStatus.Ready || m.status == MsgStatus.Leased { return false; }
            if m.p_len > 0xFFFFFFFF || count >= 0xFFFFFFFF { return false; }
            if first_off == 0 { first_off = m.offset; }
            last_off = m.offset;
            binary::put_u64le(rec_hdr[..], 0, m.offset);
            binary::put_u32le(rec_hdr[..], 8, m.p_len as! u32);
            buf.append(rec_hdr[..]);
            buf.append(p.payload_arena[m.p_off..m.p_off + m.p_len]);
            count += 1;
        }
    }
    if count == 0 { return false; }
    binary::put_u32le(buf[..], 4, count as! u32);
    let dig = blake3::hash(buf[..]);
    let seg_id = p.next_seg_id;
    var skey: u8[>..] = [];
    stream_seg_key(p.name[..], seg_id, skey);
    var et: u8[>..] = [];
    let rc = ::obj_put_if_absent(store, skey[..], buf[..], et);
    if rc != storage_sim::OBJ_OK {
        // Reconcile 412 or AmbiguousPut ONLY by reading back and proving exact BLAKE3 digest match!
        var vraw: u8[>..] = [];
        var vet: u8[>..] = [];
        if !::obj_get(store, skey[..], vraw, vet) { return false; }
        let vdig = blake3::hash(vraw[..]);
        if !blake3::digest_eq(vdig, dig) { return false; }
    }
    p.next_seg_id += 1;
    p.cold_segs.push(ColdStreamSeg {
        seg_id: seg_id, first_offset: first_off, last_offset: last_off,
        sealed_wall_sec: now_wall.sec, digest: dig,
    });
    // Compact BOTH `p.msgs` and `p.payload_arena` so hot RAM is actually reclaimed!
    var keep: StreamMsg[>..] = [];
    var new_arena: u8[>..] = [];
    for m in p.msgs {
        if m.offset > up_to_offset {
            var km = m;
            km.p_off = new_arena.len;
            new_arena.append(p.payload_arena[m.p_off..m.p_off + m.p_len]);
            keep.push(km);
        }
    }
    p.msgs.clear();
    for m in keep { p.msgs.push(m); }
    p.first_active = 0;
    advance_first_active(p);
    if p.msgs.len == 0 {
        p.ready_heap.clear();
        p.delay_heap.clear();
        p.lease_heap.clear();
    } else if p.lease_heap.len > p.msgs.len * 4 + 64 {
        // Reclaim stale/superseded lease heap entries on continuous long-lived streams.
        p.lease_heap.clear();
        for m in p.msgs {
            if m.status == MsgStatus.Leased {
                heap_push(p.lease_heap, LeaseNode {
                    lease_until_ns: m.lease_until.ns, offset: m.offset, fence_token: m.fence_token,
                }) { a, b => lease_before(a, b) };
            }
        }
    }
    p.payload_arena.clear();
    p.payload_arena.append(new_arena[..]);
    return true;
}

// Deletes cold S3 stream segments older than `ttl_sec` (requires `sealed_wall_sec > 0`).
fn gc_cold_segments<C>(p: StreamPartition&, store: C&, now_wall: time::WallSec, ttl_sec: i64) -> i64 {
    if ttl_sec < 0 { return 0; }
    var kept: ColdStreamSeg[>..] = [];
    var skey: u8[>..] = [];
    var deleted: i64 = 0;
    for seg in p.cold_segs {
        if seg.sealed_wall_sec > 0 && now_wall.sec >= seg.sealed_wall_sec &&
           (now_wall.sec - seg.sealed_wall_sec) >= ttl_sec {
            stream_seg_key(p.name[..], seg.seg_id, skey);
            if ::obj_del(store, skey[..]) {
                deleted += 1;
                continue;
            }
        }
        kept.push(seg);
    }
    p.cold_segs.clear();
    for seg in kept { p.cold_segs.push(seg); }
    return deleted;
}

// Stage 52B (`C0` fix): WAL-backed Cold segment GC respecting active `_cg/*` cursors + `OP_RANGE_DEL=5` + meta persist!
fn gc_cold_segments_wal<D, C>(p: StreamPartition&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                              store: C&, now_wall: time::WallSec, ttl_sec: i64,
                              min_active_group_offset: u64 = 0) -> i64 {
    if ttl_sec < 0 { return 0; }
    var kept: ColdStreamSeg[>..] = [];
    var skey: u8[>..] = [];
    var deleted: i64 = 0;
    var rd_lo: u64 = 0;
    var rd_hi: u64 = 0;
    for seg in p.cold_segs {
        let pinned_by_cg = min_active_group_offset > 0 && seg.last_offset >= min_active_group_offset;
        if !pinned_by_cg && seg.sealed_wall_sec > 0 && now_wall.sec >= seg.sealed_wall_sec &&
           (now_wall.sec - seg.sealed_wall_sec) >= ttl_sec {
            stream_seg_key(p.name[..], seg.seg_id, skey);
            if ::obj_del(store, skey[..]) {
                if rd_lo == 0 || seg.first_offset < rd_lo { rd_lo = seg.first_offset; }
                if seg.last_offset > rd_hi { rd_hi = seg.last_offset; }
                deleted += 1;
                continue;
            }
        }
        kept.push(seg);
    }
    if deleted == 0 { return 0; }
    p.cold_segs.clear();
    for seg in kept { p.cold_segs.push(seg); }
    if rd_lo > 0 && rd_hi >= rd_lo {
        var k_lo: u8[>..] = [];
        var k_hi: u8[>..] = [];
        stream_wal_key_bin(p.name[..], rd_lo, false, k_lo);
        stream_wal_key_bin(p.name[..], rd_hi + 1, false, k_hi);
        let _, _ = gfork_core::range_del(core, dev, s, gfork_core::STREAM_TABLE_ID, k_lo[..], k_hi[..], rd_hi);
        stream_wal_key_bin(p.name[..], rd_lo, true, k_lo);
        stream_wal_key_bin(p.name[..], rd_hi + 1, true, k_hi);
        let _, _ = gfork_core::range_del(core, dev, s, gfork_core::STREAM_TABLE_ID, k_lo[..], k_hi[..], rd_hi);
    }
    let _ = persist_partition_meta(p, core, dev, s);
    return deleted;
}

// Stage 52B (`CP-205`, `343x` RAM cut): Per-Group 2-Bit `PAC` Status (`Ready=0, Leased=1, Acked=2, Dlq=3`)!
root struct StreamGroupPac {
    group_name: u8[>..] = [],
    bit0_wire:  u8[>..] = [],
    bit1_wire:  u8[>..] = [],
}

fn group_pac_init(g: StreamGroupPac&, name: const u8[:]) {
    g.group_name.clear();
    g.group_name.append(name);
    g.bit0_wire.clear();
    g.bit1_wire.clear();
}

fn group_pac_set_status(g: StreamGroupPac&, offset: u32, st: MsgStatus) {
    let code: u8 = match st { .Ready => 0, .Leased => 1, .Acked => 2, .Dlq => 3 };
    let op0 = if (code & 1) != 0 { pac::PAC_DELTA_ADD } else { pac::PAC_DELTA_DEL };
    let op1 = if (code & 2) != 0 { pac::PAC_DELTA_ADD } else { pac::PAC_DELTA_DEL };
    let _ = pac::pac_wire_apply(g.bit0_wire, op0, offset);
    let _ = pac::pac_wire_apply(g.bit1_wire, op1, offset);
}

fn group_pac_get_status(g: const StreamGroupPac&, offset: u32) -> MsgStatus {
    let b0: u8 = if pac::pac_wire_contains(g.bit0_wire[..], offset) { 1 } else { 0 };
    let b1: u8 = if pac::pac_wire_contains(g.bit1_wire[..], offset) { 2 } else { 0 };
    return match b0 | b1 { 0 => MsgStatus.Ready, 1 => MsgStatus.Leased, 2 => MsgStatus.Acked, _ => MsgStatus.Dlq };
}

fn group_pac_count_acked(g: const StreamGroupPac&) -> i64 {
    var acked: u8[>..] = [];
    if !pac::pac_wire_binop(g.bit1_wire[..], g.bit0_wire[..], 3, acked) { return 0; }
    return pac::pac_wire_card(acked[..]);
}

// Binary-search first Cold segment with `last_offset >= from_offset` (O(log S) instead of linear scan!).
pure fn cold_seg_lb(segs: const ColdStreamSeg[:], from_offset: u64) -> i64 {
    var lo: i64 = 0;
    var hi = segs.len;
    while lo < hi {
        let mid = lo + ((hi - lo) >> 1);
        if segs[mid].last_offset < from_offset { lo = mid + 1; } else { hi = mid; }
    }
    return lo;
}

// O(1) hot `p.msgs` start index for `offset >= from_offset` via `find_msg_idx` + gap-safe binary-search fallback!
pure fn msgs_start_idx(p: const StreamPartition&, from_offset: u64) -> i64 {
    if p.msgs.len == 0 { return 0; }
    if from_offset <= p.msgs[0].offset { return 0; }
    let ex = find_msg_idx(p, from_offset);
    if ex >= 0 { return ex; }
    var lo: i64 = 0;
    var hi = p.msgs.len;
    while lo < hi {
        let mid = lo + ((hi - lo) >> 1);
        if p.msgs[mid].offset < from_offset { lo = mid + 1; } else { hi = mid; }
    }
    return lo;
}

// Seamlessly tails messages `offset >= from_offset` across Cold S3 segments -> Hot RAM in order!
fn watch_from<C>(p: const StreamPartition&, store: C&, from_offset: u64, max_items: i64,
                 offsets_out: u64[>..]&, payloads_out: u8[][>..]&) -> bool {
    offsets_out.clear();
    payloads_out.clear();
    if p.wal_backed { return false; } // Use `watch_from_wal` for WAL-backed partitions (`payload_arena` is empty!).
    if max_items == 0 { return true; }
    let lim = if max_items < 0 { 1024 } else { max_items };
    var skey: u8[>..] = [];
    var raw: u8[>..] = [];
    var et: u8[>..] = [];
    for si in cold_seg_lb(p.cold_segs[..], from_offset)..p.cold_segs.len {
        let seg = p.cold_segs[si];
        if offsets_out.len >= lim { return true; }
        stream_seg_key(p.name[..], seg.seg_id, skey);
        if !::obj_get(store, skey[..], raw, et) { return false; }
        if raw.len < 8 || raw[0..4] != "GST1" { return false; }
        let got_dig = blake3::hash(raw[..]);
        if !blake3::digest_eq(got_dig, seg.digest) { return false; }
        let cnt = binary::u32le(raw[..], 4) as i64;
        var pos: i64 = 8;
        for _ in 0..cnt {
            if offsets_out.len >= lim { break; }
            if pos + 12 > raw.len { return false; }
            let off = binary::u64le(raw[..], pos);
            let plen = binary::u32le(raw[..], pos + 8) as i64;
            pos += 12;
            if plen < 0 || pos + plen > raw.len { return false; }
            if off >= from_offset {
                offsets_out.push(off);
                payloads_out.push(str(raw[pos..pos + plen]));
            }
            pos += plen;
        }
    }
    for mi in msgs_start_idx(p, from_offset)..p.msgs.len {
        if offsets_out.len >= lim { break; }
        let m = p.msgs[mi];
        if m.offset >= from_offset {
            offsets_out.push(m.offset);
            payloads_out.push(str(p.payload_arena[m.p_off..m.p_off + m.p_len]));
        }
    }
    return true;
}

// Stage 43B (`A4-dedup`): Seals terminal (`Acked`/`Dlq`) WAL-backed prefix messages up to `up_to_offset`
// into an immutable BLAKE3-verified S3 `"GST1"` segment, persists `"GSTM"` metadata (`first_hot_offset` +
// `cold_segs`) in `GforkCore` BEFORE compacting RAM `p.msgs` (100% crash-recoverable!).
fn seal_cold_segment_wal<D, C>(p: StreamPartition&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                               store: C&, up_to_offset: u64,
                               now_wall: time::WallSec = time::WallSec { sec: 0 }) -> bool {
    if !p.wal_backed || !valid_partition_name(p.name[..]) { return false; }
    var count: i64 = 0;
    var first_off: u64 = 0;
    var last_off: u64 = 0;
    var buf: u8[>..] = [];
    buf.append("GST1");
    var hdr: u8[4] = [0; 4];
    buf.append(hdr[..]);
    var rec_hdr: u8[12] = [0; 12];
    let ph = if p.part_hash64 != 0 { p.part_hash64 } else { stream_part_hash64(p.name[..]) };
    var raw: u8[>..] = [];
    var sealed_bytes: i64 = 0;
    for m in p.msgs {
        if m.offset <= up_to_offset {
            if m.status == MsgStatus.Ready || m.status == MsgStatus.Leased { return false; }
            if m.p_len > 0xFFFFFFFF || count >= 0xFFFFFFFF { return false; }
            let wkey = stream_wal_key16_hashed(ph, m.offset, false);
            let found, iok = gfork_core::get(core, dev, s, gfork_core::STREAM_TABLE_ID, wkey[..], raw);
            if !iok || !found { return false; }
            let dec = decode_stream_wal_val(raw[..]);
            if !dec.ok { return false; }
            if first_off == 0 { first_off = m.offset; }
            last_off = m.offset;
            binary::put_u64le(rec_hdr[..], 0, m.offset);
            binary::put_u32le(rec_hdr[..], 8, dec.pay_len as! u32);
            buf.append(rec_hdr[..]);
            buf.append(raw[dec.pay_off..dec.pay_off + dec.pay_len]);
            sealed_bytes += dec.pay_len;
            count += 1;
        }
    }
    if count == 0 { return false; }
    binary::put_u32le(buf[..], 4, count as! u32);
    let dig = blake3::hash(buf[..]);
    let seg_id = p.next_seg_id;
    var skey: u8[>..] = [];
    stream_seg_key(p.name[..], seg_id, skey);
    var et: u8[>..] = [];
    let rc = ::obj_put_if_absent(store, skey[..], buf[..], et);
    if rc != storage_sim::OBJ_OK {
        var vraw: u8[>..] = [];
        var vet: u8[>..] = [];
        if !::obj_get(store, skey[..], vraw, vet) { return false; }
        let vdig = blake3::hash(vraw[..]);
        if !blake3::digest_eq(vdig, dig) { return false; }
    }
    let old_next_sid = p.next_seg_id;
    let old_first_hot = p.first_hot_offset;
    p.next_seg_id += 1;
    p.first_hot_offset = last_off + 1;
    p.cold_segs.push(ColdStreamSeg {
        seg_id: seg_id, first_offset: first_off, last_offset: last_off,
        sealed_wall_sec: now_wall.sec, digest: dig,
    });
    if !persist_partition_meta(p, core, dev, s) {
        let _ = p.cold_segs.pop();
        p.next_seg_id = old_next_sid;
        p.first_hot_offset = old_first_hot;
        return false;
    }
    var keep: StreamMsg[>..] = [];
    for m in p.msgs {
        if m.offset > up_to_offset { keep.push(m); }
    }
    p.msgs.clear();
    for m in keep { p.msgs.push(m); }
    var keep_dlq: u64[>..] = [];
    for doff in p.dlq_offsets {
        if doff > up_to_offset { keep_dlq.push(doff); }
    }
    p.dlq_offsets.clear();
    for doff in keep_dlq { p.dlq_offsets.push(doff); }
    p.hot_bytes = max(0, p.hot_bytes - sealed_bytes);
    p.first_active = 0;
    advance_first_active(p);
    if p.msgs.len == 0 {
        p.ready_heap.clear();
        p.delay_heap.clear();
        p.lease_heap.clear();
    }
    return true;
}

// Stage 43B: Unified Cold S3 -> Hot WAL stream tailer in strict monotonic offset order!
fn watch_from_wal_tiered<D, C>(p: const StreamPartition&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                               store: C&, from_offset: u64, max_items: i64,
                               offsets_out: u64[>..]&, payloads_out: u8[][>..]&) -> bool {
    offsets_out.clear();
    payloads_out.clear();
    if max_items == 0 { return true; }
    let lim = if max_items < 0 { 1024 } else { max_items };
    var skey: u8[>..] = [];
    var raw: u8[>..] = [];
    var et: u8[>..] = [];
    for si in cold_seg_lb(p.cold_segs[..], from_offset)..p.cold_segs.len {
        let seg = p.cold_segs[si];
        if offsets_out.len >= lim { return true; }
        stream_seg_key(p.name[..], seg.seg_id, skey);
        if !::obj_get(store, skey[..], raw, et) { return false; }
        if raw.len < 8 || raw[0..4] != "GST1" { return false; }
        let got_dig = blake3::hash(raw[..]);
        if !blake3::digest_eq(got_dig, seg.digest) { return false; }
        let cnt = binary::u32le(raw[..], 4) as i64;
        var pos: i64 = 8;
        for _ in 0..cnt {
            if offsets_out.len >= lim { break; }
            if pos + 12 > raw.len { return false; }
            let off = binary::u64le(raw[..], pos);
            let plen = binary::u32le(raw[..], pos + 8) as i64;
            pos += 12;
            if plen < 0 || pos + plen > raw.len { return false; }
            if off >= from_offset {
                offsets_out.push(off);
                payloads_out.push(str(raw[pos..pos + plen]));
            }
            pos += plen;
        }
    }
    let ph = if p.part_hash64 != 0 { p.part_hash64 } else { stream_part_hash64(p.name[..]) };
    for mi in msgs_start_idx(p, from_offset)..p.msgs.len {
        if offsets_out.len >= lim { break; }
        let m = p.msgs[mi];
        if m.offset < from_offset { continue; }
        if p.wal_backed {
            let wkey = stream_wal_key16_hashed(ph, m.offset, false);
            let found, iok = gfork_core::get(core, dev, s, gfork_core::STREAM_TABLE_ID, wkey[..], raw);
            if !iok || !found { return false; }
            let dec = decode_stream_wal_val(raw[..]);
            if !dec.ok { return false; }
            offsets_out.push(m.offset);
            payloads_out.push(str(raw[dec.pay_off..dec.pay_off + dec.pay_len]));
        } else {
            offsets_out.push(m.offset);
            payloads_out.push(str(p.payload_arena[m.p_off..m.p_off + m.p_len]));
        }
    }
    return true;
}

// Tails WAL-backed partition messages `offset >= from_offset` directly from `GforkCore` (`STREAM_TABLE_ID = 61`).
fn watch_from_wal<D>(p: const StreamPartition&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                     from_offset: u64, max_items: i64,
                     offsets_out: u64[>..]&, payloads_out: u8[][>..]&) -> bool {
    offsets_out.clear();
    payloads_out.clear();
    if max_items == 0 { return true; }
    let lim = if max_items < 0 { 1024 } else { max_items };
    let ph = if p.part_hash64 != 0 { p.part_hash64 } else { stream_part_hash64(p.name[..]) };
    var raw: u8[>..] = [];
    for mi in msgs_start_idx(p, from_offset)..p.msgs.len {
        if offsets_out.len >= lim { break; }
        let m = p.msgs[mi];
        if m.offset < from_offset { continue; }
        if p.wal_backed {
            let wkey = stream_wal_key16_hashed(ph, m.offset, false);
            let found, iok = gfork_core::get(core, dev, s, gfork_core::STREAM_TABLE_ID, wkey[..], raw);
            if !iok || !found { return false; }
            let dec = decode_stream_wal_val(raw[..]);
            if !dec.ok { return false; }
            offsets_out.push(m.offset);
            payloads_out.push(str(raw[dec.pay_off..dec.pay_off + dec.pay_len]));
        } else {
            offsets_out.push(m.offset);
            payloads_out.push(str(p.payload_arena[m.p_off..m.p_off + m.p_len]));
        }
    }
    return true;
}

// ---- Formal `@spec::model("gfork_stream")` (Lease Fencing + Extend + Expiry + DLQ + Inevitable Termination) ----

@spec::model("gfork_stream")
struct StreamSpecModel {
    status:      i8 = 0, // 0=Ready, 1=Leased, 2=Acked, 3=Dlq
    fence:       i8 = 0, // monotonic fence token (0..2)
    deliveries:  i8 = 0, // 0..2 (max_deliveries=2)
    stale_token: i8 = 0, // prior expired fence token
    expired:     i8 = 0,
    extended:    i8 = 0, // bounded 0..1 per lease
    saw_fenced:  i8 = 0, // ONLY set by StaleAckRejected!
    saw_exp_rej: i8 = 0, // ONLY set by ExpiredAckRejected!
}

fn ::spec_step(s: const gfork_stream::StreamSpecModel&, em: spec::Emitter<gfork_stream::StreamSpecModel>&) {
    // 0: Claim
    if s.status == 0 && s.deliveries < 2 {
        var n = s;
        n.status = 1;
        n.fence += 1;
        n.deliveries += 1;
        n.expired = 0;
        n.extended = 0;
        spec::emit(em, 0, n);
    }
    // 1: ExtendLease (active non-expired lease only, bounded once per delivery)
    if s.status == 1 && s.expired == 0 && s.extended == 0 {
        var n = s;
        n.extended = 1;
        spec::emit(em, 1, n);
    }
    // 2: LeaseExpire (fault)
    if s.status == 1 && s.expired == 0 {
        var n = s;
        n.expired = 1;
        n.stale_token = s.fence;
        spec::emit(em, 2, n);
    }
    // 3: ExpiredAckRejected (worker attempts ack after lease expired before reap -> status remains Leased!)
    if s.status == 1 && s.expired == 1 && s.saw_exp_rej == 0 {
        var n = s;
        n.saw_exp_rej = 1;
        spec::emit(em, 3, n);
    }
    // 4: ReapExpired
    if s.status == 1 && s.expired == 1 {
        var n = s;
        if n.deliveries >= 2 { n.status = 3; } else { n.status = 0; }
        n.expired = 0;
        spec::emit(em, 4, n);
    }
    // 5: AckValid (ONLY current non-expired fence succeeds; does NOT fake `saw_fenced`!)
    if s.status == 1 && s.expired == 0 {
        var n = s;
        n.status = 2;
        spec::emit(em, 5, n);
    }
    // 6: StaleAckRejected (old worker attempts ack with stale_token -> status unchanged!)
    if s.status == 1 && s.stale_token > 0 && s.stale_token < s.fence && s.saw_fenced == 0 {
        var n = s;
        n.saw_fenced = 1;
        spec::emit(em, 6, n);
    }
    // 7: Nack
    if s.status == 1 && s.expired == 0 {
        var n = s;
        if n.deliveries >= 2 { n.status = 3; } else { n.status = 0; }
        spec::emit(em, 7, n);
    }
    // 8: TerminalStutter
    if s.status == 2 || s.status == 3 {
        spec::emit(em, 8, s);
    }
}

pure fn ::spec_inv(s: const gfork_stream::StreamSpecModel&, idx: i64) -> bool {
    if idx == 0 {
        return s.status >= 0 && s.status <= 3 && s.deliveries >= 0 && s.deliveries <= 2 &&
               s.fence == s.deliveries;
    }
    if idx == 1 {
        return !(s.status == 3 && s.deliveries < 2) &&
               !(s.stale_token > s.fence) &&
               !(s.status == 2 && s.expired == 1);
    }
    return true;
}

pure fn ::spec_wit(s: const gfork_stream::StreamSpecModel&, idx: i64) -> bool {
    if idx == 0 { return s.status == 2 && s.saw_fenced == 1; }
    if idx == 1 { return s.status == 3 && s.deliveries == 2 && s.saw_exp_rej == 1; }
    if idx == 2 { return s.status == 2 && s.extended == 1; }
    return false;
}

pure fn ::spec_temp(s: const gfork_stream::StreamSpecModel&, idx: i64, is_q: bool) -> bool {
    let _ = is_q;
    if idx == 0 { return s.status == 2 || s.status == 3; }
    return false;
}

fn verify_stream_spec(rep: spec::VerifyReport&) {
    let inits: StreamSpecModel[1] = [StreamSpecModel {}];
    let acts: (const u8[:])[9] = [
        "Claim", "ExtendLease", "LeaseExpire", "ExpiredAckRejected",
        "ReapExpired", "AckValid", "StaleAckRejected", "Nack", "TerminalStutter",
    ];
    let invs: (const u8[:])[2] = ["MonotonicFenceAndBounds", "NoExpiredAckOrEarlyDlq"];
    let wits: (const u8[:])[3] = ["FencedReclaimThenAck", "ExpiredRejAndExhaustedToDlq", "ExtendedThenAcked"];
    let temps: spec::TemporalDesc[1] = [
        spec::TemporalDesc { name: "InevitableTerminalAckOrDlq", kind: spec::TEMP_INEVITABLE },
    ];
    spec::verify_exact(
        inits[..], acts[..], invs[..], wits[..], temps[..],
        spec::VerifyOpts { check_deadlock: true, check_coverage: true, check_temporal: true, progress_every: 0, .. },
        rep,
    );
}

// ============================================================================
// Stage 43C: NATS Dot-Wildcard Subject Router (`*`/`>`), `_INBOX` Req-Reply,
// Record Keys/Headers Envelope, Consumer-Group Lag/Seek, DLQ Peek/Purge & Quotas
// ============================================================================

// Exact NATS dot-delimited subject matcher (`*` = 1 non-empty token, `>` = final 1+ tokens).
pure fn subject_match(pattern: const u8[:], subject: const u8[:]) -> bool {
    if pattern.len == 0 || subject.len == 0 { return false; }
    var pi: i64 = 0;
    var si: i64 = 0;
    while true {
        if pi >= pattern.len && si >= subject.len { return true; }
        if pi >= pattern.len || si >= subject.len { return false; }
        let ps = pi;
        while pi < pattern.len && pattern[pi] != '.' { pi += 1; }
        let ptok = pattern[ps..pi];
        if ptok.len == 0 { return false; }
        let p_more = pi < pattern.len && pattern[pi] == '.';
        if p_more {
            pi += 1;
            if pi >= pattern.len { return false; } // trailing dot
        }
        if ptok.len == 1 && ptok[0] == '>' {
            // `>` MUST be the final token and match >= 1 non-empty subject tokens.
            if p_more { return false; }
            var chk = si;
            while chk < subject.len {
                let ts = chk;
                while chk < subject.len && subject[chk] != '.' { chk += 1; }
                if chk == ts { return false; }
                if chk < subject.len {
                    chk += 1;
                    if chk >= subject.len { return false; }
                }
            }
            return true;
        }
        let ss = si;
        while si < subject.len && subject[si] != '.' { si += 1; }
        let stok = subject[ss..si];
        if stok.len == 0 { return false; }
        let s_more = si < subject.len && subject[si] == '.';
        if s_more {
            si += 1;
            if si >= subject.len { return false; }
        }
        if !(ptok.len == 1 && ptok[0] == '*') {
            if ptok != stok { return false; }
        }
        if p_more != s_more {
            // Only allow if remaining pattern is `>` right after this token? No, `>` requires >= 1 token.
            return false;
        }
    }
    return false;
}

struct SubjectSub {
    sub_id:    u64  = 0,
    pat_off:   i64  = 0,
    pat_len:   i64  = 0,
    queue_off: i64  = 0,
    queue_len: i64  = 0,
    alive:     bool = true,
}

root struct SubjectRouter {
    subs:       SubjectSub[>..] = [],
    arena:      u8[>..]         = [],
    next_id:    u64             = 1,
    rr_tick:    u64             = 0,
    inbox_seq:  u64             = 1,
}

fn router_subscribe(r: SubjectRouter&, pattern: const u8[:], queue_group: const u8[:] = "") -> u64 {
    if pattern.len == 0 { return 0; }
    let sid = r.next_id;
    r.next_id += 1;
    let po = r.arena.len;
    r.arena.append(pattern);
    let qo = r.arena.len;
    if queue_group.len > 0 { r.arena.append(queue_group); }
    r.subs.push(SubjectSub {
        sub_id: sid, pat_off: po, pat_len: pattern.len,
        queue_off: qo, queue_len: queue_group.len, alive: true,
    });
    return sid;
}

fn router_compact(r: SubjectRouter&) {
    var alive_cnt: i64 = 0;
    for sb in r.subs { if sb.alive { alive_cnt += 1; } }
    if r.subs.len < 64 || alive_cnt * 2 > r.subs.len { return; }
    var ns: SubjectSub[>..] = [];
    var na: u8[>..] = [];
    for sb in r.subs {
        if !sb.alive { continue; }
        let po = na.len;
        na.append(r.arena[sb.pat_off..sb.pat_off + sb.pat_len]);
        let qo = na.len;
        if sb.queue_len > 0 { na.append(r.arena[sb.queue_off..sb.queue_off + sb.queue_len]); }
        ns.push(SubjectSub {
            sub_id: sb.sub_id, pat_off: po, pat_len: sb.pat_len,
            queue_off: qo, queue_len: sb.queue_len, alive: true,
        });
    }
    r.subs.clear(); for x in ns { r.subs.push(x); }
    r.arena.clear(); r.arena.append(na[..]);
}

fn router_unsubscribe(r: SubjectRouter&, sub_id: u64) -> bool {
    for i in 0..r.subs.len {
        if r.subs[i].alive && r.subs[i].sub_id == sub_id {
            r.subs[i].alive = false;
            router_compact(r);
            return true;
        }
    }
    return false;
}

// Routes `subject` to all matching broadcast subscribers plus 1 round-robin member per matching queue group!
fn router_match(r: SubjectRouter&, subject: const u8[:], out_sub_ids: u64[>..]&) -> i64 {
    out_sub_ids.clear();
    if subject.len == 0 { return 0; }
    var q_seen_off: i64[>..] = [];
    var q_seen_len: i64[>..] = [];
    var q_cand_subs: i64[>..] = [];
    var q_cand_grp:  i64[>..] = [];
    for i in 0..r.subs.len {
        let sb = r.subs[i];
        if !sb.alive { continue; }
        let pat = r.arena[sb.pat_off..sb.pat_off + sb.pat_len];
        if !subject_match(pat, subject) { continue; }
        if sb.queue_len == 0 {
            out_sub_ids.push(sb.sub_id);
        } else {
            let qg = r.arena[sb.queue_off..sb.queue_off + sb.queue_len];
            var gi: i64 = -1;
            for j in 0..q_seen_off.len {
                if r.arena[q_seen_off[j]..q_seen_off[j] + q_seen_len[j]] == qg { gi = j; break; }
            }
            if gi < 0 {
                gi = q_seen_off.len;
                q_seen_off.push(sb.queue_off);
                q_seen_len.push(sb.queue_len);
            }
            q_cand_subs.push(i);
            q_cand_grp.push(gi);
        }
    }
    if q_seen_off.len > 0 {
        let tick = r.rr_tick;
        r.rr_tick += 1;
        for gi in 0..q_seen_off.len {
            var cnt: i64 = 0;
            for j in 0..q_cand_grp.len { if q_cand_grp[j] == gi { cnt += 1; } }
            let pick = (tick % (cnt as! u64)) as! i64;
            var seen: i64 = 0;
            for j in 0..q_cand_grp.len {
                if q_cand_grp[j] == gi {
                    if seen == pick {
                        out_sub_ids.push(r.subs[q_cand_subs[j]].sub_id);
                        break;
                    }
                    seen += 1;
                }
            }
        }
    }
    return out_sub_ids.len;
}

// Generates a high-entropy `_INBOX.<token>` reply subject (unpredictable 64-bit keyed BLAKE3 mix!).
fn make_inbox_subject(r: SubjectRouter&, out: u8[>..]&) -> u64 {
    let seq = r.inbox_seq;
    r.inbox_seq += 1;
    var seed_b: u8[16] = [0; 16];
    binary::put_u64le(seed_b[..], 0, seq);
    binary::put_u64le(seed_b[..], 8, (clock_ns() as! u64) ^ 0x9E3779B97F4A7C15);
    let dig = blake3::hash(seed_b[..]);
    var hx: u8[>..] = [];
    blake3::to_hex(dig, hx);
    out.clear();
    format(out, "_INBOX.", hx[..16]);
    return seq;
}

// ---- Record Keys & Headers Envelope (`"GSH1"`) ----
// Format: `"GSH1"` (4B) | `key_len:u32le` | `n_hdrs:u16le` | `key` | (`klen:u16le` `vlen:u32le` `k` `v`)* | `body`.

struct StreamHeader {
    k_off: i64 = 0,
    k_len: i64 = 0,
    v_off: i64 = 0,
    v_len: i64 = 0,
}

fn encode_msg_envelope(rec_key: const u8[:], hdr_keys: const (const u8[:])[:],
                       hdr_vals: const (const u8[:])[:], body: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if hdr_keys.len != hdr_vals.len || hdr_keys.len > 256 || rec_key.len > 65536 { return false; }
    out.append("GSH1");
    binary::write_u32le(out, rec_key.len as! u32);
    binary::write_u16le(out, hdr_keys.len as! u16);
    if rec_key.len > 0 { out.append(rec_key); }
    for i in 0..hdr_keys.len {
        let hk = hdr_keys[i];
        let hv = hdr_vals[i];
        if hk.len > 65535 || hv.len > 0x7FFFFFFF { out.clear(); return false; }
        binary::write_u16le(out, hk.len as! u16);
        binary::write_u32le(out, hv.len as! u32);
        if hk.len > 0 { out.append(hk); }
        if hv.len > 0 { out.append(hv); }
    }
    if body.len > 0 { out.append(body); }
    return true;
}

fn decode_msg_envelope(raw: const u8[:], key_off: i64&, key_len: i64&,
                       hdrs_out: StreamHeader[>..]&, body_off: i64&, body_len: i64&) -> bool {
    hdrs_out.clear();
    key_off = 0; key_len = 0; body_off = 0; body_len = 0;
    if raw.len < 10 || raw[0..4] != "GSH1" { return false; }
    let kl = binary::u32le(raw, 4) as i64;
    let nh = binary::u16le(raw, 8) as i64;
    var pos: i64 = 10;
    if kl < 0 || kl > raw.len - pos || nh > 256 { return false; }
    key_off = pos;
    key_len = kl;
    pos += kl;
    for _ in 0..nh {
        if pos + 6 > raw.len { hdrs_out.clear(); return false; }
        let hkl = binary::u16le(raw, pos) as i64;
        let hvl = binary::u32le(raw, pos + 2) as i64;
        pos += 6;
        if hkl < 0 || hvl < 0 || hkl > raw.len - pos || hvl > raw.len - pos - hkl {
            hdrs_out.clear();
            return false;
        }
        let hko = pos;
        let hvo = pos + hkl;
        hdrs_out.push(StreamHeader { k_off: hko, k_len: hkl, v_off: hvo, v_len: hvl });
        pos = hvo + hvl;
    }
    body_off = pos;
    body_len = raw.len - pos;
    return true;
}

// ---- Consumer-Group Lag & Offset Seek ----

fn group_lag<D>(p: const StreamPartition&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                group: const u8[:]) -> u64, bool {
    let acked, ok = load_group_cursor_wal(core, dev, s, group, p.name[..]);
    if !ok { return 0, false; }
    let latest: u64 = if p.next_offset > 0 { p.next_offset - 1 } else { 0 };
    if acked >= latest { return 0, true; }
    return latest - acked, true;
}

fn seek_group_cursor<D>(p: const StreamPartition&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                        group: const u8[:], target_offset: u64, now_ms: u64 = 0) -> bool {
    let latest: u64 = if p.next_offset > 0 { p.next_offset - 1 } else { 0 };
    if target_offset > latest { return false; }
    let _, ok = commit_group_cursor(core, dev, s, group, p.name[..], target_offset, now_ms);
    return ok;
}

// ---- DLQ Peek & Purge ----

// Peeks DLQ items from an in-memory partition (returns `-1` on WAL-backed partitions; use `dlq_peek_wal`!).
fn dlq_peek(p: const StreamPartition&, max_items: i64,
            offsets_out: u64[>..]&, payloads_out: u8[][>..]&) -> i64 {
    offsets_out.clear();
    payloads_out.clear();
    if p.wal_backed { return -1; }
    let lim = if max_items <= 0 { p.dlq_offsets.len } else { min(max_items, p.dlq_offsets.len) };
    for i in 0..lim {
        let off = p.dlq_offsets[i];
        offsets_out.push(off);
        let idx = find_msg_idx(p, off);
        if idx >= 0 && p.msgs[idx].p_off + p.msgs[idx].p_len <= p.payload_arena.len {
            payloads_out.push(str(p.payload_arena[p.msgs[idx].p_off..p.msgs[idx].p_off + p.msgs[idx].p_len]));
        } else {
            payloads_out.push(str(""));
        }
    }
    return offsets_out.len;
}

// Peeks DLQ items from a WAL-backed partition, loading durable payloads from `GforkCore` (`STREAM_TABLE_ID`).
fn dlq_peek_wal<D>(p: const StreamPartition&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                   max_items: i64, offsets_out: u64[>..]&, payloads_out: u8[][>..]&) -> i64, bool {
    offsets_out.clear();
    payloads_out.clear();
    if !p.wal_backed { return dlq_peek(p, max_items, offsets_out, payloads_out), true; }
    let lim = if max_items <= 0 { p.dlq_offsets.len } else { min(max_items, p.dlq_offsets.len) };
    let ph = if p.part_hash64 != 0 { p.part_hash64 } else { stream_part_hash64(p.name[..]) };
    var raw: u8[>..] = [];
    for i in 0..lim {
        let off = p.dlq_offsets[i];
        let wkey = stream_wal_key16_hashed(ph, off, false);
        let found, iok = gfork_core::get(core, dev, s, gfork_core::STREAM_TABLE_ID, wkey[..], raw);
        if !iok || !found { return offsets_out.len, false; }
        let dec = decode_stream_wal_val(raw[..]);
        if !dec.ok { return offsets_out.len, false; }
        offsets_out.push(off);
        payloads_out.push(str(raw[dec.pay_off..dec.pay_off + dec.pay_len]));
    }
    return offsets_out.len, true;
}

fn dlq_purge(p: StreamPartition&, max_items: i64 = -1) -> i64 {
    if p.dlq_offsets.len == 0 { return 0; }
    let take = if max_items < 0 || max_items >= p.dlq_offsets.len { p.dlq_offsets.len } else { max_items };
    for i in 0..take {
        let idx = find_msg_idx(p, p.dlq_offsets[i]);
        if idx >= 0 { p.msgs[idx].status = MsgStatus.Acked; }
    }
    var rem: u64[>..] = [];
    for i in take..p.dlq_offsets.len { rem.push(p.dlq_offsets[i]); }
    p.dlq_offsets.clear();
    for x in rem { p.dlq_offsets.push(x); }
    advance_first_active(p);
    return take;
}

// Durable WAL-backed DLQ purge: persists `Acked` status deltas before dropping offsets so reboot never resurrects purged DLQ items!
fn dlq_purge_wal<D>(p: StreamPartition&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                    max_items: i64 = -1) -> i64, bool {
    if p.dlq_offsets.len == 0 { return 0, true; }
    let take = if max_items < 0 || max_items >= p.dlq_offsets.len { p.dlq_offsets.len } else { max_items };
    var purged: i64 = 0;
    for i in 0..take {
        let idx = find_msg_idx(p, p.dlq_offsets[i]);
        if idx >= 0 {
            let saved = p.msgs[idx];
            p.msgs[idx].status = MsgStatus.Acked;
            if p.wal_backed && !persist_wal_status(p, core, dev, s, idx) {
                p.msgs[idx] = saved;
                if purged > 0 {
                    var rem: u64[>..] = [];
                    for j in purged..p.dlq_offsets.len { rem.push(p.dlq_offsets[j]); }
                    p.dlq_offsets.clear();
                    for x in rem { p.dlq_offsets.push(x); }
                    advance_first_active(p);
                }
                return purged, false;
            }
        }
        purged += 1;
    }
    var rem: u64[>..] = [];
    for i in take..p.dlq_offsets.len { rem.push(p.dlq_offsets[i]); }
    p.dlq_offsets.clear();
    for x in rem { p.dlq_offsets.push(x); }
    advance_first_active(p);
    return purged, true;
}

// ---- Per-Tenant Disk & QPS Quota Guard ----

struct TenantQuota {
    tenant_id:  u32 = 0,
    max_bytes:  i64 = 0, // <= 0 means unlimited
    used_bytes: i64 = 0,
    max_qps:    i64 = 0, // <= 0 means unlimited
    window_sec: i64 = 0,
    window_ops: i64 = 0,
}

fn quota_check_admit(quotas: TenantQuota[>..]&, tenant_id: u32, payload_bytes: i64, now_sec: i64) -> bool {
    if payload_bytes < 0 { return false; }
    for i in 0..quotas.len {
        if quotas[i].tenant_id == tenant_id {
            // Only advance window forward (backward clock jumps MUST NOT reset QPS!).
            if now_sec > quotas[i].window_sec {
                quotas[i].window_sec = now_sec;
                quotas[i].window_ops = 0;
            }
            if quotas[i].max_qps > 0 && quotas[i].window_ops >= quotas[i].max_qps {
                return false;
            }
            // Overflow-safe byte-cap check (`used + payload <= max_bytes`).
            if quotas[i].max_bytes > 0 &&
               (quotas[i].used_bytes >= quotas[i].max_bytes || payload_bytes > quotas[i].max_bytes - quotas[i].used_bytes) {
                return false;
            }
            quotas[i].window_ops += 1;
            quotas[i].used_bytes += payload_bytes;
            return true;
        }
    }
    return true; // Unconstrained tenant by default unless explicitly configured
}

fn quota_release_bytes(quotas: TenantQuota[>..]&, tenant_id: u32, freed_bytes: i64) {
    if freed_bytes <= 0 { return; }
    for i in 0..quotas.len {
        if quotas[i].tenant_id == tenant_id {
            quotas[i].used_bytes = max(0, quotas[i].used_bytes - freed_bytes);
            return;
        }
    }
}
