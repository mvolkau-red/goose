// Stage 37A-3: Unified Native Streams, Competing-Consumer Work Queues & Delayed Jobs.
// - Immutable partitioned S3-tiered cold logs (`watch_from<C>` tails Cold S3 -> Hot in strict offset order).
// - Exact-once producer sequence deduplication (`producer_id -> last_seq`).
// - Competing-consumer leases (`claim` / `ack` / `nack` / `extend_lease`) with `MonoNs` visibility timeout,
//   strictly monotonic `fence_token: u64` fencing stale workers, and automatic dead-letter routing (`dlq`).
// - Delayed / scheduled visibility (`visible_at_wall_ns`, folding `_sched/` cleanly into streams).
// - Formal `@spec::model("gfork_stream")` verified by exhaustive exact BFS (including `TEMP_INEVITABLE`).
namespace gfork_stream;

import std, time, binary, blake3, spec, storage_sim;

const MAX_LEASE_MS: i64 = 31536000000; // 1 year cap prevents `MonoNs` i64 overflow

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
    lease_until:        time::MonoNs = time::MonoNs { ns: 0 },
    p_off:              i64          = 0,
    p_len:              i64          = 0,
}

struct ColdStreamSeg {
    seg_id:       u64    = 0,
    first_offset: u64    = 0,
    last_offset:  u64    = 0,
    digest:       u8[32] = [0; 32],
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
    name:            u8[>..]             = "default",
    next_offset:     u64                 = 1,
    next_fence:      u64                 = 1,
    max_deliveries:  i32                 = 3,
    next_seg_id:     u64                 = 1,
    first_active:    i64                 = 0,
    max_producers:   i64                 = DEFAULT_MAX_PRODUCERS,
    lru_head:        i32                 = -1,
    lru_tail:        i32                 = -1,
    prod_live:       i64                 = 0,
    prod_tombstones: i64                 = 0,
    msgs:            StreamMsg[>..]      = [],
    payload_arena:   u8[>..]             = [],
    producers:       ProducerSeq[>..]    = [],
    prod_free:       i32[>..]            = [],
    prod_tab:        i64[>..]            = [],
    ready_heap:      u64[>..]            = [],
    delay_heap:      DelayNode[>..]      = [],
    lease_heap:      LeaseNode[>..]      = [],
    cold_segs:       ColdStreamSeg[>..]  = [],
    dlq_offsets:     u64[>..]            = [],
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

fn push_ready_or_delay(p: StreamPartition&, off: u64, visible_at_wall_ns: i64) {
    if visible_at_wall_ns > 0 {
        heap_push(p.delay_heap, DelayNode { visible_at_wall_ns: visible_at_wall_ns, offset: off }) { a, b => delay_before(a, b) };
    } else {
        heap_push(p.ready_heap, off) { a, b => a < b };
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
    p.next_offset = 1;
    p.next_fence = 1;
    p.max_deliveries = if max_deliveries < 1 { 1 } else { max_deliveries };
    p.next_seg_id = 1;
    p.first_active = 0;
    p.max_producers = if max_producers < 1 { 1 } else { max_producers };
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
    return true;
}

// Appends a message with exact-once producer sequence check (`producer_id == 0` disables dedup).
// Set `visible_at_wall_ns > now_wall_ns` for delayed / scheduled jobs (O(log N) min-heap).
// Returns `(offset, appended, duplicate)`: duplicate returns `(0, false, true)` cleanly without error!
fn produce(p: StreamPartition&, producer_id: u64, producer_seq: u64, payload: const u8[:],
           visible_at_wall_ns: i64 = 0) -> u64, bool, bool {
    if payload.len > 0xFFFFFFFF { return 0, false, false; }
    let off = p.next_offset;
    if producer_id != 0 {
        if producer_seq == 0 { return 0, false, false; }
        let pi = prod_find_idx(p, producer_id);
        if pi >= 0 {
            if producer_seq <= p.producers[pi].last_seq { return 0, false, true; } // Idempotent dup!
            if producer_seq != p.producers[pi].last_seq + 1 { return 0, false, false; } // Gap rejected!
            p.producers[pi].last_seq = producer_seq;
            p.producers[pi].last_seen_off = off;
            prod_lru_unlink(p, pi as! i32);
            prod_lru_push_head(p, pi as! i32);
        } else {
            if producer_seq != 1 { return 0, false, false; }
            var slot: i32 = -1;
            if p.prod_live >= p.max_producers && p.lru_tail >= 0 {
                // Bounded LRU eviction: reuse least-recently-seen producer slot in-place.
                slot = p.lru_tail;
                prod_lru_unlink(p, slot);
                prod_tab_tombstone(p, p.producers[slot].producer_id);
                p.prod_live -= 1;
            } else if p.prod_free.len > 0 {
                slot = p.prod_free.pop();
            }
            if slot >= 0 {
                p.producers[slot] = ProducerSeq {
                    producer_id: producer_id, last_seq: 1, last_seen_off: off, alive: true,
                };
            } else {
                slot = p.producers.len as! i32;
                p.producers.push(ProducerSeq {
                    producer_id: producer_id, last_seq: 1, last_seen_off: off, alive: true,
                });
            }
            p.prod_live += 1;
            prod_lru_push_head(p, slot);
            prod_tab_insert(p, producer_id, slot);
        }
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
        lease_until:        time::MonoNs { ns: 0 },
        p_off:              poff,
        p_len:              payload.len,
    });
    push_ready_or_delay(p, off, visible_at_wall_ns);
    return off, true, false;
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
        push_ready_or_delay(p, p.msgs[idx].offset, p.msgs[idx].visible_at_wall_ns);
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
            heap_push(p.ready_heap, dn.offset) { a, b => a < b };
        }
    }
    let vis_ms = clamp(visibility_ms, 1, MAX_LEASE_MS);
    while p.ready_heap.len > 0 {
        let off = heap_pop(p.ready_heap) { a, b => a < b };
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
        out.payload.append(p.payload_arena[p.msgs[i].p_off..p.msgs[i].p_off + p.msgs[i].p_len]);
        return true;
    }
    return false;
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
fn seal_cold_segment<C>(p: StreamPartition&, store: C&, up_to_offset: u64) -> bool {
    if !valid_partition_name(p.name[..]) { return false; }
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
        seg_id: seg_id, first_offset: first_off, last_offset: last_off, digest: dig,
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

// Seamlessly tails messages `offset >= from_offset` across Cold S3 segments -> Hot RAM in order!
fn watch_from<C>(p: const StreamPartition&, store: C&, from_offset: u64, max_items: i64,
                 offsets_out: u64[>..]&, payloads_out: u8[][>..]&) -> bool {
    offsets_out.clear();
    payloads_out.clear();
    if max_items == 0 { return true; }
    let lim = if max_items < 0 { 1024 } else { max_items };
    var skey: u8[>..] = [];
    var raw: u8[>..] = [];
    var et: u8[>..] = [];
    for seg in p.cold_segs {
        if offsets_out.len >= lim { return true; }
        if seg.last_offset < from_offset { continue; }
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
    for m in p.msgs {
        if offsets_out.len >= lim { break; }
        if m.offset >= from_offset {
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
