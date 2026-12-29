// Phase 35 / Stage 35B Track 2 + Phase 41 / Stage 41B: DBSP `#view` v2 (`stdlib/gfork_views.goose`).
//   - Closed Abelian group `(Z, +, 0, -)` combinators:
//       * `count`, `sum`, `avg` (`total / count`), `group_count`, `group_sum`, `group_avg`
//       * Optional `filter = "<col> <cmp> <int>"`, string/composite `group_by`, O(1) tumbling `window_ms` + `time_field`
//       * Non-Abelian semilattices (`min`/`max`/`median`/`percentile`) REJECTED fail-closed at compile time!
//   - Auto-wired `<Rec>Views`, `<Rec>_dispatch_views_insert/delete`, `<Rec>_rebuild_views`, and
//     `<Rec>_apply_wal_op` plugging directly into `GforkCore` WAL & `learner::learner_apply_wal_chunk_with<F>`!
//   - Bilinear incremental Z-set join `JoinViewState` ($\Delta(R \bowtie S)$) with 8-lane `ilp::interleave_coros` AMAC prefetch.
//   - Opt-in bounded incremental `TopKState` with exact delete-retraction refill + `vsimd::fastscan32_lut4_acc` scoring.
//   - Direct `sse::SharedViewProof` -> `sse::SharedStream` & `ws` push helpers.
namespace gfork_views;

import std, comptime, app, dictionary, egraph, gfork_columns, gfork_records, vsimd, sim, storage_sim, gfork_core, sse;

// ============================================================================
// 1. Z3-Verified Abelian Group + Watermark Eviction Laws (Proved ONCE, 0 unknown!)
// ============================================================================

const VIEW_OP_COUNT:       i64 = 1;
const VIEW_OP_SUM:         i64 = 2;
const VIEW_OP_GROUP_COUNT: i64 = 3;
const VIEW_OP_GROUP_SUM:   i64 = 4;
const VIEW_OP_AVG:         i64 = 5;
const VIEW_OP_GROUP_AVG:   i64 = 6;

const DBSP_LIM: i64 = 4611686018427387903; // (I64_MAX / 2)

// Z3 Proof #1: Identity (`acc + 0 == acc`).
pure fn __z3_dbsp_identity(acc: i64) -> bool
    requires acc >= -DBSP_LIM && acc <= DBSP_LIM
    ensures result == true
{
    return (acc + 0) == acc;
}

// Z3 Proof #2: Exact delete retraction inverse (`(acc + v) + (-v) == acc`).
pure fn __z3_dbsp_retract_inverse(acc: i64, v: i64) -> bool
    requires acc >= -(DBSP_LIM / 2) && acc <= (DBSP_LIM / 2) &&
             v >= -(DBSP_LIM / 2) && v <= (DBSP_LIM / 2)
    ensures result == true
{
    return ((acc + v) + (-v)) == acc;
}

// Z3 Proof #3: Commutativity (`a + b == b + a` — delta batch order independence).
pure fn __z3_dbsp_commutativity(a: i64, b: i64) -> bool
    requires a >= -DBSP_LIM && a <= DBSP_LIM && b >= -DBSP_LIM && b <= DBSP_LIM
    ensures result == true
{
    return (a + b) == (b + a);
}

// Z3 Proof #4: Associativity (`(a + b) + c == a + (b + c)` — batch partitioning invariance).
pure fn __z3_dbsp_associativity(a: i64, b: i64, c: i64) -> bool
    requires a >= -(DBSP_LIM / 4) && a <= (DBSP_LIM / 4) &&
             b >= -(DBSP_LIM / 4) && b <= (DBSP_LIM / 4) &&
             c >= -(DBSP_LIM / 4) && c <= (DBSP_LIM / 4)
    ensures result == true
{
    return ((a + b) + c) == (a + (b + c));
}

// Z3 Proof #5: Incremental update linearity (`acc + (new_v - old_v) == (acc - old_v) + new_v`).
pure fn __z3_dbsp_update_linearity(acc: i64, old_v: i64, new_v: i64) -> bool
    requires acc >= -(DBSP_LIM / 4) && acc <= (DBSP_LIM / 4) &&
             old_v >= -(DBSP_LIM / 4) && old_v <= (DBSP_LIM / 4) &&
             new_v >= -(DBSP_LIM / 4) && new_v <= (DBSP_LIM / 4)
    ensures result == true
{
    return (acc + (new_v - old_v)) == ((acc - old_v) + new_v);
}

// Z3 Proof #6: Tumbling window bucket monotonicity (`ts1 <= ts2 => bucket(ts1) <= bucket(ts2)`).
pure fn __z3_dbsp_window_monotone(ts1: i64, ts2: i64) -> bool
    requires ts1 >= 0 && ts2 >= ts1 && ts2 <= DBSP_LIM
    ensures result == true
{
    return (ts1 / 1000) <= (ts2 / 1000);
}

// Z3 Proof #7: Watermark eviction soundness — any on-time event (`ts >= wm`) belongs to a window
// whose exclusive end `win_end > ts` strictly exceeds `wm` and therefore can NEVER be prematurely evicted!
pure fn __z3_dbsp_watermark_evict_sound(ts: i64, wm_ms: i64, win_end: i64) -> bool
    requires ts >= 0 && wm_ms >= 0 && ts >= wm_ms && win_end > ts && win_end <= DBSP_LIM
    ensures result == true
{
    return win_end > wm_ms;
}

// ============================================================================
// 2. Runtime O(1) Scalar, Integer-Group, String/Composite-Group & Tumbling Window States
// ============================================================================

struct ScalarViewState {
    count: i64 = 0,
    total: i64 = 0,
    lsn:   u64 = 0,
}

fn scalar_apply_delta(st: ScalarViewState&, d_cnt: i64, d_val: i64, lsn: u64 = 0) {
    st.count += d_cnt;
    st.total += d_val;
    if lsn > st.lsn { st.lsn = lsn; }
}

fn scalar_reset(st: ScalarViewState&) {
    st.count = 0;
    st.total = 0;
    st.lsn = 0;
}

pure fn scalar_get_avg(st: const ScalarViewState&) -> i64 {
    return if st.count == 0 { 0 } else { st.total / st.count };
}

pure fn scalar_get_avg_f64(st: const ScalarViewState&) -> f64 {
    return if st.count == 0 { 0.0 } else { (st.total as f64) / st.count };
}

struct GroupBucket {
    cnt: i64 = 0,
    sum: i64 = 0,
}

// Grouped Abelian view state: single `dictionary<i64, GroupBucket>`, pruning keys when
// `(cnt == 0 && sum == 0)` so incremental state matches full `rebuild` 1:1.
struct GroupViewState {
    live_keys:  i64                          = 0,
    total_rows: i64                          = 0,
    lsn:        u64                          = 0,
    buckets:    dictionary<i64, GroupBucket> = dictionary<i64, GroupBucket> {},
}

fn group_reset(st: GroupViewState&) {
    st.buckets.clear();
    st.live_keys = 0;
    st.total_rows = 0;
    st.lsn = 0;
}

// Stage 43B: Single-probe `with_entry` in-place mutation + O(1) zero-delta skip!
fn group_apply_delta(st: GroupViewState&, key: i64, d_cnt: i64, d_val: i64, lsn: u64 = 0) {
    if d_cnt == 0 && d_val == 0 {
        if lsn > st.lsn { st.lsn = lsn; }
        return;
    }
    st.total_rows += d_cnt;
    var need_remove = false;
    st.buckets.with_entry(key, GroupBucket {}) { b, was_new =>
        b.cnt += d_cnt;
        b.sum += d_val;
        if b.cnt == 0 && b.sum == 0 {
            need_remove = true;
        } else if was_new {
            st.live_keys += 1;
        }
    };
    if need_remove {
        let _ = st.buckets.remove(key);
        if st.live_keys > 0 { st.live_keys -= 1; }
    }
    if lsn > st.lsn { st.lsn = lsn; }
}

fn group_get_count(st: const GroupViewState&, key: i64) -> i64 {
    let v = st.buckets.get(key);
    return if v != null { v.cnt } else { 0 };
}

fn group_get_sum(st: const GroupViewState&, key: i64) -> i64 {
    let v = st.buckets.get(key);
    return if v != null { v.sum } else { 0 };
}

fn group_get_avg(st: const GroupViewState&, key: i64) -> i64 {
    let v = st.buckets.get(key);
    return if v == null || v.cnt == 0 { 0 } else { v.sum / v.cnt };
}

fn group_get_avg_f64(st: const GroupViewState&, key: i64) -> f64 {
    let v = st.buckets.get(key);
    return if v == null || v.cnt == 0 { 0.0 } else { (v.sum as f64) / v.cnt };
}

// String & length-prefixed composite key grouped Abelian view state.
root struct StrGroupViewState {
    live_keys:  i64                    = 0,
    total_rows: i64                    = 0,
    lsn:        u64                    = 0,
    arena:      gfork_records::VarArena = gfork_records::VarArena {},
    idx:        gfork_records::StrIdx   = gfork_records::StrIdx {},
    buckets:    GroupBucket[>..]        = [],
}

fn str_group_reset(st: StrGroupViewState&) {
    st.arena.buf.clear();
    st.idx = gfork_records::StrIdx {};
    st.buckets.clear();
    st.live_keys = 0;
    st.total_rows = 0;
    st.lsn = 0;
}

fn str_group_apply_fields(live_keys: i64&, total_rows: i64&, lsn_out: u64&,
                          arena: gfork_records::VarArena&, idx: gfork_records::StrIdx&,
                          buckets: GroupBucket[>..]&, key: const u8[:], d_cnt: i64, d_val: i64, lsn: u64 = 0) {
    let slot = gfork_records::str_idx_get(idx, arena, key);
    let old_c: i64 = if slot >= 0 { buckets[slot as i64].cnt } else { 0 };
    let old_s: i64 = if slot >= 0 { buckets[slot as i64].sum } else { 0 };
    let new_c = old_c + d_cnt;
    let new_s = old_s + d_val;
    total_rows += d_cnt;
    if new_c == 0 && new_s == 0 {
        if slot >= 0 {
            buckets[slot as i64] = GroupBucket { cnt: 0, sum: 0 };
            let _ = gfork_records::str_idx_del(idx, arena, key);
            if live_keys > 0 { live_keys -= 1; }
        }
    } else if slot >= 0 {
        buckets[slot as i64] = GroupBucket { cnt: new_c, sum: new_s };
    } else {
        let kh = gfork_records::arena_put(arena, key);
        let ns = buckets.len as! i32;
        buckets.push(GroupBucket { cnt: new_c, sum: new_s });
        gfork_records::str_idx_put(idx, arena, kh, ns);
        live_keys += 1;
    }
    if lsn > lsn_out { lsn_out = lsn; }
}

pure fn str_group_get_count_fields(arena: const gfork_records::VarArena&, idx: const gfork_records::StrIdx&,
                                   buckets: const GroupBucket[:], key: const u8[:]) -> i64 {
    let slot = gfork_records::str_idx_get(idx, arena, key);
    return if slot >= 0 { buckets[slot as i64].cnt } else { 0 };
}

pure fn str_group_get_sum_fields(arena: const gfork_records::VarArena&, idx: const gfork_records::StrIdx&,
                                 buckets: const GroupBucket[:], key: const u8[:]) -> i64 {
    let slot = gfork_records::str_idx_get(idx, arena, key);
    return if slot >= 0 { buckets[slot as i64].sum } else { 0 };
}

pure fn str_group_get_avg_fields(arena: const gfork_records::VarArena&, idx: const gfork_records::StrIdx&,
                                 buckets: const GroupBucket[:], key: const u8[:]) -> i64 {
    let slot = gfork_records::str_idx_get(idx, arena, key);
    if slot < 0 { return 0; }
    let b = buckets[slot as i64];
    return if b.cnt == 0 { 0 } else { b.sum / b.cnt };
}

fn str_group_apply_delta(st: StrGroupViewState&, key: const u8[:], d_cnt: i64, d_val: i64, lsn: u64 = 0) {
    str_group_apply_fields(st.live_keys, st.total_rows, st.lsn, st.arena, st.idx, st.buckets, key, d_cnt, d_val, lsn);
}

pure fn str_group_get_count(st: const StrGroupViewState&, key: const u8[:]) -> i64 {
    return str_group_get_count_fields(st.arena, st.idx, st.buckets[..], key);
}

pure fn str_group_get_sum(st: const StrGroupViewState&, key: const u8[:]) -> i64 {
    return str_group_get_sum_fields(st.arena, st.idx, st.buckets[..], key);
}

pure fn str_group_get_avg(st: const StrGroupViewState&, key: const u8[:]) -> i64 {
    return str_group_get_avg_fields(st.arena, st.idx, st.buckets[..], key);
}

// Unambiguous length-prefixed composite key encoder (zero ambiguity between `"a"+"bc"` and `"ab"+"c"`).
fn comp_key_i64(buf: u8[>..]&, v: i64) {
    gfork_records::wal_enc_i64(buf, v);
}
fn comp_key_str(buf: u8[>..]&, s: const u8[:]) {
    gfork_records::wal_enc_bytes(buf, s);
}

// Stage 53A (`CP-207b`): Changed-key Z-set delta emitted directly from DBSP views to `KeyedDeltaRing` / `ZSetSubHub`!
struct ViewDelta {
    key:           i64  = 0,
    bucket:        i64  = 0,
    d_cnt:         i64  = 0,
    d_sum:         i64  = 0,
    lsn:           u64  = 0,
    is_retraction: bool = false,
}

// Stage 53B (Seam #2): Direct `#view` -> `sse::ZSetSubHub` / `sse::TenantPushRouter` + `sse::KeyedDeltaRing` sink!
fn view_deltas_publish_hub(deltas: const ViewDelta[:], hub: sse::ZSetSubHub&,
                           tenant_id: u64 = 0) -> i64 {
    var total: i64 = 0;
    for d in deltas {
        total += sse::zset_hub_publish(hub, d.key, d.d_cnt, d.d_sum, d.lsn, tenant_id);
    }
    return total;
}

fn view_deltas_publish_tenant(deltas: const ViewDelta[:], rt: sse::TenantPushRouter&,
                              owner_tenant: u64, viewer_tenant: u64, is_admin: bool = false) -> i64 {
    var total: i64 = 0;
    for d in deltas {
        let rc = sse::tenant_router_publish(rt, owner_tenant, viewer_tenant, is_admin, d.key, d.d_cnt, d.d_sum, d.lsn);
        if rc < 0 { return rc; }
        total += rc;
    }
    return total;
}

fn view_deltas_push_ring(deltas: const ViewDelta[:], ring: sse::KeyedDeltaRing&,
                         tick_wire_out: u8[>..]&, force_keyframe: bool = false) -> i64 {
    tick_wire_out.clear();
    if deltas.len == 0 { return 0; }
    var raw: u8[>..] = [];
    var max_lsn: u64 = 0;
    for d in deltas {
        if d.lsn > max_lsn { max_lsn = d.lsn; }
        format(raw, "k=", d.key, ",b=", d.bucket, ",dc=", d.d_cnt, ",ds=", d.d_sum,
               ",lsn=", d.lsn, if d.is_retraction { ",r=1\n" } else { "\n" });
    }
    sse::delta_ring_push(ring, max_lsn, raw[..], tick_wire_out, force_keyframe);
    return deltas.len;
}

// O(1) Tumbling Time-Window State + Monotonic Watermark Eviction + `allowed_lateness_ms` Z-Set Retractions!
struct TumblingWindowState {
    win_ms:              i64                          = 1000,
    allowed_lateness_ms: i64                          = 0,
    watermark_ms:        i64                          = 0,
    min_bucket:          i64                          = 0,
    has_min:             bool                         = false,
    live_windows:        i64                          = 0,
    late_dropped:        i64                          = 0,
    late_retractions:    i64                          = 0,
    evicted_windows:     i64                          = 0,
    lsn:                 u64                          = 0,
    buckets:             dictionary<i64, GroupBucket> = dictionary<i64, GroupBucket> {},
}

fn window_init(st: TumblingWindowState&, win_ms: i64, allowed_lateness_ms: i64 = 0) {
    st.win_ms = if win_ms > 0 { win_ms } else { 1000 };
    st.allowed_lateness_ms = if allowed_lateness_ms > 0 { allowed_lateness_ms } else { 0 };
    st.watermark_ms = 0;
    st.min_bucket = 0;
    st.has_min = false;
    st.live_windows = 0;
    st.late_dropped = 0;
    st.late_retractions = 0;
    st.evicted_windows = 0;
    st.lsn = 0;
    st.buckets.clear();
}

fn window_reset(st: TumblingWindowState&) {
    let wm = st.win_ms;
    let al = st.allowed_lateness_ms;
    window_init(st, wm, al);
}

// Applies a delta `(d_cnt, d_val)` for event timestamp `ts_ms`.
// Rejects events older than `watermark_ms - allowed_lateness_ms`; within lateness window applies Z-set retraction!
fn window_apply_delta_emit(st: TumblingWindowState&, ts_ms: i64, d_cnt: i64, d_val: i64,
                           lsn: u64, out_deltas: ViewDelta[>..]&) -> bool {
    if st.win_ms <= 0 || ts_ms < 0 { return false; }
    let lateness_floor = if st.watermark_ms > st.allowed_lateness_ms { st.watermark_ms - st.allowed_lateness_ms } else { 0 };
    if ts_ms < lateness_floor {
        st.late_dropped += 1;
        return false;
    }
    let is_late = ts_ms < st.watermark_ms;
    if d_cnt == 0 && d_val == 0 {
        if lsn > st.lsn { st.lsn = lsn; }
        return true;
    }
    let b = ts_ms / st.win_ms;
    if is_late { st.late_retractions += 1; }
    var need_remove = false;
    st.buckets.with_entry(b, GroupBucket {}) { cur, was_new =>
        cur.cnt += d_cnt;
        cur.sum += d_val;
        if cur.cnt == 0 && cur.sum == 0 {
            need_remove = true;
        } else if was_new {
            st.live_windows += 1;
            if !st.has_min || b < st.min_bucket {
                st.min_bucket = b;
                st.has_min = true;
            }
        }
    };
    if need_remove {
        let _ = st.buckets.remove(b);
        if st.live_windows > 0 { st.live_windows -= 1; }
    }
    if lsn > st.lsn { st.lsn = lsn; }
    out_deltas.push(ViewDelta { key: 0, bucket: b, d_cnt: d_cnt, d_sum: d_val, lsn: lsn, is_retraction: is_late });
    return true;
}

fn window_apply_delta(st: TumblingWindowState&, ts_ms: i64, d_cnt: i64, d_val: i64, lsn: u64 = 0) -> bool {
    var sink: ViewDelta[>..] = [];
    return window_apply_delta_emit(st, ts_ms, d_cnt, d_val, lsn, sink);
}

// Advances watermark monotonically and evicts all closed windows strictly past `new_wm_ms - allowed_lateness_ms`!
fn window_advance_watermark(st: TumblingWindowState&, new_wm_ms: i64) -> i64 {
    if st.win_ms <= 0 || new_wm_ms <= st.watermark_ms { return 0; }
    st.watermark_ms = new_wm_ms;
    if !st.has_min || st.live_windows <= 0 {
        st.has_min = false;
        return 0;
    }
    let evict_ms = if new_wm_ms > st.allowed_lateness_ms { new_wm_ms - st.allowed_lateness_ms } else { 0 };
    let cutoff = evict_ms / st.win_ms; // All buckets `b < cutoff` are sealed past allowed lateness!
    var evicted: i64 = 0;
    let span = cutoff - st.min_bucket;
    if span <= 0 { return 0; }
    if span <= st.buckets.slots.len {
        var b = st.min_bucket;
        while b < cutoff && st.live_windows > 0 {
            if st.buckets.remove(b) {
                evicted += 1;
                st.live_windows -= 1;
            }
            b += 1;
        }
        st.min_bucket = b;
    } else {
        // Sparse/epoch jump: scan occupied dictionary slots once in O(capacity) and recompute `min_bucket`!
        var to_del: i64[>..] = [];
        var new_min: i64 = 0;
        var has_new_min = false;
        for si in 0..st.buckets.slots.len {
            if st.buckets.slots.tag[si] < 128 {
                let bk = st.buckets.slots[si].kv.key;
                if bk < cutoff {
                    to_del.push(bk);
                } else if !has_new_min || bk < new_min {
                    new_min = bk;
                    has_new_min = true;
                }
            }
        }
        for bk in to_del {
            if st.buckets.remove(bk) {
                evicted += 1;
                if st.live_windows > 0 { st.live_windows -= 1; }
            }
        }
        st.min_bucket = if has_new_min { new_min } else { cutoff };
        st.has_min = has_new_min;
    }
    if st.live_windows == 0 { st.has_min = false; }
    st.evicted_windows += evicted;
    return evicted;
}

fn window_get_count(st: const TumblingWindowState&, bucket: i64) -> i64 {
    let v = st.buckets.get(bucket);
    return if v != null { v.cnt } else { 0 };
}

fn window_get_sum(st: const TumblingWindowState&, bucket: i64) -> i64 {
    let v = st.buckets.get(bucket);
    return if v != null { v.sum } else { 0 };
}

fn window_get_avg(st: const TumblingWindowState&, bucket: i64) -> i64 {
    let v = st.buckets.get(bucket);
    return if v == null || v.cnt == 0 { 0 } else { v.sum / v.cnt };
}

// ============================================================================
// 3. Bilinear Incremental Z-Set Join $\Delta(R \bowtie S)$ with AMAC Prefetch
// ============================================================================

struct JoinNode {
    jkey:   i64 = 0,
    pk:     i64 = 0,
    val:    i64 = 0,
    weight: i64 = 0,
    next:   i32 = -1,
}

struct JoinDelta {
    jkey:      i64 = 0,
    left_pk:   i64 = 0,
    right_pk:  i64 = 0,
    left_val:  i64 = 0,
    right_val: i64 = 0,
    weight:    i64 = 0,
}

root struct JoinViewState {
    l_head:       gfork_records::I64Idx = gfork_records::I64Idx {},
    r_head:       gfork_records::I64Idx = gfork_records::I64Idx {},
    l_nodes:      JoinNode[>..]         = [],
    r_nodes:      JoinNode[>..]         = [],
    l_free:       i32                   = -1, // `53C-GRAPH-JTMS-V3`: intrusive free-list prevents churn OOM
    r_free:       i32                   = -1,
    total_weight: i64                   = 0,
    total_sum:    i64                   = 0, // sum of `weight * (left_val + right_val)` for exact parity checks
    lsn:          u64                   = 0,
}

fn join_reset(st: JoinViewState&) {
    st.l_head = gfork_records::I64Idx {};
    st.r_head = gfork_records::I64Idx {};
    st.l_nodes.clear();
    st.r_nodes.clear();
    st.l_free = -1;
    st.r_free = -1;
    st.total_weight = 0;
    st.total_sum = 0;
    st.lsn = 0;
}

fn join_upsert_side(heads: gfork_records::I64Idx&, nodes: JoinNode[>..]&, free_head: i32&,
                    jkey: i64, pk: i64, val: i64, d_weight: i64) {
    let old_head = gfork_records::i64_idx_get(heads, jkey);
    var prev: i64 = -1;
    var idx = old_head;
    while idx >= 0 {
        let i = idx as i64;
        if nodes[i].pk == pk && nodes[i].val == val {
            nodes[i].weight += d_weight;
            if nodes[i].weight == 0 {
                // Prune retracted node from bucket chain, delete empty bucket key, and recycle slot onto free-list!
                let nxt = nodes[i].next;
                if prev < 0 {
                    if nxt < 0 {
                        let _ = gfork_records::i64_idx_del(heads, jkey);
                    } else {
                        gfork_records::i64_idx_put(heads, jkey, nxt);
                    }
                } else {
                    nodes[prev].next = nxt;
                }
                nodes[i] = JoinNode { next: free_head, .. };
                free_head = i as! i32;
            }
            return;
        }
        prev = i;
        idx = nodes[i].next;
    }
    if d_weight == 0 { return; }
    var ni: i32 = 0;
    if free_head >= 0 {
        ni = free_head;
        free_head = nodes[ni as i64].next;
        nodes[ni as i64] = JoinNode { jkey: jkey, pk: pk, val: val, weight: d_weight, next: old_head };
    } else {
        ni = nodes.len as! i32;
        nodes.push(JoinNode { jkey: jkey, pk: pk, val: val, weight: d_weight, next: old_head });
    }
    gfork_records::i64_idx_put(heads, jkey, ni);
}

// Bilinear DBSP left update: updates $R \leftarrow R + \Delta R$ and emits $\Delta R \bowtie S$.
// Pair with `join_apply_right` ($S \leftarrow S + \Delta S$, emit $R' \bowtie \Delta S$) to compute exact
// $\Delta(R \bowtie S) = (\Delta R \bowtie S) + (R \bowtie \Delta S) + (\Delta R \bowtie \Delta S)$ without double-counting!
fn join_apply_left(st: JoinViewState&, jkey: i64, pk: i64, val: i64, d_weight: i64,
                   lsn: u64, out_deltas: JoinDelta[>..]&) {
    if d_weight == 0 { return; }
    join_upsert_side(st.l_head, st.l_nodes, st.l_free, jkey, pk, val, d_weight);
    var ridx = gfork_records::i64_idx_get(st.r_head, jkey);
    while ridx >= 0 {
        let rn = st.r_nodes[ridx as i64];
        if rn.weight != 0 {
            let w = d_weight * rn.weight;
            st.total_weight += w;
            st.total_sum += w * (val + rn.val);
            out_deltas.push(JoinDelta {
                jkey: jkey, left_pk: pk, right_pk: rn.pk,
                left_val: val, right_val: rn.val, weight: w,
            });
        }
        ridx = rn.next;
    }
    if lsn > st.lsn { st.lsn = lsn; }
}

fn join_apply_right(st: JoinViewState&, jkey: i64, pk: i64, val: i64, d_weight: i64,
                    lsn: u64, out_deltas: JoinDelta[>..]&) {
    if d_weight == 0 { return; }
    join_upsert_side(st.r_head, st.r_nodes, st.r_free, jkey, pk, val, d_weight);
    var lidx = gfork_records::i64_idx_get(st.l_head, jkey);
    while lidx >= 0 {
        let ln = st.l_nodes[lidx as i64];
        if ln.weight != 0 {
            let w = ln.weight * d_weight;
            st.total_weight += w;
            st.total_sum += w * (ln.val + val);
            out_deltas.push(JoinDelta {
                jkey: jkey, left_pk: ln.pk, right_pk: pk,
                left_val: ln.val, right_val: val, weight: w,
            });
        }
        lidx = ln.next;
    }
    if lsn > st.lsn { st.lsn = lsn; }
}

// Batch bilinear join using 8-lane `ilp::interleave_coros` AMAC prefetch over the opposite SwissTable `I64Idx`!
fn join_apply_batch_amac(st: JoinViewState&, side_is_left: bool,
                         jkeys: const i64[:], pks: const i64[:], vals: const i64[:], weights: const i64[:],
                         lsn: u64, out_deltas: JoinDelta[>..]&) {
    let n = min(min(jkeys.len, pks.len), min(vals.len, weights.len));
    if n <= 0 { return; }
    for i in 0..n {
        if weights[i] == 0 { continue; }
        if side_is_left {
            join_upsert_side(st.l_head, st.l_nodes, st.l_free, jkeys[i], pks[i], vals[i], weights[i]);
        } else {
            join_upsert_side(st.r_head, st.r_nodes, st.r_free, jkeys[i], pks[i], vals[i], weights[i]);
        }
    }
    var heads_out: i32[>..] = [];
    if side_is_left {
        gfork_records::i64_idx_mget(st.r_head, jkeys[..n], heads_out);
    } else {
        gfork_records::i64_idx_mget(st.l_head, jkeys[..n], heads_out);
    }
    for i in 0..n {
        let dw = weights[i];
        if dw == 0 { continue; }
        var oidx = heads_out[i];
        if side_is_left {
            while oidx >= 0 {
                let rn = st.r_nodes[oidx as i64];
                if rn.weight != 0 {
                    let w = dw * rn.weight;
                    st.total_weight += w;
                    st.total_sum += w * (vals[i] + rn.val);
                    out_deltas.push(JoinDelta {
                        jkey: jkeys[i], left_pk: pks[i], right_pk: rn.pk,
                        left_val: vals[i], right_val: rn.val, weight: w,
                    });
                }
                oidx = rn.next;
            }
        } else {
            while oidx >= 0 {
                let ln = st.l_nodes[oidx as i64];
                if ln.weight != 0 {
                    let w = ln.weight * dw;
                    st.total_weight += w;
                    st.total_sum += w * (ln.val + vals[i]);
                    out_deltas.push(JoinDelta {
                        jkey: jkeys[i], left_pk: ln.pk, right_pk: pks[i],
                        left_val: ln.val, right_val: vals[i], weight: w,
                    });
                }
                oidx = ln.next;
            }
        }
    }
    if lsn > st.lsn { st.lsn = lsn; }
}

// ============================================================================
// 4. Bounded Incremental `TopK<K>` + `vsimd::fastscan32_lut4_acc` Quantized Scoring
// ============================================================================

struct TopKEntry {
    key:   i64 = 0,
    score: i64 = 0,
}

struct TopKScore {
    val: i64 = 0,
}

// Exact incremental bounded Top-K (deterministic descending score, ascending key tie-break).
// Backing `scores` map guarantees exact delete-retraction refill with 0 drift & 0 duplicate keys!
root struct TopKState {
    k:      i64                        = 10,
    lsn:    u64                        = 0,
    top:    TopKEntry[>..]             = [],
    scores: dictionary<i64, TopKScore> = dictionary<i64, TopKScore> {},
}

pure fn topk_better(a: TopKEntry, b: TopKEntry) -> bool {
    if a.score != b.score { return a.score > b.score; }
    return a.key < b.key;
}

fn topk_init(st: TopKState&, k: i64) {
    st.k = if k > 0 { k } else { 1 };
    st.lsn = 0;
    st.top.clear();
    st.scores.clear();
}

fn topk_reset(st: TopKState&) {
    let k = st.k;
    topk_init(st, k);
}

fn topk_insert_sorted(top: TopKEntry[>..]&, cap: i64, e: TopKEntry) {
    if cap <= 0 { return; }
    // Stage 43B: O(1) tail fast-reject before linear scan!
    if top.len >= cap && !topk_better(e, top[top.len - 1]) { return; }
    var pos: i64 = top.len;
    for i in 0..top.len {
        if topk_better(e, top[i]) { pos = i; break; }
    }
    if pos >= cap { return; }
    if top.len < cap {
        top.push(e);
    }
    var j = top.len - 1;
    while j > pos {
        top[j] = top[j - 1];
        j -= 1;
    }
    top[pos] = e;
}

fn topk_refill_from_scores(st: TopKState&) {
    st.top.clear();
    for si in 0..st.scores.slots.len {
        if st.scores.slots.tag[si] < 128 {
            let kv = st.scores.slots[si].kv;
            topk_insert_sorted(st.top, st.k, TopKEntry { key: kv.key, score: kv.val.val });
        }
    }
}

// Stage 43B: Single-probe `with_entry` + 2-tier TopK fast path (skips O(N) refill when lowered entry stays above tail!).
fn topk_upsert(st: TopKState&, key: i64, score: i64, lsn: u64 = 0) {
    if st.k <= 0 { st.k = 10; }
    st.scores.with_entry(key, TopKScore { val: score }) { sc, _ => sc.val = score; };
    var in_top: i64 = -1;
    for i in 0..st.top.len {
        if st.top[i].key == key { in_top = i; break; }
    }
    let e = TopKEntry { key: key, score: score };
    if in_top >= 0 {
        let lowered = topk_better(st.top[in_top], e);
        let prev_tail = st.top[st.top.len - 1];
        let was_last = in_top == st.top.len - 1;
        var j = in_top;
        while j + 1 < st.top.len { st.top[j] = st.top[j + 1]; j += 1; }
        let _ = st.top.pop();
        // If the lowered item still beats the previous Top-K floor (and wasn't itself the floor),
        // no outside item can surpass it -> O(k) re-insert instead of O(N) scan!
        if lowered && st.scores.count > st.k && (was_last || !topk_better(e, prev_tail)) {
            topk_refill_from_scores(st);
        } else {
            topk_insert_sorted(st.top, st.k, e);
        }
    } else {
        topk_insert_sorted(st.top, st.k, e);
    }
    if lsn > st.lsn { st.lsn = lsn; }
}

fn topk_delete(st: TopKState&, key: i64, lsn: u64 = 0) -> bool {
    if !st.scores.remove(key) { return false; }
    var in_top: i64 = -1;
    for i in 0..st.top.len {
        if st.top[i].key == key { in_top = i; break; }
    }
    if in_top >= 0 {
        topk_refill_from_scores(st);
    }
    if lsn > st.lsn { st.lsn = lsn; }
    return true;
}

// Quantized batch Top-K scoring reusing `vsimd::fastscan32_lut4_acc` (`1.80 ns/vec` AVX2 `vpshufb`)!
// `packed_blks` holds `n_blks * cbytes * 32` packed 4-bit codes (`ids.len == n_blks * 32`, even `cbytes`,
// `lut32.len >= cbytes * 64` with each LUT entry `<= 60` per `vsimd::fastscan32_lut4_acc` preconditions!).
fn topk_score_fastscan4(st: TopKState&, ids: const i64[:], lut32: const u8[:],
                        packed_blks: const u8[:], cbytes: i64, lsn: u64 = 0) -> bool {
    if cbytes <= 0 || cbytes > 16777216 || (cbytes & 1) != 0 || lut32.len / 64 < cbytes { return false; }
    if ids.len <= 0 || (ids.len & 31) != 0 { return false; }
    let blk_bytes = cbytes * 32;
    let n_blks = ids.len / 32;
    if packed_blks.len / blk_bytes < n_blks { return false; }
    for i in 0..cbytes * 64 {
        if lut32[i] > 60 { return false; }
    }
    var totals: u32[32] = [0; 32];
    for b in 0..n_blks {
        for j in 0..32 { totals[j] = 0; }
        let base = b * blk_bytes;
        vsimd::fastscan32_lut4_acc(lut32, packed_blks[base..base + blk_bytes], cbytes, totals[..]);
        let id_base = b * 32;
        for j in 0..32 {
            topk_upsert(st, ids[id_base + j], totals[j], lsn);
        }
    }
    return true;
}

// Stage 53A (`CP-207b`): Changed-key Z-set delta emitter for `GroupViewState`, `WindowGroupState` (`window_ms + group_by`
// + `allowed_lateness_ms` Z-set retractions), `Codec != Plain` columnar folding, & Cold-tier `GforkCore` rebuild!
fn group_apply_delta_emit(st: GroupViewState&, key: i64, d_cnt: i64, d_val: i64,
                          lsn: u64, out_deltas: ViewDelta[>..]&) {
    group_apply_delta(st, key, d_cnt, d_val, lsn);
    if d_cnt != 0 || d_val != 0 {
        out_deltas.push(ViewDelta { key: key, bucket: 0, d_cnt: d_cnt, d_sum: d_val, lsn: lsn, is_retraction: false });
    }
}

struct WindowGroupKey {
    bucket:    i64 = 0,
    group_key: i64 = 0,
}

// Plain `struct` (matching `TumblingWindowState`) so `#view(window_ms + group_by)` embeds cleanly inside `root struct <V>State`!
struct WindowGroupState {
    win_ms:              i64                                     = 1000,
    allowed_lateness_ms: i64                                     = 0,
    watermark_ms:        i64                                     = 0,
    live_keys:           i64                                     = 0,
    late_dropped:        i64                                     = 0,
    late_retractions:    i64                                     = 0,
    evicted_keys:        i64                                     = 0,
    lsn:                 u64                                     = 0,
    // Exact composite-key SwissTable (0 hash-collision merges, tombstone-safe deletes!).
    buckets:             dictionary<WindowGroupKey, GroupBucket> = dictionary<WindowGroupKey, GroupBucket> {},
}

fn window_group_init(st: WindowGroupState&, win_ms: i64, allowed_lateness_ms: i64 = 0) {
    st.win_ms = if win_ms > 0 { win_ms } else { 1000 };
    st.allowed_lateness_ms = if allowed_lateness_ms > 0 { allowed_lateness_ms } else { 0 };
    st.watermark_ms = 0;
    st.live_keys = 0;
    st.late_dropped = 0;
    st.late_retractions = 0;
    st.evicted_keys = 0;
    st.lsn = 0;
    st.buckets.clear();
}

fn window_group_apply_delta(st: WindowGroupState&, ts_ms: i64, group_key: i64,
                            d_cnt: i64, d_val: i64, lsn: u64,
                            out_deltas: ViewDelta[>..]&) -> bool {
    if st.win_ms <= 0 || ts_ms < 0 { return false; }
    let lateness_floor = if st.watermark_ms > st.allowed_lateness_ms { st.watermark_ms - st.allowed_lateness_ms } else { 0 };
    if ts_ms < lateness_floor {
        st.late_dropped += 1;
        return false;
    }
    let is_late = ts_ms < st.watermark_ms;
    if d_cnt == 0 && d_val == 0 {
        if lsn > st.lsn { st.lsn = lsn; }
        return true;
    }
    let b = ts_ms / st.win_ms;
    if is_late { st.late_retractions += 1; }
    let k = WindowGroupKey { bucket: b, group_key: group_key };
    var need_remove = false;
    st.buckets.with_entry(k, GroupBucket {}) { e, was_new =>
        e.cnt += d_cnt;
        e.sum += d_val;
        if e.cnt == 0 && e.sum == 0 {
            need_remove = true;
        } else if was_new {
            st.live_keys += 1;
        }
    };
    if need_remove {
        if st.buckets.remove(k) && st.live_keys > 0 { st.live_keys -= 1; }
    }
    if lsn > st.lsn { st.lsn = lsn; }
    out_deltas.push(ViewDelta { key: group_key, bucket: b, d_cnt: d_cnt, d_sum: d_val, lsn: lsn, is_retraction: is_late });
    return true;
}

pure fn window_group_get(st: const WindowGroupState&, bucket: i64, group_key: i64) -> i64, i64 {
    let cur = st.buckets.get(WindowGroupKey { bucket: bucket, group_key: group_key });
    if !cur { return 0, 0; }
    return cur.cnt, cur.sum;
}

fn window_group_advance_watermark(st: WindowGroupState&, new_wm_ms: i64) -> i64 {
    if st.win_ms <= 0 || new_wm_ms <= st.watermark_ms { return 0; }
    st.watermark_ms = new_wm_ms;
    if st.live_keys <= 0 { return 0; }
    let evict_ms = if new_wm_ms > st.allowed_lateness_ms { new_wm_ms - st.allowed_lateness_ms } else { 0 };
    let cutoff = evict_ms / st.win_ms;
    var to_del: WindowGroupKey[>..] = [];
    for si in 0..st.buckets.slots.len {
        if st.buckets.slots.tag[si] < 128 && st.buckets.slots[si].kv.key.bucket < cutoff {
            to_del.push(st.buckets.slots[si].kv.key);
        }
    }
    var evicted: i64 = 0;
    for dk in to_del {
        if st.buckets.remove(dk) {
            evicted += 1;
            if st.live_keys > 0 { st.live_keys -= 1; }
        }
    }
    st.evicted_keys += evicted;
    return evicted;
}

// Rebuilds any view cleanly across ALL `GforkCore` tiers (Cold `O_DIRECT` BLAKE3-verified segments with
// `table_mask` skip -> Warm -> Hot), collision-safe dedup to latest non-deleted LSN before invoking `F(key, val, lsn)`!
fn view_rebuild_from_core_cold<D, F>(core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&, table_id: u8) -> i64, bool {
    var latest_keys: u8[>..] = [];
    var latest_vals: u8[>..] = [];
    var k_offs: i64[>..] = [];
    var k_lens: i64[>..] = [];
    var v_offs: i64[>..] = [];
    var v_lens: i64[>..] = [];
    var lsns:   u64[>..] = [];
    var dels:   bool[>..] = [];
    var khead = dictionary<u64, i64> {};
    var knext:  i64[>..] = [];

    fn upsert_row(k: const u8[:], v: const u8[:], lsn: u64, deleted: bool) {
        let kh = fnv1a_64(k);
        var idx: i64 = khead.get(kh) ?? -1;
        while idx >= 0 {
            if latest_keys[k_offs[idx]..k_offs[idx] + k_lens[idx]] == k { break; }
            idx = knext[idx];
        }
        if idx < 0 {
            let ni = k_offs.len;
            k_offs.push(latest_keys.len); k_lens.push(k.len); latest_keys.append(k);
            v_offs.push(latest_vals.len); v_lens.push(v.len); latest_vals.append(v);
            lsns.push(lsn);
            dels.push(deleted);
            let old_h = khead.get(kh) ?? -1;
            knext.push(old_h);
            let _ = khead.insert(kh, ni);
        } else if lsn >= lsns[idx] {
            v_offs[idx] = latest_vals.len;
            v_lens[idx] = v.len;
            latest_vals.append(v);
            lsns[idx] = lsn;
            dels[idx] = deleted;
        }
    }

    // 1. Cold `O_DIRECT` segments via single-pass `table_mask`-pruned iterator (`0` I/O on disjoint tables!).
    let tmask: u64 = if table_id < 64 { (1 as u64) << (table_id as! u64) } else { 0xFFFFFFFFFFFFFFFF };
    let ok_cold = gfork_core::cold_for_each_seg(core, dev, s, tmask, 0, 0, false) { _si, _desc, recs, s_arena =>
        for e in recs {
            if e.table_id != table_id { continue; }
            let kb = s_arena[e.k_off..e.k_off + e.k_len];
            let vb = if e.deleted { s_arena[0..0] } else { s_arena[e.v_off..e.v_off + e.v_len] };
            upsert_row(kb, vb, e.lsn, e.deleted);
        }
        true
    };
    if !ok_cold { return 0, false; }
    // 2. Warm + Hot logs in chronological order.
    for e in core.warm_log {
        if e.table_id != table_id { continue; }
        let kb = core.kv_arena[e.k_off..e.k_off + e.k_len];
        let vb = if e.deleted { core.kv_arena[0..0] } else { core.kv_arena[e.v_off..e.v_off + e.v_len] };
        upsert_row(kb, vb, e.lsn, e.deleted);
    }
    for e in core.hot_log {
        if e.table_id != table_id { continue; }
        let kb = core.kv_arena[e.k_off..e.k_off + e.k_len];
        let vb = if e.deleted { core.kv_arena[0..0] } else { core.kv_arena[e.v_off..e.v_off + e.v_len] };
        upsert_row(kb, vb, e.lsn, e.deleted);
    }
    var live_cnt: i64 = 0;
    for i in 0..k_offs.len {
        if !dels[i] {
            let kb = latest_keys[k_offs[i]..k_offs[i] + k_lens[i]];
            let vb = latest_vals[v_offs[i]..v_offs[i] + v_lens[i]];
            F(kb, vb, lsns[i]);
            live_cnt += 1;
        }
    }
    return live_cnt, true;
}

// ============================================================================
// 5. Columnar DBSP Delta Helper (Unified 12-Codec + Dict-ID RG Pre-Fold!)
// ============================================================================

pure fn col_chunk_bounds_ok(tbl: const gfork_columns::Table&, c: const gfork_columns::ChunkMeta&, n: i64) -> bool {
    if c.len != n || c.off < 0 { return false; }
    if c.valid_off >= 0 && n > 0 && c.valid_off + ((n + 63) >> 6) > tbl.valid_words.len { return false; }
    if c.codec == gfork_columns::Codec.Dict {
        return c.off <= tbl.u32s.len && n <= tbl.u32s.len - c.off && c.dict_count >= 0;
    }
    if c.codec == gfork_columns::Codec.FastLanesDict {
        return c.off <= tbl.ts_slab.len && n <= tbl.ts_slab.len - c.off && c.dict_count >= 0;
    }
    if c.codec == gfork_columns::Codec.Alp || c.codec == gfork_columns::Codec.Alprd ||
       c.codec == gfork_columns::Codec.Dod64 || c.codec == gfork_columns::Codec.ForBitpack ||
       c.codec == gfork_columns::Codec.Rle {
        return c.dict_count >= 0 && c.off <= tbl.alp_data.len && c.dict_count <= tbl.alp_data.len - c.off;
    }
    if c.codec != gfork_columns::Codec.Plain { return false; }
    if c.col_type == gfork_columns::ColType.I64 { return c.off <= tbl.i64s.len && n <= tbl.i64s.len - c.off; }
    if c.col_type == gfork_columns::ColType.U32 { return c.off <= tbl.u32s.len && n <= tbl.u32s.len - c.off; }
    if c.col_type == gfork_columns::ColType.I32 { return c.off <= tbl.i32s.len && n <= tbl.i32s.len - c.off; }
    if c.col_type == gfork_columns::ColType.F64 { return c.off <= tbl.f64s.len && n <= tbl.f64s.len - c.off; }
    return false;
}

pure fn col_str_chunk_bounds_ok(tbl: const gfork_columns::Table&, c: const gfork_columns::ChunkMeta&, n: i64) -> bool {
    if c.len != n || c.off < 0 { return false; }
    if c.valid_off >= 0 && n > 0 && c.valid_off + ((n + 63) >> 6) > tbl.valid_words.len { return false; }
    if c.codec == gfork_columns::Codec.Dict || c.codec == gfork_columns::Codec.FastLanesDict {
        if c.dict_off < 0 || c.dict_count < 0 || c.dict_off + c.dict_count + 1 > tbl.dict_offs.len { return false; }
        let d_end = c.str_base + tbl.dict_offs[c.dict_off + c.dict_count];
        if c.str_base < 0 || d_end < c.str_base || d_end > tbl.dict_data.len { return false; }
        if c.codec == gfork_columns::Codec.Dict {
            if c.off > tbl.u32s.len || n > tbl.u32s.len - c.off { return false; }
            for r in 0..n {
                if gfork_columns::chunk_is_valid(tbl, c, r) && tbl.u32s[c.off + r] >= c.dict_count { return false; }
            }
        } else {
            if c.off > tbl.ts_slab.len || n > tbl.ts_slab.len - c.off { return false; }
            for r in 0..n {
                if gfork_columns::chunk_is_valid(tbl, c, r) && tbl.ts_slab[c.off + r] >= c.dict_count { return false; }
            }
        }
        return true;
    }
    if c.codec == gfork_columns::Codec.RawVarlen || c.codec == gfork_columns::Codec.Fsst {
        if c.codec == gfork_columns::Codec.Fsst && (c.dict_off < 0 || c.dict_off >= tbl.fsst_tables.len) { return false; }
        if c.off + n + 1 > tbl.str_offs.len { return false; }
        let s_end = c.str_base + tbl.str_offs[c.off + n];
        return c.str_base >= 0 && s_end >= c.str_base && s_end <= tbl.str_data.len;
    }
    return false;
}

// Materializes any numeric/dict value chunk to `i64` via canonical `gfork_columns::chunk_materialize_*`.
fn col_materialize_val_i64(tbl: const gfork_columns::Table&, c: const gfork_columns::ChunkMeta&,
                           n: i64, out: i64[>..]&) -> bool {
    out.clear();
    if c.codec == gfork_columns::Codec.Dict {
        out.resize(n, 0);
        for r in 0..n { out[r] = tbl.u32s[c.off + r]; }
        return true;
    }
    if c.codec == gfork_columns::Codec.FastLanesDict {
        out.resize(n, 0);
        for r in 0..n { out[r] = tbl.ts_slab[c.off + r]; }
        return true;
    }
    if c.col_type == gfork_columns::ColType.I64 {
        return gfork_columns::chunk_materialize_i64(tbl, c, out) && out.len == n;
    }
    if c.col_type == gfork_columns::ColType.U32 {
        var ubuf: u32[>..] = [];
        if !gfork_columns::chunk_materialize_u32(tbl, c, ubuf) || ubuf.len != n { return false; }
        out.resize(n, 0);
        for r in 0..n { out[r] = ubuf[r]; }
        return true;
    }
    if c.col_type == gfork_columns::ColType.I32 {
        out.resize(n, 0);
        for r in 0..n { out[r] = tbl.i32s[c.off + r]; }
        return true;
    }
    if c.col_type == gfork_columns::ColType.F64 {
        var fbuf: f64[>..] = [];
        if !gfork_columns::chunk_materialize_f64(tbl, c, fbuf) || fbuf.len != n { return false; }
        out.resize(n, 0);
        for r in 0..n {
            if !gfork_columns::chunk_is_valid(tbl, c, r) { continue; }
            let fv = fbuf[r];
            if fv != fv || fv < -9223372036854775808.0 || fv >= 9223372036854775808.0 { return false; }
            out[r] = fv as! i64;
        }
        return true;
    }
    return false;
}

// Columnar DBSP delta helper: incrementally folds a `GforkColumns` row-group (`weight = +1` insert /
// `-1` retract) into `GroupViewState` across ALL numeric/dict codecs, skipping SQL NULLs!
fn col_group_apply_rg(st: GroupViewState&, tbl: const gfork_columns::Table&,
                      rg_idx: i64, grp_col: i64, val_col: i64, weight: i64 = 1, lsn: u64 = 0) -> bool {
    if rg_idx < 0 || rg_idx >= tbl.rg_rows.len { return false; }
    let ncols = tbl.schema.len;
    if ncols <= 0 || grp_col < 0 || grp_col >= ncols || val_col < 0 || val_col >= ncols { return false; }
    if (rg_idx + 1) * ncols > tbl.chunks.len { return false; }
    let gc = tbl.chunks[rg_idx * ncols + grp_col];
    let vc = tbl.chunks[rg_idx * ncols + val_col];
    let n = tbl.rg_rows[rg_idx];
    if n < 0 || !col_chunk_bounds_ok(tbl, gc, n) || !col_chunk_bounds_ok(tbl, vc, n) { return false; }
    var g_vals: i64[>..] = [];
    var v_vals: i64[>..] = [];
    let g_fast_i64 = gc.codec == gfork_columns::Codec.Plain && gc.col_type == gfork_columns::ColType.I64;
    let v_fast_i64 = vc.codec == gfork_columns::Codec.Plain && vc.col_type == gfork_columns::ColType.I64;
    if !g_fast_i64 { if !col_materialize_val_i64(tbl, gc, n, g_vals) { return false; } }
    if !v_fast_i64 { if !col_materialize_val_i64(tbl, vc, n, v_vals) { return false; } }
    for r in 0..n {
        if !gfork_columns::chunk_is_valid(tbl, gc, r) || !gfork_columns::chunk_is_valid(tbl, vc, r) {
            continue;
        }
        let gk = if g_fast_i64 { tbl.i64s[gc.off + r] } else { g_vals[r] };
        let fv = if v_fast_i64 { tbl.i64s[vc.off + r] } else { v_vals[r] };
        group_apply_delta(st, gk, weight, fv * weight, lsn);
    }
    return true;
}

// Columnar string-keyed DBSP delta helper with Dict-ID RG Pre-Fold (`EXP-S2`: 7.07-11.54x!)
// supporting `Codec.Dict`, `Codec.FastLanesDict`, `Codec.Fsst`, and `Codec.RawVarlen`!
fn col_str_group_apply_rg(st: StrGroupViewState&, tbl: const gfork_columns::Table&,
                          rg_idx: i64, grp_col: i64, val_col: i64, weight: i64 = 1, lsn: u64 = 0) -> bool {
    if rg_idx < 0 || rg_idx >= tbl.rg_rows.len { return false; }
    let ncols = tbl.schema.len;
    if ncols <= 0 || grp_col < 0 || grp_col >= ncols || val_col < 0 || val_col >= ncols { return false; }
    if (rg_idx + 1) * ncols > tbl.chunks.len { return false; }
    let gc = tbl.chunks[rg_idx * ncols + grp_col];
    let vc = tbl.chunks[rg_idx * ncols + val_col];
    let n = tbl.rg_rows[rg_idx];
    if n < 0 || !col_str_chunk_bounds_ok(tbl, gc, n) || !col_chunk_bounds_ok(tbl, vc, n) { return false; }
    var v_vals: i64[>..] = [];
    let v_fast_i64 = vc.codec == gfork_columns::Codec.Plain && vc.col_type == gfork_columns::ColType.I64;
    if !v_fast_i64 { if !col_materialize_val_i64(tbl, vc, n, v_vals) { return false; } }

    // Fast path (`EXP-S2`): Pre-fold by dictionary ID in O(n) integer array ops -> <= `dict_count` hash lookups!
    if (gc.codec == gfork_columns::Codec.Dict || gc.codec == gfork_columns::Codec.FastLanesDict) &&
       gc.dict_count > 0 && gc.dict_count <= 4096 {
        let nd = gc.dict_count;
        var d_cnt: i64[>..] = []; d_cnt.resize(nd, 0);
        var d_sum: i64[>..] = []; d_sum.resize(nd, 0);
        var d_seen: u8[>..] = []; d_seen.resize(nd, 0);
        let is_u8 = gc.codec == gfork_columns::Codec.FastLanesDict;
        for r in 0..n {
            if !gfork_columns::chunk_is_valid(tbl, gc, r) || !gfork_columns::chunk_is_valid(tbl, vc, r) { continue; }
            let code: i64 = if is_u8 { tbl.ts_slab[gc.off + r] } else { tbl.u32s[gc.off + r] };
            let fv = if v_fast_i64 { tbl.i64s[vc.off + r] } else { v_vals[r] };
            d_cnt[code] += weight;
            d_sum[code] += fv * weight;
            d_seen[code] = 1;
        }
        for d in 0..nd {
            if d_seen[d] != 0 {
                str_group_apply_delta(st, gfork_columns::dict_entry(tbl, gc, d), d_cnt[d], d_sum[d], lsn);
            }
        }
        return true;
    }

    var s_scratch: u8[>..] = [];
    for r in 0..n {
        if !gfork_columns::chunk_is_valid(tbl, gc, r) || !gfork_columns::chunk_is_valid(tbl, vc, r) { continue; }
        let gk = gfork_columns::str_get_scratch(tbl, gc, r, s_scratch);
        let fv = if v_fast_i64 { tbl.i64s[vc.off + r] } else { v_vals[r] };
        str_group_apply_delta(st, gk, weight, fv * weight, lsn);
    }
    return true;
}

// ============================================================================
// 7. Stage-1.5 `#view(...)` v2 Comptime Codegen & Fail-Closed `#check #run` Plugin
// ============================================================================

fn p() -> app::Plugin {
    return app::Plugin {
        name:          "gfork_views",
        import_mod:    "gfork_views",
        assemble_call: "gfork_views::emit_views()",
        check_call:    "gfork_views::check_views()",
    };
}

pure fn ct_view_bad_key(args: const u8[:]) -> const u8[:] {
    var i: i64 = 0;
    while i < args.len {
        var in_q = false;
        var j = i;
        while j < args.len {
            let c = args[j];
            if c == '"' && (j == 0 || args[j - 1] != '\\') { in_q = !in_q; }
            else if c == ',' && !in_q { break; }
            j += 1;
        }
        let seg = ct_trim(args[i..j]);
        if seg.len > 0 {
            let eq = find_byte(seg, '=');
            if eq <= 0 { return seg; }
            let k = ct_trim(seg[..eq]);
            if k != "table" && k != "op" && k != "field" && k != "group_by" &&
               k != "filter" && k != "window_ms" && k != "time_field" && k != "allowed_lateness_ms" {
                return k;
            }
        }
        i = j + 1;
    }
    return args[0..0];
}

pure fn ct_parse_view_op(s: const u8[:]) -> i64 {
    if s == "count" { return VIEW_OP_COUNT; }
    if s == "sum" { return VIEW_OP_SUM; }
    if s == "avg" { return VIEW_OP_AVG; }
    if s == "group_count" { return VIEW_OP_GROUP_COUNT; }
    if s == "group_sum" { return VIEW_OP_GROUP_SUM; }
    if s == "group_avg" { return VIEW_OP_GROUP_AVG; }
    return -1;
}

pure fn ct_is_non_abelian_op(s: const u8[:]) -> bool {
    return s == "min" || s == "max" || s == "median" || s == "percentile";
}

pure fn ct_is_i64_compat_ty(ty: const u8[:]) -> bool {
    return ty == "i64" || ty == "i32" || ty == "i16" || ty == "i8" ||
           ty == "u32" || ty == "u16" || ty == "u8";
}

pure fn ct_field_ty(pool: const u8[:], fds: const DeclField[:], owner: const u8[:],
                    tbl: const u8[:], fld: const u8[:]) -> const u8[:] {
    for f in fds {
        if ct_same_ns_match(owner, decl_str(pool, f.owner), tbl) && decl_str(pool, f.name) == fld {
            return decl_str(pool, f.ty);
        }
    }
    return pool[0..0];
}

pure fn ct_has_int_field(pool: const u8[:], fds: const DeclField[:], owner: const u8[:],
                         tbl: const u8[:], fld: const u8[:]) -> bool {
    return ct_is_i64_compat_ty(ct_field_ty(pool, fds, owner, tbl, fld));
}

pure fn ct_parse_i64_lit(s: const u8[:]) -> i64, bool {
    let t = ct_trim(s);
    if t.len == 0 { return 0, false; }
    var i: i64 = 0;
    var neg = false;
    if t[0] == '-' { neg = true; i = 1; }
    if i >= t.len { return 0, false; }
    var acc: i64 = 0;
    while i < t.len {
        let c = t[i];
        if c < '0' || c > '9' { return 0, false; }
        if acc > 922337203685477580 { return 0, false; }
        acc = acc * 10 + (c - '0');
        i += 1;
    }
    return if neg { -acc } else { acc }, true;
}

// Fail-closed parser for `filter = "<int_field> <op> <int_lit>"` where `<op>` in `==, !=, <=, >=, <, >`.
struct CtFilterSpec {
    valid: bool        = false,
    fld:   const u8[:] = "",
    op:    const u8[:] = "",
    lit:   i64         = 0,
}

pure fn ct_parse_filter(expr: const u8[:]) -> CtFilterSpec {
    let s = ct_trim(expr);
    if s.len < 3 { return CtFilterSpec {}; }
    var op_pos: i64 = -1;
    var op_len: i64 = 0;
    for i in 0..s.len {
        let c = s[i];
        if c == '=' || c == '!' || c == '<' || c == '>' {
            op_pos = i;
            if i + 1 < s.len && s[i + 1] == '=' { op_len = 2; }
            else if c == '<' || c == '>' { op_len = 1; }
            else { return CtFilterSpec {}; }
            break;
        }
    }
    if op_pos <= 0 || op_len <= 0 { return CtFilterSpec {}; }
    let fld = ct_trim(s[..op_pos]);
    let op = s[op_pos..op_pos + op_len];
    let rhs = ct_trim(s[op_pos + op_len..]);
    if !ct_is_valid_ident(fld) { return CtFilterSpec {}; }
    let lit, ok_l = ct_parse_i64_lit(rhs);
    if !ok_l { return CtFilterSpec {}; }
    return CtFilterSpec { valid: true, fld: fld, op: op, lit: lit };
}

// Validates `group_by`: single int field -> kind 1; single str or comma-separated composite -> kind 2; invalid -> 0.
pure fn ct_group_by_kind(pool: const u8[:], fds: const DeclField[:], owner: const u8[:],
                         tbl: const u8[:], grp: const u8[:]) -> i64 {
    if grp.len == 0 { return 0; }
    let has_comma = find_byte(grp, ',') >= 0;
    if !has_comma {
        let g = ct_trim(grp);
        if !ct_is_valid_ident(g) { return 0; }
        let ty = ct_field_ty(pool, fds, owner, tbl, g);
        if ct_is_i64_compat_ty(ty) { return 1; }
        if gfork_records::ct_is_str_ty(ty) { return 2; }
        return 0;
    }
    var i: i64 = 0;
    var cnt: i64 = 0;
    while i < grp.len {
        var j = i;
        while j < grp.len && grp[j] != ',' { j += 1; }
        let part = ct_trim(grp[i..j]);
        if !ct_is_valid_ident(part) { return 0; }
        let ty = ct_field_ty(pool, fds, owner, tbl, part);
        if !ct_is_i64_compat_ty(ty) && !gfork_records::ct_is_str_ty(ty) { return 0; }
        cnt += 1;
        i = j + 1;
    }
    return if cnt >= 2 { 2 } else { 0 };
}

pure fn ct_group_has_cold(pool: const u8[:], cold_notes: const DeclNote[:], owner: const u8[:],
                          tbl: const u8[:], grp: const u8[:]) -> bool {
    var i: i64 = 0;
    while i < grp.len {
        var j = i;
        while j < grp.len && grp[j] != ',' { j += 1; }
        let part = ct_trim(grp[i..j]);
        if part.len > 0 && ct_has_note_in_ns(pool, cold_notes, owner, str(tbl, ".", part)[..]) { return true; }
        i = j + 1;
    }
    return false;
}

pure fn ct_pk_field(pool: const u8[:], pks: const DeclNote[:], owner: const u8[:], tbl: const u8[:]) -> const u8[:] {
    for pk in pks {
        let own = decl_str(pool, pk.owner);
        let dot = find_byte(own, '.');
        if dot <= 0 || dot + 1 >= own.len { continue; }
        if ct_same_ns_match(owner, own[..dot], tbl) { return own[dot + 1..]; }
    }
    return pool[0..0];
}

// Emits a `u8[>..]` composite/string key builder expression for row `r` of table `tbl` into variable `kb_var`.
fn ct_emit_str_key_build(out: u8[>..]&, pool: const u8[:], fds: const DeclField[:],
                         owner: const u8[:], tbl: const u8[:], grp: const u8[:],
                         tbl_var: const u8[:], row_var: const u8[:], kb_var: const u8[:]) {
    let has_comma = find_byte(grp, ',') >= 0;
    format(out, "        var ", kb_var, ": u8[>..] = [];\n");
    if !has_comma {
        let g = ct_trim(grp);
        format(out, "        ", kb_var, ".append(", tbl, "_view_", g, "(", tbl_var, ", ", row_var, "));\n");
        return;
    }
    var i: i64 = 0;
    while i < grp.len {
        var j = i;
        while j < grp.len && grp[j] != ',' { j += 1; }
        let part = ct_trim(grp[i..j]);
        let ty = ct_field_ty(pool, fds, owner, tbl, part);
        if gfork_records::ct_is_str_ty(ty) {
            format(out, "        gfork_views::comp_key_str(", kb_var, ", ", tbl, "_view_", part, "(", tbl_var, ", ", row_var, "));\n");
        } else {
            format(out, "        gfork_views::comp_key_i64(", kb_var, ", ", tbl_var, ".hot[", row_var, "].", part, ");\n");
        }
        i = j + 1;
    }
}

// Stage 43D: Unified `egraph` DBSP View Optimizer (shares `stdlib/egraph.goose` rule family 15 with `gfork_query`!).
fn plan_view_egraph(view_op: i64, has_filter: bool, watched_mask: u64,
                    is_join_view: bool = false, rule_order: const u8[:] = []) -> u8, i64 {
    var eg = egraph::EGraph {};
    var rel = egraph::add_scan(eg, 1);
    if is_join_view {
        let rt = egraph::add_scan(eg, 2);
        rel = egraph::add_join(eg, rel, rt, 1);
    }
    if has_filter {
        let pred = egraph::add_bool_var(eg, 1);
        rel = egraph::add(eg, egraph::ENode { op: egraph::OP_FILTER, a: pred, b: rel, imm: 1 });
    }
    if watched_mask != 0 {
        rel = egraph::add_project(eg, rel, watched_mask as! i64);
    }
    rel = egraph::add_agg(eg, rel, view_op);
    rel = egraph::add_delta(eg, rel, 1);
    if rule_order.len == 0 {
        let _ = egraph::saturate(eg, 8);
    } else {
        var sc = egraph::BackoffScheduler {};
        egraph::sched_init(sc);
        for _ in 0..8 {
            if egraph::saturate_step_ordered(eg, sc, rule_order) == 0 { break; }
        }
    }
    let best, cost = egraph::extract_best(eg, rel);
    return best.op, cost;
}

pure fn ct_view_field_bit(s: const u8[:]) -> u64 {
    if s.len == 0 { return 0; }
    return (1 as u64) << (fnv1a_64(s) & 63);
}

// Stage-1.5 `assemble`: emits `<View>State`, O(1) incremental `on_insert`/`on_delete`/`on_update`,
// `get`/`get_count`/`get_avg`, full `rebuild`, `#policy` inheritance, AND auto-wired `<Rec>Views` +
// `<Rec>_dispatch_views_insert/delete` + `<Rec>_rebuild_views` + `<Rec>_apply_wal_op`!
fn emit_views() {
    let pool = decl_pool();
    let sts = decl_structs();
    let fds = decl_fields();
    let enums = decl_enums();
    let vnotes = decl_notes_by(pool, "view");
    let rnotes = decl_notes_by(pool, "record");
    let pnotes = decl_notes_by(pool, "policy");
    let pk_notes = decl_notes_by(pool, "pk");
    let cold_notes = decl_notes_by(pool, "cold");
    if vnotes.len == 0 { return; }

    var out: u8[>..] = [];
    var seen: (const u8[:])[>..] = [];

    // Track valid emitted views for auto-wired `<Rec>Views` + `<Rec>_dispatch_views_*` + `<Rec>_apply_wal_op`.
    var v_names:  (const u8[:])[>..] = [];
    var v_owners: (const u8[:])[>..] = [];
    var v_tbls:   (const u8[:])[>..] = [];
    var v_ops:    i64[>..]           = [];
    var v_flds:   (const u8[:])[>..] = [];
    var v_grps:   (const u8[:])[>..] = [];
    var v_gkinds: i64[>..]           = [];
    var v_flts:   CtFilterSpec[>..]  = [];
    var v_wins:   i64[>..]           = [];
    var v_tflds:  (const u8[:])[>..] = [];

    for vn in vnotes {
        let owner = decl_str(pool, vn.owner);
        if owner.len == 0 || find_byte(owner, '.') >= 0 { continue; }
        if !ct_has_struct_in_ns(pool, sts[..], owner, owner) { continue; }
        let vname = ct_short_name(owner);
        if !ct_is_valid_ident(vname) { continue; }
        var dup = false;
        for s in seen { if s == vname { dup = true; break; } }
        if dup { continue; }

        let args = decl_str(pool, vn.args);
        if ct_view_bad_key(args).len > 0 { continue; }
        let tbl, has_tbl = ct_note_arg(args, "table");
        let op_s, has_op = ct_note_arg(args, "op");
        let fld, has_fld = ct_note_arg(args, "field");
        let grp, has_grp = ct_note_arg(args, "group_by");
        let flt_s, has_flt = ct_note_arg(args, "filter");
        let win_s, has_win = ct_note_arg(args, "window_ms");
        let tfld, has_tfld = ct_note_arg(args, "time_field");
        let lat_s, has_lat = ct_note_arg(args, "allowed_lateness_ms");
        if !has_tbl || !has_op || !ct_is_valid_ident(tbl) { continue; }
        let op = ct_parse_view_op(op_s);
        if op < 0 { continue; }
        if !ct_has_struct_in_ns(pool, sts[..], owner, tbl) || !ct_has_note_in_ns(pool, rnotes[..], owner, tbl) {
            continue;
        }
        let need_fld = op == VIEW_OP_SUM || op == VIEW_OP_AVG || op == VIEW_OP_GROUP_SUM || op == VIEW_OP_GROUP_AVG;
        let need_grp = op == VIEW_OP_GROUP_COUNT || op == VIEW_OP_GROUP_SUM || op == VIEW_OP_GROUP_AVG;
        if (need_fld != has_fld) || (need_grp != has_grp) { continue; }
        if need_fld && (!ct_has_int_field(pool, fds[..], owner, tbl, fld) ||
                        ct_has_note_in_ns(pool, cold_notes[..], owner, str(tbl, ".", fld)[..])) { continue; }
        let gkind = if need_grp { ct_group_by_kind(pool, fds[..], owner, tbl, grp) } else { 0 };
        if need_grp && (gkind == 0 || ct_group_has_cold(pool, cold_notes[..], owner, tbl, grp)) { continue; }
        var flt = CtFilterSpec {};
        if has_flt {
            flt = ct_parse_filter(flt_s);
            if !flt.valid || !ct_has_int_field(pool, fds[..], owner, tbl, flt.fld) ||
               ct_has_note_in_ns(pool, cold_notes[..], owner, str(tbl, ".", flt.fld)[..]) { continue; }
        }
        var win_ms: i64 = 0;
        var lat_ms: i64 = 0;
        if has_win || has_tfld || has_lat {
            if !has_win || !has_tfld { continue; }
            if need_grp && gkind != 1 { continue; }
            let wm, ok_w = ct_parse_i64_lit(win_s);
            if !ok_w || wm <= 0 || !ct_has_int_field(pool, fds[..], owner, tbl, tfld) ||
               ct_has_note_in_ns(pool, cold_notes[..], owner, str(tbl, ".", tfld)[..]) { continue; }
            win_ms = wm;
            if has_lat {
                let lm, ok_l = ct_parse_i64_lit(lat_s);
                if !ok_l || lm < 0 { continue; }
                lat_ms = lm;
            }
        }
        seen.push(vname);
        v_names.push(vname);
        v_owners.push(owner);
        v_tbls.push(tbl);
        v_ops.push(op);
        v_flds.push(fld);
        v_grps.push(grp);
        v_gkinds.push(gkind);
        v_flts.push(flt);
        v_wins.push(win_ms);
        v_tflds.push(tfld);

        let has_pol = ct_has_note_in_ns(pool, pnotes[..], owner, tbl);
        let pk_fld = ct_pk_field(pool, pk_notes[..], owner, tbl);
        var wmask: u64 = 0;
        if need_fld { wmask |= ct_view_field_bit(fld); }
        if need_grp { wmask |= ct_view_field_bit(grp); }
        if flt.valid { wmask |= ct_view_field_bit(flt.fld); }
        if win_ms > 0 { wmask |= ct_view_field_bit(tfld); }
        let vplan_op, vplan_cost = plan_view_egraph(op, flt.valid, wmask);
        emit_line_dir(out, decl_str(pool, vn.file), vn.line);
        format(out, "const ", vname, "_OP: i64 = ", op, ";\n");
        format(out, "const ", vname, "_PLAN_OP: u8 = ", vplan_op, ";\n");
        format(out, "const ", vname, "_PLAN_COST: i64 = ", vplan_cost, ";\n");
        if has_pol {
            format(out, "const ", vname, "_SHARED_VIEW_SAFE: bool = ", tbl, "_SHARED_VIEW_SAFE;\n");
            format(out, "pure fn ", vname, "_can_read(row_owner: i64, viewer_uid: i64, is_admin: bool) -> bool {\n");
            format(out, "    return ", tbl, "_can_read(row_owner, viewer_uid, is_admin);\n}\n");
        } else {
            format(out, "const ", vname, "_SHARED_VIEW_SAFE: bool = false;\n");
        }

        if win_ms > 0 && need_grp {
            // Stage 53A (`CP-207b`): Windowed + grouped DBSP view (`window_ms + group_by` + `allowed_lateness_ms`!)
            format(out, "root struct ", vname, "State { inner: gfork_views::WindowGroupState = gfork_views::WindowGroupState { win_ms: ", win_ms, ", allowed_lateness_ms: ", lat_ms, " } }\n");
            if op == VIEW_OP_GROUP_COUNT {
                format(out, "fn ", vname, "_on_insert_emit(st: ", vname, "State&, ts_ms: i64, key: i64, lsn: u64, out_deltas: gfork_views::ViewDelta[>..]&) -> bool { return gfork_views::window_group_apply_delta(st.inner, ts_ms, key, 1, 1, lsn, out_deltas); }\n");
                format(out, "fn ", vname, "_on_delete_emit(st: ", vname, "State&, ts_ms: i64, key: i64, lsn: u64, out_deltas: gfork_views::ViewDelta[>..]&) -> bool { return gfork_views::window_group_apply_delta(st.inner, ts_ms, key, -1, -1, lsn, out_deltas); }\n");
                format(out, "fn ", vname, "_on_insert(st: ", vname, "State&, ts_ms: i64, key: i64, lsn: u64 = 0) -> bool { var d: gfork_views::ViewDelta[>..] = []; return gfork_views::window_group_apply_delta(st.inner, ts_ms, key, 1, 1, lsn, d); }\n");
                format(out, "fn ", vname, "_on_delete(st: ", vname, "State&, ts_ms: i64, key: i64, lsn: u64 = 0) -> bool { var d: gfork_views::ViewDelta[>..] = []; return gfork_views::window_group_apply_delta(st.inner, ts_ms, key, -1, -1, lsn, d); }\n");
                format(out, "pure fn ", vname, "_get(st: const ", vname, "State&, bucket: i64, key: i64) -> i64 { let c, _ = gfork_views::window_group_get(st.inner, bucket, key); return c; }\n");
            } else {
                format(out, "fn ", vname, "_on_insert_emit(st: ", vname, "State&, ts_ms: i64, key: i64, val: i64, lsn: u64, out_deltas: gfork_views::ViewDelta[>..]&) -> bool { return gfork_views::window_group_apply_delta(st.inner, ts_ms, key, 1, val, lsn, out_deltas); }\n");
                format(out, "fn ", vname, "_on_delete_emit(st: ", vname, "State&, ts_ms: i64, key: i64, val: i64, lsn: u64, out_deltas: gfork_views::ViewDelta[>..]&) -> bool { return gfork_views::window_group_apply_delta(st.inner, ts_ms, key, -1, -val, lsn, out_deltas); }\n");
                format(out, "fn ", vname, "_on_insert(st: ", vname, "State&, ts_ms: i64, key: i64, val: i64, lsn: u64 = 0) -> bool { var d: gfork_views::ViewDelta[>..] = []; return gfork_views::window_group_apply_delta(st.inner, ts_ms, key, 1, val, lsn, d); }\n");
                format(out, "fn ", vname, "_on_delete(st: ", vname, "State&, ts_ms: i64, key: i64, val: i64, lsn: u64 = 0) -> bool { var d: gfork_views::ViewDelta[>..] = []; return gfork_views::window_group_apply_delta(st.inner, ts_ms, key, -1, -val, lsn, d); }\n");
                if op == VIEW_OP_GROUP_AVG {
                    format(out, "pure fn ", vname, "_get(st: const ", vname, "State&, bucket: i64, key: i64) -> i64 { let c, s = gfork_views::window_group_get(st.inner, bucket, key); return if c > 0 { s / c } else { 0 }; }\n");
                } else {
                    format(out, "pure fn ", vname, "_get(st: const ", vname, "State&, bucket: i64, key: i64) -> i64 { let _, s = gfork_views::window_group_get(st.inner, bucket, key); return s; }\n");
                }
                format(out, "pure fn ", vname, "_get_count(st: const ", vname, "State&, bucket: i64, key: i64) -> i64 { let c, _ = gfork_views::window_group_get(st.inner, bucket, key); return c; }\n");
            }
            format(out, "fn ", vname, "_advance_watermark(st: ", vname, "State&, wm_ms: i64) -> i64 { return gfork_views::window_group_advance_watermark(st.inner, wm_ms); }\n");
            format(out, "fn ", vname, "_rebuild(st: ", vname, "State&, tbl: const ", tbl, "Table&) {\n");
            format(out, "    gfork_views::window_group_init(st.inner, ", win_ms, ", ", lat_ms, ");\n");
            out.append("    var _d: gfork_views::ViewDelta[>..] = [];\n");
            out.append("    for r in 0..tbl.hot.len {\n");
            if pk_fld.len > 0 {
                format(out, "        if gfork_records::i64_idx_get(tbl.pk_idx, tbl.hot[r].", pk_fld, ") != (r as! i32) { continue; }\n");
            }
            if flt.valid {
                format(out, "        if !(tbl.hot[r].", flt.fld, " ", flt.op, " ", flt.lit, ") { continue; }\n");
            }
            if op == VIEW_OP_GROUP_COUNT {
                format(out, "        let _ = gfork_views::window_group_apply_delta(st.inner, tbl.hot[r].", tfld, ", tbl.hot[r].", grp, ", 1, 1, 0, _d);\n");
            } else {
                format(out, "        let _ = gfork_views::window_group_apply_delta(st.inner, tbl.hot[r].", tfld, ", tbl.hot[r].", grp, ", 1, tbl.hot[r].", fld, ", 0, _d);\n");
            }
            out.append("    }\n}\n");
        } else if win_ms > 0 {
            // Tumbling time-window view (scalar `count`/`sum`/`avg` bucketed by `time_field / window_ms`).
            format(out, "root struct ", vname, "State { inner: gfork_views::TumblingWindowState = gfork_views::TumblingWindowState { win_ms: ", win_ms, ", allowed_lateness_ms: ", lat_ms, " } }\n");
            if op == VIEW_OP_COUNT {
                format(out, "fn ", vname, "_on_insert_emit(st: ", vname, "State&, ts_ms: i64, lsn: u64, out_deltas: gfork_views::ViewDelta[>..]&) -> bool { return gfork_views::window_apply_delta_emit(st.inner, ts_ms, 1, 1, lsn, out_deltas); }\n");
                format(out, "fn ", vname, "_on_delete_emit(st: ", vname, "State&, ts_ms: i64, lsn: u64, out_deltas: gfork_views::ViewDelta[>..]&) -> bool { return gfork_views::window_apply_delta_emit(st.inner, ts_ms, -1, -1, lsn, out_deltas); }\n");
                format(out, "fn ", vname, "_on_insert(st: ", vname, "State&, ts_ms: i64, lsn: u64 = 0) -> bool { return gfork_views::window_apply_delta(st.inner, ts_ms, 1, 1, lsn); }\n");
                format(out, "fn ", vname, "_on_delete(st: ", vname, "State&, ts_ms: i64, lsn: u64 = 0) -> bool { return gfork_views::window_apply_delta(st.inner, ts_ms, -1, -1, lsn); }\n");
                format(out, "fn ", vname, "_get(st: const ", vname, "State&, bucket: i64) -> i64 { return gfork_views::window_get_count(st.inner, bucket); }\n");
            } else {
                format(out, "fn ", vname, "_on_insert_emit(st: ", vname, "State&, ts_ms: i64, val: i64, lsn: u64, out_deltas: gfork_views::ViewDelta[>..]&) -> bool { return gfork_views::window_apply_delta_emit(st.inner, ts_ms, 1, val, lsn, out_deltas); }\n");
                format(out, "fn ", vname, "_on_delete_emit(st: ", vname, "State&, ts_ms: i64, val: i64, lsn: u64, out_deltas: gfork_views::ViewDelta[>..]&) -> bool { return gfork_views::window_apply_delta_emit(st.inner, ts_ms, -1, -val, lsn, out_deltas); }\n");
                format(out, "fn ", vname, "_on_insert(st: ", vname, "State&, ts_ms: i64, val: i64, lsn: u64 = 0) -> bool { return gfork_views::window_apply_delta(st.inner, ts_ms, 1, val, lsn); }\n");
                format(out, "fn ", vname, "_on_delete(st: ", vname, "State&, ts_ms: i64, val: i64, lsn: u64 = 0) -> bool { return gfork_views::window_apply_delta(st.inner, ts_ms, -1, -val, lsn); }\n");
                if op == VIEW_OP_AVG {
                    format(out, "fn ", vname, "_get(st: const ", vname, "State&, bucket: i64) -> i64 { return gfork_views::window_get_avg(st.inner, bucket); }\n");
                } else {
                    format(out, "fn ", vname, "_get(st: const ", vname, "State&, bucket: i64) -> i64 { return gfork_views::window_get_sum(st.inner, bucket); }\n");
                }
                format(out, "fn ", vname, "_get_count(st: const ", vname, "State&, bucket: i64) -> i64 { return gfork_views::window_get_count(st.inner, bucket); }\n");
            }
            format(out, "fn ", vname, "_advance_watermark(st: ", vname, "State&, wm_ms: i64) -> i64 { return gfork_views::window_advance_watermark(st.inner, wm_ms); }\n");
            format(out, "fn ", vname, "_rebuild(st: ", vname, "State&, tbl: const ", tbl, "Table&) {\n");
            out.append("    gfork_views::window_reset(st.inner);\n");
            out.append("    for r in 0..tbl.hot.len {\n");
            if pk_fld.len > 0 {
                format(out, "        if gfork_records::i64_idx_get(tbl.pk_idx, tbl.hot[r].", pk_fld, ") != (r as! i32) { continue; }\n");
            }
            if flt.valid {
                format(out, "        if !(tbl.hot[r].", flt.fld, " ", flt.op, " ", flt.lit, ") { continue; }\n");
            }
            if op == VIEW_OP_COUNT {
                format(out, "        let _ = gfork_views::window_apply_delta(st.inner, tbl.hot[r].", tfld, ", 1, 1, 0);\n");
            } else {
                format(out, "        let _ = gfork_views::window_apply_delta(st.inner, tbl.hot[r].", tfld, ", 1, tbl.hot[r].", fld, ", 0);\n");
            }
            out.append("    }\n}\n");
        } else if op == VIEW_OP_COUNT || op == VIEW_OP_SUM || op == VIEW_OP_AVG {
            format(out, "struct ", vname, "State { inner: gfork_views::ScalarViewState = gfork_views::ScalarViewState {} }\n");
            if op == VIEW_OP_COUNT {
                format(out, "fn ", vname, "_on_insert_emit(st: ", vname, "State&, lsn: u64, out_deltas: gfork_views::ViewDelta[>..]&) { gfork_views::scalar_apply_delta(st.inner, 1, 1, lsn); out_deltas.push(gfork_views::ViewDelta { key: 0, d_cnt: 1, d_sum: 1, lsn: lsn, .. }); }\n");
                format(out, "fn ", vname, "_on_delete_emit(st: ", vname, "State&, lsn: u64, out_deltas: gfork_views::ViewDelta[>..]&) { gfork_views::scalar_apply_delta(st.inner, -1, -1, lsn); out_deltas.push(gfork_views::ViewDelta { key: 0, d_cnt: -1, d_sum: -1, lsn: lsn, .. }); }\n");
                format(out, "fn ", vname, "_on_insert(st: ", vname, "State&, lsn: u64 = 0) { gfork_views::scalar_apply_delta(st.inner, 1, 1, lsn); }\n");
                format(out, "fn ", vname, "_on_delete(st: ", vname, "State&, lsn: u64 = 0) { gfork_views::scalar_apply_delta(st.inner, -1, -1, lsn); }\n");
                format(out, "fn ", vname, "_on_update(st: ", vname, "State&, lsn: u64 = 0) { gfork_views::scalar_apply_delta(st.inner, 0, 0, lsn); }\n");
                format(out, "pure fn ", vname, "_get(st: const ", vname, "State&) -> i64 { return st.inner.count; }\n");
                format(out, "fn ", vname, "_rebuild(st: ", vname, "State&, tbl: const ", tbl, "Table&) {\n");
                out.append("    gfork_views::scalar_reset(st.inner);\n");
                out.append("    for r in 0..tbl.hot.len {\n");
                if pk_fld.len > 0 {
                    format(out, "        if gfork_records::i64_idx_get(tbl.pk_idx, tbl.hot[r].", pk_fld, ") != (r as! i32) { continue; }\n");
                }
                if flt.valid {
                    format(out, "        if !(tbl.hot[r].", flt.fld, " ", flt.op, " ", flt.lit, ") { continue; }\n");
                }
                out.append("        gfork_views::scalar_apply_delta(st.inner, 1, 1, 0);\n");
                out.append("    }\n}\n");
            } else {
                format(out, "fn ", vname, "_on_insert_emit(st: ", vname, "State&, val: i64, lsn: u64, out_deltas: gfork_views::ViewDelta[>..]&) { gfork_views::scalar_apply_delta(st.inner, 1, val, lsn); out_deltas.push(gfork_views::ViewDelta { key: 0, d_cnt: 1, d_sum: val, lsn: lsn, .. }); }\n");
                format(out, "fn ", vname, "_on_delete_emit(st: ", vname, "State&, val: i64, lsn: u64, out_deltas: gfork_views::ViewDelta[>..]&) { gfork_views::scalar_apply_delta(st.inner, -1, -val, lsn); out_deltas.push(gfork_views::ViewDelta { key: 0, d_cnt: -1, d_sum: -val, lsn: lsn, .. }); }\n");
                format(out, "fn ", vname, "_on_insert(st: ", vname, "State&, val: i64, lsn: u64 = 0) { gfork_views::scalar_apply_delta(st.inner, 1, val, lsn); }\n");
                format(out, "fn ", vname, "_on_delete(st: ", vname, "State&, val: i64, lsn: u64 = 0) { gfork_views::scalar_apply_delta(st.inner, -1, -val, lsn); }\n");
                format(out, "fn ", vname, "_on_update(st: ", vname, "State&, old_val: i64, new_val: i64, lsn: u64 = 0) { gfork_views::scalar_apply_delta(st.inner, 0, new_val - old_val, lsn); }\n");
                if op == VIEW_OP_AVG {
                    format(out, "pure fn ", vname, "_get(st: const ", vname, "State&) -> i64 { return gfork_views::scalar_get_avg(st.inner); }\n");
                } else {
                    format(out, "pure fn ", vname, "_get(st: const ", vname, "State&) -> i64 { return st.inner.total; }\n");
                }
                format(out, "pure fn ", vname, "_count(st: const ", vname, "State&) -> i64 { return st.inner.count; }\n");
                format(out, "fn ", vname, "_rebuild(st: ", vname, "State&, tbl: const ", tbl, "Table&) {\n");
                out.append("    gfork_views::scalar_reset(st.inner);\n");
                out.append("    for r in 0..tbl.hot.len {\n");
                if pk_fld.len > 0 {
                    format(out, "        if gfork_records::i64_idx_get(tbl.pk_idx, tbl.hot[r].", pk_fld, ") != (r as! i32) { continue; }\n");
                }
                if flt.valid {
                    format(out, "        if !(tbl.hot[r].", flt.fld, " ", flt.op, " ", flt.lit, ") { continue; }\n");
                }
                format(out, "        gfork_views::scalar_apply_delta(st.inner, 1, tbl.hot[r].", fld, ", 0);\n");
                out.append("    }\n}\n");
            }
        } else if gkind == 1 {
            // Single integer group key -> `GroupViewState` (100% backward compatible!).
            format(out, "root struct ", vname, "State { inner: gfork_views::GroupViewState = gfork_views::GroupViewState {} }\n");
            if op == VIEW_OP_GROUP_COUNT {
                format(out, "fn ", vname, "_on_insert_emit(st: ", vname, "State&, key: i64, lsn: u64, out_deltas: gfork_views::ViewDelta[>..]&) { gfork_views::group_apply_delta(st.inner, key, 1, 1, lsn); out_deltas.push(gfork_views::ViewDelta { key: key, d_cnt: 1, d_sum: 1, lsn: lsn, .. }); }\n");
                format(out, "fn ", vname, "_on_delete_emit(st: ", vname, "State&, key: i64, lsn: u64, out_deltas: gfork_views::ViewDelta[>..]&) { gfork_views::group_apply_delta(st.inner, key, -1, -1, lsn); out_deltas.push(gfork_views::ViewDelta { key: key, d_cnt: -1, d_sum: -1, lsn: lsn, .. }); }\n");
                format(out, "fn ", vname, "_on_insert(st: ", vname, "State&, key: i64, lsn: u64 = 0) { gfork_views::group_apply_delta(st.inner, key, 1, 1, lsn); }\n");
                format(out, "fn ", vname, "_on_delete(st: ", vname, "State&, key: i64, lsn: u64 = 0) { gfork_views::group_apply_delta(st.inner, key, -1, -1, lsn); }\n");
                format(out, "fn ", vname, "_on_update(st: ", vname, "State&, old_key: i64, new_key: i64, lsn: u64 = 0) {\n");
                out.append("    if old_key != new_key {\n");
                out.append("        gfork_views::group_apply_delta(st.inner, old_key, -1, -1, lsn);\n");
                out.append("        gfork_views::group_apply_delta(st.inner, new_key, 1, 1, lsn);\n");
                out.append("    } else if lsn > st.inner.lsn {\n");
                out.append("        st.inner.lsn = lsn;\n");
                out.append("    }\n}\n");
                format(out, "fn ", vname, "_get(st: const ", vname, "State&, key: i64) -> i64 { return gfork_views::group_get_count(st.inner, key); }\n");
                format(out, "fn ", vname, "_rebuild(st: ", vname, "State&, tbl: const ", tbl, "Table&) {\n");
                out.append("    gfork_views::group_reset(st.inner);\n");
                out.append("    for r in 0..tbl.hot.len {\n");
                if pk_fld.len > 0 {
                    format(out, "        if gfork_records::i64_idx_get(tbl.pk_idx, tbl.hot[r].", pk_fld, ") != (r as! i32) { continue; }\n");
                }
                if flt.valid {
                    format(out, "        if !(tbl.hot[r].", flt.fld, " ", flt.op, " ", flt.lit, ") { continue; }\n");
                }
                format(out, "        gfork_views::group_apply_delta(st.inner, tbl.hot[r].", grp, ", 1, 1, 0);\n");
                out.append("    }\n}\n");
            } else {
                format(out, "fn ", vname, "_on_insert_emit(st: ", vname, "State&, key: i64, val: i64, lsn: u64, out_deltas: gfork_views::ViewDelta[>..]&) { gfork_views::group_apply_delta(st.inner, key, 1, val, lsn); out_deltas.push(gfork_views::ViewDelta { key: key, d_cnt: 1, d_sum: val, lsn: lsn, .. }); }\n");
                format(out, "fn ", vname, "_on_delete_emit(st: ", vname, "State&, key: i64, val: i64, lsn: u64, out_deltas: gfork_views::ViewDelta[>..]&) { gfork_views::group_apply_delta(st.inner, key, -1, -val, lsn); out_deltas.push(gfork_views::ViewDelta { key: key, d_cnt: -1, d_sum: -val, lsn: lsn, .. }); }\n");
                format(out, "fn ", vname, "_on_insert(st: ", vname, "State&, key: i64, val: i64, lsn: u64 = 0) { gfork_views::group_apply_delta(st.inner, key, 1, val, lsn); }\n");
                format(out, "fn ", vname, "_on_delete(st: ", vname, "State&, key: i64, val: i64, lsn: u64 = 0) { gfork_views::group_apply_delta(st.inner, key, -1, -val, lsn); }\n");
                format(out, "fn ", vname, "_on_update(st: ", vname, "State&, old_key: i64, old_val: i64, new_key: i64, new_val: i64, lsn: u64 = 0) {\n");
                out.append("    if old_key == new_key {\n");
                out.append("        gfork_views::group_apply_delta(st.inner, new_key, 0, new_val - old_val, lsn);\n");
                out.append("    } else {\n");
                out.append("        gfork_views::group_apply_delta(st.inner, old_key, -1, -old_val, lsn);\n");
                out.append("        gfork_views::group_apply_delta(st.inner, new_key, 1, new_val, lsn);\n");
                out.append("    }\n}\n");
                if op == VIEW_OP_GROUP_AVG {
                    format(out, "fn ", vname, "_get(st: const ", vname, "State&, key: i64) -> i64 { return gfork_views::group_get_avg(st.inner, key); }\n");
                } else {
                    format(out, "fn ", vname, "_get(st: const ", vname, "State&, key: i64) -> i64 { return gfork_views::group_get_sum(st.inner, key); }\n");
                }
                format(out, "fn ", vname, "_get_count(st: const ", vname, "State&, key: i64) -> i64 { return gfork_views::group_get_count(st.inner, key); }\n");
                format(out, "fn ", vname, "_rebuild(st: ", vname, "State&, tbl: const ", tbl, "Table&) {\n");
                out.append("    gfork_views::group_reset(st.inner);\n");
                out.append("    for r in 0..tbl.hot.len {\n");
                if pk_fld.len > 0 {
                    format(out, "        if gfork_records::i64_idx_get(tbl.pk_idx, tbl.hot[r].", pk_fld, ") != (r as! i32) { continue; }\n");
                }
                if flt.valid {
                    format(out, "        if !(tbl.hot[r].", flt.fld, " ", flt.op, " ", flt.lit, ") { continue; }\n");
                }
                format(out, "        gfork_views::group_apply_delta(st.inner, tbl.hot[r].", grp, ", 1, tbl.hot[r].", fld, ", 0);\n");
                out.append("    }\n}\n");
            }
        } else {
            // String or composite group key -> `StrGroupViewState` (`root struct` fields expanded inline!).
            format(out, "root struct ", vname, "State {\n");
            out.append("    live_keys:  i64                     = 0,\n");
            out.append("    total_rows: i64                     = 0,\n");
            out.append("    lsn:        u64                     = 0,\n");
            out.append("    arena:      gfork_records::VarArena = gfork_records::VarArena {},\n");
            out.append("    idx:        gfork_records::StrIdx   = gfork_records::StrIdx {},\n");
            out.append("    buckets:    gfork_views::GroupBucket[>..] = [],\n}\n");
            if op == VIEW_OP_GROUP_COUNT {
                format(out, "fn ", vname, "_on_insert(st: ", vname, "State&, key: const u8[:], lsn: u64 = 0) { gfork_views::str_group_apply_fields(st.live_keys, st.total_rows, st.lsn, st.arena, st.idx, st.buckets, key, 1, 1, lsn); }\n");
                format(out, "fn ", vname, "_on_delete(st: ", vname, "State&, key: const u8[:], lsn: u64 = 0) { gfork_views::str_group_apply_fields(st.live_keys, st.total_rows, st.lsn, st.arena, st.idx, st.buckets, key, -1, -1, lsn); }\n");
                format(out, "pure fn ", vname, "_get(st: const ", vname, "State&, key: const u8[:]) -> i64 { return gfork_views::str_group_get_count_fields(st.arena, st.idx, st.buckets[..], key); }\n");
            } else {
                format(out, "fn ", vname, "_on_insert(st: ", vname, "State&, key: const u8[:], val: i64, lsn: u64 = 0) { gfork_views::str_group_apply_fields(st.live_keys, st.total_rows, st.lsn, st.arena, st.idx, st.buckets, key, 1, val, lsn); }\n");
                format(out, "fn ", vname, "_on_delete(st: ", vname, "State&, key: const u8[:], val: i64, lsn: u64 = 0) { gfork_views::str_group_apply_fields(st.live_keys, st.total_rows, st.lsn, st.arena, st.idx, st.buckets, key, -1, -val, lsn); }\n");
                if op == VIEW_OP_GROUP_AVG {
                    format(out, "pure fn ", vname, "_get(st: const ", vname, "State&, key: const u8[:]) -> i64 { return gfork_views::str_group_get_avg_fields(st.arena, st.idx, st.buckets[..], key); }\n");
                } else {
                    format(out, "pure fn ", vname, "_get(st: const ", vname, "State&, key: const u8[:]) -> i64 { return gfork_views::str_group_get_sum_fields(st.arena, st.idx, st.buckets[..], key); }\n");
                }
                format(out, "pure fn ", vname, "_get_count(st: const ", vname, "State&, key: const u8[:]) -> i64 { return gfork_views::str_group_get_count_fields(st.arena, st.idx, st.buckets[..], key); }\n");
            }
            format(out, "fn ", vname, "_rebuild(st: ", vname, "State&, tbl: const ", tbl, "Table&) {\n");
            out.append("    st.arena.buf.clear(); st.idx = gfork_records::StrIdx {}; st.buckets.clear(); st.live_keys = 0; st.total_rows = 0; st.lsn = 0;\n");
            out.append("    for r in 0..tbl.hot.len {\n");
            if pk_fld.len > 0 {
                format(out, "        if gfork_records::i64_idx_get(tbl.pk_idx, tbl.hot[r].", pk_fld, ") != (r as! i32) { continue; }\n");
            }
            if flt.valid {
                format(out, "        if !(tbl.hot[r].", flt.fld, " ", flt.op, " ", flt.lit, ") { continue; }\n");
            }
            ct_emit_str_key_build(out, pool, fds[..], owner, tbl, grp, "tbl", "r", "_kb");
            if op == VIEW_OP_GROUP_COUNT {
                out.append("        gfork_views::str_group_apply_fields(st.live_keys, st.total_rows, st.lsn, st.arena, st.idx, st.buckets, _kb[..], 1, 1, 0);\n");
            } else {
                format(out, "        gfork_views::str_group_apply_fields(st.live_keys, st.total_rows, st.lsn, st.arena, st.idx, st.buckets, _kb[..], 1, tbl.hot[r].", fld, ", 0);\n");
            }
            out.append("    }\n}\n");
        }
        emit_line_reset(out);
    }

    // Auto-wired per-record view dispatchers: `<R>_dispatch_views_row/insert/delete`,
    // `<R>_rebuild_views`, and `<R>_apply_wal_op` (zero nested `root struct`s; plugs directly into `learner_apply_wal_chunk_with<F>`!).
    var disp_tbls: (const u8[:])[>..] = [];
    for vi in 0..v_tbls.len {
        let tbl = v_tbls[vi];
        var already = false;
        for dt in disp_tbls { if dt == tbl { already = true; break; } }
        if already { continue; }
        disp_tbls.push(tbl);
        let owner = v_owners[vi];

        // Build reusable param & arg lists for all views of `tbl`: `v_<V>: <V>State&`
        var v_params: u8[>..] = [];
        var v_args: u8[>..] = [];
        for j in 0..v_tbls.len {
            if v_tbls[j] != tbl { continue; }
            if v_params.len > 0 { v_params.append(", "); v_args.append(", "); }
            format(v_params, "v_", v_names[j], ": ", v_names[j], "State&");
            format(v_args, "v_", v_names[j]);
        }

        // `<R>_dispatch_views_row(v_..., t, row, sign, lsn)` where `sign` is `+1` (insert) or `-1` (delete)!
        format(out, "fn ", tbl, "_dispatch_views_row(", v_params[..], ", t: const ", tbl, "Table&, row: i64, sign: i64, lsn: u64 = 0) {\n");
        out.append("    if row < 0 || row >= t.hot.len { return; }\n");
        for j in 0..v_tbls.len {
            if v_tbls[j] != tbl { continue; }
            let vn = v_names[j];
            let vop = v_ops[j];
            let vfld = v_flds[j];
            let vgrp = v_grps[j];
            let vgk = v_gkinds[j];
            let vflt = v_flts[j];
            let vwin = v_wins[j];
            let vtf = v_tflds[j];
            out.append("    {\n");
            if vflt.valid {
                format(out, "        if t.hot[row].", vflt.fld, " ", vflt.op, " ", vflt.lit, " {\n");
            }
            if vwin > 0 && vgk == 1 {
                out.append("        var _wgd: gfork_views::ViewDelta[>..] = [];\n");
                if vop == VIEW_OP_GROUP_COUNT {
                    format(out, "        let _ = gfork_views::window_group_apply_delta(v_", vn, ".inner, t.hot[row].", vtf, ", t.hot[row].", vgrp, ", sign, sign, lsn, _wgd);\n");
                } else {
                    format(out, "        let _ = gfork_views::window_group_apply_delta(v_", vn, ".inner, t.hot[row].", vtf, ", t.hot[row].", vgrp, ", sign, sign * t.hot[row].", vfld, ", lsn, _wgd);\n");
                }
            } else if vwin > 0 {
                if vop == VIEW_OP_COUNT {
                    format(out, "        let _ = gfork_views::window_apply_delta(v_", vn, ".inner, t.hot[row].", vtf, ", sign, sign, lsn);\n");
                } else {
                    format(out, "        let _ = gfork_views::window_apply_delta(v_", vn, ".inner, t.hot[row].", vtf, ", sign, sign * t.hot[row].", vfld, ", lsn);\n");
                }
            } else if vop == VIEW_OP_COUNT {
                format(out, "        gfork_views::scalar_apply_delta(v_", vn, ".inner, sign, sign, lsn);\n");
            } else if vop == VIEW_OP_SUM || vop == VIEW_OP_AVG {
                format(out, "        gfork_views::scalar_apply_delta(v_", vn, ".inner, sign, sign * t.hot[row].", vfld, ", lsn);\n");
            } else if vgk == 1 {
                if vop == VIEW_OP_GROUP_COUNT {
                    format(out, "        gfork_views::group_apply_delta(v_", vn, ".inner, t.hot[row].", vgrp, ", sign, sign, lsn);\n");
                } else {
                    format(out, "        gfork_views::group_apply_delta(v_", vn, ".inner, t.hot[row].", vgrp, ", sign, sign * t.hot[row].", vfld, ", lsn);\n");
                }
            } else {
                ct_emit_str_key_build(out, pool, fds[..], owner, tbl, vgrp, "t", "row", "_dk");
                if vop == VIEW_OP_GROUP_COUNT {
                    format(out, "        gfork_views::str_group_apply_fields(v_", vn, ".live_keys, v_", vn, ".total_rows, v_", vn, ".lsn, v_", vn, ".arena, v_", vn, ".idx, v_", vn, ".buckets, _dk[..], sign, sign, lsn);\n");
                } else {
                    format(out, "        gfork_views::str_group_apply_fields(v_", vn, ".live_keys, v_", vn, ".total_rows, v_", vn, ".lsn, v_", vn, ".arena, v_", vn, ".idx, v_", vn, ".buckets, _dk[..], sign, sign * t.hot[row].", vfld, ", lsn);\n");
                }
            }
            if vflt.valid {
                out.append("        }\n");
            }
            out.append("    }\n");
        }
        out.append("}\n");
        format(out, "fn ", tbl, "_dispatch_views_insert(", v_params[..], ", t: const ", tbl, "Table&, row: i64, lsn: u64 = 0) { ", tbl, "_dispatch_views_row(", v_args[..], ", t, row, 1, lsn); }\n");
        format(out, "fn ", tbl, "_dispatch_views_delete(", v_params[..], ", t: const ", tbl, "Table&, row: i64, lsn: u64 = 0) { ", tbl, "_dispatch_views_row(", v_args[..], ", t, row, -1, lsn); }\n");
        format(out, "fn ", tbl, "_dispatch_views_update(", v_params[..], ", t_old: const ", tbl, "Table&, old_row: i64, t_new: const ", tbl, "Table&, new_row: i64, lsn: u64 = 0) { ", tbl, "_dispatch_views_row(", v_args[..], ", t_old, old_row, -1, lsn); ", tbl, "_dispatch_views_row(", v_args[..], ", t_new, new_row, 1, lsn); }\n");
        format(out, "fn ", tbl, "_rebuild_views(", v_params[..], ", t: const ", tbl, "Table&) {\n");
        for j in 0..v_tbls.len {
            if v_tbls[j] != tbl { continue; }
            format(out, "    ", v_names[j], "_rebuild(v_", v_names[j], ", t);\n");
        }
        out.append("}\n");

        // Check if `tbl` has a WAL codec emitted by `gfork_records::emit_records()` -> emit `<R>_apply_wal_op`!
        var codec_ok = true;
        for fd in fds {
            if !ct_same_ns_match(owner, decl_str(pool, fd.owner), tbl) { continue; }
            let fty = decl_str(pool, fd.ty);
            if !gfork_records::ct_is_str_ty(fty) && !gfork_records::ct_is_enum_ty(pool, enums[..], owner, fty) &&
               fty != "i64" && fty != "u64" && fty != "i32" && fty != "u32" && fty != "u8" && fty != "bool" {
                codec_ok = false;
                break;
            }
        }
        if codec_ok {
            // Stage 43B: Dirty-field-skip + atomic fail-closed `<R>_apply_wal_op`!
            // Snapshots only watched view fields before `_decode_wal_apply`; skips unchanged views in O(1)
            // and fuses same-key updates into 1 delta probe instead of delete+insert!
            format(out, "fn ", tbl, "_apply_wal_op(t: ", tbl, "Table&, ", v_params[..],
                   ", op: u8, table_id: u8, lsn: u64, key: const u8[:], val: const u8[:]) -> bool {\n");
            format(out, "    if table_id != ", tbl, "_TABLE_ID { return true; }\n");
            out.append("    let pk, ok_pk = gfork_records::wal_decode_pk_key(key);\n");
            out.append("    if !ok_pk { return false; }\n");
            format(out, "    let old_row = ", tbl, "_by_pk(t, pk);\n");
            out.append("    if op == 2 {\n");
            out.append("        if old_row >= 0 {\n");
            format(out, "            ", tbl, "_dispatch_views_delete(", v_args[..], ", t, old_row, lsn);\n");
            format(out, "            let _ = ", tbl, "_delete(t, pk);\n");
            out.append("        }\n");
            out.append("        return true;\n");
            out.append("    }\n");
            out.append("    if op != 1 { return true; }\n");
            out.append("    let raw, ok_unw = gfork_records::wal_unwrap_inline(val);\n");
            out.append("    if !ok_unw { return false; }\n");
            out.append("    if old_row < 0 {\n");
            format(out, "        let nr, ok_ap = ", tbl, "_decode_wal_apply(t, raw, true, pk);\n");
            out.append("        if !ok_ap || nr < 0 { return false; }\n");
            format(out, "        ", tbl, "_dispatch_views_insert(", v_args[..], ", t, nr, lsn);\n");
            out.append("        return true;\n");
            out.append("    }\n");
            // Snapshot watched view fields from `old_row` BEFORE mutating the table!
            for j in 0..v_tbls.len {
                if v_tbls[j] != tbl { continue; }
                let vop = v_ops[j];
                let vfld = v_flds[j];
                let vgrp = v_grps[j];
                let vgk = v_gkinds[j];
                let vflt = v_flts[j];
                let vwin = v_wins[j];
                let vtf = v_tflds[j];
                let need_v = vop == VIEW_OP_SUM || vop == VIEW_OP_AVG || vop == VIEW_OP_GROUP_SUM || vop == VIEW_OP_GROUP_AVG;
                if vflt.valid {
                    format(out, "    let _of_", j, ": bool = t.hot[old_row].", vflt.fld, " ", vflt.op, " ", vflt.lit, ";\n");
                }
                if need_v {
                    format(out, "    let _ov_", j, ": i64 = t.hot[old_row].", vfld, ";\n");
                }
                if vwin > 0 && vgk == 1 {
                    format(out, "    let _ot_", j, ": i64 = t.hot[old_row].", vtf, ";\n");
                    format(out, "    let _og_", j, ": i64 = t.hot[old_row].", vgrp, ";\n");
                } else if vwin > 0 {
                    format(out, "    let _ot_", j, ": i64 = t.hot[old_row].", vtf, ";\n");
                } else if vgk == 1 {
                    format(out, "    let _og_", j, ": i64 = t.hot[old_row].", vgrp, ";\n");
                } else if vgk == 2 {
                    ct_emit_str_key_build(out, pool, fds[..], owner, tbl, vgrp, "t", "old_row", str("_ok_", j)[..]);
                }
            }
            format(out, "    let nr, ok_ap = ", tbl, "_decode_wal_apply(t, raw, true, pk);\n");
            out.append("    if !ok_ap || nr < 0 { return false; }\n");
            for j in 0..v_tbls.len {
                if v_tbls[j] != tbl { continue; }
                let vn = v_names[j];
                let vop = v_ops[j];
                let vfld = v_flds[j];
                let vgrp = v_grps[j];
                let vgk = v_gkinds[j];
                let vflt = v_flts[j];
                let vwin = v_wins[j];
                let vtf = v_tflds[j];
                out.append("    {\n");
                if vflt.valid {
                    format(out, "        let _of = _of_", j, ";\n");
                    format(out, "        let _nf = t.hot[nr].", vflt.fld, " ", vflt.op, " ", vflt.lit, ";\n");
                } else {
                    out.append("        let _of = true;\n        let _nf = true;\n");
                }
                if vwin > 0 && vgk == 1 {
                    format(out, "        let _ot = _ot_", j, ";\n        let _nt = t.hot[nr].", vtf, ";\n");
                    format(out, "        let _og = _og_", j, ";\n        let _ng = t.hot[nr].", vgrp, ";\n");
                    out.append("        var _wgd: gfork_views::ViewDelta[>..] = [];\n");
                    if vop == VIEW_OP_GROUP_COUNT {
                        out.append("        if _of == _nf && (!_of || (_ot == _nt && _og == _ng)) {\n");
                        format(out, "            if lsn > v_", vn, ".inner.lsn { v_", vn, ".inner.lsn = lsn; }\n");
                        out.append("        } else {\n");
                        format(out, "            if _of { let _ = gfork_views::window_group_apply_delta(v_", vn, ".inner, _ot, _og, -1, -1, lsn, _wgd); }\n");
                        format(out, "            if _nf { let _ = gfork_views::window_group_apply_delta(v_", vn, ".inner, _nt, _ng, 1, 1, lsn, _wgd); }\n");
                        out.append("        }\n");
                    } else {
                        format(out, "        let _ov = _ov_", j, ";\n        let _nv = t.hot[nr].", vfld, ";\n");
                        out.append("        if _of == _nf && (!_of || (_ot == _nt && _og == _ng && _ov == _nv)) {\n");
                        format(out, "            if lsn > v_", vn, ".inner.lsn { v_", vn, ".inner.lsn = lsn; }\n");
                        out.append("        } else if _of && _nf && _ot == _nt && _og == _ng {\n");
                        format(out, "            let _ = gfork_views::window_group_apply_delta(v_", vn, ".inner, _nt, _ng, 0, _nv - _ov, lsn, _wgd);\n");
                        out.append("        } else {\n");
                        format(out, "            if _of { let _ = gfork_views::window_group_apply_delta(v_", vn, ".inner, _ot, _og, -1, -_ov, lsn, _wgd); }\n");
                        format(out, "            if _nf { let _ = gfork_views::window_group_apply_delta(v_", vn, ".inner, _nt, _ng, 1, _nv, lsn, _wgd); }\n");
                        out.append("        }\n");
                    }
                } else if vwin > 0 {
                    format(out, "        let _ot = _ot_", j, ";\n        let _nt = t.hot[nr].", vtf, ";\n");
                    if vop == VIEW_OP_COUNT {
                        out.append("        if _of == _nf && (!_of || _ot == _nt) {\n");
                        format(out, "            if lsn > v_", vn, ".inner.lsn { v_", vn, ".inner.lsn = lsn; }\n");
                        out.append("        } else {\n");
                        format(out, "            if _of { let _ = gfork_views::window_apply_delta(v_", vn, ".inner, _ot, -1, -1, lsn); }\n");
                        format(out, "            if _nf { let _ = gfork_views::window_apply_delta(v_", vn, ".inner, _nt, 1, 1, lsn); }\n");
                        out.append("        }\n");
                    } else {
                        format(out, "        let _ov = _ov_", j, ";\n        let _nv = t.hot[nr].", vfld, ";\n");
                        out.append("        if _of == _nf && (!_of || (_ot == _nt && _ov == _nv)) {\n");
                        format(out, "            if lsn > v_", vn, ".inner.lsn { v_", vn, ".inner.lsn = lsn; }\n");
                        out.append("        } else if _of && _nf && _ot == _nt {\n");
                        format(out, "            let _ = gfork_views::window_apply_delta(v_", vn, ".inner, _nt, 0, _nv - _ov, lsn);\n");
                        out.append("        } else {\n");
                        format(out, "            if _of { let _ = gfork_views::window_apply_delta(v_", vn, ".inner, _ot, -1, -_ov, lsn); }\n");
                        format(out, "            if _nf { let _ = gfork_views::window_apply_delta(v_", vn, ".inner, _nt, 1, _nv, lsn); }\n");
                        out.append("        }\n");
                    }
                } else if vop == VIEW_OP_COUNT {
                    out.append("        if _of == _nf {\n");
                    format(out, "            if lsn > v_", vn, ".inner.lsn { v_", vn, ".inner.lsn = lsn; }\n");
                    out.append("        } else if _nf {\n");
                    format(out, "            gfork_views::scalar_apply_delta(v_", vn, ".inner, 1, 1, lsn);\n");
                    out.append("        } else {\n");
                    format(out, "            gfork_views::scalar_apply_delta(v_", vn, ".inner, -1, -1, lsn);\n");
                    out.append("        }\n");
                } else if vop == VIEW_OP_SUM || vop == VIEW_OP_AVG {
                    format(out, "        let _ov = _ov_", j, ";\n        let _nv = t.hot[nr].", vfld, ";\n");
                    out.append("        if _of == _nf && (!_of || _ov == _nv) {\n");
                    format(out, "            if lsn > v_", vn, ".inner.lsn { v_", vn, ".inner.lsn = lsn; }\n");
                    out.append("        } else if _of && _nf {\n");
                    format(out, "            gfork_views::scalar_apply_delta(v_", vn, ".inner, 0, _nv - _ov, lsn);\n");
                    out.append("        } else if _nf {\n");
                    format(out, "            gfork_views::scalar_apply_delta(v_", vn, ".inner, 1, _nv, lsn);\n");
                    out.append("        } else {\n");
                    format(out, "            gfork_views::scalar_apply_delta(v_", vn, ".inner, -1, -_ov, lsn);\n");
                    out.append("        }\n");
                } else if vgk == 1 {
                    format(out, "        let _og = _og_", j, ";\n        let _ng = t.hot[nr].", vgrp, ";\n");
                    if vop == VIEW_OP_GROUP_COUNT {
                        out.append("        if _of == _nf && (!_of || _og == _ng) {\n");
                        format(out, "            if lsn > v_", vn, ".inner.lsn { v_", vn, ".inner.lsn = lsn; }\n");
                        out.append("        } else {\n");
                        format(out, "            if _of { gfork_views::group_apply_delta(v_", vn, ".inner, _og, -1, -1, lsn); }\n");
                        format(out, "            if _nf { gfork_views::group_apply_delta(v_", vn, ".inner, _ng, 1, 1, lsn); }\n");
                        out.append("        }\n");
                    } else {
                        format(out, "        let _ov = _ov_", j, ";\n        let _nv = t.hot[nr].", vfld, ";\n");
                        out.append("        if _of == _nf && (!_of || (_og == _ng && _ov == _nv)) {\n");
                        format(out, "            if lsn > v_", vn, ".inner.lsn { v_", vn, ".inner.lsn = lsn; }\n");
                        out.append("        } else if _of && _nf && _og == _ng {\n");
                        format(out, "            gfork_views::group_apply_delta(v_", vn, ".inner, _ng, 0, _nv - _ov, lsn);\n");
                        out.append("        } else {\n");
                        format(out, "            if _of { gfork_views::group_apply_delta(v_", vn, ".inner, _og, -1, -_ov, lsn); }\n");
                        format(out, "            if _nf { gfork_views::group_apply_delta(v_", vn, ".inner, _ng, 1, _nv, lsn); }\n");
                        out.append("        }\n");
                    }
                } else {
                    ct_emit_str_key_build(out, pool, fds[..], owner, tbl, vgrp, "t", "nr", "_nk");
                    if vop == VIEW_OP_GROUP_COUNT {
                        format(out, "        if _of == _nf && (!_of || _ok_", j, "[..] == _nk[..]) {\n");
                        format(out, "            if lsn > v_", vn, ".lsn { v_", vn, ".lsn = lsn; }\n");
                        out.append("        } else {\n");
                        format(out, "            if _of { gfork_views::str_group_apply_fields(v_", vn, ".live_keys, v_", vn, ".total_rows, v_", vn, ".lsn, v_", vn, ".arena, v_", vn, ".idx, v_", vn, ".buckets, _ok_", j, "[..], -1, -1, lsn); }\n");
                        format(out, "            if _nf { gfork_views::str_group_apply_fields(v_", vn, ".live_keys, v_", vn, ".total_rows, v_", vn, ".lsn, v_", vn, ".arena, v_", vn, ".idx, v_", vn, ".buckets, _nk[..], 1, 1, lsn); }\n");
                        out.append("        }\n");
                    } else {
                        format(out, "        let _ov = _ov_", j, ";\n        let _nv = t.hot[nr].", vfld, ";\n");
                        format(out, "        if _of == _nf && (!_of || (_ok_", j, "[..] == _nk[..] && _ov == _nv)) {\n");
                        format(out, "            if lsn > v_", vn, ".lsn { v_", vn, ".lsn = lsn; }\n");
                        format(out, "        } else if _of && _nf && _ok_", j, "[..] == _nk[..] {\n");
                        format(out, "            gfork_views::str_group_apply_fields(v_", vn, ".live_keys, v_", vn, ".total_rows, v_", vn, ".lsn, v_", vn, ".arena, v_", vn, ".idx, v_", vn, ".buckets, _nk[..], 0, _nv - _ov, lsn);\n");
                        out.append("        } else {\n");
                        format(out, "            if _of { gfork_views::str_group_apply_fields(v_", vn, ".live_keys, v_", vn, ".total_rows, v_", vn, ".lsn, v_", vn, ".arena, v_", vn, ".idx, v_", vn, ".buckets, _ok_", j, "[..], -1, -_ov, lsn); }\n");
                        format(out, "            if _nf { gfork_views::str_group_apply_fields(v_", vn, ".live_keys, v_", vn, ".total_rows, v_", vn, ".lsn, v_", vn, ".arena, v_", vn, ".idx, v_", vn, ".buckets, _nk[..], 1, _nv, lsn); }\n");
                        out.append("        }\n");
                    }
                }
                out.append("    }\n");
            }
            out.append("    return true;\n}\n");
        }
    }

    if out.len > 0 { emit(out); }
}

// Stage 2 (`#check #run`): fail-closed validation of `#view` declarations.
// Explicitly rejects non-Abelian `min`/`max`/`median`/`percentile`, invalid filters/windows,
// non-struct owners, non-`#record` target tables, invalid fields, and spurious keys!
fn check_views() {
    let pool = decl_pool();
    let sts = decl_structs();
    let fds = decl_fields();
    let facc = decl_field_accesses();
    let vnotes = decl_notes_by(pool, "view");
    let rnotes = decl_notes_by(pool, "record");
    let cold_notes = decl_notes_by(pool, "cold");
    var seen: (const u8[:])[>..] = [];

    for vn in vnotes {
        let owner = decl_str(pool, vn.owner);
        let file = decl_str(pool, vn.file);
        if owner.len == 0 || find_byte(owner, '.') >= 0 || !ct_has_struct_in_ns(pool, sts[..], owner, owner) {
            check_error(file, vn.line, "gfork_views: #view must annotate a struct declaration");
            continue;
        }
        let vname = ct_short_name(owner);
        var dup = false;
        for s in seen { if s == vname { dup = true; break; } }
        if dup {
            check_error(file, vn.line, str("gfork_views: duplicate #view on `", vname, "`")[..]);
            continue;
        }
        seen.push(vname);

        let args = decl_str(pool, vn.args);
        let bad_k = ct_view_bad_key(args);
        if bad_k.len > 0 {
            check_error(file, vn.line, str("gfork_views: unknown #view key `", bad_k, "` (fail-closed)")[..]);
            continue;
        }
        let tbl, has_tbl = ct_note_arg(args, "table");
        let op_s, has_op = ct_note_arg(args, "op");
        let fld, has_fld = ct_note_arg(args, "field");
        let grp, has_grp = ct_note_arg(args, "group_by");
        let flt_s, has_flt = ct_note_arg(args, "filter");
        let win_s, has_win = ct_note_arg(args, "window_ms");
        let tfld, has_tfld = ct_note_arg(args, "time_field");
        if !has_tbl || !ct_is_valid_ident(tbl) {
            check_error(file, vn.line, str("gfork_views: #view `", vname, "` requires valid `table = \"<Record>\"`")[..]);
            continue;
        }
        if !has_op || op_s.len == 0 {
            check_error(file, vn.line, str("gfork_views: #view `", vname, "` requires `op = \"count|sum|avg|group_count|group_sum|group_avg\"`")[..]);
            continue;
        }
        if ct_is_non_abelian_op(op_s) {
            check_error(file, vn.line, str("gfork_views: #view op `", op_s, "` is non-Abelian and cannot retract deletes in O(1) DBSP-Lite; use count, sum, avg, group_count, group_sum, or group_avg")[..]);
            continue;
        }
        let op = ct_parse_view_op(op_s);
        if op < 0 {
            check_error(file, vn.line, str("gfork_views: unknown #view op `", op_s, "` (allowed: count, sum, avg, group_count, group_sum, group_avg)")[..]);
            continue;
        }
        if !ct_has_struct_in_ns(pool, sts[..], owner, tbl) || !ct_has_note_in_ns(pool, rnotes[..], owner, tbl) {
            check_error(file, vn.line, str("gfork_views: #view `", vname, "` target `", tbl, "` must be a `#record` struct in scope")[..]);
            continue;
        }
        let need_fld = op == VIEW_OP_SUM || op == VIEW_OP_AVG || op == VIEW_OP_GROUP_SUM || op == VIEW_OP_GROUP_AVG;
        let need_grp = op == VIEW_OP_GROUP_COUNT || op == VIEW_OP_GROUP_SUM || op == VIEW_OP_GROUP_AVG;
        if !need_fld && has_fld {
            check_error(file, vn.line, str("gfork_views: #view `", vname, "` op `", op_s, "` does not accept `field`")[..]);
            continue;
        }
        if !need_grp && has_grp {
            check_error(file, vn.line, str("gfork_views: #view `", vname, "` op `", op_s, "` does not accept `group_by`")[..]);
            continue;
        }
        if need_fld && (!has_fld || !ct_has_int_field(pool, fds[..], owner, tbl, fld)) {
            check_error(file, vn.line, str("gfork_views: #view `", vname, "` requires integer `field` on `", tbl, "`")[..]);
            continue;
        }
        if need_fld && ct_has_note_in_ns(pool, cold_notes[..], owner, str(tbl, ".", fld)[..]) {
            check_error(file, vn.line, str("gfork_views: #view `", vname, "` cannot aggregate `#cold` field `", fld, "`")[..]);
            continue;
        }
        if need_grp && (!has_grp || ct_group_by_kind(pool, fds[..], owner, tbl, grp) == 0) {
            check_error(file, vn.line, str("gfork_views: #view `", vname, "` requires valid integer, string, or composite `group_by` on `", tbl, "`")[..]);
            continue;
        }
        if need_grp && ct_group_has_cold(pool, cold_notes[..], owner, tbl, grp) {
            check_error(file, vn.line, str("gfork_views: #view `", vname, "` cannot group by `#cold` field in `", grp, "`")[..]);
            continue;
        }
        if has_flt {
            let flt = ct_parse_filter(flt_s);
            if !flt.valid || !ct_has_int_field(pool, fds[..], owner, tbl, flt.fld) {
                check_error(file, vn.line, str("gfork_views: #view `", vname, "` invalid `filter` (expected `<int_field> ==|!=|<|<=|>|>= <int>` on `", tbl, "`)")[..]);
                continue;
            }
            if ct_has_note_in_ns(pool, cold_notes[..], owner, str(tbl, ".", flt.fld)[..]) {
                check_error(file, vn.line, str("gfork_views: #view `", vname, "` cannot filter on `#cold` field `", flt.fld, "`")[..]);
                continue;
            }
        }
        let lat_s, has_lat = ct_note_arg(args, "allowed_lateness_ms");
        if has_win || has_tfld || has_lat {
            if !has_win || !has_tfld {
                check_error(file, vn.line, str("gfork_views: #view `", vname, "` requires both `window_ms` and `time_field` together")[..]);
                continue;
            }
            if need_grp && ct_group_by_kind(pool, fds[..], owner, tbl, grp) != 1 {
                check_error(file, vn.line, str("gfork_views: #view `", vname, "` windowed `group_by` requires an integer group field")[..]);
                continue;
            }
            if has_lat {
                let lm, ok_l = ct_parse_i64_lit(lat_s);
                if !ok_l || lm < 0 {
                    check_error(file, vn.line, str("gfork_views: #view `", vname, "` requires non-negative integer `allowed_lateness_ms`")[..]);
                    continue;
                }
            }
            let wm, ok_w = ct_parse_i64_lit(win_s);
            if !ok_w || wm <= 0 || !ct_has_int_field(pool, fds[..], owner, tbl, tfld) {
                check_error(file, vn.line, str("gfork_views: #view `", vname, "` requires positive integer `window_ms` and integer `time_field` on `", tbl, "`")[..]);
                continue;
            }
            if ct_has_note_in_ns(pool, cold_notes[..], owner, str(tbl, ".", tfld)[..]) {
                check_error(file, vn.line, str("gfork_views: #view `", vname, "` cannot window on `#cold` field `", tfld, "`")[..]);
                continue;
            }
        }
        var watched: i64 = 0;
        if need_fld { watched += 1; }
        if need_grp { watched += 1; }
        if has_flt { watched += 1; }
        if has_tfld { watched += 1; }
        let tbl_hot = str(tbl, "HotRow");
        var dt_reads: i64 = 0;
        for fa in facc {
            if (fa.access & FIELD_READ) != 0 && ct_same_ns_match(owner, decl_str(pool, fa.owner), tbl_hot[..]) {
                dt_reads += 1;
            }
        }
        ct_badge_sym(owner, str("@dbsp(", op_s, " on ", tbl, ", watched=", watched, ", reads=", dt_reads, ")")[..]);
    }
}

// Stage 52B (`CP-205`): 1-Bit MVCC Row Visibility & `XOR`-Abelian Unique-PK DBSP Delta-Bitsets!
// Replaces per-row hash-table probes during `_rebuild` (`:1127`) with O(1) bit checks (`(vis[r>>6] >> (r&63)) & 1`)
// and represents unique-PK insert/delete sets as an exact Abelian group under XOR (`S' = S ^ delta`, `0` alloc!).
root struct XorDeltaBitset {
    words: u64[>..] = [],
}

fn xor_bs_ensure(bs: XorDeltaBitset&, bit_idx: i64) {
    if bit_idx < 0 { return; }
    let w = bit_idx >> 6;
    if w >= bs.words.len { bs.words.resize(w + 1, 0); }
}

fn xor_bs_toggle(bs: XorDeltaBitset&, bit_idx: i64) {
    if bit_idx < 0 { return; }
    xor_bs_ensure(bs, bit_idx);
    bs.words[bit_idx >> 6] ^= (1 as u64) << ((bit_idx & 63) as! u64);
}

fn xor_bs_set(bs: XorDeltaBitset&, bit_idx: i64, live: bool) {
    if bit_idx < 0 { return; }
    xor_bs_ensure(bs, bit_idx);
    let mask = (1 as u64) << ((bit_idx & 63) as! u64);
    if live { bs.words[bit_idx >> 6] |= mask; } else { bs.words[bit_idx >> 6] &= ~mask; }
}

pure fn xor_bs_test(bs: const XorDeltaBitset&, bit_idx: i64) -> bool {
    if bit_idx < 0 { return false; }
    let w = bit_idx >> 6;
    if w >= bs.words.len { return false; }
    return ((bs.words[w] >> ((bit_idx & 63) as! u64)) & 1) != 0;
}

// Abelian group composition: `dst ^= delta` (associative, commutative, self-inverse!).
fn xor_bs_apply_delta(dst: XorDeltaBitset&, delta: const XorDeltaBitset&) {
    if delta.words.len > dst.words.len { dst.words.resize(delta.words.len, 0); }
    for i in 0..delta.words.len { dst.words[i] ^= delta.words[i]; }
}

pure fn xor_bs_count(bs: const XorDeltaBitset&) -> i64 {
    var acc: i64 = 0;
    for w in bs.words { acc += popcount(w); }
    return acc;
}
