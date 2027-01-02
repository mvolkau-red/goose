// Stage 34A2: Clock-Independent Multi-VSR HA Consensus, Protocol-Aware LSE Online
// Chunk Repair, Continuous Background Checksum Scrubbing, Crash-Safe Deterministic
// Bit-Identical Compaction & `version_fence` Rolling Upgrades (formal spec in `stdlib/specs/gfork_vsr_spec.goose`).
//
// Uses Stage 32D `match role, msg.kind` 2-arg state-machine dispatch (1:1 isomorphic
// with `gfork_vsr` `@spec`), `time::MonoNs` (strictly immune to `WallSec` ±60s skew),
// `#align(128)` `CachePadded<u64>` counters, and integrates directly with `GforkCore`
// and opt-in `merkle_log::MerkleLog`.
import std, sim, time, binary, blake3, storage_sim, gfork_core, merkle_log, trace_ir, gfork_pack.riblt;

namespace gfork_vsr;

const MAX_REPLICAS: i64 = 6;

enum ReplicaRole {
    Normal,
    ViewChange,
    Recovering,
    Halted,
}

enum VsrMsgKind {
    Prepare,
    PrepareOk,
    Commit,
    StartViewChange,
    DoViewChange,
    StartView,
}

// Z3-verified consensus watermark invariant: committed op never exceeds prepared op.
sealed struct VsrLogState invariant self.commit_no <= self.op_no {
    view:       u64  = 0,
    op_no:      u64  = 0,
    commit_no:  u64  = 0,
    schema_ver: u32  = 1,
    halted:     bool = false,
}

fn vsr_state_advance_op(st: VsrLogState&, new_op: u64) -> bool {
    if new_op < st.op_no || st.halted { return false; }
    st = VsrLogState {
        view: st.view,
        op_no: new_op,
        commit_no: st.commit_no,
        schema_ver: st.schema_ver,
        halted: st.halted,
    };
    return true;
}

fn vsr_state_rollback_op(st: VsrLogState&, new_op: u64) -> bool {
    if new_op < st.commit_no || new_op > st.op_no || st.halted { return false; }
    st = VsrLogState {
        view: st.view,
        op_no: new_op,
        commit_no: st.commit_no,
        schema_ver: st.schema_ver,
        halted: st.halted,
    };
    return true;
}

fn vsr_state_advance_commit(st: VsrLogState&, new_commit: u64) -> bool {
    if new_commit < st.commit_no || new_commit > st.op_no || st.halted { return false; }
    st = VsrLogState {
        view: st.view,
        op_no: st.op_no,
        commit_no: new_commit,
        schema_ver: st.schema_ver,
        halted: st.halted,
    };
    return true;
}

fn vsr_state_set_view(st: VsrLogState&, new_view: u64) -> bool {
    if new_view < st.view || st.halted { return false; }
    st = VsrLogState {
        view: new_view,
        op_no: st.op_no,
        commit_no: st.commit_no,
        schema_ver: st.schema_ver,
        halted: st.halted,
    };
    return true;
}

fn vsr_state_set_schema(st: VsrLogState&, new_ver: u32) {
    st = VsrLogState {
        view: st.view,
        op_no: st.op_no,
        commit_no: st.commit_no,
        schema_ver: new_ver,
        halted: st.halted,
    };
}

fn vsr_state_halt(st: VsrLogState&) {
    st = VsrLogState {
        view: st.view,
        op_no: st.op_no,
        commit_no: st.commit_no,
        schema_ver: st.schema_ver,
        halted: true,
    };
}

pure fn quorum_size(n_replicas: i64) -> i64 {
    return (n_replicas / 2) + 1;
}

pure fn primary_of(view: u64, n_replicas: i64) -> i64 {
    if n_replicas <= 0 { return 0; }
    return (view % (n_replicas as! u64)) as i64;
}

// Primary selection supporting `2+2+1` Cross-Region Stretch VSR (`witness_mask != 0`):
// skips witness replicas so a lightweight witness votes in every quorum (`RPO = 0`) without ever leading!
pure fn primary_of_cluster(view: u64, n_replicas: i64, witness_mask: u64) -> i64 {
    if n_replicas <= 0 { return 0; }
    if witness_mask == 0 { return primary_of(view, n_replicas); }
    var elig: i64[MAX_REPLICAS] = [0; MAX_REPLICAS];
    var ne: i64 = 0;
    for i in 0..min(n_replicas, MAX_REPLICAS) {
        if ((witness_mask >> (i as! u64)) & 1) == 0 {
            elig[ne] = i;
            ne += 1;
        }
    }
    if ne <= 0 { return primary_of(view, n_replicas); }
    return elig[(view % (ne as! u64)) as i64];
}

const VSR_META_MAGIC: u32 = 0x4D525356; // "VSRM"
const VSR_META_BYTES: i64 = 69;
const VSR_OP_HDR:     i64 = 43;
const LEDGER_TID:     u8  = 40;         // Matches `gfork_ledger::LEDGER_TABLE_ID` (strict LSN order on compaction!)

struct VsrOp {
    op_no:        u64  = 0,
    view:         u64  = 0,
    commit_ts:    u64  = 0, // Stage 39A Ceiling 5: strictly monotonic primary-assigned commit timestamp
    schema_ver:   u32  = 1,
    is_fence:     bool = false,
    target_ver:   u32  = 1,
    op_kind:      u8   = gfork_core::OP_PUT,
    table_id:     u8   = 0,
    k_off:        i64  = 0,
    k_len:        i64  = 0,
    v_off:        i64  = 0,
    v_len:        i64  = 0,
    prev_crc:     u32  = 0,
    frame_crc:    u32  = 0,
}

struct VsrMsg {
    kind:             VsrMsgKind = VsrMsgKind.Prepare,
    from_id:          i64        = 0,
    to_id:            i64        = 0,
    view:             u64        = 0,
    last_normal_view: u64        = 0,
    op_no:            u64        = 0,
    commit_no:        u64        = 0,
    commit_ts:        u64        = 0, // Stage 39A Ceiling 5: strictly monotonic batch/op timestamp
    schema_ver:       u32        = 1,
    is_fence:         bool       = false,
    target_ver:       u32        = 1,
    op_kind:          u8         = gfork_core::OP_PUT,
    table_id:         u8         = 0,
    k_off:            i64        = 0,
    k_len:            i64        = 0,
    v_off:            i64        = 0,
    v_len:            i64        = 0,
}

// Deterministic fault-injecting cluster message bus (supports asymmetric partitions,
// drops, duplication, and reordering inside `goose sim`).
root struct VsrNet {
    n_replicas:   i64            = 3,
    blocked:      bool[36]       = [false; 36], // blocked[from * 6 + to]
    rtt_ms:       i64[36]        = [0; 36],     // Stage 41D: per-link RTT (ms, rtt_ms[from * 6 + to])
    drop_ppm:     i64            = 0,
    dup_ppm:      i64            = 0,
    queue:        VsrMsg[>..]    = [],
    arena:        u8[>..]        = [],
    sent_count:   u64            = 0,
    dropped_cnt:  u64            = 0,
    total_rtt_ms: i64            = 0,
}

fn net_init(net: VsrNet&, n_replicas: i64) {
    assert(n_replicas >= 3 && n_replicas <= MAX_REPLICAS);
    net.n_replicas = n_replicas;
    for i in 0..36 {
        net.blocked[i] = false;
        net.rtt_ms[i] = 0;
    }
    net.drop_ppm = 0;
    net.dup_ppm = 0;
    net.queue.clear();
    net.arena.clear();
    net.sent_count = 0;
    net.dropped_cnt = 0;
    net.total_rtt_ms = 0;
}

fn net_set_rtt(net: VsrNet&, from_id: i64, to_id: i64, rtt_ms: i64) {
    if from_id >= 0 && from_id < MAX_REPLICAS && to_id >= 0 && to_id < MAX_REPLICAS {
        net.rtt_ms[from_id * MAX_REPLICAS + to_id] = clamp(rtt_ms, 0, 60000);
    }
}

pure fn net_link_rtt(net: const VsrNet&, from_id: i64, to_id: i64) -> i64 {
    if from_id < 0 || from_id >= MAX_REPLICAS || to_id < 0 || to_id >= MAX_REPLICAS { return 0; }
    return net.rtt_ms[from_id * MAX_REPLICAS + to_id];
}

fn net_set_link(net: VsrNet&, from_id: i64, to_id: i64, blocked: bool) {
    if from_id >= 0 && from_id < MAX_REPLICAS && to_id >= 0 && to_id < MAX_REPLICAS {
        net.blocked[from_id * MAX_REPLICAS + to_id] = blocked;
    }
}

fn net_isolate(net: VsrNet&, node_id: i64, isolated: bool) {
    for i in 0..net.n_replicas {
        if i == node_id { continue; }
        net_set_link(net, node_id, i, isolated);
        net_set_link(net, i, node_id, isolated);
    }
}

fn net_heal_all(net: VsrNet&) {
    for i in 0..36 { net.blocked[i] = false; }
}

fn net_send(net: VsrNet&, s: sim::Sim&, msg_in: VsrMsg, key: const u8[:], val: const u8[:]) {
    if msg_in.from_id < 0 || msg_in.from_id >= net.n_replicas || msg_in.from_id >= MAX_REPLICAS ||
       msg_in.to_id < 0 || msg_in.to_id >= net.n_replicas || msg_in.to_id >= MAX_REPLICAS ||
       msg_in.from_id == msg_in.to_id {
        return;
    }
    net.sent_count += 1;
    if net.blocked[msg_in.from_id * MAX_REPLICAS + msg_in.to_id] {
        net.dropped_cnt += 1;
        return;
    }
    if net.drop_ppm > 0 && sim::next_range(s, 0, 1000000) < net.drop_ppm {
        net.dropped_cnt += 1;
        return;
    }
    let link_rtt = clamp(net.rtt_ms[msg_in.from_id * MAX_REPLICAS + msg_in.to_id], 0, 60000);
    var m = msg_in;
    if link_rtt > 0 {
        let one_way = (link_rtt + 1) / 2;
        net.total_rtt_ms += one_way;
    }
    m.k_off = net.arena.len;
    m.k_len = key.len;
    net.arena.append(key);
    m.v_off = net.arena.len;
    m.v_len = val.len;
    net.arena.append(val);
    net.queue.push(m);
    if net.dup_ppm > 0 && sim::next_range(s, 0, 1000000) < net.dup_ppm {
        net.queue.push(m);
    }
}

// ============================================================================
// 1. VSR Replica State Machine (CachePadded counters + MonoNs timers)
// ============================================================================

root struct VsrReplica {
    id:                     i64                 = 0,
    n_replicas:             i64                 = 3,
    max_supported_ver:      u32                 = 2,
    role:                   ReplicaRole         = ReplicaRole.Normal,
    state:                  VsrLogState         = VsrLogState {},
    last_normal_view:       u64                 = 0,
    applied_no:             u64                 = 0,
    log_base_op:            u64                 = 0, // Stage 39A Ceiling 4: compacted prefix floor (`ops[i]` holds `op_no = log_base_op + i + 1`)
    log_base_crc:           u32                 = 0, // CRC32C at `log_base_op` (restored on rollback to `keep == 0`)
    log_base_commit_ts:     u64                 = 0, // Max `commit_ts` across compacted prefix (restored on rollback)
    last_commit_ts:         u64                 = 0, // Stage 39A Ceiling 5: strictly monotonic commit_ts watermark
    last_crc:               u32                 = 0,
    last_heartbeat_mono:    time::MonoNs        = time::MonoNs { ns: 0 },
    last_quorum_ack_mono:   time::MonoNs        = time::MonoNs { ns: 0 }, // Updated ONLY on view-current quorum ack (linearizable ReadIndex lease!)
    view_change_timeout_ms: i64                 = 500,

    // View-change quorum & post-sync completion tracking.
    svc_mask:               u64                 = 0,
    dvc_mask:               u64                 = 0,
    dvc_best_normal_view:   u64                 = 0,
    dvc_best_op_no:         u64                 = 0,
    dvc_best_from:          i64                 = 0,
    dvc_max_commit:         u64                 = 0,
    dvc_pending_start_view: bool                = false,
    pending_sync_commit:    u64                 = 0,

    // Prepare log + per-op PrepareOk ack bitmasks.
    ops:                    VsrOp[>..]          = [],
    op_ack_masks:           u64[>..]            = [],
    op_arena:               u8[>..]             = [],

    // Scrubbing, online LSE repair & consensus metrics (#align(128) counters).
    scrub_cursor:           i64                 = 0,
    scrub_checks:           CachePadded<u64>    = CachePadded<u64> { val: 0 },
    scrub_errors:           CachePadded<u64>    = CachePadded<u64> { val: 0 },
    repairs_completed:      CachePadded<u64>    = CachePadded<u64> { val: 0 },
    view_changes:           CachePadded<u64>    = CachePadded<u64> { val: 0 },
    tamper_evident:         bool                = false,
    durable_prepare:        bool                = false, // Stage 41B: persist view/ops to TX_TABLE_ID + fdatasync BEFORE PrepareOk!
    is_witness:             bool                = false, // Stage 41B: `2+2+1` Stretch VSR witness (quorum voter, never primary, skips KV apply)
    witness_mask:           u64                 = 0,     // Bitmask of witness replica IDs in `2+2+1` cluster
    defer_apply:            bool                = false, // Step 46-0 (`CP-156`): defer commit apply so caller drives `apply_committed_with` via single `applied_no` watermark!
    fence_require_all:      bool                = false, // Stage 46B: require 100% replica PrepareOk (`r.n_replicas`) before committing a `version_fence`!
}

fn replica_init(r: VsrReplica&, id: i64, n_replicas: i64, max_supported_ver: u32 = 2,
                tamper_evident: bool = false, init_mono: time::MonoNs = time::MonoNs { ns: 0 }) {
    assert(id >= 0 && id < n_replicas && n_replicas >= 3 && n_replicas <= MAX_REPLICAS);
    r.id = id;
    r.n_replicas = n_replicas;
    r.max_supported_ver = max_supported_ver;
    r.role = ReplicaRole.Normal;
    r.state = VsrLogState {};
    r.last_normal_view = 0;
    r.applied_no = 0;
    r.log_base_op = 0;
    r.log_base_crc = 0;
    r.log_base_commit_ts = 0;
    r.last_commit_ts = 0;
    r.last_crc = 0;
    r.last_heartbeat_mono = init_mono;
    r.view_change_timeout_ms = 500;
    r.svc_mask = 0;
    r.dvc_mask = 0;
    r.dvc_best_normal_view = 0;
    r.dvc_best_op_no = 0;
    r.dvc_best_from = id;
    r.dvc_max_commit = 0;
    r.dvc_pending_start_view = false;
    r.pending_sync_commit = 0;
    r.ops.clear();
    r.op_ack_masks.clear();
    r.op_arena.clear();
    r.scrub_cursor = 0;
    r.scrub_checks.val = 0;
    r.scrub_errors.val = 0;
    r.repairs_completed.val = 0;
    r.view_changes.val = 0;
    r.tamper_evident = tamper_evident;
    r.durable_prepare = true; // Stage 53B (95/5 safe default): persist view + ops via fdatasync BEFORE PrepareOk!
    r.is_witness = false;
    r.witness_mask = 0;
    r.fence_require_all = false;
}

// Explicit volatile in-RAM initializer for pure simulation/memory-only unit tests (5% unblock).
fn replica_init_mem(r: VsrReplica&, id: i64, n_replicas: i64, max_supported_ver: u32 = 2,
                    tamper_evident: bool = false, init_mono: time::MonoNs = time::MonoNs { ns: 0 }) {
    replica_init(r, id, n_replicas, max_supported_ver, tamper_evident, init_mono);
    r.durable_prepare = false;
}

// Durable / Stretch `2+2+1` initializer: persists view + prepared ops via `fdatasync` BEFORE `PrepareOk`!
fn replica_init_durable(r: VsrReplica&, id: i64, n_replicas: i64, max_supported_ver: u32 = 2,
                        tamper_evident: bool = false, is_witness: bool = false, witness_mask: u64 = 0,
                        init_mono: time::MonoNs = time::MonoNs { ns: 0 }) {
    replica_init(r, id, n_replicas, max_supported_ver, tamper_evident, init_mono);
    r.durable_prepare = true;
    r.is_witness = is_witness;
    r.witness_mask = witness_mask | (if is_witness { (1 as u64) << (id as! u64) } else { 0 });
}

pure fn is_primary(r: const VsrReplica&) -> bool {
    return match r.role {
        .Normal => !r.state.halted && !r.is_witness && primary_of_cluster(r.state.view, r.n_replicas, r.witness_mask) == r.id,
        _       => false,
    };
}

// Ensures WAL space by freezing warm -> flushing cold -> rotating WAL when tail nears `effective_wal_cap`.
fn vsr_ensure_wal_space<D>(core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&, needed_bytes: i64) -> bool {
    let wal_cap = gfork_core::effective_wal_cap(core);
    if needed_bytes <= 0 || needed_bytes > wal_cap { return false; }
    if (core.wal_tail_off as i64) + needed_bytes <= wal_cap { return true; }
    gfork_core::freeze_warm(core);
    if !gfork_core::flush_cold(core, dev, s) { return false; }
    return gfork_core::rotate_wal(core, dev, s);
}

fn encode_vsr_meta(r: const VsrReplica&, out: u8[>..]&) {
    out.clear();
    out.resize(VSR_META_BYTES, 0);
    binary::put_u32le(out[..], 0, VSR_META_MAGIC);
    binary::put_u64le(out[..], 4, r.state.view);
    binary::put_u64le(out[..], 12, r.last_normal_view);
    binary::put_u64le(out[..], 20, r.state.op_no);
    binary::put_u64le(out[..], 28, r.state.commit_no);
    binary::put_u64le(out[..], 36, r.applied_no);
    binary::put_u32le(out[..], 44, r.state.schema_ver);
    out[48] = (if r.is_witness { 1 } else { 0 }) | (if r.fence_require_all { 2 } else { 0 });
    binary::put_u64le(out[..], 49, r.log_base_op);
    binary::put_u32le(out[..], 57, r.log_base_crc);
    binary::put_u64le(out[..], 61, r.log_base_commit_ts);
}

fn encode_vsr_op_rec(op: const VsrOp&, key: const u8[:], val: const u8[:], out: u8[>..]&) {
    out.clear();
    out.resize(VSR_OP_HDR, 0);
    binary::put_u64le(out[..], 0, op.op_no);
    binary::put_u64le(out[..], 8, op.view);
    binary::put_u64le(out[..], 16, op.commit_ts);
    binary::put_u32le(out[..], 24, op.schema_ver);
    binary::put_u32le(out[..], 28, op.target_ver);
    out[32] = if op.is_fence { 1 } else { 0 };
    out[33] = op.op_kind;
    out[34] = op.table_id;
    binary::put_u32le(out[..], 35, key.len as! u32);
    binary::put_u32le(out[..], 39, val.len as! u32);
    if key.len > 0 { out.append(key); }
    if val.len > 0 { out.append(val); }
}

// Durably persists VSR view/commit/applied metadata to `TX_TABLE_ID = 62` (`fdatasync`).
fn vsr_persist_meta<D>(r: const VsrReplica&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&) -> bool {
    var meta: u8[>..] = [];
    encode_vsr_meta(r, meta);
    let need = gfork_core::align_page_up(gfork_core::WAL_PAGE_HDR + gfork_core::WAL_REC_HDR + 9 + meta.len);
    if !vsr_ensure_wal_space(core, dev, s, need) { return false; }
    let _, ok = gfork_core::put(core, dev, s, gfork_core::TX_TABLE_ID, "_vsr/meta", meta[..], r.state.op_no);
    return ok;
}

// Durably persists a single prepared VSR op record to `TX_TABLE_ID = 62` without updating `_vsr/meta`
// (used during multi-op sync so `_vsr/meta` never advertises ops not yet on disk!).
fn vsr_persist_op_only<D>(core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                          op: const VsrOp&, key: const u8[:], val: const u8[:]) -> bool {
    var op_val: u8[>..] = [];
    encode_vsr_op_rec(op, key, val, op_val);
    let op_k = str("_vsr/op/", op.op_no);
    let need = gfork_core::align_page_up(gfork_core::WAL_PAGE_HDR + gfork_core::WAL_REC_HDR + op_k.len + op_val.len);
    if !vsr_ensure_wal_space(core, dev, s, need) { return false; }
    let _, ok = gfork_core::put(core, dev, s, gfork_core::TX_TABLE_ID, op_k[..], op_val[..], op.op_no);
    return ok;
}

// Durably persists a prepared VSR op + updated metadata in ONE atomic `fdatasync` WAL batch BEFORE `PrepareOk`!
fn vsr_persist_prepare<D>(r: const VsrReplica&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                          op: const VsrOp&, key: const u8[:], val: const u8[:]) -> bool {
    var op_val: u8[>..] = [];
    encode_vsr_op_rec(op, key, val, op_val);
    var meta: u8[>..] = [];
    encode_vsr_meta(r, meta);
    let op_k = str("_vsr/op/", op.op_no);
    let need = gfork_core::align_page_up(gfork_core::WAL_PAGE_HDR + gfork_core::WAL_REC_HDR + op_k.len + op_val.len) +
               gfork_core::align_page_up(gfork_core::WAL_PAGE_HDR + gfork_core::WAL_REC_HDR + 9 + meta.len);
    if !vsr_ensure_wal_space(core, dev, s, need) { return false; }
    let e1 = gfork_core::enqueue_put(core, 0, gfork_core::TX_TABLE_ID, op_k[..], op_val[..], op.op_no);
    let e2 = e1 && gfork_core::enqueue_put(core, 0, gfork_core::TX_TABLE_ID, "_vsr/meta", meta[..], op.op_no);
    if !e2 {
        gfork_core::init_workers(core);
        return false;
    }
    let cr = gfork_core::commit_batch(core, dev, s);
    return cr.ok;
}

// Crash-recovers a durable VSR replica from recovered `GforkCore` (`TX_TABLE_ID = 62`), restoring
// `view`, `last_normal_view`, `op_no`, `commit_no`, `applied_no`, `schema_ver`, and all prepared `ops[]`!
fn vsr_recover<D>(r: VsrReplica&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                  id: i64, n_replicas: i64, max_supported_ver: u32 = 2,
                  tamper_evident: bool = false, is_witness: bool = false, witness_mask: u64 = 0,
                  init_mono: time::MonoNs = time::MonoNs { ns: 0 }) -> bool {
    replica_init_durable(r, id, n_replicas, max_supported_ver, tamper_evident, is_witness, witness_mask, init_mono);
    var meta: u8[>..] = [];
    let found, ok_g = gfork_core::get(core, dev, s, gfork_core::TX_TABLE_ID, "_vsr/meta", meta);
    if !ok_g { return false; }
    if !found { return true; } // Clean fresh node with no prior VSR state yet.
    if meta.len != VSR_META_BYTES || binary::u32le(meta[..], 0) != VSR_META_MAGIC { return false; }
    let saved_view = binary::u64le(meta[..], 4);
    let saved_lnv = binary::u64le(meta[..], 12);
    let saved_op = binary::u64le(meta[..], 20);
    let saved_commit = binary::u64le(meta[..], 28);
    let saved_applied = binary::u64le(meta[..], 36);
    let saved_sver = binary::u32le(meta[..], 44);
    let saved_wit = (meta[48] & 1) != 0;
    let saved_fall = (meta[48] & 2) != 0;
    let saved_base_op = binary::u64le(meta[..], 49);
    let saved_base_crc = binary::u32le(meta[..], 57);
    let saved_base_cts = binary::u64le(meta[..], 61);
    if saved_sver > max_supported_ver { return false; }
    if saved_lnv > saved_view || saved_commit > saved_op || saved_applied > saved_commit || saved_base_op > saved_applied { return false; }
    let _ = vsr_state_set_view(r.state, saved_view);
    vsr_state_set_schema(r.state, saved_sver);
    r.last_normal_view = saved_lnv;
    r.is_witness = is_witness || saved_wit;
    r.fence_require_all = saved_fall;
    if r.is_witness { r.witness_mask |= (1 as u64) << (id as! u64); }
    r.log_base_op = saved_base_op;
    r.log_base_crc = saved_base_crc;
    r.log_base_commit_ts = saved_base_cts;
    r.last_crc = saved_base_crc;
    r.last_commit_ts = saved_base_cts;
    if saved_base_op > 0 {
        let _ = vsr_state_advance_op(r.state, saved_base_op);
        let _ = vsr_state_advance_commit(r.state, saved_base_op);
    }

    // Replay all durable prepared ops `(log_base_op .. saved_op]`!
    var raw: u8[>..] = [];
    var n: u64 = saved_base_op + 1;
    while n <= saved_op {
        let ok_k = str("_vsr/op/", n);
        raw.clear();
        let f_op, ok_op = gfork_core::get(core, dev, s, gfork_core::TX_TABLE_ID, ok_k[..], raw);
        if !ok_op || !f_op || raw.len < VSR_OP_HDR { return false; }
        let on = binary::u64le(raw[..], 0);
        let ov = binary::u64le(raw[..], 8);
        let ots = binary::u64le(raw[..], 16);
        let osver = binary::u32le(raw[..], 24);
        let otver = binary::u32le(raw[..], 28);
        let o_f = raw[32] != 0;
        let o_k = raw[33];
        let o_t = raw[34];
        let kl = binary::u32le(raw[..], 35) as i64;
        let vl = binary::u32le(raw[..], 39) as i64;
        if on != n || VSR_OP_HDR + kl + vl != raw.len { return false; }
        if o_f && otver > max_supported_ver { return false; }
        if !append_vsr_op(r, on, ov, osver, o_f, otver, o_k, o_t,
                          raw[VSR_OP_HDR..VSR_OP_HDR + kl], raw[VSR_OP_HDR + kl..], ots) {
            return false;
        }
        n += 1;
    }
    if saved_commit > 0 {
        let _ = vsr_state_advance_commit(r.state, saved_commit);
    }
    r.applied_no = saved_applied;
    // Stage 43D (`CP-127b`): Under 1x-payload-write `durable_prepare`, payloads live once in `_vsr/op/<n>`
    // and `_vsr/meta` holds the durable commit watermark; re-materialize `(saved_base_op..saved_applied]`
    // into `core`'s in-memory hot index so user reads see all committed ops while uncommitted ops stay hidden!
    if !r.is_witness && saved_applied > saved_base_op {
        var mi = saved_base_op;
        while mi < saved_applied {
            let idx = (mi - r.log_base_op) as i64;
            if idx >= 0 && idx < r.ops.len {
                let mop = r.ops[idx];
                if !mop.is_fence {
                    let mk = r.op_arena[mop.k_off..mop.k_off + mop.k_len];
                    let mv = r.op_arena[mop.v_off..mop.v_off + mop.v_len];
                    let mts = if mop.commit_ts > 0 { mop.commit_ts } else { mop.op_no };
                    gfork_core::apply_entry_mem(core, mop.op_kind, mop.table_id, mk, mv, core.bounds.tail, mts);
                }
            }
            mi += 1;
        }
    }
    if saved_view > saved_lnv {
        r.role = ReplicaRole.ViewChange;
        r.svc_mask = (1 as u64) << (r.id as! u64);
        r.dvc_mask = 0;
        r.dvc_best_normal_view = saved_lnv;
        r.dvc_best_op_no = r.state.op_no;
        r.dvc_best_from = r.id;
        r.dvc_max_commit = r.state.commit_no;
    }
    return true;
}

// Length-framed CRC32C over op header (incl. commit_ts) + key + val (collision-free across (k, v) splits).
fn op_frame_crc(prev_crc: u32, op_no: u64, view: u64, commit_ts: u64, schema_ver: u32,
                is_fence: bool, target_ver: u32, op_kind: u8, table_id: u8,
                key: const u8[:], val: const u8[:]) -> u32 {
    var hdr: u8[43] = [0; 43];
    binary::put_u64le(hdr[..], 0, op_no);
    binary::put_u64le(hdr[..], 8, view);
    binary::put_u64le(hdr[..], 16, commit_ts);
    binary::put_u32le(hdr[..], 24, schema_ver);
    hdr[28] = if is_fence { 1 } else { 0 };
    binary::put_u32le(hdr[..], 29, target_ver);
    hdr[33] = op_kind;
    hdr[34] = table_id;
    binary::put_u32le(hdr[..], 35, key.len as! u32);
    binary::put_u32le(hdr[..], 39, val.len as! u32);
    var c = crc32c(hdr[..], prev_crc);
    if key.len > 0 { c = crc32c(key, c); }
    if val.len > 0 { c = crc32c(val, c); }
    return c;
}

fn append_vsr_op(r: VsrReplica&, op_no: u64, view: u64, schema_ver: u32,
                 is_fence: bool, target_ver: u32, op_kind: u8, table_id: u8,
                 key: const u8[:], val: const u8[:], commit_ts: u64 = 0) -> bool {
    if op_no != r.state.op_no + 1 || r.state.halted { return false; }
    if commit_ts > 0 && commit_ts <= r.last_commit_ts { return false; }
    if !is_fence {
        if table_id >= gfork_core::CURSOR_TABLE_ID || key.len > 65535 ||
           gfork_core::WAL_REC_HDR + key.len + val.len > gfork_core::MAX_WAL_FRAME_BYTES - gfork_core::WAL_PAGE_HDR {
            return false;
        }
    }
    let ko = r.op_arena.len;
    r.op_arena.append(key);
    let vo = r.op_arena.len;
    r.op_arena.append(val);
    let fcrc = op_frame_crc(r.last_crc, op_no, view, commit_ts, schema_ver, is_fence, target_ver, op_kind, table_id, key, val);
    r.ops.push(VsrOp {
        op_no: op_no,
        view: view,
        commit_ts: commit_ts,
        schema_ver: schema_ver,
        is_fence: is_fence,
        target_ver: target_ver,
        op_kind: op_kind,
        table_id: table_id,
        k_off: ko,
        k_len: key.len,
        v_off: vo,
        v_len: val.len,
        prev_crc: r.last_crc,
        frame_crc: fcrc,
    });
    r.op_ack_masks.push((1 as u64) << (r.id as! u64));
    r.last_crc = fcrc;
    if commit_ts > r.last_commit_ts { r.last_commit_ts = commit_ts; }
    return vsr_state_advance_op(r.state, op_no);
}

// Stage 39A Ceiling 4: Bounded `ops`/`op_ack_masks`/`op_arena` compaction strictly for committed &
// applied prefix `up_to_op <= min(r.applied_no, r.state.commit_no)` (0 RAM leak on sustained ledger load!).
fn truncate_log_inner(r: VsrReplica&, up_to_op: u64) -> bool {
    if r.state.halted || up_to_op <= r.log_base_op { return false; }
    let max_safe = min(r.applied_no, r.state.commit_no);
    let target = min(up_to_op, max_safe);
    if target <= r.log_base_op { return false; }
    let drop_cnt = (target - r.log_base_op) as i64;
    if drop_cnt <= 0 || drop_cnt > r.ops.len { return false; }
    for di in 0..drop_cnt {
        if r.ops[di].commit_ts > r.log_base_commit_ts {
            r.log_base_commit_ts = r.ops[di].commit_ts;
        }
    }
    r.log_base_crc = r.ops[drop_cnt - 1].frame_crc;
    let rem = r.ops.len - drop_cnt;
    if rem == 0 {
        r.ops.clear();
        r.op_ack_masks.clear();
        r.op_arena.clear();
        r.log_base_op = target;
        return true;
    }
    let first_keep = r.ops[drop_cnt];
    let byte_drop = first_keep.k_off;
    for i in 0..rem {
        var op = r.ops[drop_cnt + i];
        op.k_off -= byte_drop;
        op.v_off -= byte_drop;
        r.ops[i] = op;
        r.op_ack_masks[i] = r.op_ack_masks[drop_cnt + i];
    }
    r.ops.pop_n(drop_cnt);
    r.op_ack_masks.pop_n(drop_cnt);
    if byte_drop > 0 {
        let arena_rem = r.op_arena.len - byte_drop;
        for i in 0..arena_rem { r.op_arena[i] = r.op_arena[byte_drop + i]; }
        r.op_arena.pop_n(byte_drop);
    }
    r.log_base_op = target;
    return true;
}

// Fail-closed under 1x `durable_prepare`: callers must use `truncate_log_durable` so `core` hot state
// is flushed to cold disk segments BEFORE advancing `log_base_op` past `_vsr/op/*`!
fn truncate_log(r: VsrReplica&, up_to_op: u64) -> bool {
    if r.durable_prepare { return false; }
    return truncate_log_inner(r, up_to_op);
}

// Linearizable `ReadIndex` / leader-lease readiness check: requires active `.Normal` primary
// with a fresh view-current **quorum ack** (`last_quorum_ack_mono`, NEVER refreshed by self-heartbeats!).
pure fn vsr_read_index_ready(r: const VsrReplica&, now_m: time::MonoNs) -> bool {
    if !is_primary(r) || r.state.halted { return false; }
    let is_norm = match r.role { .Normal => true, _ => false };
    if !is_norm || r.last_quorum_ack_mono.ns <= 0 { return false; }
    let lease_ms = max(1, r.view_change_timeout_ms / 2);
    return time::mono_elapsed_ms(now_m, r.last_quorum_ack_mono) < lease_ms;
}

// Transitions a restarting replica into explicit `.Recovering` role until it syncs from a quorum/primary.
fn vsr_enter_recovering(r: VsrReplica&) {
    if !r.state.halted {
        r.role = ReplicaRole.Recovering;
    }
}

// Crash-safe durable log compaction for 1x `durable_prepare`: flushes materialized `core` hot state
// into durable cold segments FIRST, compacts `r.ops`, persists updated `_vsr/meta` (`log_base_op`)
// BEFORE deleting compacted `_vsr/op/*` entries so a mid-GC crash never corrupts recovery!
fn truncate_log_durable<D>(r: VsrReplica&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                           up_to_op: u64) -> bool {
    if r.state.halted || up_to_op <= r.log_base_op { return false; }
    let old_base = r.log_base_op;
    if r.durable_prepare {
        gfork_core::freeze_warm(core);
        if !gfork_core::flush_cold(core, dev, s) { return false; }
    }
    if !truncate_log_inner(r, up_to_op) { return false; }
    if r.durable_prepare {
        // Persist updated `log_base_op` in `_vsr/meta` FIRST so recovery never expects deleted `_vsr/op/*`!
        if !vsr_persist_meta(r, core, dev, s) { safe_halt(r); return false; }
        var op_i = old_base + 1;
        while op_i <= r.log_base_op {
            let ok_k = str("_vsr/op/", op_i);
            let _, ok_d = gfork_core::del(core, dev, s, gfork_core::TX_TABLE_ID, ok_k[..], op_i);
            if !ok_d { safe_halt(r); return false; }
            op_i += 1;
        }
    }
    return true;
}

fn safe_halt(r: VsrReplica&) {
    r.role = ReplicaRole.Halted;
    vsr_state_halt(r.state);
}

fn flush_apply_batch<D>(r: VsrReplica&, core: gfork_core::GforkCore&, dev: D&,
                        mlog: merkle_log::MerkleLog&, s: sim::Sim&,
                        batch_hasher: blake3::Hasher&) -> bool {
    let cr = gfork_core::commit_batch(core, dev, s);
    if !cr.ok {
        safe_halt(r);
        return false;
    }
    if r.tamper_evident {
        var bd: u8[32] = [0; 32];
        blake3::finalize(batch_hasher, bd);
        if !merkle_log::append_batch(mlog, cr.last_lsn, bd) {
            safe_halt(r);
            return false;
        }
        blake3::init(batch_hasher);
    }
    return true;
}

// Applies committed VSR ops `(applied_no .. commit_no]` deterministically into `GforkCore`,
// invoking `F(op_kind, table_id, op_no, commit_ts, key, val)` for each applied op (so `gfork_node`
// keeps `GforkKV` in sync!) and fusing `_vsr/meta` into the final commit batch when space permits!
fn apply_committed_with<D, F>(r: VsrReplica&, core: gfork_core::GforkCore&, dev: D&,
                              mlog: merkle_log::MerkleLog&, s: sim::Sim&) -> bool {
    if r.state.halted { return false; }
    // Lightweight `2+2+1` Witness replica: advances `applied_no` & persists metadata without materializing KV payloads!
    if r.is_witness {
        while r.applied_no < r.state.commit_no {
            if r.applied_no < r.log_base_op { return false; }
            let idx = (r.applied_no - r.log_base_op) as i64;
            if idx >= r.ops.len { return false; }
            let op = r.ops[idx];
            if op.is_fence {
                if op.target_ver > r.max_supported_ver { safe_halt(r); return false; }
                vsr_state_set_schema(r.state, op.target_ver);
            }
            r.applied_no += 1;
        }
        if r.durable_prepare && !vsr_persist_meta(r, core, dev, s) { safe_halt(r); return false; }
        return true;
    }
    // Stage 43D (`CP-127b`): True 1x payload write on `Prepare` + compact 69 B `_vsr/meta` commit watermark!
    // When `durable_prepare == true`, every op payload was ALREADY fsynced once under `_vsr/op/<op_no>`;
    // on `Commit`, advance `applied_no`, persist ONLY the 69 B `_vsr/meta` watermark (1 WAL frame!),
    // then materialize committed user entries into `core` in-memory + fire state-machine callback `F`!
    if r.durable_prepare {
        let start_applied = r.applied_no;
        var batch_hasher = blake3::Hasher {};
        blake3::init(batch_hasher);
        var hashed_any = false;
        var incomplete = false;
        while r.applied_no < r.state.commit_no {
            if r.applied_no < r.log_base_op { incomplete = true; break; }
            let idx = (r.applied_no - r.log_base_op) as i64;
            if idx >= r.ops.len { incomplete = true; break; }
            let op = r.ops[idx];
            if op.is_fence {
                if op.target_ver > r.max_supported_ver { safe_halt(r); return false; }
                vsr_state_set_schema(r.state, op.target_ver);
                core.cfg.schema_ver = op.target_ver;
                if !gfork_core::write_superblock_durable(core, dev, s) { safe_halt(r); return false; }
                r.applied_no += 1;
                continue;
            }
            if r.tamper_evident {
                let k = r.op_arena[op.k_off..op.k_off + op.k_len];
                let v = r.op_arena[op.v_off..op.v_off + op.v_len];
                var op_hdr: u8[26] = [0; 26];
                binary::put_u64le(op_hdr[..], 0, op.op_no);
                op_hdr[8] = op.op_kind;
                op_hdr[9] = op.table_id;
                binary::put_u64le(op_hdr[..], 10, k.len as! u64);
                binary::put_u64le(op_hdr[..], 18, v.len as! u64);
                blake3::update(batch_hasher, op_hdr[..]);
                blake3::update(batch_hasher, k);
                blake3::update(batch_hasher, v);
                hashed_any = true;
            }
            r.applied_no += 1;
        }
        if r.applied_no == start_applied { return !incomplete; }
        if !vsr_persist_meta(r, core, dev, s) { safe_halt(r); return false; }
        let commit_lsn = core.bounds.tail;
        if r.tamper_evident && hashed_any {
            var bd: u8[32] = [0; 32];
            blake3::finalize(batch_hasher, bd);
            if !merkle_log::append_batch(mlog, commit_lsn, bd) {
                safe_halt(r);
                return false;
            }
        }
        var ci = start_applied;
        while ci < r.applied_no {
            if ci >= r.log_base_op {
                let oidx = (ci - r.log_base_op) as i64;
                if oidx >= 0 && oidx < r.ops.len {
                    let aop = r.ops[oidx];
                    if !aop.is_fence {
                        let ak = r.op_arena[aop.k_off..aop.k_off + aop.k_len];
                        let av = r.op_arena[aop.v_off..aop.v_off + aop.v_len];
                        let ats = if aop.commit_ts > 0 { aop.commit_ts } else { aop.op_no };
                        gfork_core::apply_entry_mem(core, aop.op_kind, aop.table_id, ak, av, commit_lsn, ats);
                        F(aop.op_kind, aop.table_id, aop.op_no, ats, ak, av);
                    }
                }
            }
            ci += 1;
        }
        return !incomplete;
    }
    var batch_hasher = blake3::Hasher {};
    blake3::init(batch_hasher);
    var pending_in_batch: i64 = 0;
    var cur_wal_used: i64 = gfork_core::WAL_PAGE_HDR;
    var batch_wal_need: i64 = 0;
    let wal_cap = gfork_core::effective_wal_cap(core);
    let start_applied = r.applied_no;
    while r.applied_no < r.state.commit_no {
        if r.applied_no < r.log_base_op { return false; }
        let idx = (r.applied_no - r.log_base_op) as i64;
        if idx >= r.ops.len { return false; }
        let op = r.ops[idx];
        if op.is_fence {
            if op.target_ver > r.max_supported_ver {
                // Fail closed on mixed-version upgrade until binary supports `target_ver`!
                safe_halt(r);
                return false;
            }
            if pending_in_batch > 0 {
                if !flush_apply_batch(r, core, dev, mlog, s, batch_hasher) { return false; }
                pending_in_batch = 0;
                cur_wal_used = gfork_core::WAL_PAGE_HDR;
                batch_wal_need = 0;
            }
            vsr_state_set_schema(r.state, op.target_ver);
            core.cfg.schema_ver = op.target_ver;
            if !gfork_core::write_superblock_durable(core, dev, s) {
                safe_halt(r);
                return false;
            }
            r.applied_no += 1;
            continue;
        }
        let k = r.op_arena[op.k_off..op.k_off + op.k_len];
        let v = r.op_arena[op.v_off..op.v_off + op.v_len];
        let fbytes = gfork_core::WAL_REC_HDR + k.len + (if op.op_kind == gfork_core::OP_DEL { 0 } else { v.len });
        let next_page_need = if cur_wal_used > gfork_core::WAL_PAGE_HDR && cur_wal_used + fbytes > gfork_core::PAGE_SIZE {
            batch_wal_need + gfork_core::align_page_up(cur_wal_used) + gfork_core::align_page_up(gfork_core::WAL_PAGE_HDR + fbytes)
        } else {
            batch_wal_need + gfork_core::align_page_up(cur_wal_used + fbytes)
        };
        if (core.wal_tail_off as i64) + next_page_need > wal_cap {
            if pending_in_batch > 0 {
                if !flush_apply_batch(r, core, dev, mlog, s, batch_hasher) { return false; }
                pending_in_batch = 0;
                cur_wal_used = gfork_core::WAL_PAGE_HDR;
                batch_wal_need = 0;
            }
            let single_need = gfork_core::align_page_up(gfork_core::WAL_PAGE_HDR + fbytes);
            if !vsr_ensure_wal_space(core, dev, s, single_need) { safe_halt(r); return false; }
        }
        if cur_wal_used > gfork_core::WAL_PAGE_HDR && cur_wal_used + fbytes > gfork_core::PAGE_SIZE {
            batch_wal_need += gfork_core::align_page_up(cur_wal_used);
            cur_wal_used = gfork_core::WAL_PAGE_HDR;
        }
        cur_wal_used += fbytes;
        let op_ts = if op.commit_ts > 0 { op.commit_ts } else { op.op_no };
        let enq = if op.op_kind == gfork_core::OP_DEL {
            gfork_core::enqueue_del(core, 0, op.table_id, k, op_ts)
        } else {
            gfork_core::enqueue_put(core, 0, op.table_id, k, v, op_ts)
        };
        if !enq { safe_halt(r); return false; }
        if r.tamper_evident {
            var op_hdr: u8[26] = [0; 26];
            binary::put_u64le(op_hdr[..], 0, op.op_no);
            op_hdr[8] = op.op_kind;
            op_hdr[9] = op.table_id;
            binary::put_u64le(op_hdr[..], 10, k.len as! u64);
            binary::put_u64le(op_hdr[..], 18, v.len as! u64);
            blake3::update(batch_hasher, op_hdr[..]);
            blake3::update(batch_hasher, k);
            blake3::update(batch_hasher, v);
        }
        pending_in_batch += 1;
        r.applied_no += 1;
        if pending_in_batch >= gfork_core::WORKER_RING_CAP {
            if !flush_apply_batch(r, core, dev, mlog, s, batch_hasher) { return false; }
            pending_in_batch = 0;
            cur_wal_used = gfork_core::WAL_PAGE_HDR;
            batch_wal_need = 0;
        }
    }
    if pending_in_batch > 0 {
        if !flush_apply_batch(r, core, dev, mlog, s, batch_hasher) { return false; }
    }
    // Invoke state-machine callback `F` strictly AFTER WAL durability!
    var ci = start_applied;
    while ci < r.applied_no {
        if ci >= r.log_base_op {
            let oidx = (ci - r.log_base_op) as i64;
            if oidx >= 0 && oidx < r.ops.len {
                let aop = r.ops[oidx];
                if !aop.is_fence {
                    let ak = r.op_arena[aop.k_off..aop.k_off + aop.k_len];
                    let av = r.op_arena[aop.v_off..aop.v_off + aop.v_len];
                    let ats = if aop.commit_ts > 0 { aop.commit_ts } else { aop.op_no };
                    F(aop.op_kind, aop.table_id, aop.op_no, ats, ak, av);
                }
            }
        }
        ci += 1;
    }
    return true;
}

fn apply_committed<D>(r: VsrReplica&, core: gfork_core::GforkCore&, dev: D&,
                      mlog: merkle_log::MerkleLog&, s: sim::Sim&) -> bool {
    return apply_committed_with(r, core, dev, mlog, s) { _k, _t, _o, _ts, _key, _val => };
}

// Returns true iff an uncommitted `version_fence` sits in `(commit_no .. op_no]`
// (if `only_unsupported`, only matches fences with `target_ver > r.max_supported_ver`).
pure fn has_uncommitted_fence(r: const VsrReplica&, only_unsupported: bool) -> bool {
    var ui = if r.state.commit_no >= r.log_base_op { (r.state.commit_no - r.log_base_op) as i64 } else { 0 };
    while ui < r.ops.len {
        let op = r.ops[ui];
        if op.is_fence && (!only_unsupported || op.target_ver > r.max_supported_ver) { return true; }
        ui += 1;
    }
    return false;
}

// Primary proposes a KV put/del, batch payload (up to 4 MiB), or strictly monotonic `version_fence`
// op with optional strictly monotonic `commit_ts` and broadcasts `Prepare`.
fn propose_op(r: VsrReplica&, net: VsrNet&, s: sim::Sim&,
              is_fence: bool, target_ver: u32, op_kind: u8, table_id: u8,
              key: const u8[:], val: const u8[:],
              tr: trace_ir::TraceLog&, mono_now: time::MonoNs, commit_ts: u64 = 0) -> u64 {
    if r.durable_prepare { safe_halt(r); return 0; }
    if !is_primary(r) || r.state.halted { return 0; }
    if r.fence_require_all && has_uncommitted_fence(r, false) { return 0; }
    if is_fence && (target_ver <= r.state.schema_ver || target_ver > r.max_supported_ver) {
        return 0;
    }
    var eff_ts: u64 = 0;
    if commit_ts > 0 {
        if commit_ts > r.last_commit_ts {
            eff_ts = commit_ts;
        } else {
            if r.last_commit_ts == gfork_core::U64_MAX { return 0; }
            eff_ts = r.last_commit_ts + 1;
        }
    }
    let next_op = r.state.op_no + 1;
    if !append_vsr_op(r, next_op, r.state.view, r.state.schema_ver,
                      is_fence, target_ver, op_kind, table_id, key, val, eff_ts) {
        return 0;
    }
    r.last_heartbeat_mono = mono_now;
    if tr.enabled {
        let label = if is_fence { "version_fence" } else { "prepare" };
        trace_ir::record(tr, mono_now.ns as! u64, next_op, r.state.view, 0,
                         trace_ir::EventKind.Send, str("n", r.id), "cluster", label);
    }
    for peer in 0..r.n_replicas {
        if peer == r.id { continue; }
        net_send(net, s, VsrMsg {
            kind: VsrMsgKind.Prepare,
            from_id: r.id,
            to_id: peer,
            view: r.state.view,
            op_no: next_op,
            commit_no: r.state.commit_no,
            commit_ts: eff_ts,
            schema_ver: r.state.schema_ver,
            is_fence: is_fence,
            target_ver: target_ver,
            op_kind: op_kind,
            table_id: table_id,
            ..
        }, key, val);
    }
    return next_op;
}

// Stage 39A Ceiling 5: Single-Prepare multi-page batch proposal (up to 4 MiB) returning `(op_no, assigned_commit_ts)`.
fn propose_batch(r: VsrReplica&, net: VsrNet&, s: sim::Sim&, table_id: u8,
                 batch_key: const u8[:], batch_payload: const u8[:], proposed_ts: u64,
                 tr: trace_ir::TraceLog&, mono_now: time::MonoNs) -> u64, u64 {
    let want_ts = if proposed_ts > 0 { proposed_ts } else { 1 as u64 };
    let op_no = propose_op(r, net, s, false, r.state.schema_ver, gfork_core::OP_PUT, table_id,
                           batch_key, batch_payload, tr, mono_now, want_ts);
    if op_no == 0 { return 0, 0; }
    return op_no, r.last_commit_ts;
}

fn propose_put(r: VsrReplica&, net: VsrNet&, s: sim::Sim&, table_id: u8,
               key: const u8[:], val: const u8[:], tr: trace_ir::TraceLog&, mono_now: time::MonoNs) -> u64 {
    return propose_op(r, net, s, false, r.state.schema_ver, gfork_core::OP_PUT, table_id, key, val, tr, mono_now);
}

// Stage 43B: Generalized durable primary proposal supporting `OP_PUT`, `OP_DEL`, 4 MiB batch
// (`commit_ts`), AND `version_fence` — persists prepared op + `_vsr/meta` via `fdatasync` BEFORE Prepare!
fn propose_op_durable<D>(r: VsrReplica&, core: gfork_core::GforkCore&, dev: D&, net: VsrNet&, s: sim::Sim&,
                         is_fence: bool, target_ver: u32, op_kind: u8, table_id: u8,
                         key: const u8[:], val: const u8[:],
                         tr: trace_ir::TraceLog&, mono_now: time::MonoNs, commit_ts: u64 = 0) -> u64 {
    if !is_primary(r) || r.state.halted { return 0; }
    if r.fence_require_all && has_uncommitted_fence(r, false) { return 0; }
    if is_fence && (target_ver <= r.state.schema_ver || target_ver > r.max_supported_ver) {
        return 0;
    }
    var eff_ts: u64 = 0;
    if commit_ts > 0 {
        if commit_ts > r.last_commit_ts {
            eff_ts = commit_ts;
        } else {
            if r.last_commit_ts == gfork_core::U64_MAX { return 0; }
            eff_ts = r.last_commit_ts + 1;
        }
    }
    let next_op = r.state.op_no + 1;
    let prev_crc = r.last_crc;
    let prev_cts = r.last_commit_ts;
    let prev_arena_len = r.op_arena.len;
    let prev_lnv = r.last_normal_view;
    if !append_vsr_op(r, next_op, r.state.view, r.state.schema_ver, is_fence, target_ver,
                      op_kind, table_id, key, val, eff_ts) {
        return 0;
    }
    r.last_normal_view = r.state.view;
    if r.durable_prepare {
        let idx = (next_op - r.log_base_op - 1) as i64;
        if idx < 0 || idx >= r.ops.len || !vsr_persist_prepare(r, core, dev, s, r.ops[idx], key, val) {
            let _ = r.ops.pop();
            let _ = r.op_ack_masks.pop();
            r.op_arena.resize(prev_arena_len, 0);
            r.last_crc = prev_crc;
            r.last_commit_ts = prev_cts;
            r.last_normal_view = prev_lnv;
            let _ = vsr_state_rollback_op(r.state, next_op - 1);
            return 0;
        }
    }
    r.last_heartbeat_mono = mono_now;
    if tr.enabled {
        let label = if is_fence { "version_fence" } else { "prepare" };
        trace_ir::record(tr, mono_now.ns as! u64, next_op, r.state.view, 0,
                         trace_ir::EventKind.Send, str("n", r.id), "cluster", label);
    }
    for peer in 0..r.n_replicas {
        if peer == r.id { continue; }
        net_send(net, s, VsrMsg {
            kind: VsrMsgKind.Prepare,
            from_id: r.id,
            to_id: peer,
            view: r.state.view,
            op_no: next_op,
            commit_no: r.state.commit_no,
            commit_ts: eff_ts,
            schema_ver: r.state.schema_ver,
            is_fence: is_fence,
            target_ver: target_ver,
            op_kind: op_kind,
            table_id: table_id,
            ..
        }, key, val);
    }
    return next_op;
}

fn propose_put_durable<D>(r: VsrReplica&, core: gfork_core::GforkCore&, dev: D&, net: VsrNet&, s: sim::Sim&,
                          table_id: u8, key: const u8[:], val: const u8[:],
                          tr: trace_ir::TraceLog&, mono_now: time::MonoNs) -> u64 {
    return propose_op_durable(r, core, dev, net, s, false, r.state.schema_ver, gfork_core::OP_PUT, table_id, key, val, tr, mono_now);
}

fn propose_del_durable<D>(r: VsrReplica&, core: gfork_core::GforkCore&, dev: D&, net: VsrNet&, s: sim::Sim&,
                          table_id: u8, key: const u8[:],
                          tr: trace_ir::TraceLog&, mono_now: time::MonoNs) -> u64 {
    return propose_op_durable(r, core, dev, net, s, false, r.state.schema_ver, gfork_core::OP_DEL, table_id, key, "", tr, mono_now);
}

fn propose_batch_durable<D>(r: VsrReplica&, core: gfork_core::GforkCore&, dev: D&, net: VsrNet&, s: sim::Sim&,
                            table_id: u8, batch_key: const u8[:], batch_payload: const u8[:], proposed_ts: u64,
                            tr: trace_ir::TraceLog&, mono_now: time::MonoNs) -> u64, u64 {
    let want_ts = if proposed_ts > 0 { proposed_ts } else { 1 as u64 };
    let op_no = propose_op_durable(r, core, dev, net, s, false, r.state.schema_ver, gfork_core::OP_PUT, table_id,
                                   batch_key, batch_payload, tr, mono_now, want_ts);
    if op_no == 0 { return 0, 0; }
    return op_no, r.last_commit_ts;
}

fn propose_version_fence_durable<D>(r: VsrReplica&, core: gfork_core::GforkCore&, dev: D&, net: VsrNet&, s: sim::Sim&,
                                    new_schema_ver: u32, tr: trace_ir::TraceLog&, mono_now: time::MonoNs) -> u64 {
    return propose_op_durable(r, core, dev, net, s, true, new_schema_ver, gfork_core::OP_PUT, 0, "__fence__", "", tr, mono_now);
}

fn propose_del(r: VsrReplica&, net: VsrNet&, s: sim::Sim&, table_id: u8,
               key: const u8[:], tr: trace_ir::TraceLog&, mono_now: time::MonoNs) -> u64 {
    return propose_op(r, net, s, false, r.state.schema_ver, gfork_core::OP_DEL, table_id, key, "", tr, mono_now);
}

fn propose_version_fence(r: VsrReplica&, net: VsrNet&, s: sim::Sim&, new_schema_ver: u32,
                         tr: trace_ir::TraceLog&, mono_now: time::MonoNs) -> u64 {
    return propose_op(r, net, s, true, new_schema_ver, gfork_core::OP_PUT, 0, "__fence__", "", tr, mono_now);
}

// Clock-independent view change triggered strictly by `time::MonoNs` timeout!
// Split into local transition + broadcast so durable replicas persist `_vsr/meta` BEFORE emitting `StartViewChange`!
fn start_view_change_local(r: VsrReplica&, new_view: u64, tr: trace_ir::TraceLog&, mono_now: time::MonoNs) -> bool {
    if r.state.halted || new_view <= r.state.view { return false; }
    if !vsr_state_set_view(r.state, new_view) { return false; }
    r.role = ReplicaRole.ViewChange;
    r.svc_mask = (1 as u64) << (r.id as! u64);
    r.dvc_mask = 0;
    r.dvc_best_normal_view = r.last_normal_view;
    r.dvc_best_op_no = r.state.op_no;
    r.dvc_best_from = r.id;
    r.dvc_max_commit = r.state.commit_no;
    r.dvc_pending_start_view = false;
    r.pending_sync_commit = 0;
    r.last_heartbeat_mono = mono_now;
    r.view_changes.val += 1;
    if tr.enabled {
        trace_ir::record(tr, mono_now.ns as! u64, r.state.op_no, new_view, 0,
                         trace_ir::EventKind.Checkpoint, str("n", r.id), "cluster", "start_view_change");
    }
    return true;
}

fn broadcast_start_view_change(r: const VsrReplica&, net: VsrNet&, s: sim::Sim&) {
    for peer in 0..r.n_replicas {
        if peer == r.id { continue; }
        net_send(net, s, VsrMsg {
            kind: VsrMsgKind.StartViewChange,
            from_id: r.id,
            to_id: peer,
            view: r.state.view,
            op_no: r.state.op_no,
            commit_no: r.state.commit_no,
            ..
        }, "", "");
    }
}

fn start_view_change(r: VsrReplica&, net: VsrNet&, s: sim::Sim&, new_view: u64,
                     tr: trace_ir::TraceLog&, mono_now: time::MonoNs) {
    if r.durable_prepare { safe_halt(r); return; }
    if !start_view_change_local(r, new_view, tr, mono_now) { return; }
    broadcast_start_view_change(r, net, s);
}

fn start_view_change_durable<D>(r: VsrReplica&, core: gfork_core::GforkCore&, dev: D&,
                                net: VsrNet&, s: sim::Sim&, new_view: u64,
                                tr: trace_ir::TraceLog&, mono_now: time::MonoNs) {
    if !start_view_change_local(r, new_view, tr, mono_now) { return; }
    if r.durable_prepare && !vsr_persist_meta(r, core, dev, s) { safe_halt(r); return; }
    broadcast_start_view_change(r, net, s);
}

// Stage 43B: Primary periodic Commit heartbeat broadcast (`timeout / 3`) kills 500 ms idle view-change storms!
fn broadcast_primary_heartbeat(r: VsrReplica&, net: VsrNet&, s: sim::Sim&, now_m: time::MonoNs) {
    r.last_heartbeat_mono = now_m;
    for peer in 0..r.n_replicas {
        if peer == r.id { continue; }
        net_send(net, s, VsrMsg {
            kind: VsrMsgKind.Commit,
            from_id: r.id,
            to_id: peer,
            view: r.state.view,
            commit_no: r.state.commit_no,
            ..
        }, "", "");
    }
}

fn tick_monotonic(r: VsrReplica&, clk: const time::SimClock&, net: VsrNet&,
                  s: sim::Sim&, tr: trace_ir::TraceLog&) {
    if r.state.halted { return; }
    let now_m = time::clock_mono(clk);
    let elapsed = time::mono_elapsed_ms(now_m, r.last_heartbeat_mono);
    if is_primary(r) {
        let hb_ms = max(1, r.view_change_timeout_ms / 3);
        if elapsed >= hb_ms {
            broadcast_primary_heartbeat(r, net, s, now_m);
        }
    } else if elapsed >= r.view_change_timeout_ms {
        start_view_change(r, net, s, r.state.view + 1, tr, now_m);
    }
}

fn tick_monotonic_mono_durable<D>(r: VsrReplica&, core: gfork_core::GforkCore&, dev: D&,
                                  now_m: time::MonoNs, net: VsrNet&,
                                  s: sim::Sim&, tr: trace_ir::TraceLog&) {
    if r.state.halted { return; }
    let elapsed = time::mono_elapsed_ms(now_m, r.last_heartbeat_mono);
    if is_primary(r) {
        let hb_ms = max(1, r.view_change_timeout_ms / 3);
        if elapsed >= hb_ms {
            broadcast_primary_heartbeat(r, net, s, now_m);
        }
    } else if elapsed >= r.view_change_timeout_ms {
        start_view_change_durable(r, core, dev, net, s, r.state.view + 1, tr, now_m);
    }
}

fn tick_monotonic_durable<D>(r: VsrReplica&, core: gfork_core::GforkCore&, dev: D&,
                             clk: const time::SimClock&, net: VsrNet&,
                             s: sim::Sim&, tr: trace_ir::TraceLog&) {
    tick_monotonic_mono_durable(r, core, dev, time::clock_mono(clk), net, s, tr);
}

// Rolls back uncommitted suffix `(target_op .. op_no]` cleanly (never rolls back below `commit_no`!).
fn vsr_rollback_to(dst: VsrReplica&, target_op: u64) -> bool {
    if dst.state.halted { return false; }
    if target_op < dst.state.commit_no || target_op < dst.log_base_op { return false; }
    if dst.state.op_no <= target_op { return true; }
    let keep = (target_op - dst.log_base_op) as i64;
    while dst.ops.len > keep {
        dst.ops.pop();
        dst.op_ack_masks.pop();
    }
    let new_arena_len = if keep > 0 {
        dst.ops[keep - 1].v_off + dst.ops[keep - 1].v_len
    } else { 0 };
    if new_arena_len < dst.op_arena.len {
        dst.op_arena.pop_n(dst.op_arena.len - new_arena_len);
    }
    dst.state = VsrLogState {
        view: dst.state.view,
        op_no: target_op,
        commit_no: dst.state.commit_no,
        schema_ver: dst.state.schema_ver,
        halted: dst.state.halted,
    };
    dst.last_crc = if keep > 0 { dst.ops[keep - 1].frame_crc } else { dst.log_base_crc };
    var restored_ts = dst.log_base_commit_ts;
    var bi = keep - 1;
    while bi >= 0 {
        if dst.ops[bi].commit_ts > restored_ts {
            restored_ts = dst.ops[bi].commit_ts;
            break;
        }
        bi -= 1;
    }
    dst.last_commit_ts = restored_ts;
    return true;
}

// Rolls back any uncommitted suffix `(commit_no .. op_no]` cleanly (shared by `sync_log_from_peer` & TCP sync!).
fn vsr_rollback_uncommitted(dst: VsrReplica&) -> bool {
    return vsr_rollback_to(dst, dst.state.commit_no);
}

// Longest matching uncommitted prefix `match_op` in `[dst.state.commit_no .. min(dst.state.op_no, src.state.op_no)]`
// so syncing NEVER rolls back non-diverged `PrepareOk`'d ops!
fn vsr_match_prefix(dst: const VsrReplica&, src: const VsrReplica&) -> u64 {
    var match_op = dst.state.commit_no;
    let lim = min(dst.state.op_no, src.state.op_no);
    while match_op < lim {
        if match_op < dst.log_base_op || match_op < src.log_base_op { break; }
        let di = (match_op - dst.log_base_op) as i64;
        let si = (match_op - src.log_base_op) as i64;
        if di < 0 || di >= dst.ops.len || si < 0 || si >= src.ops.len { break; }
        let dop = dst.ops[di];
        let sop = src.ops[si];
        if dop.op_no != sop.op_no || dop.view != sop.view || dop.commit_ts != sop.commit_ts ||
           dop.schema_ver != sop.schema_ver || dop.is_fence != sop.is_fence || dop.target_ver != sop.target_ver ||
           dop.op_kind != sop.op_kind || dop.table_id != sop.table_id ||
           dop.k_len != sop.k_len || dop.v_len != sop.v_len {
            break;
        }
        if dst.op_arena[dop.k_off..dop.k_off + dop.k_len] != src.op_arena[sop.k_off..sop.k_off + sop.k_len] ||
           dst.op_arena[dop.v_off..dop.v_off + dop.v_len] != src.op_arena[sop.v_off..sop.v_off + sop.v_len] {
            break;
        }
        match_op += 1;
    }
    return match_op;
}

// Re-syncs only the genuinely diverged uncommitted suffix `(match_op .. op_no]` and missing ops
// from an authoritative peer, preserving `op.view` and trimming dead `op_arena` bytes on rollback.
fn sync_log_from_peer(dst: VsrReplica&, src: const VsrReplica&) -> bool {
    if dst.state.halted { return false; }
    // Prevent cross-view log contamination from a stale lower-view peer!
    if src.state.view < dst.state.view { return false; }
    if src.state.op_no < dst.state.commit_no { return false; }
    let match_op = vsr_match_prefix(dst, src);
    // Pre-check peer log floor BEFORE any destructive rollback on `dst`!
    if match_op < src.state.op_no && match_op < src.log_base_op { return false; }
    if dst.state.op_no > match_op && !vsr_rollback_to(dst, match_op) { return false; }
    var cur = dst.state.op_no;
    while cur < src.state.op_no {
        if cur < src.log_base_op { return false; }
        let sidx = (cur - src.log_base_op) as i64;
        if sidx >= src.ops.len { return false; }
        let op = src.ops[sidx];
        if op.view > src.state.view { return false; }
        let k = src.op_arena[op.k_off..op.k_off + op.k_len];
        let v = src.op_arena[op.v_off..op.v_off + op.v_len];
        if !append_vsr_op(dst, op.op_no, op.view, op.schema_ver,
                          op.is_fence, op.target_ver, op.op_kind, op.table_id, k, v, op.commit_ts) {
            return false;
        }
        cur += 1;
    }
    return true;
}

// Resets ack masks on uncommitted ops to `{self}` and broadcasts `StartView` after primary sync.
fn complete_primary_start_view<D>(r: VsrReplica&, core: gfork_core::GforkCore&, dev: D&,
                                  mlog: merkle_log::MerkleLog&, net: VsrNet&, s: sim::Sim&,
                                  tr: trace_ir::TraceLog&, mono_now: time::MonoNs) {
    r.dvc_pending_start_view = false;
    r.role = ReplicaRole.Normal;
    r.last_normal_view = r.state.view;
    r.last_heartbeat_mono = mono_now;
    r.last_quorum_ack_mono = mono_now;
    let target_c = min(r.dvc_max_commit, r.state.op_no);
    if target_c > r.state.commit_no {
        let _ = vsr_state_advance_commit(r.state, target_c);
        if !r.defer_apply {
            if !apply_committed(r, core, dev, mlog, s) { return; }
        } else if r.durable_prepare && !vsr_persist_meta(r, core, dev, s) {
            safe_halt(r);
            return;
        }
    } else if r.durable_prepare && !vsr_persist_meta(r, core, dev, s) {
        safe_halt(r);
        return;
    }
    // Reset ack masks for any uncommitted ops `(commit_no .. op_no]` so they require new-view quorum!
    // Never self-ack an unsupported `version_fence` (or any op behind it) when a `V_n` replica leads!
    let self_bit = (1 as u64) << (r.id as! u64);
    var ui = if r.state.commit_no >= r.log_base_op { (r.state.commit_no - r.log_base_op) as i64 } else { 0 };
    var blocked_fence = false;
    while ui < r.op_ack_masks.len {
        if ui < r.ops.len && r.ops[ui].is_fence && r.ops[ui].target_ver > r.max_supported_ver {
            blocked_fence = true;
        }
        r.op_ack_masks[ui] = if blocked_fence { 0 } else { self_bit };
        ui += 1;
    }
    if tr.enabled {
        trace_ir::record(tr, mono_now.ns as! u64, r.state.commit_no, r.state.view, 0,
                         trace_ir::EventKind.Checkpoint, str("n", r.id), "cluster", "start_view");
    }
    for peer in 0..r.n_replicas {
        if peer == r.id { continue; }
        net_send(net, s, VsrMsg {
            kind: VsrMsgKind.StartView,
            from_id: r.id,
            to_id: peer,
            view: r.state.view,
            op_no: r.state.op_no,
            commit_no: r.state.commit_no,
            ..
        }, "", "");
    }
}

// Shared post-sync finalizer for both in-memory `finish_sync_from_peer` and live TCP `OP_VSR_SYNC_REQ` catch-up:
//   - Persists newly synced ops `(match_op .. op_no]` when `dst.durable_prepare`
//   - If `dst` is a new primary finishing `DoViewChange`, advances `commit_no` to `dvc_max_commit`
//     and broadcasts post-sync `StartView`
//   - Otherwise (backup synced from `StartView`/`Prepare`/`Commit`), transitions to `.Normal`, persists `_vsr/meta`,
//     advances `commit_no` to `min(max(dst.pending_sync_commit, peer_commit_no), dst.state.op_no)`,
//     applies committed ops (unless `defer_apply`), and sends `PrepareOk(op_no)` if any uncommitted ops exist (VSR §4.2 step 5)!
fn finalize_sync_from_peer<D>(dst: VsrReplica&, match_op: u64, peer_commit_no: u64,
                              core: gfork_core::GforkCore&, dev: D&,
                              mlog: merkle_log::MerkleLog&, net: VsrNet&, s: sim::Sim&,
                              tr: trace_ir::TraceLog&, mono_now: time::MonoNs) {
    if dst.state.halted { return; }
    let is_new_primary = dst.dvc_pending_start_view &&
                         primary_of_cluster(dst.state.view, dst.n_replicas, dst.witness_mask) == dst.id;
    // Persist ONLY newly synced ops `(match_op .. op_no]` first (without advancing `_vsr/meta` prematurely!),
    // then promote backup role and commit `_vsr/meta` ONCE strictly BEFORE entering `.Normal` or sending replies!
    if dst.durable_prepare {
        var si = if match_op >= dst.log_base_op { (match_op - dst.log_base_op) as i64 } else { 0 };
        while si < dst.ops.len {
            let op = dst.ops[si];
            let k = dst.op_arena[op.k_off..op.k_off + op.k_len];
            let v = dst.op_arena[op.v_off..op.v_off + op.v_len];
            if !vsr_persist_op_only(core, dev, s, op, k, v) { safe_halt(dst); return; }
            si += 1;
        }
    }
    if is_new_primary {
        complete_primary_start_view(dst, core, dev, mlog, net, s, tr, mono_now);
        return;
    }
    dst.dvc_pending_start_view = false;
    dst.role = ReplicaRole.Normal;
    dst.last_normal_view = dst.state.view;
    if dst.durable_prepare && !vsr_persist_meta(dst, core, dev, s) { safe_halt(dst); return; }
    let want_c = if peer_commit_no > dst.pending_sync_commit { peer_commit_no } else { dst.pending_sync_commit };
    let target_c = min(want_c, dst.state.op_no);
    dst.pending_sync_commit = 0;
    if target_c > dst.state.commit_no {
        if vsr_state_advance_commit(dst.state, target_c) && !dst.defer_apply {
            let _ = apply_committed(dst, core, dev, mlog, s);
        }
    }
    // VSR §4.2 step 5: ack synced uncommitted suffix in the new view so primary never deadlocks!
    if !dst.state.halted && !is_primary(dst) && dst.state.op_no > dst.state.commit_no {
        if !has_uncommitted_fence(dst, true) {
            net_send(net, s, VsrMsg {
                kind: VsrMsgKind.PrepareOk,
                from_id: dst.id,
                to_id: primary_of_cluster(dst.state.view, dst.n_replicas, dst.witness_mask),
                view: dst.state.view,
                op_no: dst.state.op_no,
                ..
            }, "", "");
        }
    }
}

// Single authoritative post-sync finalizer (fixes P0-1, P0-2, and P0-3):
// reconciles diverged uncommitted suffix and missing ops from `src`, then delegates to `finalize_sync_from_peer`.
fn finish_sync_from_peer<D>(dst: VsrReplica&, src: const VsrReplica&,
                            core: gfork_core::GforkCore&, dev: D&,
                            mlog: merkle_log::MerkleLog&, net: VsrNet&, s: sim::Sim&,
                            tr: trace_ir::TraceLog&, mono_now: time::MonoNs) {
    if dst.state.halted { return; }
    let match_op = vsr_match_prefix(dst, src);
    // Durable pre-rollback barrier: ONLY when a genuinely diverged uncommitted suffix exists (`op_no > match_op`),
    // lower `_vsr/meta.op_no` to `match_op` BEFORE overwriting any `_vsr/op/<n>` slot so a mid-sync crash
    // never erases non-diverged `PrepareOk`'d ops and never exposes a hybrid log!
    if dst.durable_prepare && dst.state.op_no > match_op {
        if src.state.op_no < dst.state.commit_no ||
           (match_op < src.state.op_no && match_op < src.log_base_op) {
            dst.dvc_pending_start_view = false;
            return;
        }
        if !vsr_rollback_to(dst, match_op) {
            dst.dvc_pending_start_view = false;
            return;
        }
        if !vsr_persist_meta(dst, core, dev, s) { safe_halt(dst); return; }
    }
    if !sync_log_from_peer(dst, src) {
        dst.dvc_pending_start_view = false;
        return;
    }
    finalize_sync_from_peer(dst, match_op, 0, core, dev, mlog, net, s, tr, mono_now);
}

// Stage 32D 2-arg `match r.role, msg.kind` handler — 1:1 isomorphic to `@spec` `gfork_vsr`!
// Returns >= 0 (`peer_id`) when caller must call `finish_sync_from_peer(r, peers[peer_id], ...)`.
// `53B-SEC-CLUSTER`: When `auth_peer_id >= 0`, binds `msg.from_id == auth_peer_id` fail-closed!
fn handle_msg<D>(r: VsrReplica&, core: gfork_core::GforkCore&, dev: D&,
                 mlog: merkle_log::MerkleLog&, net: VsrNet&, s: sim::Sim&,
                 msg: const VsrMsg&, key: const u8[:], val: const u8[:],
                 tr: trace_ir::TraceLog&, mono_now: time::MonoNs,
                 auth_peer_id: i64 = -1) -> i64 {
    if r.state.halted || msg.from_id < 0 || msg.from_id >= r.n_replicas { return -1; }
    if auth_peer_id >= 0 && msg.from_id != auth_peer_id { return -1; }
    var need_sync_from: i64 = -1;
    match r.role, msg.kind {
        .Normal, .Prepare => {
            if msg.view == r.state.view && msg.from_id == primary_of_cluster(r.state.view, r.n_replicas, r.witness_mask) {
                r.last_heartbeat_mono = mono_now;
                if msg.is_fence && (msg.target_ver <= r.state.schema_ver || msg.target_ver > r.max_supported_ver) {
                    // Never PrepareOk an unsupported or downgrade version_fence (preserves V1 quorum!).
                    return -1;
                }
                if msg.op_no == r.state.op_no + 1 {
                    let prev_crc = r.last_crc;
                    let prev_cts = r.last_commit_ts;
                    let prev_arena_len = r.op_arena.len;
                    let prev_lnv = r.last_normal_view;
                    if append_vsr_op(r, msg.op_no, msg.view, msg.schema_ver,
                                     msg.is_fence, msg.target_ver, msg.op_kind, msg.table_id, key, val, msg.commit_ts) {
                        r.last_normal_view = r.state.view;
                        var persisted_ok = true;
                        if r.durable_prepare {
                            let op_rec = r.ops[r.ops.len - 1];
                            persisted_ok = vsr_persist_prepare(r, core, dev, s, op_rec, key, val);
                        }
                        if persisted_ok {
                            if !has_uncommitted_fence(r, true) {
                                net_send(net, s, VsrMsg {
                                    kind: VsrMsgKind.PrepareOk,
                                    from_id: r.id,
                                    to_id: msg.from_id,
                                    view: r.state.view,
                                    op_no: msg.op_no,
                                    ..
                                }, "", "");
                            }
                        } else {
                            // Fail closed: roll back RAM prepare if disk fdatasync failed — NEVER send volatile PrepareOk!
                            let _ = r.ops.pop();
                            let _ = r.op_ack_masks.pop();
                            r.op_arena.resize(prev_arena_len, 0);
                            r.last_crc = prev_crc;
                            r.last_commit_ts = prev_cts;
                            r.last_normal_view = prev_lnv;
                            let _ = vsr_state_rollback_op(r.state, msg.op_no - 1);
                            return -1;
                        }
                    }
                } else if msg.op_no > r.state.op_no + 1 {
                    r.pending_sync_commit = msg.commit_no;
                    need_sync_from = msg.from_id;
                }
                if need_sync_from < 0 && msg.commit_no > r.state.commit_no && msg.commit_no <= r.state.op_no {
                    if vsr_state_advance_commit(r.state, msg.commit_no) && !r.defer_apply {
                        let _ = apply_committed(r, core, dev, mlog, s);
                    }
                }
            }
        },
        .Normal, .PrepareOk => {
            if is_primary(r) && msg.view == r.state.view && msg.op_no >= 1 && msg.op_no <= r.state.op_no {
                let bit = (1 as u64) << (msg.from_id as! u64);
                // Backups prepare strictly in prefix order: ack covers `[commit_no .. msg.op_no)`.
                var ai = if r.state.commit_no >= r.log_base_op { (r.state.commit_no - r.log_base_op) as i64 } else { 0 };
                let end_i = if msg.op_no >= r.log_base_op { (msg.op_no - r.log_base_op) as i64 } else { 0 };
                while ai < end_i && ai < r.op_ack_masks.len {
                    r.op_ack_masks[ai] |= bit;
                    ai += 1;
                }
                let q = quorum_size(r.n_replicas);
                var next_c = r.state.commit_no;
                while next_c < r.state.op_no && next_c >= r.log_base_op {
                    let ai_c = (next_c - r.log_base_op) as i64;
                    if ai_c >= r.op_ack_masks.len { break; }
                    let need_q = if r.fence_require_all && ai_c < r.ops.len && r.ops[ai_c].is_fence {
                        r.n_replicas
                    } else { q };
                    if popcount(r.op_ack_masks[ai_c]) < need_q { break; }
                    next_c += 1;
                }
                if next_c > r.state.commit_no {
                    if vsr_state_advance_commit(r.state, next_c) {
                        r.last_normal_view = r.state.view;
                        r.last_quorum_ack_mono = mono_now;
                        if !r.defer_apply {
                            if !apply_committed(r, core, dev, mlog, s) { return -1; }
                        } else if r.durable_prepare && !vsr_persist_meta(r, core, dev, s) {
                            // Persist `_vsr/meta` BEFORE broadcasting `Commit` under `defer_apply`!
                            safe_halt(r);
                            return -1;
                        }
                        if tr.enabled {
                            trace_ir::record(tr, mono_now.ns as! u64, next_c, r.state.view, 0,
                                             trace_ir::EventKind.Commit, str("n", r.id), "cluster", "vsr_commit");
                        }
                        for peer in 0..r.n_replicas {
                            if peer == r.id { continue; }
                            net_send(net, s, VsrMsg {
                                kind: VsrMsgKind.Commit,
                                from_id: r.id,
                                to_id: peer,
                                view: r.state.view,
                                commit_no: next_c,
                                ..
                            }, "", "");
                        }
                    }
                }
            }
        },
        .Normal, .Commit => {
            if msg.view == r.state.view && msg.from_id == primary_of_cluster(r.state.view, r.n_replicas, r.witness_mask) {
                r.last_heartbeat_mono = mono_now;
                if msg.commit_no > r.state.op_no {
                    r.pending_sync_commit = msg.commit_no;
                    need_sync_from = msg.from_id;
                } else if msg.commit_no > r.state.commit_no {
                    if vsr_state_advance_commit(r.state, msg.commit_no) {
                        if !r.defer_apply {
                            if !apply_committed(r, core, dev, mlog, s) { return -1; }
                        } else if r.durable_prepare && !vsr_persist_meta(r, core, dev, s) {
                            safe_halt(r);
                            return -1;
                        }
                    }
                }
            }
        },
        .Normal | .ViewChange, .StartViewChange => {
            // Only higher views move a `.Normal` replica into `.ViewChange`; ignore stale/replayed SVC.
            if msg.view > r.state.view {
                if start_view_change_local(r, msg.view, tr, mono_now) {
                    if r.durable_prepare && !vsr_persist_meta(r, core, dev, s) { safe_halt(r); return -1; }
                    broadcast_start_view_change(r, net, s);
                }
            }
            let in_vc = match r.role { .ViewChange => true, _ => false };
            if in_vc && msg.view == r.state.view {
                r.svc_mask |= (1 as u64) << (msg.from_id as! u64);
                if popcount(r.svc_mask) >= quorum_size(r.n_replicas) {
                    let new_p = primary_of_cluster(r.state.view, r.n_replicas, r.witness_mask);
                    if new_p == r.id {
                        r.dvc_mask |= (1 as u64) << (r.id as! u64);
                    } else {
                        net_send(net, s, VsrMsg {
                            kind: VsrMsgKind.DoViewChange,
                            from_id: r.id,
                            to_id: new_p,
                            view: r.state.view,
                            last_normal_view: r.last_normal_view,
                            op_no: r.state.op_no,
                            commit_no: r.state.commit_no,
                            ..
                        }, "", "");
                    }
                }
            }
        },
        .Normal | .ViewChange, .DoViewChange => {
            if msg.view > r.state.view {
                if start_view_change_local(r, msg.view, tr, mono_now) {
                    if r.durable_prepare && !vsr_persist_meta(r, core, dev, s) { safe_halt(r); return -1; }
                    broadcast_start_view_change(r, net, s);
                }
            }
            let in_vc = match r.role { .ViewChange => true, _ => false };
            if in_vc && msg.view == r.state.view && primary_of_cluster(r.state.view, r.n_replicas, r.witness_mask) == r.id {
                r.dvc_mask |= (1 as u64) << (r.id as! u64);
                r.dvc_mask |= (1 as u64) << (msg.from_id as! u64);
                if msg.last_normal_view > r.dvc_best_normal_view ||
                   (msg.last_normal_view == r.dvc_best_normal_view && msg.op_no > r.dvc_best_op_no) ||
                   (msg.last_normal_view == r.dvc_best_normal_view && msg.op_no == r.dvc_best_op_no && r.dvc_best_from != r.id && msg.from_id == r.id) {
                    r.dvc_best_normal_view = msg.last_normal_view;
                    r.dvc_best_op_no = msg.op_no;
                    r.dvc_best_from = msg.from_id;
                }
                if msg.commit_no > r.dvc_max_commit { r.dvc_max_commit = msg.commit_no; }
                if popcount(r.dvc_mask) >= quorum_size(r.n_replicas) {
                    if r.dvc_best_from != r.id {
                        // Sync authoritative log BEFORE entering `.Normal` or broadcasting `StartView`!
                        r.dvc_pending_start_view = true;
                        need_sync_from = r.dvc_best_from;
                    } else {
                        complete_primary_start_view(r, core, dev, mlog, net, s, tr, mono_now);
                    }
                }
            }
        },
        .Normal | .ViewChange | .Recovering, .StartView => {
            let in_vc = match r.role { .ViewChange | .Recovering => true, _ => false };
            let valid_sv_view = if in_vc { msg.view >= r.state.view } else { msg.view > r.state.view };
            if valid_sv_view && msg.from_id != r.id && msg.from_id == primary_of_cluster(msg.view, r.n_replicas, r.witness_mask) {
                let advancing_view = msg.view > r.state.view;
                let need_sync = advancing_view || r.state.op_no != msg.op_no || r.state.op_no > r.state.commit_no;
                if advancing_view {
                    let _ = vsr_state_set_view(r.state, msg.view);
                    r.svc_mask = (1 as u64) << (r.id as! u64);
                    r.dvc_mask = 0;
                    r.dvc_best_normal_view = r.last_normal_view;
                    r.dvc_best_op_no = r.state.op_no;
                    r.dvc_best_from = r.id;
                    r.dvc_max_commit = r.state.commit_no;
                }
                r.dvc_pending_start_view = false;
                r.last_heartbeat_mono = mono_now;
                // Always reconcile against new primary BEFORE entering `.Normal` or advancing `last_normal_view`
                // whenever view changed, op_no differs, or any uncommitted suffix exists!
                if need_sync {
                    r.role = ReplicaRole.ViewChange;
                    if r.durable_prepare && !vsr_persist_meta(r, core, dev, s) { safe_halt(r); return -1; }
                    r.pending_sync_commit = msg.commit_no;
                    need_sync_from = msg.from_id;
                } else {
                    r.role = ReplicaRole.Normal;
                    r.last_normal_view = msg.view;
                    if r.durable_prepare && !vsr_persist_meta(r, core, dev, s) { safe_halt(r); return -1; }
                    if msg.commit_no > r.state.commit_no && msg.commit_no <= r.state.op_no {
                        if vsr_state_advance_commit(r.state, msg.commit_no) && !r.defer_apply {
                            let _ = apply_committed(r, core, dev, mlog, s);
                        }
                    }
                }
            }
        },
        _, _ => {},
    };
    return need_sync_from;
}

// ============================================================================
// 2. Continuous Background Scrubbing & Protocol-Aware LSE Online Chunk Repair
// ============================================================================

struct ScrubResult {
    healthy:        bool = true,
    checked_idx:    i64  = -1,
    corrupt_seg_id: u64  = 0,
}

// Scrubs one cold segment in round-robin order, verifying its BLAKE3-256 digest.
fn scrub_step<D>(r: VsrReplica&, core: const gfork_core::GforkCore&, dev: D&, s: sim::Sim&) -> ScrubResult {
    if r.state.halted || core.cold_segs.len == 0 {
        return ScrubResult { healthy: true, checked_idx: -1, corrupt_seg_id: 0 };
    }
    let idx = r.scrub_cursor % core.cold_segs.len;
    r.scrub_cursor = (idx + 1) % core.cold_segs.len;
    r.scrub_checks.val += 1;
    let seg = core.cold_segs[idx];
    var raw: u8[>..] = [];
    let rr = gfork_core::bio_read(dev, s, seg.disk_off as i64, seg.disk_len as i64, raw);
    if !storage_sim::io_ok(rr) || raw.len != seg.disk_len {
        r.scrub_errors.val += 1;
        return ScrubResult { healthy: false, checked_idx: idx, corrupt_seg_id: seg.seg_id };
    }
    let actual = blake3::hash(raw[..]);
    if !blake3::digest_eq(actual, seg.digest) {
        r.scrub_errors.val += 1;
        return ScrubResult { healthy: false, checked_idx: idx, corrupt_seg_id: seg.seg_id };
    }
    return ScrubResult { healthy: true, checked_idx: idx, corrupt_seg_id: 0 };
}

// Healthy peer verifies and serves raw cold segment bytes by `(seg_id, expected_digest)`.
fn serve_repair_chunk<D>(peer_core: const gfork_core::GforkCore&, peer_dev: D&, s: sim::Sim&,
                         seg_id: u64, expected_digest: const u8[32]&, out_raw: u8[>..]&) -> bool {
    out_raw.clear();
    for seg in peer_core.cold_segs {
        if seg.seg_id != seg_id { continue; }
        if !blake3::digest_eq(seg.digest, expected_digest) { return false; }
        let rr = gfork_core::bio_read(peer_dev, s, seg.disk_off as i64, seg.disk_len as i64, out_raw);
        if !storage_sim::io_ok(rr) || out_raw.len != seg.disk_len {
            out_raw.clear();
            return false;
        }
        let actual = blake3::hash(out_raw[..]);
        if !blake3::digest_eq(actual, expected_digest) {
            out_raw.clear();
            return false;
        }
        return true;
    }
    return false;
}

// Damaged replica verifies incoming chunk against `expected_digest`, repairs its disk sector
// online (clearing any LSE / bit-flip), and fsyncs without going offline!
// Generalized `<D>` across both `SimBlockDev` (fault-injected VOPR) and `DirectIoRing` (live NVMe).
fn apply_repair_chunk<D>(r: VsrReplica&, core: const gfork_core::GforkCore&,
                         dev: D&, s: sim::Sim&,
                         seg_idx: i64, raw_chunk: const u8[:]) -> bool {
    if r.state.halted || seg_idx < 0 || seg_idx >= core.cold_segs.len { return false; }
    let seg = core.cold_segs[seg_idx];
    if raw_chunk.len != seg.disk_len { return false; }
    let actual = blake3::hash(raw_chunk);
    if !blake3::digest_eq(actual, seg.digest) { return false; }
    let wr = gfork_core::bio_write(dev, s, seg.disk_off as i64, raw_chunk);
    if !storage_sim::io_ok(wr) || wr.bytes != raw_chunk.len { return false; }
    let fr = gfork_core::bio_fsync(dev, s);
    if !storage_sim::io_ok(fr) { return false; }
    let start_sec = (seg.disk_off as i64) / storage_sim::SECTOR_SIZE;
    let n_secs = (seg.disk_len + storage_sim::SECTOR_SIZE - 1) / storage_sim::SECTOR_SIZE;
    for si in 0..n_secs {
        gfork_core::bio_clear_lse(dev, start_sec + si);
    }
    r.repairs_completed.val += 1;
    return true;
}

// Verifies a single-page WAL block header (`WAL_PAGE_MAGIC`) + full frame CRC32C chain!
fn verify_wal_page_crc(page: const u8[:]) -> bool {
    if page.len != gfork_core::PAGE_SIZE { return false; }
    let magic = binary::u32le(page, 0);
    let used = binary::u32le(page, 4) as i64;
    if magic != gfork_core::WAL_PAGE_MAGIC || used <= gfork_core::WAL_PAGE_HDR || used > gfork_core::PAGE_SIZE {
        return false;
    }
    var pos = gfork_core::WAL_PAGE_HDR;
    if pos + gfork_core::WAL_REC_HDR > used { return false; }
    var cur_crc = binary::u32le(page, pos + 28); // Initial prev_crc of first frame on page
    while pos < used {
        let fr = gfork_core::decode_wal_frame(page[pos..used], cur_crc);
        if !fr.ok { return false; }
        cur_crc = fr.frame_crc;
        pos += fr.total_len;
    }
    return pos == used;
}

// Stage 41B LSE peer repair for WAL pages: healthy peer verifies CRC32C page before serving,
// damaged replica verifies CRC32C before overwriting & fsyncing the repaired WAL page!
fn serve_repair_wal_page<D>(peer_dev: D&, s: sim::Sim&, page_off: i64, out_page: u8[>..]&) -> bool {
    out_page.clear();
    if page_off < gfork_core::WAL_START_OFF || (page_off % gfork_core::PAGE_SIZE) != 0 { return false; }
    let rr = gfork_core::bio_read(peer_dev, s, page_off, gfork_core::PAGE_SIZE, out_page);
    if !storage_sim::io_ok(rr) || out_page.len != gfork_core::PAGE_SIZE { out_page.clear(); return false; }
    if !verify_wal_page_crc(out_page[..]) { out_page.clear(); return false; }
    return true;
}

fn apply_repair_wal_page<D>(r: VsrReplica&, core: const gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                            page_off: i64, page_bytes: const u8[:]) -> bool {
    let wal_end = gfork_core::WAL_START_OFF + gfork_core::effective_wal_cap(core);
    if r.state.halted || page_bytes.len != gfork_core::PAGE_SIZE || page_off < gfork_core::WAL_START_OFF ||
       page_off + gfork_core::PAGE_SIZE > wal_end || (page_off % gfork_core::PAGE_SIZE) != 0 { return false; }
    if !verify_wal_page_crc(page_bytes) { return false; }
    let wr = gfork_core::bio_write(dev, s, page_off, page_bytes);
    if !storage_sim::io_ok(wr) || wr.bytes != gfork_core::PAGE_SIZE { return false; }
    if !storage_sim::io_ok(gfork_core::bio_fsync(dev, s)) { return false; }
    let start_sec = page_off / storage_sim::SECTOR_SIZE;
    let n_secs = gfork_core::PAGE_SIZE / storage_sim::SECTOR_SIZE;
    for si in 0..n_secs { gfork_core::bio_clear_lse(dev, start_sec + si); }
    r.repairs_completed.val += 1;
    return true;
}

// Stage 41B LSE peer repair for Superblock A/B slots (0 = offset 0, 1 = offset 4096)!
fn serve_repair_sb<D>(peer_dev: D&, s: sim::Sim&, slot: i64, out_sb: u8[>..]&) -> bool {
    out_sb.clear();
    if slot != 0 && slot != 1 { return false; }
    let off = slot * gfork_core::PAGE_SIZE;
    let rr = gfork_core::bio_read(peer_dev, s, off, gfork_core::PAGE_SIZE, out_sb);
    if !storage_sim::io_ok(rr) || out_sb.len != gfork_core::PAGE_SIZE { out_sb.clear(); return false; }
    var segs: gfork_core::ColdSegDesc[>..] = [];
    var curs: gfork_core::DurableCursor[>..] = [];
    let sb = gfork_core::decode_superblock(out_sb[..], segs, curs);
    if !sb.valid { out_sb.clear(); return false; }
    return true;
}

fn apply_repair_sb<D>(r: VsrReplica&, dev: D&, s: sim::Sim&, slot: i64, sb_bytes: const u8[:]) -> bool {
    if r.state.halted || (slot != 0 && slot != 1) || sb_bytes.len != gfork_core::PAGE_SIZE { return false; }
    var segs: gfork_core::ColdSegDesc[>..] = [];
    var curs: gfork_core::DurableCursor[>..] = [];
    let sb = gfork_core::decode_superblock(sb_bytes, segs, curs);
    if !sb.valid { return false; }
    let off = slot * gfork_core::PAGE_SIZE;
    let wr = gfork_core::bio_write(dev, s, off, sb_bytes);
    if !storage_sim::io_ok(wr) || wr.bytes != gfork_core::PAGE_SIZE { return false; }
    if !storage_sim::io_ok(gfork_core::bio_fsync(dev, s)) { return false; }
    let start_sec = off / storage_sim::SECTOR_SIZE;
    let n_secs = gfork_core::PAGE_SIZE / storage_sim::SECTOR_SIZE;
    for si in 0..n_secs { gfork_core::bio_clear_lse(dev, start_sec + si); }
    r.repairs_completed.val += 1;
    return true;
}

// ============================================================================
// 2b. Live `#bits` Wire Framing for `VsrMsg` (TCP / `io_ring` Cluster Transport)
// ============================================================================

const VSR_WIRE_MAGIC: u32 = 0x56535232; // "VSR2" (includes commit_ts: u64le)
const VSR_WIRE_HDR:   i64 = 76;         // 72-byte header + 4-byte CRC32C over header[0..72] + key + val
const VSR_MAX_KV:     i64 = 4194304;    // Stage 39A Ceiling 3: 4 MiB batch payload ceiling

pure fn vsr_kind_to_u8(k: VsrMsgKind) -> u8 {
    return match k {
        VsrMsgKind.Prepare         => 0,
        VsrMsgKind.PrepareOk       => 1,
        VsrMsgKind.Commit          => 2,
        VsrMsgKind.StartViewChange => 3,
        VsrMsgKind.DoViewChange    => 4,
        VsrMsgKind.StartView       => 5,
    };
}

pure fn u8_to_vsr_kind(b: u8) -> VsrMsgKind, bool {
    if b == 0 { return VsrMsgKind.Prepare, true; }
    if b == 1 { return VsrMsgKind.PrepareOk, true; }
    if b == 2 { return VsrMsgKind.Commit, true; }
    if b == 3 { return VsrMsgKind.StartViewChange, true; }
    if b == 4 { return VsrMsgKind.DoViewChange, true; }
    if b == 5 { return VsrMsgKind.StartView, true; }
    return VsrMsgKind.Prepare, false;
}

fn encode_vsr_msg(msg: const VsrMsg&, key: const u8[:], val: const u8[:], out: u8[>..]&) -> bool {
    if key.len < 0 || val.len < 0 || key.len > VSR_MAX_KV || val.len > VSR_MAX_KV { return false; }
    if msg.from_id < 0 || msg.to_id < 0 || msg.from_id > 0x7FFFFFFF || msg.to_id > 0x7FFFFFFF { return false; }
    let base = out.len;
    out.resize(base + VSR_WIRE_HDR, 0);
    binary::put_u32le(out[..], base + 0,  VSR_WIRE_MAGIC);
    out[base + 4] = vsr_kind_to_u8(msg.kind);
    out[base + 5] = msg.op_kind;
    out[base + 6] = msg.table_id;
    out[base + 7] = if msg.is_fence { 1 } else { 0 };
    binary::put_u32le(out[..], base + 8,  msg.from_id as! u32);
    binary::put_u32le(out[..], base + 12, msg.to_id as! u32);
    binary::put_u64le(out[..], base + 16, msg.view);
    binary::put_u64le(out[..], base + 24, msg.last_normal_view);
    binary::put_u64le(out[..], base + 32, msg.op_no);
    binary::put_u64le(out[..], base + 40, msg.commit_no);
    binary::put_u64le(out[..], base + 48, msg.commit_ts);
    binary::put_u32le(out[..], base + 56, msg.schema_ver);
    binary::put_u32le(out[..], base + 60, msg.target_ver);
    binary::put_u32le(out[..], base + 64, key.len as! u32);
    binary::put_u32le(out[..], base + 68, val.len as! u32);
    var c = crc32c(out[base..base + 72], 0);
    if key.len > 0 { c = crc32c(key, c); }
    if val.len > 0 { c = crc32c(val, c); }
    binary::put_u32le(out[..], base + 72, c);
    if key.len > 0 { out.append(key); }
    if val.len > 0 { out.append(val); }
    return true;
}

// Stage 43B: Zero-copy `VsrMsg` wire decoder returning key/val offsets directly inside `buf`!
fn decode_vsr_msg_view(buf: const u8[:], out_msg: VsrMsg&,
                       k_off: i64&, k_len: i64&, v_off: i64&, v_len: i64&) -> bool {
    k_off = 0; k_len = 0; v_off = 0; v_len = 0;
    if buf.len < VSR_WIRE_HDR { return false; }
    var ok = false;
    var klen: i64 = 0;
    var vlen: i64 = 0;
    var hdr_crc: u32 = 0;
    var m = VsrMsg {};
    match buf[0..VSR_WIRE_HDR] {
        #bits(magic: u32le, kind_b: u8, op_k: u8, tbl: u8, fnc: u8,
              from_u: u32le, to_u: u32le,
              vw: u64le, lnv: u64le, opn: u64le, cmt: u64le, cts: u64le,
              sver: u32le, tver: u32le, kl: u32le, vl: u32le, fcrc: u32le) => {
            let kd, kok = u8_to_vsr_kind(kind_b);
            klen = kl;
            vlen = vl;
            hdr_crc = fcrc;
            if magic == VSR_WIRE_MAGIC && kok && fnc <= 1 &&
               from_u <= 0x7FFFFFFF && to_u <= 0x7FFFFFFF &&
               klen <= VSR_MAX_KV && vlen <= VSR_MAX_KV &&
               VSR_WIRE_HDR + klen + vlen == buf.len {
                m.kind = kd;
                m.op_kind = op_k;
                m.table_id = tbl;
                m.is_fence = fnc != 0;
                m.from_id = from_u;
                m.to_id = to_u;
                m.view = vw;
                m.last_normal_view = lnv;
                m.op_no = opn;
                m.commit_no = cmt;
                m.commit_ts = cts;
                m.schema_ver = sver;
                m.target_ver = tver;
                m.k_off = VSR_WIRE_HDR;
                m.k_len = klen;
                m.v_off = VSR_WIRE_HDR + klen;
                m.v_len = vlen;
                ok = true;
            }
        },
        _ => {},
    };
    if !ok { return false; }
    var calc = crc32c(buf[0..72], 0);
    if klen > 0 { calc = crc32c(buf[VSR_WIRE_HDR..VSR_WIRE_HDR + klen], calc); }
    if vlen > 0 { calc = crc32c(buf[VSR_WIRE_HDR + klen..VSR_WIRE_HDR + klen + vlen], calc); }
    if calc != hdr_crc { return false; }
    k_off = VSR_WIRE_HDR;
    k_len = klen;
    v_off = VSR_WIRE_HDR + klen;
    v_len = vlen;
    out_msg = m;
    return true;
}

fn decode_vsr_msg(buf: const u8[:], out_msg: VsrMsg&, out_key: u8[>..]&, out_val: u8[>..]&) -> bool {
    out_key.clear();
    out_val.clear();
    var ko: i64 = 0; var kl: i64 = 0; var vo: i64 = 0; var vl: i64 = 0;
    if !decode_vsr_msg_view(buf, out_msg, ko, kl, vo, vl) { return false; }
    out_msg.k_off = 0;
    out_msg.v_off = 0;
    if kl > 0 { out_key.append(buf[ko..ko + kl]); }
    if vl > 0 { out_val.append(buf[vo..vo + vl]); }
    return true;
}

// ============================================================================
// 3. Crash-Safe Deterministic Bit-Identical Compaction (`.Compactable` vs `.Forever`)
// ============================================================================

pure fn cmp_rec_key(a: const gfork_core::KvRec&, b: const gfork_core::KvRec&, arena: const u8[:]) -> i64 {
    if a.table_id < b.table_id { return -1; }
    if a.table_id > b.table_id { return 1; }
    let ka = arena[a.k_off..a.k_off + a.k_len];
    let kb = arena[b.k_off..b.k_off + b.k_len];
    let n = min(ka.len, kb.len);
    for i in 0..n {
        if ka[i] < kb[i] { return -1; }
        if ka[i] > kb[i] { return 1; }
    }
    if ka.len < kb.len { return -1; }
    if ka.len > kb.len { return 1; }
    if a.lsn < b.lsn { return -1; }
    if a.lsn > b.lsn { return 1; }
    return 0;
}

pure fn overlaps_any_live(segs: const gfork_core::ColdSegDesc[:], off: u64, len: u64) -> bool {
    let end = off + len;
    for cs in segs {
        let cs_end = cs.disk_off + cs.disk_len;
        if off < cs_end && cs.disk_off < end { return true; }
    }
    return false;
}

// Iterative O(N log N) deterministic merge sort for compaction (replaces O(N^2) insertion sort!).
// When `by_lsn_only == true` (ledger / append-only `.Forever` tables), sorts strictly by ascending `lsn`
// so `gfork_ledger::replay_from_core_dev` NEVER bricks on monotonic-LSN check after compaction!
fn sort_recs_mergesort(recs: gfork_core::KvRec[>..]&, arena: const u8[:], by_lsn_only: bool) {
    if recs.len <= 1 { return; }
    if by_lsn_only {
        sort(recs[..]) { a, b => a.lsn < b.lsn };
    } else {
        sort(recs[..]) { a, b =>
            let c = cmp_rec_key(a, b, arena);
            c < 0 || (c == 0 && a.lsn < b.lsn)
        };
    }
}

// Deterministically compacts all Cold segments into a single canonically sorted Cold segment
// written strictly to a NON-OVERLAPPING free region BEFORE flipping the durable A/B superblock
// (crash-safe: power loss before superblock flip leaves every live old Cold segment intact!).
// Preserves strict monotonic LSN order for `GforkLedger` (`LEDGER_TID = 40`) & `.Forever` tables!
fn compact_cold_deterministic<D>(core: gfork_core::GforkCore&, dev: D&,
                                 mlog: merkle_log::MerkleLog&, tamper_evident: bool,
                                 target_seg_id: u64, s: sim::Sim&) -> bool, u8[32] {
    let zero_d: u8[32] = [0; 32];
    if core.cold_segs.len == 0 { return true, zero_d; }

    var comp_recs: gfork_core::KvRec[>..] = [];
    var append_recs: gfork_core::KvRec[>..] = [];
    var all_arena: u8[>..] = [];
    for seg in core.cold_segs {
        var raw: u8[>..] = [];
        let rr = gfork_core::bio_read(dev, s, seg.disk_off as i64, seg.disk_len as i64, raw);
        if !storage_sim::io_ok(rr) || raw.len != seg.disk_len { return false, zero_d; }
        var seg_recs: gfork_core::KvRec[>..] = [];
        var seg_arena: u8[>..] = [];
        if !gfork_core::decode_cold_segment(raw[..], seg.digest, seg_recs, seg_arena) {
            return false, zero_d;
        }
        let base_off = all_arena.len;
        all_arena.append(seg_arena[..]);
        for r in seg_recs {
            var nr = r;
            nr.k_off += base_off;
            nr.v_off += base_off;
            if nr.table_id == LEDGER_TID || !merkle_log::can_compact_bucket(mlog, nr.table_id) {
                append_recs.push(nr);
            } else {
                comp_recs.push(nr);
            }
        }
    }

    sort_recs_mergesort(comp_recs, all_arena[..], false);
    sort_recs_mergesort(append_recs, all_arena[..], true);

    var kept: gfork_core::KvRec[>..] = [];
    var i: i64 = 0;
    while i < comp_recs.len {
        let first = comp_recs[i];
        let fk = all_arena[first.k_off..first.k_off + first.k_len];
        var j = i + 1;
        while j < comp_recs.len {
            let nxt = comp_recs[j];
            if nxt.table_id != first.table_id { break; }
            let nk = all_arena[nxt.k_off..nxt.k_off + nxt.k_len];
            if nk != fk { break; }
            j += 1;
        }
        // Stage 52B (`CP-205`): Fold `OP_DELTA` chains (`is_delta == true`) cleanly onto the base during Cold compaction!
        var base_idx: i64 = -1;
        var k = j - 1;
        while k >= i {
            if !comp_recs[k].is_delta { base_idx = k; break; }
            k -= 1;
        }
        let latest = comp_recs[j - 1];
        if !latest.is_delta {
            if !latest.deleted { kept.push(latest); }
        } else {
            var cur_val: u8[>..] = [];
            if base_idx >= 0 && !comp_recs[base_idx].deleted {
                let br = comp_recs[base_idx];
                cur_val.append(all_arena[br.v_off..br.v_off + br.v_len]);
            }
            let d_start = if base_idx >= 0 { base_idx + 1 } else { i };
            for di in d_start..j {
                let dr = comp_recs[di];
                var nxt_val: u8[>..] = [];
                gfork_core::apply_delta_chain(cur_val[..], all_arena[dr.v_off..dr.v_off + dr.v_len], nxt_val);
                cur_val.clear();
                cur_val.append(nxt_val[..]);
            }
            let vo = all_arena.len;
            all_arena.append(cur_val[..]);
            var folded_rec = latest;
            folded_rec.is_delta = false;
            folded_rec.deleted = false;
            folded_rec.v_off = vo;
            folded_rec.v_len = cur_val.len;
            kept.push(folded_rec);
        }
        i = j;
    }
    for ar in append_recs { kept.push(ar); }

    var seg_bytes: u8[>..] = [];
    var desc = gfork_core::encode_cold_segment(target_seg_id, kept[..], all_arena[..], seg_bytes);
    let cold_start = (gfork_core::WAL_START_OFF + core.cfg.wal_zone_bytes) as u64;
    let slen = seg_bytes.len as u64;

    // Select a strictly non-overlapping free region so pre-flip crashes NEVER clobber live segments!
    var target_off = core.cold_next_off;
    if (target_off as i64) + seg_bytes.len > core.cfg.disk_cap_bytes ||
       overlaps_any_live(core.cold_segs[..], target_off, slen) {
        if !overlaps_any_live(core.cold_segs[..], cold_start, slen) &&
           (cold_start as i64) + seg_bytes.len <= core.cfg.disk_cap_bytes {
            target_off = cold_start;
        } else {
            return false, zero_d;
        }
    }
    desc.disk_off = target_off;

    let wr = gfork_core::bio_write(dev, s, desc.disk_off as i64, seg_bytes[..]);
    if !storage_sim::io_ok(wr) { return false, zero_d; }
    let fr = gfork_core::bio_fsync(dev, s);
    if !storage_sim::io_ok(fr) { return false, zero_d; }

    var saved_segs: gfork_core::ColdSegDesc[>..] = [];
    for cs in core.cold_segs { saved_segs.push(cs); }
    let saved_next_off = core.cold_next_off;
    let saved_next_id = core.next_seg_id;
    let saved_min_ret = core.min_retained_lsn;

    core.cold_segs.clear();
    core.cold_segs.push(desc);
    core.cold_next_off = target_off + slen;
    if target_seg_id >= core.next_seg_id { core.next_seg_id = target_seg_id + 1; }
    if core.bounds.flushed > core.min_retained_lsn { core.min_retained_lsn = core.bounds.flushed; }

    if !gfork_core::write_superblock_durable(core, dev, s) {
        core.cold_segs.clear();
        for cs in saved_segs { core.cold_segs.push(cs); }
        core.cold_next_off = saved_next_off;
        core.next_seg_id = saved_next_id;
        core.min_retained_lsn = saved_min_ret;
        return false, zero_d;
    }
    if tamper_evident {
        let _ = merkle_log::anchor_compaction_epoch(mlog, desc.digest, core.bounds.flushed);
    }
    return true, desc.digest;
}

// ============================================================================
// Stage 46B: Rolling-Upgrade & Rollback Helpers (`V_n <-> V_{n+1}`)
// ============================================================================

// Returns true iff 100% of replicas in `vers` support `target_ver` (required before strict `version_fence` activation).
pure fn all_replicas_support_ver(vers: const u32[:], target_ver: u32) -> bool {
    if vers.len == 0 || target_ver == 0 { return false; }
    for v in vers {
        if v < target_ver { return false; }
    }
    return true;
}

// Simulates a rolling-restart binary upgrade (`V_n -> V_{n+1}`) or emergency rollback (`V_{n+1} -> V_n`).
// Fail-closed: rejects restarting a halted replica or downgrading below committed `schema_ver` / any prepared fence!
fn upgrade_replica_binary(r: VsrReplica&, new_max_ver: u32) -> bool {
    if r.state.halted || new_max_ver == 0 || new_max_ver < r.state.schema_ver { return false; }
    for op in r.ops {
        if op.is_fence && op.target_ver > new_max_ver { return false; }
    }
    r.max_supported_ver = new_max_ver;
    return true;
}

// `CP-195r`: 1-RTT $O(d)$-wire `RIBLT` Cold-Segment reconciliation for lagging VSR replicas.
fn vsr_cold_riblt_catchup(local_core: const gfork_core::GforkCore&,
                          remote_core: const gfork_core::GforkCore&,
                          only_local_segs: u64[>..]&, only_remote_segs: u64[>..]&,
                          max_syms: i64 = 4096) -> i64, bool {
    var l_ids: u64[>..] = [];
    var r_ids: u64[>..] = [];
    for s in local_core.cold_segs { l_ids.push(s.seg_id); }
    for s in remote_core.cold_segs { r_ids.push(s.seg_id); }
    return riblt::reconcile_adaptive(l_ids[..], r_ids[..], only_local_segs, only_remote_segs, max_syms);
}
