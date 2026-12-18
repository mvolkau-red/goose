// Stage 34A2: Clock-Independent Multi-VSR HA Consensus, Protocol-Aware LSE Online
// Chunk Repair, Continuous Background Checksum Scrubbing, Crash-Safe Deterministic
// Bit-Identical Compaction & `version_fence` Rolling Upgrades (formal spec in `stdlib/specs/gfork_vsr_spec.goose`).
//
// Uses Stage 32D `match role, msg.kind` 2-arg state-machine dispatch (1:1 isomorphic
// with `gfork_vsr` `@spec`), `time::MonoNs` (strictly immune to `WallSec` ±60s skew),
// `#align(128)` `CachePadded<u64>` counters, and integrates directly with `GforkCore`
// and opt-in `merkle_log::MerkleLog`.
import std, sim, time, binary, blake3, storage_sim, gfork_core, merkle_log, trace_ir;

namespace gfork_vsr;

const MAX_REPLICAS: i64 = 6;

enum ReplicaRole {
    Normal,
    ViewChange,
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
    drop_ppm:     i64            = 0,
    dup_ppm:      i64            = 0,
    queue:        VsrMsg[>..]    = [],
    arena:        u8[>..]        = [],
    sent_count:   u64            = 0,
    dropped_cnt:  u64            = 0,
}

fn net_init(net: VsrNet&, n_replicas: i64) {
    assert(n_replicas >= 3 && n_replicas <= MAX_REPLICAS);
    net.n_replicas = n_replicas;
    for i in 0..36 { net.blocked[i] = false; }
    net.drop_ppm = 0;
    net.dup_ppm = 0;
    net.queue.clear();
    net.arena.clear();
    net.sent_count = 0;
    net.dropped_cnt = 0;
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
    if msg_in.from_id < 0 || msg_in.from_id >= net.n_replicas ||
       msg_in.to_id < 0 || msg_in.to_id >= net.n_replicas ||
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
    var m = msg_in;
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
}

pure fn is_primary(r: const VsrReplica&) -> bool {
    return match r.role {
        .Normal => !r.state.halted && primary_of(r.state.view, r.n_replicas) == r.id,
        _       => false,
    };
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
fn truncate_log(r: VsrReplica&, up_to_op: u64) -> bool {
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

// Applies committed VSR ops `(applied_no .. commit_no]` deterministically into `GforkCore`
// (chunked at `WORKER_RING_CAP` to support arbitrarily long catchup!) and domain-frames
// each op `(op_no, op_kind, table_id, k.len, v.len, k, v)` into opt-in `MerkleLog`.
fn apply_committed<D>(r: VsrReplica&, core: gfork_core::GforkCore&, dev: D&,
                      mlog: merkle_log::MerkleLog&, s: sim::Sim&) -> bool {
    if r.state.halted { return false; }
    var batch_hasher = blake3::Hasher {};
    blake3::init(batch_hasher);
    var pending_in_batch: i64 = 0;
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
        }
    }
    if pending_in_batch > 0 {
        if !flush_apply_batch(r, core, dev, mlog, s, batch_hasher) { return false; }
    }
    return true;
}

// Primary proposes a KV put/del, batch payload (up to 4 MiB), or strictly monotonic `version_fence`
// op with optional strictly monotonic `commit_ts` and broadcasts `Prepare`.
fn propose_op(r: VsrReplica&, net: VsrNet&, s: sim::Sim&,
              is_fence: bool, target_ver: u32, op_kind: u8, table_id: u8,
              key: const u8[:], val: const u8[:],
              tr: trace_ir::TraceLog&, mono_now: time::MonoNs, commit_ts: u64 = 0) -> u64 {
    if !is_primary(r) || r.state.halted { return 0; }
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
    let label = if is_fence { "version_fence" } else { "prepare" };
    trace_ir::record(tr, mono_now.ns as! u64, next_op, r.state.view, 0,
                     trace_ir::EventKind.Send, str("n", r.id), "cluster", label);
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

fn propose_del(r: VsrReplica&, net: VsrNet&, s: sim::Sim&, table_id: u8,
               key: const u8[:], tr: trace_ir::TraceLog&, mono_now: time::MonoNs) -> u64 {
    return propose_op(r, net, s, false, r.state.schema_ver, gfork_core::OP_DEL, table_id, key, "", tr, mono_now);
}

fn propose_version_fence(r: VsrReplica&, net: VsrNet&, s: sim::Sim&, new_schema_ver: u32,
                         tr: trace_ir::TraceLog&, mono_now: time::MonoNs) -> u64 {
    return propose_op(r, net, s, true, new_schema_ver, gfork_core::OP_PUT, 0, "__fence__", "", tr, mono_now);
}

// Clock-independent view change triggered strictly by `time::MonoNs` timeout!
fn start_view_change(r: VsrReplica&, net: VsrNet&, s: sim::Sim&, new_view: u64,
                     tr: trace_ir::TraceLog&, mono_now: time::MonoNs) {
    if r.state.halted || new_view <= r.state.view { return; }
    if !vsr_state_set_view(r.state, new_view) { return; }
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
    trace_ir::record(tr, mono_now.ns as! u64, r.state.op_no, new_view, 0,
                     trace_ir::EventKind.Checkpoint, str("n", r.id), "cluster", "start_view_change");
    for peer in 0..r.n_replicas {
        if peer == r.id { continue; }
        net_send(net, s, VsrMsg {
            kind: VsrMsgKind.StartViewChange,
            from_id: r.id,
            to_id: peer,
            view: new_view,
            op_no: r.state.op_no,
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
    if !is_primary(r) && elapsed >= r.view_change_timeout_ms {
        start_view_change(r, net, s, r.state.view + 1, tr, now_m);
    }
}

// Re-syncs any diverged uncommitted suffix and missing ops from an authoritative peer,
// trimming dead `op_arena` bytes on rollback so repeated view changes never leak RAM.
fn sync_log_from_peer(dst: VsrReplica&, src: const VsrReplica&) -> bool {
    if dst.state.halted { return false; }
    if src.state.op_no < dst.state.commit_no { return false; }
    // Pre-check peer log floor BEFORE any destructive rollback on `dst`!
    let sync_from = if dst.state.op_no > dst.state.commit_no { dst.state.commit_no } else { dst.state.op_no };
    if sync_from < src.state.op_no && sync_from < src.log_base_op { return false; }
    if dst.state.op_no > dst.state.commit_no {
        if dst.state.commit_no < dst.log_base_op { return false; }
        let keep = (dst.state.commit_no - dst.log_base_op) as i64;
        while dst.ops.len > keep {
            dst.ops.pop();
            dst.op_ack_masks.pop();
        }
        let new_arena_len = if keep > 0 {
            let last = dst.ops[keep - 1];
            last.v_off + last.v_len
        } else { 0 };
        if new_arena_len < dst.op_arena.len {
            dst.op_arena.pop_n(dst.op_arena.len - new_arena_len);
        }
        dst.state = VsrLogState {
            view: dst.state.view,
            op_no: dst.state.commit_no,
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
    }
    var cur = dst.state.op_no;
    while cur < src.state.op_no {
        if cur < src.log_base_op { return false; }
        let sidx = (cur - src.log_base_op) as i64;
        if sidx >= src.ops.len { return false; }
        let op = src.ops[sidx];
        let k = src.op_arena[op.k_off..op.k_off + op.k_len];
        let v = src.op_arena[op.v_off..op.v_off + op.v_len];
        if !append_vsr_op(dst, op.op_no, dst.state.view, op.schema_ver,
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
    let target_c = min(r.dvc_max_commit, r.state.op_no);
    if target_c > r.state.commit_no {
        let _ = vsr_state_advance_commit(r.state, target_c);
        let _ = apply_committed(r, core, dev, mlog, s);
    }
    // Reset ack masks for any uncommitted ops `(commit_no .. op_no]` so they require new-view quorum!
    let self_bit = (1 as u64) << (r.id as! u64);
    var ui = if r.state.commit_no >= r.log_base_op { (r.state.commit_no - r.log_base_op) as i64 } else { 0 };
    while ui < r.op_ack_masks.len {
        r.op_ack_masks[ui] = self_bit;
        ui += 1;
    }
    trace_ir::record(tr, mono_now.ns as! u64, r.state.commit_no, r.state.view, 0,
                     trace_ir::EventKind.Checkpoint, str("n", r.id), "cluster", "start_view");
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

// Single authoritative post-sync finalizer (fixes P0-1, P0-2, and P0-3):
//   - Reconciles diverged uncommitted suffix and missing ops from `src`;
//   - If `dst` is a new primary finishing `DoViewChange`, advances `commit_no` to `dvc_max_commit`
//     and broadcasts post-sync `StartView`;
//   - Otherwise (backup synced from `StartView`/`Prepare`), advances `commit_no` to `pending_sync_commit`,
//     applies committed ops, and sends `PrepareOk(op_no)` if any uncommitted ops exist (VSR §4.2 step 5)!
fn finish_sync_from_peer<D>(dst: VsrReplica&, src: const VsrReplica&,
                            core: gfork_core::GforkCore&, dev: D&,
                            mlog: merkle_log::MerkleLog&, net: VsrNet&, s: sim::Sim&,
                            tr: trace_ir::TraceLog&, mono_now: time::MonoNs) {
    if dst.state.halted { return; }
    if !sync_log_from_peer(dst, src) {
        dst.dvc_pending_start_view = false;
        return;
    }
    if dst.dvc_pending_start_view && primary_of(dst.state.view, dst.n_replicas) == dst.id {
        complete_primary_start_view(dst, core, dev, mlog, net, s, tr, mono_now);
        return;
    }
    dst.dvc_pending_start_view = false;
    let target_c = min(dst.pending_sync_commit, dst.state.op_no);
    dst.pending_sync_commit = 0;
    if target_c > dst.state.commit_no {
        if vsr_state_advance_commit(dst.state, target_c) {
            let _ = apply_committed(dst, core, dev, mlog, s);
        }
    }
    // VSR §4.2 step 5: ack synced uncommitted suffix in the new view so primary never deadlocks!
    if !dst.state.halted && !is_primary(dst) && dst.state.op_no > dst.state.commit_no {
        // Only ack uncommitted suffix if no unsupported version_fence sits in `(commit_no .. op_no]`.
        var can_ack = true;
        var ui = if dst.state.commit_no >= dst.log_base_op { (dst.state.commit_no - dst.log_base_op) as i64 } else { 0 };
        while ui < dst.ops.len {
            if dst.ops[ui].is_fence && dst.ops[ui].target_ver > dst.max_supported_ver {
                can_ack = false;
                break;
            }
            ui += 1;
        }
        if can_ack {
            net_send(net, s, VsrMsg {
                kind: VsrMsgKind.PrepareOk,
                from_id: dst.id,
                to_id: primary_of(dst.state.view, dst.n_replicas),
                view: dst.state.view,
                op_no: dst.state.op_no,
                ..
            }, "", "");
        }
    }
}

// Stage 32D 2-arg `match r.role, msg.kind` handler — 1:1 isomorphic to `@spec` `gfork_vsr`!
// Returns >= 0 (`peer_id`) when caller must call `finish_sync_from_peer(r, peers[peer_id], ...)`.
fn handle_msg<D>(r: VsrReplica&, core: gfork_core::GforkCore&, dev: D&,
                 mlog: merkle_log::MerkleLog&, net: VsrNet&, s: sim::Sim&,
                 msg: const VsrMsg&, key: const u8[:], val: const u8[:],
                 tr: trace_ir::TraceLog&, mono_now: time::MonoNs) -> i64 {
    if r.state.halted || msg.from_id < 0 || msg.from_id >= r.n_replicas { return -1; }
    var need_sync_from: i64 = -1;
    match r.role, msg.kind {
        .Normal, .Prepare => {
            if msg.view == r.state.view && msg.from_id == primary_of(r.state.view, r.n_replicas) {
                r.last_heartbeat_mono = mono_now;
                if msg.is_fence && (msg.target_ver <= r.state.schema_ver || msg.target_ver > r.max_supported_ver) {
                    // Never PrepareOk an unsupported or downgrade version_fence (preserves V1 quorum!).
                    return -1;
                }
                if msg.op_no == r.state.op_no + 1 {
                    if append_vsr_op(r, msg.op_no, msg.view, msg.schema_ver,
                                     msg.is_fence, msg.target_ver, msg.op_kind, msg.table_id, key, val, msg.commit_ts) {
                        r.last_normal_view = r.state.view;
                        net_send(net, s, VsrMsg {
                            kind: VsrMsgKind.PrepareOk,
                            from_id: r.id,
                            to_id: msg.from_id,
                            view: r.state.view,
                            op_no: msg.op_no,
                            ..
                        }, "", "");
                    }
                } else if msg.op_no > r.state.op_no + 1 {
                    r.pending_sync_commit = msg.commit_no;
                    need_sync_from = msg.from_id;
                }
                if need_sync_from < 0 && msg.commit_no > r.state.commit_no && msg.commit_no <= r.state.op_no {
                    if vsr_state_advance_commit(r.state, msg.commit_no) {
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
                while next_c < r.state.op_no && next_c >= r.log_base_op &&
                      ((next_c - r.log_base_op) as i64) < r.op_ack_masks.len &&
                      popcount(r.op_ack_masks[(next_c - r.log_base_op) as i64]) >= q {
                    next_c += 1;
                }
                if next_c > r.state.commit_no {
                    if vsr_state_advance_commit(r.state, next_c) {
                        r.last_normal_view = r.state.view;
                        let _ = apply_committed(r, core, dev, mlog, s);
                        trace_ir::record(tr, mono_now.ns as! u64, next_c, r.state.view, 0,
                                         trace_ir::EventKind.Commit, str("n", r.id), "cluster", "vsr_commit");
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
            if msg.view == r.state.view && msg.from_id == primary_of(r.state.view, r.n_replicas) {
                r.last_heartbeat_mono = mono_now;
                if msg.commit_no > r.state.op_no {
                    r.pending_sync_commit = msg.commit_no;
                    need_sync_from = msg.from_id;
                } else if msg.commit_no > r.state.commit_no {
                    if vsr_state_advance_commit(r.state, msg.commit_no) {
                        let _ = apply_committed(r, core, dev, mlog, s);
                    }
                }
            }
        },
        .Normal | .ViewChange, .StartViewChange => {
            // Only higher views move a `.Normal` replica into `.ViewChange`; ignore stale/replayed SVC.
            if msg.view > r.state.view {
                start_view_change(r, net, s, msg.view, tr, mono_now);
            }
            let in_vc = match r.role { .ViewChange => true, _ => false };
            if in_vc && msg.view == r.state.view {
                r.svc_mask |= (1 as u64) << (msg.from_id as! u64);
                if popcount(r.svc_mask) >= quorum_size(r.n_replicas) {
                    let new_p = primary_of(r.state.view, r.n_replicas);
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
                start_view_change(r, net, s, msg.view, tr, mono_now);
            }
            let in_vc = match r.role { .ViewChange => true, _ => false };
            if in_vc && msg.view == r.state.view && primary_of(r.state.view, r.n_replicas) == r.id {
                r.dvc_mask |= (1 as u64) << (r.id as! u64);
                r.dvc_mask |= (1 as u64) << (msg.from_id as! u64);
                if msg.last_normal_view > r.dvc_best_normal_view ||
                   (msg.last_normal_view == r.dvc_best_normal_view && msg.op_no > r.dvc_best_op_no) {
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
        .Normal | .ViewChange, .StartView => {
            if msg.view >= r.state.view && msg.from_id == primary_of(msg.view, r.n_replicas) {
                let advancing_view = msg.view > r.state.view;
                if advancing_view {
                    let _ = vsr_state_set_view(r.state, msg.view);
                }
                r.role = ReplicaRole.Normal;
                r.dvc_pending_start_view = false;
                r.last_normal_view = msg.view;
                r.last_heartbeat_mono = mono_now;
                // Always reconcile against new primary whenever view changed, op_no differs,
                // or any uncommitted suffix exists — NEVER commit local stale ops before sync!
                if advancing_view || r.state.op_no != msg.op_no || r.state.op_no > r.state.commit_no {
                    r.pending_sync_commit = msg.commit_no;
                    need_sync_from = msg.from_id;
                } else if msg.commit_no > r.state.commit_no && msg.commit_no <= r.state.op_no {
                    if vsr_state_advance_commit(r.state, msg.commit_no) {
                        let _ = apply_committed(r, core, dev, mlog, s);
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

fn decode_vsr_msg(buf: const u8[:], out_msg: VsrMsg&, out_key: u8[>..]&, out_val: u8[>..]&) -> bool {
    out_key.clear();
    out_val.clear();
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
                m.k_off = 0;
                m.k_len = klen;
                m.v_off = 0;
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
    if klen > 0 { out_key.append(buf[VSR_WIRE_HDR..VSR_WIRE_HDR + klen]); }
    if vlen > 0 { out_val.append(buf[VSR_WIRE_HDR + klen..VSR_WIRE_HDR + klen + vlen]); }
    out_msg = m;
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

// Deterministically compacts all Cold segments into a single canonically sorted Cold segment
// written strictly to a NON-OVERLAPPING free region BEFORE flipping the durable A/B superblock
// (crash-safe: power loss before superblock flip leaves every live old Cold segment intact!).
fn compact_cold_deterministic<D>(core: gfork_core::GforkCore&, dev: D&,
                                 mlog: merkle_log::MerkleLog&, tamper_evident: bool,
                                 target_seg_id: u64, s: sim::Sim&) -> bool, u8[32] {
    var zero_d: u8[32] = [0; 32];
    if core.cold_segs.len == 0 { return true, zero_d; }

    var all_recs: gfork_core::KvRec[>..] = [];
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
            all_recs.push(nr);
        }
    }

    for i in 1..all_recs.len {
        let cur = all_recs[i];
        var j = i - 1;
        while j >= 0 && cmp_rec_key(all_recs[j], cur, all_arena[..]) > 0 {
            all_recs[j + 1] = all_recs[j];
            j -= 1;
        }
        all_recs[j + 1] = cur;
    }

    var kept: gfork_core::KvRec[>..] = [];
    var i: i64 = 0;
    while i < all_recs.len {
        let first = all_recs[i];
        let fk = all_arena[first.k_off..first.k_off + first.k_len];
        var j = i + 1;
        while j < all_recs.len {
            let nxt = all_recs[j];
            if nxt.table_id != first.table_id { break; }
            let nk = all_arena[nxt.k_off..nxt.k_off + nxt.k_len];
            if nk != fk { break; }
            j += 1;
        }
        if !merkle_log::can_compact_bucket(mlog, first.table_id) {
            for p in i..j { kept.push(all_recs[p]); }
        } else {
            let latest = all_recs[j - 1];
            if !latest.deleted { kept.push(latest); }
        }
        i = j;
    }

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
