// Stage 34A2: Clock-Independent Multi-VSR HA Consensus, Protocol-Aware LSE Online
// Chunk Repair, Continuous Background Checksum Scrubbing, Crash-Safe Deterministic
// Bit-Identical Compaction, `version_fence` Rolling Upgrades & Native `@spec::model("gfork_vsr")`.
//
// Uses Stage 32D `match role, msg.kind` 2-arg state-machine dispatch (1:1 isomorphic
// with `gfork_vsr` `@spec`), `time::MonoNs` (strictly immune to `WallSec` ±60s skew),
// `#align(128)` `CachePadded<u64>` counters, and integrates directly with `GforkCore`
// and opt-in `merkle_log::MerkleLog`.
import std, sim, time, blake3, storage_sim, gfork_core, merkle_log, spec, trace_ir;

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

inline fn put_u32_le(dst: u8[:], off: i64, v: u32) {
    dst[off + 0] = (v & 255) as! u8;
    dst[off + 1] = ((v >> 8) & 255) as! u8;
    dst[off + 2] = ((v >> 16) & 255) as! u8;
    dst[off + 3] = ((v >> 24) & 255) as! u8;
}

inline fn put_u64_le(dst: u8[:], off: i64, v: u64) {
    dst[off + 0] = (v & 255) as! u8;
    dst[off + 1] = ((v >> 8) & 255) as! u8;
    dst[off + 2] = ((v >> 16) & 255) as! u8;
    dst[off + 3] = ((v >> 24) & 255) as! u8;
    dst[off + 4] = ((v >> 32) & 255) as! u8;
    dst[off + 5] = ((v >> 40) & 255) as! u8;
    dst[off + 6] = ((v >> 48) & 255) as! u8;
    dst[off + 7] = ((v >> 56) & 255) as! u8;
}

struct VsrOp {
    op_no:        u64  = 0,
    view:         u64  = 0,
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

// Length-framed CRC32C over op header + key + val (collision-free across (k, v) splits).
fn op_frame_crc(prev_crc: u32, op_no: u64, view: u64, schema_ver: u32,
                is_fence: bool, target_ver: u32, op_kind: u8, table_id: u8,
                key: const u8[:], val: const u8[:]) -> u32 {
    var hdr: u8[35] = [0; 35];
    put_u64_le(hdr[..], 0, op_no);
    put_u64_le(hdr[..], 8, view);
    put_u32_le(hdr[..], 16, schema_ver);
    hdr[20] = if is_fence { 1 } else { 0 };
    put_u32_le(hdr[..], 21, target_ver);
    hdr[25] = op_kind;
    hdr[26] = table_id;
    put_u32_le(hdr[..], 27, key.len as! u32);
    put_u32_le(hdr[..], 31, val.len as! u32);
    var c = crc32c(hdr[..], prev_crc);
    if key.len > 0 { c = crc32c(key, c); }
    if val.len > 0 { c = crc32c(val, c); }
    return c;
}

fn append_vsr_op(r: VsrReplica&, op_no: u64, view: u64, schema_ver: u32,
                 is_fence: bool, target_ver: u32, op_kind: u8, table_id: u8,
                 key: const u8[:], val: const u8[:]) -> bool {
    if op_no != r.state.op_no + 1 || r.state.halted { return false; }
    let ko = r.op_arena.len;
    r.op_arena.append(key);
    let vo = r.op_arena.len;
    r.op_arena.append(val);
    let fcrc = op_frame_crc(r.last_crc, op_no, view, schema_ver, is_fence, target_ver, op_kind, table_id, key, val);
    r.ops.push(VsrOp {
        op_no: op_no,
        view: view,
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
    return vsr_state_advance_op(r.state, op_no);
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
        let idx = r.applied_no as i64;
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
        let enq = if op.op_kind == gfork_core::OP_DEL {
            gfork_core::enqueue_del(core, 0, op.table_id, k, op.op_no)
        } else {
            gfork_core::enqueue_put(core, 0, op.table_id, k, v, op.op_no)
        };
        if !enq { safe_halt(r); return false; }
        if r.tamper_evident {
            var op_hdr: u8[26] = [0; 26];
            put_u64_le(op_hdr[..], 0, op.op_no);
            op_hdr[8] = op.op_kind;
            op_hdr[9] = op.table_id;
            put_u64_le(op_hdr[..], 10, k.len as! u64);
            put_u64_le(op_hdr[..], 18, v.len as! u64);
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

// Primary proposes a KV put/del or strictly monotonic `version_fence` op and broadcasts `Prepare`.
fn propose_op(r: VsrReplica&, net: VsrNet&, s: sim::Sim&,
              is_fence: bool, target_ver: u32, op_kind: u8, table_id: u8,
              key: const u8[:], val: const u8[:],
              tr: trace_ir::TraceLog&, mono_now: time::MonoNs) -> u64 {
    if !is_primary(r) || r.state.halted { return 0; }
    if is_fence && (target_ver <= r.state.schema_ver || target_ver > r.max_supported_ver) {
        return 0;
    }
    let next_op = r.state.op_no + 1;
    if !append_vsr_op(r, next_op, r.state.view, r.state.schema_ver,
                      is_fence, target_ver, op_kind, table_id, key, val) {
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
    if dst.state.op_no > dst.state.commit_no {
        let keep = dst.state.commit_no as i64;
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
        dst.last_crc = if keep > 0 { dst.ops[keep - 1].frame_crc } else { 0 };
    }
    var cur = dst.state.op_no;
    while cur < src.state.op_no {
        let op = src.ops[cur as i64];
        let k = src.op_arena[op.k_off..op.k_off + op.k_len];
        let v = src.op_arena[op.v_off..op.v_off + op.v_len];
        if !append_vsr_op(dst, op.op_no, dst.state.view, op.schema_ver,
                          op.is_fence, op.target_ver, op.op_kind, op.table_id, k, v) {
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
    var ui = r.state.commit_no as i64;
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
        var ui = dst.state.commit_no as i64;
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
                                     msg.is_fence, msg.target_ver, msg.op_kind, msg.table_id, key, val) {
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
                var ai = r.state.commit_no as i64;
                let end_i = msg.op_no as i64;
                while ai < end_i {
                    r.op_ack_masks[ai] |= bit;
                    ai += 1;
                }
                let q = quorum_size(r.n_replicas);
                var next_c = r.state.commit_no;
                while next_c < r.state.op_no && popcount(r.op_ack_masks[next_c as i64]) >= q {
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
fn apply_repair_chunk(r: VsrReplica&, core: const gfork_core::GforkCore&,
                      dev: storage_sim::SimBlockDev&, s: sim::Sim&,
                      seg_idx: i64, raw_chunk: const u8[:]) -> bool {
    if r.state.halted || seg_idx < 0 || seg_idx >= core.cold_segs.len { return false; }
    let seg = core.cold_segs[seg_idx];
    if raw_chunk.len != seg.disk_len { return false; }
    let actual = blake3::hash(raw_chunk);
    if !blake3::digest_eq(actual, seg.digest) { return false; }
    let start_sec = (seg.disk_off as i64) / storage_sim::SECTOR_SIZE;
    let n_secs = (seg.disk_len + storage_sim::SECTOR_SIZE - 1) / storage_sim::SECTOR_SIZE;
    for si in 0..n_secs {
        storage_sim::sim_dev_clear_lse(dev, start_sec + si);
    }
    let wr = storage_sim::sim_dev_write_block(dev, s, seg.disk_off as i64, raw_chunk);
    if !storage_sim::io_ok(wr) { return false; }
    let fr = storage_sim::sim_dev_fsync(dev, s);
    if !storage_sim::io_ok(fr) { return false; }
    r.repairs_completed.val += 1;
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

// ============================================================================
// 4. Native `@spec::model("gfork_vsr")` (Per-Replica Views, Diverged Ops, Quorum DVC)
// ============================================================================

@spec::model("gfork_vsr")
struct VsrSpecModel {
    view:           u8[3]   = [0, 0, 0],
    last_norm_view: u8[3]   = [0, 0, 0],
    op_no:          u8[3]   = [0, 0, 0],
    // Tag of uncommitted op 1 / op 2 (encodes the view that proposed it -> detects split-brain divergence!)
    op1_view:       u8[3]   = [0, 0, 0],
    commit_no:      u8[3]   = [0, 0, 0],
    schema_ver:     u8[3]   = [1, 1, 1],
    corrupt:        bool[3] = [false, false, false],
    halted:         bool[3] = [false, false, false],
    max_committed:  u8      = 0,
    commit1_view:   u8      = 0, // Authoritative view tag once op 1 commits (must NEVER change!)
    repaired_once:  bool    = false,
    fenced_once:    bool    = false,
    vc_after_comm:  bool    = false,
    hb_phase:       u8      = 0, // toggles 0 <-> 1 for genuine live heartbeat cycles
}

pure fn spec_healthy(s: const VsrSpecModel&, i: i64) -> bool {
    return !s.halted[i] && !s.corrupt[i];
}

fn ::spec_step(cur: const gfork_vsr::VsrSpecModel&, em: spec::Emitter<gfork_vsr::VsrSpecModel>&) {
    // 0: Active primary in its own view proposes op (bounded op_no < 2).
    for i in 0..3 {
        if gfork_vsr::spec_healthy(cur, i) && (cur.view[i] % 3) == i && cur.op_no[i] < 2 {
            var n = cur;
            n.op_no[i] += 1;
            if n.op_no[i] == 1 { n.op1_view[i] = cur.view[i] + 1; }
            n.last_norm_view[i] = cur.view[i];
            spec::emit(em, 0, n);
        }
    }
    // 1: Backup in same view receives Prepare from primary (and reconciles uncommitted suffix if needed).
    for i in 0..3 {
        let p = (cur.view[i] % 3) as i64;
        if i != p && cur.view[i] == cur.view[p] &&
           gfork_vsr::spec_healthy(cur, i) && gfork_vsr::spec_healthy(cur, p) &&
           cur.op_no[i] < cur.op_no[p] {
            var n = cur;
            n.op_no[i] += 1;
            if n.op_no[i] == 1 { n.op1_view[i] = cur.op1_view[p]; }
            n.last_norm_view[i] = cur.view[i];
            spec::emit(em, 1, n);
        }
    }
    // 2: Quorum Commit by primary in its view (requires >= 2 healthy replicas in SAME view with matching op!).
    for p in 0..3 {
        if gfork_vsr::spec_healthy(cur, p) && (cur.view[p] % 3) == p {
            let next_c = cur.commit_no[p] + 1;
            if next_c <= cur.op_no[p] {
                var cnt: i64 = 0;
                for i in 0..3 {
                    if gfork_vsr::spec_healthy(cur, i) &&
                       cur.view[i] == cur.view[p] && cur.op_no[i] >= next_c &&
                       (next_c != 1 || cur.op1_view[i] == cur.op1_view[p]) {
                        cnt += 1;
                    }
                }
                if cnt >= 2 {
                    var n = cur;
                    n.commit_no[p] = next_c;
                    if next_c > n.max_committed { n.max_committed = next_c; }
                    if next_c == 1 && n.commit1_view == 0 { n.commit1_view = cur.op1_view[p]; }
                    for i in 0..3 {
                        if gfork_vsr::spec_healthy(n, i) &&
                           n.view[i] == n.view[p] && n.op_no[i] >= next_c && n.commit_no[i] < next_c {
                            n.commit_no[i] = next_c;
                        }
                    }
                    spec::emit(em, 2, n);
                }
            }
        }
    }
    // 3: Quorum of 2 replicas triggers ViewChange into view `nv` (bounded nv <= 2) and elects new primary `np`
    //    via exact VSR highest `(last_norm_view, op_no)` rule over that specific 2-replica quorum!
    for q_skip in 0..3 {
        let a = (q_skip + 1) % 3;
        let b = (q_skip + 2) % 3;
        if gfork_vsr::spec_healthy(cur, a) && gfork_vsr::spec_healthy(cur, b) {
            let nv = max(cur.view[a], cur.view[b]) + 1;
            let np = (nv % 3) as i64;
            if nv <= 2 && (np == a || np == b) {
                let best = if cur.last_norm_view[a] > cur.last_norm_view[b] ||
                              (cur.last_norm_view[a] == cur.last_norm_view[b] && cur.op_no[a] >= cur.op_no[b]) { a } else { b };
                let max_c = max(cur.commit_no[a], cur.commit_no[b]);
                var n = cur;
                n.view[a] = nv;
                n.view[b] = nv;
                n.last_norm_view[a] = nv;
                n.last_norm_view[b] = nv;
                // Both quorum members reconcile uncommitted suffixes from `best`!
                n.op_no[a] = cur.op_no[best];
                n.op_no[b] = cur.op_no[best];
                n.op1_view[a] = cur.op1_view[best];
                n.op1_view[b] = cur.op1_view[best];
                if max_c > n.commit_no[a] { n.commit_no[a] = max_c; }
                if max_c > n.commit_no[b] { n.commit_no[b] = max_c; }
                if cur.max_committed > 0 { n.vc_after_comm = true; }
                spec::emit(em, 3, n);
            }
        }
    }
    // 4: Lagging replica catches up via StartView from higher-view primary (reconciles stale uncommitted op!).
    for i in 0..3 {
        if gfork_vsr::spec_healthy(cur, i) {
            for p in 0..3 {
                if p != i && gfork_vsr::spec_healthy(cur, p) &&
                   (cur.view[p] % 3) == p && cur.view[p] > cur.view[i] {
                    var n = cur;
                    n.view[i] = cur.view[p];
                    n.last_norm_view[i] = cur.view[p];
                    n.op_no[i] = cur.op_no[p];
                    n.op1_view[i] = cur.op1_view[p];
                    n.commit_no[i] = cur.commit_no[p];
                    spec::emit(em, 4, n);
                }
            }
        }
    }
    // 5: VersionFence rolling upgrade (V2 quorum of r0 & r1 flips schema_ver 1->2; V1-only r2 halts!).
    if !cur.fenced_once && cur.max_committed >= 1 &&
       gfork_vsr::spec_healthy(cur, 0) && gfork_vsr::spec_healthy(cur, 1) && cur.view[0] == cur.view[1] {
        var n = cur;
        n.fenced_once = true;
        n.schema_ver[0] = 2;
        n.schema_ver[1] = 2;
        if !n.halted[2] { n.halted[2] = true; }
        spec::emit(em, 5, n);
    }
    // 6: LSE / bit-flip fault on any non-corrupt healthy replica (at most 1 fault at a time).
    if !cur.repaired_once && !cur.corrupt[0] && !cur.corrupt[1] && !cur.corrupt[2] {
        for i in 0..3 {
            if gfork_vsr::spec_healthy(cur, i) && cur.op_no[i] > 0 {
                var n = cur;
                n.corrupt[i] = true;
                spec::emit(em, 6, n);
            }
        }
    }
    // 7: Protocol-aware online LSE repair from healthy peer (or fail-closed safe_halt if no healthy peer!).
    for i in 0..3 {
        if cur.corrupt[i] && !cur.halted[i] {
            var has_peer = false;
            for peer in 0..3 {
                if peer != i && gfork_vsr::spec_healthy(cur, peer) && cur.op_no[peer] >= cur.op_no[i] {
                    has_peer = true;
                }
            }
            var n = cur;
            if has_peer {
                n.corrupt[i] = false;
                n.repaired_once = true;
            } else {
                n.halted[i] = true;
            }
            spec::emit(em, 7, n);
        }
    }
    // 8: Live heartbeat toggle (genuine non-stuttering liveness at bounded horizon).
    var nh = cur;
    nh.hb_phase = if cur.hb_phase == 0 { 1 } else { 0 };
    spec::emit(em, 8, nh);
}

pure fn ::spec_inv(s: const gfork_vsr::VsrSpecModel&, idx: i64) -> bool {
    if idx == 0 {
        // CommitBoundedByOp
        for i in 0..3 { if s.commit_no[i] > s.op_no[i] { return false; } }
        return true;
    }
    if idx == 1 {
        // CommittedOpAgreement (no split-brain: every replica with commit_no >= 1 agrees on op1_view == commit1_view!)
        if s.commit1_view > 0 {
            for i in 0..3 {
                if s.commit_no[i] >= 1 && s.op1_view[i] != s.commit1_view { return false; }
            }
        }
        return true;
    }
    if idx == 2 {
        // CommittedDurability (every primary at the max cluster view retains op_no >= max_committed!)
        var max_v: u8 = 0;
        for i in 0..3 { if s.view[i] > max_v { max_v = s.view[i]; } }
        let p = (max_v % 3) as i64;
        if s.view[p] == max_v && gfork_vsr::spec_healthy(s, p) {
            if s.op_no[p] < s.max_committed { return false; }
        }
        return true;
    }
    if idx == 3 {
        // VersionFenceSafety: V1-only replica 2 never silently applies schema_ver == 2!
        return s.schema_ver[2] == 1 && (!s.fenced_once || s.halted[2]);
    }
    return true;
}

pure fn ::spec_wit(s: const gfork_vsr::VsrSpecModel&, idx: i64) -> bool {
    if idx == 0 { return s.vc_after_comm && s.max_committed >= 1 && s.commit1_view > 0; }
    if idx == 1 { return s.fenced_once && s.schema_ver[0] == 2 && s.halted[2]; }
    if idx == 2 { return s.repaired_once && !s.corrupt[0] && !s.corrupt[1] && !s.corrupt[2]; }
    return false;
}

pure fn ::spec_temp(s: const gfork_vsr::VsrSpecModel&, idx: i64, is_q: bool) -> bool {
    if idx == 0 { return s.max_committed >= 2 && s.fenced_once && s.repaired_once; }
    return false;
}

fn verify_vsr_spec(rep: spec::VerifyReport&) {
    let inits: VsrSpecModel[1] = [VsrSpecModel {}];
    let acts: (const u8[:])[9] = [
        "propose", "prepare", "quorum_commit", "quorum_view_change",
        "start_view_catchup", "version_fence", "lse_fault", "lse_repair", "heartbeat",
    ];
    let invs: (const u8[:])[4] = [
        "CommitBoundedByOp", "CommittedOpAgreement", "CommittedDurability", "VersionFenceSafety",
    ];
    let wits: (const u8[:])[3] = ["ViewChangeAfterCommit", "VersionFenceHaltsV1", "LseRepairedOnline"];
    let temps: spec::TemporalDesc[1] = [
        spec::TemporalDesc { name: "CanCommitFenceAndRepair", kind: spec::TEMP_POSSIBLE },
    ];
    spec::verify_exact(
        inits[..], acts[..], invs[..], wits[..], temps[..],
        spec::VerifyOpts { check_deadlock: true, check_coverage: true, check_temporal: true, progress_every: 0, .. },
        rep,
    );
}
