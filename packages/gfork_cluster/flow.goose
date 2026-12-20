// Phase 39 Stage 39A: Durable Virtual-Object FSM + Constant-Time Webhook Verifier +
// `Last-Event-ID` `SharedStream` Catch-Up (`packages/gfork_cluster/flow.goose`, 0 C++ LOC).
//
// Composes directly over:
//   - `GforkKV` (`kv_batch_commit` / `kv_idem_claim`) for atomic `(state, outbox, timer, _idem)` commits
//   - `gfork_stream::StreamPartition` for durable delayed timers, leases, fencing, & DLQ
//   - `crypto::hmac_sha256` + `crypto::ct_eq` & `tls_crypto::ed25519_verify_raw` for CT webhook auth
//   - `sse::SharedStream` + `gfork_stream::watch_from` for zero-gap `Last-Event-ID` SSE catch-up
namespace flow;

import sim, time, binary, crypto, tls_crypto, gfork_core, gfork_kv, gfork_stream, sse;

const FLOW_OUTBOX_PREFIX: const u8[:] = "_flow_outbox/";
const FLOW_STATE_PREFIX:  const u8[:] = "_flow_state/";
const FLOW_IDEM_PREFIX:   const u8[:] = "_flow_idem/";
const FLOW_SAGA_PREFIX:   const u8[:] = "_flow_saga/";
const SAGA_WIRE_MAGIC:    u32         = 0x47415347; // "GSAG"

// ============================================================================
// 1. Atomic Single-Writer Durable Virtual-Object FSM Step + Transactional Outbox
// ============================================================================

// Encodes outbox record `[visible_at_wall_ns: i64le][payload bytes]` for atomic WAL storage.
fn encode_outbox_val(visible_at_wall_ns: i64, payload: const u8[:], out: u8[>..]&) {
    out.clear();
    out.resize(8, 0);
    binary::put_u64le(out[..], 0, visible_at_wall_ns as! u64);
    if payload.len > 0 { out.append(payload); }
}

// Atomically persists `(new_state, delayed_timer_outbox, _idem)` in ONE `GforkKV` WAL batch!
// Scopes `_idem` per length-framed `obj_id` so distinct objects never collide.
// Returns `(lsn, applied, ok)`: if `(obj_id, idem_id)` was already processed, returns `(0, false, true)`.
fn commit_step<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                  obj_id: const u8[:], idem_id: const u8[:],
                  new_state: const u8[:], outbox_id: const u8[:],
                  outbox_payload: const u8[:], visible_at_wall_ns: i64 = 0) -> u64, bool, bool {
    if obj_id.len == 0 || idem_id.len == 0 { return 0, false, false; }
    // Fail closed if caller passes an outbox payload or timer without an outbox key.
    if outbox_id.len == 0 && (outbox_payload.len > 0 || visible_at_wall_ns > 0) {
        return 0, false, false;
    }
    let idem_k = str(FLOW_IDEM_PREFIX, obj_id.len, ":", obj_id, ":", idem_id);
    var prev: u8[>..] = [];
    let found, ok_g = gfork_kv::kv_get(kv, core, dev, s, idem_k[..], prev);
    if !ok_g { return 0, false, false; }
    if found { return 0, false, true; }

    var b = gfork_kv::KvBatch {};
    let st_k = str(FLOW_STATE_PREFIX, obj_id);
    gfork_kv::batch_put(b, st_k[..], new_state);
    gfork_kv::batch_put(b, idem_k[..], "1");
    if outbox_id.len > 0 {
        let ob_k = str(FLOW_OUTBOX_PREFIX, outbox_id);
        var ob_v: u8[>..] = [];
        encode_outbox_val(visible_at_wall_ns, outbox_payload, ob_v);
        gfork_kv::batch_put(b, ob_k[..], ob_v[..]);
    }
    let lsn, ok_c = gfork_kv::kv_batch_commit(kv, core, dev, s, b);
    if !ok_c { return 0, false, false; }
    return lsn, true, true;
}

fn load_state<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                 obj_id: const u8[:], out_state: u8[>..]&) -> bool, bool {
    out_state.clear();
    if obj_id.len == 0 { return false, false; }
    let st_k = str(FLOW_STATE_PREFIX, obj_id);
    return gfork_kv::kv_get(kv, core, dev, s, st_k[..], out_state);
}

// Drains a committed outbox entry from `GforkKV` into `gfork_stream::StreamPartition` (preserving
// `visible_at_wall_ns` delayed-timer delivery & non-zero exact-once `(producer_id, producer_seq)`),
// then deletes the drained outbox key from `GforkKV`.
fn drain_outbox_item<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                        part: gfork_stream::StreamPartition&, outbox_id: const u8[:],
                        producer_id: u64, producer_seq: u64) -> u64, bool {
    if outbox_id.len == 0 || producer_id == 0 { return 0, false; }
    let ob_k = str(FLOW_OUTBOX_PREFIX, outbox_id);
    var raw: u8[>..] = [];
    let found, ok_g = gfork_kv::kv_get(kv, core, dev, s, ob_k[..], raw);
    if !ok_g || !found || raw.len < 8 { return 0, false; }
    let vis_ns = binary::u64le(raw[..], 0) as! i64;
    let payload = raw[8..];
    let off, app, dup = gfork_stream::produce(part, producer_id, producer_seq, payload, vis_ns);
    if !app && !dup { return 0, false; }
    let _, ok_d = gfork_kv::kv_del(kv, core, dev, s, ob_k[..]);
    if !ok_d { return off, false; }
    return off, true;
}

// Shared atomic single-WAL helper: commits `STREAM_TABLE_ID = 61` frame + KV outbox key delete in ONE batch!
fn drain_outbox_commit_wal<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                              part: gfork_stream::StreamPartition&, ob_k: const u8[:],
                              producer_id: u64, producer_seq: u64, vis_ns: i64,
                              payload: const u8[:], prio: u8) -> u64, bool {
    let off = part.next_offset;
    let kv_sid = gfork_kv::kv_shard_of(ob_k, kv.cfg.n_shards);
    let kv_tid = gfork_kv::kv_table_id(kv_sid);
    let cts = kv.lamport_ts + 1;
    var wkey: u8[>..] = [];
    var wval: u8[>..] = [];
    gfork_stream::stream_wal_key(part.name[..], off, wkey);
    gfork_stream::encode_stream_wal_val(producer_id, producer_seq, vis_ns, gfork_stream::MsgStatus.Ready,
                                        0, prio & 3, payload, wval);
    let need = gfork_core::align_page_up(gfork_core::WAL_PAGE_HDR + gfork_core::WAL_REC_HDR + wkey.len + wval.len) +
               gfork_core::align_page_up(gfork_core::WAL_PAGE_HDR + gfork_core::WAL_REC_HDR + ob_k.len);
    if !gfork_kv::kv_ensure_wal_space(kv, core, dev, s, need) { return 0, false; }
    let e1 = gfork_core::enqueue_put(core, 0, gfork_core::STREAM_TABLE_ID, wkey[..], wval[..], off);
    let e2 = e1 && gfork_core::enqueue_del(core, 0, kv_tid, ob_k, cts);
    if !e2 {
        gfork_core::init_workers(core);
        return 0, false;
    }
    let cr = gfork_core::commit_batch(core, dev, s);
    if !cr.ok { return 0, false; }
    if cr.last_lsn > kv.global_lsn { kv.global_lsn = cr.last_lsn; }
    kv.lamport_ts = cts;
    let _ = gfork_kv::kv_upsert_mem(kv, kv_sid, ob_k, "", cr.last_lsn, cts, true);
    kv.hdrs[kv_sid].shard_lsn = cr.last_lsn;
    kv.hdrs[kv_sid].commit_ts = cts;
    kv.hdrs[kv_sid].puts += 1;

    part.wal_backed = true;
    part.next_offset += 1;
    gfork_stream::prod_record_commit(part, producer_id, producer_seq, off);
    part.msgs.push(gfork_stream::StreamMsg {
        offset: off, producer_id: producer_id, producer_seq: producer_seq,
        visible_at_wall_ns: vis_ns, status: gfork_stream::MsgStatus.Ready,
        fence_token: 0, deliveries: 0, prio: prio & 3,
        lease_until: time::MonoNs { ns: 0 }, p_off: 0, p_len: payload.len,
    });
    gfork_stream::push_ready_or_delay(part, off, vis_ns, prio & 3);
    return off, true;
}

// Stage 41A P0 crash-loss closure: atomically commits BOTH the durable `gfork_stream` WAL frame
// (`STREAM_TABLE_ID = 61`) AND the outbox key deletion in ONE single `gfork_core::commit_batch`!
fn drain_outbox_item_wal<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                            part: gfork_stream::StreamPartition&, outbox_id: const u8[:],
                            producer_id: u64, producer_seq: u64, prio: u8 = 0) -> u64, bool {
    if outbox_id.len == 0 || producer_id == 0 || producer_seq == 0 { return 0, false; }
    if !part.wal_backed && part.msgs.len > 0 { return 0, false; }
    let ob_k = str(FLOW_OUTBOX_PREFIX, outbox_id);
    var raw: u8[>..] = [];
    let found, ok_g = gfork_kv::kv_get(kv, core, dev, s, ob_k[..], raw);
    if !ok_g || !found || raw.len < 8 { return 0, false; }
    let vis_ns = binary::u64le(raw[..], 0) as! i64;
    let payload = raw[8..];

    let pi = gfork_stream::prod_find_idx(part, producer_id);
    var is_dup = false;
    if pi >= 0 {
        if producer_seq <= part.producers[pi].last_seq { is_dup = true; }
        else if producer_seq != part.producers[pi].last_seq + 1 { return 0, false; }
    } else if producer_seq != 1 {
        return 0, false;
    }
    if is_dup {
        let _, ok_d = gfork_kv::kv_del(kv, core, dev, s, ob_k[..]);
        return 0, ok_d;
    }
    return drain_outbox_commit_wal(kv, core, dev, s, part, ob_k[..], producer_id, producer_seq, vis_ns, payload, prio);
}

// Flat byte-arena multi-outbox batch for zero-copy single-WAL `commit_step_batch`!
root struct FlowOutboxBatch {
    pay_buf:  u8[>..]  = [],
    pay_offs: i64[>..] = [],
    pay_lens: i64[>..] = [],
    vis_ns:   i64[>..] = [],
    prios:    u8[>..]  = [],
}

fn outbox_batch_clear(b: FlowOutboxBatch&) {
    b.pay_buf.clear();
    b.pay_offs.clear();
    b.pay_lens.clear();
    b.vis_ns.clear();
    b.prios.clear();
}

fn outbox_batch_add(b: FlowOutboxBatch&, payload: const u8[:], visible_at_wall_ns: i64 = 0, prio: u8 = 0) {
    b.pay_offs.push(b.pay_buf.len);
    b.pay_lens.push(payload.len);
    b.vis_ns.push(visible_at_wall_ns);
    b.prios.push(prio & 3);
    if payload.len > 0 { b.pay_buf.append(payload); }
}

// Stage 41B Zero-Copy Fused Single-WAL Batch: atomically commits `(state, _idem, N × STREAM_TABLE_ID=61
// stream/timer frames)` in ONE single `gfork_core::commit_batch` fsync (zero `_flow_outbox/` double-write!).
// Returns `(lsn, first_stream_off, applied, ok)`.
fn commit_step_batch<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                        part: gfork_stream::StreamPartition&,
                        obj_id: const u8[:], idem_id: const u8[:],
                        new_state: const u8[:], outbox: const FlowOutboxBatch&,
                        state_prefix: const u8[:] = FLOW_STATE_PREFIX) -> u64, u64, bool, bool {
    let n_ob = outbox.pay_offs.len;
    if obj_id.len == 0 || idem_id.len == 0 { return 0, 0, false, false; }
    if n_ob > 0 && !part.wal_backed && part.msgs.len > 0 { return 0, 0, false, false; }
    if 2 + n_ob > gfork_core::WORKER_RING_CAP { return 0, 0, false, false; }

    let idem_k = str(FLOW_IDEM_PREFIX, obj_id.len, ":", obj_id, ":", idem_id);
    var prev: u8[>..] = [];
    let found, ok_g = gfork_kv::kv_get(kv, core, dev, s, idem_k[..], prev);
    if !ok_g { return 0, 0, false, false; }
    if found { return 0, 0, false, true; }

    let st_k = str(state_prefix, obj_id);
    let st_sid = gfork_kv::kv_shard_of(st_k[..], kv.cfg.n_shards);
    let st_tid = gfork_kv::kv_table_id(st_sid);
    let id_sid = gfork_kv::kv_shard_of(idem_k[..], kv.cfg.n_shards);
    let id_tid = gfork_kv::kv_table_id(id_sid);
    let cts = kv.lamport_ts + 1;
    let first_off = part.next_offset;

    // Pre-encode stream WAL frames & compute exact multi-page WAL space BEFORE enqueueing!
    var skeys: u8[>..] = [];
    var sk_offs: i64[>..] = [];
    var sk_lens: i64[>..] = [];
    var svals: u8[>..] = [];
    var sv_offs: i64[>..] = [];
    var sv_lens: i64[>..] = [];
    var wk_tmp: u8[>..] = [];
    var wv_tmp: u8[>..] = [];
    var cur_used: i64 = gfork_core::WAL_PAGE_HDR;
    var wal_need: i64 = 0;

    // Account for state + idem frames
    let f_st = gfork_core::WAL_REC_HDR + st_k.len + new_state.len;
    if cur_used + f_st > gfork_core::PAGE_SIZE { wal_need += gfork_core::align_page_up(cur_used); cur_used = gfork_core::WAL_PAGE_HDR; }
    cur_used += f_st;
    let f_id = gfork_core::WAL_REC_HDR + idem_k.len + 1;
    if cur_used > gfork_core::WAL_PAGE_HDR && cur_used + f_id > gfork_core::PAGE_SIZE {
        wal_need += gfork_core::align_page_up(cur_used);
        cur_used = gfork_core::WAL_PAGE_HDR;
    }
    cur_used += f_id;

    for i in 0..n_ob {
        let off = first_off + (i as u64);
        let po = outbox.pay_offs[i];
        let pl = outbox.pay_lens[i];
        let pay = outbox.pay_buf[po..po + pl];
        gfork_stream::stream_wal_key(part.name[..], off, wk_tmp);
        gfork_stream::encode_stream_wal_val(0, 0, outbox.vis_ns[i], gfork_stream::MsgStatus.Ready,
                                            0, outbox.prios[i] & 3, pay, wv_tmp);
        sk_offs.push(skeys.len); sk_lens.push(wk_tmp.len); skeys.append(wk_tmp[..]);
        sv_offs.push(svals.len); sv_lens.push(wv_tmp.len); svals.append(wv_tmp[..]);
        let f_ob = gfork_core::WAL_REC_HDR + wk_tmp.len + wv_tmp.len;
        if cur_used > gfork_core::WAL_PAGE_HDR && cur_used + f_ob > gfork_core::PAGE_SIZE {
            wal_need += gfork_core::align_page_up(cur_used);
            cur_used = gfork_core::WAL_PAGE_HDR;
        }
        cur_used += f_ob;
    }
    if cur_used > gfork_core::WAL_PAGE_HDR { wal_need += gfork_core::align_page_up(cur_used); }
    if !gfork_kv::kv_ensure_wal_space(kv, core, dev, s, wal_need) { return 0, 0, false, false; }

    var enq_ok = gfork_core::enqueue_put(core, 0, st_tid, st_k[..], new_state, cts) &&
                 gfork_core::enqueue_put(core, 0, id_tid, idem_k[..], "1", cts);
    for i in 0..n_ob {
        if !enq_ok { break; }
        let off = first_off + (i as u64);
        enq_ok = gfork_core::enqueue_put(core, 0, gfork_core::STREAM_TABLE_ID,
                                         skeys[sk_offs[i]..sk_offs[i] + sk_lens[i]],
                                         svals[sv_offs[i]..sv_offs[i] + sv_lens[i]], off);
    }
    if !enq_ok {
        gfork_core::init_workers(core);
        return 0, 0, false, false;
    }
    let cr = gfork_core::commit_batch(core, dev, s);
    if !cr.ok { return 0, 0, false, false; }

    // Update KV & StreamPartition RAM indices strictly AFTER single atomic WAL batch succeeded!
    if cr.last_lsn > kv.global_lsn { kv.global_lsn = cr.last_lsn; }
    kv.lamport_ts = cts;
    let _ = gfork_kv::kv_upsert_mem(kv, st_sid, st_k[..], new_state, cr.last_lsn, cts, false);
    kv.hdrs[st_sid].shard_lsn = cr.last_lsn; kv.hdrs[st_sid].commit_ts = cts; kv.hdrs[st_sid].puts += 1;
    let _ = gfork_kv::kv_upsert_mem(kv, id_sid, idem_k[..], "1", cr.last_lsn, cts, false);
    kv.hdrs[id_sid].shard_lsn = cr.last_lsn; kv.hdrs[id_sid].commit_ts = cts; kv.hdrs[id_sid].puts += 1;

    if n_ob > 0 {
        part.wal_backed = true;
        part.next_offset += (n_ob as u64);
        for i in 0..n_ob {
            let off = first_off + (i as u64);
            let pr = outbox.prios[i] & 3;
            part.msgs.push(gfork_stream::StreamMsg {
                offset: off, producer_id: 0, producer_seq: 0,
                visible_at_wall_ns: outbox.vis_ns[i], status: gfork_stream::MsgStatus.Ready,
                fence_token: 0, deliveries: 0, prio: pr,
                lease_until: time::MonoNs { ns: 0 }, p_off: 0, p_len: outbox.pay_lens[i],
            });
            gfork_stream::push_ready_or_delay(part, off, outbox.vis_ns[i], pr);
        }
    }
    return cr.last_lsn, first_off, true, true;
}

// Single-frame convenience wrapper around `commit_step_batch` (0 `_flow_outbox/` double-write!).
fn commit_step_fused<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                        part: gfork_stream::StreamPartition&,
                        obj_id: const u8[:], idem_id: const u8[:],
                        new_state: const u8[:], payload: const u8[:],
                        visible_at_wall_ns: i64 = 0, prio: u8 = 0) -> u64, u64, bool, bool {
    var ob = FlowOutboxBatch {};
    if payload.len > 0 || visible_at_wall_ns > 0 {
        outbox_batch_add(ob, payload, visible_at_wall_ns, prio);
    }
    return commit_step_batch(kv, core, dev, s, part, obj_id, idem_id, new_state, ob);
}

// Sweeper `drain_all_outbox`: scans all live `_flow_outbox/*` entries in ascending commit-LSN order,
// derives monotonic `producer_seq = entry.lsn` (handling non-contiguous LSNs cleanly while preserving
// exact-once idempotency!), and atomically drains each into `STREAM_TABLE_ID = 61` + deletes the KV outbox key!
fn drain_all_outbox<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                       part: gfork_stream::StreamPartition&, producer_id: u64,
                       max_items: i64 = 64, prio: u8 = 0) -> i64, bool {
    if producer_id == 0 || max_items <= 0 { return 0, false; }
    if !part.wal_backed && part.msgs.len > 0 { return 0, false; }
    var cand_idx: i64[>..] = [];
    var cand_lsn: u64[>..] = [];
    let pfx_len = FLOW_OUTBOX_PREFIX.len;
    for i in 0..kv.ents.len {
        let e = kv.ents[i];
        if e.tomb || gfork_kv::kv_is_expired(kv, e) || e.key_len <= pfx_len { continue; }
        let k = kv.arena[e.key_off..e.key_off + e.key_len];
        if k[..pfx_len] == FLOW_OUTBOX_PREFIX {
            cand_idx.push(i);
            cand_lsn.push(e.lsn);
        }
    }
    // Sort candidates by ascending commit LSN so monotonic `producer_seq = lsn` never skips older entries!
    for i in 1..cand_idx.len {
        let ki = cand_idx[i];
        let kl = cand_lsn[i];
        var j = i - 1;
        while j >= 0 && cand_lsn[j] > kl {
            cand_idx[j + 1] = cand_idx[j];
            cand_lsn[j + 1] = cand_lsn[j];
            j -= 1;
        }
        cand_idx[j + 1] = ki;
        cand_lsn[j + 1] = kl;
    }
    var drained: i64 = 0;
    let limit = if cand_idx.len < max_items { cand_idx.len } else { max_items };
    for ci in 0..limit {
        let e = kv.ents[cand_idx[ci]];
        var ob_k: u8[>..] = [];
        ob_k.append(kv.arena[e.key_off..e.key_off + e.key_len]);
        var raw: u8[>..] = [];
        let found, ok_g = gfork_kv::kv_get(kv, core, dev, s, ob_k[..], raw);
        if !ok_g { return drained, false; }
        if !found || raw.len < 8 { continue; }
        let vis_ns = binary::u64le(raw[..], 0) as! i64;
        let payload = raw[8..];
        let seq = cand_lsn[ci];
        if seq == 0 { return drained, false; }
        let pi = gfork_stream::prod_find_idx(part, producer_id);
        let is_dup = pi >= 0 && seq <= part.producers[pi].last_seq;
        if is_dup {
            let _, ok_d = gfork_kv::kv_del(kv, core, dev, s, ob_k[..]);
            if !ok_d { return drained, false; }
            drained += 1;
            continue;
        }
        let _, ok_c = drain_outbox_commit_wal(kv, core, dev, s, part, ob_k[..], producer_id, seq, vis_ns, payload, prio);
        if !ok_c { return drained, false; }
        drained += 1;
    }
    return drained, true;
}

// ============================================================================
// 1B. Composable Durable Saga FSM (Forward Log + Reverse Compensation + Timers)
// ============================================================================

enum SagaStatus {
    Running,
    Compensating,
    Completed,
    Aborted,
}

struct SagaStep {
    fwd_off:  i64  = 0,
    fwd_len:  i64  = 0,
    comp_off: i64  = 0,
    comp_len: i64  = 0,
    done:     bool = false, // true once reverse compensation step has completed
}

root struct SagaState {
    status:      SagaStatus     = SagaStatus.Running,
    comp_done:   i64            = 0,
    deadline_ns: i64            = 0,
    steps:       SagaStep[>..]  = [],
    arena:       u8[>..]        = [],
}

fn encode_saga_state(st: const SagaState&, out: u8[>..]&) {
    out.clear();
    out.resize(19, 0);
    binary::put_u32le(out[..], 0, SAGA_WIRE_MAGIC);
    out[4] = match st.status {
        .Running      => 0,
        .Compensating => 1,
        .Completed    => 2,
        .Aborted      => 3,
    };
    binary::put_u16le(out[..], 5, st.steps.len as! u16);
    binary::put_u16le(out[..], 7, st.comp_done as! u16);
    binary::put_u16le(out[..], 9, 0);
    binary::put_u64le(out[..], 11, st.deadline_ns as! u64);
    for sp in st.steps {
        out.push(if sp.done { 1 } else { 0 });
        let fbase = out.len;
        out.resize(fbase + 4, 0);
        binary::put_u32le(out[..], fbase, sp.fwd_len as! u32);
        if sp.fwd_len > 0 { out.append(st.arena[sp.fwd_off..sp.fwd_off + sp.fwd_len]); }
        let cbase = out.len;
        out.resize(cbase + 4, 0);
        binary::put_u32le(out[..], cbase, sp.comp_len as! u32);
        if sp.comp_len > 0 { out.append(st.arena[sp.comp_off..sp.comp_off + sp.comp_len]); }
    }
}

fn decode_saga_state(raw: const u8[:], out: SagaState&) -> bool {
    out.steps.clear();
    out.arena.clear();
    if raw.len < 19 { return false; }
    if binary::u32le(raw, 0) != SAGA_WIRE_MAGIC { return false; }
    let st_u = raw[4];
    if st_u > 3 { return false; }
    out.status = if st_u == 0 { SagaStatus.Running }
                 else if st_u == 1 { SagaStatus.Compensating }
                 else if st_u == 2 { SagaStatus.Completed }
                 else { SagaStatus.Aborted };
    let n_steps: i64 = binary::u16le(raw, 5);
    out.comp_done = binary::u16le(raw, 7);
    out.deadline_ns = binary::u64le(raw, 11) as! i64;
    var pos: i64 = 19;
    for _ in 0..n_steps {
        if pos + 5 > raw.len { return false; }
        let dn = raw[pos] != 0; pos += 1;
        let fl = binary::u32le(raw, pos) as i64; pos += 4;
        if fl < 0 || fl > raw.len - pos { return false; }
        let fo = out.arena.len;
        if fl > 0 { out.arena.append(raw[pos..pos + fl]); }
        pos += fl;
        if pos + 4 > raw.len { return false; }
        let cl = binary::u32le(raw, pos) as i64; pos += 4;
        if cl < 0 || cl > raw.len - pos { return false; }
        let co = out.arena.len;
        if cl > 0 { out.arena.append(raw[pos..pos + cl]); }
        pos += cl;
        out.steps.push(SagaStep { fwd_off: fo, fwd_len: fl, comp_off: co, comp_len: cl, done: dn });
    }
    return pos == raw.len;
}

fn saga_load<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                saga_id: const u8[:], out: SagaState&) -> bool, bool {
    if saga_id.len == 0 { return false, false; }
    let sk = str(FLOW_SAGA_PREFIX, saga_id);
    var raw: u8[>..] = [];
    let found, ok_g = gfork_kv::kv_get(kv, core, dev, s, sk[..], raw);
    if !ok_g || !found { return false, ok_g; }
    return true, decode_saga_state(raw[..], out);
}

fn saga_idem_seen<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                     saga_id: const u8[:], idem_id: const u8[:]) -> bool, bool {
    if saga_id.len == 0 || idem_id.len == 0 { return false, false; }
    let idem_k = str(FLOW_IDEM_PREFIX, saga_id.len, ":", saga_id, ":", idem_id);
    var prev_id: u8[>..] = [];
    return gfork_kv::kv_get(kv, core, dev, s, idem_k[..], prev_id);
}

fn saga_start<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                 part: gfork_stream::StreamPartition&,
                 saga_id: const u8[:], idem_id: const u8[:], deadline_ns: i64 = 0) -> u64, bool, bool {
    let f_id, ok_id = saga_idem_seen(kv, core, dev, s, saga_id, idem_id);
    if !ok_id { return 0, false, false; }
    if f_id { return 0, false, true; }
    var existing = SagaState {};
    let f_ex, ok_ex = saga_load(kv, core, dev, s, saga_id, existing);
    if !ok_ex || f_ex { return 0, false, false; }
    var st = SagaState { status: SagaStatus.Running, deadline_ns: deadline_ns };
    var enc: u8[>..] = [];
    encode_saga_state(st, enc);
    var ob = FlowOutboxBatch {};
    if deadline_ns > 0 {
        let tk = str("saga:timeout:", saga_id);
        outbox_batch_add(ob, tk[..], deadline_ns, gfork_stream::PRIO_P0);
    }
    let lsn, _, app, ok = commit_step_batch(kv, core, dev, s, part, saga_id, idem_id, enc[..], ob, FLOW_SAGA_PREFIX);
    return lsn, app, ok;
}

fn saga_advance_step<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                        part: gfork_stream::StreamPartition&,
                        saga_id: const u8[:], idem_id: const u8[:],
                        fwd_payload: const u8[:], comp_payload: const u8[:],
                        step_timeout_ns: i64 = 0) -> u64, bool, bool {
    let f_id, ok_id = saga_idem_seen(kv, core, dev, s, saga_id, idem_id);
    if !ok_id { return 0, false, false; }
    if f_id { return 0, false, true; }
    var st = SagaState {};
    let found, ok_l = saga_load(kv, core, dev, s, saga_id, st);
    if !ok_l || !found || st.status != SagaStatus.Running || st.steps.len >= 60 { return 0, false, false; }
    let fo = st.arena.len;
    if fwd_payload.len > 0 { st.arena.append(fwd_payload); }
    let co = st.arena.len;
    if comp_payload.len > 0 { st.arena.append(comp_payload); }
    st.steps.push(SagaStep { fwd_off: fo, fwd_len: fwd_payload.len, comp_off: co, comp_len: comp_payload.len, done: false });
    if step_timeout_ns > 0 && (st.deadline_ns <= 0 || step_timeout_ns < st.deadline_ns) {
        st.deadline_ns = step_timeout_ns;
    }
    var enc: u8[>..] = [];
    encode_saga_state(st, enc);
    var ob = FlowOutboxBatch {};
    if fwd_payload.len > 0 { outbox_batch_add(ob, fwd_payload, 0, gfork_stream::PRIO_P1); }
    if step_timeout_ns > 0 {
        let tk = str("saga:timeout:", saga_id);
        outbox_batch_add(ob, tk[..], step_timeout_ns, gfork_stream::PRIO_P0);
    }
    let lsn, _, app, ok = commit_step_batch(kv, core, dev, s, part, saga_id, idem_id, enc[..], ob, FLOW_SAGA_PREFIX);
    return lsn, app, ok;
}

fn saga_complete<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                    part: gfork_stream::StreamPartition&,
                    saga_id: const u8[:], idem_id: const u8[:]) -> u64, bool, bool {
    let f_id, ok_id = saga_idem_seen(kv, core, dev, s, saga_id, idem_id);
    if !ok_id { return 0, false, false; }
    if f_id { return 0, false, true; }
    var st = SagaState {};
    let found, ok_l = saga_load(kv, core, dev, s, saga_id, st);
    if !ok_l || !found || st.status != SagaStatus.Running { return 0, false, false; }
    st.status = SagaStatus.Completed;
    var enc: u8[>..] = [];
    encode_saga_state(st, enc);
    var ob = FlowOutboxBatch {};
    let lsn, _, app, ok = commit_step_batch(kv, core, dev, s, part, saga_id, idem_id, enc[..], ob, FLOW_SAGA_PREFIX);
    return lsn, app, ok;
}

// Transitions a `Running` saga to `Compensating` and atomically enqueues reverse-order compensation
// payloads (`n-1 .. 0`) into `StreamPartition` WAL (`PRIO_P0`) in ONE atomic WAL batch!
fn saga_fail_and_compensate<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                               part: gfork_stream::StreamPartition&,
                               saga_id: const u8[:], idem_id: const u8[:]) -> u64, bool, bool {
    let f_id, ok_id = saga_idem_seen(kv, core, dev, s, saga_id, idem_id);
    if !ok_id { return 0, false, false; }
    if f_id { return 0, false, true; }
    var st = SagaState {};
    let found, ok_l = saga_load(kv, core, dev, s, saga_id, st);
    if !ok_l || !found { return 0, false, false; }
    if st.status == SagaStatus.Compensating || st.status == SagaStatus.Aborted { return 0, false, true; }
    if st.status != SagaStatus.Running { return 0, false, false; }
    var ob = FlowOutboxBatch {};
    var i = st.steps.len - 1;
    var comps_needed: i64 = 0;
    while i >= 0 {
        let sp = st.steps[i];
        if !sp.done && sp.comp_len > 0 {
            outbox_batch_add(ob, st.arena[sp.comp_off..sp.comp_off + sp.comp_len], 0, gfork_stream::PRIO_P0);
            comps_needed += 1;
        }
        i -= 1;
    }
    st.status = if comps_needed == 0 { SagaStatus.Aborted } else { SagaStatus.Compensating };
    var enc: u8[>..] = [];
    encode_saga_state(st, enc);
    let lsn, _, app, ok = commit_step_batch(kv, core, dev, s, part, saga_id, idem_id, enc[..], ob, FLOW_SAGA_PREFIX);
    return lsn, app, ok;
}

// Marks one reverse compensation step complete; transitions `Compensating` -> `Aborted` when all are unwound!
fn saga_step_compensated<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                            part: gfork_stream::StreamPartition&,
                            saga_id: const u8[:], idem_id: const u8[:], step_idx: i64) -> u64, bool, bool {
    let f_id, ok_id = saga_idem_seen(kv, core, dev, s, saga_id, idem_id);
    if !ok_id { return 0, false, false; }
    if f_id { return 0, false, true; }
    var st = SagaState {};
    let found, ok_l = saga_load(kv, core, dev, s, saga_id, st);
    if !ok_l || !found || st.status != SagaStatus.Compensating { return 0, false, false; }
    if step_idx < 0 || step_idx >= st.steps.len { return 0, false, false; }
    if !st.steps[step_idx].done {
        st.steps[step_idx].done = true;
        st.comp_done += 1;
    }
    var remaining: i64 = 0;
    for sp in st.steps {
        if !sp.done && sp.comp_len > 0 { remaining += 1; }
    }
    if remaining == 0 { st.status = SagaStatus.Aborted; }
    var enc: u8[>..] = [];
    encode_saga_state(st, enc);
    var ob = FlowOutboxBatch {};
    let lsn, _, app, ok = commit_step_batch(kv, core, dev, s, part, saga_id, idem_id, enc[..], ob, FLOW_SAGA_PREFIX);
    return lsn, app, ok;
}

// Handles delayed timer-wheel wakeup: auto-triggers reverse compensation if saga is still `Running` past deadline!
fn saga_on_timer_wakeup<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                           part: gfork_stream::StreamPartition&,
                           saga_id: const u8[:], idem_id: const u8[:], now_wall_ns: i64) -> u64, bool, bool {
    var st = SagaState {};
    let found, ok_l = saga_load(kv, core, dev, s, saga_id, st);
    if !ok_l || !found { return 0, false, false; }
    if st.status != SagaStatus.Running || st.deadline_ns <= 0 || now_wall_ns < st.deadline_ns {
        return 0, false, true;
    }
    return saga_fail_and_compensate(kv, core, dev, s, part, saga_id, idem_id);
}

// ============================================================================
// 2. Constant-Time Inbound Webhook Verifier (HMAC-SHA256 & Ed25519 + Replay Guard)
// ============================================================================

pure fn within_skew(header_ts_sec: i64, now_wall: time::WallSec, max_skew_sec: i64) -> bool {
    if max_skew_sec < 0 || header_ts_sec <= 0 || now_wall.sec <= 0 { return false; }
    let diff = if now_wall.sec >= header_ts_sec { now_wall.sec - header_ts_sec } else { header_ts_sec - now_wall.sec };
    return diff <= max_skew_sec;
}

pure fn hex_nibble_lc(b: u8) -> i32 {
    if b >= 48 && b <= 57 { return b - 48; }
    if b >= 97 && b <= 102 { return b - 87; }
    return -1;
}

// Verifies HMAC-SHA256 webhook signature over `"<ts_sec>.<body>"` by decoding untrusted lowercase
// `sig_hex` into a stack `u8[32]` and comparing raw MAC bytes with `crypto::ct_eq` (0 secret LUTs!).
fn verify_webhook_hmac(secret_key: const u8[:], header_ts_sec: i64, now_wall: time::WallSec,
                       max_skew_sec: i64, body: const u8[:], sig_hex: const u8[:]) -> bool {
    if secret_key.len == 0 || sig_hex.len != 64 || !within_skew(header_ts_sec, now_wall, max_skew_sec) {
        return false;
    }
    var sig_raw: u8[32] = [0; 32];
    for i in 0..32 {
        let hi = hex_nibble_lc(sig_hex[i * 2]);
        let lo = hex_nibble_lc(sig_hex[i * 2 + 1]);
        if hi < 0 || lo < 0 { return false; }
        sig_raw[i] = ((hi << 4) | lo) as! u8;
    }
    var msg: u8[>..] = [];
    format(msg, header_ts_sec, ".");
    if body.len > 0 { msg.append(body); }
    let mac = crypto::hmac_sha256(secret_key, msg[..]);
    return crypto::ct_eq(mac[..], sig_raw[..]);
}

// Verifies Ed25519 webhook signature over `"<ts_sec>.<body>"` with strict `WallSec` replay window.
fn verify_webhook_ed25519(pub32: const u8[:], header_ts_sec: i64, now_wall: time::WallSec,
                          max_skew_sec: i64, body: const u8[:], sig64: const u8[:]) -> bool {
    if pub32.len != 32 || sig64.len != 64 || !within_skew(header_ts_sec, now_wall, max_skew_sec) {
        return false;
    }
    var msg: u8[>..] = [];
    format(msg, header_ts_sec, ".");
    if body.len > 0 { msg.append(body); }
    return tls_crypto::ed25519_verify_raw(pub32, msg[..], sig64) == 1;
}

// Transactional inbound webhook idempotency gate backed by `GforkKV` `_idem/`.
fn claim_webhook_once<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                         webhook_id: const u8[:], response_payload: const u8[:],
                         cached_out: u8[>..]&) -> bool, bool {
    cached_out.clear();
    if webhook_id.len == 0 { return false, false; }
    let k = str("wh:", webhook_id);
    return gfork_kv::kv_idem_claim(kv, core, dev, s, k[..], response_payload, cached_out);
}

// ============================================================================
// 3. Zero-Gap `Last-Event-ID` `SharedStream` SSE Catch-Up
// ============================================================================

// Replays missed frames `(last_event_id + 1 ..]` from `gfork_stream::watch_from<C>` formatted as
// standard WHATWG SSE (`id: <offset>\nevent: flow\ndata: <payload>\n\n`), then subscribes the
// client to live `sse::SharedStream` fan-out! Fails closed (`slot = -1`) if cold/S3 catch-up fails
// or `last_event_id == U64_MAX`. Returns `(sub_slot, replayed_count, negotiated_enc)`.
fn sse_catchup_and_subscribe<C>(part: const gfork_stream::StreamPartition&, store: C&,
                                stream: sse::SharedStream&, accept_encoding: const u8[:],
                                last_event_id: u64, max_replay: i64,
                                replay_sse_out: u8[>..]&) -> i64, i64, u8 {
    replay_sse_out.clear();
    if last_event_id == gfork_core::U64_MAX { return -1, 0, 0; }
    var offs: u64[>..] = [];
    var payloads: u8[][>..] = [];
    let ok_w = gfork_stream::watch_from(part, store, last_event_id + 1, max_replay, offs, payloads);
    if !ok_w { return -1, 0, 0; }
    var replayed: i64 = 0;
    var idx: i64 = 0;
    for p in payloads {
        if idx >= offs.len { break; }
        format(replay_sse_out, "id: ", offs[idx], "\nevent: flow\ndata: ");
        var j: i64 = 0;
        while j < p.len {
            let b = p[j];
            if b == 13 {
                replay_sse_out.append("\ndata: ");
                if j + 1 < p.len && p[j + 1] == 10 { j += 1; }
            } else if b == 10 {
                replay_sse_out.append("\ndata: ");
            } else {
                replay_sse_out.push(b);
            }
            j += 1;
        }
        replay_sse_out.append("\n\n");
        replayed += 1;
        idx += 1;
    }
    let slot, enc = sse::shared_subscribe(stream, accept_encoding);
    return slot, replayed, enc;
}
