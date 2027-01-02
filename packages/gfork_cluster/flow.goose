// Phase 39 Stage 39A: Durable Virtual-Object FSM + Constant-Time Webhook Verifier +
// `Last-Event-ID` `SharedStream` Catch-Up (`packages/gfork_cluster/flow.goose`, 0 C++ LOC).
//
// Composes directly over:
//   - `GforkKV` (`kv_batch_commit` / `kv_idem_claim`) for atomic `(state, outbox, timer, _idem)` commits
//   - `gfork_stream::StreamPartition` for durable delayed timers, leases, fencing, & DLQ
//   - `crypto::hmac_sha256` + `crypto::ct_eq` & `tls_crypto::ed25519_verify_raw` for CT webhook auth
//   - `sse::SharedStream` + `gfork_stream::watch_from` for zero-gap `Last-Event-ID` SSE catch-up
namespace flow;

import sim, time, binary, crypto, tls_crypto, blake3, app, ilp, gfork_core, gfork_kv, gfork_stream, sse, zstd, gfork_sm.verify, gfork_crdt;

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

// Stage 53B (Seam #3): IETF `Idempotency-Key` draft-09 outcome & atomic fingerprint/response cache!
// Stores `[req_blake3_16][status:u16le][resp_bytes...]` in `_flow_idem/`:
//   - First request: commits state + cached response atomically -> `IdemOutcome.Applied`
//   - Exact retry (matching BLAKE3-128 request fingerprint): replays cached `(status, resp)` -> `IdemOutcome.Replayed`
//   - Conflicting retry (same key, different request payload): rejects fail-closed -> `IdemOutcome.Conflict409`
enum IdemOutcome {
    Applied,
    Replayed,
    Conflict409,
}

fn commit_step_idem<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                       obj_id: const u8[:], idem_id: const u8[:], req_body: const u8[:],
                       status_code: u16, resp_body: const u8[:],
                       new_state: const u8[:], outbox_id: const u8[:],
                       outbox_payload: const u8[:], visible_at_wall_ns: i64,
                       cached_status_out: u16&, cached_resp_out: u8[>..]&) -> u64, IdemOutcome, bool {
    cached_status_out = 0;
    cached_resp_out.clear();
    if obj_id.len == 0 || idem_id.len == 0 { return 0, IdemOutcome.Conflict409, false; }
    if outbox_id.len == 0 && (outbox_payload.len > 0 || visible_at_wall_ns > 0) {
        return 0, IdemOutcome.Conflict409, false;
    }
    let req_dig = blake3::hash(req_body);
    let idem_k = str(FLOW_IDEM_PREFIX, obj_id.len, ":", obj_id, ":", idem_id);
    var prev: u8[>..] = [];
    let found, ok_g = gfork_kv::kv_get(kv, core, dev, s, idem_k[..], prev);
    if !ok_g { return 0, IdemOutcome.Conflict409, false; }
    if found {
        if prev.len >= 18 {
            if !crypto::ct_eq(prev[0..16], req_dig[0..16]) {
                return 0, IdemOutcome.Conflict409, true;
            }
            cached_status_out = binary::u16le(prev[..], 16);
            if prev.len > 18 { cached_resp_out.append(prev[18..]); }
            return 0, IdemOutcome.Replayed, true;
        }
        if prev[..] == "1" {
            // Legacy `"1"` marker from `commit_step`: replay cleanly.
            cached_status_out = 200;
            return 0, IdemOutcome.Replayed, true;
        }
        return 0, IdemOutcome.Conflict409, false;
    }
    var idem_v: u8[>..] = [];
    idem_v.append(req_dig[0..16]);
    binary::write_u16le(idem_v, status_code);
    if resp_body.len > 0 { idem_v.append(resp_body); }

    var b = gfork_kv::KvBatch {};
    let st_k = str(FLOW_STATE_PREFIX, obj_id);
    gfork_kv::batch_put(b, st_k[..], new_state);
    gfork_kv::batch_put(b, idem_k[..], idem_v[..]);
    if outbox_id.len > 0 {
        let ob_k = str(FLOW_OUTBOX_PREFIX, outbox_id);
        var ob_v: u8[>..] = [];
        encode_outbox_val(visible_at_wall_ns, outbox_payload, ob_v);
        gfork_kv::batch_put(b, ob_k[..], ob_v[..]);
    }
    let lsn, ok_c = gfork_kv::kv_batch_commit(kv, core, dev, s, b);
    if !ok_c { return 0, IdemOutcome.Conflict409, false; }
    cached_status_out = status_code;
    if resp_body.len > 0 { cached_resp_out.append(resp_body); }
    return lsn, IdemOutcome.Applied, true;
}

// Stage 53A (`CP-209`): Ergonomic struct options & result wrappers over `commit_step`.
struct CommitOpts {
    obj_id:             const u8[:] = "",
    idem_id:            const u8[:] = "",
    new_state:          const u8[:] = "",
    outbox_id:          const u8[:] = "",
    outbox_payload:     const u8[:] = "",
    visible_at_wall_ns: i64         = 0,
}

struct CommitRes {
    lsn:     u64  = 0,
    applied: bool = false,
    ok:      bool = false,
}

fn commit_step_opts<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                       opts: CommitOpts) -> CommitRes {
    let lsn, applied, ok = commit_step(kv, core, dev, s,
                                       opts.obj_id, opts.idem_id, opts.new_state,
                                       opts.outbox_id, opts.outbox_payload, opts.visible_at_wall_ns);
    return CommitRes { lsn: lsn, applied: applied, ok: ok };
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
                        state_prefix: const u8[:] = FLOW_STATE_PREFIX,
                        skip_idem: bool = false,
                        extra_tid: u8 = 0, extra_key: const u8[:] = "", extra_val: const u8[:] = "") -> u64, u64, bool, bool {
    let n_ob = outbox.pay_offs.len;
    let idem_frames: i64 = if skip_idem { 0 } else { 1 };
    let extra_frames: i64 = if extra_key.len > 0 { 1 } else { 0 };
    if obj_id.len == 0 || (!skip_idem && idem_id.len == 0) { return 0, 0, false, false; }
    if n_ob > 0 && !part.wal_backed && part.msgs.len > 0 { return 0, 0, false, false; }
    if 1 + idem_frames + n_ob + extra_frames > gfork_core::WORKER_RING_CAP { return 0, 0, false, false; }

    var idem_k: u8[>..] = [];
    if !skip_idem {
        format(idem_k, FLOW_IDEM_PREFIX, obj_id.len, ":", obj_id, ":", idem_id);
        var prev: u8[>..] = [];
        let found, ok_g = gfork_kv::kv_get(kv, core, dev, s, idem_k[..], prev);
        if !ok_g { return 0, 0, false, false; }
        if found { return 0, 0, false, true; }
    }

    let st_k = str(state_prefix, obj_id);
    let st_sid = gfork_kv::kv_shard_of(st_k[..], kv.cfg.n_shards);
    let st_tid = gfork_kv::kv_table_id(st_sid);
    let id_sid = if skip_idem { 0 } else { gfork_kv::kv_shard_of(idem_k[..], kv.cfg.n_shards) };
    let id_tid = if skip_idem { 0 as u8 } else { gfork_kv::kv_table_id(id_sid) };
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

    // Account for state (+ optional idem) frames
    let f_st = gfork_core::WAL_REC_HDR + st_k.len + new_state.len;
    if cur_used > gfork_core::WAL_PAGE_HDR && cur_used + f_st > gfork_core::PAGE_SIZE {
        wal_need += gfork_core::align_page_up(cur_used);
        cur_used = gfork_core::WAL_PAGE_HDR;
    }
    cur_used += f_st;
    if !skip_idem {
        let f_id = gfork_core::WAL_REC_HDR + idem_k.len + 1;
        if cur_used > gfork_core::WAL_PAGE_HDR && cur_used + f_id > gfork_core::PAGE_SIZE {
            wal_need += gfork_core::align_page_up(cur_used);
            cur_used = gfork_core::WAL_PAGE_HDR;
        }
        cur_used += f_id;
    }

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
    if extra_key.len > 0 {
        let f_ex = gfork_core::WAL_REC_HDR + extra_key.len + extra_val.len;
        if cur_used > gfork_core::WAL_PAGE_HDR && cur_used + f_ex > gfork_core::PAGE_SIZE {
            wal_need += gfork_core::align_page_up(cur_used);
            cur_used = gfork_core::WAL_PAGE_HDR;
        }
        cur_used += f_ex;
    }
    if cur_used > gfork_core::WAL_PAGE_HDR { wal_need += gfork_core::align_page_up(cur_used); }
    if !gfork_kv::kv_ensure_wal_space(kv, core, dev, s, wal_need) { return 0, 0, false, false; }

    var enq_ok = gfork_core::enqueue_put(core, 0, st_tid, st_k[..], new_state, cts);
    if enq_ok && !skip_idem {
        enq_ok = gfork_core::enqueue_put(core, 0, id_tid, idem_k[..], "1", cts);
    }
    if enq_ok && extra_key.len > 0 {
        enq_ok = gfork_core::enqueue_put(core, 0, extra_tid, extra_key, extra_val, cts);
    }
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
    if !skip_idem {
        let _ = gfork_kv::kv_upsert_mem(kv, id_sid, idem_k[..], "1", cr.last_lsn, cts, false);
        kv.hdrs[id_sid].shard_lsn = cr.last_lsn; kv.hdrs[id_sid].commit_ts = cts; kv.hdrs[id_sid].puts += 1;
    }

    if n_ob > 0 {
        part.wal_backed = true;
        part.next_offset += (n_ob as u64);
        for i in 0..n_ob {
            let off = first_off + (i as u64);
            let pr = outbox.prios[i] & 3;
            part.hot_bytes += outbox.pay_lens[i];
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

// Stage 52B (`CP-205`): Fuses an extra durable ledger batch frame (`ledger_table_id`, `ledger_key`, `ledger_val`)
// into the SAME single-WAL `gfork_core::commit_batch` fsync as `(state, _idem, N x stream outbox)`!
// Validates `idem_id` & combined `wal_need` strictly BEFORE enqueuing any ledger frame!
fn commit_step_batch_with_ledger<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                                    part: gfork_stream::StreamPartition&,
                                    obj_id: const u8[:], idem_id: const u8[:],
                                    new_state: const u8[:], outbox: const FlowOutboxBatch&,
                                    ledger_tid: u8, ledger_key: const u8[:], ledger_val: const u8[:],
                                    state_prefix: const u8[:] = FLOW_STATE_PREFIX,
                                    skip_idem: bool = false) -> u64, u64, bool, bool {
    return commit_step_batch(kv, core, dev, s, part, obj_id, idem_id, new_state, outbox,
                             state_prefix, skip_idem, ledger_tid, ledger_key, ledger_val);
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
    status:           SagaStatus     = SagaStatus.Running,
    comp_done:        i64            = 0,
    deadline_ns:      i64            = 0,
    step_deadline_ns: i64            = 0,
    steps:            SagaStep[>..]  = [],
    arena:            u8[>..]        = [],
}

fn encode_saga_state(st: const SagaState&, out: u8[>..]&) {
    out.clear();
    out.resize(27, 0);
    binary::put_u32le(out[..], 0, SAGA_WIRE_MAGIC);
    out[4] = match st.status {
        .Running      => 0,
        .Compensating => 1,
        .Completed    => 2,
        .Aborted      => 3,
    };
    binary::put_u16le(out[..], 5, st.steps.len as! u16);
    binary::put_u16le(out[..], 7, st.comp_done as! u16);
    binary::put_u16le(out[..], 9, 1); // v1 header: includes separate `step_deadline_ns`
    binary::put_u64le(out[..], 11, st.deadline_ns as! u64);
    binary::put_u64le(out[..], 19, st.step_deadline_ns as! u64);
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
    if n_steps > 1024 || out.comp_done > n_steps { return false; }
    let hdr_ver: u16 = binary::u16le(raw, 9);
    out.deadline_ns = binary::u64le(raw, 11) as! i64;
    var pos: i64 = 19;
    if hdr_ver == 0 {
        out.step_deadline_ns = 0;
    } else if hdr_ver == 1 {
        if raw.len < 27 { return false; }
        out.step_deadline_ns = binary::u64le(raw, 19) as! i64;
        pos = 27;
    } else {
        return false;
    }
    for _ in 0..n_steps {
        if raw.len - pos < 5 { return false; }
        let dn_b = raw[pos];
        if dn_b > 1 { return false; }
        let dn = dn_b == 1; pos += 1;
        let fl = binary::u32le(raw, pos) as i64; pos += 4;
        if fl < 0 || fl > raw.len - pos { return false; }
        let fo = out.arena.len;
        if fl > 0 { out.arena.append(raw[pos..pos + fl]); }
        pos += fl;
        if raw.len - pos < 4 { return false; }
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
    if !ok_l || !found || st.status != SagaStatus.Running || st.steps.len >= 1024 { return 0, false, false; }
    let fo = st.arena.len;
    if fwd_payload.len > 0 { st.arena.append(fwd_payload); }
    let co = st.arena.len;
    if comp_payload.len > 0 { st.arena.append(comp_payload); }
    st.steps.push(SagaStep { fwd_off: fo, fwd_len: fwd_payload.len, comp_off: co, comp_len: comp_payload.len, done: false });
    // Keep overall saga `deadline_ns` intact; record per-step deadline independently (reset on each advance!).
    st.step_deadline_ns = if step_timeout_ns > 0 { step_timeout_ns } else { 0 };
    var enc: u8[>..] = [];
    encode_saga_state(st, enc);
    var ob = FlowOutboxBatch {};
    if fwd_payload.len > 0 { outbox_batch_add(ob, fwd_payload, 0, gfork_stream::PRIO_P1); }
    if step_timeout_ns > 0 {
        let tk = str("saga:timeout:", saga_id, ":gen:", st.steps.len);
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
    var comps_needed: i64 = 0;
    for sp in st.steps {
        if !sp.done && sp.comp_len > 0 { comps_needed += 1; }
    }
    // For <= 60 compensations, preserve atomic 1-LSN batch enqueue; for > 60 (past WORKER_RING_CAP),
    // chain sequentially in reverse order (enqueueing the highest pending step, then next on ack!).
    var i = st.steps.len - 1;
    let chain_mode = comps_needed > 60;
    while i >= 0 {
        let sp = st.steps[i];
        if !sp.done && sp.comp_len > 0 {
            outbox_batch_add(ob, st.arena[sp.comp_off..sp.comp_off + sp.comp_len], 0, gfork_stream::PRIO_P0);
            if chain_mode { break; }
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
// For chained (> 60 step) sagas, enforces strict reverse order and idempotently ignores duplicate acks.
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
    if st.steps[step_idx].comp_len == 0 { return 0, false, false; }
    // Idempotent duplicate ack: NEVER re-enqueue `step_idx - 1` a second time!
    if st.steps[step_idx].done { return 0, false, true; }
    var total_comps: i64 = 0;
    var highest_pending: i64 = -1;
    for k in 0..st.steps.len {
        let sp = st.steps[k];
        if sp.comp_len > 0 {
            total_comps += 1;
            if !sp.done { highest_pending = k; }
        }
    }
    // Chained (> 60) mode executes strictly in reverse order; reject out-of-order acks fail-closed.
    if total_comps > 60 && step_idx != highest_pending { return 0, false, false; }
    st.steps[step_idx].done = true;
    st.comp_done += 1;
    var remaining: i64 = 0;
    var next_pending: i64 = -1;
    for k in 0..st.steps.len {
        let sp = st.steps[k];
        if !sp.done && sp.comp_len > 0 {
            remaining += 1;
            next_pending = k;
        }
    }
    if remaining == 0 { st.status = SagaStatus.Aborted; }
    var enc: u8[>..] = [];
    encode_saga_state(st, enc);
    var ob = FlowOutboxBatch {};
    if remaining > 0 && total_comps > 60 && next_pending >= 0 {
        let sp = st.steps[next_pending];
        outbox_batch_add(ob, st.arena[sp.comp_off..sp.comp_off + sp.comp_len], 0, gfork_stream::PRIO_P0);
    }
    let lsn, _, app, ok = commit_step_batch(kv, core, dev, s, part, saga_id, idem_id, enc[..], ob, FLOW_SAGA_PREFIX);
    return lsn, app, ok;
}

// Handles delayed timer-wheel wakeup: auto-triggers reverse compensation if saga is still `Running` past deadline!
//   - `expected_step_gen < 0`: fail closed (`false`).
//   - `expected_step_gen > 0`: step-scoped timer — fenced if `st.steps.len != expected_step_gen`, checked against `step_deadline_ns`.
//   - `expected_step_gen == 0`: global saga timer — checked against overall `deadline_ns` (never clobbered by step timeouts!).
fn saga_on_timer_wakeup<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                           part: gfork_stream::StreamPartition&,
                           saga_id: const u8[:], idem_id: const u8[:], now_wall_ns: i64,
                           expected_step_gen: i64 = 0) -> u64, bool, bool {
    if expected_step_gen < 0 { return 0, false, false; }
    var st = SagaState {};
    let found, ok_l = saga_load(kv, core, dev, s, saga_id, st);
    if !ok_l || !found { return 0, false, false; }
    if st.status != SagaStatus.Running { return 0, false, true; }
    if expected_step_gen > 0 {
        if st.steps.len != expected_step_gen { return 0, false, true; }
        if st.step_deadline_ns <= 0 || now_wall_ns < st.step_deadline_ns { return 0, false, true; }
    } else {
        if st.deadline_ns <= 0 || now_wall_ns < st.deadline_ns { return 0, false, true; }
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

fn format_sse_replay_frames(offs: const u64[:], payloads: const u8[][:],
                            replay_sse_out: u8[>..]&, max_off_excl: u64 = 0) -> i64 {
    var replayed: i64 = 0;
    var idx: i64 = 0;
    for p in payloads {
        if idx >= offs.len { break; }
        let cur_off = offs[idx];
        idx += 1;
        if max_off_excl > 0 && cur_off >= max_off_excl { continue; }
        format(replay_sse_out, "id: ", cur_off, "\nevent: flow\ndata: ");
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
    }
    return replayed;
}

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
    let replayed = format_sse_replay_frames(offs[..], payloads[..], replay_sse_out);
    let slot, enc = sse::shared_subscribe(stream, accept_encoding);
    return slot, replayed, enc;
}

// Stage 53A (`CP-207b`): WAL-backed `watch_from_wal_tiered` SSE catch-up & subscribe (spans Cold S3 + WAL Hot!).
fn sse_catchup_and_subscribe_wal<D, C>(part: const gfork_stream::StreamPartition&,
                                       core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&, store: C&,
                                       stream: sse::SharedStream&, accept_encoding: const u8[:],
                                       last_event_id: u64, max_replay: i64,
                                       replay_sse_out: u8[>..]&) -> i64, i64, u8 {
    replay_sse_out.clear();
    if last_event_id == gfork_core::U64_MAX { return -1, 0, 0; }
    var offs: u64[>..] = [];
    var payloads: u8[][>..] = [];
    let ok_w = if part.wal_backed {
        gfork_stream::watch_from_wal_tiered(part, core, dev, s, store, last_event_id + 1, max_replay, offs, payloads)
    } else {
        gfork_stream::watch_from(part, store, last_event_id + 1, max_replay, offs, payloads)
    };
    if !ok_w { return -1, 0, 0; }
    let replayed = format_sse_replay_frames(offs[..], payloads[..], replay_sse_out);
    let slot, enc = sse::shared_subscribe(stream, accept_encoding);
    return slot, replayed, enc;
}

// Stage 53A (`CP-207b`): Atomic compression-matched `(replay_lsn -> live_epoch)` handoff over `sse::KeyedDeltaRing`!
// Returns `(ok, replayed_wal_count, handoff_lsn)` with compression-matched Zstd wire bytes in `wire_out`.
fn sse_catchup_and_subscribe_ring<D, C>(part: const gfork_stream::StreamPartition&,
                                        core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&, store: C&,
                                        ring: const sse::KeyedDeltaRing&, last_event_id: u64, max_replay: i64,
                                        wire_out: u8[>..]&) -> bool, i64, u64 {
    wire_out.clear();
    if last_event_id == gfork_core::U64_MAX { return false, 0, 0; }
    var replayed: i64 = 0;
    // If client is behind the active live epoch's `first_lsn`, emit a standalone Zstd-compressed WAL catch-up frame
    // strictly for `[last_event_id + 1 .. ring.first_lsn - 1]`, followed seamlessly by the active epoch Zstd stream!
    if ring.first_lsn > 0 && last_event_id + 1 < ring.first_lsn {
        var offs: u64[>..] = [];
        var payloads: u8[][>..] = [];
        let ok_w = if part.wal_backed {
            gfork_stream::watch_from_wal_tiered(part, core, dev, s, store, last_event_id + 1, max_replay, offs, payloads)
        } else {
            gfork_stream::watch_from(part, store, last_event_id + 1, max_replay, offs, payloads)
        };
        if !ok_w { return false, 0, 0; }
        // Fail closed if `max_replay` truncated WAL replay before bridging to `ring.first_lsn`!
        let reached_epoch = offs.len > 0 && offs[offs.len - 1] + 1 >= ring.first_lsn;
        if max_replay > 0 && offs.len >= max_replay && !reached_epoch {
            return false, 0, 0;
        }
        var raw_replay: u8[>..] = [];
        replayed = format_sse_replay_frames(offs[..], payloads[..], raw_replay, ring.first_lsn);
        if raw_replay.len > 0 {
            zstd::compress(raw_replay[..], wire_out);
        }
    }
    var epoch_wire: u8[>..] = [];
    var handoff_lsn: u64 = last_event_id;
    if !sse::delta_ring_catchup(ring, last_event_id, epoch_wire, handoff_lsn) { return false, 0, 0; }
    if epoch_wire.len > 0 { wire_out.append(epoch_wire[..]); }
    return true, replayed, handoff_lsn;
}

// ============================================================================
// 4. Stage 42C Cone 2: Typed Durable `flow::p()` & 7-Concern Proof-to-Pruning Engine
//    Lowers ALL 7 cross-cutting safety nets by default (`false` = full protection ON!) and
//    prunes to `0 ns / 0 B` ONLY when ALL 7 Fail-Closed Soundness Traps (Trap 1..7) pass!
// ============================================================================

const PRUNE_POLICY_ALLOW:    i64 = 0; // `POLICY_ALWAYS_ALLOW`
const PRUNE_POLICY_DENY:     i64 = 1; // `POLICY_ALWAYS_DENY`
const PRUNE_POLICY_ROW_PRED: i64 = 2; // `POLICY_ROW_PRED` (owner/tenant — fail-closed default!)

struct StepMeta {
    n_ev:                   i64         = 1,
    n_fx:                   i64         = 1, // Default 1 (Trap 1: assumes external side-effect!)
    has_idem_law:           bool        = false,
    has_comm_law:           bool        = false,
    has_assoc_law:          bool        = false, // Full join-semilattice requires associativity (Trap 2!)
    has_infl_law:           bool        = false, // CALM Concern #8: monotone inflationary join-semilattice
    has_non_monotone_guard: bool        = true,  // CALM Concern #8: fail-closed (default assumes non-monotone guard!)
    fifo_producer_seq:      bool        = false,
    external_http:          bool        = true, // Default true (Trap 3: external HTTP!)
    topology:               const u8[:] = "service",
    pure_projection:        bool        = false,
    dag_acyclic:            bool        = false,
    sync_zero_queue:        bool        = false,
    fast_ram_read:          bool        = false,
    policy_class:           i64         = PRUNE_POLICY_ROW_PRED,
    has_secret_or_pii:      bool        = true, // Default true (Trap 7: fail-closed!)
    is_mutator:             bool        = true, // Default true (Trap 7: keep audit!)
}

struct StepPrunePlan {
    prune_idem:             bool = false,
    prune_stream_retry_ack: bool = false,
    prune_dag_cycle_check:  bool = false,
    prune_credit_window:    bool = false,
    prune_single_flight:    bool = false,
    sf_requires_tenant_key: bool = true,
    prune_mailbox_lock:     bool = false,
    prune_read_acl:         bool = false,
    keep_secret_pii_redact: bool = true,
    keep_audit_coverage:    bool = true,
    prune_vsr_consensus:    bool = false, // Concern #8 (CALM): true ONLY for monotone join-semilattice with 0 Fx & 0 non-monotone guards!
}

// Fail-closed 8-concern algebraic pruner enforcing ALL 7 Soundness Traps + Concern #8 (CALM Theorem):
//   Trap 1: `n_fx > 0` => NEVER prune `_idem`, drop stream outbox delivery, or elide VSR consensus!
//   Trap 2: Arbitrary retries require FULL join-semilattice (`idem && comm && assoc`);
//           `@law::idempotent` alone requires strict internal FIFO `producer_seq`.
//   Trap 3: `--topology=fused` NEVER prunes external HTTP `_idem`!
//   Trap 4: Pure `decide` alone != read-only; prune single-writer mailbox ONLY when `n_ev == 0 && n_fx == 0`.
//   Trap 5: `dag_acyclic` prunes runtime cycle checks, NOT `CreditWindow` on async/queued consumers
//           (prune `CreditWindow` ONLY when `dag_acyclic && sync_zero_queue && pure_projection && n_fx == 0`).
//   Trap 6: Under `POLICY_ROW_PRED` (or `#secret`/`#pii`), `SingleFlight` MUST key with `(tenant_id, roles_mask)`!
//   Trap 7: `POLICY_ALWAYS_ALLOW && !has_secret_or_pii` folds read ACL to `0 ns`, NEVER bypassing `#secret`/`#pii`
//           redaction or mutator `audit_coverage()`!
//   Concern #8 (CALM Theorem): Elide VSR round-trip consensus (`-1 RTT`) ONLY when `n_fx == 0`, full monotone
//           join-semilattice (`idem && comm && assoc && infl`), AND `!has_non_monotone_guard` (no `sealed invariant` /
//           financial / inventory / auth-revocation non-monotone guard)!
// Stage 52B (`CP-205`): Sealed `VerifiedStepMeta` closing the `flow:802 <-> Z3 I-Confluence` seam!
// Unsealed raw booleans claiming algebraic laws (`idem`/`comm`/`assoc`/`infl`) or CALM consensus elision
// are REJECTED unless backed by a non-zero Z3 proof digest sealed via `seal_verified_step_meta`!
sealed struct VerifiedStepMeta {
    meta:             StepMeta = StepMeta {},
    z3_proof_digest:  u8[32]   = [0; 32],
    z3_verified:      bool     = false,
}

pure fn digest_is_nonzero(d: const u8[32]&) -> bool {
    var acc: u8 = 0;
    for b in d { acc |= b; }
    return acc != 0;
}

// Seals a `StepMeta` into `VerifiedStepMeta`: fails closed (`ok = false`, clearing unproved law flags!)
// if ANY algebraic/CALM law flag is claimed without a valid non-zero Z3 proof digest!
fn seal_verified_step_meta(raw: StepMeta, z3_proof_digest: const u8[32]&) -> VerifiedStepMeta, bool {
    let claims_law = raw.has_idem_law || raw.has_comm_law || raw.has_assoc_law ||
                     raw.has_infl_law || !raw.has_non_monotone_guard;
    let has_proof = digest_is_nonzero(z3_proof_digest);
    if claims_law && !has_proof {
        var safe = raw;
        safe.has_idem_law = false;
        safe.has_comm_law = false;
        safe.has_assoc_law = false;
        safe.has_infl_law = false;
        safe.has_non_monotone_guard = true;
        return VerifiedStepMeta { meta: safe, z3_proof_digest: [0; 32], z3_verified: false }, false;
    }
    return VerifiedStepMeta { meta: raw, z3_proof_digest: z3_proof_digest, z3_verified: has_proof }, true;
}

// Stage 53B (Seam #1): Unify `flow::VerifiedStepMeta` with `gfork_sm.verify` (`sm::VerifiedStepMeta` Bailis I-Confluence)!
// Only permits CALM VSR elision when `sm::verified_step_can_elide_vsr(ic)` holds with a non-zero proof digest.
fn seal_from_iconfluence(raw: StepMeta, ic: const sm::VerifiedStepMeta&) -> VerifiedStepMeta, bool {
    let can_elide = sm::verified_step_can_elide_vsr(ic);
    let has_proof = digest_is_nonzero(ic.proof_digest);
    var m = raw;
    if !can_elide || !has_proof {
        m.has_non_monotone_guard = true;
        if !has_proof {
            m.has_idem_law = false;
            m.has_comm_law = false;
            m.has_assoc_law = false;
            m.has_infl_law = false;
        }
        return VerifiedStepMeta { meta: m, z3_proof_digest: ic.proof_digest, z3_verified: has_proof }, can_elide && has_proof;
    }
    m.has_idem_law = true;
    m.has_comm_law = true;
    m.has_assoc_law = true;
    m.has_infl_law = true;
    m.has_non_monotone_guard = false;
    return VerifiedStepMeta { meta: m, z3_proof_digest: ic.proof_digest, z3_verified: true }, true;
}

// Stage 54B (`54B-OPT-CBF-CALM`): Static CALM proof sealing over concrete `gfork_crdt::CalmOpKind` ops!
// Rejects ANY non-monotone op (`Delete`, `Overwrite`, `Reset`, `NegatedRead`, `UniqueCheck`,
// `ThresholdBranch`, `ExternalEffect`), empty ops, strong invariants, `raw.has_non_monotone_guard`,
// or external effects (`raw.n_fx != 0`) fail-closed (`ok = false`, `prune_vsr_consensus = false`),
// while preserving `rep.escrow_eligible` for bounded-rights `EscrowCounter` routing when `raw.n_fx == 0`!
fn seal_from_calm_ops(raw: StepMeta, ops: const gfork_crdt::CalmOpKind[:],
                      has_strong_inv: bool = false,
                      op_tag: const u8[:] = "") -> VerifiedStepMeta, gfork_crdt::CalmOpReport, bool {
    var rep = gfork_crdt::calm_classify_ops(ops, has_strong_inv || raw.has_non_monotone_guard, op_tag);
    var m = raw;
    if raw.n_fx != 0 {
        rep.tier = gfork_crdt::CALM_TIER_STRONG_VSR;
        rep.calm_safe = false;
        rep.escrow_eligible = false;
        rep.proof_digest = [0; 32];
    }
    let has_proof = digest_is_nonzero(rep.proof_digest);
    if !rep.calm_safe || !has_proof {
        m.has_idem_law = false;
        m.has_comm_law = false;
        m.has_assoc_law = false;
        m.has_infl_law = false;
        m.has_non_monotone_guard = true;
        return VerifiedStepMeta { meta: m, z3_proof_digest: [0; 32], z3_verified: false }, rep, false;
    }
    m.has_idem_law = true;
    m.has_comm_law = true;
    m.has_assoc_law = true;
    m.has_infl_law = true;
    m.has_non_monotone_guard = false;
    return VerifiedStepMeta { meta: m, z3_proof_digest: rep.proof_digest, z3_verified: true }, rep, true;
}

pure fn compute_verified_prune_plan(v: const VerifiedStepMeta&) -> StepPrunePlan {
    var m = v.meta;
    if !v.z3_verified {
        m.has_idem_law = false;
        m.has_comm_law = false;
        m.has_assoc_law = false;
        m.has_infl_law = false;
        m.has_non_monotone_guard = true;
    }
    return compute_prune_plan(m);
}

pure fn compute_prune_plan(m: StepMeta) -> StepPrunePlan {
    let read_only = m.n_ev == 0 && m.n_fx == 0;
    let semilattice = m.has_idem_law && m.has_comm_law && m.has_assoc_law;
    // Trap 1 + Trap 2 + Trap 3:
    let internal_fifo_idem = !m.external_http && m.has_idem_law && m.fifo_producer_seq;
    let prune_idem = read_only || (m.n_fx == 0 && (semilattice || internal_fifo_idem));
    // Concern 2 (Retry / Ack / Fencing / Wire): NEVER prune when `n_fx > 0`!
    let prune_stream = m.n_fx == 0;
    // Concern 3 & 4 (DAG cycle check + Trap 5 CreditWindow):
    let prune_cycle = m.dag_acyclic;
    let prune_credit = m.dag_acyclic && m.sync_zero_queue && m.pure_projection && m.n_fx == 0;
    // Concern 5 (Trap 6 SingleFlight tenant keying + fast pure RAM read pruning):
    let sf_tenant = (m.policy_class != PRUNE_POLICY_ALLOW) || m.has_secret_or_pii;
    let prune_sf = read_only && m.fast_ram_read;
    // Concern 6 (Trap 4 single-writer mailbox lock):
    let prune_mbox = read_only;
    // Concern 7 (Trap 7 ACL constant-fold, independent of secret/PII redaction & mutator audit):
    let prune_acl = (m.policy_class == PRUNE_POLICY_ALLOW) && !m.has_secret_or_pii;
    let keep_audit = m.is_mutator || !read_only;
    // Concern 8 (CALM Theorem VSR consensus elision — fail-closed!):
    let prune_vsr = (m.n_fx == 0) && semilattice && m.has_infl_law && !m.has_non_monotone_guard;

    return StepPrunePlan {
        prune_idem:             prune_idem,
        prune_stream_retry_ack: prune_stream,
        prune_dag_cycle_check:  prune_cycle,
        prune_credit_window:    prune_credit,
        prune_single_flight:    prune_sf,
        sf_requires_tenant_key: sf_tenant,
        prune_mailbox_lock:     prune_mbox,
        prune_read_acl:         prune_acl,
        keep_secret_pii_redact: true,
        keep_audit_coverage:    keep_audit,
        prune_vsr_consensus:    prune_vsr,
    };
}

// Trap 6 helper: tenant-isolated `SingleFlight` key hash mixing `(base_key, tenant_id, roles_mask)` via BLAKE3.
// Guarantees zero cross-tenant coalescing under `POLICY_ROW_PRED`!
fn sf_tenant_key_hash(base_key: const u8[:], tenant_id: u64, roles_mask: u64) -> u64 {
    var buf: u8[>..] = [];
    buf.append("gfork.sf.tenant.v1\x00");
    binary::write_u64le(buf, tenant_id);
    binary::write_u64le(buf, roles_mask);
    binary::write_u64le(buf, base_key.len as u64);
    if base_key.len > 0 { buf.append(base_key); }
    let dig = blake3::hash(buf[..]);
    let h = binary::u64le(dig[..], 0);
    return if h == 0 { 1 } else { h };
}

// Comptime/runtime DAG acyclicity check feeding `StepMeta.dag_acyclic` (0 ns at runtime when verified at Stage 2!).
fn verify_flow_dag_acyclic(n_nodes: i64, edges_u: const i64[:], edges_v: const i64[:]) -> bool {
    return ilp::dag_is_acyclic(n_nodes, edges_u, edges_v);
}

// Portable reversible little-endian POD binary codec for structs, unit/payload enums, fixed arrays,
// and all numeric/bool primitives. Unsupported non-POD types compile-fail via `#assert false` (never hashed!).
fn encode_pod<T>(v: const T&, out: u8[>..]&) {
    const if is_struct<T> {
        const for <FN, FA, FTy> in fields<T> {
            encode_pod(v.FA, out);
        }
    } else const if is_array<T> {
        assert(v.len >= 0 && v.len <= 4294967295);
        binary::write_u32le(out, v.len as! u32);
        for &e in v { encode_pod(e, out); }
    } else const if is_enum<T> {
        match v {
            const for <VN, VV> in variants<T> {
                VV p => {
                    var tag: i64 = 0;
                    var idx: i64 = 0;
                    const for <VN2, VV2> in variants<T> {
                        if VN2 == VN { tag = idx; }
                        idx += 1;
                    }
                    assert(tag >= 0 && tag <= 65535);
                    binary::write_u16le(out, tag as! u16);
                    const for <FN, FA, FTy> in fields<VV> {
                        encode_pod(p.FA, out);
                    }
                },
            }
        }
    } else const if same<T, i64> {
        binary::write_u64le(out, v as! u64);
    } else const if same<T, u64> {
        binary::write_u64le(out, v);
    } else const if same<T, i32> {
        binary::write_u32le(out, v as! u32);
    } else const if same<T, u32> {
        binary::write_u32le(out, v);
    } else const if same<T, i16> {
        binary::write_u16le(out, v as! u16);
    } else const if same<T, u16> {
        binary::write_u16le(out, v);
    } else const if same<T, i8> {
        out.push(v as! u8);
    } else const if same<T, u8> {
        out.push(v);
    } else const if same<T, f64> {
        binary::write_f64le(out, v);
    } else const if same<T, f32> {
        binary::write_f32le(out, v);
    } else const if same<T, bool> {
        out.push(if v { 1 as u8 } else { 0 as u8 });
    } else {
        #assert false, "flow::encode_pod: unsupported non-POD type";
    }
}

fn decode_pod<T>(raw: const u8[:], pos: i64&, out: T&) -> bool {
    if pos < 0 || pos > raw.len { return false; }
    const if is_struct<T> {
        const for <FN, FA, FTy> in fields<T> {
            if !decode_pod(raw, pos, out.FA) { return false; }
        }
        return true;
    } else const if is_array<T> {
        if raw.len - pos < 4 { return false; }
        let n = binary::u32le(raw, pos) as i64;
        pos += 4;
        if n != out.len { return false; }
        for i in 0..out.len {
            if !decode_pod(raw, pos, out[i]) { return false; }
        }
        return true;
    } else const if is_enum<T> {
        if raw.len - pos < 2 { return false; }
        let tag = binary::u16le(raw, pos) as i64;
        pos += 2;
        var vi: i64 = 0;
        const for <VN, VV> in variants<T> {
            if vi == tag {
                var val = default<VV>();
                const for <FN, FA, FTy> in fields<VV> {
                    if !decode_pod(raw, pos, val.FA) { return false; }
                }
                out = val;
                return true;
            }
            vi += 1;
        }
        return false;
    } else const if same<T, i64> {
        if raw.len - pos < 8 { return false; }
        out = binary::u64le(raw, pos) as! i64;
        pos += 8;
        return true;
    } else const if same<T, u64> {
        if raw.len - pos < 8 { return false; }
        out = binary::u64le(raw, pos);
        pos += 8;
        return true;
    } else const if same<T, i32> {
        if raw.len - pos < 4 { return false; }
        out = binary::u32le(raw, pos) as! i32;
        pos += 4;
        return true;
    } else const if same<T, u32> {
        if raw.len - pos < 4 { return false; }
        out = binary::u32le(raw, pos);
        pos += 4;
        return true;
    } else const if same<T, i16> {
        if raw.len - pos < 2 { return false; }
        out = binary::u16le(raw, pos) as! i16;
        pos += 2;
        return true;
    } else const if same<T, u16> {
        if raw.len - pos < 2 { return false; }
        out = binary::u16le(raw, pos);
        pos += 2;
        return true;
    } else const if same<T, i8> {
        if raw.len - pos < 1 { return false; }
        out = raw[pos] as! i8;
        pos += 1;
        return true;
    } else const if same<T, u8> {
        if raw.len - pos < 1 { return false; }
        out = raw[pos];
        pos += 1;
        return true;
    } else const if same<T, f64> {
        if raw.len - pos < 8 { return false; }
        out = binary::f64_of_bits(binary::u64le(raw, pos));
        pos += 8;
        return true;
    } else const if same<T, f32> {
        if raw.len - pos < 4 { return false; }
        out = binary::f32_of_bits(binary::u32le(raw, pos));
        pos += 4;
        return true;
    } else const if same<T, bool> {
        if raw.len - pos < 1 { return false; }
        let b = raw[pos];
        if b > 1 { return false; }
        out = b == 1;
        pos += 1;
        return true;
    } else {
        #assert false, "flow::decode_pod: unsupported non-POD type";
        return false;
    }
}

// Typed durable state commit layered atop Phase 41A/41B 1-LSN WAL (`commit_step_batch`) + `StepPrunePlan` +
// `APP_TOPOLOGY` (`fused` vs `service|worker|learner`).
//   - Validates `obj_id.len > 0` and valid `topology` fail-closed.
//   - Encodes fixed POD state `S` and optional `Fx` via portable reversible LE binary codec into `STREAM_TABLE_ID = 61`.
//   - Prunes `_flow_idem/` WAL frame ONLY when `plan.prune_idem == true` AND `has_fx == false` (Trap 1 double-guard!).
//   - NEVER drops `fx` when `has_fx == true`!
//   - Returns `(lsn, stream_off, applied, ok)`.
fn commit_step_typed<S, Fx, D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                               part: gfork_stream::StreamPartition&,
                               obj_id: const u8[:], idem_id: const u8[:],
                               next_state: S, has_ev: bool,
                               has_fx: bool, fx: Fx,
                               plan: StepPrunePlan,
                               topology: const u8[:] = "fused",
                               visible_at_wall_ns: i64 = 0, prio: u8 = 0) -> u64, u64, bool, bool {
    if obj_id.len == 0 { return 0, 0, false, false; }
    let valid_topo = topology == "fused" || topology == "service" || topology == "worker" || topology == "learner";
    if !valid_topo { return 0, 0, false, false; }
    // Trap 4 / read-only fast path: zero WAL writes when `n_ev == 0 && n_fx == 0`!
    if !has_ev && !has_fx {
        return kv.global_lsn, part.next_offset, false, true;
    }
    var st_bytes: u8[>..] = [];
    encode_pod(next_state, st_bytes);
    var ob = FlowOutboxBatch {};
    if has_fx {
        var fx_bytes: u8[>..] = [];
        // Topology-tagged wire envelope (`0x01` = fused in-proc, `0x02` = cluster `gfork_wire`).
        fx_bytes.push(if topology == "fused" { 1 as u8 } else { 2 as u8 });
        encode_pod(fx, fx_bytes);
        outbox_batch_add(ob, fx_bytes[..], visible_at_wall_ns, prio);
    }
    // Fail-closed Trap 1 defense-in-depth: NEVER skip `_idem` if `has_fx` is true!
    let skip_idem = plan.prune_idem && !has_fx;
    return commit_step_batch(kv, core, dev, s, part, obj_id, idem_id, st_bytes[..], ob, FLOW_STATE_PREFIX, skip_idem);
}

// Stage 42D Concern #8 (CALM Theorem) commit helper:
//   - When `plan.prune_vsr_consensus && !has_fx`: elides VSR Raft/Paxos round-trip consensus (`vsr_elided = true`),
//     commits locally in 1 WAL frame (`skip_idem = plan.prune_idem`), and enqueues an async CRDT anti-entropy
//     delta envelope (`0x03` + `obj_id` + POD state) for background `OP_WAL_PUSH` gossip!
//   - Otherwise: fails closed to strict VSR consensus path (`vsr_elided = false`).
//   - Returns `(lsn, stream_off, applied, vsr_elided, ok)`.
fn commit_step_calm<S, Fx, D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                              part: gfork_stream::StreamPartition&,
                              obj_id: const u8[:], idem_id: const u8[:],
                              next_state: S, has_ev: bool,
                              has_fx: bool, fx: Fx,
                              plan: StepPrunePlan,
                              topology: const u8[:] = "fused",
                              visible_at_wall_ns: i64 = 0, prio: u8 = 0) -> u64, u64, bool, bool, bool {
    if obj_id.len == 0 || obj_id.len > 4294967295 { return 0, 0, false, false, false; }
    let valid_topo = topology == "fused" || topology == "service" || topology == "worker" || topology == "learner";
    if !valid_topo { return 0, 0, false, false, false; }
    if !has_ev && !has_fx {
        return kv.global_lsn, part.next_offset, false, false, true;
    }
    if plan.prune_vsr_consensus && !has_fx {
        var st_bytes: u8[>..] = [];
        encode_pod(next_state, st_bytes);
        var ob = FlowOutboxBatch {};
        var delta: u8[>..] = [];
        delta.push(3 as u8); // `0x03` = async CALM/CRDT anti-entropy gossip delta (no VSR RTT!)
        binary::write_u32le(delta, obj_id.len as! u32);
        delta.append(obj_id);
        delta.append(st_bytes[..]);
        outbox_batch_add(ob, delta[..], visible_at_wall_ns, prio);
        let lsn, off, app, ok = commit_step_batch(kv, core, dev, s, part, obj_id, idem_id, st_bytes[..], ob, FLOW_STATE_PREFIX, plan.prune_idem);
        return lsn, off, app, ok && app, ok;
    }
    let lsn, off, app, ok = commit_step_typed(kv, core, dev, s, part, obj_id, idem_id, next_state, has_ev, has_fx, fx, plan, topology, visible_at_wall_ns, prio);
    return lsn, off, app, false, ok;
}

fn load_state_typed<S, D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                          obj_id: const u8[:], out_state: S&) -> bool, bool {
    var raw: u8[>..] = [];
    let found, ok = load_state(kv, core, dev, s, obj_id, raw);
    if !ok || !found { return found, ok; }
    var pos: i64 = 0;
    if !decode_pod(raw[..], pos, out_state) || pos != raw.len { return false, false; }
    return true, true;
}

pure fn p() -> app::Plugin {
    return app::Plugin {
        name:       "flow",
        import_mod: "flow",
    };
}
