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

// Stage 41A P0 crash-loss closure: atomically commits BOTH the durable `gfork_stream` WAL frame
// (`STREAM_TABLE_ID = 61`) AND the outbox key deletion in ONE single `gfork_core::commit_batch`!
fn drain_outbox_item_wal<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                            part: gfork_stream::StreamPartition&, outbox_id: const u8[:],
                            producer_id: u64, producer_seq: u64, prio: u8 = 0) -> u64, bool {
    if outbox_id.len == 0 || producer_id == 0 || producer_seq == 0 { return 0, false; }
    // Never flip a non-empty RAM-only partition into WAL-backed mode (would lose prior RAM payloads!).
    if !part.wal_backed && part.msgs.len > 0 { return 0, false; }
    let ob_k = str(FLOW_OUTBOX_PREFIX, outbox_id);
    var raw: u8[>..] = [];
    let found, ok_g = gfork_kv::kv_get(kv, core, dev, s, ob_k[..], raw);
    if !ok_g || !found || raw.len < 8 { return 0, false; }
    let vis_ns = binary::u64le(raw[..], 0) as! i64;
    let payload = raw[8..];

    let off = part.next_offset;
    let pi = gfork_stream::prod_find_idx(part, producer_id);
    var is_dup = false;
    if pi >= 0 {
        if producer_seq <= part.producers[pi].last_seq { is_dup = true; }
        else if producer_seq != part.producers[pi].last_seq + 1 { return 0, false; }
    } else if producer_seq != 1 {
        return 0, false;
    }

    let kv_sid = gfork_kv::kv_shard_of(ob_k[..], kv.cfg.n_shards);
    let kv_tid = gfork_kv::kv_table_id(kv_sid);
    let cts = kv.lamport_ts + 1;

    if is_dup {
        let _, ok_d = gfork_kv::kv_del(kv, core, dev, s, ob_k[..]);
        return 0, ok_d;
    }
    var wkey: u8[>..] = [];
    var wval: u8[>..] = [];
    gfork_stream::stream_wal_key(part.name[..], off, wkey);
    gfork_stream::encode_stream_wal_val(producer_id, producer_seq, vis_ns, gfork_stream::MsgStatus.Ready,
                                        0, prio & 3, payload, wval);
    let need = gfork_core::align_page_up(gfork_core::WAL_PAGE_HDR + gfork_core::WAL_REC_HDR + wkey.len + wval.len) +
               gfork_core::align_page_up(gfork_core::WAL_PAGE_HDR + gfork_core::WAL_REC_HDR + ob_k.len);
    if !gfork_kv::kv_ensure_wal_space(kv, core, dev, s, need) { return 0, false; }
    let e1 = gfork_core::enqueue_put(core, 0, gfork_core::STREAM_TABLE_ID, wkey[..], wval[..], off);
    let e2 = e1 && gfork_core::enqueue_del(core, 0, kv_tid, ob_k[..], cts);
    if !e2 {
        gfork_core::init_workers(core);
        return 0, false;
    }
    let cr = gfork_core::commit_batch(core, dev, s);
    if !cr.ok { return 0, false; }
    if cr.last_lsn > kv.global_lsn { kv.global_lsn = cr.last_lsn; }
    kv.lamport_ts = cts;
    let _ = gfork_kv::kv_upsert_mem(kv, kv_sid, ob_k[..], "", cr.last_lsn, cts, true);
    kv.hdrs[kv_sid].shard_lsn = cr.last_lsn;
    kv.hdrs[kv_sid].commit_ts = cts;
    kv.hdrs[kv_sid].puts += 1;

    // Update in-memory stream index strictly AFTER the single atomic WAL batch committed!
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
