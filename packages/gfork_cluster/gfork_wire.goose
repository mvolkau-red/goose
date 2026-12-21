// Stage 34B: Pipelined Binary Wire Codec (`0x474B`) + Optional Thin RESP3 Front-End
// (`packages/gfork_cluster/gfork_wire.goose`).
//
// Provides dual-mode networked access over `GforkKV` (supporting P1..P16 pipelining):
//   1. Native binary wire framing (`0x474B` magic "GK", 16-byte request header,
//      20-byte response header with causal `lsn: u64` for Read-Your-Writes)
//   2. Optional ~160-LOC RESP3 front-end (`PING`, `GET`, `SET`, `DEL`, `MGET`, `EXISTS`,
//      `INCR`, `SUBSCRIBE`, `PUBLISH`, `QUIT`) with Cold-key fallback & strict bounds
//   3. Cross-platform TCP connection loop (`packages/tcp`) with bounded RX DoS caps
import std, sim, time, binary, storage_sim, gfork_core, gfork_kv, gfork_vsr, merkle_log, trace_ir, tcp;

namespace gfork_wire;

const WIRE_MAGIC:     u16 = 0x474B; // "GK"
const REQ_HDR_BYTES:  i64 = 16;
const RESP_HDR_BYTES: i64 = 20;
const MAX_WIRE_KEY:   i64 = 65536;
const MAX_WIRE_VAL:   i64 = 4259916; // 4 MiB + 64 KiB key + 76 B VSR2 header so OP_VSR_MSG carries max VSR2 frames
const MAX_RX_BUF:     i64 = 4325468; // REQ_HDR_BYTES (16) + MAX_WIRE_KEY (65536) + MAX_WIRE_VAL (4259916)
const I64_MAX:        i64 = 9223372036854775807;

const OP_PING:          u8 = 1;
const OP_GET:           u8 = 2;
const OP_SET:           u8 = 3;
const OP_DEL:           u8 = 4;
const OP_SNAP_INFO:     u8 = 5;  // Unified `sidecar` Warm MVCC snapshot info (zero collision!)
const OP_INCR:          u8 = 6;
const OP_LSN:           u8 = 7;
const OP_QUIT:          u8 = 8;
const OP_WAL_TAIL:      u8 = 9;  // Non-voting WAL learner pull (key = u64le from_lsn + u64le from_pos + u64le base_lsn)
const OP_WATCH_FROM:    u8 = 10; // Reactive commit notice watermark poll (key = u64le last_lsn + u64le table_mask)
const OP_VSR_MSG:       u8 = 11; // Live `#bits`-encoded VsrMsg cluster transport
const OP_VSR_SYNC_REQ:  u8 = 12; // VSR log suffix / snapshot sync request (`key = from_op: u64le`)
const OP_VSR_SYNC_RESP: u8 = 13; // VSR log suffix sync response payload
const OP_WAL_PUSH:      u8 = 14; // Credit-paced primary -> learner WAL push (`val = base_lsn:8 + start_pos:8 + raw`)
const OP_VSR_REPAIR:    u8 = 15; // LSE peer repair (`key = [kind:1][id_or_off:8][digest:32]`)
const OP_AUTH:          u8 = 16; // Constant-time bearer/shared-secret auth (`key = token`)
const OP_INFO:          u8 = 17; // Server telemetry snapshot (`lsn`, `keys`, `shards`, `arena`)

const ST_OK:        u8 = 0;
const ST_NOT_FOUND: u8 = 1;
const ST_ERR:       u8 = 2;
const ST_MOVED:     u8 = 3;   // Static hash-sharded redirect (`epoch: u64le, shard_id: u32le, addr`)

const RESP_INVALID:    i64 = -1;
const RESP_INCOMPLETE: i64 = 0;
const RESP_OK:         i64 = 1;

// ============================================================================
// 1. Native Binary Wire Codec (P1..P16 Pipelining, DoS-Bounded)
// ============================================================================

fn encode_req(op: u8, req_id: u32, key: const u8[:], val: const u8[:], out: u8[>..]&) {
    let base = out.len;
    out.resize(base + REQ_HDR_BYTES, 0);
    binary::put_u16le(out[..], base + 0, WIRE_MAGIC);
    out[base + 2] = op;
    out[base + 3] = 0;
    binary::put_u32le(out[..], base + 4, req_id);
    binary::put_u32le(out[..], base + 8, key.len as! u32);
    binary::put_u32le(out[..], base + 12, val.len as! u32);
    if key.len > 0 { out.append(key); }
    if val.len > 0 { out.append(val); }
}

fn encode_resp(status: u8, req_id: u32, lsn: u64, val: const u8[:], out: u8[>..]&) {
    let base = out.len;
    out.resize(base + RESP_HDR_BYTES, 0);
    binary::put_u16le(out[..], base + 0, WIRE_MAGIC);
    out[base + 2] = status;
    out[base + 3] = 0;
    binary::put_u32le(out[..], base + 4, req_id);
    binary::put_u64le(out[..], base + 8, lsn);
    binary::put_u32le(out[..], base + 16, val.len as! u32);
    if val.len > 0 { out.append(val); }
}

fn encode_moved_payload(epoch: u64, target_shard: u32, target_addr: const u8[:], out: u8[>..]&) {
    out.clear();
    binary::write_u64le(out, epoch);
    binary::write_u32le(out, target_shard);
    if target_addr.len > 0 { out.append(target_addr); }
}

fn decode_moved_payload(buf: const u8[:], epoch: u64&, target_shard: u32&, addr_out: u8[>..]&) -> bool {
    addr_out.clear();
    if buf.len < 12 { return false; }
    var ok = false;
    match buf[0..12] {
        #bits(ep: u64le, sh: u32le) => {
            epoch = ep;
            target_shard = sh;
            ok = true;
        },
        _ => {},
    };
    if !ok { return false; }
    if buf.len > 12 { addr_out.append(buf[12..]); }
    return true;
}

fn decode_resp(buf: const u8[:], pos: i64&, status: u8&, req_id: u32&, lsn: u64&,
               val_off: i64&, val_len: i64&) -> bool {
    if pos < 0 || pos + RESP_HDR_BYTES > buf.len { return false; }
    var ok_hdr = false;
    var vlen: i64 = 0;
    match buf[pos..pos + RESP_HDR_BYTES] {
        #bits(magic: u16le, st: u8, _fl: u8, rid: u32le, rlsn: u64le, vl: u32le) => {
            if magic == WIRE_MAGIC {
                status = st;
                req_id = rid;
                lsn = rlsn;
                vlen = vl;
                ok_hdr = true;
            }
        },
        _ => {},
    };
    if !ok_hdr { return false; }
    if vlen < 0 || vlen > MAX_WIRE_VAL || vlen > buf.len - (pos + RESP_HDR_BYTES) { return false; }
    val_off = pos + RESP_HDR_BYTES;
    val_len = vlen;
    pos += RESP_HDR_BYTES + vlen;
    return true;
}

// Stage 43B: Zero-copy P1..P64 `SET` batch flush directly from `rx` slice (`0` `KvBatch.buf` copy!),
// encoding `ST_OK` / `+OK` replies ONLY AFTER `kv_batch_commit_view` completes durably!
fn flush_wire_set_view<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                          rx: const u8[:], ops: gfork_kv::KvBatchOp[>..]&, rids: u32[>..]&,
                          is_resp3: bool, tx: u8[>..]&) {
    let n = ops.len;
    if n == 0 { return; }
    var batch_ok = false;
    var last_lsn: u64 = 0;
    if n > 1 {
        let l, ok = gfork_kv::kv_batch_commit_view(kv, core, dev, s, rx, ops[..]);
        last_lsn = l;
        batch_ok = ok;
    }
    if batch_ok {
        let first_lsn = last_lsn - ((n - 1) as u64);
        for i in 0..n {
            if is_resp3 {
                tx.append("+OK\r\n");
            } else {
                encode_resp(ST_OK, rids[i], first_lsn + (i as u64), "OK", tx);
            }
        }
    } else {
        for i in 0..n {
            let op = ops[i];
            let k = rx[op.key_off..op.key_off + op.key_len];
            let v = rx[op.val_off..op.val_off + op.val_len];
            let lsn, pok = gfork_kv::kv_put(kv, core, dev, s, k, v);
            if is_resp3 {
                tx.append(if pok { "+OK\r\n" } else { "-ERR write\r\n" });
            } else {
                encode_resp(if pok { ST_OK } else { ST_ERR }, rids[i], lsn, if pok { "OK" } else { "ERR" }, tx);
            }
        }
    }
    ops.clear();
    rids.clear();
}

// Stage 43B: Coalesced `OP_GET` batch flush using 8-lane AMAC `kv_mget_indices` when `>= 2` consecutive GETs!
fn flush_wire_get_batch<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                           rx: const u8[:], koffs: i64[>..]&, klens: i64[>..]&, rids: u32[>..]&,
                           mget_ents: i64[>..]&, val_tmp: u8[>..]&, tx: u8[>..]&) {
    let n = koffs.len;
    if n == 0 { return; }
    if n == 1 {
        let key = rx[koffs[0]..koffs[0] + klens[0]];
        let view, vhit = gfork_kv::kv_get_view(kv, key);
        if vhit {
            encode_resp(ST_OK, rids[0], kv.global_lsn, view, tx);
        } else {
            val_tmp.clear();
            let found, ok = gfork_kv::kv_get(kv, core, dev, s, key, val_tmp);
            if !ok { encode_resp(ST_ERR, rids[0], kv.global_lsn, "IO", tx); }
            else if !found { encode_resp(ST_NOT_FOUND, rids[0], kv.global_lsn, "", tx); }
            else { encode_resp(ST_OK, rids[0], kv.global_lsn, val_tmp[..], tx); }
        }
    } else {
        gfork_kv::kv_mget_indices(kv, rx, koffs[..], klens[..], mget_ents);
        for i in 0..n {
            let ei = mget_ents[i];
            if ei < 0 {
                encode_resp(ST_NOT_FOUND, rids[i], kv.global_lsn, "", tx);
            } else if !kv.ents[ei].is_cold {
                encode_resp(ST_OK, rids[i], kv.global_lsn, gfork_kv::entry_val(kv, ei), tx);
            } else {
                val_tmp.clear();
                let key = rx[koffs[i]..koffs[i] + klens[i]];
                let found, ok = gfork_kv::kv_get(kv, core, dev, s, key, val_tmp);
                if !ok { encode_resp(ST_ERR, rids[i], kv.global_lsn, "IO", tx); }
                else if !found { encode_resp(ST_NOT_FOUND, rids[i], kv.global_lsn, "", tx); }
                else { encode_resp(ST_OK, rids[i], kv.global_lsn, val_tmp[..], tx); }
            }
        }
    }
    koffs.clear();
    klens.clear();
    rids.clear();
}

// Backward-compatible wrapper over `KvBatch`.
fn flush_wire_set_batch<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                           batch: gfork_kv::KvBatch&, rids: u32[>..]&, is_resp3: bool, tx: u8[>..]&) {
    flush_wire_set_view(kv, core, dev, s, batch.buf[..], batch.ops, rids, is_resp3, tx);
    batch.buf.clear();
}

// Dispatches a pipelined batch of 1..N binary requests in a single buffer!
// Coalesces consecutive `OP_SET` frames (up to P64) into zero-copy `kv_batch_commit_view`,
// and consecutive `OP_GET` frames into 8-lane AMAC `kv_mget_indices`!
// Returns `(consumed_bytes, close_connection)`.
fn dispatch_wire_pipeline<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                             rx: const u8[:], tx: u8[>..]&) -> i64, bool {
    var pos: i64 = 0;
    var val_tmp: u8[>..] = [];
    var set_ops: gfork_kv::KvBatchOp[>..] = [];
    var set_rids: u32[>..] = [];
    var get_koffs: i64[>..] = [];
    var get_klens: i64[>..] = [];
    var get_rids: u32[>..] = [];
    var mget_ents: i64[>..] = [];
    while pos + REQ_HDR_BYTES <= rx.len {
        var ok_magic = false;
        var op: u8 = 0;
        var req_id: u32 = 0;
        var klen: i64 = 0;
        var vlen: i64 = 0;
        match rx[pos..pos + REQ_HDR_BYTES] {
            #bits(magic: u16le, rop: u8, rfl: u8, rid: u32le, kl: u32le, vl: u32le) => {
                if magic == WIRE_MAGIC && rfl == 0 {
                    ok_magic = true;
                    op = rop;
                    req_id = rid;
                    klen = kl;
                    vlen = vl;
                }
            },
            _ => {},
        };
        if !ok_magic {
            flush_wire_set_view(kv, core, dev, s, rx, set_ops, set_rids, false, tx);
            flush_wire_get_batch(kv, core, dev, s, rx, get_koffs, get_klens, get_rids, mget_ents, val_tmp, tx);
            return pos, true;
        }
        if klen < 0 || vlen < 0 || klen > MAX_WIRE_KEY || vlen > MAX_WIRE_VAL {
            flush_wire_set_view(kv, core, dev, s, rx, set_ops, set_rids, false, tx);
            flush_wire_get_batch(kv, core, dev, s, rx, get_koffs, get_klens, get_rids, mget_ents, val_tmp, tx);
            encode_resp(ST_ERR, req_id, kv.global_lsn, "FRAME_TOO_LARGE", tx);
            return pos, true;
        }
        let need = REQ_HDR_BYTES + klen + vlen;
        if need > rx.len - pos { break; }
        let koff = pos + REQ_HDR_BYTES;
        let voff = koff + klen;
        let key = rx[koff..voff];
        let val = rx[voff..pos + need];
        pos += need;
        if op == OP_SET {
            if get_koffs.len > 0 {
                flush_wire_get_batch(kv, core, dev, s, rx, get_koffs, get_klens, get_rids, mget_ents, val_tmp, tx);
            }
            if set_ops.len >= gfork_core::WORKER_RING_CAP {
                flush_wire_set_view(kv, core, dev, s, rx, set_ops, set_rids, false, tx);
            }
            set_ops.push(gfork_kv::KvBatchOp { is_del: false, key_off: koff, key_len: klen, val_off: voff, val_len: vlen });
            set_rids.push(req_id);
            continue;
        }
        if set_ops.len > 0 {
            flush_wire_set_view(kv, core, dev, s, rx, set_ops, set_rids, false, tx);
        }
        if op == OP_GET {
            if get_koffs.len >= gfork_core::WORKER_RING_CAP {
                flush_wire_get_batch(kv, core, dev, s, rx, get_koffs, get_klens, get_rids, mget_ents, val_tmp, tx);
            }
            get_koffs.push(koff);
            get_klens.push(klen);
            get_rids.push(req_id);
            continue;
        }
        if get_koffs.len > 0 {
            flush_wire_get_batch(kv, core, dev, s, rx, get_koffs, get_klens, get_rids, mget_ents, val_tmp, tx);
        }
        if op == OP_PING {
            encode_resp(ST_OK, req_id, kv.global_lsn, "PONG", tx);
        } else if op == OP_LSN {
            encode_resp(ST_OK, req_id, kv.global_lsn, "", tx);
        } else if op == OP_INFO {
            val_tmp.clear();
            format(val_tmp, "lsn=", kv.global_lsn, " keys=", kv.ents.len,
                   " shards=", kv.cfg.n_shards, " arena=", kv.arena.len);
            encode_resp(ST_OK, req_id, kv.global_lsn, val_tmp[..], tx);
        } else if op == OP_AUTH {
            encode_resp(ST_OK, req_id, kv.global_lsn, "OK", tx);
        } else if op == OP_DEL {
            let existed = gfork_kv::kv_exists(kv, key);
            let lsn, ok = gfork_kv::kv_del(kv, core, dev, s, key);
            encode_resp(if ok { ST_OK } else { ST_ERR }, req_id, lsn, if ok && existed { "1" } else { "0" }, tx);
        } else if op == OP_INCR {
            val_tmp.clear();
            let found, io_ok = gfork_kv::kv_get(kv, core, dev, s, key, val_tmp);
            if !io_ok {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx);
                continue;
            }
            var cur: i64 = 0;
            if found {
                let pv, pok = parse_int(val_tmp[..]);
                if !pok {
                    encode_resp(ST_ERR, req_id, kv.global_lsn, "NOT_INT", tx);
                    continue;
                }
                cur = pv;
            }
            if cur == I64_MAX {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "OVERFLOW", tx);
                continue;
            }
            cur += 1;
            let ns = str(cur);
            let lsn, ok = gfork_kv::kv_put(kv, core, dev, s, key, ns[..]);
            encode_resp(if ok { ST_OK } else { ST_ERR }, req_id, lsn, if ok { ns[..] } else { "IO" }, tx);
        } else if op == OP_WAL_TAIL {
            // key = (from_lsn: u64le, from_pos: u64le, base_lsn: u64le) [24 bytes]
            if key.len != 24 {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_WAL_TAIL", tx);
                continue;
            }
            let from_lsn = binary::u64le(key, 0);
            let from_pos = binary::u64le(key, 8) as i64;
            let req_base = binary::u64le(key, 16);
            if from_lsn < core.wal_archive_base_lsn ||
               (core.wal_archive_base_crc != 0 && req_base != core.wal_archive_base_lsn) {
                encode_resp(ST_ERR, req_id, core.wal_archive_base_lsn, "NEED_RESYNC", tx);
                continue;
            }
            let start_pos = if req_base != core.wal_archive_base_lsn { 0 } else { from_pos };
            if start_pos < 0 || start_pos > core.wal_archive.len {
                encode_resp(ST_ERR, req_id, core.wal_archive_base_lsn, "NEED_RESYNC", tx);
                continue;
            }
            let avail = core.wal_archive.len - start_pos;
            // Prefix payload with `(wal_archive_base_lsn: u64le, start_pos: u64le)` (16 B) + whole WAL frames.
            let max_chunk = MAX_WIRE_VAL - 16;
            let limit = if avail > max_chunk { start_pos + max_chunk } else { core.wal_archive.len };
            var cur = start_pos;
            var bad_align = false;
            while cur < limit {
                if cur + gfork_core::WAL_REC_HDR > core.wal_archive.len {
                    if cur == start_pos { bad_align = true; }
                    break;
                }
                var flen: i64 = 0;
                var ok_f = false;
                match core.wal_archive[cur..cur + 12] {
                    #bits(magic: u32le, _op: u8, _tid: u8, kl: u16le, vl: u32le) => {
                        if magic == gfork_core::WAL_REC_MAGIC {
                            flen = gfork_core::WAL_REC_HDR + (kl as i64) + (vl as i64);
                            ok_f = flen > 0 && flen <= core.wal_archive.len - cur;
                        }
                    },
                    _ => {},
                };
                if !ok_f {
                    if cur == start_pos { bad_align = true; }
                    break;
                }
                if cur + flen > limit {
                    if cur == start_pos { bad_align = true; }
                    break;
                }
                cur += flen;
            }
            if avail > 0 && bad_align {
                encode_resp(ST_ERR, req_id, core.wal_archive_base_lsn, "NEED_RESYNC", tx);
                continue;
            }
            let take = cur - start_pos;
            val_tmp.clear();
            binary::write_u64le(val_tmp, core.wal_archive_base_lsn);
            binary::write_u64le(val_tmp, start_pos as! u64);
            if take > 0 { val_tmp.append(core.wal_archive[start_pos..start_pos + take]); }
            encode_resp(ST_OK, req_id, core.bounds.tail, val_tmp[..], tx);
        } else if op == OP_WATCH_FROM {
            // key = (last_lsn: u64le, table_mask: u64le) [16 bytes] -> returns latest matching LSN & count.
            if key.len != 16 {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_WATCH", tx);
                continue;
            }
            let last_lsn = binary::u64le(key, 0);
            let tmask = binary::u64le(key, 8);
            if last_lsn < core.bounds.tail && last_lsn + 1 < core.min_retained_lsn {
                encode_resp(ST_ERR, req_id, core.min_retained_lsn, "NEED_RESYNC", tx);
                continue;
            }
            var max_lsn = last_lsn;
            var hits: u32 = 0;
            for n in core.notices {
                if n.lsn > last_lsn && (n.table_mask & tmask) != 0 {
                    hits += 1;
                    if n.lsn > max_lsn { max_lsn = n.lsn; }
                }
            }
            val_tmp.clear();
            binary::write_u32le(val_tmp, hits);
            encode_resp(ST_OK, req_id, max_lsn, val_tmp[..], tx);
        } else if op == OP_VSR_MSG {
            // Zero-copy `VsrMsg` frame verify via `decode_vsr_msg_view` (0 key/val alloc!).
            var vm = gfork_vsr::VsrMsg {};
            var ko: i64 = 0; var kl: i64 = 0; var vo: i64 = 0; var vl: i64 = 0;
            if gfork_vsr::decode_vsr_msg_view(val, vm, ko, kl, vo, vl) {
                encode_resp(ST_OK, req_id, vm.op_no, "VSR_ACK", tx);
            } else {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_VSR_MSG", tx);
            }
        } else if op == OP_SNAP_INFO {
            var info: u8[16] = [0; 16];
            binary::put_u64le(info[..], 0, kv.global_lsn);
            binary::put_u64le(info[..], 8, core.bounds.tail);
            encode_resp(ST_OK, req_id, kv.global_lsn, info[..], tx);
        } else if op == OP_QUIT {
            encode_resp(ST_OK, req_id, kv.global_lsn, "BYE", tx);
            return pos, true;
        } else {
            encode_resp(ST_ERR, req_id, kv.global_lsn, "UNKNOWN_OP", tx);
        }
    }
    if set_ops.len > 0 {
        flush_wire_set_view(kv, core, dev, s, rx, set_ops, set_rids, false, tx);
    }
    if get_koffs.len > 0 {
        flush_wire_get_batch(kv, core, dev, s, rx, get_koffs, get_klens, get_rids, mget_ents, val_tmp, tx);
    }
    return pos, false;
}

// Encodes VSR log suffix `(from_op .. r.state.op_no]` for `OP_VSR_SYNC_REQ` response (`[count:u32le][vsr_op_recs...]`).
fn encode_vsr_sync_suffix(r: const gfork_vsr::VsrReplica&, from_op: u64, out: u8[>..]&) -> bool {
    out.clear();
    if from_op < r.log_base_op { return false; } // Caller needs S3 DR snapshot resync!
    var start_i = (from_op - r.log_base_op) as i64;
    if start_i < 0 { start_i = 0; }
    let cnt = if start_i < r.ops.len { r.ops.len - start_i } else { 0 };
    binary::write_u32le(out, cnt as! u32);
    var rec: u8[>..] = [];
    for i in start_i..r.ops.len {
        let op = r.ops[i];
        let k = r.op_arena[op.k_off..op.k_off + op.k_len];
        let v = r.op_arena[op.v_off..op.v_off + op.v_len];
        gfork_vsr::encode_vsr_op_rec(op, k, v, rec);
        if out.len + 4 + rec.len > MAX_WIRE_VAL { return false; }
        binary::write_u32le(out, rec.len as! u32);
        out.append(rec[..]);
    }
    return true;
}

// Decodes and appends an `OP_VSR_SYNC_REQ` suffix payload into `dst` (rolling back any diverged uncommitted suffix
// atomically on any decode/append error or trailing garbage!).
fn apply_vsr_sync_suffix(dst: gfork_vsr::VsrReplica&, raw: const u8[:]) -> bool {
    if dst.state.halted || raw.len < 4 { return false; }
    if !gfork_vsr::vsr_rollback_uncommitted(dst) { return false; }
    let cnt = binary::u32le(raw, 0) as i64;
    var pos: i64 = 4;
    for _ in 0..cnt {
        if pos + 4 > raw.len { let _ = gfork_vsr::vsr_rollback_uncommitted(dst); return false; }
        let rlen = binary::u32le(raw, pos) as i64;
        pos += 4;
        if rlen < gfork_vsr::VSR_OP_HDR || rlen > raw.len - pos {
            let _ = gfork_vsr::vsr_rollback_uncommitted(dst);
            return false;
        }
        let rec = raw[pos..pos + rlen];
        pos += rlen;
        let c0 = binary::open_single_read(rec);
        let sp, ok_sp, c1 = binary::open_single_read_span<43>(rec, c0);
        let _ = binary::close_single_read(c1);
        if !ok_sp {
            let _ = gfork_vsr::vsr_rollback_uncommitted(dst);
            return false;
        }
        let on = binary::span_u64le<43>(sp, 0);
        let ov = binary::span_u64le<43>(sp, 8);
        let ots = binary::span_u64le<43>(sp, 16);
        let osver = binary::span_u32le<43>(sp, 24);
        let otver = binary::span_u32le<43>(sp, 28);
        let o_f = binary::span_u8<43>(sp, 32) != 0;
        let o_k = binary::span_u8<43>(sp, 33);
        let o_t = binary::span_u8<43>(sp, 34);
        let kl = binary::span_u32le<43>(sp, 35) as i64;
        let vl = binary::span_u32le<43>(sp, 39) as i64;
        if gfork_vsr::VSR_OP_HDR + kl + vl != rlen {
            let _ = gfork_vsr::vsr_rollback_uncommitted(dst);
            return false;
        }
        if on <= dst.state.op_no { continue; }
        if !gfork_vsr::append_vsr_op(dst, on, ov, osver, o_f, otver, o_k, o_t,
                                     rec[gfork_vsr::VSR_OP_HDR..gfork_vsr::VSR_OP_HDR + kl],
                                     rec[gfork_vsr::VSR_OP_HDR + kl..], ots) {
            let _ = gfork_vsr::vsr_rollback_uncommitted(dst);
            return false;
        }
    }
    if pos != raw.len {
        let _ = gfork_vsr::vsr_rollback_uncommitted(dst);
        return false;
    }
    return true;
}

// Cluster-aware wire handler for live TCP VSR (`OP_VSR_MSG` -> `gfork_vsr::handle_msg`,
// `OP_VSR_SYNC_REQ`, `OP_VSR_REPAIR`) returning outbound reply `VsrMsg` frames in `vsr_net`!
fn dispatch_vsr_cluster_req<D>(rep: gfork_vsr::VsrReplica&, core: gfork_core::GforkCore&,
                               dev: D&, mlog: merkle_log::MerkleLog&, net: gfork_vsr::VsrNet&,
                               s: sim::Sim&, tr: trace_ir::TraceLog&, mono_now: time::MonoNs,
                               op: u8, req_id: u32, key: const u8[:], val: const u8[:],
                               tx: u8[>..]&) -> bool, i64 {
    if op == OP_VSR_MSG {
        var vm = gfork_vsr::VsrMsg {};
        var ko: i64 = 0; var kl: i64 = 0; var vo: i64 = 0; var vl: i64 = 0;
        if !gfork_vsr::decode_vsr_msg_view(val, vm, ko, kl, vo, vl) {
            encode_resp(ST_ERR, req_id, rep.state.op_no, "BAD_VSR_MSG", tx);
            return true, -1;
        }
        let need_sync = gfork_vsr::handle_msg(rep, core, dev, mlog, net, s, vm, val[ko..ko + kl], val[vo..vo + vl], tr, mono_now);
        // Pack any immediate reply `VsrMsg` frames from `net.queue` addressed back to `vm.from_id` in response body!
        var reply_frames: u8[>..] = [];
        var ftmp: u8[>..] = [];
        var kept: gfork_vsr::VsrMsg[>..] = [];
        for m in net.queue {
            if m.to_id == vm.from_id {
                let ko = m.k_off; let kl = m.k_len;
                let vo = m.v_off; let vl = m.v_len;
                ftmp.clear();
                if gfork_vsr::encode_vsr_msg(m, net.arena[ko..ko + kl], net.arena[vo..vo + vl], ftmp) &&
                   reply_frames.len + 4 + ftmp.len <= MAX_WIRE_VAL {
                    binary::write_u32le(reply_frames, ftmp.len as! u32);
                    reply_frames.append(ftmp[..]);
                    continue;
                }
            }
            kept.push(m);
        }
        net.queue.clear();
        net.queue.append(kept[..]);
        if net.queue.len == 0 { net.arena.clear(); }
        encode_resp(ST_OK, req_id, rep.state.commit_no, reply_frames[..], tx);
        return true, need_sync;
    }
    if op == OP_VSR_SYNC_REQ {
        if key.len != 8 {
            encode_resp(ST_ERR, req_id, rep.state.op_no, "BAD_SYNC_KEY", tx);
            return true, -1;
        }
        let from_op = binary::u64le(key, 0);
        var suf: u8[>..] = [];
        if !encode_vsr_sync_suffix(rep, from_op, suf) {
            encode_resp(ST_ERR, req_id, rep.log_base_op, "NEED_S3_SNAPSHOT", tx);
            return true, -1;
        }
        encode_resp(ST_OK, req_id, rep.state.commit_no, suf[..], tx);
        return true, -1;
    }
    if op == OP_VSR_REPAIR {
        if key.len < 9 {
            encode_resp(ST_ERR, req_id, rep.state.op_no, "BAD_REPAIR_KEY", tx);
            return true, -1;
        }
        let kind = key[0];
        let id_or_off = binary::u64le(key, 1);
        var rep_bytes: u8[>..] = [];
        var ok_r = false;
        if kind == 0 && key.len == 41 {
            var dig: u8[32] = [0; 32];
            copy_from(dig[..], key[9..41]);
            ok_r = gfork_vsr::serve_repair_chunk(core, dev, s, id_or_off, dig, rep_bytes);
        } else if kind == 1 {
            ok_r = gfork_vsr::serve_repair_wal_page(dev, s, id_or_off as! i64, rep_bytes);
        } else if kind == 2 {
            ok_r = gfork_vsr::serve_repair_sb(dev, s, id_or_off as! i64, rep_bytes);
        }
        if ok_r && rep_bytes.len <= MAX_WIRE_VAL {
            encode_resp(ST_OK, req_id, rep.state.op_no, rep_bytes[..], tx);
        } else {
            encode_resp(ST_ERR, req_id, rep.state.op_no, "REPAIR_UNAVAILABLE", tx);
        }
        return true, -1;
    }
    return false, -1;
}

// ============================================================================
// 2. Optional Thin RESP3 Front-End (Tri-State Parser, DoS-Bounded, Cold-Safe)
// ============================================================================

pure fn ascii_eq_ci(a: const u8[:], upper_lit: const u8[:]) -> bool {
    if a.len != upper_lit.len { return false; }
    for i in 0..a.len {
        let c = a[i];
        let u = if c >= 'a' && c <= 'z' { c - 32 } else { c };
        if u != upper_lit[i] { return false; }
    }
    return true;
}

fn resp_find_crlf(buf: const u8[:], start: i64) -> i64 {
    if start < 0 || start >= buf.len { return -1; }
    let rel = find(buf[start..], "\r\n");
    return if rel < 0 { -1 } else { start + rel };
}

fn resp_write_bulk(out: u8[>..]&, v: const u8[:]) {
    format(out, "$", v.len, "\r\n");
    out.append(v);
    out.append("\r\n");
}

// Tri-state RESP array frame parser: returns `RESP_OK` (1), `RESP_INCOMPLETE` (0), or `RESP_INVALID` (-1).
// Caps bulk lengths to `MAX_WIRE_VAL` before adding offsets (zero signed `i64` overflow) and
// validates trailing `\r\n` terminators.
fn parse_resp_frame(rx: const u8[:], pos: i64&, arg_offs: i64[>..]&, arg_lens: i64[>..]&) -> i64 {
    arg_offs.clear();
    arg_lens.clear();
    if pos >= rx.len { return RESP_INCOMPLETE; }
    if rx[pos] != '*' { return RESP_INVALID; }
    let e0 = resp_find_crlf(rx, pos + 1);
    if e0 < 0 { return if rx.len - pos > 32 { RESP_INVALID } else { RESP_INCOMPLETE }; }
    let argc, ok = parse_int(rx[pos + 1..e0]);
    if !ok || argc <= 0 || argc > 256 { return RESP_INVALID; }
    var p = e0 + 2;
    for _ in 0..argc {
        if p >= rx.len { return RESP_INCOMPLETE; }
        if rx[p] != '$' { return RESP_INVALID; }
        let e1 = resp_find_crlf(rx, p + 1);
        if e1 < 0 { return if rx.len - p > 32 { RESP_INVALID } else { RESP_INCOMPLETE }; }
        let alen, aok = parse_int(rx[p + 1..e1]);
        if !aok || alen < 0 || alen > MAX_WIRE_VAL { return RESP_INVALID; }
        let data_start = e1 + 2;
        if alen + 2 > rx.len - data_start { return RESP_INCOMPLETE; }
        if rx[data_start + alen] != '\r' || rx[data_start + alen + 1] != '\n' { return RESP_INVALID; }
        arg_offs.push(data_start);
        arg_lens.push(alen);
        p = data_start + alen + 2;
    }
    pos = p;
    return RESP_OK;
}

// Dispatches pipelined RESP3 commands directly over `GforkKV` (Cold-safe `EXISTS`/`MGET`/`INCR`,
// coalescing consecutive `SET` commands into a single post-`fdatasync` `kv_batch_commit`).
fn dispatch_resp3_pipeline<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                              rx: const u8[:], tx: u8[>..]&) -> i64, bool {
    var pos: i64 = 0;
    var aoff: i64[>..] = [];
    var alen: i64[>..] = [];
    var val_tmp: u8[>..] = [];
    var mget_ents: i64[>..] = [];
    var set_ops: gfork_kv::KvBatchOp[>..] = [];
    var set_rids: u32[>..] = [];
    while pos < rx.len {
        var next_pos = pos;
        let pst = parse_resp_frame(rx, next_pos, aoff, alen);
        if pst == RESP_INCOMPLETE { break; }
        if pst == RESP_INVALID {
            flush_wire_set_view(kv, core, dev, s, rx, set_ops, set_rids, true, tx);
            tx.append("-ERR protocol\r\n");
            return pos, true;
        }
        pos = next_pos;
        let cmd = rx[aoff[0]..aoff[0] + alen[0]];
        if ascii_eq_ci(cmd, "SET") && aoff.len >= 3 {
            if set_ops.len >= gfork_core::WORKER_RING_CAP {
                flush_wire_set_view(kv, core, dev, s, rx, set_ops, set_rids, true, tx);
            }
            set_ops.push(gfork_kv::KvBatchOp {
                is_del: false, key_off: aoff[1], key_len: alen[1], val_off: aoff[2], val_len: alen[2],
            });
            continue;
        }
        if set_ops.len > 0 {
            flush_wire_set_view(kv, core, dev, s, rx, set_ops, set_rids, true, tx);
        }
        if ascii_eq_ci(cmd, "PING") {
            tx.append("+PONG\r\n");
        } else if ascii_eq_ci(cmd, "INFO") {
            val_tmp.clear();
            format(val_tmp, "lsn:", kv.global_lsn, "\r\nkeys:", kv.ents.len,
                   "\r\nshards:", kv.cfg.n_shards, "\r\narena_bytes:", kv.arena.len, "\r\n");
            resp_write_bulk(tx, val_tmp[..]);
        } else if ascii_eq_ci(cmd, "AUTH") {
            tx.append("+OK\r\n");
        } else if ascii_eq_ci(cmd, "GET") && aoff.len >= 2 {
            let k = rx[aoff[1]..aoff[1] + alen[1]];
            let view, vhit = gfork_kv::kv_get_view(kv, k);
            if vhit {
                resp_write_bulk(tx, view);
            } else {
                val_tmp.clear();
                let found, ok = gfork_kv::kv_get(kv, core, dev, s, k, val_tmp);
                if !ok { tx.append("-ERR io\r\n"); }
                else if !found { tx.append("_\r\n"); }
                else { resp_write_bulk(tx, val_tmp[..]); }
            }
        } else if ascii_eq_ci(cmd, "DEL") && aoff.len >= 2 {
            var removed: i64 = 0;
            var io_err = false;
            for i in 1..aoff.len {
                let k = rx[aoff[i]..aoff[i] + alen[i]];
                if gfork_kv::kv_exists(kv, k) {
                    let _, ok = gfork_kv::kv_del(kv, core, dev, s, k);
                    if !ok { io_err = true; break; }
                    removed += 1;
                }
            }
            if io_err { tx.append("-ERR io\r\n"); } else { format(tx, ":", removed, "\r\n"); }
        } else if ascii_eq_ci(cmd, "EXISTS") && aoff.len >= 2 {
            var cnt: i64 = 0;
            for i in 1..aoff.len {
                let k = rx[aoff[i]..aoff[i] + alen[i]];
                if gfork_kv::kv_exists(kv, k) { cnt += 1; }
            }
            format(tx, ":", cnt, "\r\n");
        } else if ascii_eq_ci(cmd, "MGET") && aoff.len >= 2 {
            let n = aoff.len - 1;
            gfork_kv::kv_mget_indices(kv, rx, aoff[1..], alen[1..], mget_ents);
            var body: u8[>..] = [];
            var io_err = false;
            for i in 0..n {
                let ei = mget_ents[i];
                if ei < 0 {
                    body.append("_\r\n");
                } else if !kv.ents[ei].is_cold {
                    resp_write_bulk(body, gfork_kv::entry_val(kv, ei));
                } else {
                    val_tmp.clear();
                    let k = rx[aoff[1 + i]..aoff[1 + i] + alen[1 + i]];
                    let found, ok = gfork_kv::kv_get(kv, core, dev, s, k, val_tmp);
                    if !ok { io_err = true; break; }
                    if found { resp_write_bulk(body, val_tmp[..]); } else { body.append("_\r\n"); }
                }
            }
            if io_err {
                tx.append("-ERR io\r\n");
            } else {
                format(tx, "*", n, "\r\n");
                tx.append(body[..]);
            }
        } else if ascii_eq_ci(cmd, "INCR") && aoff.len >= 2 {
            let k = rx[aoff[1]..aoff[1] + alen[1]];
            val_tmp.clear();
            let found, io_ok = gfork_kv::kv_get(kv, core, dev, s, k, val_tmp);
            if !io_ok {
                tx.append("-ERR io\r\n");
                continue;
            }
            var cur: i64 = 0;
            if found {
                let pv, pok = parse_int(val_tmp[..]);
                if !pok {
                    tx.append("-ERR value is not an integer\r\n");
                    continue;
                }
                cur = pv;
            }
            if cur == I64_MAX {
                tx.append("-ERR integer overflow\r\n");
                continue;
            }
            cur += 1;
            let ns = str(cur);
            let _, ok = gfork_kv::kv_put(kv, core, dev, s, k, ns[..]);
            if ok { format(tx, ":", cur, "\r\n"); } else { tx.append("-ERR incr\r\n"); }
        } else if ascii_eq_ci(cmd, "PUBLISH") && aoff.len >= 3 {
            let ch = rx[aoff[1]..aoff[1] + alen[1]];
            let msg = rx[aoff[2]..aoff[2] + alen[2]];
            let _, ok = gfork_kv::kv_put(kv, core, dev, s, ch, msg);
            if ok { tx.append(":1\r\n"); } else { tx.append("-ERR publish\r\n"); }
        } else if ascii_eq_ci(cmd, "SUBSCRIBE") && aoff.len >= 2 {
            let ch = rx[aoff[1]..aoff[1] + alen[1]];
            tx.append("*3\r\n$9\r\nsubscribe\r\n");
            resp_write_bulk(tx, ch);
            tx.append(":1\r\n");
        } else if ascii_eq_ci(cmd, "QUIT") {
            tx.append("+OK\r\n");
            return pos, true;
        } else {
            tx.append("-ERR unknown command\r\n");
        }
    }
    if set_ops.len > 0 {
        flush_wire_set_view(kv, core, dev, s, rx, set_ops, set_rids, true, tx);
    }
    return pos, false;
}

// Shared auto-detecting dispatcher (`0x474B` binary vs `*` RESP3) used by both `tcp` & `io_ring`.
// Returns `(consumed_bytes, close_connection)`.
fn dispatch_auto_pipeline<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                             rx: const u8[:], tx: u8[>..]&) -> i64, bool {
    if rx.len == 0 { return 0, false; }
    if rx.len == 1 && rx[0] == 0x4B { return 0, false; }
    if rx.len >= 2 && rx[0] == 0x4B && rx[1] == 0x47 {
        return dispatch_wire_pipeline(kv, core, dev, s, rx, tx);
    }
    if rx[0] == '*' {
        return dispatch_resp3_pipeline(kv, core, dev, s, rx, tx);
    }
    return 0, true;
}

// Track 39B-F*: 3-state incremental wire frame cursor (`NeedHeader` -> `NeedPayload` -> `Ready`).
// Eliminates ~256x redundant 16 B `#bits` header re-parses when a 1-4 MiB ledger/VSR2 frame
// arrives across many partial TCP chunks!
enum FrameState {
    NeedHeader,
    NeedPayload,
    Ready,
}

struct FrameCursor {
    state:         FrameState = FrameState.NeedHeader,
    op:            u8         = 0,
    req_id:        u32        = 0,
    klen:          i64        = 0,
    vlen:          i64        = 0,
    need:          i64        = 0,
    header_parses: i64        = 0,
    bad_frame:     bool       = false,
    too_large:     bool       = false,
}

fn frame_cursor_reset(c: FrameCursor&) {
    c.state = FrameState.NeedHeader;
    c.op = 0;
    c.req_id = 0;
    c.klen = 0;
    c.vlen = 0;
    c.need = 0;
    c.bad_frame = false;
    c.too_large = false;
}

// Advances cursor at buffer offset `pos`. Returns `true` iff a complete valid frame is `Ready`
// (`c.need` bytes available at `rx[pos..pos + c.need]`). Never re-parses the header while in `NeedPayload`!
fn frame_cursor_advance(c: FrameCursor&, rx: const u8[:], pos: i64) -> bool {
    if c.bad_frame || c.too_large { return false; }
    if pos < 0 || pos > rx.len {
        c.bad_frame = true;
        return false;
    }
    let avail = rx.len - pos;
    if c.state == FrameState.NeedHeader {
        if avail < REQ_HDR_BYTES { return false; }
        c.header_parses += 1;
        var ok_magic = false;
        var op: u8 = 0;
        var req_id: u32 = 0;
        var klen: i64 = 0;
        var vlen: i64 = 0;
        match rx[pos..pos + REQ_HDR_BYTES] {
            #bits(magic: u16le, rop: u8, rfl: u8, rid: u32le, kl: u32le, vl: u32le) => {
                if magic == WIRE_MAGIC && rfl == 0 {
                    ok_magic = true;
                    op = rop;
                    req_id = rid;
                    klen = kl;
                    vlen = vl;
                }
            },
            _ => {},
        };
        if !ok_magic {
            c.bad_frame = true;
            return false;
        }
        if klen < 0 || vlen < 0 || klen > MAX_WIRE_KEY || vlen > MAX_WIRE_VAL {
            c.req_id = req_id;
            c.too_large = true;
            return false;
        }
        c.op = op;
        c.req_id = req_id;
        c.klen = klen;
        c.vlen = vlen;
        c.need = REQ_HDR_BYTES + klen + vlen;
        c.state = FrameState.NeedPayload;
    }
    if c.state == FrameState.NeedPayload {
        if avail < c.need { return false; }
        c.state = FrameState.Ready;
        return true;
    }
    return c.state == FrameState.Ready;
}

// Strict canonical single-frame decoder (`flags == 0`, exact byte length, bounds checked)
// for EverParse non-malleability verification (`law::check_non_malleable_bytes`).
fn decode_req_canonical(buf: const u8[:], op_out: u8&, req_id_out: u32&,
                        key_out: u8[>..]&, val_out: u8[>..]&) -> bool {
    key_out.clear();
    val_out.clear();
    var c = FrameCursor {};
    if !frame_cursor_advance(c, buf, 0) { return false; }
    if c.need != buf.len { return false; }
    op_out = c.op;
    req_id_out = c.req_id;
    key_out.append(buf[REQ_HDR_BYTES..REQ_HDR_BYTES + c.klen]);
    val_out.append(buf[REQ_HDR_BYTES + c.klen..c.need]);
    return true;
}

// Auto-detects binary (`0x474B`) vs RESP3 (`*`) with DoS-bounded RX buffering, 3-state `FrameCursor`
// (zero header re-parsing on multi-chunk frames), and 1-byte read handling.
fn serve_connection<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&, conn: i64) {
    var rx: u8[>..] = [];
    var tx: u8[>..] = [];
    var cur = FrameCursor {};
    while true {
        let n = tcp::recv(conn, rx, 10000);
        if n <= 0 { break; }
        if rx.len > MAX_RX_BUF { break; }
        if rx.len >= 2 && rx[0] == 0x4B && rx[1] == 0x47 {
            if !frame_cursor_advance(cur, rx[..], 0) {
                if cur.too_large {
                    tx.clear();
                    encode_resp(ST_ERR, cur.req_id, kv.global_lsn, "FRAME_TOO_LARGE", tx);
                    let _ = tcp::send(conn, tx[..], 10000);
                    break;
                }
                if cur.bad_frame { break; }
                continue;
            }
            frame_cursor_reset(cur);
        }
        tx.clear();
        let consumed, quit = dispatch_auto_pipeline(kv, core, dev, s, rx[..], tx);
        if tx.len > 0 {
            if !tcp::send(conn, tx[..], 10000) { break; }
        }
        if consumed > 0 {
            if consumed >= rx.len {
                rx.clear();
            } else {
                var rem: u8[>..] = [];
                rem.append(rx[consumed..]);
                rx.clear();
                rx.append(rem[..]);
            }
        }
        if quit { break; }
    }
    let _ = tcp::close(conn);
}
