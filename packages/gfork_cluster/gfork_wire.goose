// Stage 34B: Pipelined Binary Wire Codec (`0x474B`) + Optional Thin RESP3 Front-End
// (`packages/gfork_cluster/gfork_wire.goose`).
//
// Provides dual-mode networked access over `GforkKV` (supporting P1..P16 pipelining):
//   1. Native binary wire framing (`0x474B` magic "GK", 16-byte request header,
//      20-byte response header with causal `lsn: u64` for Read-Your-Writes)
//   2. Optional ~160-LOC RESP3 front-end (`PING`, `GET`, `SET`, `DEL`, `MGET`, `EXISTS`,
//      `INCR`, `SUBSCRIBE`, `PUBLISH`, `QUIT`) with Cold-key fallback & strict bounds
//   3. Cross-platform TCP connection loop (`packages/tcp`) with bounded RX DoS caps
import std, sim, time, binary, ilp, lz4, storage_sim, gfork_core, gfork_kv, gfork_vsr, merkle_log, trace_ir, tcp, comptime;

namespace gfork_wire;

const WIRE_MAGIC:         u16 = 0x474B; // "GK"
const REQ_HDR_BYTES:      i64 = 16;
const RESP_HDR_BYTES:     i64 = 20;
const WIRE_FLAG_LZ4:      u8  = 1;      // Stage 43D: optional LZ4 payload compression for >= 2 KiB values (`0` header bloat!)
const WIRE_LZ4_MIN_BYTES: i64 = 2048;
const MAX_WIRE_KEY:   i64 = 65536;
const MAX_WIRE_VAL:   i64 = 4259916; // 4 MiB + 64 KiB key + 76 B VSR2 header so OP_VSR_MSG carries max VSR2 frames
const MAX_RX_BUF:       i64 = 4325468; // REQ_HDR_BYTES (16) + MAX_WIRE_KEY (65536) + MAX_WIRE_VAL (4259916)
const I64_MAX:          i64 = 9223372036854775807;
const MAX_TTL_SEC:      i64 = 315360000;    // 10-year cap prevents `sec * 1000` / `* NS_PER_MS` i64 overflow!
const MAX_TTL_MS:       i64 = 315360000000;
const PUBSUB_MAX_PER_SLOT: i64 = 256;

// Internal KV subspace isolation: bytes `0x01..0x06` are reserved for Hash/ZSet/Stream/CRDT metadata.
pure fn wire_is_reserved_key(k: const u8[:]) -> bool {
    return k.len > 0 && k[0] >= 0x01 && k[0] <= 0x06;
}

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
const OP_AUTH:           u8 = 16; // Constant-time bearer/shared-secret auth (`key = token`)
const OP_INFO:           u8 = 17; // Server telemetry snapshot (`lsn`, `keys`, `shards`, `arena`)
const OP_STREAM_PUB:     u8 = 18; // Stage 43C: Append ordered stream record (`key = part`, `val = payload`)
const OP_STREAM_CONSUME: u8 = 19; // Stage 43C: Range-read stream records (`key = part`, `val = from_seq:u64le + max_n:u32le`)
const OP_CRDT_MERGE:     u8 = 20; // Stage 43C: Atomic semilattice GCounter/delta merge (`key = crdt_key`, `val = uleb128 delta`)
const OP_CRDT_GET:       u8 = 21; // Stage 43C: Read canonical merged CRDT state (`key = crdt_key`)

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

fn encode_req_flags(op: u8, flags: u8, req_id: u32, key: const u8[:], val: const u8[:], out: u8[>..]&) {
    let base = out.len;
    out.resize(base + REQ_HDR_BYTES, 0);
    binary::put_u16le(out[..], base + 0, WIRE_MAGIC);
    out[base + 2] = op;
    out[base + 3] = flags;
    binary::put_u32le(out[..], base + 4, req_id);
    binary::put_u32le(out[..], base + 8, key.len as! u32);
    binary::put_u32le(out[..], base + 12, val.len as! u32);
    if key.len > 0 { out.append(key); }
    if val.len > 0 { out.append(val); }
}

fn encode_req(op: u8, req_id: u32, key: const u8[:], val: const u8[:], out: u8[>..]&) {
    encode_req_flags(op, 0, req_id, key, val, out);
}

// Stage 43D: Auto-negotiates LZ4 via reserved header flag `rfl & 1` for values >= 2 KiB (bails if < 1.25x!).
// Wire format when `rfl & 1`: `[orig_len:u32le][lz4_block]`.
fn encode_req_lz4(op: u8, req_id: u32, key: const u8[:], val: const u8[:], out: u8[>..]&) {
    if val.len >= WIRE_LZ4_MIN_BYTES && val.len <= MAX_WIRE_VAL {
        var cbuf: u8[>..] = [];
        binary::write_u32le(cbuf, val.len as! u32);
        lz4::compress_block(val, cbuf);
        if cbuf.len * 5 < val.len * 4 && cbuf.len <= MAX_WIRE_VAL {
            encode_req_flags(op, WIRE_FLAG_LZ4, req_id, key, cbuf[..], out);
            return;
        }
    }
    encode_req_flags(op, 0, req_id, key, val, out);
}

fn encode_resp_flags(status: u8, flags: u8, req_id: u32, lsn: u64, val: const u8[:], out: u8[>..]&) {
    let base = out.len;
    out.resize(base + RESP_HDR_BYTES, 0);
    binary::put_u16le(out[..], base + 0, WIRE_MAGIC);
    out[base + 2] = status;
    out[base + 3] = flags;
    binary::put_u32le(out[..], base + 4, req_id);
    binary::put_u64le(out[..], base + 8, lsn);
    binary::put_u32le(out[..], base + 16, val.len as! u32);
    if val.len > 0 { out.append(val); }
}

fn encode_resp(status: u8, req_id: u32, lsn: u64, val: const u8[:], out: u8[>..]&) {
    encode_resp_flags(status, 0, req_id, lsn, val, out);
}

fn encode_resp_lz4(status: u8, req_id: u32, lsn: u64, val: const u8[:], out: u8[>..]&) {
    if val.len >= WIRE_LZ4_MIN_BYTES && val.len <= MAX_WIRE_VAL {
        var cbuf: u8[>..] = [];
        binary::write_u32le(cbuf, val.len as! u32);
        lz4::compress_block(val, cbuf);
        if cbuf.len * 5 < val.len * 4 && cbuf.len <= MAX_WIRE_VAL {
            encode_resp_flags(status, WIRE_FLAG_LZ4, req_id, lsn, cbuf[..], out);
            return;
        }
    }
    encode_resp_flags(status, 0, req_id, lsn, val, out);
}

fn wire_decompress_lz4(raw: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if raw.len < 4 { return false; }
    let orig_len = binary::u32le(raw, 0) as i64;
    if orig_len < 0 || orig_len > MAX_WIRE_VAL { return false; }
    if !lz4::decompress_block(raw[4..], out, orig_len) || out.len != orig_len {
        out.clear();
        return false;
    }
    return true;
}

// Stage 43D (`CP-127c`): `ilp::DbrRope` wire admission guard (sheds low-priority ops under Red pressure).
fn wire_admit_request(rope: const ilp::DbrRope&, op: u8, req_id: u32) -> bool {
    let hi_pri = op == OP_PING || op == OP_AUTH || op == OP_LSN || op == OP_QUIT || op == OP_VSR_MSG;
    return ilp::dbr_admit(rope, "/wire", hi_pri, req_id);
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

fn decode_resp_val(buf: const u8[:], pos: i64&, status: u8&, req_id: u32&, lsn: u64&,
                   val_out: u8[>..]&) -> bool {
    val_out.clear();
    if pos < 0 || pos + RESP_HDR_BYTES > buf.len { return false; }
    var ok_hdr = false;
    var fl: u8 = 0;
    var vlen: i64 = 0;
    match buf[pos..pos + RESP_HDR_BYTES] {
        #bits(magic: u16le, st: u8, rfl: u8, rid: u32le, rlsn: u64le, vl: u32le) => {
            if magic == WIRE_MAGIC && (rfl == 0 || rfl == WIRE_FLAG_LZ4) {
                status = st;
                fl = rfl;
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
    let raw = buf[pos + RESP_HDR_BYTES..pos + RESP_HDR_BYTES + vlen];
    if (fl & WIRE_FLAG_LZ4) != 0 {
        if !wire_decompress_lz4(raw, val_out) { return false; }
    } else if raw.len > 0 {
        val_out.append(raw);
    }
    pos += RESP_HDR_BYTES + vlen;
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

// Reusable zero-alloc per-connection binary wire pipeline scratch (`CP-131`).
root struct WireScratch {
    val_tmp:   u8[>..]                  = [],
    lz4_tmp:   u8[>..]                  = [],
    set_ops:   gfork_kv::KvBatchOp[>..] = [],
    set_rids:  u32[>..]                 = [],
    get_koffs: i64[>..]                 = [],
    get_klens: i64[>..]                 = [],
    get_rids:  u32[>..]                 = [],
    mget_ents: i64[>..]                 = [],
}

// Dispatches a pipelined batch of 1..N binary requests using caller-owned reusable `WireScratch` (`0` alloc/recv!).
// Coalesces consecutive `OP_SET` frames (up to P64) into zero-copy `kv_batch_commit_view`,
// and consecutive `OP_GET` frames into 8-lane AMAC `kv_mget_indices`!
// Returns `(consumed_bytes, close_connection)`.
fn dispatch_wire_pipeline_with<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                                  rx: const u8[:], tx: u8[>..]&, sc: WireScratch&) -> i64, bool {
    var pos: i64 = 0;
    sc.val_tmp.clear();
    sc.lz4_tmp.clear();
    sc.set_ops.clear();
    sc.set_rids.clear();
    sc.get_koffs.clear();
    sc.get_klens.clear();
    sc.get_rids.clear();
    sc.mget_ents.clear();
    while pos + REQ_HDR_BYTES <= rx.len {
        var ok_magic = false;
        var op: u8 = 0;
        var fl: u8 = 0;
        var req_id: u32 = 0;
        var klen: i64 = 0;
        var vlen: i64 = 0;
        match rx[pos..pos + REQ_HDR_BYTES] {
            #bits(magic: u16le, rop: u8, rfl: u8, rid: u32le, kl: u32le, vl: u32le) => {
                if magic == WIRE_MAGIC && (rfl == 0 || rfl == WIRE_FLAG_LZ4) {
                    ok_magic = true;
                    op = rop;
                    fl = rfl;
                    req_id = rid;
                    klen = kl;
                    vlen = vl;
                }
            },
            _ => {},
        };
        if !ok_magic {
            flush_wire_set_view(kv, core, dev, s, rx, sc.set_ops, sc.set_rids, false, tx);
            flush_wire_get_batch(kv, core, dev, s, rx, sc.get_koffs, sc.get_klens, sc.get_rids, sc.mget_ents, sc.val_tmp, tx);
            return pos, true;
        }
        if klen < 0 || vlen < 0 || klen > MAX_WIRE_KEY || vlen > MAX_WIRE_VAL {
            flush_wire_set_view(kv, core, dev, s, rx, sc.set_ops, sc.set_rids, false, tx);
            flush_wire_get_batch(kv, core, dev, s, rx, sc.get_koffs, sc.get_klens, sc.get_rids, sc.mget_ents, sc.val_tmp, tx);
            encode_resp(ST_ERR, req_id, kv.global_lsn, "FRAME_TOO_LARGE", tx);
            return pos, true;
        }
        let need = REQ_HDR_BYTES + klen + vlen;
        if need > rx.len - pos { break; }
        let koff = pos + REQ_HDR_BYTES;
        let voff = koff + klen;
        let vend = pos + need;
        let key = rx[koff..voff];
        let is_lz4 = (fl & WIRE_FLAG_LZ4) != 0;
        pos += need;
        if is_lz4 {
            if !wire_decompress_lz4(rx[voff..vend], sc.lz4_tmp) {
                flush_wire_set_view(kv, core, dev, s, rx, sc.set_ops, sc.set_rids, false, tx);
                flush_wire_get_batch(kv, core, dev, s, rx, sc.get_koffs, sc.get_klens, sc.get_rids, sc.mget_ents, sc.val_tmp, tx);
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_LZ4", tx);
                return pos, true;
            }
            if op == OP_SET {
                flush_wire_set_view(kv, core, dev, s, rx, sc.set_ops, sc.set_rids, false, tx);
                flush_wire_get_batch(kv, core, dev, s, rx, sc.get_koffs, sc.get_klens, sc.get_rids, sc.mget_ents, sc.val_tmp, tx);
                if wire_is_reserved_key(key) {
                    encode_resp(ST_ERR, req_id, kv.global_lsn, "RESERVED_KEY", tx);
                } else {
                    let lsn_s, ok_s = gfork_kv::kv_put(kv, core, dev, s, key, sc.lz4_tmp[..]);
                    if ok_s { encode_resp(ST_OK, req_id, lsn_s, "", tx); }
                    else { encode_resp(ST_ERR, req_id, kv.global_lsn, "PUT_FAILED", tx); }
                }
                continue;
            }
        }
        if op == OP_SET {
            if wire_is_reserved_key(key) {
                flush_wire_set_view(kv, core, dev, s, rx, sc.set_ops, sc.set_rids, false, tx);
                flush_wire_get_batch(kv, core, dev, s, rx, sc.get_koffs, sc.get_klens, sc.get_rids, sc.mget_ents, sc.val_tmp, tx);
                encode_resp(ST_ERR, req_id, kv.global_lsn, "RESERVED_KEY", tx);
                continue;
            }
            if sc.get_koffs.len > 0 {
                flush_wire_get_batch(kv, core, dev, s, rx, sc.get_koffs, sc.get_klens, sc.get_rids, sc.mget_ents, sc.val_tmp, tx);
            }
            if sc.set_ops.len >= gfork_core::WORKER_RING_CAP {
                flush_wire_set_view(kv, core, dev, s, rx, sc.set_ops, sc.set_rids, false, tx);
            }
            sc.set_ops.push(gfork_kv::KvBatchOp { is_del: false, key_off: koff, key_len: klen, val_off: voff, val_len: vlen });
            sc.set_rids.push(req_id);
            continue;
        }
        if sc.set_ops.len > 0 {
            flush_wire_set_view(kv, core, dev, s, rx, sc.set_ops, sc.set_rids, false, tx);
        }
        let val = if is_lz4 { sc.lz4_tmp[..] } else { rx[voff..vend] };
        if op == OP_GET {
            if wire_is_reserved_key(key) {
                flush_wire_get_batch(kv, core, dev, s, rx, sc.get_koffs, sc.get_klens, sc.get_rids, sc.mget_ents, sc.val_tmp, tx);
                encode_resp(ST_ERR, req_id, kv.global_lsn, "RESERVED_KEY", tx);
                continue;
            }
            if sc.get_koffs.len >= gfork_core::WORKER_RING_CAP {
                flush_wire_get_batch(kv, core, dev, s, rx, sc.get_koffs, sc.get_klens, sc.get_rids, sc.mget_ents, sc.val_tmp, tx);
            }
            sc.get_koffs.push(koff);
            sc.get_klens.push(klen);
            sc.get_rids.push(req_id);
            continue;
        }
        if sc.get_koffs.len > 0 {
            flush_wire_get_batch(kv, core, dev, s, rx, sc.get_koffs, sc.get_klens, sc.get_rids, sc.mget_ents, sc.val_tmp, tx);
        }
        if op == OP_PING {
            encode_resp(ST_OK, req_id, kv.global_lsn, "PONG", tx);
        } else if op == OP_LSN {
            encode_resp(ST_OK, req_id, kv.global_lsn, "", tx);
        } else if op == OP_INFO {
            sc.val_tmp.clear();
            format(sc.val_tmp, "lsn=", kv.global_lsn, " keys=", kv.ents.len,
                   " shards=", kv.cfg.n_shards, " arena=", kv.arena.len);
            encode_resp(ST_OK, req_id, kv.global_lsn, sc.val_tmp[..], tx);
        } else if op == OP_AUTH {
            encode_resp(ST_OK, req_id, kv.global_lsn, "OK", tx);
        } else if op == OP_DEL {
            if wire_is_reserved_key(key) {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "RESERVED_KEY", tx);
                continue;
            }
            let existed = gfork_kv::kv_exists(kv, key);
            let lsn, ok = gfork_kv::kv_del(kv, core, dev, s, key);
            encode_resp(if ok { ST_OK } else { ST_ERR }, req_id, lsn, if ok && existed { "1" } else { "0" }, tx);
        } else if op == OP_INCR {
            if wire_is_reserved_key(key) {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "RESERVED_KEY", tx);
                continue;
            }
            sc.val_tmp.clear();
            let found, io_ok = gfork_kv::kv_get(kv, core, dev, s, key, sc.val_tmp);
            if !io_ok {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx);
                continue;
            }
            var cur: i64 = 0;
            if found {
                let pv, pok = parse_int(sc.val_tmp[..]);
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
        } else if op == OP_STREAM_PUB {
            if key.len == 0 || key.len > 256 {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_PART", tx);
                continue;
            }
            var skey: u8[>..] = [];
            skey.push(0x04);
            gfork_kv::tuple_append_bytes(skey, key);
            var hkey: u8[>..] = [];
            hkey.push(0x05);
            gfork_kv::tuple_append_bytes(hkey, key);
            sc.val_tmp.clear();
            let hf, hiok = gfork_kv::kv_get(kv, core, dev, s, hkey[..], sc.val_tmp);
            if !hiok {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx);
                continue;
            }
            let prev_seq: u64 = if hf && sc.val_tmp.len == 8 { binary::u64le(sc.val_tmp[..], 0) } else { 0 };
            if prev_seq == 0xFFFFFFFFFFFFFFFF {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "SEQ_OVERFLOW", tx);
                continue;
            }
            let seq: u64 = prev_seq + 1;
            gfork_kv::tuple_append_u64(skey, seq);
            var nseq: u8[8] = [0; 8];
            binary::put_u64le(nseq[..], 0, seq);
            var batch = gfork_kv::KvBatch {};
            gfork_kv::batch_put(batch, skey[..], val);
            gfork_kv::batch_put(batch, hkey[..], nseq[..]);
            let lsn, ok_p = gfork_kv::kv_batch_commit(kv, core, dev, s, batch);
            if ok_p { encode_resp(ST_OK, req_id, lsn, nseq[..], tx); }
            else { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); }
        } else if op == OP_STREAM_CONSUME {
            if !kv.cfg.ordered {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "REQUIRES_ORDERED", tx);
                continue;
            }
            if key.len == 0 || key.len > 256 || (val.len != 0 && val.len != 12) {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_STREAM_REQ", tx);
                continue;
            }
            let from_seq: u64 = if val.len == 12 { binary::u64le(val, 0) } else { 1 };
            let max_n: i64 = if val.len == 12 { min(256, max(1, binary::u32le(val, 8) as i64)) } else { 64 };
            var lo: u8[>..] = [];
            lo.push(0x04);
            gfork_kv::tuple_append_bytes(lo, key);
            let pfx_len = lo.len;
            var hi: u8[>..] = [];
            gfork_kv::tuple_subspace_end(lo[..], hi);
            gfork_kv::tuple_append_u64(lo, from_seq);
            var out_ents: i64[>..] = [];
            gfork_kv::kv_scan_range(kv, lo[..], hi[..], max_n, out_ents);
            var body: u8[>..] = [];
            binary::write_u32le(body, 0);
            var written: u32 = 0;
            var io_err = false;
            for ei in out_ents {
                let ek = gfork_kv::entry_key(kv, ei);
                var sp = pfx_len;
                let eseq, ok_s = gfork_kv::tuple_decode_u64(ek, sp);
                if !ok_s { continue; }
                sc.val_tmp.clear();
                let found, iok = gfork_kv::kv_get(kv, core, dev, s, ek, sc.val_tmp);
                if !iok { io_err = true; break; }
                if !found { continue; }
                binary::write_u64le(body, eseq);
                binary::write_u32le(body, sc.val_tmp.len as! u32);
                body.append(sc.val_tmp[..]);
                written += 1;
            }
            if io_err {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx);
            } else {
                binary::put_u32le(body[..], 0, written);
                encode_resp(ST_OK, req_id, kv.global_lsn, body[..], tx);
            }
        } else if op == OP_CRDT_MERGE {
            if key.len == 0 || key.len > 256 {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_CRDT_KEY", tx);
                continue;
            }
            var inc_slots: u64[64] = [0; 64];
            if !wire_decode_gcounter(val, inc_slots) {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_CRDT_DELTA", tx);
                continue;
            }
            var ckey: u8[>..] = [];
            ckey.push(0x06);
            ckey.append(key);
            var cur_slots: u64[64] = [0; 64];
            sc.val_tmp.clear();
            let cf, ciok = gfork_kv::kv_get(kv, core, dev, s, ckey[..], sc.val_tmp);
            if !ciok {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx);
                continue;
            }
            if cf && !wire_decode_gcounter(sc.val_tmp[..], cur_slots) {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "CORRUPT_CRDT", tx);
                continue;
            }
            for i in 0..64 {
                if inc_slots[i] > cur_slots[i] { cur_slots[i] = inc_slots[i]; }
            }
            var enc: u8[>..] = [];
            wire_encode_gcounter(cur_slots, enc);
            let lsn, ok_m = gfork_kv::kv_put(kv, core, dev, s, ckey[..], enc[..]);
            if ok_m { encode_resp(ST_OK, req_id, lsn, enc[..], tx); }
            else { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); }
        } else if op == OP_CRDT_GET {
            var ckey: u8[>..] = [];
            ckey.push(0x06);
            ckey.append(key);
            sc.val_tmp.clear();
            let cf, ciok = gfork_kv::kv_get(kv, core, dev, s, ckey[..], sc.val_tmp);
            if !ciok { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); }
            else if !cf { encode_resp(ST_NOT_FOUND, req_id, kv.global_lsn, "", tx); }
            else { encode_resp(ST_OK, req_id, kv.global_lsn, sc.val_tmp[..], tx); }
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
            sc.val_tmp.clear();
            binary::write_u64le(sc.val_tmp, core.wal_archive_base_lsn);
            binary::write_u64le(sc.val_tmp, start_pos as! u64);
            if take > 0 { sc.val_tmp.append(core.wal_archive[start_pos..start_pos + take]); }
            encode_resp(ST_OK, req_id, core.bounds.tail, sc.val_tmp[..], tx);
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
            sc.val_tmp.clear();
            binary::write_u32le(sc.val_tmp, hits);
            encode_resp(ST_OK, req_id, max_lsn, sc.val_tmp[..], tx);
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
    if sc.set_ops.len > 0 {
        flush_wire_set_view(kv, core, dev, s, rx, sc.set_ops, sc.set_rids, false, tx);
    }
    if sc.get_koffs.len > 0 {
        flush_wire_get_batch(kv, core, dev, s, rx, sc.get_koffs, sc.get_klens, sc.get_rids, sc.mget_ents, sc.val_tmp, tx);
    }
    return pos, false;
}

fn dispatch_wire_pipeline<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                             rx: const u8[:], tx: u8[>..]&) -> i64, bool {
    var sc = WireScratch {};
    return dispatch_wire_pipeline_with(kv, core, dev, s, rx, tx, sc);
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

// Canonical ULEB128 64-slot GCounter wire codec (100% wire-compatible with `gfork_crdt::encode_gcounter_delta`).
fn wire_decode_gcounter(raw: const u8[:], slots: u64[64]&) -> bool {
    for i in 0..64 { slots[i] = 0; }
    var p: i64 = 0;
    let nz, n0, ok0 = binary::read_uleb128(raw, p);
    if !ok0 || (n0 > 1 && raw[p + n0 - 1] == 0) || nz > 64 { return false; }
    p += n0;
    var prev_r: i64 = -1;
    var k: u64 = 0;
    while k < nz {
        let r, nr, okr = binary::read_uleb128(raw, p);
        if !okr || (nr > 1 && raw[p + nr - 1] == 0) || r >= 64 || (r as! i64) <= prev_r { return false; }
        prev_r = r as! i64;
        p += nr;
        let v, nv, okv = binary::read_uleb128(raw, p);
        if !okv || (nv > 1 && raw[p + nv - 1] == 0) || v == 0 { return false; }
        p += nv;
        slots[r as! i64] = v;
        k += 1;
    }
    return p == raw.len;
}

fn wire_encode_gcounter(slots: const u64[64]&, out: u8[>..]&) {
    var nz: u64 = 0;
    for i in 0..64 { if slots[i] != 0 { nz += 1; } }
    binary::write_uleb128(out, nz);
    for i in 0..64 {
        if slots[i] != 0 {
            binary::write_uleb128(out, i as! u64);
            binary::write_uleb128(out, slots[i]);
        }
    }
}

// ============================================================================
// 2. Valkey-Compatible RESP2 + RESP3 Front-End (`HELLO 2/3`, TTL, SCAN,
//    Tuple-Backed Hashes & Sorted Sets, Live Pub/Sub Fanout)
// ============================================================================

// Tier-0 SWAR `swar_pack_ci_u64` O(1) RESP command & `SET` option dispatch (`CP-131` + `CP-215`:
// 1 branchless 8-byte lowercase pack + 1 `match`, 0 linear `ascii_eq_ci` chains, 0 comptime overhead!).
pure fn resp_cmd_id(cmd: const u8[:]) -> i64 {
    if cmd.len < 3 || cmd.len > 8 { return -1; }
    let n = cmd.len;
    return match swar_pack_ci_u64(cmd) {
        0x0000000000746573 => if n == 3 { 0 } else { -1 },  // "set"
        0x0000006F6C6C6568 => if n == 5 { 1 } else { -1 },  // "hello"
        0x0000746E65696C63 => if n == 6 { 2 } else { -1 },  // "client"
        0x00000000676E6970 => if n == 4 { 3 } else { -1 },  // "ping"
        0x000000006F666E69 => if n == 4 { 4 } else { -1 },  // "info"
        0x0000000068747561 => if n == 4 { 5 } else { -1 },  // "auth"
        0x0000000000746567 => if n == 3 { 6 } else { -1 },  // "get"
        0x00000000006C7474 => if n == 3 { 7 } else { -1 },  // "ttl"
        0x000000006C747470 => if n == 4 { 8 } else { -1 },  // "pttl"
        0x0000657269707865 => if n == 6 { 9 } else { -1 },  // "expire"
        0x0065726970786570 => if n == 7 { 10 } else { -1 }, // "pexpire"
        0x000000006E616373 => if n == 4 { 11 } else { -1 }, // "scan"
        0x0000000074657368 => if n == 4 { 12 } else { -1 }, // "hset"
        0x0000000074656768 => if n == 4 { 13 } else { -1 }, // "hget"
        0x000000006C656468 => if n == 4 { 14 } else { -1 }, // "hdel"
        0x006C6C6174656768 => if n == 7 { 15 } else { -1 }, // "hgetall"
        0x000000006464617A => if n == 4 { 16 } else { -1 }, // "zadd"
        0x000065726F63737A => if n == 6 { 17 } else { -1 }, // "zscore"
        0x000000006D65727A => if n == 4 { 18 } else { -1 }, // "zrem"
        0x000065676E61727A => if n == 6 { 19 } else { -1 }, // "zrange"
        0x00000000006C6564 => if n == 3 { 20 } else { -1 }, // "del"
        0x0000737473697865 => if n == 6 { 21 } else { -1 }, // "exists"
        0x000000007465676D => if n == 4 { 22 } else { -1 }, // "mget"
        0x0000000072636E69 => if n == 4 { 23 } else { -1 }, // "incr"
        0x006873696C627570 => if n == 7 { 24 } else { -1 }, // "publish"
        0x0000000074697571 => if n == 4 { 25 } else { -1 }, // "quit"
        _ => -1,
    };
}

pure fn resp_set_opt_id(opt: const u8[:]) -> i64 {
    if opt.len != 2 { return -1; }
    return match swar_pack_ci_u64(opt) {
        0x7865 => 0, // "ex"
        0x7870 => 1, // "px"
        0x786E => 2, // "nx"
        0x7878 => 3, // "xx"
        _ => -1,
    };
}

// Reusable zero-alloc per-connection RESP2/RESP3 scratch (`CP-131`).
root struct RespScratch {
    aoff:      i64[>..]                 = [],
    alen:      i64[>..]                 = [],
    val_tmp:   u8[>..]                  = [],
    key_tmp:   u8[>..]                  = [],
    key_tmp2:  u8[>..]                  = [],
    mget_ents: i64[>..]                 = [],
    set_ops:   gfork_kv::KvBatchOp[>..] = [],
    set_rids:  u32[>..]                 = [],
    matched:   i64[>..]                 = [],
    h_ents:    i64[>..]                 = [],
    body:      u8[>..]                  = [],
    fld_buf:   u8[>..]                  = [],
    parsed_sc: f64[>..]                 = [],
    z_ents:    i64[>..]                 = [],
    mem_buf:   u8[>..]                  = [],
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

fn resp_write_null(out: u8[>..]&, resp_ver: i64) {
    if resp_ver >= 3 { out.append("_\r\n"); } else { out.append("$-1\r\n"); }
}

// Simple iterative `*`/`?` glob matcher for Valkey `SCAN ... MATCH <pattern>`.
pure fn resp_glob_match(pat: const u8[:], text: const u8[:]) -> bool {
    var pi: i64 = 0;
    var ti: i64 = 0;
    var star_pi: i64 = -1;
    var star_ti: i64 = 0;
    while ti < text.len {
        if pi < pat.len && (pat[pi] == '?' || pat[pi] == text[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len && pat[pi] == '*' {
            star_pi = pi;
            star_ti = ti;
            pi += 1;
        } else if star_pi >= 0 {
            pi = star_pi + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pat.len && pat[pi] == '*' { pi += 1; }
    return pi == pat.len;
}

// Minimal finite ASCII decimal float parser for `ZADD` scores (normalizes `-0.0` -> `+0.0`, rejects Inf/NaN!).
pure fn resp_parse_f64(s: const u8[:]) -> f64, bool {
    if s.len == 0 || s.len > 64 { return 0.0, false; }
    var i: i64 = 0;
    var neg = false;
    if s[0] == '-' { neg = true; i = 1; }
    else if s[0] == '+' { i = 1; }
    if i >= s.len { return 0.0, false; }
    var ipart: f64 = 0.0;
    var digits: i64 = 0;
    while i < s.len && s[i] >= '0' && s[i] <= '9' {
        ipart = ipart * 10.0 + (s[i] - '0');
        digits += 1;
        i += 1;
    }
    var fpart: f64 = 0.0;
    var scale: f64 = 0.1;
    if i < s.len && s[i] == '.' {
        i += 1;
        while i < s.len && s[i] >= '0' && s[i] <= '9' {
            fpart += (s[i] - '0') * scale;
            scale *= 0.1;
            digits += 1;
            i += 1;
        }
    }
    if digits == 0 || i != s.len { return 0.0, false; }
    let v = ipart + fpart;
    if !(v == v) || v > 1.0e300 { return 0.0, false; }
    if v == 0.0 { return 0.0, true; }
    return if neg { -v } else { v }, true;
}

// Live Pub/Sub subscription registry (slot-indexed for `gfork_node` `io_ring` fanout, bounded & auto-compacting!).
struct PubSubSub {
    slot:   i64  = -1,
    gen:    i64  = 0,
    ch_off: i64  = 0,
    ch_len: i64  = 0,
    alive:  bool = true,
}

root struct PubSubHub {
    subs:  PubSubSub[>..] = [],
    arena: u8[>..]        = [],
}

fn pubsub_compact(h: PubSubHub&) {
    var alive_n: i64 = 0;
    for sb in h.subs { if sb.alive { alive_n += 1; } }
    if h.subs.len < 64 || alive_n * 2 > h.subs.len { return; }
    var ns: PubSubSub[>..] = [];
    var na: u8[>..] = [];
    for sb in h.subs {
        if !sb.alive { continue; }
        let off = na.len;
        na.append(h.arena[sb.ch_off..sb.ch_off + sb.ch_len]);
        ns.push(PubSubSub { slot: sb.slot, gen: sb.gen, ch_off: off, ch_len: sb.ch_len, alive: true });
    }
    h.subs.clear(); for x in ns { h.subs.push(x); }
    h.arena.clear(); h.arena.append(na[..]);
}

fn pubsub_subscribe(h: PubSubHub&, slot: i64, gen: i64, ch: const u8[:]) -> i64 {
    var cnt: i64 = 0;
    var already = false;
    for i in 0..h.subs.len {
        let sb = h.subs[i];
        if sb.alive && sb.slot == slot && sb.gen == gen {
            cnt += 1;
            if h.arena[sb.ch_off..sb.ch_off + sb.ch_len] == ch { already = true; }
        }
    }
    if !already && cnt < PUBSUB_MAX_PER_SLOT {
        let off = h.arena.len;
        h.arena.append(ch);
        h.subs.push(PubSubSub { slot: slot, gen: gen, ch_off: off, ch_len: ch.len, alive: true });
        cnt += 1;
    }
    return cnt;
}

fn pubsub_unsubscribe(h: PubSubHub&, slot: i64, gen: i64, ch: const u8[:]) -> i64 {
    var rem: i64 = 0;
    for i in 0..h.subs.len {
        if h.subs[i].alive && h.subs[i].slot == slot && h.subs[i].gen == gen {
            let sc = h.arena[h.subs[i].ch_off..h.subs[i].ch_off + h.subs[i].ch_len];
            if ch.len == 0 || sc == ch {
                h.subs[i].alive = false;
            } else {
                rem += 1;
            }
        }
    }
    pubsub_compact(h);
    return rem;
}

fn pubsub_remove_slot(h: PubSubHub&, slot: i64, gen: i64) {
    let _ = pubsub_unsubscribe(h, slot, gen, "");
}

fn pubsub_collect_targets(h: const PubSubHub&, ch: const u8[:],
                          out_slots: i64[>..]&, out_gens: i64[>..]&) -> i64 {
    out_slots.clear();
    out_gens.clear();
    for sb in h.subs {
        if sb.alive && h.arena[sb.ch_off..sb.ch_off + sb.ch_len] == ch {
            out_slots.push(sb.slot);
            out_gens.push(sb.gen);
        }
    }
    return out_slots.len;
}

fn resp_format_pubsub_msg(ch: const u8[:], msg: const u8[:], out: u8[>..]&) {
    out.clear();
    out.append("*3\r\n$7\r\nmessage\r\n");
    resp_write_bulk(out, ch);
    resp_write_bulk(out, msg);
}

// Tuple key builders for Valkey Hash (`0x01`) & Sorted Set (`0x02` fwd, `0x03` rev) subspaces.
fn resp_hash_prefix(key: const u8[:], out: u8[>..]&) {
    out.clear();
    out.push(0x01);
    gfork_kv::tuple_append_bytes(out, key);
}

fn resp_hash_key(key: const u8[:], field: const u8[:], out: u8[>..]&) {
    resp_hash_prefix(key, out);
    gfork_kv::tuple_append_bytes(out, field);
}

fn resp_zset_fwd_prefix(key: const u8[:], out: u8[>..]&) {
    out.clear();
    out.push(0x02);
    gfork_kv::tuple_append_bytes(out, key);
}

fn resp_zset_fwd_key(key: const u8[:], score: f64, member: const u8[:], out: u8[>..]&) {
    resp_zset_fwd_prefix(key, out);
    gfork_kv::tuple_append_f64(out, score);
    gfork_kv::tuple_append_bytes(out, member);
}

fn resp_zset_rev_key(key: const u8[:], member: const u8[:], out: u8[>..]&) {
    out.clear();
    out.push(0x03);
    gfork_kv::tuple_append_bytes(out, key);
    gfork_kv::tuple_append_bytes(out, member);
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

// Full Valkey-compatible RESP2/RESP3 pipeline dispatcher with reusable `RespScratch` (`0` alloc/recv!)
// and Tier-0 SWAR `swar_pack_ci_u64` command & option dispatch (`CP-131` + `CP-215`).
fn dispatch_resp_pipeline_ver_with<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                                      rx: const u8[:], resp_ver: i64&, now_ms: i64,
                                      tx: u8[>..]&, sc: RespScratch&, stop_on_pubsub: bool = false) -> i64, bool {
    var pos: i64 = 0;
    sc.aoff.clear(); sc.alen.clear(); sc.val_tmp.clear(); sc.key_tmp.clear(); sc.key_tmp2.clear();
    sc.mget_ents.clear(); sc.set_ops.clear(); sc.set_rids.clear();
    while pos < rx.len {
        var next_pos = pos;
        let pst = parse_resp_frame(rx, next_pos, sc.aoff, sc.alen);
        if pst == RESP_INCOMPLETE { break; }
        if pst == RESP_INVALID {
            flush_wire_set_view(kv, core, dev, s, rx, sc.set_ops, sc.set_rids, true, tx);
            tx.append("-ERR protocol\r\n");
            return pos, true;
        }
        let cmd = rx[sc.aoff[0]..sc.aoff[0] + sc.alen[0]];
        let cid = resp_cmd_id(cmd);
        let is_sub = cid < 0 && cmd.len == 9 && eq_ignore_ascii_case(cmd, "SUBSCRIBE");
        let is_unsub = cid < 0 && cmd.len == 11 && eq_ignore_ascii_case(cmd, "UNSUBSCRIBE");
        // When invoked by `gfork_node` (`stop_on_pubsub == true`), yield cleanly BEFORE any Pub/Sub
        // frame so pipelined `SET ...` + `SUBSCRIBE`/`PUBLISH` routes to live `PubSubHub`!
        if stop_on_pubsub && (is_sub || is_unsub || cid == 24) {
            if sc.set_ops.len > 0 { flush_wire_set_view(kv, core, dev, s, rx, sc.set_ops, sc.set_rids, true, tx); }
            return pos, false;
        }
        pos = next_pos;
        // Plain 3-arg `SET k v` stays on the zero-copy P64 batch coalescing fast path!
        if cid == 0 && sc.aoff.len == 3 {
            let k = rx[sc.aoff[1]..sc.aoff[1] + sc.alen[1]];
            if wire_is_reserved_key(k) {
                if sc.set_ops.len > 0 { flush_wire_set_view(kv, core, dev, s, rx, sc.set_ops, sc.set_rids, true, tx); }
                tx.append("-ERR reserved key prefix\r\n");
                continue;
            }
            if sc.set_ops.len >= gfork_core::WORKER_RING_CAP {
                flush_wire_set_view(kv, core, dev, s, rx, sc.set_ops, sc.set_rids, true, tx);
            }
            sc.set_ops.push(gfork_kv::KvBatchOp {
                is_del: false, key_off: sc.aoff[1], key_len: sc.alen[1], val_off: sc.aoff[2], val_len: sc.alen[2],
            });
            continue;
        }
        if sc.set_ops.len > 0 {
            flush_wire_set_view(kv, core, dev, s, rx, sc.set_ops, sc.set_rids, true, tx);
        }
        if is_sub && sc.aoff.len >= 2 {
            let ch = rx[sc.aoff[1]..sc.aoff[1] + sc.alen[1]];
            tx.append("*3\r\n$9\r\nsubscribe\r\n");
            resp_write_bulk(tx, ch);
            tx.append(":1\r\n");
            continue;
        }
        if is_unsub {
            let ch = if sc.aoff.len >= 2 { rx[sc.aoff[1]..sc.aoff[1] + sc.alen[1]] } else { rx[0..0] };
            tx.append("*3\r\n$11\r\nunsubscribe\r\n");
            resp_write_bulk(tx, ch);
            tx.append(":0\r\n");
            continue;
        }
        match cid {
            0 => { // SET (>3 args)
                if sc.aoff.len <= 3 { tx.append("-ERR unknown command\r\n"); continue; }
                let k = rx[sc.aoff[1]..sc.aoff[1] + sc.alen[1]];
                if wire_is_reserved_key(k) { tx.append("-ERR reserved key prefix\r\n"); continue; }
                let v = rx[sc.aoff[2]..sc.aoff[2] + sc.alen[2]];
                var ttl_ms: i64 = -1;
                var only_nx = false;
                var only_xx = false;
                var bad_opt = false;
                var ai: i64 = 3;
                while ai < sc.aoff.len {
                    let opt = rx[sc.aoff[ai]..sc.aoff[ai] + sc.alen[ai]];
                    match resp_set_opt_id(opt) {
                        0 => { // EX
                            if ai + 1 >= sc.aoff.len { bad_opt = true; break; }
                            let sec, ok_i = parse_int(rx[sc.aoff[ai + 1]..sc.aoff[ai + 1] + sc.alen[ai + 1]]);
                            if !ok_i || sec <= 0 || sec > MAX_TTL_SEC { bad_opt = true; break; }
                            ttl_ms = sec * 1000;
                            ai += 2;
                        },
                        1 => { // PX
                            if ai + 1 >= sc.aoff.len { bad_opt = true; break; }
                            let ms, ok_i = parse_int(rx[sc.aoff[ai + 1]..sc.aoff[ai + 1] + sc.alen[ai + 1]]);
                            if !ok_i || ms <= 0 || ms > MAX_TTL_MS { bad_opt = true; break; }
                            ttl_ms = ms;
                            ai += 2;
                        },
                        2 => { only_nx = true; ai += 1; }, // NX
                        3 => { only_xx = true; ai += 1; }, // XX
                        _ => { bad_opt = true; break; },
                    };
                }
                if bad_opt || (only_nx && only_xx) {
                    tx.append("-ERR syntax error\r\n");
                    continue;
                }
                let safe_now_ms = if now_ms < 0 { 0 } else if now_ms > I64_MAX / time::NS_PER_MS { I64_MAX / time::NS_PER_MS } else { now_ms };
                let now_ns = safe_now_ms * time::NS_PER_MS;
                let _ = gfork_kv::kv_expire_due(kv, now_ns);
                let exists = gfork_kv::kv_exists(kv, k);
                if (only_nx && exists) || (only_xx && !exists) {
                    resp_write_null(tx, resp_ver);
                    continue;
                }
                var ok_w = false;
                if ttl_ms > 0 {
                    let delta_ns = ttl_ms * time::NS_PER_MS;
                    if now_ns > I64_MAX - delta_ns {
                        tx.append("-ERR invalid expire time\r\n");
                        continue;
                    }
                    let _, ok_t = gfork_kv::kv_put_ttl(kv, core, dev, s, k, v, now_ns + delta_ns);
                    ok_w = ok_t;
                } else {
                    let _, ok_p = gfork_kv::kv_put(kv, core, dev, s, k, v);
                    ok_w = ok_p;
                }
                tx.append(if ok_w { "+OK\r\n" } else { "-ERR write\r\n" });
            },
            1 => { // HELLO
                var target_v: i64 = resp_ver;
                if sc.aoff.len >= 2 {
                    let pv, ok_v = parse_int(rx[sc.aoff[1]..sc.aoff[1] + sc.alen[1]]);
                    if !ok_v || (pv != 2 && pv != 3) {
                        tx.append("-NOPROTO unsupported protocol version\r\n");
                        continue;
                    }
                    target_v = pv;
                }
                resp_ver = target_v;
                if resp_ver >= 3 { tx.append("%7\r\n"); } else { tx.append("*14\r\n"); }
                resp_write_bulk(tx, "server"); resp_write_bulk(tx, "gfork");
                resp_write_bulk(tx, "version"); resp_write_bulk(tx, "1.0.0");
                resp_write_bulk(tx, "proto"); format(tx, ":", resp_ver, "\r\n");
                resp_write_bulk(tx, "id"); tx.append(":1\r\n");
                resp_write_bulk(tx, "mode"); resp_write_bulk(tx, "standalone");
                resp_write_bulk(tx, "role"); resp_write_bulk(tx, "master");
                resp_write_bulk(tx, "modules"); tx.append("*0\r\n");
            },
            2 => { // CLIENT
                if sc.aoff.len >= 2 && eq_ignore_ascii_case(rx[sc.aoff[1]..sc.aoff[1] + sc.alen[1]], "ID") {
                    tx.append(":1\r\n");
                } else {
                    tx.append("+OK\r\n");
                }
            },
            3 => { // PING
                if sc.aoff.len >= 2 { resp_write_bulk(tx, rx[sc.aoff[1]..sc.aoff[1] + sc.alen[1]]); }
                else { tx.append("+PONG\r\n"); }
            },
            4 => { // INFO
                sc.val_tmp.clear();
                format(sc.val_tmp, "lsn:", kv.global_lsn, "\r\nkeys:", kv.ents.len,
                       "\r\nshards:", kv.cfg.n_shards, "\r\narena_bytes:", kv.arena.len,
                       "\r\nevictions:", kv.evictions, "\r\n");
                resp_write_bulk(tx, sc.val_tmp[..]);
            },
            5 => { // AUTH
                if sc.aoff.len < 2 { tx.append("-ERR wrong number of arguments\r\n"); }
                else { tx.append("+OK\r\n"); }
            },
            6 => { // GET
                if sc.aoff.len < 2 { tx.append("-ERR unknown command\r\n"); continue; }
                let k = rx[sc.aoff[1]..sc.aoff[1] + sc.alen[1]];
                if wire_is_reserved_key(k) { tx.append("-ERR reserved key prefix\r\n"); continue; }
                let _ = gfork_kv::kv_expire_due(kv, now_ms * time::NS_PER_MS);
                let view, vhit = gfork_kv::kv_get_view(kv, k);
                if vhit {
                    resp_write_bulk(tx, view);
                } else {
                    sc.val_tmp.clear();
                    let found, ok = gfork_kv::kv_get(kv, core, dev, s, k, sc.val_tmp);
                    if !ok { tx.append("-ERR io\r\n"); }
                    else if !found { resp_write_null(tx, resp_ver); }
                    else { resp_write_bulk(tx, sc.val_tmp[..]); }
                }
            },
            7 | 8 => { // TTL / PTTL
                if sc.aoff.len < 2 { tx.append("-ERR unknown command\r\n"); continue; }
                let k = rx[sc.aoff[1]..sc.aoff[1] + sc.alen[1]];
                if wire_is_reserved_key(k) { tx.append("-ERR reserved key prefix\r\n"); continue; }
                let _ = gfork_kv::kv_expire_due(kv, now_ms * time::NS_PER_MS);
                let rem = gfork_kv::kv_ttl_remaining_ms(kv, k);
                if rem < 0 {
                    format(tx, ":", rem, "\r\n");
                } else if cid == 7 {
                    format(tx, ":", (rem + 999) / 1000, "\r\n");
                } else {
                    format(tx, ":", rem, "\r\n");
                }
            },
            9 | 10 => { // EXPIRE / PEXPIRE
                if sc.aoff.len < 3 { tx.append("-ERR unknown command\r\n"); continue; }
                let k = rx[sc.aoff[1]..sc.aoff[1] + sc.alen[1]];
                if wire_is_reserved_key(k) { tx.append("-ERR reserved key prefix\r\n"); continue; }
                let tv, ok_i = parse_int(rx[sc.aoff[2]..sc.aoff[2] + sc.alen[2]]);
                if !ok_i {
                    tx.append("-ERR value is not an integer\r\n");
                    continue;
                }
                sc.val_tmp.clear();
                let found, gok = gfork_kv::kv_get(kv, core, dev, s, k, sc.val_tmp);
                if !gok { tx.append("-ERR io\r\n"); }
                else if !found { tx.append(":0\r\n"); }
                else if tv <= 0 {
                    let _, dok = gfork_kv::kv_del(kv, core, dev, s, k);
                    tx.append(if dok { ":1\r\n" } else { "-ERR io\r\n" });
                } else {
                    let is_ex = cid == 9;
                    if (is_ex && tv > MAX_TTL_SEC) || (!is_ex && tv > MAX_TTL_MS) {
                        tx.append("-ERR invalid expire time\r\n");
                        continue;
                    }
                    let delta_ns = (if is_ex { tv * 1000 } else { tv }) * time::NS_PER_MS;
                    let safe_now_ms = if now_ms < 0 { 0 } else if now_ms > I64_MAX / time::NS_PER_MS { I64_MAX / time::NS_PER_MS } else { now_ms };
                    let now_ns = safe_now_ms * time::NS_PER_MS;
                    if now_ns > I64_MAX - delta_ns {
                        tx.append("-ERR invalid expire time\r\n");
                        continue;
                    }
                    let _, pok = gfork_kv::kv_put_ttl(kv, core, dev, s, k, sc.val_tmp[..], now_ns + delta_ns);
                    tx.append(if pok { ":1\r\n" } else { "-ERR io\r\n" });
                }
            },
            11 => { // SCAN
                if sc.aoff.len < 2 { tx.append("-ERR unknown command\r\n"); continue; }
                let cur_i, ok_cur = parse_int(rx[sc.aoff[1]..sc.aoff[1] + sc.alen[1]]);
                if !ok_cur || cur_i < 0 {
                    tx.append("-ERR invalid cursor\r\n");
                    continue;
                }
                var match_pat = rx[0..0];
                var count: i64 = 10;
                var ai: i64 = 2;
                while ai + 1 < sc.aoff.len {
                    let opt = rx[sc.aoff[ai]..sc.aoff[ai] + sc.alen[ai]];
                    if eq_ignore_ascii_case(opt, "MATCH") {
                        match_pat = rx[sc.aoff[ai + 1]..sc.aoff[ai + 1] + sc.alen[ai + 1]];
                    } else if eq_ignore_ascii_case(opt, "COUNT") {
                        let c, ok_c = parse_int(rx[sc.aoff[ai + 1]..sc.aoff[ai + 1] + sc.alen[ai + 1]]);
                        if ok_c && c > 0 { count = min(1024, c); }
                    }
                    ai += 2;
                }
                let _ = gfork_kv::kv_expire_due(kv, now_ms * time::NS_PER_MS);
                sc.matched.clear();
                var ei = cur_i;
                while ei < kv.ents.len && sc.matched.len < count {
                    let e = kv.ents[ei];
                    if !e.tomb && !gfork_kv::kv_is_expired(kv, e) && e.prep_tx == 0 {
                        let ek = gfork_kv::entry_key(kv, ei);
                        if !wire_is_reserved_key(ek) &&
                           (match_pat.len == 0 || resp_glob_match(match_pat, ek)) {
                            sc.matched.push(ei);
                        }
                    }
                    ei += 1;
                }
                let next_cur = if ei < kv.ents.len { str(ei) } else { str("0") };
                tx.append("*2\r\n");
                resp_write_bulk(tx, next_cur[..]);
                format(tx, "*", sc.matched.len, "\r\n");
                for mi in sc.matched { resp_write_bulk(tx, gfork_kv::entry_key(kv, mi)); }
            },
            12 => { // HSET
                if sc.aoff.len < 4 || ((sc.aoff.len - 2) % 2 != 0) { tx.append("-ERR unknown command\r\n"); continue; }
                let hk = rx[sc.aoff[1]..sc.aoff[1] + sc.alen[1]];
                var added: i64 = 0;
                var io_err = false;
                var ai: i64 = 2;
                while ai + 1 < sc.aoff.len {
                    let fld = rx[sc.aoff[ai]..sc.aoff[ai] + sc.alen[ai]];
                    let fval = rx[sc.aoff[ai + 1]..sc.aoff[ai + 1] + sc.alen[ai + 1]];
                    resp_hash_key(hk, fld, sc.key_tmp);
                    let existed = gfork_kv::kv_exists(kv, sc.key_tmp[..]);
                    let _, pok = gfork_kv::kv_put(kv, core, dev, s, sc.key_tmp[..], fval);
                    if !pok { io_err = true; break; }
                    if !existed { added += 1; }
                    ai += 2;
                }
                if io_err { tx.append("-ERR io\r\n"); } else { format(tx, ":", added, "\r\n"); }
            },
            13 => { // HGET
                if sc.aoff.len < 3 { tx.append("-ERR unknown command\r\n"); continue; }
                let hk = rx[sc.aoff[1]..sc.aoff[1] + sc.alen[1]];
                let fld = rx[sc.aoff[2]..sc.aoff[2] + sc.alen[2]];
                resp_hash_key(hk, fld, sc.key_tmp);
                sc.val_tmp.clear();
                let found, gok = gfork_kv::kv_get(kv, core, dev, s, sc.key_tmp[..], sc.val_tmp);
                if !gok { tx.append("-ERR io\r\n"); }
                else if !found { resp_write_null(tx, resp_ver); }
                else { resp_write_bulk(tx, sc.val_tmp[..]); }
            },
            14 => { // HDEL
                if sc.aoff.len < 3 { tx.append("-ERR unknown command\r\n"); continue; }
                let hk = rx[sc.aoff[1]..sc.aoff[1] + sc.alen[1]];
                var removed: i64 = 0;
                var io_err = false;
                for ai in 2..sc.aoff.len {
                    let fld = rx[sc.aoff[ai]..sc.aoff[ai] + sc.alen[ai]];
                    resp_hash_key(hk, fld, sc.key_tmp);
                    if gfork_kv::kv_exists(kv, sc.key_tmp[..]) {
                        let _, dok = gfork_kv::kv_del(kv, core, dev, s, sc.key_tmp[..]);
                        if !dok { io_err = true; break; }
                        removed += 1;
                    }
                }
                if io_err { tx.append("-ERR io\r\n"); } else { format(tx, ":", removed, "\r\n"); }
            },
            15 => { // HGETALL
                if sc.aoff.len < 2 { tx.append("-ERR unknown command\r\n"); continue; }
                if !kv.cfg.ordered { tx.append("-ERR requires --ordered\r\n"); continue; }
                let hk = rx[sc.aoff[1]..sc.aoff[1] + sc.alen[1]];
                resp_hash_prefix(hk, sc.key_tmp);
                let pfx_len = sc.key_tmp.len;
                gfork_kv::tuple_subspace_end(sc.key_tmp[..], sc.key_tmp2);
                sc.h_ents.clear();
                gfork_kv::kv_scan_range(kv, sc.key_tmp[..], sc.key_tmp2[..], 4096, sc.h_ents);
                sc.body.clear();
                var pairs: i64 = 0;
                var io_err = false;
                for ei in sc.h_ents {
                    let ek = gfork_kv::entry_key(kv, ei);
                    var fp = pfx_len;
                    if !gfork_kv::tuple_decode_bytes(ek, fp, sc.fld_buf) { continue; }
                    sc.val_tmp.clear();
                    let found, gok = gfork_kv::kv_get(kv, core, dev, s, ek, sc.val_tmp);
                    if !gok { io_err = true; break; }
                    if !found { continue; }
                    resp_write_bulk(sc.body, sc.fld_buf[..]);
                    resp_write_bulk(sc.body, sc.val_tmp[..]);
                    pairs += 1;
                }
                if io_err {
                    tx.append("-ERR io\r\n");
                } else {
                    if resp_ver >= 3 { format(tx, "%", pairs, "\r\n"); }
                    else { format(tx, "*", pairs * 2, "\r\n"); }
                    tx.append(sc.body[..]);
                }
            },
            16 => { // ZADD
                if sc.aoff.len < 4 || ((sc.aoff.len - 2) % 2 != 0) { tx.append("-ERR unknown command\r\n"); continue; }
                let zk = rx[sc.aoff[1]..sc.aoff[1] + sc.alen[1]];
                sc.parsed_sc.clear();
                var bad_sc = false;
                var ai: i64 = 2;
                while ai + 1 < sc.aoff.len {
                    let sc_v, ok_sc = resp_parse_f64(rx[sc.aoff[ai]..sc.aoff[ai] + sc.alen[ai]]);
                    if !ok_sc { bad_sc = true; break; }
                    sc.parsed_sc.push(sc_v);
                    ai += 2;
                }
                if bad_sc {
                    tx.append("-ERR value is not a valid float\r\n");
                    continue;
                }
                var added: i64 = 0;
                var io_err = false;
                for pi in 0..sc.parsed_sc.len {
                    let sc_v = sc.parsed_sc[pi];
                    let mi = 2 + pi * 2 + 1;
                    let mem = rx[sc.aoff[mi]..sc.aoff[mi] + sc.alen[mi]];
                    resp_zset_rev_key(zk, mem, sc.key_tmp);
                    sc.val_tmp.clear();
                    let prev_f, pgok = gfork_kv::kv_get(kv, core, dev, s, sc.key_tmp[..], sc.val_tmp);
                    if !pgok { io_err = true; break; }
                    var batch = gfork_kv::KvBatch {};
                    if prev_f && sc.val_tmp.len == 8 {
                        let old_sc = binary::f64_of_bits(binary::u64le(sc.val_tmp[..], 0));
                        resp_zset_fwd_key(zk, old_sc, mem, sc.key_tmp2);
                        gfork_kv::batch_del(batch, sc.key_tmp2[..]);
                    } else {
                        added += 1;
                    }
                    resp_zset_fwd_key(zk, sc_v, mem, sc.key_tmp2);
                    var sb: u8[8] = [0; 8];
                    binary::put_u64le(sb[..], 0, binary::bits_of_f64(sc_v));
                    gfork_kv::batch_put(batch, sc.key_tmp2[..], "");
                    gfork_kv::batch_put(batch, sc.key_tmp[..], sb[..]);
                    let _, bok = gfork_kv::kv_batch_commit(kv, core, dev, s, batch);
                    if !bok { io_err = true; break; }
                }
                if io_err { tx.append("-ERR io\r\n"); }
                else { format(tx, ":", added, "\r\n"); }
            },
            17 => { // ZSCORE
                if sc.aoff.len < 3 { tx.append("-ERR unknown command\r\n"); continue; }
                let zk = rx[sc.aoff[1]..sc.aoff[1] + sc.alen[1]];
                let mem = rx[sc.aoff[2]..sc.aoff[2] + sc.alen[2]];
                resp_zset_rev_key(zk, mem, sc.key_tmp);
                sc.val_tmp.clear();
                let found, gok = gfork_kv::kv_get(kv, core, dev, s, sc.key_tmp[..], sc.val_tmp);
                if !gok { tx.append("-ERR io\r\n"); }
                else if !found || sc.val_tmp.len != 8 { resp_write_null(tx, resp_ver); }
                else {
                    let sc_v = binary::f64_of_bits(binary::u64le(sc.val_tmp[..], 0));
                    let ss = str(sc_v);
                    resp_write_bulk(tx, ss[..]);
                }
            },
            18 => { // ZREM
                if sc.aoff.len < 3 { tx.append("-ERR unknown command\r\n"); continue; }
                let zk = rx[sc.aoff[1]..sc.aoff[1] + sc.alen[1]];
                var removed: i64 = 0;
                var io_err = false;
                for ai in 2..sc.aoff.len {
                    let mem = rx[sc.aoff[ai]..sc.aoff[ai] + sc.alen[ai]];
                    resp_zset_rev_key(zk, mem, sc.key_tmp);
                    sc.val_tmp.clear();
                    let found, gok = gfork_kv::kv_get(kv, core, dev, s, sc.key_tmp[..], sc.val_tmp);
                    if !gok { io_err = true; break; }
                    if found && sc.val_tmp.len == 8 {
                        let old_sc = binary::f64_of_bits(binary::u64le(sc.val_tmp[..], 0));
                        resp_zset_fwd_key(zk, old_sc, mem, sc.key_tmp2);
                        var batch = gfork_kv::KvBatch {};
                        gfork_kv::batch_del(batch, sc.key_tmp2[..]);
                        gfork_kv::batch_del(batch, sc.key_tmp[..]);
                        let _, bok = gfork_kv::kv_batch_commit(kv, core, dev, s, batch);
                        if !bok { io_err = true; break; }
                        removed += 1;
                    }
                }
                if io_err { tx.append("-ERR io\r\n"); } else { format(tx, ":", removed, "\r\n"); }
            },
            19 => { // ZRANGE
                if sc.aoff.len < 4 { tx.append("-ERR unknown command\r\n"); continue; }
                if !kv.cfg.ordered { tx.append("-ERR requires --ordered\r\n"); continue; }
                let zk = rx[sc.aoff[1]..sc.aoff[1] + sc.alen[1]];
                let start_i, ok_s = parse_int(rx[sc.aoff[2]..sc.aoff[2] + sc.alen[2]]);
                let stop_i, ok_e = parse_int(rx[sc.aoff[3]..sc.aoff[3] + sc.alen[3]]);
                if !ok_s || !ok_e {
                    tx.append("-ERR value is not an integer\r\n");
                    continue;
                }
                var with_scores = false;
                if sc.aoff.len >= 5 && eq_ignore_ascii_case(rx[sc.aoff[4]..sc.aoff[4] + sc.alen[4]], "WITHSCORES") {
                    with_scores = true;
                }
                resp_zset_fwd_prefix(zk, sc.key_tmp);
                let pfx_len = sc.key_tmp.len;
                gfork_kv::tuple_subspace_end(sc.key_tmp[..], sc.key_tmp2);
                sc.z_ents.clear();
                gfork_kv::kv_scan_range(kv, sc.key_tmp[..], sc.key_tmp2[..], 4096, sc.z_ents);
                let total = sc.z_ents.len;
                var s0 = if start_i < 0 { total + start_i } else { start_i };
                var e0 = if stop_i < 0 { total + stop_i } else { stop_i };
                if s0 < 0 { s0 = 0; }
                if e0 >= total { e0 = total - 1; }
                if total == 0 || s0 > e0 || s0 >= total {
                    tx.append("*0\r\n");
                } else {
                    let cnt = e0 - s0 + 1;
                    format(tx, "*", if with_scores { cnt * 2 } else { cnt }, "\r\n");
                    for idx in s0..e0 + 1 {
                        let ek = gfork_kv::entry_key(kv, sc.z_ents[idx]);
                        var dp = pfx_len;
                        let sc_v, ok1 = gfork_kv::tuple_decode_f64(ek, dp);
                        let ok2 = ok1 && gfork_kv::tuple_decode_bytes(ek, dp, sc.mem_buf);
                        if !ok2 {
                            resp_write_bulk(tx, "");
                            if with_scores { resp_write_bulk(tx, "0"); }
                        } else {
                            resp_write_bulk(tx, sc.mem_buf[..]);
                            if with_scores {
                                let ss = str(sc_v);
                                resp_write_bulk(tx, ss[..]);
                            }
                        }
                    }
                }
            },
            20 => { // DEL
                if sc.aoff.len < 2 { tx.append("-ERR unknown command\r\n"); continue; }
                var removed: i64 = 0;
                var io_err = false;
                var res_err = false;
                for i in 1..sc.aoff.len {
                    let k = rx[sc.aoff[i]..sc.aoff[i] + sc.alen[i]];
                    if wire_is_reserved_key(k) { res_err = true; break; }
                    if gfork_kv::kv_exists(kv, k) {
                        let _, ok = gfork_kv::kv_del(kv, core, dev, s, k);
                        if !ok { io_err = true; break; }
                        removed += 1;
                    }
                }
                if res_err { tx.append("-ERR reserved key prefix\r\n"); }
                else if io_err { tx.append("-ERR io\r\n"); } else { format(tx, ":", removed, "\r\n"); }
            },
            21 => { // EXISTS
                if sc.aoff.len < 2 { tx.append("-ERR unknown command\r\n"); continue; }
                let _ = gfork_kv::kv_expire_due(kv, now_ms * time::NS_PER_MS);
                var cnt: i64 = 0;
                for i in 1..sc.aoff.len {
                    let k = rx[sc.aoff[i]..sc.aoff[i] + sc.alen[i]];
                    if !wire_is_reserved_key(k) && gfork_kv::kv_exists(kv, k) { cnt += 1; }
                }
                format(tx, ":", cnt, "\r\n");
            },
            22 => { // MGET
                if sc.aoff.len < 2 { tx.append("-ERR unknown command\r\n"); continue; }
                let _ = gfork_kv::kv_expire_due(kv, now_ms * time::NS_PER_MS);
                let n = sc.aoff.len - 1;
                gfork_kv::kv_mget_indices(kv, rx, sc.aoff[1..], sc.alen[1..], sc.mget_ents);
                sc.body.clear();
                var io_err = false;
                for i in 0..n {
                    let k = rx[sc.aoff[1 + i]..sc.aoff[1 + i] + sc.alen[1 + i]];
                    let ei = if wire_is_reserved_key(k) { -1 } else { sc.mget_ents[i] };
                    if ei < 0 {
                        resp_write_null(sc.body, resp_ver);
                    } else if !kv.ents[ei].is_cold {
                        resp_write_bulk(sc.body, gfork_kv::entry_val(kv, ei));
                    } else {
                        sc.val_tmp.clear();
                        let found, ok = gfork_kv::kv_get(kv, core, dev, s, k, sc.val_tmp);
                        if !ok { io_err = true; break; }
                        if found { resp_write_bulk(sc.body, sc.val_tmp[..]); } else { resp_write_null(sc.body, resp_ver); }
                    }
                }
                if io_err {
                    tx.append("-ERR io\r\n");
                } else {
                    format(tx, "*", n, "\r\n");
                    tx.append(sc.body[..]);
                }
            },
            23 => { // INCR
                if sc.aoff.len < 2 { tx.append("-ERR unknown command\r\n"); continue; }
                let k = rx[sc.aoff[1]..sc.aoff[1] + sc.alen[1]];
                if wire_is_reserved_key(k) { tx.append("-ERR reserved key prefix\r\n"); continue; }
                sc.val_tmp.clear();
                let found, io_ok = gfork_kv::kv_get(kv, core, dev, s, k, sc.val_tmp);
                if !io_ok {
                    tx.append("-ERR io\r\n");
                    continue;
                }
                var cur: i64 = 0;
                if found {
                    let pv, pok = parse_int(sc.val_tmp[..]);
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
            },
            24 => { // PUBLISH
                if sc.aoff.len < 3 { tx.append("-ERR unknown command\r\n"); continue; }
                tx.append(":0\r\n");
            },
            25 => { // QUIT
                tx.append("+OK\r\n");
                return pos, true;
            },
            _ => {
                tx.append("-ERR unknown command\r\n");
            },
        };
    }
    if sc.set_ops.len > 0 {
        flush_wire_set_view(kv, core, dev, s, rx, sc.set_ops, sc.set_rids, true, tx);
    }
    return pos, false;
}

fn dispatch_resp_pipeline_ver<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                                 rx: const u8[:], resp_ver: i64&, now_ms: i64,
                                 tx: u8[>..]&, stop_on_pubsub: bool = false) -> i64, bool {
    var sc = RespScratch {};
    return dispatch_resp_pipeline_ver_with(kv, core, dev, s, rx, resp_ver, now_ms, tx, sc, stop_on_pubsub);
}

// Backward-compatible RESP3 wrapper (`resp_ver = 3`, monotonic clock `now_ms = clock_ns() / 1_000_000`).
fn dispatch_resp3_pipeline<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                              rx: const u8[:], tx: u8[>..]&) -> i64, bool {
    var rv: i64 = 3;
    return dispatch_resp_pipeline_ver(kv, core, dev, s, rx, rv, clock_ns() / time::NS_PER_MS, tx);
}

// Shared auto-detecting dispatcher (`0x474B` binary vs `*` RESP3) with reusable per-connection scratch.
fn dispatch_auto_pipeline_with<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                                  rx: const u8[:], tx: u8[>..]&, wsc: WireScratch&, rsc: RespScratch&) -> i64, bool {
    if rx.len == 0 { return 0, false; }
    if rx.len == 1 && rx[0] == 0x4B { return 0, false; }
    if rx.len >= 2 && rx[0] == 0x4B && rx[1] == 0x47 {
        return dispatch_wire_pipeline_with(kv, core, dev, s, rx, tx, wsc);
    }
    if rx[0] == '*' {
        var rv: i64 = 3;
        return dispatch_resp_pipeline_ver_with(kv, core, dev, s, rx, rv, clock_ns() / time::NS_PER_MS, tx, rsc);
    }
    return 0, true;
}

fn dispatch_auto_pipeline<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                             rx: const u8[:], tx: u8[>..]&) -> i64, bool {
    var wsc = WireScratch {};
    var rsc = RespScratch {};
    return dispatch_auto_pipeline_with(kv, core, dev, s, rx, tx, wsc, rsc);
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
    var rem: u8[>..] = [];
    var wsc = WireScratch {};
    var rsc = RespScratch {};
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
        let consumed, quit = dispatch_auto_pipeline_with(kv, core, dev, s, rx[..], tx, wsc, rsc);
        if tx.len > 0 {
            if !tcp::send(conn, tx[..], 10000) { break; }
        }
        if consumed > 0 {
            if consumed >= rx.len {
                rx.clear();
            } else {
                rem.clear();
                rem.append(rx[consumed..]);
                rx.clear();
                rx.append(rem[..]);
            }
        }
        if quit { break; }
    }
    let _ = tcp::close(conn);
}
