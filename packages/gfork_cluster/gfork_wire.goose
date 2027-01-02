// Stage 34B: Pipelined Binary Wire Codec (`0x474B`) + Optional Thin RESP3 Front-End
// (`packages/gfork_cluster/gfork_wire.goose`).
//
// Provides dual-mode networked access over `GforkKV` (supporting P1..P16 pipelining):
//   1. Native binary wire framing (`0x474B` magic "GK", 16-byte request header,
//      20-byte response header with causal `lsn: u64` for Read-Your-Writes)
//   2. Optional ~160-LOC RESP3 front-end (`PING`, `GET`, `SET`, `DEL`, `MGET`, `EXISTS`,
//      `INCR`, `SUBSCRIBE`, `PUBLISH`, `QUIT`) with Cold-key fallback & strict bounds
//   3. Cross-platform TCP connection loop (`packages/tcp`) with bounded RX DoS caps
import std, os, sim, time, binary, blake3, crypto, tls_crypto, ilp, lz4, json, storage_sim, gfork_core, gfork_kv, gfork_vsr, gfork_crdt, merkle_log, trace_ir, tcp, comptime, gfork_pack.pac;

namespace gfork_wire;

const WIRE_MAGIC:         u16 = 0x474B; // "GK"
const REQ_HDR_BYTES:      i64 = 16;
const RESP_HDR_BYTES:     i64 = 20;
const EXT_HDR_BYTES:      i64 = 40;     // Stage 45B (`CP-145`): [trace_id:16][span_id:8][min_lsn:u64le][tenant_id:u64le]
const WIRE_FLAG_LZ4:      u8  = 1;      // Stage 43D: optional LZ4 payload compression for >= 2 KiB values (`0` header bloat!)
const WIRE_FLAG_EXT:      u8  = 2;      // Stage 45B: optional 40 B causal/tenant extension header (`0 B` when off!)
const WIRE_FLAG_AEAD:     u8  = 4;      // Stage 54A: optional 1-pass AES-128-GCM payload AEAD (`[nonce:12][ct][tag:16]`, AAD=hdr+ext+key)
const WIRE_FLAG_MORE:     u8  = 8;      // Stage 45B: multi-frame `>4 MiB` streaming continuation flag
const WIRE_FLAG_MASK:     u8  = WIRE_FLAG_LZ4 | WIRE_FLAG_EXT | WIRE_FLAG_AEAD | WIRE_FLAG_MORE;
const WIRE_AEAD_OVERHEAD: i64 = 28;     // 12 B nonce + 16 B GCM tag
const WIRE_LZ4_MIN_BYTES: i64 = 2048;
const MAX_WIRE_KEY:       i64 = 65536;
const MAX_WIRE_VAL:       i64 = 4259916; // 4 MiB + 64 KiB key + 76 B VSR2 header so OP_VSR_MSG carries max VSR2 frames
const WAL_TAIL_MAX_CHUNK: i64 = 65536;   // Step 46-0 (`CP-157`): dedicated 64 KiB `OP_WAL_TAIL` chunk cap (preserves 4 MiB `OP_VSR_MSG`!)
const MAX_RX_BUF:       i64 = REQ_HDR_BYTES + EXT_HDR_BYTES + MAX_WIRE_KEY + MAX_WIRE_VAL;
const I64_MAX:          i64 = 9223372036854775807;
const MAX_TTL_SEC:      i64 = 315360000;    // 10-year cap prevents `sec * 1000` / `* NS_PER_MS` i64 overflow!
const MAX_TTL_MS:       i64 = 315360000000;
const PUBSUB_MAX_PER_SLOT: i64 = 256;

pure inline fn wire_is_alnum(b: u8) -> bool {
    return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9');
}

// Internal KV subspace isolation: bytes `0x01..0x0B` are reserved for Hash/ZSet/Stream/CRDT/PAC/Doc/Graph/Search/Immu metadata.
pure fn wire_is_reserved_key(k: const u8[:]) -> bool {
    return k.len > 0 && k[0] >= 0x01 && k[0] <= 0x0B;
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
const OP_STREAM_CLAIM:   u8 = 22; // Stage 45B (`CP-145`): Lease-claim earliest ready stream item (`key=part`, `val=[now_ms:8][vis_ms:8]`)
const OP_STREAM_ACK:     u8 = 23; // Stage 45B (`CP-145`): Fence-checked ack deleting stream item & lease (`key=part`, `val=[seq:8][fence:8]`)
const OP_STREAM_NACK:    u8 = 24; // Stage 45B (`CP-145`): Fence-checked nack with backoff visibility (`key=part`, `val=[seq:8][fence:8][vis_ms:8]`)
const OP_CRDT_SYNC:      u8 = 25; // Stage 45B (`CP-145`): All-8-family `gfork_crdt` delta-group (`0x5243`) + `0x03` CALM anti-entropy sync
const OP_SCATTER_OP:       u8 = 26; // Stage 45B (`CP-145`): Local shard prefix fold (`val=[agg_op:1][max_n:4]`: 0=COUNT, 1=SUM_I64, 2=SCAN)
// Stage 53B: Pack 1 Tamper-Evident Verifiable Ledger (`OP_IMMU_*` 27..34) + Wide-Column Range Ops (`35..36`)!
const OP_IMMU_SET:         u8 = 27; // Tamper-evident KV put + durable Merkle leaf -> `[lsn:u64le][leaf_idx:u64le][mmr_root:32]`
const OP_IMMU_GET:         u8 = 28; // Verified KV get -> `[lsn:u64le][mmr_root:32][val...]`
const OP_IMMU_CHECKPOINT:  u8 = 29; // Signed checkpoint -> `[tree_size:8][lsn:8][mmr_root:32][state_root:32][sig:64][pk:32]`
const OP_IMMU_INCLUSION:   u8 = 30; // Inclusion proof (`val=[leaf_idx:8][tree_size:8]`) -> `[count:4][hash32*]`
const OP_IMMU_CONSISTENCY: u8 = 31; // Consistency proof (`val=[old_size:8][new_size:8]`) -> `[count:4][hash32*]`
const OP_IMMU_NONEXIST:    u8 = 32; // AKMT non-existence proof (`key=target`) -> `[state_root:32][has_pred:1][has_succ:1][pred_klen:4][pred_k][succ_klen:4][succ_k]`
const OP_IMMU_RANGE:       u8 = 33; // AKMT verified range (`key=lo`, `val=[hi_len:4][hi][limit:4]`) -> `[state_root:32][count:4]([klen:4][k][vlen:4][v])*`
const OP_IMMU_COSIGN:      u8 = 34; // VSR f+1 quorum checkpoint cosign (`val=[tree_size:8][lsn:8][mmr:32][state:32][n:4]([pk:32][sig:64])*`)
const OP_SCAN_RANGE:       u8 = 35; // Ordered range scan (`key=lo`, `val=[hi_len:4][hi][limit:4]`) -> `[count:4]([klen:4][k][vlen:4][v])*`
const OP_RANGE_DEL:        u8 = 36; // Durable range tombstone (`key=start`, `val=end`) -> `count_deleted:u64le`
const OP_BIT_SET:        u8 = 37; // Stage 52B (`CP-205`): PAC/Roaring bit set (`key=bkey`, `val=[bit:u32le][on:u8]`)
const OP_BIT_GET:        u8 = 38; // Stage 52B (`CP-205`): PAC/Roaring bit get (`key=bkey`, `val=[bit:u32le]`) -> 1B (0|1)
const OP_BIT_COUNT:      u8 = 39; // Stage 52B (`CP-205`): PAC/Roaring cardinality (`key=bkey`) -> u64le
const OP_BIT_OP:         u8 = 40; // Stage 52B (`CP-205`): PAC/Roaring set algebra (`key=dst`, `val=[op:u8 (0=OR,1=AND,2=XOR,3=ANDNOT)][k1_len:u32le][k1][k2]`) -> u64le card
// Stage 53A (`CP-207b`): Pack 2 (`GforkDocGraph`) Wire Opcodes over shared `GforkKV` + `JSONB` + `PAC` + `free_join` WCOJ!
const OP_DOC_PUT:        u8 = 41; // `key=doc_id`, `val=JSON or JSONB` -> persists validated JSONB under `0x08 + doc_id`
const OP_DOC_GET:        u8 = 42; // `key=doc_id`, `val=optional json path` -> JSON text (`ST_NOT_FOUND` for missing vs `"null"` for JSON null!)
const OP_DOC_PATCH:      u8 = 43; // `key=doc_id`, `val=RFC 7396 JSON Merge Patch` -> atomic `kv_patch_jsonb`
const OP_GRAPH_EDGE:     u8 = 44; // `key=graph`, `val=[u:u32le][v:u32le][add:u8]` -> durable PAC adjacency bitmaps (`0x09`)
const OP_GRAPH_NEIGHBORS: u8 = 45; // `key=graph`, `val=[u:u32le]` -> packed `u32le[]` sorted neighbors
const OP_GRAPH_WCOJ:     u8 = 46; // `key=graph`, `val=[k:u32le][u0:u32le..]` -> direct `pac::pac_and` packed `u32le[]`
const OP_SEARCH_INDEX:   u8 = 47; // `key=index`, `val=[doc_id:u32le][utf8 text]` -> tokenized PAC postings (`0x0A`)
const OP_SEARCH_QUERY:   u8 = 48; // `key=index`, `val=whitespace query terms` -> AND-intersected PAC `u32le[]` doc IDs
const OP_PEER_ADMIT:     u8 = 49; // `53B-SEC-CLUSTER`: live `cert_admit::vsr_admit_node_join` (`key=[node_id:u32le]`, `val=peer_bin`)
const OP_STREAM_EXTEND:  u8 = 50; // Stage 53B: Fence-checked lease extension (`key=part`, `val=[seq:8][fence:8][new_until_ms:8][opt grp]`)
const OP_STREAM_DLQ:     u8 = 51; // Stage 53B: Multi-group DLQ inspect/redrive (`key=part`, `val=[sub_op:1 (0=list,1=redrive)][opt grp]`)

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

// Stage 45B (`CP-145`): Optional 40-byte causal/tenant extension header (`WIRE_FLAG_EXT = 2`, 0 B overhead when off!).
struct WireExtHdr {
    trace_hi:  u64 = 0,
    trace_lo:  u64 = 0,
    span_id:   u64 = 0,
    min_lsn:   u64 = 0,
    tenant_id: u64 = 0,
}

fn encode_req_ext(op: u8, extra_flags: u8, req_id: u32, ext: const WireExtHdr&,
                  key: const u8[:], val: const u8[:], out: u8[>..]&) {
    let base = out.len;
    out.resize(base + REQ_HDR_BYTES + EXT_HDR_BYTES, 0);
    binary::put_u16le(out[..], base + 0, WIRE_MAGIC);
    out[base + 2] = op;
    out[base + 3] = (extra_flags & WIRE_FLAG_MASK) | WIRE_FLAG_EXT;
    binary::put_u32le(out[..], base + 4, req_id);
    binary::put_u32le(out[..], base + 8, key.len as! u32);
    binary::put_u32le(out[..], base + 12, val.len as! u32);
    binary::put_u64le(out[..], base + 16, ext.trace_hi);
    binary::put_u64le(out[..], base + 24, ext.trace_lo);
    binary::put_u64le(out[..], base + 32, ext.span_id);
    binary::put_u64le(out[..], base + 40, ext.min_lsn);
    binary::put_u64le(out[..], base + 48, ext.tenant_id);
    if key.len > 0 { out.append(key); }
    if val.len > 0 { out.append(val); }
}

pure fn decode_ext_hdr(buf: const u8[:], off: i64) -> WireExtHdr, bool {
    if off < 0 || off + EXT_HDR_BYTES > buf.len { return WireExtHdr {}, false; }
    return WireExtHdr {
        trace_hi:  binary::u64le(buf, off + 0),
        trace_lo:  binary::u64le(buf, off + 8),
        span_id:   binary::u64le(buf, off + 16),
        min_lsn:   binary::u64le(buf, off + 24),
        tenant_id: binary::u64le(buf, off + 32),
    }, true;
}

// Stage 45B (`CP-145`): Multi-frame `WIRE_FLAG_MORE = 8` streaming codec for `>4 MiB` payloads!
fn encode_req_stream_chunks(op: u8, req_id: u32, key: const u8[:], payload: const u8[:],
                            chunk_max: i64, out: u8[>..]&) -> i64 {
    let lim = if chunk_max > 0 && chunk_max <= MAX_WIRE_VAL { chunk_max } else { 1048576 };
    if payload.len == 0 {
        encode_req_flags(op, 0, req_id, key, "", out);
        return 1;
    }
    var off: i64 = 0;
    var n_chunks: i64 = 0;
    while off < payload.len {
        let take = min(lim, payload.len - off);
        let more = off + take < payload.len;
        let fl: u8 = if more { WIRE_FLAG_MORE } else { 0 };
        let kslice: const u8[:] = if n_chunks == 0 { key } else { "" };
        encode_req_flags(op, fl, req_id, kslice, payload[off..off + take], out);
        off += take;
        n_chunks += 1;
    }
    return n_chunks;
}

fn decode_req_stream_chunks(buf: const u8[:], pos: i64&, op_out: u8&, req_id_out: u32&,
                            key_out: u8[>..]&, payload_out: u8[>..]&, max_total: i64 = 67108864) -> bool {
    key_out.clear();
    payload_out.clear();
    if max_total < 0 { return false; }
    var p = pos;
    var first = true;
    while true {
        if p < 0 || p + REQ_HDR_BYTES > buf.len { return false; }
        let magic = binary::u16le(buf, p);
        let op = buf[p + 2];
        let fl = buf[p + 3];
        let rid = binary::u32le(buf, p + 4);
        let kl = binary::u32le(buf, p + 8) as i64;
        let vl = binary::u32le(buf, p + 12) as i64;
        if magic != WIRE_MAGIC || (fl & ~WIRE_FLAG_MASK) != 0 || (fl & (WIRE_FLAG_LZ4 | WIRE_FLAG_AEAD)) != 0 { return false; }
        if kl < 0 || vl < 0 || kl > MAX_WIRE_KEY || vl > MAX_WIRE_VAL { return false; }
        let ext_sz = if (fl & WIRE_FLAG_EXT) != 0 { EXT_HDR_BYTES } else { 0 };
        let need = REQ_HDR_BYTES + ext_sz + kl + vl;
        if need > buf.len - p { return false; }
        let koff = p + REQ_HDR_BYTES + ext_sz;
        let voff = koff + kl;
        if first {
            op_out = op;
            req_id_out = rid;
            if kl > 0 { key_out.append(buf[koff..voff]); }
            first = false;
        } else if op != op_out || rid != req_id_out {
            return false;
        }
        if vl > max_total - payload_out.len { return false; }
        if vl > 0 { payload_out.append(buf[voff..p + need]); }
        p += need;
        if (fl & WIRE_FLAG_MORE) == 0 {
            pos = p;
            return true;
        }
    }
    return false;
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
    if out.len > 0 { secure_zero(out[..]); }
    out.clear();
    if raw.len < 4 { return false; }
    let orig_len = binary::u32le(raw, 0) as i64;
    if orig_len < 0 || orig_len > MAX_WIRE_VAL { return false; }
    if !lz4::decompress_block(raw[4..], out, orig_len) || out.len != orig_len {
        if out.len > 0 { secure_zero(out[..]); }
        out.clear();
        return false;
    }
    return true;
}

// Stage 54A (`54A-HW-CRYPTO-GOOSE`): 1-pass AES-128-GCM wire framing (`WIRE_FLAG_AEAD = 4`).
// Payload layout: `[nonce:12][ciphertext][tag:16]`. Request AAD = `[16B REQ_HDR][opt 40B EXT][key]`;
// Response AAD = `[20B RESP_HDR]`. Opt-in `WIRE_FLAG_LZ4 | WIRE_FLAG_AEAD` compresses before sealing
// (avoid mixing attacker-controlled input with secrets in the same compressed payload).
fn wire_aead_prep_lz4(extra_flags: u8, val: const u8[:], comp_tmp: u8[>..]&) -> bool {
    if (extra_flags & WIRE_FLAG_LZ4) == 0 { return false; }
    binary::write_u32le(comp_tmp, val.len as! u32);
    lz4::compress_block(val, comp_tmp);
    return comp_tmp.len < val.len && comp_tmp.len <= MAX_WIRE_VAL - WIRE_AEAD_OVERHEAD;
}

// Zero-alloc tail sealer: caller wrote `aad_len` bytes at `out[base..base+aad_len]` inside a pre-sized
// `out[base..base+aad_len+WIRE_AEAD_OVERHEAD+pt.len]` span; writes `nonce12` + `ct || tag16` in place.
fn wire_aead_seal_in_place(out: u8[>..]&, base: i64, aad_len: i64, pt: const u8[:],
                           key16: const u8[:], nonce12: const u8[:]) -> bool {
    let ct_off = base + aad_len + 12;
    let tag_off = ct_off + pt.len;
    copy_from(out[base + aad_len..ct_off], nonce12);
    let ok = crypto::aes128_gcm_seal_into(key16, nonce12, out[base..base + aad_len],
                                          out[ct_off..tag_off], pt, out[tag_off..tag_off + 16]);
    if !ok {
        secure_zero(out[base..]);
        out.resize(base, 0);
        return false;
    }
    return true;
}

fn encode_req_aead_inner(op: u8, extra_flags: u8, req_id: u32, has_ext: bool, ext: const WireExtHdr&,
                         key: const u8[:], val: const u8[:], key16: const u8[:], nonce12: const u8[:],
                         out: u8[>..]&) -> bool {
    if key16.len != 16 || nonce12.len != 12 { return false; }
    if key.len > MAX_WIRE_KEY || val.len > MAX_WIRE_VAL - WIRE_AEAD_OVERHEAD { return false; }
    if (extra_flags & (WIRE_FLAG_EXT | WIRE_FLAG_MORE | ~WIRE_FLAG_MASK)) != 0 { return false; }
    var comp_tmp: u8[>..] = [];
    defer { if comp_tmp.len > 0 { secure_zero(comp_tmp[..]); } }
    let use_comp = wire_aead_prep_lz4(extra_flags, val, comp_tmp);
    let pt: const u8[:] = if use_comp { comp_tmp[..] } else { val };
    var fl: u8 = WIRE_FLAG_AEAD | (if use_comp { WIRE_FLAG_LZ4 } else { 0 });
    if has_ext { fl |= WIRE_FLAG_EXT; }
    let base = out.len;
    let ext_sz = if has_ext { EXT_HDR_BYTES } else { 0 };
    let aad_len = REQ_HDR_BYTES + ext_sz + key.len;
    let wire_vlen = WIRE_AEAD_OVERHEAD + pt.len;
    out.resize(base + aad_len + wire_vlen, 0);
    binary::put_u16le(out[..], base + 0, WIRE_MAGIC);
    out[base + 2] = op;
    out[base + 3] = fl;
    binary::put_u32le(out[..], base + 4, req_id);
    binary::put_u32le(out[..], base + 8, key.len as! u32);
    binary::put_u32le(out[..], base + 12, wire_vlen as! u32);
    if has_ext {
        binary::put_u64le(out[..], base + 16, ext.trace_hi);
        binary::put_u64le(out[..], base + 24, ext.trace_lo);
        binary::put_u64le(out[..], base + 32, ext.span_id);
        binary::put_u64le(out[..], base + 40, ext.min_lsn);
        binary::put_u64le(out[..], base + 48, ext.tenant_id);
    }
    if key.len > 0 { copy_from(out[base + REQ_HDR_BYTES + ext_sz..base + aad_len], key); }
    return wire_aead_seal_in_place(out, base, aad_len, pt, key16, nonce12);
}

fn encode_req_aead(op: u8, extra_flags: u8, req_id: u32, key: const u8[:], val: const u8[:],
                   key16: const u8[:], nonce12: const u8[:], out: u8[>..]&) -> bool {
    let empty_ext = WireExtHdr {};
    return encode_req_aead_inner(op, extra_flags, req_id, false, empty_ext, key, val, key16, nonce12, out);
}

fn encode_req_ext_aead(op: u8, extra_flags: u8, req_id: u32, ext: const WireExtHdr&,
                       key: const u8[:], val: const u8[:], key16: const u8[:], nonce12: const u8[:],
                       out: u8[>..]&) -> bool {
    return encode_req_aead_inner(op, extra_flags, req_id, true, ext, key, val, key16, nonce12, out);
}

fn encode_resp_aead(status: u8, extra_flags: u8, req_id: u32, lsn: u64, val: const u8[:],
                    key16: const u8[:], nonce12: const u8[:], out: u8[>..]&) -> bool {
    if key16.len != 16 || nonce12.len != 12 { return false; }
    if val.len > MAX_WIRE_VAL - WIRE_AEAD_OVERHEAD { return false; }
    if (extra_flags & (WIRE_FLAG_EXT | WIRE_FLAG_MORE | ~WIRE_FLAG_MASK)) != 0 { return false; }
    var comp_tmp: u8[>..] = [];
    defer { if comp_tmp.len > 0 { secure_zero(comp_tmp[..]); } }
    let use_comp = wire_aead_prep_lz4(extra_flags, val, comp_tmp);
    let pt: const u8[:] = if use_comp { comp_tmp[..] } else { val };
    let fl: u8 = WIRE_FLAG_AEAD | (if use_comp { WIRE_FLAG_LZ4 } else { 0 });
    let base = out.len;
    let wire_vlen = WIRE_AEAD_OVERHEAD + pt.len;
    out.resize(base + RESP_HDR_BYTES + wire_vlen, 0);
    binary::put_u16le(out[..], base + 0, WIRE_MAGIC);
    out[base + 2] = status;
    out[base + 3] = fl;
    binary::put_u32le(out[..], base + 4, req_id);
    binary::put_u64le(out[..], base + 8, lsn);
    binary::put_u32le(out[..], base + 16, wire_vlen as! u32);
    return wire_aead_seal_in_place(out, base, RESP_HDR_BYTES, pt, key16, nonce12);
}

// Authenticates & decrypts a `WIRE_FLAG_AEAD` response frame; rejects plaintext downgrade & zeroizes on fail.
fn decode_resp_val_aead(buf: const u8[:], pos: i64&, key16: const u8[:], status: u8&,
                        req_id: u32&, lsn: u64&, val_out: u8[>..]&) -> bool {
    if val_out.len > 0 { secure_zero(val_out[..]); }
    val_out.clear();
    if key16.len != 16 || pos < 0 || pos + RESP_HDR_BYTES > buf.len { return false; }
    var ok_hdr = false;
    var fl: u8 = 0;
    var vlen: i64 = 0;
    var st_t: u8 = 0;
    var rid_t: u32 = 0;
    var lsn_t: u64 = 0;
    match buf[pos..pos + RESP_HDR_BYTES] {
        #bits(magic: u16le, st: u8, rfl: u8, rid: u32le, rlsn: u64le, vl: u32le) => {
            if magic == WIRE_MAGIC && (rfl & WIRE_FLAG_AEAD) != 0 &&
               (rfl & ~(WIRE_FLAG_AEAD | WIRE_FLAG_LZ4)) == 0 {
                st_t = st;
                fl = rfl;
                rid_t = rid;
                lsn_t = rlsn;
                vlen = vl;
                ok_hdr = true;
            }
        },
        _ => {},
    };
    if !ok_hdr { return false; }
    if vlen < WIRE_AEAD_OVERHEAD || vlen > MAX_WIRE_VAL || vlen > buf.len - (pos + RESP_HDR_BYTES) {
        return false;
    }
    let aad = buf[pos..pos + RESP_HDR_BYTES];
    let voff = pos + RESP_HDR_BYTES;
    let nonce = buf[voff..voff + 12];
    let ct_tag = buf[voff + 12..voff + vlen];
    if (fl & WIRE_FLAG_LZ4) != 0 {
        var dec_tmp: u8[>..] = [];
        defer { if dec_tmp.len > 0 { secure_zero(dec_tmp[..]); } }
        if !crypto::aes128_gcm_open(key16, nonce, aad, ct_tag, dec_tmp) { return false; }
        if !wire_decompress_lz4(dec_tmp[..], val_out) {
            if val_out.len > 0 { secure_zero(val_out[..]); }
            val_out.clear();
            return false;
        }
    } else {
        if !crypto::aes128_gcm_open(key16, nonce, aad, ct_tag, val_out) {
            if val_out.len > 0 { secure_zero(val_out[..]); }
            val_out.clear();
            return false;
        }
    }
    status = st_t;
    req_id = rid_t;
    lsn = lsn_t;
    pos += RESP_HDR_BYTES + vlen;
    return true;
}

// Stage 43D (`CP-127c`): `ilp::DbrRope` wire admission guard (sheds low-priority ops under Red pressure).
fn wire_admit_request(rope: const ilp::DbrRope&, op: u8, req_id: u32) -> bool {
    let hi_pri = op == OP_PING || op == OP_AUTH || op == OP_LSN || op == OP_QUIT || op == OP_VSR_MSG;
    return ilp::dbr_admit(rope, "/wire", hi_pri, req_id);
}

// CP-203 (`P4b`): Zero-wrap double-mapped `os::VirtualRing` RX frame buffer helper (`1.34x-10x`
// faster remainder handling than shifting partial TCP frames in a flat slice!).
struct WireRingState {
    head: i64 = 0,
    len:  i64 = 0,
    cap:  i64 = 0,
}

trusted fn wire_ring_push(vr: VirtualRing&, st: WireRingState&, src: const u8[:]) -> bool {
    let cap = vring_cap(vr);
    if cap <= 0 { return false; }
    if st.cap <= 0 { st.cap = cap; }
    if st.cap != cap || st.head < 0 || st.head >= cap || st.len < 0 || st.len > cap { return false; }
    if src.len == 0 { return true; }
    if src.len > cap - st.len { return false; }
    let woff = (st.head + st.len) % cap;
    if !vring_write(vr, woff, src) { return false; }
    st.len += src.len;
    return true;
}

trusted fn wire_ring_view_contiguous(vr: const VirtualRing&, st: const WireRingState&,
                                     fallback: u8[>..]&) -> const u8[:] {
    let cap = vring_cap(vr);
    if cap <= 0 || st.cap != cap || st.head < 0 || st.head >= cap || st.len <= 0 || st.len > cap {
        return fallback[..0];
    }
    if vring_is_mirrored(vr) {
        let sp = vring_span_const(vr);
        if st.head + st.len <= sp.len {
            return sp[st.head..st.head + st.len];
        }
    }
    fallback.resize(st.len, 0);
    if !vring_read(vr, st.head, fallback[..st.len]) { return fallback[..0]; }
    return fallback[..st.len];
}

fn wire_ring_consume(st: WireRingState&, n: i64) {
    if n <= 0 || st.cap <= 0 || st.len <= 0 { return; }
    if n >= st.len {
        st.head = 0;
        st.len = 0;
        return;
    }
    st.head = (st.head + n) % st.cap;
    st.len -= n;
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

// `53B-SEC-CLUSTER` (POL-05): Canonical fixed-width 19-byte multi-tenant key prefix (`t:<hex16>:<key>`).
// Fixed 16-hex width prevents cross-tenant prefix ambiguity (e.g. tenant 1 vs 10) and avoids reserved bytes `0x01..0x0A`.
fn wire_tenant_prefix(tenant_id: u64, out: u8[>..]&) {
    out.clear();
    out.append("t:");
    binary::append_hex_u64(out, tenant_id);
    out.push(':');
}

fn wire_scope_tenant_key(tenant_id: u64, raw_key: const u8[:], out: u8[>..]&) {
    wire_tenant_prefix(tenant_id, out);
    if raw_key.len > 0 { out.append(raw_key); }
}

// Reusable zero-alloc per-connection binary wire pipeline scratch (`CP-131` + `53B-SEC-CLUSTER` + Stage 53B).
root struct WireScratch {
    val_tmp:          u8[>..]                  = [],
    lz4_tmp:          u8[>..]                  = [],
    tenant_key_tmp:   u8[>..]                  = [],
    set_ops:          gfork_kv::KvBatchOp[>..] = [],
    set_rids:         u32[>..]                 = [],
    get_koffs:        i64[>..]                 = [],
    get_klens:        i64[>..]                 = [],
    get_rids:         u32[>..]                 = [],
    mget_ents:        i64[>..]                 = [],
    auth_token:       u8[>..]                  = [], // Empty = open mode; non-empty = enforced CT token check
    authed:           bool                     = false,
    multi_tenant:     bool                     = false, // Enforce `WIRE_FLAG_EXT.tenant_id` key-prefix & `OP_WAL_TAIL` isolation
    bound_tenant_id:  u64                      = 0,     // Non-zero locks connection to one cryptographically verified tenant
    is_peer:          bool                     = false, // True only for authenticated cluster peers/learners
    // Stage 53B: Seam #4 trace/RYW capture + Pack 1 Ed25519 signing + multi-group stream DLQ threshold!
    last_ext:         WireExtHdr               = WireExtHdr {},
    has_ext:          bool                     = false,
    traced_ops:       i64                      = 0,
    immu_ed_sk:       u8[32]                   = [0; 32],
    immu_ed_pk:       u8[32]                   = [0; 32],
    immu_trusted_pks: u8[>..]                  = [], // Optional 32B-aligned allowlist for `OP_IMMU_COSIGN`
    has_immu_key:     bool                     = false,
    immu_witness_id:  u64                      = 1,
    stream_max_deliv: u32                      = 3,
    // Stage 54A (`54A-HW-CRYPTO-GOOSE`): Optional 1-pass AES-128-GCM wire framing state (`WIRE_FLAG_AEAD = 4`).
    aead_key:         u8[16]                   = [0; 16],
    has_aead_key:     bool                     = false,
    require_aead:     bool                     = false,
    aead_tx_nonce:    u64                      = 1,
    aead_tmp:         u8[>..]                  = [],
}

// Configures a fresh per-session 16-byte AES-128-GCM wire key (resets monotonic `aead_tx_nonce` to 1).
fn wire_scratch_set_aead_key(sc: WireScratch&, key16: const u8[:], require_aead: bool = false) -> bool {
    if key16.len != 16 { return false; }
    copy_from(sc.aead_key[..], key16);
    sc.has_aead_key = true;
    sc.require_aead = require_aead;
    sc.aead_tx_nonce = 1;
    return true;
}

fn wire_scratch_zeroize_buffers(sc: WireScratch&) {
    if sc.aead_tmp.len > 0 { secure_zero(sc.aead_tmp[..]); sc.aead_tmp.clear(); }
    if sc.lz4_tmp.len > 0 { secure_zero(sc.lz4_tmp[..]); sc.lz4_tmp.clear(); }
    if sc.val_tmp.len > 0 { secure_zero(sc.val_tmp[..]); sc.val_tmp.clear(); }
}

fn wire_scratch_zeroize_keys(sc: WireScratch&) {
    secure_zero(sc.aead_key[..]);
    wire_scratch_zeroize_buffers(sc);
    if sc.auth_token.len > 0 { secure_zero(sc.auth_token[..]); sc.auth_token.clear(); }
    secure_zero(sc.immu_ed_sk[..]);
    sc.has_aead_key = false;
    sc.require_aead = false;
    sc.aead_tx_nonce = 0;
    sc.authed = false;
    sc.has_immu_key = false;
}

// Universal fail-closed AEAD response sealer covering ALL 51+ wire opcodes and error paths:
// seals the single plaintext frame appended at `tx[tx_mark..]` in place, zeroizes plaintext bytes
// in `tx` & scratch buffers, and returns `false` (closing connection) on key/nonce exhaustion!
fn wire_finalize_aead_resp(sc: WireScratch&, tx_mark: i64&, tx: u8[>..]&) -> bool {
    if tx_mark < 0 { return true; }
    let m = tx_mark;
    tx_mark = -1;
    defer { wire_scratch_zeroize_buffers(sc); }
    if !sc.has_aead_key || sc.aead_tx_nonce == 0 || m + RESP_HDR_BYTES > tx.len {
        if m < tx.len { secure_zero(tx[m..]); tx.resize(m, 0); }
        return false;
    }
    let st = tx[m + 2];
    let rfl = tx[m + 3];
    let rid = binary::u32le(tx[..], m + 4);
    let rlsn = binary::u64le(tx[..], m + 8);
    let vlen = binary::u32le(tx[..], m + 16) as i64;
    if rfl != 0 || m + RESP_HDR_BYTES + vlen != tx.len {
        secure_zero(tx[m..]);
        tx.resize(m, 0);
        return false;
    }
    if sc.aead_tmp.len > 0 { secure_zero(sc.aead_tmp[..]); sc.aead_tmp.clear(); }
    var out_st = st;
    if vlen > MAX_WIRE_VAL - WIRE_AEAD_OVERHEAD {
        out_st = ST_ERR;
        sc.aead_tmp.append("FRAME_TOO_LARGE");
    } else if vlen > 0 {
        sc.aead_tmp.append(tx[m + RESP_HDR_BYTES..tx.len]);
    }
    secure_zero(tx[m..]);
    tx.resize(m, 0);
    var nonce: u8[12] = ['S', 'R', 'V', 0, 0, 0, 0, 0, 0, 0, 0, 0];
    binary::put_u64le(nonce[..], 4, sc.aead_tx_nonce);
    sc.aead_tx_nonce += 1;
    return encode_resp_aead(out_st, 0, rid, rlsn, sc.aead_tmp[..], sc.aead_key[..], nonce[..], tx);
}

fn wire_record_ext_trace(log: trace_ir::TraceLog&, op: u8, lsn: u64, eh: const WireExtHdr&, req_id: u32) {
    let lbl = str("op=", op, " rid=", req_id, " ten=", eh.tenant_id);
    trace_ir::record(log, clock_ns() as! u64, lsn, eh.trace_lo, eh.span_id,
                     trace_ir::EventKind.Call, "wire", "kv", lbl[..],
                     0, eh.min_lsn, eh.trace_hi, 0);
}

fn wire_stream_group_parse(val: const u8[:], base_len: i64) -> const u8[:], bool {
    if val.len <= base_len { return "default", true; }
    if val.len < base_len + 2 { return "", false; }
    let gl = binary::u16le(val, base_len) as i64;
    if gl <= 0 || gl > 64 || base_len + 2 + gl != val.len { return "", false; }
    return val[base_len + 2..base_len + 2 + gl], true;
}

fn wire_stream_lease_key(part: const u8[:], grp: const u8[:], seq: u64, out: u8[>..]&) {
    out.clear();
    out.push(0x05);
    out.push('L');
    gfork_kv::tuple_append_bytes(out, part);
    gfork_kv::tuple_append_bytes(out, grp);
    gfork_kv::tuple_append_u64(out, seq);
}

fn wire_stream_pac_key(tag: u8, part: const u8[:], grp: const u8[:], out: u8[>..]&) {
    out.clear();
    out.push(0x05);
    out.push(tag); // 'A' = acked PAC, 'D' = DLQ PAC
    gfork_kv::tuple_append_bytes(out, part);
    gfork_kv::tuple_append_bytes(out, grp);
}

fn wire_immu_leaf_key(leaf_idx: u64, out: u8[>..]&) {
    out.clear();
    out.push(0x0B);
    out.push('L');
    gfork_kv::tuple_append_u64(out, leaf_idx);
}

fn wire_immu_count_key(out: u8[>..]&) {
    out.clear();
    out.push(0x0B);
    out.push('N');
}

fn wire_immu_build_log<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                          log: merkle_log::MerkleLog&) -> u64, bool {
    merkle_log::init_log(log);
    var ck: u8[>..] = [];
    wire_immu_count_key(ck);
    var cv: u8[>..] = [];
    let cf, ciok = gfork_kv::kv_get(kv, core, dev, s, ck[..], cv);
    if !ciok { return 0, false; }
    let cnt: u64 = if cf && cv.len == 8 { binary::u64le(cv[..], 0) } else { 0 };
    var lk: u8[>..] = [];
    var lv: u8[>..] = [];
    for i in 0..(cnt as i64) {
        wire_immu_leaf_key(i as! u64, lk);
        lv.clear();
        let lf, liok = gfork_kv::kv_get(kv, core, dev, s, lk[..], lv);
        if !liok || !lf || lv.len != 32 { return 0, false; }
        var dig: u8[32] = [0; 32];
        copy_from(dig[..], lv[0..32]);
        let _ = merkle_log::append_leaf_digest(log, dig, (i + 1) as! u64);
    }
    return cnt, true;
}

fn wire_immu_build_akmt<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                           tree: merkle_log::AkmtTree&) -> u8[32], bool {
    merkle_log::akmt_clear(tree);
    var out_ents: i64[>..] = [];
    gfork_kv::kv_scan_range(kv, "", "", 4096, out_ents);
    // P0-6: Fail closed if AKMT key count hits the 4096 scan cap (never emit false non-existence proofs!).
    if out_ents.len >= 4096 { return [0; 32], false; }
    var vbuf: u8[>..] = [];
    for ei in out_ents {
        let ek = gfork_kv::entry_key(kv, ei);
        if wire_is_reserved_key(ek) { continue; }
        vbuf.clear();
        let found, iok = gfork_kv::kv_get(kv, core, dev, s, ek, vbuf);
        if !iok { return [0; 32], false; }
        if !found { continue; }
        let vd = blake3::hash(vbuf[..]);
        merkle_log::akmt_add(tree, ek, vd, kv.ents[ei].lsn, 0, false);
    }
    return merkle_log::akmt_seal(tree), true;
}

fn wire_immu_checkpoint_msg(tree_size: u64, lsn: u64, mmr_root: const u8[32]&, state_root: const u8[32]&, out: u8[>..]&) {
    out.clear();
    out.append("GFORK_IMMU_CKPT_V1");
    binary::write_u64le(out, tree_size);
    binary::write_u64le(out, lsn);
    out.append(mmr_root[..]);
    out.append(state_root[..]);
}

// Dispatches a pipelined batch of 1..N binary requests using caller-owned reusable `WireScratch` (`0` alloc/recv!).
// Coalesces consecutive `OP_SET` frames (up to P64) into zero-copy `kv_batch_commit_view`,
// and consecutive `OP_GET` frames into 8-lane AMAC `kv_mget_indices`!
// Returns `(consumed_bytes, close_connection)`.
fn dispatch_wire_pipeline_with<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                                  rx: const u8[:], tx: u8[>..]&, sc: WireScratch&) -> i64, bool {
    var pos: i64 = 0;
    var pending_aead_tx_mark: i64 = -1;
    var saw_aead = sc.has_aead_key;
    wire_scratch_zeroize_buffers(sc);
    defer {
        if saw_aead || sc.has_aead_key { wire_scratch_zeroize_buffers(sc); }
    }
    sc.set_ops.clear();
    sc.set_rids.clear();
    sc.get_koffs.clear();
    sc.get_klens.clear();
    sc.get_rids.clear();
    sc.mget_ents.clear();
    while pos + REQ_HDR_BYTES <= rx.len {
        if !wire_finalize_aead_resp(sc, pending_aead_tx_mark, tx) { return pos, true; }
        var ok_magic = false;
        var op: u8 = 0;
        var fl: u8 = 0;
        var req_id: u32 = 0;
        var klen: i64 = 0;
        var vlen: i64 = 0;
        match rx[pos..pos + REQ_HDR_BYTES] {
            #bits(magic: u16le, rop: u8, rfl: u8, rid: u32le, kl: u32le, vl: u32le) => {
                if magic == WIRE_MAGIC && (rfl & ~WIRE_FLAG_MASK) == 0 {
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
        let ext_sz = if (fl & WIRE_FLAG_EXT) != 0 { EXT_HDR_BYTES } else { 0 };
        let need = REQ_HDR_BYTES + ext_sz + klen + vlen;
        if need > rx.len - pos { break; }
        let hdr_pos = pos;
        let koff = pos + REQ_HDR_BYTES + ext_sz;
        let voff = koff + klen;
        let vend = pos + need;
        let raw_key = rx[koff..voff];
        let is_lz4 = (fl & WIRE_FLAG_LZ4) != 0;
        let is_aead = (fl & WIRE_FLAG_AEAD) != 0;
        let has_ext = (fl & WIRE_FLAG_EXT) != 0;
        pos += need;
        if (fl & WIRE_FLAG_MORE) != 0 {
            flush_wire_set_view(kv, core, dev, s, rx, sc.set_ops, sc.set_rids, false, tx);
            flush_wire_get_batch(kv, core, dev, s, rx, sc.get_koffs, sc.get_klens, sc.get_rids, sc.mget_ents, sc.val_tmp, tx);
            encode_resp(ST_ERR, req_id, kv.global_lsn, "UNSUPPORTED_MORE", tx);
            return pos, true;
        }
        // Fail-closed AEAD gate & authentication BEFORE EXT side-effects, auth, tenant, or min_lsn oracles!
        if sc.require_aead && !is_aead && op != OP_PING && op != OP_QUIT && !(op == OP_AUTH && !sc.has_aead_key) {
            flush_wire_set_view(kv, core, dev, s, rx, sc.set_ops, sc.set_rids, false, tx);
            flush_wire_get_batch(kv, core, dev, s, rx, sc.get_koffs, sc.get_klens, sc.get_rids, sc.mget_ents, sc.val_tmp, tx);
            encode_resp(ST_ERR, req_id, kv.global_lsn, "AEAD_REQUIRED", tx);
            continue;
        }
        if is_aead {
            saw_aead = true;
            flush_wire_set_view(kv, core, dev, s, rx, sc.set_ops, sc.set_rids, false, tx);
            flush_wire_get_batch(kv, core, dev, s, rx, sc.get_koffs, sc.get_klens, sc.get_rids, sc.mget_ents, sc.val_tmp, tx);
            if sc.aead_tmp.len > 0 { secure_zero(sc.aead_tmp[..]); sc.aead_tmp.clear(); }
            if !sc.has_aead_key || vlen < WIRE_AEAD_OVERHEAD ||
               !crypto::aes128_gcm_open(sc.aead_key[..], rx[voff..voff + 12],
                                        rx[hdr_pos..voff], rx[voff + 12..vend], sc.aead_tmp) {
                if sc.aead_tmp.len > 0 { secure_zero(sc.aead_tmp[..]); sc.aead_tmp.clear(); }
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_AEAD", tx);
                return pos, true;
            }
            pending_aead_tx_mark = tx.len;
        }
        var req_tenant: u64 = 0;
        var req_min_lsn: u64 = 0;
        sc.has_ext = false;
        if has_ext {
            let eh, ok_eh = decode_ext_hdr(rx, hdr_pos + REQ_HDR_BYTES);
            if ok_eh {
                sc.last_ext = eh;
                sc.has_ext = true;
                req_tenant = eh.tenant_id;
                req_min_lsn = eh.min_lsn;
                if eh.trace_hi != 0 || eh.trace_lo != 0 || eh.span_id != 0 {
                    sc.traced_ops += 1;
                }
            }
        }
        // Fail-closed auth gate BEFORE `is_lz4`, `min_lsn`, `OP_SET`, `OP_GET`, or any other op!
        if sc.auth_token.len > 0 && !sc.authed && op != OP_AUTH && op != OP_PING {
            flush_wire_set_view(kv, core, dev, s, rx, sc.set_ops, sc.set_rids, false, tx);
            flush_wire_get_batch(kv, core, dev, s, rx, sc.get_koffs, sc.get_klens, sc.get_rids, sc.mget_ents, sc.val_tmp, tx);
            encode_resp(ST_ERR, req_id, kv.global_lsn, "NOAUTH", tx);
            continue;
        }
        // `53B-SEC-CLUSTER` (POL-05): Fail-closed `--multi-tenant` `WIRE_FLAG_EXT.tenant_id` enforcement!
        let is_immu_op = op == OP_IMMU_SET || op == OP_IMMU_GET || op == OP_IMMU_CHECKPOINT ||
                         op == OP_IMMU_INCLUSION || op == OP_IMMU_CONSISTENCY || op == OP_IMMU_NONEXIST ||
                         op == OP_IMMU_RANGE || op == OP_IMMU_COSIGN;
        let needs_tenant = sc.multi_tenant &&
                           op != OP_PING && op != OP_AUTH && op != OP_QUIT &&
                           op != OP_INFO && op != OP_LSN && op != OP_SNAP_INFO &&
                           op != OP_VSR_MSG && !(op == OP_WAL_TAIL && sc.is_peer);
        if needs_tenant {
            flush_wire_set_view(kv, core, dev, s, rx, sc.set_ops, sc.set_rids, false, tx);
            flush_wire_get_batch(kv, core, dev, s, rx, sc.get_koffs, sc.get_klens, sc.get_rids, sc.mget_ents, sc.val_tmp, tx);
            if (op == OP_WATCH_FROM && !sc.is_peer) || is_immu_op {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "TENANT_UNSUPPORTED", tx);
                continue;
            }
            if !has_ext || req_tenant == 0 {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "TENANT_REQUIRED", tx);
                continue;
            }
            if sc.bound_tenant_id != 0 && req_tenant != sc.bound_tenant_id {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "TENANT_MISMATCH", tx);
                continue;
            }
            if op != OP_WAL_TAIL && op != OP_WATCH_FROM {
                if wire_is_reserved_key(raw_key) {
                    encode_resp(ST_ERR, req_id, kv.global_lsn, "RESERVED_KEY", tx);
                    continue;
                }
                if raw_key.len > 65535 - 19 {
                    encode_resp(ST_ERR, req_id, kv.global_lsn, "KEY_TOO_LARGE", tx);
                    continue;
                }
                let forbid_empty = op == OP_STREAM_PUB || op == OP_STREAM_CONSUME || op == OP_STREAM_CLAIM ||
                                   op == OP_STREAM_ACK || op == OP_STREAM_NACK || op == OP_STREAM_EXTEND ||
                                   op == OP_STREAM_DLQ || op == OP_CRDT_MERGE || op == OP_CRDT_GET ||
                                   op == OP_CRDT_SYNC || op == OP_BIT_SET || op == OP_BIT_GET ||
                                   op == OP_BIT_COUNT || op == OP_BIT_OP || op == OP_DOC_PUT ||
                                   op == OP_DOC_GET || op == OP_DOC_PATCH || op == OP_GRAPH_EDGE ||
                                   op == OP_GRAPH_NEIGHBORS || op == OP_GRAPH_WCOJ ||
                                   op == OP_SEARCH_INDEX || op == OP_SEARCH_QUERY || op == OP_RANGE_DEL ||
                                   op == OP_IMMU_SET || op == OP_IMMU_GET || op == OP_IMMU_NONEXIST;
                if forbid_empty && raw_key.len == 0 {
                    encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_KEY", tx);
                    continue;
                }
            }
        }
        // Stage 53B (Seam #4, P0-7): Enforce `WIRE_FLAG_EXT.min_lsn` causal RYW AFTER `NOAUTH` and `needs_tenant`!
        let is_read_op = op == OP_GET || op == OP_SCAN_RANGE || op == OP_DOC_GET || op == OP_CRDT_GET ||
                         op == OP_STREAM_CONSUME || op == OP_BIT_GET || op == OP_BIT_COUNT ||
                         op == OP_GRAPH_NEIGHBORS || op == OP_GRAPH_WCOJ || op == OP_SEARCH_QUERY ||
                         op == OP_IMMU_GET || op == OP_IMMU_CHECKPOINT || op == OP_IMMU_INCLUSION ||
                         op == OP_IMMU_CONSISTENCY || op == OP_IMMU_NONEXIST || op == OP_IMMU_RANGE;
        if req_min_lsn > 0 && is_read_op {
            flush_wire_set_view(kv, core, dev, s, rx, sc.set_ops, sc.set_rids, false, tx);
            flush_wire_get_batch(kv, core, dev, s, rx, sc.get_koffs, sc.get_klens, sc.get_rids, sc.mget_ents, sc.val_tmp, tx);
            if kv.global_lsn < req_min_lsn {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "STALE_LSN", tx);
                continue;
            }
        }
        let scope_key = needs_tenant && op != OP_WAL_TAIL && op != OP_WATCH_FROM;
        if scope_key {
            wire_scope_tenant_key(req_tenant, raw_key, sc.tenant_key_tmp);
        }
        let key = if scope_key { sc.tenant_key_tmp[..] } else { raw_key };
        if is_lz4 {
            let lz4_ok = if is_aead {
                wire_decompress_lz4(sc.aead_tmp[..], sc.lz4_tmp)
            } else {
                wire_decompress_lz4(rx[voff..vend], sc.lz4_tmp)
            };
            if !lz4_ok {
                flush_wire_set_view(kv, core, dev, s, rx, sc.set_ops, sc.set_rids, false, tx);
                flush_wire_get_batch(kv, core, dev, s, rx, sc.get_koffs, sc.get_klens, sc.get_rids, sc.mget_ents, sc.val_tmp, tx);
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_LZ4", tx);
                let _ = wire_finalize_aead_resp(sc, pending_aead_tx_mark, tx);
                return pos, true;
            }
            if op == OP_SET {
                flush_wire_set_view(kv, core, dev, s, rx, sc.set_ops, sc.set_rids, false, tx);
                flush_wire_get_batch(kv, core, dev, s, rx, sc.get_koffs, sc.get_klens, sc.get_rids, sc.mget_ents, sc.val_tmp, tx);
                if wire_is_reserved_key(raw_key) {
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
            if wire_is_reserved_key(raw_key) {
                flush_wire_set_view(kv, core, dev, s, rx, sc.set_ops, sc.set_rids, false, tx);
                flush_wire_get_batch(kv, core, dev, s, rx, sc.get_koffs, sc.get_klens, sc.get_rids, sc.mget_ents, sc.val_tmp, tx);
                encode_resp(ST_ERR, req_id, kv.global_lsn, "RESERVED_KEY", tx);
                continue;
            }
            if scope_key || is_aead {
                let put_val = if is_aead { sc.aead_tmp[..] } else { rx[voff..vend] };
                let lsn_t, ok_t = gfork_kv::kv_put(kv, core, dev, s, key, put_val);
                encode_resp(if ok_t { ST_OK } else { ST_ERR }, req_id, lsn_t, if ok_t { "OK" } else { "ERR" }, tx);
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
        let val = if is_lz4 { sc.lz4_tmp[..] } else if is_aead { sc.aead_tmp[..] } else { rx[voff..vend] };
        if op == OP_GET {
            if wire_is_reserved_key(raw_key) {
                flush_wire_get_batch(kv, core, dev, s, rx, sc.get_koffs, sc.get_klens, sc.get_rids, sc.mget_ents, sc.val_tmp, tx);
                encode_resp(ST_ERR, req_id, kv.global_lsn, "RESERVED_KEY", tx);
                continue;
            }
            if scope_key || is_aead {
                sc.val_tmp.clear();
                let found, ok = gfork_kv::kv_get(kv, core, dev, s, key, sc.val_tmp);
                if !ok { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); }
                else if !found { encode_resp(ST_NOT_FOUND, req_id, kv.global_lsn, "", tx); }
                else { encode_resp(ST_OK, req_id, kv.global_lsn, sc.val_tmp[..], tx); }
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
            if sc.auth_token.len > 0 {
                let supplied = if val.len > 0 { val } else { raw_key };
                if crypto::ct_eq(supplied, sc.auth_token[..]) {
                    sc.authed = true;
                    encode_resp(ST_OK, req_id, kv.global_lsn, "OK", tx);
                } else {
                    sc.authed = false;
                    encode_resp(ST_ERR, req_id, kv.global_lsn, "AUTH_FAILED", tx);
                }
            } else {
                sc.authed = true;
                encode_resp(ST_OK, req_id, kv.global_lsn, "OK", tx);
            }
        } else if sc.auth_token.len > 0 && !sc.authed {
            encode_resp(ST_ERR, req_id, kv.global_lsn, "NOAUTH", tx);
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
        } else if op == OP_STREAM_CLAIM {
            // Stage 53B: Non-destructive multi-group PAC-backed claim + auto-DLQ on delivery cap!
            if !kv.cfg.ordered || key.len == 0 || key.len > 256 || val.len < 16 {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_CLAIM_REQ", tx);
                continue;
            }
            let grp, ok_grp = wire_stream_group_parse(val, 16);
            if !ok_grp { encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_CLAIM_REQ", tx); continue; }
            let now_ms = binary::u64le(val, 0);
            let vis_ms = max(1 as u64, binary::u64le(val, 8));
            var ack_k: u8[>..] = []; wire_stream_pac_key('A', key, grp, ack_k);
            var dlq_k: u8[>..] = []; wire_stream_pac_key('D', key, grp, dlq_k);
            var ack_raw: u8[>..] = []; var dlq_raw: u8[>..] = [];
            let has_ack, iok_a = gfork_kv::kv_get(kv, core, dev, s, ack_k[..], ack_raw);
            let has_dlq0, iok_d = gfork_kv::kv_get(kv, core, dev, s, dlq_k[..], dlq_raw);
            var has_dlq = has_dlq0;
            if !iok_a || !iok_d { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); continue; }
            var ack_pac = pac::Pac {}; var dlq_pac = pac::Pac {};
            if has_ack && ack_raw.len > 0 && !pac::pac_decode(ack_raw[..], ack_pac) {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "CORRUPT_PAC", tx); continue;
            }
            if has_dlq && dlq_raw.len > 0 && !pac::pac_decode(dlq_raw[..], dlq_pac) {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "CORRUPT_PAC", tx); continue;
            }
            var lo_base: u8[>..] = [];
            lo_base.push(0x04);
            gfork_kv::tuple_append_bytes(lo_base, key);
            let pfx_len = lo_base.len;
            var hi: u8[>..] = [];
            gfork_kv::tuple_subspace_end(lo_base[..], hi);
            var scan_lo: u8[>..] = [];
            scan_lo.append(lo_base[..]);
            var out_ents: i64[>..] = [];
            var claimed = false;
            var io_err = false;
            let max_deliv = if sc.stream_max_deliv > 0 { sc.stream_max_deliv } else { 3 };
            while !claimed && !io_err {
                out_ents.clear();
                gfork_kv::kv_scan_range(kv, scan_lo[..], hi[..], 1024, out_ents);
                if out_ents.len == 0 { break; }
                var last_seq: u64 = 0;
                var saw_seq = false;
                for ei in out_ents {
                    var ek_buf: u8[>..] = [];
                    ek_buf.append(gfork_kv::entry_key(kv, ei));
                    var sp = pfx_len;
                    let eseq, ok_s = gfork_kv::tuple_decode_u64(ek_buf[..], sp);
                    if !ok_s || eseq > 0xFFFFFFFF { continue; }
                    last_seq = eseq;
                    saw_seq = true;
                    let seq32 = eseq as! u32;
                    if (has_ack && pac::pac_contains(ack_pac, seq32)) || (has_dlq && pac::pac_contains(dlq_pac, seq32)) {
                        continue;
                    }
                    var lkey: u8[>..] = [];
                    wire_stream_lease_key(key, grp, eseq, lkey);
                    sc.val_tmp.clear();
                    let lf, liok = gfork_kv::kv_get(kv, core, dev, s, lkey[..], sc.val_tmp);
                    if !liok { io_err = true; break; }
                    var fence: u64 = 1;
                    var deliv: u32 = 1;
                    if lf && sc.val_tmp.len == 20 {
                        let prev_fence = binary::u64le(sc.val_tmp[..], 0);
                        let until_ms = binary::u64le(sc.val_tmp[..], 8);
                        let prev_deliv = binary::u32le(sc.val_tmp[..], 16);
                        if now_ms < until_ms { continue; }
                        if prev_deliv >= max_deliv {
                            if !pac::pac_wire_apply(dlq_raw, pac::PAC_DELTA_ADD, seq32) { io_err = true; break; }
                            var dbatch = gfork_kv::KvBatch {};
                            gfork_kv::batch_put(dbatch, dlq_k[..], dlq_raw[..]);
                            gfork_kv::batch_del(dbatch, lkey[..]);
                            let _, ok_dlq = gfork_kv::kv_batch_commit(kv, core, dev, s, dbatch);
                            if !ok_dlq { io_err = true; break; }
                            if !pac::pac_decode(dlq_raw[..], dlq_pac) { io_err = true; break; }
                            has_dlq = true;
                            continue;
                        }
                        fence = prev_fence + 1;
                        deliv = prev_deliv + 1;
                    }
                    var mval: u8[>..] = [];
                    let mf, miok = gfork_kv::kv_get(kv, core, dev, s, ek_buf[..], mval);
                    if !miok { io_err = true; break; }
                    if !mf || mval.len > MAX_WIRE_VAL - 20 { continue; }
                    let vis_until: u64 = if vis_ms > 0xFFFFFFFFFFFFFFFF - now_ms { 0xFFFFFFFFFFFFFFFF } else { now_ms + vis_ms };
                    var lbuf: u8[20] = [0; 20];
                    binary::put_u64le(lbuf[..], 0, fence);
                    binary::put_u64le(lbuf[..], 8, vis_until);
                    binary::put_u32le(lbuf[..], 16, deliv);
                    let lsn_c, ok_c = gfork_kv::kv_put(kv, core, dev, s, lkey[..], lbuf[..]);
                    if !ok_c { io_err = true; break; }
                    var resp_b: u8[>..] = [];
                    binary::write_u64le(resp_b, eseq);
                    binary::write_u64le(resp_b, fence);
                    binary::write_u32le(resp_b, deliv);
                    resp_b.append(mval[..]);
                    encode_resp(ST_OK, req_id, lsn_c, resp_b[..], tx);
                    claimed = true;
                    break;
                }
                if claimed || io_err || out_ents.len < 1024 || !saw_seq || last_seq >= 0xFFFFFFFF { break; }
                scan_lo.clear();
                scan_lo.append(lo_base[..]);
                gfork_kv::tuple_append_u64(scan_lo, last_seq + 1);
            }
            if io_err { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); }
            else if !claimed { encode_resp(ST_NOT_FOUND, req_id, kv.global_lsn, "", tx); }
        } else if op == OP_STREAM_ACK {
            // Stage 53B: Non-destructive fence-checked PAC ack (preserves immutable `0x04` stream log for replay/multi-group!).
            if !kv.cfg.ordered || key.len == 0 || key.len > 256 || val.len < 16 {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_ACK_REQ", tx);
                continue;
            }
            let grp, ok_grp = wire_stream_group_parse(val, 16);
            if !ok_grp { encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_ACK_REQ", tx); continue; }
            let eseq = binary::u64le(val, 0);
            let want_fence = binary::u64le(val, 8);
            if eseq > 0xFFFFFFFF { encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_ACK_REQ", tx); continue; }
            var lkey: u8[>..] = [];
            wire_stream_lease_key(key, grp, eseq, lkey);
            sc.val_tmp.clear();
            let lf, liok = gfork_kv::kv_get(kv, core, dev, s, lkey[..], sc.val_tmp);
            if !liok { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); continue; }
            if !lf || sc.val_tmp.len != 20 || binary::u64le(sc.val_tmp[..], 0) != want_fence {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "FENCE_MISMATCH", tx);
                continue;
            }
            var ack_k: u8[>..] = []; wire_stream_pac_key('A', key, grp, ack_k);
            var ack_raw: u8[>..] = [];
            let _, iok_a = gfork_kv::kv_get(kv, core, dev, s, ack_k[..], ack_raw);
            if !iok_a { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); continue; }
            if !pac::pac_wire_apply(ack_raw, pac::PAC_DELTA_ADD, eseq as! u32) {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "CORRUPT_PAC", tx);
                continue;
            }
            var batch = gfork_kv::KvBatch {};
            gfork_kv::batch_del(batch, lkey[..]);
            gfork_kv::batch_put(batch, ack_k[..], ack_raw[..]);
            let lsn_a, ok_a = gfork_kv::kv_batch_commit(kv, core, dev, s, batch);
            if ok_a { encode_resp(ST_OK, req_id, lsn_a, "", tx); }
            else { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); }
        } else if op == OP_STREAM_NACK || op == OP_STREAM_EXTEND {
            if !kv.cfg.ordered || key.len == 0 || key.len > 256 || val.len < 24 {
                encode_resp(ST_ERR, req_id, kv.global_lsn, if op == OP_STREAM_EXTEND { "BAD_EXTEND_REQ" } else { "BAD_NACK_REQ" }, tx);
                continue;
            }
            let grp, ok_grp = wire_stream_group_parse(val, 24);
            if !ok_grp {
                encode_resp(ST_ERR, req_id, kv.global_lsn, if op == OP_STREAM_EXTEND { "BAD_EXTEND_REQ" } else { "BAD_NACK_REQ" }, tx);
                continue;
            }
            let eseq = binary::u64le(val, 0);
            let want_fence = binary::u64le(val, 8);
            let vis_at_ms = binary::u64le(val, 16);
            var lkey: u8[>..] = [];
            wire_stream_lease_key(key, grp, eseq, lkey);
            sc.val_tmp.clear();
            let lf, liok = gfork_kv::kv_get(kv, core, dev, s, lkey[..], sc.val_tmp);
            if !liok { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); continue; }
            if !lf || sc.val_tmp.len != 20 || binary::u64le(sc.val_tmp[..], 0) != want_fence {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "FENCE_MISMATCH", tx);
                continue;
            }
            let prev_deliv = binary::u32le(sc.val_tmp[..], 16);
            var lbuf: u8[20] = [0; 20];
            binary::put_u64le(lbuf[..], 0, want_fence);
            binary::put_u64le(lbuf[..], 8, vis_at_ms);
            binary::put_u32le(lbuf[..], 16, prev_deliv);
            let lsn_n, ok_n = gfork_kv::kv_put(kv, core, dev, s, lkey[..], lbuf[..]);
            if ok_n { encode_resp(ST_OK, req_id, lsn_n, "", tx); }
            else { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); }
        } else if op == OP_STREAM_DLQ {
            if !kv.cfg.ordered || key.len == 0 || key.len > 256 {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_DLQ_REQ", tx);
                continue;
            }
            let sub_op: u8 = if val.len > 0 { val[0] } else { 0 };
            let grp, ok_grp = wire_stream_group_parse(val, 1);
            if !ok_grp || sub_op > 1 { encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_DLQ_REQ", tx); continue; }
            var dlq_k: u8[>..] = []; wire_stream_pac_key('D', key, grp, dlq_k);
            var dlq_raw: u8[>..] = [];
            let has_dlq, iok_d = gfork_kv::kv_get(kv, core, dev, s, dlq_k[..], dlq_raw);
            if !iok_d { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); continue; }
            var dlq_pac = pac::Pac {};
            if has_dlq && dlq_raw.len > 0 && !pac::pac_decode(dlq_raw[..], dlq_pac) {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "CORRUPT_PAC", tx); continue;
            }
            var ids: u32[>..] = [];
            if has_dlq && dlq_raw.len > 0 { pac::pac_to_u32s(dlq_pac, ids); }
            if sub_op == 0 {
                var ob: u8[>..] = [];
                for id in ids { binary::write_u32le(ob, id); }
                encode_resp(ST_OK, req_id, kv.global_lsn, ob[..], tx);
            } else {
                // P1-6: Chunk DLQ lease deletions at `WORKER_RING_CAP` and delete `dlq_k` in final chunk!
                var rbatch = gfork_kv::KvBatch {};
                var lsn_r = kv.global_lsn;
                var ok_r = true;
                for id in ids {
                    var lk: u8[>..] = [];
                    wire_stream_lease_key(key, grp, id as u64, lk);
                    gfork_kv::batch_del(rbatch, lk[..]);
                    if rbatch.ops.len >= gfork_core::WORKER_RING_CAP - 1 {
                        let lc, okc = gfork_kv::kv_batch_commit(kv, core, dev, s, rbatch);
                        rbatch.ops.clear();
                        rbatch.buf.clear();
                        if !okc { ok_r = false; break; }
                        lsn_r = lc;
                    }
                }
                if ok_r {
                    gfork_kv::batch_del(rbatch, dlq_k[..]);
                    let lf, okf = gfork_kv::kv_batch_commit(kv, core, dev, s, rbatch);
                    if !okf { ok_r = false; } else { lsn_r = lf; }
                }
                var c4: u8[4] = [0; 4];
                binary::put_u32le(c4[..], 0, ids.len as! u32);
                if ok_r { encode_resp(ST_OK, req_id, lsn_r, c4[..], tx); }
                else { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); }
            }
        } else if op == OP_CRDT_SYNC {
            if key.len == 0 || key.len > 256 || val.len == 0 {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_CRDT_SYNC", tx);
                continue;
            }
            var ckey: u8[>..] = [];
            ckey.push(0x06);
            ckey.append(key);
            sc.val_tmp.clear();
            let cf, ciok = gfork_kv::kv_get(kv, core, dev, s, ckey[..], sc.val_tmp);
            if !ciok { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); continue; }
            var merged: u8[>..] = [];
            var ok_sync = false;
            if val[0] == 0x03 && val.len >= 5 {
                // Stage 53B (Seam #1, P0-9): Parse `[0x03][obj_id_len:u32le][obj_id][crdt_payload]`, verify `old_obj_id == new_obj_id`,
                // and merge `crdt_payload` strictly via `wire_crdt_sync_merge` (fail closed on non-CRDT/corrupt payloads!).
                let olen = binary::u32le(val, 1) as i64;
                if olen > 0 && 5 + olen <= val.len && (!cf || (sc.val_tmp.len >= 5 && sc.val_tmp[0] == 0x03)) {
                    let new_oid = val[5..5 + olen];
                    let new_pay = val[5 + olen..];
                    if !cf {
                        if new_pay.len == 0 {
                            merged.append(val);
                            ok_sync = true;
                        } else {
                            var mpay: u8[>..] = [];
                            if wire_crdt_sync_merge("", new_pay, mpay) {
                                merged.push(0x03);
                                binary::write_u32le(merged, olen as! u32);
                                merged.append(new_oid);
                                merged.append(mpay[..]);
                                ok_sync = true;
                            }
                        }
                    } else {
                        let old_olen = binary::u32le(sc.val_tmp[..], 1) as i64;
                        if old_olen == olen && 5 + old_olen <= sc.val_tmp.len && sc.val_tmp[5..5 + old_olen] == new_oid {
                            let old_pay = sc.val_tmp[5 + old_olen..];
                            var mpay: u8[>..] = [];
                            if new_pay.len > 0 && wire_crdt_sync_merge(old_pay, new_pay, mpay) {
                                merged.push(0x03);
                                binary::write_u32le(merged, olen as! u32);
                                merged.append(new_oid);
                                merged.append(mpay[..]);
                                ok_sync = true;
                            } else if old_pay.len == 0 && new_pay.len == 0 {
                                merged.append(val);
                                ok_sync = true;
                            }
                        }
                    }
                }
            } else {
                ok_sync = wire_crdt_sync_merge(if cf { sc.val_tmp[..] } else { "" }, val, merged);
            }
            if !ok_sync || merged.len > MAX_WIRE_VAL {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_CRDT_FRAME", tx);
                continue;
            }
            let lsn_s, ok_m = gfork_kv::kv_put(kv, core, dev, s, ckey[..], merged[..]);
            if ok_m { encode_resp(ST_OK, req_id, lsn_s, merged[..], tx); }
            else { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); }
        } else if op == OP_SCAN_RANGE {
            if !kv.cfg.ordered || val.len < 8 {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_SCAN_REQ", tx);
                continue;
            }
            let hi_len = binary::u32le(val, 0) as i64;
            if hi_len < 0 || 8 + hi_len != val.len {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_SCAN_REQ", tx);
                continue;
            }
            let raw_hi = val[4..4 + hi_len];
            let max_n = min(4096, max(1, binary::u32le(val, 4 + hi_len) as i64));
            var hi_scoped: u8[>..] = [];
            if scope_key {
                if raw_hi.len > 0 { wire_scope_tenant_key(req_tenant, raw_hi, hi_scoped); }
                else {
                    var tp: u8[>..] = []; wire_tenant_prefix(req_tenant, tp);
                    gfork_kv::tuple_subspace_end(tp[..], hi_scoped);
                }
            } else if raw_hi.len > 0 {
                hi_scoped.append(raw_hi);
            }
            var out_ents: i64[>..] = [];
            gfork_kv::kv_scan_range(kv, key, hi_scoped[..], max_n, out_ents);
            var sbody: u8[>..] = [];
            binary::write_u32le(sbody, 0);
            var written_cnt: u32 = 0;
            var io_err = false;
            for ei in out_ents {
                let ek = gfork_kv::entry_key(kv, ei);
                if wire_is_reserved_key(ek) { continue; }
                sc.val_tmp.clear();
                let found, iok = gfork_kv::kv_get(kv, core, dev, s, ek, sc.val_tmp);
                if !iok { io_err = true; break; }
                if !found { continue; }
                let out_ek = if scope_key && ek.len >= 19 { ek[19..] } else { ek };
                if 8 + out_ek.len + sc.val_tmp.len > MAX_WIRE_VAL - sbody.len { break; }
                binary::write_u32le(sbody, out_ek.len as! u32);
                sbody.append(out_ek);
                binary::write_u32le(sbody, sc.val_tmp.len as! u32);
                sbody.append(sc.val_tmp[..]);
                written_cnt += 1;
            }
            if io_err { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); }
            else {
                binary::put_u32le(sbody[..], 0, written_cnt);
                encode_resp(ST_OK, req_id, kv.global_lsn, sbody[..], tx);
            }
        } else if op == OP_RANGE_DEL {
            if !kv.cfg.ordered || key.len == 0 || val.len == 0 || wire_is_reserved_key(raw_key) || wire_is_reserved_key(val) {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_RDEL_REQ", tx);
                continue;
            }
            var end_scoped: u8[>..] = [];
            if scope_key { wire_scope_tenant_key(req_tenant, val, end_scoped); } else { end_scoped.append(val); }
            if binary::bytes_cmp(key, end_scoped[..]) >= 0 {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_RDEL_REQ", tx);
                continue;
            }
            // P1-6: Paginate range deletion in bounded `WORKER_RING_CAP` chunks until `[key, end_scoped)` is drained!
            var out_ents: i64[>..] = [];
            var del_cnt: u64 = 0;
            var rlsn = kv.global_lsn;
            var ok_rd = true;
            while ok_rd {
                out_ents.clear();
                gfork_kv::kv_scan_range(kv, key, end_scoped[..], gfork_core::WORKER_RING_CAP, out_ents);
                var dbatch = gfork_kv::KvBatch {};
                var page_del: i64 = 0;
                for ei in out_ents {
                    let ek = gfork_kv::entry_key(kv, ei);
                    if wire_is_reserved_key(ek) { continue; }
                    gfork_kv::batch_del(dbatch, ek);
                    page_del += 1;
                }
                if page_del == 0 { break; }
                let l, ok = gfork_kv::kv_batch_commit(kv, core, dev, s, dbatch);
                if !ok { ok_rd = false; break; }
                rlsn = l;
                del_cnt += page_del as! u64;
                if out_ents.len < gfork_core::WORKER_RING_CAP { break; }
            }
            if ok_rd {
                var r8: u8[8] = [0; 8];
                binary::put_u64le(r8[..], 0, del_cnt);
                encode_resp(ST_OK, req_id, rlsn, r8[..], tx);
            } else {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx);
            }
        } else if op == OP_IMMU_SET {
            if key.len == 0 || wire_is_reserved_key(raw_key) {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_IMMU_REQ", tx);
                continue;
            }
            var ck: u8[>..] = []; wire_immu_count_key(ck);
            var cv: u8[>..] = [];
            let cf, ciok = gfork_kv::kv_get(kv, core, dev, s, ck[..], cv);
            if !ciok { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); continue; }
            let leaf_idx: u64 = if cf && cv.len == 8 { binary::u64le(cv[..], 0) } else { 0 };
            var lpre: u8[>..] = [];
            binary::write_u32le(lpre, key.len as! u32);
            lpre.append(key);
            binary::write_u32le(lpre, val.len as! u32);
            lpre.append(val);
            let leaf_dig = blake3::hash(lpre[..]);
            var lk: u8[>..] = []; wire_immu_leaf_key(leaf_idx, lk);
            var ncnt: u8[8] = [0; 8]; binary::put_u64le(ncnt[..], 0, leaf_idx + 1);
            var ib = gfork_kv::KvBatch {};
            gfork_kv::batch_put(ib, key, val);
            gfork_kv::batch_put(ib, lk[..], leaf_dig[..]);
            gfork_kv::batch_put(ib, ck[..], ncnt[..]);
            let ilsn, iok = gfork_kv::kv_batch_commit(kv, core, dev, s, ib);
            if !iok { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); continue; }
            var mlog = merkle_log::MerkleLog {};
            let _, bok = wire_immu_build_log(kv, core, dev, s, mlog);
            if !bok { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); continue; }
            let mroot = merkle_log::root(mlog);
            var resp: u8[>..] = [];
            binary::write_u64le(resp, ilsn);
            binary::write_u64le(resp, leaf_idx);
            resp.append(mroot[..]);
            encode_resp(ST_OK, req_id, ilsn, resp[..], tx);
        } else if op == OP_IMMU_GET {
            if key.len == 0 || wire_is_reserved_key(raw_key) {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_IMMU_REQ", tx);
                continue;
            }
            sc.val_tmp.clear();
            let found, iok = gfork_kv::kv_get(kv, core, dev, s, key, sc.val_tmp);
            if !iok { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); continue; }
            if !found { encode_resp(ST_NOT_FOUND, req_id, kv.global_lsn, "", tx); continue; }
            var mlog = merkle_log::MerkleLog {};
            let _, bok = wire_immu_build_log(kv, core, dev, s, mlog);
            if !bok { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); continue; }
            let mroot = merkle_log::root(mlog);
            if sc.val_tmp.len > MAX_WIRE_VAL - 40 {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "FRAME_TOO_LARGE", tx);
                continue;
            }
            var resp: u8[>..] = [];
            binary::write_u64le(resp, kv.global_lsn);
            resp.append(mroot[..]);
            resp.append(sc.val_tmp[..]);
            encode_resp(ST_OK, req_id, kv.global_lsn, resp[..], tx);
        } else if op == OP_IMMU_CHECKPOINT {
            var mlog = merkle_log::MerkleLog {};
            let cnt, bok = wire_immu_build_log(kv, core, dev, s, mlog);
            if !bok { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); continue; }
            var akmt = merkle_log::AkmtTree {};
            let sroot, aok = wire_immu_build_akmt(kv, core, dev, s, akmt);
            if !aok { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); continue; }
            let mroot = merkle_log::root(mlog);
            var msg: u8[>..] = [];
            wire_immu_checkpoint_msg(cnt, kv.global_lsn, mroot, sroot, msg);
            var sig: u8[>..] = [];
            if sc.has_immu_key {
                let _ = tls_crypto::ed25519_sign_raw(sc.immu_ed_sk[..], msg[..], sig);
            }
            if sig.len != 64 { sig.clear(); sig.resize(64, 0); }
            var resp: u8[>..] = [];
            binary::write_u64le(resp, cnt);
            binary::write_u64le(resp, kv.global_lsn);
            resp.append(mroot[..]);
            resp.append(sroot[..]);
            resp.append(sig[..]);
            resp.append(sc.immu_ed_pk[..]);
            encode_resp(ST_OK, req_id, kv.global_lsn, resp[..], tx);
        } else if op == OP_IMMU_INCLUSION {
            if val.len != 16 { encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_IMMU_REQ", tx); continue; }
            let leaf_idx = binary::u64le(val, 0) as i64;
            let tree_sz = binary::u64le(val, 8) as i64;
            var mlog = merkle_log::MerkleLog {};
            let _, bok = wire_immu_build_log(kv, core, dev, s, mlog);
            if !bok { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); continue; }
            var proof: u8[32][>..] = [];
            if !merkle_log::prove_inclusion(mlog, leaf_idx, tree_sz, proof) {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "PROOF_FAIL", tx);
                continue;
            }
            var resp: u8[>..] = [];
            binary::write_u32le(resp, proof.len as! u32);
            for h in proof { resp.append(h[..]); }
            encode_resp(ST_OK, req_id, kv.global_lsn, resp[..], tx);
        } else if op == OP_IMMU_CONSISTENCY {
            if val.len != 16 { encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_IMMU_REQ", tx); continue; }
            let old_sz = binary::u64le(val, 0) as i64;
            let new_sz = binary::u64le(val, 8) as i64;
            var mlog = merkle_log::MerkleLog {};
            let _, bok = wire_immu_build_log(kv, core, dev, s, mlog);
            if !bok { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); continue; }
            var proof: u8[32][>..] = [];
            if !merkle_log::prove_consistency(mlog, old_sz, new_sz, proof) {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "PROOF_FAIL", tx);
                continue;
            }
            var resp: u8[>..] = [];
            binary::write_u32le(resp, proof.len as! u32);
            for h in proof { resp.append(h[..]); }
            encode_resp(ST_OK, req_id, kv.global_lsn, resp[..], tx);
        } else if op == OP_IMMU_NONEXIST {
            if key.len == 0 || wire_is_reserved_key(raw_key) {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_IMMU_REQ", tx);
                continue;
            }
            var akmt = merkle_log::AkmtTree {};
            let sroot, aok = wire_immu_build_akmt(kv, core, dev, s, akmt);
            if !aok { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); continue; }
            var nep = merkle_log::AkmtNonExistProof {};
            if !merkle_log::akmt_prove_non_existence(akmt, key, nep) {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "KEY_EXISTS", tx);
                continue;
            }
            var resp: u8[>..] = [];
            resp.append(sroot[..]);
            resp.push(if nep.has_pred { 1 } else { 0 });
            resp.push(if nep.has_succ { 1 } else { 0 });
            binary::write_u32le(resp, nep.pred.key.len as! u32);
            if nep.pred.key.len > 0 { resp.append(nep.pred.key[..]); }
            binary::write_u32le(resp, nep.succ.key.len as! u32);
            if nep.succ.key.len > 0 { resp.append(nep.succ.key[..]); }
            encode_resp(ST_OK, req_id, kv.global_lsn, resp[..], tx);
        } else if op == OP_IMMU_RANGE {
            if !kv.cfg.ordered || val.len < 8 {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_IMMU_REQ", tx);
                continue;
            }
            let hi_len = binary::u32le(val, 0) as i64;
            if hi_len < 0 || 8 + hi_len != val.len {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_IMMU_REQ", tx);
                continue;
            }
            let hi_k = val[4..4 + hi_len];
            let max_n = min(1024, max(1, binary::u32le(val, 4 + hi_len) as i64));
            var akmt = merkle_log::AkmtTree {};
            let sroot, aok = wire_immu_build_akmt(kv, core, dev, s, akmt);
            if !aok { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); continue; }
            var out_ents: i64[>..] = [];
            gfork_kv::kv_scan_range(kv, key, hi_k, max_n, out_ents);
            var resp: u8[>..] = [];
            resp.append(sroot[..]);
            let cnt_off = resp.len;
            binary::write_u32le(resp, 0);
            var written_cnt: u32 = 0;
            for ei in out_ents {
                let ek = gfork_kv::entry_key(kv, ei);
                if wire_is_reserved_key(ek) { continue; }
                sc.val_tmp.clear();
                let found, iok = gfork_kv::kv_get(kv, core, dev, s, ek, sc.val_tmp);
                if !iok || !found { continue; }
                if resp.len + 8 + ek.len + sc.val_tmp.len > MAX_WIRE_VAL { break; }
                binary::write_u32le(resp, ek.len as! u32); resp.append(ek);
                binary::write_u32le(resp, sc.val_tmp.len as! u32); resp.append(sc.val_tmp[..]);
                written_cnt += 1;
            }
            binary::put_u32le(resp[..], cnt_off, written_cnt);
            encode_resp(ST_OK, req_id, kv.global_lsn, resp[..], tx);
        } else if op == OP_IMMU_COSIGN {
            // VSR f+1 quorum checkpoint cosign verification:
            // val = `[tree_size:8][lsn:8][mmr_root:32][state_root:32][min_quorum:4][n_sigs:4]([pk:32][sig:64])*`
            if val.len < 88 { encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_COSIGN_REQ", tx); continue; }
            let c_sz = binary::u64le(val, 0);
            let c_lsn = binary::u64le(val, 8);
            var cmr: u8[32] = [0; 32]; copy_from(cmr[..], val[16..48]);
            var csr: u8[32] = [0; 32]; copy_from(csr[..], val[48..80]);
            let min_q = binary::u32le(val, 80);
            let n_sigs = binary::u32le(val, 84) as i64;
            if min_q == 0 || n_sigs < (min_q as i64) || n_sigs > 32 || 88 + n_sigs * 96 != val.len {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_COSIGN_REQ", tx);
                continue;
            }
            if sc.immu_trusted_pks.len > 0 && (sc.immu_trusted_pks.len % 32) != 0 {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_TRUST_LIST", tx);
                continue;
            }
            var msg: u8[>..] = [];
            wire_immu_checkpoint_msg(c_sz, c_lsn, cmr, csr, msg);
            var valid_cnt: u32 = 0;
            for si in 0..n_sigs {
                let pk_o = 88 + si * 96;
                let pk = val[pk_o..pk_o + 32];
                let sg = val[pk_o + 32..pk_o + 96];
                // P1-5: Enforce trusted VSR validator allowlist whenever `immu_trusted_pks` is configured!
                if sc.immu_trusted_pks.len > 0 {
                    var trusted = false;
                    var ti: i64 = 0;
                    while ti + 32 <= sc.immu_trusted_pks.len {
                        if crypto::ct_eq(pk, sc.immu_trusted_pks[ti..ti + 32]) { trusted = true; break; }
                        ti += 32;
                    }
                    if !trusted { continue; }
                }
                // Reject duplicate signer public keys (Sybil quorum defense!)
                var dup_pk = false;
                for pj in 0..si {
                    let pj_o = 88 + pj * 96;
                    if crypto::ct_eq(pk, val[pj_o..pj_o + 32]) { dup_pk = true; break; }
                }
                if dup_pk { continue; }
                if tls_crypto::ed25519_verify_raw(pk, msg[..], sg) == 1 { valid_cnt += 1; }
            }
            if valid_cnt < min_q {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "QUORUM_FAIL", tx);
                continue;
            }
            var r4: u8[4] = [0; 4]; binary::put_u32le(r4[..], 0, valid_cnt);
            encode_resp(ST_OK, req_id, kv.global_lsn, r4[..], tx);
        } else if op == OP_SCATTER_OP {
            if !kv.cfg.ordered || val.len != 5 || val[0] > 2 {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_SCATTER_REQ", tx);
                continue;
            }
            let agg_op = val[0];
            let max_n = min(4096, max(1, binary::u32le(val, 1) as i64));
            var hi: u8[>..] = [];
            if key.len > 0 {
                gfork_kv::tuple_subspace_end(key, hi);
            }
            var out_ents: i64[>..] = [];
            gfork_kv::kv_scan_range(kv, key, hi[..], max_n, out_ents);
            var cnt: u64 = 0;
            var written_cnt: u32 = 0;
            var sum_v: u64 = 0;
            var sbody: u8[>..] = [];
            if agg_op == 2 { binary::write_u32le(sbody, 0); }
            var io_err = false;
            for ei in out_ents {
                let ek = gfork_kv::entry_key(kv, ei);
                if wire_is_reserved_key(ek) { continue; }
                if agg_op == 1 || agg_op == 2 {
                    sc.val_tmp.clear();
                    let found, iok = gfork_kv::kv_get(kv, core, dev, s, ek, sc.val_tmp);
                    if !iok { io_err = true; break; }
                    if !found { continue; }
                    cnt += 1;
                    if agg_op == 1 && sc.val_tmp.len >= 8 {
                        sum_v = sum_v + binary::u64le(sc.val_tmp[..], 0);
                    } else if agg_op == 2 {
                        let out_ek = if scope_key && ek.len >= 19 { ek[19..] } else { ek };
                        if 8 + out_ek.len + sc.val_tmp.len > MAX_WIRE_VAL - sbody.len { break; }
                        binary::write_u32le(sbody, out_ek.len as! u32);
                        sbody.append(out_ek);
                        binary::write_u32le(sbody, sc.val_tmp.len as! u32);
                        sbody.append(sc.val_tmp[..]);
                        written_cnt += 1;
                    }
                } else {
                    cnt += 1;
                }
            }
            if io_err {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx);
            } else if agg_op == 2 {
                binary::put_u32le(sbody[..], 0, written_cnt);
                encode_resp(ST_OK, req_id, kv.global_lsn, sbody[..], tx);
            } else {
                var r16: u8[16] = [0; 16];
                binary::put_u64le(r16[..], 0, cnt);
                binary::put_u64le(r16[..], 8, sum_v);
                encode_resp(ST_OK, req_id, kv.global_lsn, r16[..], tx);
            }
        } else if op == OP_BIT_SET {
            if key.len == 0 || val.len != 5 || wire_is_reserved_key(key) {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_BIT_REQ", tx);
                continue;
            }
            let bit_id = binary::u32le(val, 0);
            let dop = if val[4] != 0 { pac::PAC_DELTA_ADD } else { pac::PAC_DELTA_DEL };
            var bkey: u8[>..] = []; bkey.push(0x07); bkey.append(key);
            sc.val_tmp.clear();
            let bf, biok = gfork_kv::kv_get(kv, core, dev, s, bkey[..], sc.val_tmp);
            if !biok { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); continue; }
            var chk_p = pac::Pac {};
            if bf && !pac::pac_decode(sc.val_tmp[..], chk_p) {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "CORRUPT_PAC", tx);
                continue;
            }
            let prev: u8 = if bf && pac::pac_contains(chk_p, bit_id) { 1 } else { 0 };
            let changed = pac::pac_wire_apply(sc.val_tmp, dop, bit_id);
            var blsn = kv.global_lsn;
            var bok = true;
            if changed || !bf {
                blsn, bok = gfork_kv::kv_put(kv, core, dev, s, bkey[..], sc.val_tmp[..]);
            }
            if bok {
                let r1: u8[1] = [prev];
                encode_resp(ST_OK, req_id, blsn, r1[..], tx);
            } else {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx);
            }
        } else if op == OP_BIT_GET || op == OP_BIT_COUNT {
            if key.len == 0 || (op == OP_BIT_GET && val.len != 4) || wire_is_reserved_key(key) {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_BIT_REQ", tx);
                continue;
            }
            var bkey: u8[>..] = []; bkey.push(0x07); bkey.append(key);
            sc.val_tmp.clear();
            let bf, biok = gfork_kv::kv_get(kv, core, dev, s, bkey[..], sc.val_tmp);
            if !biok { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); continue; }
            var chk_p = pac::Pac {};
            if bf && !pac::pac_decode(sc.val_tmp[..], chk_p) {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "CORRUPT_PAC", tx);
                continue;
            }
            if op == OP_BIT_GET {
                let bit_v: u8 = if bf && pac::pac_contains(chk_p, binary::u32le(val, 0)) { 1 } else { 0 };
                let r1: u8[1] = [bit_v];
                encode_resp(ST_OK, req_id, kv.global_lsn, r1[..], tx);
            } else {
                var r8: u8[8] = [0; 8];
                binary::put_u64le(r8[..], 0, if bf { pac::pac_card(chk_p) as! u64 } else { 0 });
                encode_resp(ST_OK, req_id, kv.global_lsn, r8[..], tx);
            }
        } else if op == OP_BIT_OP {
            if key.len == 0 || val.len < 5 || val[0] > 3 || wire_is_reserved_key(key) {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_BIT_REQ", tx);
                continue;
            }
            let bop = val[0] as i64;
            let k1_len = binary::u32le(val, 1) as i64;
            if k1_len <= 0 || 5 + k1_len >= val.len {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_BIT_REQ", tx);
                continue;
            }
            let raw_k1 = val[5..5 + k1_len];
            let raw_k2 = val[5 + k1_len..val.len];
            if wire_is_reserved_key(raw_k1) || wire_is_reserved_key(raw_k2) {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_BIT_REQ", tx);
                continue;
            }
            var bk1: u8[>..] = []; bk1.push(0x07);
            var bk2: u8[>..] = []; bk2.push(0x07);
            if scope_key {
                var tp: u8[>..] = [];
                wire_tenant_prefix(req_tenant, tp);
                bk1.append(tp[..]); bk1.append(raw_k1);
                bk2.append(tp[..]); bk2.append(raw_k2);
            } else {
                bk1.append(raw_k1);
                bk2.append(raw_k2);
            }
            var bkd: u8[>..] = []; bkd.push(0x07); bkd.append(key);
            var w1: u8[>..] = [];
            var w2: u8[>..] = [];
            let f1, iok1 = gfork_kv::kv_get(kv, core, dev, s, bk1[..], w1);
            let f2, iok2 = gfork_kv::kv_get(kv, core, dev, s, bk2[..], w2);
            if !iok1 || !iok2 { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); continue; }
            var enc: u8[>..] = [];
            if !pac::pac_wire_binop(if f1 { w1[..] } else { "" }, if f2 { w2[..] } else { "" }, bop, enc) {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "CORRUPT_PAC", tx);
                continue;
            }
            let blsn, bok = gfork_kv::kv_put(kv, core, dev, s, bkd[..], enc[..]);
            if bok {
                var r8: u8[8] = [0; 8];
                binary::put_u64le(r8[..], 0, pac::pac_wire_card(enc[..]) as! u64);
                encode_resp(ST_OK, req_id, blsn, r8[..], tx);
            } else {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx);
            }
        } else if op == OP_DOC_PUT {
            if key.len == 0 || val.len == 0 || wire_is_reserved_key(key) {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_DOC_REQ", tx);
                continue;
            }
            var jbin: u8[>..] = [];
            let _, already_jb = json::jsonb_root_val(val);
            if already_jb {
                jbin.append(val);
            } else if !json::jsonb_encode(val, jbin) {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_JSON", tx);
                continue;
            }
            var dkey: u8[>..] = []; dkey.push(0x08); dkey.append(key);
            let dlsn, dok = gfork_kv::kv_put(kv, core, dev, s, dkey[..], jbin[..]);
            if dok { encode_resp(ST_OK, req_id, dlsn, "OK", tx); }
            else { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); }
        } else if op == OP_DOC_GET {
            if key.len == 0 || wire_is_reserved_key(key) {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_DOC_REQ", tx);
                continue;
            }
            var dkey: u8[>..] = []; dkey.push(0x08); dkey.append(key);
            sc.val_tmp.clear();
            let df, diok = gfork_kv::kv_get(kv, core, dev, s, dkey[..], sc.val_tmp);
            if !diok { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); continue; }
            if !df { encode_resp(ST_NOT_FOUND, req_id, kv.global_lsn, "", tx); continue; }
            var jtxt: u8[>..] = [];
            if val.len == 0 {
                if !json::jsonb_decode(sc.val_tmp[..], jtxt) {
                    encode_resp(ST_ERR, req_id, kv.global_lsn, "CORRUPT_DOC", tx);
                    continue;
                }
                encode_resp(ST_OK, req_id, kv.global_lsn, jtxt[..], tx);
            } else {
                let sub_v, found_p = json::jsonb_get_path(sc.val_tmp[..], val);
                if !found_p {
                    encode_resp(ST_NOT_FOUND, req_id, kv.global_lsn, "", tx);
                } else if !json::jsonb_decode_val(sub_v, 0, jtxt) {
                    encode_resp(ST_ERR, req_id, kv.global_lsn, "CORRUPT_DOC", tx);
                } else {
                    encode_resp(ST_OK, req_id, kv.global_lsn, jtxt[..], tx);
                }
            }
        } else if op == OP_DOC_PATCH {
            if key.len == 0 || val.len == 0 || wire_is_reserved_key(key) {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_DOC_REQ", tx);
                continue;
            }
            var pbin: u8[>..] = [];
            let _, already_p = json::jsonb_root_val(val);
            if already_p { pbin.append(val); }
            else if !json::jsonb_encode(val, pbin) {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_JSON", tx);
                continue;
            }
            var dkey: u8[>..] = []; dkey.push(0x08); dkey.append(key);
            let plsn, pok = gfork_kv::kv_patch_jsonb(kv, core, dev, s, dkey[..], pbin[..], false, 0, "");
            if pok { encode_resp(ST_OK, req_id, plsn, "OK", tx); }
            else { encode_resp(ST_ERR, req_id, kv.global_lsn, "PATCH_FAIL", tx); }
        } else if op == OP_GRAPH_EDGE {
            if key.len == 0 || val.len != 9 || wire_is_reserved_key(key) {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_GRAPH_REQ", tx);
                continue;
            }
            let u_id = binary::u32le(val, 0);
            let v_id = binary::u32le(val, 4);
            let dop = if val[8] != 0 { pac::PAC_DELTA_ADD } else { pac::PAC_DELTA_DEL };
            var ek1: u8[>..] = []; ek1.push(0x09); format(ek1, key, ":", u_id);
            var ek2: u8[>..] = []; ek2.push(0x09); format(ek2, key, ":", v_id);
            var w1: u8[>..] = [];
            var w2: u8[>..] = [];
            let _, ok1 = gfork_kv::kv_get(kv, core, dev, s, ek1[..], w1);
            let _, ok2 = gfork_kv::kv_get(kv, core, dev, s, ek2[..], w2);
            if !ok1 || !ok2 { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); continue; }
            var chk1 = pac::Pac {};
            var chk2 = pac::Pac {};
            if (w1.len > 0 && !pac::pac_decode(w1[..], chk1)) || (w2.len > 0 && !pac::pac_decode(w2[..], chk2)) {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "CORRUPT_PAC", tx);
                continue;
            }
            let _ = pac::pac_wire_apply(w1, dop, v_id);
            let _ = pac::pac_wire_apply(w2, dop, u_id);
            var glsn = kv.global_lsn;
            var gok = true;
            if u_id == v_id {
                glsn, gok = gfork_kv::kv_put(kv, core, dev, s, ek1[..], w1[..]);
            } else {
                var bbuf: u8[>..] = [];
                var bops: gfork_kv::KvBatchOp[>..] = [];
                let k1o = bbuf.len; bbuf.append(ek1[..]);
                let v1o = bbuf.len; bbuf.append(w1[..]);
                bops.push(gfork_kv::KvBatchOp { is_del: false, key_off: k1o, key_len: ek1.len, val_off: v1o, val_len: w1.len });
                let k2o = bbuf.len; bbuf.append(ek2[..]);
                let v2o = bbuf.len; bbuf.append(w2[..]);
                bops.push(gfork_kv::KvBatchOp { is_del: false, key_off: k2o, key_len: ek2.len, val_off: v2o, val_len: w2.len });
                let flsn, cok = gfork_kv::kv_batch_commit_view(kv, core, dev, s, bbuf[..], bops[..]);
                glsn = flsn; gok = cok;
            }
            if gok { encode_resp(ST_OK, req_id, glsn, "OK", tx); }
            else { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); }
        } else if op == OP_GRAPH_NEIGHBORS {
            if key.len == 0 || val.len != 4 || wire_is_reserved_key(key) {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_GRAPH_REQ", tx);
                continue;
            }
            let u_id = binary::u32le(val, 0);
            var ek: u8[>..] = []; ek.push(0x09); format(ek, key, ":", u_id);
            sc.val_tmp.clear();
            let gf, giok = gfork_kv::kv_get(kv, core, dev, s, ek[..], sc.val_tmp);
            if !giok { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); continue; }
            var out_b: u8[>..] = [];
            if gf {
                var p = pac::Pac {};
                if !pac::pac_decode(sc.val_tmp[..], p) {
                    encode_resp(ST_ERR, req_id, kv.global_lsn, "CORRUPT_PAC", tx);
                    continue;
                }
                var nbrs: u32[>..] = [];
                pac::pac_to_u32s(p, nbrs);
                for nb in nbrs { binary::write_u32le(out_b, nb); }
            }
            encode_resp(ST_OK, req_id, kv.global_lsn, out_b[..], tx);
        } else if op == OP_GRAPH_WCOJ {
            if key.len == 0 || val.len < 8 || wire_is_reserved_key(key) {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_WCOJ_REQ", tx);
                continue;
            }
            let k_nodes = binary::u32le(val, 0) as i64;
            if k_nodes < 2 || k_nodes > 16 || val.len != 4 + k_nodes * 4 {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_WCOJ_REQ", tx);
                continue;
            }
            // `53C-GRAPH-JTMS-V3`: Direct `pac::pac_and` intersection (0 intermediate `pac_to_u32s` unpacks!).
            var acc = pac::Pac {};
            var have_acc = false;
            var empty_hit = false;
            var wcoj_ok = true;
            for ni in 0..k_nodes {
                let uid = binary::u32le(val, 4 + ni * 4);
                var ek: u8[>..] = []; ek.push(0x09); format(ek, key, ":", uid);
                sc.val_tmp.clear();
                let gf, giok = gfork_kv::kv_get(kv, core, dev, s, ek[..], sc.val_tmp);
                if !giok { wcoj_ok = false; break; }
                if !gf {
                    empty_hit = true;
                    continue;
                }
                var p = pac::Pac {};
                if !pac::pac_decode(sc.val_tmp[..], p) { wcoj_ok = false; break; }
                if empty_hit { continue; }
                if !have_acc {
                    pac::pac_copy(acc, p);
                    have_acc = true;
                } else {
                    pac::pac_and(acc, p, acc);
                }
                if pac::pac_is_empty(acc) { empty_hit = true; }
            }
            if !wcoj_ok { encode_resp(ST_ERR, req_id, kv.global_lsn, "WCOJ_ERR", tx); continue; }
            var out_b: u8[>..] = [];
            if have_acc && !empty_hit {
                var common: u32[>..] = [];
                pac::pac_to_u32s(acc, common);
                for id in common { binary::write_u32le(out_b, id); }
            }
            encode_resp(ST_OK, req_id, kv.global_lsn, out_b[..], tx);
        } else if op == OP_SEARCH_INDEX {
            if key.len == 0 || val.len < 5 || wire_is_reserved_key(key) {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_SEARCH_REQ", tx);
                continue;
            }
            let doc_id = binary::u32le(val, 0);
            let txt = val[4..];
            var toks: u8[>..] = [];
            var t_offs: i64[>..] = [];
            var t_lens: i64[>..] = [];
            var tp: i64 = 0;
            while tp < txt.len {
                while tp < txt.len && !wire_is_alnum(txt[tp]) { tp += 1; }
                let ts = tp;
                while tp < txt.len && wire_is_alnum(txt[tp]) { tp += 1; }
                if tp - ts >= 2 && t_offs.len < 128 {
                    let o0 = toks.len;
                    for ci in ts..tp {
                        let ch = txt[ci];
                        toks.push(if ch >= 'A' && ch <= 'Z' { ch + 32 } else { ch });
                    }
                    // Deduplicate token within same document.
                    let cur_t = toks[o0..toks.len];
                    var dup = false;
                    for k in 0..t_offs.len {
                        if toks[t_offs[k]..t_offs[k] + t_lens[k]] == cur_t { dup = true; break; }
                    }
                    if dup { toks.resize(o0, 0); }
                    else { t_offs.push(o0); t_lens.push(cur_t.len); }
                }
            }
            if t_offs.len == 0 {
                let z4: u8[4] = [0; 4];
                encode_resp(ST_OK, req_id, kv.global_lsn, z4[..], tx);
                continue;
            }
            var bbuf: u8[>..] = [];
            var bops: gfork_kv::KvBatchOp[>..] = [];
            var io_ok = true;
            var corrupt_pac = false;
            for k in 0..t_offs.len {
                let tok = toks[t_offs[k]..t_offs[k] + t_lens[k]];
                var sk: u8[>..] = []; sk.push(0x0A); format(sk, key, ":", tok);
                sc.val_tmp.clear();
                let _, giok = gfork_kv::kv_get(kv, core, dev, s, sk[..], sc.val_tmp);
                if !giok { io_ok = false; break; }
                var chk_p = pac::Pac {};
                if sc.val_tmp.len > 0 && !pac::pac_decode(sc.val_tmp[..], chk_p) { corrupt_pac = true; break; }
                let _ = pac::pac_wire_apply(sc.val_tmp, pac::PAC_DELTA_ADD, doc_id);
                let ko = bbuf.len; bbuf.append(sk[..]);
                let vo = bbuf.len; bbuf.append(sc.val_tmp[..]);
                bops.push(gfork_kv::KvBatchOp { is_del: false, key_off: ko, key_len: sk.len, val_off: vo, val_len: sc.val_tmp.len });
            }
            if corrupt_pac { encode_resp(ST_ERR, req_id, kv.global_lsn, "CORRUPT_PAC", tx); continue; }
            if !io_ok { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); continue; }
            let slsn, sok = gfork_kv::kv_batch_commit_view(kv, core, dev, s, bbuf[..], bops[..]);
            if sok {
                var r4: u8[4] = [0; 4];
                binary::put_u32le(r4[..], 0, t_offs.len as! u32);
                encode_resp(ST_OK, req_id, slsn, r4[..], tx);
            } else {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx);
            }
        } else if op == OP_SEARCH_QUERY {
            if key.len == 0 || val.len == 0 || wire_is_reserved_key(key) {
                encode_resp(ST_ERR, req_id, kv.global_lsn, "BAD_SEARCH_REQ", tx);
                continue;
            }
            var acc: u8[>..] = [];
            var have_acc = false;
            var empty_hit = false;
            var io_ok = true;
            var qp: i64 = 0;
            while qp < val.len {
                while qp < val.len && !wire_is_alnum(val[qp]) { qp += 1; }
                let qs = qp;
                while qp < val.len && wire_is_alnum(val[qp]) { qp += 1; }
                if qp - qs < 2 { continue; }
                var sk: u8[>..] = []; sk.push(0x0A); format(sk, key, ":");
                for ci in qs..qp {
                    let ch = val[ci];
                    sk.push(if ch >= 'A' && ch <= 'Z' { ch + 32 } else { ch });
                }
                sc.val_tmp.clear();
                let sf, siok = gfork_kv::kv_get(kv, core, dev, s, sk[..], sc.val_tmp);
                if !siok { io_ok = false; break; }
                if !sf { empty_hit = true; break; }
                if !have_acc {
                    acc.clear();
                    acc.append(sc.val_tmp[..]);
                    have_acc = true;
                } else {
                    var nxt: u8[>..] = [];
                    if !pac::pac_wire_binop(acc[..], sc.val_tmp[..], 1, nxt) { io_ok = false; break; }
                    acc.clear();
                    acc.append(nxt[..]);
                }
            }
            if !io_ok { encode_resp(ST_ERR, req_id, kv.global_lsn, "IO", tx); continue; }
            var out_b: u8[>..] = [];
            if have_acc && !empty_hit {
                var p = pac::Pac {};
                if !pac::pac_decode(acc[..], p) {
                    encode_resp(ST_ERR, req_id, kv.global_lsn, "CORRUPT_PAC", tx);
                    continue;
                }
                var ids: u32[>..] = [];
                pac::pac_to_u32s(p, ids);
                for id in ids { binary::write_u32le(out_b, id); }
            }
            encode_resp(ST_OK, req_id, kv.global_lsn, out_b[..], tx);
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
            let max_chunk = WAL_TAIL_MAX_CHUNK - 16;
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
            let mt_filter = sc.multi_tenant && !sc.is_peer;
            sc.val_tmp.clear();
            binary::write_u64le(sc.val_tmp, core.wal_archive_base_lsn);
            // Multi-tenant filtered tail returns `cur` (the next raw WAL offset) so consumers advance without stalling!
            binary::write_u64le(sc.val_tmp, if mt_filter { cur as! u64 } else { start_pos as! u64 });
            if take > 0 {
                if mt_filter {
                    // `53B-SEC-CLUSTER` (POL-05): Filter WAL archive frames strictly to this tenant's prefix!
                    wire_tenant_prefix(req_tenant, sc.tenant_key_tmp);
                    let tpfx = sc.tenant_key_tmp[..];
                    var fp = start_pos;
                    while fp < cur {
                        var flen: i64 = 0;
                        var fkl: i64 = 0;
                        match core.wal_archive[fp..fp + 12] {
                            #bits(_m: u32le, _op: u8, _tid: u8, kl: u16le, vl: u32le) => {
                                fkl = kl as i64;
                                flen = gfork_core::WAL_REC_HDR + fkl + (vl as i64);
                            },
                            _ => {},
                        };
                        if flen <= 0 || fp + flen > cur { break; }
                        let fkey = core.wal_archive[fp + gfork_core::WAL_REC_HDR..fp + gfork_core::WAL_REC_HDR + fkl];
                        // Match raw `t:<hex16>:`, subspace byte (`0x01..0x0A`) + `t:<hex16>:`, or tuple-tagged stream/lease key!
                        let match_raw = fkey.len >= tpfx.len && fkey[0..tpfx.len] == tpfx;
                        let match_sub = fkey.len >= tpfx.len + 1 && wire_is_reserved_key(fkey) &&
                                        fkey[1..1 + tpfx.len] == tpfx;
                        let match_tup = fkey.len >= tpfx.len + 2 && wire_is_reserved_key(fkey) &&
                                        fkey[1] == gfork_kv::TUPLE_TAG_BYTES && fkey[2..2 + tpfx.len] == tpfx;
                        if match_raw || match_sub || match_tup {
                            sc.val_tmp.append(core.wal_archive[fp..fp + flen]);
                        }
                        fp += flen;
                    }
                } else {
                    sc.val_tmp.append(core.wal_archive[start_pos..start_pos + take]);
                }
            }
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
            let _ = wire_finalize_aead_resp(sc, pending_aead_tx_mark, tx);
            return pos, true;
        } else {
            encode_resp(ST_ERR, req_id, kv.global_lsn, "UNKNOWN_OP", tx);
        }
    }
    if !wire_finalize_aead_resp(sc, pending_aead_tx_mark, tx) { return pos, true; }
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

// Read-only `OP_VSR_SYNC_REQ` suffix validator & longest-matching-prefix scanner (zero mutation of `dst`).
// Validates full wire framing + contiguous `op_no` above `dst.state.commit_no` and returns `(match_op, end_op, ok)`
// so callers never roll back non-diverged `PrepareOk`'d ops or accept truncated/short sync payloads!
fn match_vsr_sync_suffix(dst: const gfork_vsr::VsrReplica&, raw: const u8[:]) -> u64, u64, bool {
    if dst.state.halted || raw.len < 4 { return dst.state.commit_no, dst.state.commit_no, false; }
    let cnt = binary::u32le(raw, 0) as i64;
    var pos: i64 = 4;
    var expect_op = dst.state.commit_no;
    var match_op = dst.state.commit_no;
    var matching = true;
    for _ in 0..cnt {
        if pos + 4 > raw.len { return dst.state.commit_no, dst.state.commit_no, false; }
        let rlen = binary::u32le(raw, pos) as i64;
        pos += 4;
        if rlen < gfork_vsr::VSR_OP_HDR || rlen > raw.len - pos {
            return dst.state.commit_no, dst.state.commit_no, false;
        }
        let rec = raw[pos..pos + rlen];
        pos += rlen;
        let c0 = binary::open_single_read(rec);
        let sp, ok_sp, c1 = binary::open_single_read_span<43>(rec, c0);
        let _ = binary::close_single_read(c1);
        if !ok_sp { return dst.state.commit_no, dst.state.commit_no, false; }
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
            return dst.state.commit_no, dst.state.commit_no, false;
        }
        if on <= dst.state.commit_no { continue; }
        if on != expect_op + 1 { return dst.state.commit_no, dst.state.commit_no, false; }
        expect_op = on;
        if matching && on <= dst.state.op_no && match_op >= dst.log_base_op {
            let di = (match_op - dst.log_base_op) as i64;
            if di >= 0 && di < dst.ops.len {
                let dop = dst.ops[di];
                let rk = rec[gfork_vsr::VSR_OP_HDR..gfork_vsr::VSR_OP_HDR + kl];
                let rv = rec[gfork_vsr::VSR_OP_HDR + kl..];
                if dop.op_no == on && dop.view == ov && dop.commit_ts == ots &&
                   dop.schema_ver == osver && dop.is_fence == o_f && dop.target_ver == otver &&
                   dop.op_kind == o_k && dop.table_id == o_t &&
                   dop.k_len == kl && dop.v_len == vl &&
                   dst.op_arena[dop.k_off..dop.k_off + dop.k_len] == rk &&
                   dst.op_arena[dop.v_off..dop.v_off + dop.v_len] == rv {
                    match_op += 1;
                } else {
                    matching = false;
                }
            } else {
                matching = false;
            }
        } else {
            matching = false;
        }
    }
    if pos != raw.len { return dst.state.commit_no, dst.state.commit_no, false; }
    return match_op, expect_op, true;
}

// Decodes and appends an `OP_VSR_SYNC_REQ` suffix payload into `dst`, rolling back ONLY the genuinely
// diverged uncommitted suffix `(match_op .. op_no]` after full read-only validation!
fn apply_vsr_sync_suffix(dst: gfork_vsr::VsrReplica&, raw: const u8[:]) -> bool {
    let match_op, _, ok_m = match_vsr_sync_suffix(dst, raw);
    if !ok_m { return false; }
    if dst.state.op_no > match_op && !gfork_vsr::vsr_rollback_to(dst, match_op) { return false; }
    let cnt = binary::u32le(raw, 0) as i64;
    var pos: i64 = 4;
    for _ in 0..cnt {
        let rlen = binary::u32le(raw, pos) as i64;
        pos += 4;
        let rec = raw[pos..pos + rlen];
        pos += rlen;
        let c0 = binary::open_single_read(rec);
        let sp, ok_sp, c1 = binary::open_single_read_span<43>(rec, c0);
        let _ = binary::close_single_read(c1);
        if !ok_sp { let _ = gfork_vsr::vsr_rollback_to(dst, match_op); return false; }
        let on = binary::span_u64le<43>(sp, 0);
        let ov = binary::span_u64le<43>(sp, 8);
        let ots = binary::span_u64le<43>(sp, 16);
        let osver = binary::span_u32le<43>(sp, 24);
        let otver = binary::span_u32le<43>(sp, 28);
        let o_f = binary::span_u8<43>(sp, 32) != 0;
        let o_k = binary::span_u8<43>(sp, 33);
        let o_t = binary::span_u8<43>(sp, 34);
        let kl = binary::span_u32le<43>(sp, 35) as i64;
        if on <= dst.state.op_no { continue; }
        if !gfork_vsr::append_vsr_op(dst, on, ov, osver, o_f, otver, o_k, o_t,
                                     rec[gfork_vsr::VSR_OP_HDR..gfork_vsr::VSR_OP_HDR + kl],
                                     rec[gfork_vsr::VSR_OP_HDR + kl..], ots) {
            let _ = gfork_vsr::vsr_rollback_to(dst, match_op);
            return false;
        }
    }
    return true;
}

// Cluster-aware wire handler for live TCP VSR (`OP_VSR_MSG` -> `gfork_vsr::handle_msg`,
// `OP_VSR_SYNC_REQ`, `OP_VSR_REPAIR`) returning outbound reply `VsrMsg` frames in `vsr_net`!
// `53B-SEC-CLUSTER`: When `auth_peer_id >= 0`, binds `vm.from_id == auth_peer_id` fail-closed!
fn dispatch_vsr_cluster_req<D>(rep: gfork_vsr::VsrReplica&, core: gfork_core::GforkCore&,
                               dev: D&, mlog: merkle_log::MerkleLog&, net: gfork_vsr::VsrNet&,
                               s: sim::Sim&, tr: trace_ir::TraceLog&, mono_now: time::MonoNs,
                               op: u8, req_id: u32, key: const u8[:], val: const u8[:],
                               tx: u8[>..]&, auth_peer_id: i64 = -1) -> bool, i64 {
    if op == OP_VSR_MSG {
        var vm = gfork_vsr::VsrMsg {};
        var ko: i64 = 0; var kl: i64 = 0; var vo: i64 = 0; var vl: i64 = 0;
        if !gfork_vsr::decode_vsr_msg_view(val, vm, ko, kl, vo, vl) {
            encode_resp(ST_ERR, req_id, rep.state.op_no, "BAD_VSR_MSG", tx);
            return true, -1;
        }
        if auth_peer_id >= 0 && vm.from_id != auth_peer_id {
            encode_resp(ST_ERR, req_id, rep.state.op_no, "PEER_ID_MISMATCH", tx);
            return true, -1;
        }
        let need_sync = gfork_vsr::handle_msg(rep, core, dev, mlog, net, s, vm, val[ko..ko + kl], val[vo..vo + vl], tr, mono_now, auth_peer_id);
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
    z_ents:     i64[>..]                 = [],
    mem_buf:    u8[>..]                  = [],
    auth_token: u8[>..]                  = [],
    authed:     bool                     = false,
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
        // Fail-closed RESP auth gate BEFORE `SET` fast-path, `SUBSCRIBE`, or any command (allows HELLO=1, PING=3, AUTH=5)!
        if sc.auth_token.len > 0 && !sc.authed && cid != 1 && cid != 3 && cid != 5 {
            if sc.set_ops.len > 0 { flush_wire_set_view(kv, core, dev, s, rx, sc.set_ops, sc.set_rids, true, tx); }
            tx.append("-NOAUTH Authentication required.\r\n");
            continue;
        }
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
                if sc.aoff.len < 2 {
                    tx.append("-ERR wrong number of arguments\r\n");
                } else if sc.auth_token.len > 0 {
                    let tok_i = if sc.aoff.len >= 3 { 2 } else { 1 };
                    let tok = rx[sc.aoff[tok_i]..sc.aoff[tok_i] + sc.alen[tok_i]];
                    if crypto::ct_eq(tok, sc.auth_token[..]) {
                        sc.authed = true;
                        tx.append("+OK\r\n");
                    } else {
                        sc.authed = false;
                        tx.append("-WRONGPASS invalid password\r\n");
                    }
                } else {
                    sc.authed = true;
                    tx.append("+OK\r\n");
                }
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

// Backward-compatible RESP3 wrapper (`resp_ver = 3`, wall-clock `now_ms = max(0, time_ns() / NS_PER_MS)`).
fn dispatch_resp3_pipeline<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                              rx: const u8[:], tx: u8[>..]&) -> i64, bool {
    var rv: i64 = 3;
    let safe_now_ms = max(0, time_ns() / time::NS_PER_MS);
    return dispatch_resp_pipeline_ver(kv, core, dev, s, rx, rv, safe_now_ms, tx);
}

// Shared auto-detecting dispatcher (`0x474B` binary vs `*` RESP3) with reusable per-connection scratch.
fn dispatch_auto_pipeline_with<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                                  rx: const u8[:], tx: u8[>..]&, wsc: WireScratch&, rsc: RespScratch&) -> i64, bool {
    if rx.len == 0 { return 0, false; }
    if rx.len == 1 && rx[0] == 0x4B { return 0, false; }
    if rx.len >= 2 && rx[0] == 0x4B && rx[1] == 0x47 {
        return dispatch_wire_pipeline_with(kv, core, dev, s, rx, tx, wsc);
    }
    if wsc.require_aead { return 0, true; }
    if rx[0] == '*' {
        var rv: i64 = 3;
        let safe_now_ms = max(0, time_ns() / time::NS_PER_MS);
        return dispatch_resp_pipeline_ver_with(kv, core, dev, s, rx, rv, safe_now_ms, tx, rsc);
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
    flags:         u8         = 0,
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
    c.flags = 0;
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
        var fl: u8 = 0;
        var req_id: u32 = 0;
        var klen: i64 = 0;
        var vlen: i64 = 0;
        match rx[pos..pos + REQ_HDR_BYTES] {
            #bits(magic: u16le, rop: u8, rfl: u8, rid: u32le, kl: u32le, vl: u32le) => {
                if magic == WIRE_MAGIC && (rfl & ~WIRE_FLAG_MASK) == 0 {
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
            c.bad_frame = true;
            return false;
        }
        if klen < 0 || vlen < 0 || klen > MAX_WIRE_KEY || vlen > MAX_WIRE_VAL {
            c.req_id = req_id;
            c.too_large = true;
            return false;
        }
        let ext_sz = if (fl & WIRE_FLAG_EXT) != 0 { EXT_HDR_BYTES } else { 0 };
        c.op = op;
        c.flags = fl;
        c.req_id = req_id;
        c.klen = klen;
        c.vlen = vlen;
        c.need = REQ_HDR_BYTES + ext_sz + klen + vlen;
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
    if c.flags != 0 || c.need != buf.len { return false; }
    op_out = c.op;
    req_id_out = c.req_id;
    key_out.append(buf[REQ_HDR_BYTES..REQ_HDR_BYTES + c.klen]);
    val_out.append(buf[REQ_HDR_BYTES + c.klen..c.need]);
    return true;
}

// Stage 45B (`CP-145`): All-8-family `gfork_crdt` delta-group (`0x5243`) semilattice join helper!
fn wire_crdt_sync_merge(cur_raw: const u8[:], inc_raw: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    let inc_g = gfork_crdt::decode_delta_group(inc_raw);
    if !inc_g.ok { return false; }
    let inc_p = inc_raw[inc_g.off..inc_g.off + inc_g.len];
    var has_cur = false;
    var cur_p: const u8[:] = cur_raw[0..0];
    var cur_epoch: u32 = inc_g.epoch;
    if cur_raw.len > 0 {
        let cur_g = gfork_crdt::decode_delta_group(cur_raw);
        if !cur_g.ok || cur_g.kind != inc_g.kind { return false; }
        if cur_g.epoch != 0 && inc_g.epoch != 0 && cur_g.epoch != inc_g.epoch { return false; }
        has_cur = true;
        cur_p = cur_raw[cur_g.off..cur_g.off + cur_g.len];
        if cur_g.epoch > cur_epoch { cur_epoch = cur_g.epoch; }
    }
    var mpay: u8[>..] = [];
    var cp: i64 = 0;
    var ip: i64 = 0;
    if inc_g.kind == gfork_crdt::KIND_GCOUNTER {
        var a = gfork_crdt::GCounter {}; var b = gfork_crdt::GCounter {};
        if has_cur && (!gfork_crdt::decode_gcounter_delta(cur_p, cp, a) || cp != cur_p.len) { return false; }
        if !gfork_crdt::decode_gcounter_delta(inc_p, ip, b) || ip != inc_p.len { return false; }
        gfork_crdt::gcounter_join(a, b);
        gfork_crdt::encode_gcounter_delta(a, mpay);
    } else if inc_g.kind == gfork_crdt::KIND_PNCOUNTER {
        var a = gfork_crdt::PNCounter {}; var b = gfork_crdt::PNCounter {};
        if has_cur && (!gfork_crdt::decode_pncounter_delta(cur_p, cp, a) || cp != cur_p.len) { return false; }
        if !gfork_crdt::decode_pncounter_delta(inc_p, ip, b) || ip != inc_p.len { return false; }
        gfork_crdt::pncounter_join(a, b);
        gfork_crdt::encode_pncounter_delta(a, mpay);
    } else if inc_g.kind == gfork_crdt::KIND_LWWREG {
        var a = gfork_crdt::LWWReg<i64> { val: 0 }; var b = gfork_crdt::LWWReg<i64> { val: 0 };
        if has_cur && (!gfork_crdt::decode_lww_i64(cur_p, cp, a) || cp != cur_p.len) { return false; }
        if !gfork_crdt::decode_lww_i64(inc_p, ip, b) || ip != inc_p.len { return false; }
        if has_cur { gfork_crdt::lww_join(a, b); } else { a = b; }
        gfork_crdt::encode_lww_i64(a, mpay);
    } else if inc_g.kind == gfork_crdt::KIND_MVREG {
        var a = gfork_crdt::MVReg<i64> {}; var b = gfork_crdt::MVReg<i64> {};
        if has_cur && (!gfork_crdt::decode_mvreg_i64(cur_p, cp, a) || cp != cur_p.len) { return false; }
        if !gfork_crdt::decode_mvreg_i64(inc_p, ip, b) || ip != inc_p.len { return false; }
        if !gfork_crdt::mvreg_join(a, b) { return false; }
        gfork_crdt::encode_mvreg_i64(a, mpay);
    } else if inc_g.kind == gfork_crdt::KIND_AWSET {
        var a = gfork_crdt::AWSet<i64> {}; var b = gfork_crdt::AWSet<i64> {};
        if has_cur && (!gfork_crdt::decode_awset_i64(cur_p, cp, a) || cp != cur_p.len) { return false; }
        if !gfork_crdt::decode_awset_i64(inc_p, ip, b) || ip != inc_p.len { return false; }
        if !gfork_crdt::awset_join(a, b) { return false; }
        gfork_crdt::encode_awset_i64(a, mpay);
    } else if inc_g.kind == gfork_crdt::KIND_EWFLAG {
        var a = gfork_crdt::EWFlag {}; var b = gfork_crdt::EWFlag {};
        if has_cur && (!gfork_crdt::decode_ewflag(cur_p, cp, a) || cp != cur_p.len) { return false; }
        if !gfork_crdt::decode_ewflag(inc_p, ip, b) || ip != inc_p.len { return false; }
        if !gfork_crdt::ewflag_join(a, b) { return false; }
        gfork_crdt::encode_ewflag(a, mpay);
    } else if inc_g.kind == gfork_crdt::KIND_DWFLAG {
        var a = gfork_crdt::DWFlag {}; var b = gfork_crdt::DWFlag {};
        if has_cur && (!gfork_crdt::decode_dwflag(cur_p, cp, a) || cp != cur_p.len) { return false; }
        if !gfork_crdt::decode_dwflag(inc_p, ip, b) || ip != inc_p.len { return false; }
        if !gfork_crdt::dwflag_join(a, b) { return false; }
        gfork_crdt::encode_dwflag(a, mpay);
    } else if inc_g.kind == gfork_crdt::KIND_AWMAP {
        var a = gfork_crdt::AWMap<i64, i64> {}; var b = gfork_crdt::AWMap<i64, i64> {};
        if has_cur && (!gfork_crdt::decode_awmap_i64(cur_p, cp, a) || cp != cur_p.len) { return false; }
        if !gfork_crdt::decode_awmap_i64(inc_p, ip, b) || ip != inc_p.len { return false; }
        if !gfork_crdt::awmap_join(a, b) { return false; }
        gfork_crdt::encode_awmap_i64(a, mpay);
    } else {
        return false;
    }
    return gfork_crdt::encode_delta_group(inc_g.kind, inc_g.flags, cur_epoch, mpay[..], out);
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

// ============================================================================
// Stage 46B: Mixed-Version Wire & VSR2 Codec Compatibility Verification
// ============================================================================

// Round-trips both `0x474B` request framing (`OP_VSR_MSG`) and the inner `VSR2` frame via
// `frame_cursor_advance` + zero-copy `decode_vsr_msg_view`, proving bit-exact wire compatibility across `V_n <-> V_{n+1}`!
fn verify_mixed_vsr2_wire_roundtrip(msg: const gfork_vsr::VsrMsg&, key: const u8[:],
                                    val: const u8[:], req_id: u32, flags: u8 = 0) -> bool {
    if flags != 0 { return false; }
    var vbuf: u8[>..] = [];
    if !gfork_vsr::encode_vsr_msg(msg, key, val, vbuf) || vbuf.len > MAX_WIRE_VAL { return false; }
    var frame: u8[>..] = [];
    encode_req_flags(OP_VSR_MSG, flags, req_id, "", vbuf[..], frame);
    var cur = FrameCursor {};
    if !frame_cursor_advance(cur, frame[..], 0) || cur.bad_frame || cur.too_large { return false; }
    if cur.op != OP_VSR_MSG || cur.flags != 0 || cur.req_id != req_id || cur.klen != 0 ||
       cur.vlen != vbuf.len || cur.need != frame.len {
        return false;
    }

    var dec = gfork_vsr::VsrMsg {};
    var ko: i64 = 0; var dkl: i64 = 0; var vo: i64 = 0; var dvl: i64 = 0;
    let payload = frame[REQ_HDR_BYTES..REQ_HDR_BYTES + cur.vlen];
    if !gfork_vsr::decode_vsr_msg_view(payload, dec, ko, dkl, vo, dvl) { return false; }
    if dec.kind != msg.kind || dec.from_id != msg.from_id || dec.to_id != msg.to_id ||
       dec.view != msg.view || dec.last_normal_view != msg.last_normal_view ||
       dec.op_no != msg.op_no || dec.commit_no != msg.commit_no || dec.commit_ts != msg.commit_ts ||
       dec.schema_ver != msg.schema_ver || dec.is_fence != msg.is_fence ||
       dec.target_ver != msg.target_ver || dec.op_kind != msg.op_kind ||
       dec.table_id != msg.table_id || dkl != key.len || dvl != val.len {
        return false;
    }
    return payload[ko..ko + dkl] == key && payload[vo..vo + dvl] == val;
}

// ============================================================================
// Stage 53A (`CP-207b`): Pack 2 (`GforkDocGraph`) Connect-JSON HTTP Adapter
// Maps `POST /gfork.doc.v1.DocGraphService/{PutDoc,GetDoc,Wcoj,Search}` onto `OP_DOC_*`/`OP_GRAPH_*`/`OP_SEARCH_*`!
// ============================================================================
fn doc_graph_wire_call<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                          op: u8, key: const u8[:], val: const u8[:],
                          st_out: u8&, lsn_out: u64&, out_body: u8[>..]&) -> bool {
    var req: u8[>..] = [];
    var tx: u8[>..] = [];
    var sc = WireScratch {};
    encode_req(op, 1, key, val, req);
    let _, _ = dispatch_wire_pipeline_with(kv, core, dev, s, req[..], tx, sc);
    var pos: i64 = 0;
    var rid: u32 = 0;
    var boff: i64 = 0;
    var blen: i64 = 0;
    out_body.clear();
    if !decode_resp(tx[..], pos, st_out, rid, lsn_out, boff, blen) { return false; }
    if blen > 0 { out_body.append(tx[boff..boff + blen]); }
    return true;
}

fn doc_graph_connect_json<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                             path: const u8[:], req_json: const u8[:],
                             http_status: i64&, resp_json: u8[>..]&) -> bool {
    resp_json.clear();
    http_status = 404;
    var jreq: u8[>..] = [];
    if !json::jsonb_encode(req_json, jreq) {
        http_status = 400;
        resp_json.append("{\"code\":\"invalid_argument\",\"message\":\"bad json\"}");
        return false;
    }
    var st: u8 = ST_ERR;
    var lsn: u64 = 0;
    var raw: u8[>..] = [];
    if path == "/gfork.doc.v1.DocGraphService/PutDoc" {
        let id_v, ok1 = json::jsonb_get_path(jreq[..], "id");
        let id_s, ok2 = json::jsonb_val_str(id_v);
        let doc_v, ok3 = json::jsonb_get_path(jreq[..], "doc");
        if !ok1 || !ok2 || !ok3 { http_status = 400; resp_json.append("{\"code\":\"invalid_argument\"}"); return false; }
        var dtxt: u8[>..] = [];
        if !json::jsonb_decode_val(doc_v, 0, dtxt) { http_status = 400; resp_json.append("{\"code\":\"invalid_argument\"}"); return false; }
        let _ = doc_graph_wire_call(kv, core, dev, s, OP_DOC_PUT, id_s, dtxt[..], st, lsn, raw);
        http_status = if st == ST_OK { 200 } else { 500 };
        format(resp_json, "{\"ok\":", if st == ST_OK { "true" } else { "false" }, ",\"lsn\":", lsn, "}");
        return st == ST_OK;
    }
    if path == "/gfork.doc.v1.DocGraphService/GetDoc" {
        let id_v, ok1 = json::jsonb_get_path(jreq[..], "id");
        let id_s, ok2 = json::jsonb_val_str(id_v);
        if !ok1 || !ok2 { http_status = 400; resp_json.append("{\"code\":\"invalid_argument\"}"); return false; }
        let pv, has_p = json::jsonb_get_path(jreq[..], "path");
        var p_s: const u8[:] = jreq[0..0];
        if has_p {
            let ps, okp = json::jsonb_val_str(pv);
            if !okp { http_status = 400; resp_json.append("{\"code\":\"invalid_argument\"}"); return false; }
            p_s = ps;
        }
        let _ = doc_graph_wire_call(kv, core, dev, s, OP_DOC_GET, id_s, p_s, st, lsn, raw);
        if st == ST_NOT_FOUND {
            http_status = 404;
            resp_json.append("{\"code\":\"not_found\",\"found\":false}");
            return true;
        }
        if st != ST_OK {
            http_status = 500;
            resp_json.append("{\"code\":\"internal\",\"found\":false}");
            return false;
        }
        http_status = 200;
        format(resp_json, "{\"found\":true,\"lsn\":", lsn, ",\"value\":", raw[..], "}");
        return true;
    }
    if path == "/gfork.doc.v1.DocGraphService/Wcoj" {
        let gv, ok1 = json::jsonb_get_path(jreq[..], "graph");
        let gs, ok2 = json::jsonb_val_str(gv);
        let u0v, ok3 = json::jsonb_get_path(jreq[..], "u");
        let u0, ok4 = json::jsonb_val_i64(u0v);
        let u1v, ok5 = json::jsonb_get_path(jreq[..], "v");
        let u1, ok6 = json::jsonb_val_i64(u1v);
        if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || u0 < 0 || u0 > 0xFFFFFFFF || u1 < 0 || u1 > 0xFFFFFFFF {
            http_status = 400; resp_json.append("{\"code\":\"invalid_argument\"}"); return false;
        }
        var wv: u8[12] = [0; 12];
        binary::put_u32le(wv[..], 0, 2);
        binary::put_u32le(wv[..], 4, u0 as! u32);
        binary::put_u32le(wv[..], 8, u1 as! u32);
        let _ = doc_graph_wire_call(kv, core, dev, s, OP_GRAPH_WCOJ, gs, wv[..], st, lsn, raw);
        if st != ST_OK {
            http_status = 500;
            resp_json.append("{\"code\":\"internal\",\"nodes\":[]}");
            return false;
        }
        http_status = 200;
        format(resp_json, "{\"lsn\":", lsn, ",\"nodes\":[");
        let n = raw.len / 4;
        for i in 0..n {
            if i > 0 { resp_json.push(','); }
            format(resp_json, binary::u32le(raw[..], i * 4));
        }
        resp_json.append("]}");
        return true;
    }
    if path == "/gfork.doc.v1.DocGraphService/Search" {
        let iv, ok1 = json::jsonb_get_path(jreq[..], "index");
        let is_, ok2 = json::jsonb_val_str(iv);
        let qv, ok3 = json::jsonb_get_path(jreq[..], "query");
        let qs, ok4 = json::jsonb_val_str(qv);
        if !ok1 || !ok2 || !ok3 || !ok4 { http_status = 400; resp_json.append("{\"code\":\"invalid_argument\"}"); return false; }
        let _ = doc_graph_wire_call(kv, core, dev, s, OP_SEARCH_QUERY, is_, qs, st, lsn, raw);
        if st != ST_OK {
            http_status = 500;
            resp_json.append("{\"code\":\"internal\",\"docs\":[]}");
            return false;
        }
        http_status = 200;
        format(resp_json, "{\"lsn\":", lsn, ",\"docs\":[");
        let n = raw.len / 4;
        for i in 0..n {
            if i > 0 { resp_json.push(','); }
            format(resp_json, binary::u32le(raw[..], i * 4));
        }
        resp_json.append("]}");
        return true;
    }
    resp_json.append("{\"code\":\"unimplemented\"}");
    return false;
}
