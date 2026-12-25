// Stage 50C (`CP-197a`): Diskless S3-CAS Log (`packages/gfork_cluster/s3_log.goose`, 0 C++).
// Linearizable append-only log directly over any `<C>` `ObjectStore` using conditional puts
// (`If-None-Match: *` via `::obj_put_if_absent`), `(client_id, op_id)` idempotent deduplication
// under `AmbiguousPut` / `OBJ_412`, and optional single-writer `S3Lease` batching!
namespace s3_log;

import std, binary, blake3, storage_sim;

const S3LOG_MAGIC:   u32 = 0x474C3353; // "S3LG"
const S3LOG_REC_HDR: i64 = 64;         // [4B magic][8B idx][8B client_id][8B op_id][4B pay_len][32B blake3(hdr0..32||pay)]
const S3LEASE_MAGIC: u32 = 0x534C3353; // "S3LS"

struct S3LogEntry {
    index:     u64     = 0,
    client_id: u64     = 0,
    op_id:     u64     = 0,
    payload:   u8[>..] = [],
}

struct S3Lease {
    holder_id:  u64 = 0,
    epoch:      u64 = 0,
    expires_ms: i64 = 0,
}

fn s3log_key(prefix: const u8[:], idx: u64, out: u8[>..]&) {
    out.clear();
    format(out, prefix, "/log/", idx, ".entry");
}

fn s3log_encode_entry(idx: u64, client_id: u64, op_id: u64, payload: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if payload.len > 0xFFFFFFFF { return false; }
    out.resize(S3LOG_REC_HDR + payload.len, 0);
    binary::put_u32le(out[..], 0, S3LOG_MAGIC);
    binary::put_u64le(out[..], 4, idx);
    binary::put_u64le(out[..], 12, client_id);
    binary::put_u64le(out[..], 20, op_id);
    binary::put_u32le(out[..], 28, payload.len as! u32);
    if payload.len > 0 { copy_from(out[S3LOG_REC_HDR..], payload); }
    var h = blake3::Hasher {};
    blake3::init(h);
    blake3::update(h, out[0..32]);
    blake3::update(h, payload);
    var dig: u8[32] = [0; 32];
    blake3::finalize(h, dig);
    copy_from(out[32..64], dig[..]);
    return true;
}

fn s3log_decode_entry(raw: const u8[:], out: S3LogEntry&) -> bool {
    out.payload.clear();
    if raw.len < S3LOG_REC_HDR || binary::u32le(raw, 0) != S3LOG_MAGIC { return false; }
    let idx = binary::u64le(raw, 4);
    let cid = binary::u64le(raw, 12);
    let oid = binary::u64le(raw, 20);
    let plen = binary::u32le(raw, 28) as i64;
    if plen < 0 || S3LOG_REC_HDR + plen != raw.len { return false; }
    var h = blake3::Hasher {};
    blake3::init(h);
    blake3::update(h, raw[0..32]);
    blake3::update(h, raw[S3LOG_REC_HDR..]);
    var dig: u8[32] = [0; 32];
    blake3::finalize(h, dig);
    if dig[..] != raw[32..64] { return false; }
    out.index = idx;
    out.client_id = cid;
    out.op_id = oid;
    if plen > 0 { out.payload.append(raw[S3LOG_REC_HDR..]); }
    return true;
}

// Linearizable conditional-put append (`If-None-Match: *`) with exact `(client_id, op_id)` dedup!
// Safe under concurrent writers AND `AmbiguousPut` (15%+ dropped-ACK faults):
//   - On `OBJ_OK`: slot `idx` committed durably.
//   - On `OBJ_412` or `AmbiguousPut`: reads `<prefix>/log/<idx>.entry`:
//       * If present & `(client_id, op_id)` matches our request -> our prior attempt ALREADY won (returns `idx, true`!).
//       * If present & belongs to another writer -> advances `idx += 1` and retries.
//       * If absent (true `AmbiguousPut` drop before commit) -> retries at same `idx`.
fn s3log_append_cas<C>(store: C&, prefix: const u8[:], client_id: u64, op_id: u64,
                       payload: const u8[:], start_idx: u64, max_steps: i64 = 1024) -> u64, bool {
    if client_id == 0 || op_id == 0 || max_steps <= 0 { return 0, false; }
    var idx = if start_idx == 0 { 1 as u64 } else { start_idx };
    var kbuf: u8[>..] = [];
    var enc: u8[>..] = [];
    var cur_raw: u8[>..] = [];
    var etag: u8[>..] = [];
    var dec = S3LogEntry {};
    for _ in 0..max_steps {
        s3log_key(prefix, idx, kbuf);
        if !s3log_encode_entry(idx, client_id, op_id, payload, enc) { return 0, false; }
        etag.clear();
        let rc = ::obj_put_if_absent(store, kbuf[..], enc[..], etag);
        if rc == storage_sim::OBJ_OK {
            return idx, true;
        }
        // Inspect slot on BOTH `OBJ_412` and `AmbiguousPut` (timeout/dropped response)!
        cur_raw.clear(); etag.clear();
        if ::obj_get(store, kbuf[..], cur_raw, etag) {
            if !s3log_decode_entry(cur_raw[..], dec) || dec.index != idx { return 0, false; }
            if dec.client_id == client_id && dec.op_id == op_id {
                return idx, true; // Idempotent dedup: our prior ambiguous write actually won!
            }
            idx += 1;
            continue;
        }
        // Slot still empty after AmbiguousPut -> retry same `idx`.
    }
    return 0, false;
}

// Reads contiguous verified log entries `[from_idx ..)` until the first absent slot (`OBJ_404`).
// Fails closed `(cnt, false)` on transient 500/503/I/O errors (`OBJ_ERR`) instead of treating errors as EOF!
fn s3log_read_from<C>(store: C&, prefix: const u8[:], from_idx: u64, max_entries: i64,
                      out_indices: u64[>..]&, out_cids: u64[>..]&, out_oids: u64[>..]&,
                      out_offs: i64[>..]&, out_lens: i64[>..]&, out_slab: u8[>..]&) -> i64, bool {
    out_indices.clear(); out_cids.clear(); out_oids.clear();
    out_offs.clear(); out_lens.clear(); out_slab.clear();
    var idx = if from_idx == 0 { 1 as u64 } else { from_idx };
    var kbuf: u8[>..] = [];
    var raw: u8[>..] = [];
    var etag: u8[>..] = [];
    var dec = S3LogEntry {};
    var cnt: i64 = 0;
    while cnt < max_entries {
        s3log_key(prefix, idx, kbuf);
        raw.clear(); etag.clear();
        let grc = ::obj_get_status(store, kbuf[..], raw, etag);
        if grc == storage_sim::OBJ_404 { break; }
        if grc != storage_sim::OBJ_OK { return cnt, false; }
        if !s3log_decode_entry(raw[..], dec) || dec.index != idx { return cnt, false; }
        out_indices.push(dec.index);
        out_cids.push(dec.client_id);
        out_oids.push(dec.op_id);
        out_offs.push(out_slab.len);
        out_lens.push(dec.payload.len);
        out_slab.append(dec.payload[..]);
        idx += 1;
        cnt += 1;
    }
    return cnt, true;
}

// Shared helper decoding `<prefix>/lease.bin` (`OBJ_OK`, `OBJ_404`, or `OBJ_ERR`).
fn s3log_read_lease<C>(store: C&, prefix: const u8[:], out: S3Lease&, etag_out: u8[>..]&) -> i64 {
    var lkey: u8[>..] = [];
    format(lkey, prefix, "/lease.bin");
    var raw: u8[>..] = [];
    etag_out.clear();
    let grc = ::obj_get_status(store, lkey[..], raw, etag_out);
    if grc != storage_sim::OBJ_OK { return grc; }
    if raw.len != 28 || binary::u32le(raw[..], 0) != S3LEASE_MAGIC { return storage_sim::OBJ_ERR; }
    out = S3Lease {
        holder_id:  binary::u64le(raw[..], 4),
        epoch:      binary::u64le(raw[..], 12),
        expires_ms: binary::u64le(raw[..], 20) as! i64,
    };
    return storage_sim::OBJ_OK;
}

// Single-writer `S3Lease` acquisition via CAS (`obj_put_if_absent` / `obj_put_cas`) for batched appends!
fn s3log_acquire_lease<C>(store: C&, prefix: const u8[:], holder_id: u64,
                          now_ms: i64, ttl_ms: i64, lease_out: S3Lease&) -> bool {
    if holder_id == 0 || now_ms < 0 || ttl_ms <= 0 || ttl_ms > 0x7fffffffffffffff - now_ms { return false; }
    var cur = S3Lease {};
    var etag: u8[>..] = [];
    let grc = s3log_read_lease(store, prefix, cur, etag);
    if grc != storage_sim::OBJ_OK && grc != storage_sim::OBJ_404 { return false; }
    let existed = grc == storage_sim::OBJ_OK;
    var next_epoch: u64 = 1;
    if existed {
        if cur.holder_id != holder_id && now_ms < cur.expires_ms { return false; }
        next_epoch = cur.epoch + 1;
    }
    var lkey: u8[>..] = [];
    format(lkey, prefix, "/lease.bin");
    var nbuf: u8[28] = [0; 28];
    binary::put_u32le(nbuf[..], 0, S3LEASE_MAGIC);
    binary::put_u64le(nbuf[..], 4, holder_id);
    binary::put_u64le(nbuf[..], 12, next_epoch);
    binary::put_u64le(nbuf[..], 20, (now_ms + ttl_ms) as! u64);
    var new_et: u8[>..] = [];
    let rc = if !existed {
        ::obj_put_if_absent(store, lkey[..], nbuf[..], new_et)
    } else {
        ::obj_put_cas(store, lkey[..], etag[..], nbuf[..], new_et)
    };
    if rc != storage_sim::OBJ_OK { return false; }
    lease_out = S3Lease { holder_id: holder_id, epoch: next_epoch, expires_ms: now_ms + ttl_ms };
    return true;
}

// Verifies that `lease` is still the live authoritative `(holder_id, epoch)` before each slot attempt
// (including on `OBJ_412` / retry so a superseded writer NEVER blindly advances past a newer epoch!).
// shortcut: S3 has no cross-key multi-object CAS, so pre-flight lease verification is advisory against
//           arbitrary OS pauses between the lease check and `obj_put_if_absent`; full epoch-enforced
//           durability across arbitrary pauses requires embedding `epoch` into the entry wire format.
fn s3log_append_fenced<C>(store: C&, prefix: const u8[:], lease: const S3Lease&, now_ms: i64,
                          client_id: u64, op_id: u64, payload: const u8[:], start_idx: u64,
                          max_steps: i64 = 1024) -> u64, bool {
    if lease.holder_id == 0 || lease.epoch == 0 || now_ms < 0 || now_ms >= lease.expires_ms { return 0, false; }
    if client_id == 0 || op_id == 0 || max_steps <= 0 { return 0, false; }
    var idx = if start_idx == 0 { 1 as u64 } else { start_idx };
    var kbuf: u8[>..] = [];
    var enc: u8[>..] = [];
    var cur_raw: u8[>..] = [];
    var etag: u8[>..] = [];
    var dec = S3LogEntry {};
    var live = S3Lease {};
    for _ in 0..max_steps {
        if s3log_read_lease(store, prefix, live, etag) != storage_sim::OBJ_OK { return 0, false; }
        if live.holder_id != lease.holder_id || live.epoch != lease.epoch || now_ms >= live.expires_ms {
            return 0, false;
        }
        s3log_key(prefix, idx, kbuf);
        if !s3log_encode_entry(idx, client_id, op_id, payload, enc) { return 0, false; }
        etag.clear();
        let rc = ::obj_put_if_absent(store, kbuf[..], enc[..], etag);
        if rc == storage_sim::OBJ_OK { return idx, true; }
        cur_raw.clear(); etag.clear();
        let grc = ::obj_get_status(store, kbuf[..], cur_raw, etag);
        if grc == storage_sim::OBJ_OK {
            if !s3log_decode_entry(cur_raw[..], dec) || dec.index != idx { return 0, false; }
            if dec.client_id == client_id && dec.op_id == op_id { return idx, true; }
            idx += 1;
            continue;
        }
        if grc != storage_sim::OBJ_404 { return 0, false; }
    }
    return 0, false;
}
