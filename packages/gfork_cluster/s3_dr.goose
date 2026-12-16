// Stage 37A-3: Cloud-Native S3 Disaster Recovery, Lazy Hydration, CoW Branching & Safe GC.
// - Generic over ANY `<C>` `ObjectStore` (`SimS3` in VOPR, `s3::S3Client` on MinIO/AWS/R2).
// - `<100 ms` writable RTO: `open_lazy_restore` fetches only the Ed25519-signed manifest (0 cold
//   chunks fetched on open!), verifies branch/tenant/epoch binding + monotonic LSN floor, and
//   hydrates cold chunks on demand on first point read (with 2048-bit Bloom skip & monotonic cache).
// - Per-chunk deterministic AEAD subkey derivation (`BLAKE3-derive-key(master || aad || plain_digest)`
//   + 12B zero nonce -> 0 nonce reuse across restarts & 100% VOPR-deterministic) with
//   `(tenant_id, epoch, lsn, chunk_idx)` AAD binding and key-scoped S3 object keys (`obj_digest`).
// - `<10 ms` zero-copy `branch_from_s3` via conditional `If-None-Match: *` + `AmbiguousPut` reconcile.
// - Safe `WallSec` grace-window GC (`max_created` across verified active branch manifests).
import std;
import sim;
import time;
import binary;
import blake3;
import storage_sim;
import gfork_core;
import tls_crypto;

namespace s3_dr;

const MANIFEST_MAGIC: u32 = 0x31524447; // "GDR1"
const BLOOM_WORDS:    i64 = 32;         // 2048 bits (256 bytes)
const CHUNK_META_LEN: i64 = 93;         // 8+8+8+4 + 32(digest) + 32(obj_digest) + 1(encrypted)
const HDR_LEN:        i64 = 64;         // magic(4)+ver(8)+base(8)+max(8)+wall(8)+tenant(8)+epoch(8)+blen(4)+nch(4)+rsv(4)

#secret
struct AeadCfg {
    enabled:   bool   = false,
    key32:     u8[32] = [0; 32],
    tenant_id: u64    = 0,
    epoch:     u64    = 1,
}

struct ChunkMeta {
    seg_id:     u64    = 0,
    min_lsn:    u64    = 0,
    max_lsn:    u64    = 0,
    disk_len:   u32    = 0,
    digest:     u8[32] = [0; 32], // BLAKE3-256 of plaintext cold segment
    obj_digest: u8[32] = [0; 32], // S3 object key digest (== digest if plaintext; key/AAD-scoped if AEAD)
    encrypted:  bool   = false,
}

root struct DrManifest {
    version:       u64              = 0,
    base_lsn:      u64              = 0,
    max_lsn:       u64              = 0,
    created_wall:  i64              = 0, // UTC WallSec
    tenant_id:     u64              = 0,
    epoch:         u64              = 1,
    branch:        u8[>..]          = [],
    bloom:         u64[BLOOM_WORDS] = [0; 32],
    chunks:        ChunkMeta[>..]   = [],
    manifest_hash: u8[32]           = [0; 32],
    sig:           u8[64]           = [0; 64],
}

// ---- Backpressure High-Water Mark for S3 Archival Lag ----
// Returns true when local WAL tail outpaces the last S3-durable LSN beyond `max_lag_lsn`
// (or when `max_lag_lsn > 0` and S3 hasn't acknowledged anything yet while local LSN > cap).
pure fn s3_lag_exceeded(core_tail_lsn: u64, s3_acked_lsn: u64, max_lag_lsn: u64) -> bool {
    return max_lag_lsn > 0 && core_tail_lsn > s3_acked_lsn && (core_tail_lsn - s3_acked_lsn) > max_lag_lsn;
}

// ---- Branch Name Validation ----

pure fn valid_branch_name(b: const u8[:]) -> bool {
    if b.len == 0 || b.len > 128 { return false; }
    for i in 0..b.len {
        let c = b[i];
        let ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
        if !ok { return false; }
        if c == '.' && i + 1 < b.len && b[i + 1] == '.' { return false; }
    }
    return true;
}

// ---- 2048-bit Bloom Filter (3 BLAKE3 probes) ----

fn bloom_set(bloom: u64[BLOOM_WORDS]&, key: const u8[:]) {
    let d = blake3::hash(key);
    let h0 = binary::u64le(d[..], 0);
    let h1 = binary::u64le(d[..], 8);
    let h2 = binary::u64le(d[..], 16);
    let b0 = (h0 & 2047) as! i64;
    let b1 = (h1 & 2047) as! i64;
    let b2 = (h2 & 2047) as! i64;
    bloom[b0 >> 6] |= (1 as u64) << ((b0 & 63) as! u64);
    bloom[b1 >> 6] |= (1 as u64) << ((b1 & 63) as! u64);
    bloom[b2 >> 6] |= (1 as u64) << ((b2 & 63) as! u64);
}

fn bloom_may_contain(bloom: const u64[BLOOM_WORDS]&, key: const u8[:]) -> bool {
    let d = blake3::hash(key);
    let h0 = binary::u64le(d[..], 0);
    let h1 = binary::u64le(d[..], 8);
    let h2 = binary::u64le(d[..], 16);
    let b0 = (h0 & 2047) as! i64;
    let b1 = (h1 & 2047) as! i64;
    let b2 = (h2 & 2047) as! i64;
    return ((bloom[b0 >> 6] >> ((b0 & 63) as! u64)) & 1) != 0 &&
           ((bloom[b1 >> 6] >> ((b1 & 63) as! u64)) & 1) != 0 &&
           ((bloom[b2 >> 6] >> ((b2 & 63) as! u64)) & 1) != 0;
}

// ---- AAD Binding `(tenant_id, epoch, lsn, chunk_idx)` & Per-Chunk Subkey Derivation ----

fn build_chunk_aad(tenant_id: u64, epoch: u64, lsn: u64, chunk_idx: u64, aad_out: u8[32]&) {
    binary::put_u64le(aad_out[..], 0, tenant_id);
    binary::put_u64le(aad_out[..], 8, epoch);
    binary::put_u64le(aad_out[..], 16, lsn);
    binary::put_u64le(aad_out[..], 24, chunk_idx);
}

fn derive_chunk_subkey(cfg: const AeadCfg&, aad: const u8[32]&, plain_digest: const u8[32]&) -> u8[32] {
    var mat: u8[96] = [0; 96];
    for i in 0..32 { mat[i] = cfg.key32[i]; }
    for i in 0..32 { mat[32 + i] = aad[i]; }
    for i in 0..32 { mat[64 + i] = plain_digest[i]; }
    let subkey = blake3::derive_key("gfork.s3dr.chunk.v1", mat[..]);
    for i in 0..96 { mat[i] = 0; }
    return subkey;
}

fn derive_aead_obj_digest(cfg: const AeadCfg&, aad: const u8[32]&, plain_digest: const u8[32]&) -> u8[32] {
    var mat: u8[96] = [0; 96];
    for i in 0..32 { mat[i] = cfg.key32[i]; }
    for i in 0..32 { mat[32 + i] = aad[i]; }
    for i in 0..32 { mat[64 + i] = plain_digest[i]; }
    let obj_d = blake3::derive_key("gfork.s3dr.objkey.v1", mat[..]);
    for i in 0..96 { mat[i] = 0; }
    return obj_d;
}

fn seal_chunk_aead(cfg: const AeadCfg&, lsn: u64, chunk_idx: u64, plain_digest: const u8[32]&,
                   plain: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var aad: u8[32] = [0; 32];
    build_chunk_aad(cfg.tenant_id, cfg.epoch, lsn, chunk_idx, aad);
    var subkey = derive_chunk_subkey(cfg, aad, plain_digest);
    // Unique derived 256-bit subkey per (master_key, tenant, epoch, lsn, chunk_idx, plain_digest):
    // fixed 12-byte zero nonce is strictly single-use, restart-safe, and 100% VOPR-deterministic!
    let nonce: u8[12] = [0; 12];
    var ct: u8[>..] = [];
    let ok = tls_crypto::aead_seal(subkey[..], nonce[..], aad[..], plain, ct);
    for i in 0..32 { subkey[i] = 0; }
    if !ok { return false; }
    out.append(ct[..]);
    return true;
}

fn open_chunk_aead(cfg: const AeadCfg&, lsn: u64, chunk_idx: u64, plain_digest: const u8[32]&,
                   sealed: const u8[:], plain_out: u8[>..]&) -> bool {
    plain_out.clear();
    if sealed.len < 16 { return false; }
    var aad: u8[32] = [0; 32];
    build_chunk_aad(cfg.tenant_id, cfg.epoch, lsn, chunk_idx, aad);
    var subkey = derive_chunk_subkey(cfg, aad, plain_digest);
    let nonce: u8[12] = [0; 12];
    let ok = tls_crypto::aead_open(subkey[..], nonce[..], aad[..], sealed, plain_out);
    for i in 0..32 { subkey[i] = 0; }
    return ok;
}

// ---- Manifest Canonical Serialization, Signing & Verification ----

fn manifest_key(branch: const u8[:], out: u8[>..]&) {
    out.clear();
    out.append("manifests/");
    out.append(branch);
    out.append("/head");
}

// Single canonical serialization for BOTH hashing and wire encoding (domain tag + all lengths bound!).
fn encode_manifest_body(m: const DrManifest&, out: u8[>..]&) -> bool {
    out.clear();
    if !valid_branch_name(m.branch[..]) || m.chunks.len > 1000000 { return false; }
    var hdr: u8[HDR_LEN] = [0; 64];
    binary::put_u32le(hdr[..], 0, MANIFEST_MAGIC);
    binary::put_u64le(hdr[..], 4, m.version);
    binary::put_u64le(hdr[..], 12, m.base_lsn);
    binary::put_u64le(hdr[..], 20, m.max_lsn);
    binary::put_u64le(hdr[..], 28, m.created_wall as! u64);
    binary::put_u64le(hdr[..], 36, m.tenant_id);
    binary::put_u64le(hdr[..], 44, m.epoch);
    binary::put_u32le(hdr[..], 52, m.branch.len as! u32);
    binary::put_u32le(hdr[..], 56, m.chunks.len as! u32);
    binary::put_u32le(hdr[..], 60, 0);
    out.append(hdr[..]);
    out.append(m.branch[..]);
    var bbuf: u8[256] = [0; 256];
    for i in 0..BLOOM_WORDS { binary::put_u64le(bbuf[..], i * 8, m.bloom[i]); }
    out.append(bbuf[..]);
    for ch in m.chunks {
        var cb: u8[CHUNK_META_LEN] = [0; 93];
        binary::put_u64le(cb[..], 0, ch.seg_id);
        binary::put_u64le(cb[..], 8, ch.min_lsn);
        binary::put_u64le(cb[..], 16, ch.max_lsn);
        binary::put_u32le(cb[..], 24, ch.disk_len);
        for j in 0..32 { cb[28 + j] = ch.digest[j]; }
        for j in 0..32 { cb[60 + j] = ch.obj_digest[j]; }
        cb[92] = if ch.encrypted { 1 } else { 0 };
        out.append(cb[..]);
    }
    return true;
}

fn compute_dr_hash(m: const DrManifest&, out: u8[32]&) -> bool {
    var body: u8[>..] = [];
    if !encode_manifest_body(m, body) { return false; }
    out = blake3::hash(body[..]);
    return true;
}

fn encode_manifest(m: const DrManifest&, out: u8[>..]&) -> bool {
    if !encode_manifest_body(m, out) { return false; }
    out.append(m.manifest_hash[..]);
    out.append(m.sig[..]);
    return true;
}

fn reset_manifest(out: DrManifest&) {
    out.version = 0;
    out.base_lsn = 0;
    out.max_lsn = 0;
    out.created_wall = 0;
    out.tenant_id = 0;
    out.epoch = 1;
    out.branch.clear();
    for i in 0..BLOOM_WORDS { out.bloom[i] = 0; }
    out.chunks.clear();
    out.manifest_hash = [0; 32];
    out.sig = [0; 64];
}

fn decode_manifest(raw: const u8[:], out: DrManifest&) -> bool {
    reset_manifest(out);
    if raw.len < HDR_LEN + 256 + 96 { return false; }
    if binary::u32le(raw, 0) != MANIFEST_MAGIC { return false; }
    if binary::u32le(raw, 60) != 0 { return false; }
    out.version = binary::u64le(raw, 4);
    out.base_lsn = binary::u64le(raw, 12);
    out.max_lsn = binary::u64le(raw, 20);
    out.created_wall = binary::u64le(raw, 28) as! i64;
    out.tenant_id = binary::u64le(raw, 36);
    out.epoch = binary::u64le(raw, 44);
    let blen = binary::u32le(raw, 52) as i64;
    let nch = binary::u32le(raw, 56) as i64;
    if blen <= 0 || blen > 128 || nch < 0 || nch > 1000000 { return false; }
    let body_len = HDR_LEN + blen + 256 + nch * CHUNK_META_LEN;
    if raw.len != body_len + 96 { return false; }
    var pos: i64 = HDR_LEN;
    out.branch.append(raw[pos..pos + blen]);
    if !valid_branch_name(out.branch[..]) { return false; }
    pos += blen;
    for i in 0..BLOOM_WORDS {
        out.bloom[i] = binary::u64le(raw, pos + i * 8);
    }
    pos += 256;
    for _ in 0..nch {
        let enc_b = raw[pos + 92];
        if enc_b > 1 { return false; } // Reject non-canonical bool byte!
        var c = ChunkMeta {
            seg_id:    binary::u64le(raw, pos + 0),
            min_lsn:   binary::u64le(raw, pos + 8),
            max_lsn:   binary::u64le(raw, pos + 16),
            disk_len:  binary::u32le(raw, pos + 24),
            encrypted: enc_b == 1,
        };
        for j in 0..32 { c.digest[j] = raw[pos + 28 + j]; }
        for j in 0..32 { c.obj_digest[j] = raw[pos + 60 + j]; }
        out.chunks.push(c);
        pos += CHUNK_META_LEN;
    }
    for j in 0..32 { out.manifest_hash[j] = raw[pos + j]; }
    for j in 0..64 { out.sig[j] = raw[pos + 32 + j]; }
    let expect = blake3::hash(raw[..body_len]);
    return blake3::digest_eq(expect, out.manifest_hash);
}

// ---- Idempotent Chunk Upload (Handles `412` and `AmbiguousPut` Cleanly!) ----

fn upload_chunk_idempotent<C>(store: C&, key: const u8[:], data: const u8[:]) -> bool {
    if ::obj_has(store, key) { return true; }
    var etag: u8[>..] = [];
    for _ in 0..3 {
        let rc = ::obj_put_if_absent(store, key, data, etag);
        if rc == storage_sim::OBJ_OK || rc == storage_sim::OBJ_412 {
            if ::obj_has(store, key) { return true; }
            continue;
        }
        // AmbiguousPut: verify whether the object actually landed durably before retrying!
        if ::obj_has(store, key) { return true; }
    }
    return false;
}

// ---- Backup `GforkCore` to Any `<C>` `ObjectStore` ----

fn backup_to_s3<D, C, S>(core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&, store: C&,
                         signer: const S&, aead: const AeadCfg&, branch: const u8[:],
                         now_wall: time::WallSec, man_out: DrManifest&) -> bool {
    reset_manifest(man_out);
    if !valid_branch_name(branch) { return false; }
    gfork_core::freeze_warm(core);
    if !gfork_core::flush_cold(core, dev, s) { return false; }

    var mkey: u8[>..] = [];
    manifest_key(branch, mkey);
    var prev_raw: u8[>..] = [];
    var prev_etag: u8[>..] = [];
    var has_prev = false;
    var next_ver: u64 = 1;
    if ::obj_get(store, mkey[..], prev_raw, prev_etag) {
        var pm = DrManifest {};
        if !decode_manifest(prev_raw[..], pm) { return false; }
        if pm.branch[..] != branch { return false; }
        if !tls_crypto::verify_bytes(signer, pm.manifest_hash[..], pm.sig) { return false; }
        if pm.version == 0xFFFFFFFFFFFFFFFF { return false; }
        next_ver = pm.version + 1;
        has_prev = true;
    }

    man_out.version = next_ver;
    man_out.base_lsn = core.bounds.flushed;
    man_out.max_lsn = core.bounds.tail;
    man_out.created_wall = now_wall.sec;
    man_out.tenant_id = aead.tenant_id;
    man_out.epoch = aead.epoch;
    man_out.branch.append(branch);

    var seg_buf: u8[>..] = [];
    var kbuf: u8[>..] = [];
    var payload_buf: u8[>..] = [];
    var recs: gfork_core::KvRec[>..] = [];
    var s_arena: u8[>..] = [];
    for idx in 0..core.cold_segs.len {
        let desc = core.cold_segs[idx];
        let rr = gfork_core::bio_read(dev, s, desc.disk_off as i64, desc.disk_len as i64, seg_buf);
        if !storage_sim::io_ok(rr) || rr.bytes < (desc.disk_len as i64) { return false; }
        if !gfork_core::decode_cold_segment(seg_buf[..], desc.digest, recs, s_arena) { return false; }
        for rec in recs {
            bloom_set(man_out.bloom, s_arena[rec.k_off..rec.k_off + rec.k_len]);
        }

        var obj_dig = desc.digest;
        if aead.enabled {
            var aad: u8[32] = [0; 32];
            build_chunk_aad(aead.tenant_id, aead.epoch, desc.max_lsn, idx as u64, aad);
            obj_dig = derive_aead_obj_digest(aead, aad, desc.digest);
        }
        gfork_core::chunk_obj_key(obj_dig, kbuf);
        // Check existence BEFORE sealing so already-uploaded encrypted chunks skip AES-GCM work!
        if !::obj_has(store, kbuf[..]) {
            payload_buf.clear();
            if aead.enabled {
                if !seal_chunk_aead(aead, desc.max_lsn, idx as u64, desc.digest, seg_buf[..], payload_buf) {
                    return false;
                }
            } else {
                payload_buf.append(seg_buf[..]);
            }
            if !upload_chunk_idempotent(store, kbuf[..], payload_buf[..]) { return false; }
        }
        man_out.chunks.push(ChunkMeta {
            seg_id:     desc.seg_id,
            min_lsn:    desc.min_lsn,
            max_lsn:    desc.max_lsn,
            disk_len:   desc.disk_len,
            digest:     desc.digest,
            obj_digest: obj_dig,
            encrypted:  aead.enabled,
        });
    }

    if !compute_dr_hash(man_out, man_out.manifest_hash) { return false; }
    man_out.sig = tls_crypto::sign_bytes(signer, man_out.manifest_hash[..]);

    var enc: u8[>..] = [];
    if !encode_manifest(man_out, enc) { return false; }
    var new_etag: u8[>..] = [];
    let mrc = if has_prev {
        ::obj_put_cas(store, mkey[..], prev_etag[..], enc[..], new_etag)
    } else {
        ::obj_put_if_absent(store, mkey[..], enc[..], new_etag)
    };
    if mrc == storage_sim::OBJ_OK { return true; }
    if mrc == storage_sim::OBJ_ERR {
        var check_raw: u8[>..] = [];
        var check_et: u8[>..] = [];
        if ::obj_get(store, mkey[..], check_raw, check_et) {
            var cm = DrManifest {};
            if decode_manifest(check_raw[..], cm) && blake3::digest_eq(cm.manifest_hash, man_out.manifest_hash) {
                return true;
            }
        }
    }
    return false;
}

// ---- `<100 ms` Lazy-Hydrating Writable Restore Handle ----

root struct LazyDrHandle {
    ready:         bool                      = false,
    version:       u64                       = 0,
    base_lsn:      u64                       = 0,
    max_lsn:       u64                       = 0,
    tenant_id:     u64                       = 0,
    epoch:         u64                       = 1,
    bloom:         u64[BLOOM_WORDS]          = [0; 32],
    chunks:        ChunkMeta[>..]            = [],
    aead:          AeadCfg                   = AeadCfg {},
    hydrated:      u8[>..]                   = [],
    cache_arena:   u8[>..]                   = [],
    cache_recs:    gfork_core::KvRec[>..]    = [],
    cache_buckets: dictionary<u64, i64>      = dictionary<u64, i64> {},
    s3_fetches:    i64                       = 0,
    bloom_skips:   i64                       = 0,
}

fn reset_lazy_handle(h: LazyDrHandle&) {
    h.ready = false;
    h.version = 0;
    h.base_lsn = 0;
    h.max_lsn = 0;
    h.tenant_id = 0;
    h.epoch = 1;
    for i in 0..BLOOM_WORDS { h.bloom[i] = 0; }
    h.chunks.clear();
    h.hydrated.clear();
    h.cache_arena.clear();
    h.cache_recs.clear();
    h.cache_buckets.clear();
    h.s3_fetches = 0;
    h.bloom_skips = 0;
}

// Opens node WRITABLE in `<100 ms` by fetching ONLY the Ed25519-verified manifest (0 cold chunks fetched!).
fn open_lazy_restore<D, C, S>(h: LazyDrHandle&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                              store: C&, signer: const S&, aead: const AeadCfg&,
                              branch: const u8[:], expected_min_lsn: u64) -> bool {
    reset_lazy_handle(h);
    if !valid_branch_name(branch) { return false; }
    var mkey: u8[>..] = [];
    manifest_key(branch, mkey);
    var raw: u8[>..] = [];
    var etag: u8[>..] = [];
    if !::obj_get(store, mkey[..], raw, etag) { return false; }
    var man = DrManifest {};
    if !decode_manifest(raw[..], man) { return false; }
    // Verify exact branch & tenant/epoch binding BEFORE trusting the manifest!
    if man.branch[..] != branch { return false; }
    if aead.enabled && (man.tenant_id != aead.tenant_id || man.epoch != aead.epoch) { return false; }
    if !tls_crypto::verify_bytes(signer, man.manifest_hash[..], man.sig) { return false; }
    if man.max_lsn < expected_min_lsn { return false; }
    h.version = man.version;
    h.base_lsn = man.base_lsn;
    h.max_lsn = man.max_lsn;
    h.tenant_id = man.tenant_id;
    h.epoch = man.epoch;
    for i in 0..BLOOM_WORDS { h.bloom[i] = man.bloom[i]; }
    for ch in man.chunks {
        h.chunks.push(ch);
        h.hydrated.push(0);
    }
    h.aead = aead;
    // Advance local core LSN floor so post-restore writes never collide or regress!
    if man.max_lsn > core.bounds.tail {
        if !gfork_core::advance_lsn_floor(core, dev, s, man.max_lsn) { return false; }
    }
    h.ready = true;
    return true;
}

// Lazy point read: Bloom-negative returns immediately (0 S3 GETs!); otherwise hydrates needed cold chunks
// on demand newest-to-oldest with monotonic LSN cache insertion, verifying AEAD AAD + BLAKE3 digest!
fn lazy_get<C>(h: LazyDrHandle&, store: C&, table_id: u8, key: const u8[:], out: u8[>..]&) -> bool, bool {
    out.clear();
    if !h.ready { return false, false; }
    let ci = gfork_core::arena_index_find(h.cache_buckets, h.cache_recs[..], h.cache_arena[..], table_id, key, false);
    if ci >= 0 {
        let rec = h.cache_recs[ci];
        if !rec.deleted { out.append(h.cache_arena[rec.v_off..rec.v_off + rec.v_len]); }
        return !rec.deleted, true;
    }
    if !bloom_may_contain(h.bloom, key) {
        h.bloom_skips += 1;
        return false, true;
    }
    var kbuf: u8[>..] = [];
    var raw: u8[>..] = [];
    var etag: u8[>..] = [];
    var plain: u8[>..] = [];
    var recs: gfork_core::KvRec[>..] = [];
    var s_arena: u8[>..] = [];
    var i = h.chunks.len - 1;
    while i >= 0 {
        if h.hydrated[i] == 0 {
            let ch = h.chunks[i];
            gfork_core::chunk_obj_key(ch.obj_digest, kbuf);
            if !::obj_get(store, kbuf[..], raw, etag) { return false, false; }
            h.s3_fetches += 1;
            plain.clear();
            if ch.encrypted {
                if !h.aead.enabled { return false, false; }
                if !open_chunk_aead(h.aead, ch.max_lsn, i as u64, ch.digest, raw[..], plain) {
                    return false, false;
                }
            } else {
                plain.append(raw[..]);
            }
            if !gfork_core::decode_cold_segment(plain[..], ch.digest, recs, s_arena) {
                return false, false;
            }
            for rec in recs {
                // `monotonic = true`: older chunks NEVER overwrite newer cached values or resurrect deletes!
                let _ = gfork_core::arena_index_put(h.cache_buckets, h.cache_recs, h.cache_arena,
                                                    rec.table_id, rec.deleted, rec.lsn, rec.ts, 0,
                                                    s_arena[rec.k_off..rec.k_off + rec.k_len],
                                                    s_arena[rec.v_off..rec.v_off + rec.v_len], true);
            }
            h.hydrated[i] = 1;
            let hi = gfork_core::arena_index_find(h.cache_buckets, h.cache_recs[..], h.cache_arena[..], table_id, key, false);
            if hi >= 0 {
                let rec = h.cache_recs[hi];
                if !rec.deleted { out.append(h.cache_arena[rec.v_off..rec.v_off + rec.v_len]); }
                return !rec.deleted, true;
            }
        }
        i -= 1;
    }
    return false, true;
}

// ---- `<10 ms` Zero-Copy Copy-on-Write Branching ----

fn branch_from_s3<C, S>(store: C&, signer: const S&, src_branch: const u8[:],
                        new_branch: const u8[:], now_wall: time::WallSec) -> bool {
    if !valid_branch_name(src_branch) || !valid_branch_name(new_branch) { return false; }
    var skey: u8[>..] = [];
    manifest_key(src_branch, skey);
    var raw: u8[>..] = [];
    var etag: u8[>..] = [];
    if !::obj_get(store, skey[..], raw, etag) { return false; }
    var bm = DrManifest {};
    if !decode_manifest(raw[..], bm) { return false; }
    if bm.branch[..] != src_branch { return false; }
    if !tls_crypto::verify_bytes(signer, bm.manifest_hash[..], bm.sig) { return false; }

    bm.branch.clear();
    bm.branch.append(new_branch);
    bm.version = 1;
    bm.created_wall = now_wall.sec;
    if !compute_dr_hash(bm, bm.manifest_hash) { return false; }
    bm.sig = tls_crypto::sign_bytes(signer, bm.manifest_hash[..]);

    var dkey: u8[>..] = [];
    manifest_key(new_branch, dkey);
    var enc: u8[>..] = [];
    if !encode_manifest(bm, enc) { return false; }
    var detag: u8[>..] = [];
    let rc = ::obj_put_if_absent(store, dkey[..], enc[..], detag);
    if rc == storage_sim::OBJ_OK { return true; }
    if rc == storage_sim::OBJ_ERR {
        var chk_raw: u8[>..] = [];
        var chk_et: u8[>..] = [];
        if ::obj_get(store, dkey[..], chk_raw, chk_et) {
            var cm = DrManifest {};
            if decode_manifest(chk_raw[..], cm) && blake3::digest_eq(cm.manifest_hash, bm.manifest_hash) {
                return true;
            }
        }
    }
    return false;
}

// ---- Safe `WallSec` Grace-Window GC Across Verified Active Branches ----
// shortcut: single-phase grace window over `max(created_wall)` of active manifests; production
// multi-writer buckets should pair this with two-phase mark/sweep or per-object S3 Last-Modified.
fn gc_unreferenced_chunks<C, S>(store: C&, signer: const S&, active_branches: const (const u8[:])[:],
                                now_wall: time::WallSec, grace_sec: i64) -> i64 {
    if active_branches.len == 0 || grace_sec < 0 { return 0; }
    var live_keys: u8[][>..] = [];
    var mkey: u8[>..] = [];
    var raw: u8[>..] = [];
    var etag: u8[>..] = [];
    var ckey: u8[>..] = [];
    var max_created: i64 = 0;
    for br in active_branches {
        if !valid_branch_name(br) { return 0; }
        manifest_key(br, mkey);
        if !::obj_get(store, mkey[..], raw, etag) { return 0; } // Fail closed: never GC if any active manifest is unreadable!
        var m = DrManifest {};
        if !decode_manifest(raw[..], m) { return 0; }
        if m.branch[..] != br { return 0; }
        if !tls_crypto::verify_bytes(signer, m.manifest_hash[..], m.sig) { return 0; }
        if m.created_wall > max_created { max_created = m.created_wall; }
        for ch in m.chunks {
            gfork_core::chunk_obj_key(ch.obj_digest, ckey);
            live_keys.push(str(ckey[..]));
        }
    }
    if now_wall.sec < max_created || (now_wall.sec - max_created) < grace_sec { return 0; }

    var all_chunks: u8[][>..] = [];
    if !::obj_list(store, "chunks/", all_chunks) { return 0; }
    var deleted: i64 = 0;
    for ck in all_chunks {
        var referenced = false;
        for lk in live_keys {
            if ck[..] == lk[..] { referenced = true; break; }
        }
        if !referenced {
            if ::obj_del(store, ck[..]) { deleted += 1; }
        }
    }
    return deleted;
}
