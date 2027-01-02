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
import os;
import sim;
import time;
import binary;
import csr;
import blake3;
import bits;
import ilp;
import zstd;
import storage_sim;
import gfork_core;
import merkle_log;
import secret;
import tls_crypto;
import string_dictionary;
import gfork_pack.riblt;
import cert_admit;

namespace s3_dr;

const MANIFEST_MAGIC:    u32         = 0x31524447; // "GDR1"
const MANIFEST_FMT_V2:   u32         = 2;
const MANIFEST_FMT_V3:   u32         = 3;          // v2 + per-chunk `bits::BinaryFuse8` (`0.39%` FPR, 3 lookups, 0 FN!)
const BLOOM_WORDS:       i64         = 32;         // 2048 bits (256 bytes)
const CHUNK_META_LEN:    i64         = 93;         // v1: 8+8+8+4 + 32(digest) + 32(obj_digest) + 1(encrypted)
const CHUNK_META_V2_LEN: i64         = 109;        // v2: + 16B per-chunk 128-bit Bloom `(bloom_lo, bloom_hi)`
const HDR_LEN:           i64         = 64;         // magic(4)+ver(8)+base(8)+max(8)+wall(8)+tenant(8)+epoch(8)+blen(4)+nch(4)+fmt_ver(4)
const DR_PARENT_KEY:     const u8[:] = "_dr/parent_manifest";

struct AeadCfg {
    enabled:    bool   = false,
    #secret key32: u8[32] = [0; 32],
    tenant_id:  u64    = 0,
    epoch:      u64    = 1,
    aead_kid:   u32    = 0,
    signer_kid: u32    = 0,
}

struct WitnessPin {
    enabled:             bool   = false,
    min_lsn:             u64    = 0,
    min_version:         u64    = 0,
    expected_signer_kid: u32    = 0,
    check_mmr:           bool   = false,
    min_merkle_n:        u64    = 0,
    expected_mmr_root:   u8[32] = [0; 32],
}

const CHUNK_FLAG_ENC:  u8 = 1;
const CHUNK_FLAG_ZSTD: u8 = 2; // Stage 43D: Zstd BEFORE AEAD (tenant-isolated subkey, auto-bail if < 1.15x!)

struct ChunkMeta {
    seg_id:     u64    = 0,
    min_lsn:    u64    = 0,
    max_lsn:    u64    = 0,
    disk_len:   u32    = 0,
    digest:     u8[32] = [0; 32], // BLAKE3-256 of plaintext cold segment
    obj_digest: u8[32] = [0; 32], // S3 object key digest (== digest if plaintext; key/AAD-scoped if AEAD)
    encrypted:  bool   = false,
    compressed: bool   = false,   // Stage 43D: Zstd-before-AEAD flag (serialized in `cb[92] & CHUNK_FLAG_ZSTD`)
    bloom_lo:   u64    = 0,       // Per-chunk 128-bit Bloom filter (low 64 bits)
    bloom_hi:   u64    = 0,       // Per-chunk 128-bit Bloom filter (high 64 bits)
}

root struct DrManifest {
    version:       u64                          = 0,
    base_lsn:      u64                          = 0,
    max_lsn:       u64                          = 0,
    created_wall:  i64                          = 0, // UTC WallSec
    tenant_id:     u64                          = 0,
    epoch:         u64                          = 1,
    schema_ver:    u32                          = 1,
    aead_kid:      u32                          = 0,
    signer_kid:    u32                          = 0,
    merkle_n:      u64                          = 0,
    mmr_root:      u8[32]                       = [0; 32],
    branch:        u8[>..]                      = [],
    bloom:         u64[BLOOM_WORDS]             = [0; 32],
    chunks:        ChunkMeta[>..]               = [],
    chunk_fuses:   bits::BinaryFuseDesc[>..]    = [],
    chunk_fuse_fp: u8[>..]                      = [],
    cursors:       gfork_core::DurableCursor[>..] = [],
    manifest_hash: u8[32]                       = [0; 32],
    sig:           u8[64]                       = [0; 64],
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

fn derive_chunk_subkey(cfg: const AeadCfg&, aad: const u8[32]&, plain_digest: const u8[32]&,
                       compressed: bool = false) -> u8[32] {
    var mat: u8[96] = [0; 96];
    for i in 0..32 { mat[i] = cfg.key32[i]; }
    for i in 0..32 { mat[32 + i] = aad[i]; }
    for i in 0..32 { mat[64 + i] = plain_digest[i]; }
    let ctx = if compressed { "gfork.s3dr.chunk.zstd.v1" } else { "gfork.s3dr.chunk.v1" };
    let subkey = blake3::derive_key(ctx, mat[..]);
    secure_zero(mat[..]);
    return subkey;
}

fn derive_aead_obj_digest(cfg: const AeadCfg&, aad: const u8[32]&, plain_digest: const u8[32]&) -> u8[32] {
    var mat: u8[96] = [0; 96];
    for i in 0..32 { mat[i] = cfg.key32[i]; }
    for i in 0..32 { mat[32 + i] = aad[i]; }
    for i in 0..32 { mat[64 + i] = plain_digest[i]; }
    let obj_d = blake3::derive_key("gfork.s3dr.objkey.v1", mat[..]);
    secure_zero(mat[..]);
    return secret::declassify(obj_d);
}

fn seal_chunk_aead(cfg: const AeadCfg&, lsn: u64, chunk_idx: u64, plain_digest: const u8[32]&,
                   plain: const u8[:], out: u8[>..]&, compressed: bool = false) -> bool {
    out.clear();
    var aad: u8[32] = [0; 32];
    build_chunk_aad(cfg.tenant_id, cfg.epoch, lsn, chunk_idx, aad);
    var subkey = derive_chunk_subkey(cfg, aad, plain_digest, compressed);
    // Unique derived 256-bit subkey per (master_key, tenant, epoch, lsn, chunk_idx, plain_digest, compressed):
    // fixed 12-byte zero nonce is strictly single-use, restart-safe, and 100% VOPR-deterministic!
    let nonce: u8[12] = [0; 12];
    var ct: u8[>..] = [];
    let ok = tls_crypto::aead_seal(subkey[..], nonce[..], aad[..], plain, ct);
    secure_zero(subkey[..]);
    if !ok { return false; }
    out.append(ct[..]);
    return true;
}

fn open_chunk_aead(cfg: const AeadCfg&, lsn: u64, chunk_idx: u64, plain_digest: const u8[32]&,
                   sealed: const u8[:], plain_out: u8[>..]&, compressed: bool = false) -> bool {
    plain_out.clear();
    if sealed.len < 16 { return false; }
    var aad: u8[32] = [0; 32];
    build_chunk_aad(cfg.tenant_id, cfg.epoch, lsn, chunk_idx, aad);
    var subkey = derive_chunk_subkey(cfg, aad, plain_digest, compressed);
    let nonce: u8[12] = [0; 12];
    var raw_pt: u8[>..] = [];
    let ok = tls_crypto::aead_open(subkey[..], nonce[..], aad[..], sealed, raw_pt);
    secure_zero(subkey[..]);
    if !secret::declassify(ok) { return false; }
    // Restored storage-engine block crosses the DR encryption boundary after AEAD tag auth.
    plain_out.append(secret::declassify(raw_pt[..]));
    return true;
}

// ---- Manifest Canonical Serialization, Signing & Verification ----

fn manifest_key(branch: const u8[:], out: u8[>..]&) {
    out.clear();
    out.append("manifests/");
    out.append(branch);
    out.append("/head");
}

fn manifest_version_key(branch: const u8[:], version: u64, out: u8[>..]&) {
    out.clear();
    out.append("manifests/");
    out.append(branch);
    out.append("/v");
    format(out, version);
}

pure fn chunk_bloom_bits(key: const u8[:]) -> u64, u64 {
    let kh = gfork_core::key_hash64(0, key);
    return gfork_core::cold_bloom_bits(kh);
}

// Single canonical serialization for BOTH hashing and wire encoding (v2 preserves bytes 0..60 layout!).
fn encode_manifest_body(m: const DrManifest&, out: u8[>..]&) -> bool {
    out.clear();
    if !valid_branch_name(m.branch[..]) || m.chunks.len > 1000000 || m.cursors.len > 4096 { return false; }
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
    let has_fuses = m.chunks.len > 0 && m.chunk_fuses.len == m.chunks.len;
    binary::put_u32le(hdr[..], 60, if has_fuses { MANIFEST_FMT_V3 } else { MANIFEST_FMT_V2 });
    out.append(hdr[..]);
    out.append(m.branch[..]);
    var bbuf: u8[256] = [0; 256];
    for i in 0..BLOOM_WORDS { binary::put_u64le(bbuf[..], i * 8, m.bloom[i]); }
    out.append(bbuf[..]);
    for ch in m.chunks {
        var cb: u8[CHUNK_META_V2_LEN] = [0; 109];
        binary::put_u64le(cb[..], 0, ch.seg_id);
        binary::put_u64le(cb[..], 8, ch.min_lsn);
        binary::put_u64le(cb[..], 16, ch.max_lsn);
        binary::put_u32le(cb[..], 24, ch.disk_len);
        for j in 0..32 { cb[28 + j] = ch.digest[j]; }
        for j in 0..32 { cb[60 + j] = ch.obj_digest[j]; }
        var cfl: u8 = 0;
        if ch.encrypted { cfl |= CHUNK_FLAG_ENC; }
        if ch.compressed { cfl |= CHUNK_FLAG_ZSTD; }
        cb[92] = cfl;
        binary::put_u64le(cb[..], 93, ch.bloom_lo);
        binary::put_u64le(cb[..], 101, ch.bloom_hi);
        out.append(cb[..]);
    }
    var ext: u8[56] = [0; 56];
    binary::put_u32le(ext[..], 0, m.schema_ver);
    binary::put_u32le(ext[..], 4, m.aead_kid);
    binary::put_u32le(ext[..], 8, m.signer_kid);
    binary::put_u64le(ext[..], 12, m.merkle_n);
    for j in 0..32 { ext[20 + j] = m.mmr_root[j]; }
    binary::put_u32le(ext[..], 52, m.cursors.len as! u32);
    out.append(ext[..]);
    var ctail: u8[16] = [0; 16];
    for cur in m.cursors {
        if cur.group_len <= 0 || cur.group_len > 64 { return false; }
        out.push(cur.group_len as! u8);
        out.append(cur.group[..cur.group_len]);
        binary::put_u64le(ctail[..], 0, cur.acked_lsn);
        binary::put_u64le(ctail[..], 8, cur.updated_ms);
        out.append(ctail[..]);
    }
    if has_fuses {
        for fi in 0..m.chunk_fuses.len {
            bits::bf8_desc_encode(m.chunk_fuses[fi], m.chunk_fuse_fp[..], out);
        }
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
    out.schema_ver = 1;
    out.aead_kid = 0;
    out.signer_kid = 0;
    out.merkle_n = 0;
    out.mmr_root = [0; 32];
    out.branch.clear();
    for i in 0..BLOOM_WORDS { out.bloom[i] = 0; }
    out.chunks.clear();
    out.chunk_fuses.clear();
    out.chunk_fuse_fp.clear();
    out.cursors.clear();
    out.manifest_hash = [0; 32];
    out.sig = [0; 64];
}

fn decode_manifest(raw: const u8[:], out: DrManifest&) -> bool {
    reset_manifest(out);
    if raw.len < HDR_LEN + 256 + 96 { return false; }
    let c0 = binary::open_single_read(raw);
    let hdr, ok_hdr, c1 = binary::open_single_read_span<64>(raw, c0);
    let _ = binary::close_single_read(c1);
    if !ok_hdr { return false; }
    if binary::span_u32le<64>(hdr, 0) != MANIFEST_MAGIC { return false; }
    let fmt_ver = binary::span_u32le<64>(hdr, 60);
    if fmt_ver != 0 && fmt_ver != MANIFEST_FMT_V2 && fmt_ver != MANIFEST_FMT_V3 { return false; }
    let has_v2 = fmt_ver == MANIFEST_FMT_V2 || fmt_ver == MANIFEST_FMT_V3;
    out.version = binary::span_u64le<64>(hdr, 4);
    out.base_lsn = binary::span_u64le<64>(hdr, 12);
    out.max_lsn = binary::span_u64le<64>(hdr, 20);
    out.created_wall = binary::span_u64le<64>(hdr, 28) as! i64;
    out.tenant_id = binary::span_u64le<64>(hdr, 36);
    out.epoch = binary::span_u64le<64>(hdr, 44);
    let blen = binary::span_u32le<64>(hdr, 52) as i64;
    let nch = binary::span_u32le<64>(hdr, 56) as i64;
    if blen <= 0 || blen > 128 || nch < 0 || nch > 1000000 { return false; }
    let ch_stride = if has_v2 { CHUNK_META_V2_LEN } else { CHUNK_META_LEN };
    let min_body = HDR_LEN + blen + 256 + nch * ch_stride + (if has_v2 { 56 } else { 0 });
    if raw.len < min_body + 96 { return false; }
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
        if enc_b > (CHUNK_FLAG_ENC | CHUNK_FLAG_ZSTD) { return false; } // Reject non-canonical flags byte!
        var c = ChunkMeta {
            seg_id:     binary::u64le(raw, pos + 0),
            min_lsn:    binary::u64le(raw, pos + 8),
            max_lsn:    binary::u64le(raw, pos + 16),
            disk_len:   binary::u32le(raw, pos + 24),
            encrypted:  (enc_b & CHUNK_FLAG_ENC) != 0,
            compressed: (enc_b & CHUNK_FLAG_ZSTD) != 0,
            bloom_lo:   if has_v2 { binary::u64le(raw, pos + 93) } else { 0 },
            bloom_hi:   if has_v2 { binary::u64le(raw, pos + 101) } else { 0 },
        };
        binary::copy_bytes(c.digest[..], raw[pos + 28..pos + 60]);
        binary::copy_bytes(c.obj_digest[..], raw[pos + 60..pos + 92]);
        out.chunks.push(c);
        pos += ch_stride;
    }
    if has_v2 {
        out.schema_ver = binary::u32le(raw, pos + 0);
        out.aead_kid = binary::u32le(raw, pos + 4);
        out.signer_kid = binary::u32le(raw, pos + 8);
        out.merkle_n = binary::u64le(raw, pos + 12);
        binary::copy_bytes(out.mmr_root[..], raw[pos + 20..pos + 52]);
        let ncurs = binary::u32le(raw, pos + 52) as i64;
        pos += 56;
        if ncurs < 0 || ncurs > 4096 { return false; }
        for _ in 0..ncurs {
            if pos + 1 > raw.len - 96 { return false; }
            let gl = raw[pos] as i64;
            pos += 1;
            if gl <= 0 || gl > 64 || pos + gl + 16 > raw.len - 96 { return false; }
            var dc = gfork_core::DurableCursor { group_len: gl, .. };
            binary::copy_bytes(dc.group[0..gl], raw[pos..pos + gl]);
            pos += gl;
            dc.acked_lsn = binary::u64le(raw, pos);
            dc.updated_ms = binary::u64le(raw, pos + 8);
            pos += 16;
            out.cursors.push(dc);
        }
        if fmt_ver == MANIFEST_FMT_V3 {
            for _ in 0..nch {
                if !bits::bf8_desc_decode(raw[..raw.len - 96], pos, out.chunk_fuses, out.chunk_fuse_fp) { return false; }
            }
        }
    }
    if pos + 96 != raw.len { return false; }
    binary::copy_bytes(out.manifest_hash[..], raw[pos..pos + 32]);
    binary::copy_bytes(out.sig[..], raw[pos + 32..pos + 96]);
    let expect = blake3::hash(raw[..pos]);
    return blake3::digest_eq(expect, out.manifest_hash);
}

// ---- Idempotent Chunk Upload (Handles `412` and `AmbiguousPut` Cleanly!) ----

fn upload_chunk_idempotent<C>(store: C&, key: const u8[:], data: const u8[:]) -> bool {
    let want_dig = blake3::hash(data);
    var cur: u8[>..] = [];
    var etag: u8[>..] = [];
    if ::obj_has(store, key) {
        if !::obj_get(store, key, cur, etag) { return false; }
        let got_dig = blake3::hash(cur[..]);
        return cur.len == data.len && blake3::digest_eq(got_dig, want_dig);
    }
    for _ in 0..3 {
        let rc = ::obj_put_if_absent(store, key, data, etag);
        if rc == storage_sim::OBJ_OK {
            if ::obj_has(store, key) { return true; }
            continue;
        }
        if rc == storage_sim::OBJ_412 {
            // Fail closed on split-brain key collision: existing object MUST match our exact BLAKE3 digest!
            cur.clear(); etag.clear();
            if ::obj_get(store, key, cur, etag) {
                let got_dig = blake3::hash(cur[..]);
                return cur.len == data.len && blake3::digest_eq(got_dig, want_dig);
            }
            continue;
        }
        // AmbiguousPut: verify whether our exact digest landed durably before retrying!
        cur.clear(); etag.clear();
        if ::obj_get(store, key, cur, etag) {
            let got_dig = blake3::hash(cur[..]);
            return cur.len == data.len && blake3::digest_eq(got_dig, want_dig);
        }
    }
    return false;
}

// ---- Backup `GforkCore` to Any `<C>` `ObjectStore` ----

fn backup_to_s3<D, C, S>(core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&, store: C&,
                         signer: const S&, aead: const AeadCfg&, branch: const u8[:],
                         now_wall: time::WallSec, man_out: DrManifest&) -> bool {
    reset_manifest(man_out);
    if !valid_branch_name(branch) { return false; }

    // Load & cryptographically verify parent manifest BEFORE `flush_cold` so `core.next_seg_id`
    // stays strictly above every inherited parent `seg_id` even after a local reboot!
    var parent_raw: u8[>..] = [];
    let has_parent, parent_iok = gfork_core::get(core, dev, s, gfork_core::TX_TABLE_ID, DR_PARENT_KEY, parent_raw);
    if !parent_iok { return false; }
    var pman = DrManifest {};
    if has_parent {
        if !decode_manifest(parent_raw[..], pman) { return false; }
        if !tls_crypto::verify_bytes(signer, pman.manifest_hash[..], pman.sig) { return false; }
        if aead.enabled && (pman.tenant_id != aead.tenant_id || pman.epoch != aead.epoch) { return false; }
        var max_parent_seg: u64 = 0;
        for pch in pman.chunks {
            if pch.seg_id > max_parent_seg { max_parent_seg = pch.seg_id; }
        }
        if max_parent_seg + 1 > core.next_seg_id { core.next_seg_id = max_parent_seg + 1; }
    }

    gfork_core::freeze_warm(core);
    if !gfork_core::flush_cold(core, dev, s) { return false; }

    var mkey: u8[>..] = [];
    manifest_key(branch, mkey);
    var prev_raw: u8[>..] = [];
    var prev_etag: u8[>..] = [];
    var has_prev = false;
    var next_ver: u64 = 1;
    var prev_man = DrManifest {};
    if ::obj_get(store, mkey[..], prev_raw, prev_etag) {
        if !decode_manifest(prev_raw[..], prev_man) { return false; }
        if prev_man.branch[..] != branch { return false; }
        if !tls_crypto::verify_bytes(signer, prev_man.manifest_hash[..], prev_man.sig) { return false; }
        if prev_man.version == 0xFFFFFFFFFFFFFFFF { return false; }
        next_ver = prev_man.version + 1;
        has_prev = true;
    }

    man_out.version = next_ver;
    man_out.base_lsn = core.bounds.flushed;
    man_out.max_lsn = core.bounds.tail;
    man_out.created_wall = now_wall.sec;
    man_out.tenant_id = aead.tenant_id;
    man_out.epoch = aead.epoch;
    man_out.schema_ver = core.cfg.schema_ver;
    man_out.aead_kid = aead.aead_kid;
    man_out.signer_kid = aead.signer_kid;
    man_out.branch.append(branch);
    for cur in core.cursors { man_out.cursors.push(cur); }

    if has_parent {
        for i in 0..BLOOM_WORDS { man_out.bloom[i] |= pman.bloom[i]; }
        for pch in pman.chunks { man_out.chunks.push(pch); }
        if pman.chunk_fuses.len == pman.chunks.len {
            for pf in pman.chunk_fuses {
                let re_off = man_out.chunk_fuse_fp.len;
                if pf.fp_len > 0 && pf.fp_off >= 0 && pf.fp_off + pf.fp_len <= pman.chunk_fuse_fp.len {
                    man_out.chunk_fuse_fp.append(pman.chunk_fuse_fp[pf.fp_off..pf.fp_off + pf.fp_len]);
                    man_out.chunk_fuses.push(bits::BinaryFuseDesc {
                        seed: pf.seed, seg_len: pf.seg_len, seg_len_mask: pf.seg_len_mask,
                        seg_cnt_len: pf.seg_cnt_len, fp_off: re_off, fp_len: pf.fp_len,
                    });
                } else {
                    man_out.chunk_fuses.push(bits::BinaryFuseDesc {});
                }
            }
        } else {
            for _ in 0..pman.chunks.len { man_out.chunk_fuses.push(bits::BinaryFuseDesc {}); }
        }
    }

    var seg_buf: u8[>..] = [];
    var kbuf: u8[>..] = [];
    var payload_buf: u8[>..] = [];
    var recs: gfork_core::KvRec[>..] = [];
    var s_arena: u8[>..] = [];
    let prev_aead_match = has_prev &&
                          prev_man.tenant_id == aead.tenant_id &&
                          prev_man.epoch == aead.epoch &&
                          prev_man.aead_kid == aead.aead_kid;
    var reused_any_prev = false;
    for idx in 0..core.cold_segs.len {
        let desc = core.cold_segs[idx];
        // Use immutable `desc.seg_id` in AAD instead of positional `idx` so merging/compacting never breaks decryption!
        var base_dig = desc.digest;
        if aead.enabled {
            var aad: u8[32] = [0; 32];
            build_chunk_aad(aead.tenant_id, aead.epoch, desc.max_lsn, desc.seg_id, aad);
            base_dig = derive_aead_obj_digest(aead, aad, desc.digest);
        }
        // Stage 53B (`53B-STORAGE-HARDEN`): Incremental Zstd/AEAD reuse from `prev_man` (0 NVMe read, 0 Zstd, 0 BinaryFuse8, 0 PUT!),
        // verifying exact `base_dig`/`z_dig` derived from active `aead.key32` so key rotation NEVER reuses old ciphertext!
        var prev_hit: i64 = -1;
        if prev_aead_match {
            for pi in 0..prev_man.chunks.len {
                let pc = prev_man.chunks[pi];
                if pc.seg_id == desc.seg_id && pc.max_lsn == desc.max_lsn &&
                   pc.encrypted == aead.enabled && pc.disk_len == desc.disk_len &&
                   blake3::digest_eq(pc.digest, desc.digest) {
                    let exp_obj = if pc.compressed {
                        blake3::derive_key("gfork.s3dr.zstd.v1", base_dig[..])
                    } else { base_dig };
                    if blake3::digest_eq(pc.obj_digest, exp_obj) {
                        gfork_core::chunk_obj_key(pc.obj_digest, kbuf);
                        if ::obj_has(store, kbuf[..]) { prev_hit = pi; break; }
                    }
                }
            }
        }
        if prev_hit >= 0 {
            reused_any_prev = true;
            let pc = prev_man.chunks[prev_hit];
            man_out.chunks.push(pc);
            if prev_hit < prev_man.chunk_fuses.len {
                let pf = prev_man.chunk_fuses[prev_hit];
                let re_off = man_out.chunk_fuse_fp.len;
                if pf.fp_len > 0 && pf.fp_off >= 0 && pf.fp_off + pf.fp_len <= prev_man.chunk_fuse_fp.len {
                    man_out.chunk_fuse_fp.append(prev_man.chunk_fuse_fp[pf.fp_off..pf.fp_off + pf.fp_len]);
                    man_out.chunk_fuses.push(bits::BinaryFuseDesc {
                        seed: pf.seed, seg_len: pf.seg_len, seg_len_mask: pf.seg_len_mask,
                        seg_cnt_len: pf.seg_cnt_len, fp_off: re_off, fp_len: pf.fp_len,
                    });
                } else {
                    man_out.chunk_fuses.push(bits::BinaryFuseDesc {});
                }
            } else {
                man_out.chunk_fuses.push(bits::BinaryFuseDesc {});
            }
            continue;
        }

        let rr = gfork_core::bio_read(dev, s, desc.disk_off as i64, desc.disk_len as i64, seg_buf);
        if !storage_sim::io_ok(rr) || rr.bytes < (desc.disk_len as i64) { return false; }
        if !gfork_core::decode_cold_segment(seg_buf[..], desc.digest, recs, s_arena) { return false; }
        var c_blo: u64 = 0;
        var c_bhi: u64 = 0;
        var c_khs: u64[>..] = [];
        for rec in recs {
            let rk = s_arena[rec.k_off..rec.k_off + rec.k_len];
            bloom_set(man_out.bloom, rk);
            let blo, bhi = chunk_bloom_bits(rk);
            c_blo |= blo;
            c_bhi |= bhi;
            c_khs.push(gfork_core::key_hash64(rec.table_id, rk));
        }
        if !bits::bf8_append_slab(c_khs[..], man_out.chunk_fuses, man_out.chunk_fuse_fp) {
            man_out.chunk_fuses.push(bits::BinaryFuseDesc {});
        }

        // Check BOTH uncompressed AND Zstd object keys BEFORE compressing (kills Zstd re-compression miss!).
        var obj_dig = base_dig;
        var was_comp = false;
        gfork_core::chunk_obj_key(obj_dig, kbuf);
        var already_in_s3 = ::obj_has(store, kbuf[..]);
        if !already_in_s3 && seg_buf.len >= 512 {
            let z_dig = blake3::derive_key("gfork.s3dr.zstd.v1", base_dig[..]);
            gfork_core::chunk_obj_key(z_dig, kbuf);
            if ::obj_has(store, kbuf[..]) {
                obj_dig = z_dig;
                was_comp = true;
                already_in_s3 = true;
            }
        }
        if !already_in_s3 {
            var comp_buf: u8[>..] = [];
            if seg_buf.len >= 512 {
                zstd::compress(seg_buf[..], comp_buf);
                if comp_buf.len * 100 < seg_buf.len * 88 {
                    was_comp = true;
                    obj_dig = blake3::derive_key("gfork.s3dr.zstd.v1", base_dig[..]);
                }
            }
            gfork_core::chunk_obj_key(obj_dig, kbuf);
            payload_buf.clear();
            let plain_in = if was_comp { comp_buf[..] } else { seg_buf[..] };
            if aead.enabled {
                if !seal_chunk_aead(aead, desc.max_lsn, desc.seg_id, desc.digest, plain_in, payload_buf, was_comp) {
                    return false;
                }
            } else {
                payload_buf.append(plain_in);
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
            compressed: was_comp,
            bloom_lo:   c_blo,
            bloom_hi:   c_bhi,
        });
    }
    if reused_any_prev {
        for i in 0..BLOOM_WORDS { man_out.bloom[i] |= prev_man.bloom[i]; }
    }

    // Stage 43D: Populate `CompactMmr` (1.7 KiB frontier) root & leaf count over ALL manifest chunks!
    var cmmr = merkle_log::CompactMmr {};
    merkle_log::compact_init(cmmr);
    for ch in man_out.chunks {
        let _ = merkle_log::compact_append_leaf_digest(cmmr, ch.digest);
    }
    man_out.merkle_n = cmmr.leaf_count;
    man_out.mmr_root = merkle_log::compact_root(cmmr);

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
    var head_ok = mrc == storage_sim::OBJ_OK;
    if !head_ok && mrc == storage_sim::OBJ_ERR {
        var check_raw: u8[>..] = [];
        var check_et: u8[>..] = [];
        if ::obj_get(store, mkey[..], check_raw, check_et) {
            var cm = DrManifest {};
            if decode_manifest(check_raw[..], cm) && blake3::digest_eq(cm.manifest_hash, man_out.manifest_hash) {
                head_ok = true;
            }
        }
    }
    if head_ok {
        // Write immutable audit copy `manifests/<branch>/v<ver>` AFTER `head` CAS succeeds so `v<ver>` never diverges!
        var vkey: u8[>..] = [];
        manifest_version_key(branch, man_out.version, vkey);
        let _ = upload_chunk_idempotent(store, vkey[..], enc[..]);
        gfork_core::set_s3_acked_lsn(core, man_out.max_lsn);
        return true;
    }
    return false;
}

// Deterministic per-microbatch AEAD AAD & subkey binding `(tenant, epoch, last_lsn, first_lsn, blake3(branch))`
// so cross-branch WAL ciphertext substitution is cryptographically rejected!
fn build_wal_batch_aad(cfg: const AeadCfg&, branch: const u8[:],
                       first_lsn: u64, last_lsn: u64, aad_out: u8[64]&) {
    var base32: u8[32] = [0; 32];
    build_chunk_aad(cfg.tenant_id, cfg.epoch, last_lsn, first_lsn, base32);
    let br_h = blake3::hash(branch);
    for i in 0..32 {
        aad_out[i] = base32[i];
        aad_out[32 + i] = br_h[i];
    }
}

fn derive_wal_batch_subkey(cfg: const AeadCfg&, aad64: const u8[64]&, plain_digest: const u8[32]&) -> u8[32] {
    var mat: u8[128] = [0; 128];
    for i in 0..32 { mat[i] = cfg.key32[i]; }
    for i in 0..64 { mat[32 + i] = aad64[i]; }
    for i in 0..32 { mat[96 + i] = plain_digest[i]; }
    let subkey = blake3::derive_key("gfork.s3dr.wal.v3", mat[..]);
    secure_zero(mat[..]);
    return subkey;
}

// Fast WAL micro-batch uploader for `Durability.S3BatchSync` (idempotent object key + advances `core.s3_acked_lsn`).
// Binds `plain_digest = BLAKE3(raw_frames)` into subkey derivation + 32 B prefix so divergent payloads
// at the same `(branch, first_lsn, last_lsn)` NEVER reuse an AES-GCM `(subkey, nonce)` pair!
fn upload_wal_microbatch<C>(core: gfork_core::GforkCore&, store: C&, aead: const AeadCfg&,
                            branch: const u8[:], raw_frames: const u8[:],
                            first_lsn: u64, last_lsn: u64) -> bool {
    if !valid_branch_name(branch) || raw_frames.len == 0 || last_lsn < first_lsn { return false; }
    var wkey: u8[>..] = [];
    format(wkey, "wal/", branch, "/", first_lsn, "_", last_lsn, ".wal");
    var payload: u8[>..] = [];
    if aead.enabled {
        let plain_dig = blake3::hash(raw_frames);
        var aad64: u8[64] = [0; 64];
        build_wal_batch_aad(aead, branch, first_lsn, last_lsn, aad64);
        var subkey = derive_wal_batch_subkey(aead, aad64, plain_dig);
        let nonce: u8[12] = [0; 12];
        var ct: u8[>..] = [];
        let ok_s = tls_crypto::aead_seal(subkey[..], nonce[..], aad64[..], raw_frames, ct);
        secure_zero(subkey[..]);
        if !ok_s { return false; }
        payload.append(plain_dig[..]);
        payload.append(ct[..]);
    } else {
        payload.append(raw_frames);
    }
    if !upload_chunk_idempotent(store, wkey[..], payload[..]) { return false; }
    gfork_core::set_s3_acked_lsn(core, last_lsn);
    return true;
}

// Symmetric WAL micro-batch downloader/verifier (decrypts & authenticates branch-bound AEAD AAD + plaintext digest).
fn download_wal_microbatch<C>(store: C&, aead: const AeadCfg&, branch: const u8[:],
                              first_lsn: u64, last_lsn: u64, out_frames: u8[>..]&) -> bool {
    out_frames.clear();
    if !valid_branch_name(branch) || last_lsn < first_lsn { return false; }
    var wkey: u8[>..] = [];
    format(wkey, "wal/", branch, "/", first_lsn, "_", last_lsn, ".wal");
    var raw: u8[>..] = [];
    var et: u8[>..] = [];
    if !::obj_get(store, wkey[..], raw, et) { return false; }
    if aead.enabled {
        if raw.len < 48 { return false; }
        var plain_dig: u8[32] = [0; 32];
        for i in 0..32 { plain_dig[i] = raw[i]; }
        var aad64: u8[64] = [0; 64];
        build_wal_batch_aad(aead, branch, first_lsn, last_lsn, aad64);
        var subkey = derive_wal_batch_subkey(aead, aad64, plain_dig);
        let nonce: u8[12] = [0; 12];
        var raw_pt: u8[>..] = [];
        let ok_o = tls_crypto::aead_open(subkey[..], nonce[..], aad64[..], raw[32..], raw_pt);
        secure_zero(subkey[..]);
        if !secret::declassify(ok_o) { return false; }
        // Restored WAL frames cross the DR encryption boundary after AEAD tag auth; digest check follows.
        out_frames.append(secret::declassify(raw_pt[..]));
        let got_dig = blake3::hash(out_frames[..]);
        if !blake3::digest_eq(got_dig, plain_dig) {
            out_frames.clear();
            return false;
        }
        return true;
    }
    out_frames.append(raw[..]);
    return true;
}

// ---- `<100 ms` Lazy-Hydrating Writable Restore Handle ----

root struct LazyDrHandle {
    ready:             bool                      = false,
    version:           u64                       = 0,
    base_lsn:          u64                       = 0,
    max_lsn:           u64                       = 0,
    tenant_id:         u64                       = 0,
    epoch:             u64                       = 1,
    schema_ver:        u32                       = 1,
    bloom:             u64[BLOOM_WORDS]          = [0; 32],
    chunks:            ChunkMeta[>..]            = [],
    chunk_fuses:       bits::BinaryFuseDesc[>..] = [],
    chunk_fuse_fp:     u8[>..]                   = [],
    aead:              AeadCfg                   = AeadCfg {},
    hydrated:          u8[>..]                   = [],
    chunk_use_tick:    u64[>..]                  = [],
    use_clock:         u64                       = 0,
    max_cache_bytes:   i64                       = 0, // 0 = unbounded default; >0 = bounded LRU eviction cap
    cache_arena:       u8[>..]                   = [],
    cache_recs:        gfork_core::KvRec[>..]    = [],
    cache_buckets:     dictionary<u64, i64>      = dictionary<u64, i64> {},
    s3_fetches:        i64                       = 0,
    bloom_skips:       i64                       = 0,
    chunk_bloom_skips: i64                       = 0,
    cache_evictions:   i64                       = 0,
}

fn reset_lazy_handle(h: LazyDrHandle&) {
    h.ready = false;
    h.version = 0;
    h.base_lsn = 0;
    h.max_lsn = 0;
    h.tenant_id = 0;
    h.epoch = 1;
    h.schema_ver = 1;
    for i in 0..BLOOM_WORDS { h.bloom[i] = 0; }
    h.chunks.clear();
    h.chunk_fuses.clear();
    h.chunk_fuse_fp.clear();
    h.hydrated.clear();
    h.chunk_use_tick.clear();
    h.use_clock = 0;
    h.cache_arena.clear();
    h.cache_recs.clear();
    h.cache_buckets.clear();
    h.s3_fetches = 0;
    h.bloom_skips = 0;
    h.chunk_bloom_skips = 0;
    h.cache_evictions = 0;
}

// Evicts least-recently-used hydrated chunks in a loop until `cache_arena.len <= max_cache_bytes` (preserving `keep_idx`).
fn lazy_evict_lru_if_needed(h: LazyDrHandle&, keep_idx: i64) {
    if h.max_cache_bytes <= 0 { return; }
    while h.cache_arena.len > h.max_cache_bytes {
        var victim: i64 = -1;
        var best_tick: u64 = gfork_core::U64_MAX;
        let has_keep = keep_idx >= 0 && keep_idx < h.chunks.len;
        let kmin = if has_keep { h.chunks[keep_idx].min_lsn } else { 0 };
        let kmax = if has_keep { h.chunks[keep_idx].max_lsn } else { 0 };
        for i in 0..h.hydrated.len {
            if i == keep_idx || h.hydrated[i] == 0 { continue; }
            if has_keep && h.chunks[i].min_lsn <= kmax && h.chunks[i].max_lsn >= kmin { continue; }
            if h.chunk_use_tick[i] < best_tick {
                best_tick = h.chunk_use_tick[i];
                victim = i;
            }
        }
        if victim < 0 { break; }
        let vmin = h.chunks[victim].min_lsn;
        let vmax = h.chunks[victim].max_lsn;
        // Unmark ANY hydrated chunk whose LSN range overlaps `[vmin..vmax]` so no evicted record is falsely treated as cached!
        for j in 0..h.hydrated.len {
            if h.hydrated[j] != 0 && h.chunks[j].min_lsn <= vmax && h.chunks[j].max_lsn >= vmin {
                h.hydrated[j] = 0;
                h.chunk_use_tick[j] = 0;
            }
        }
        h.cache_evictions += 1;
        // Rebuild compact cache arena in place excluding records belonging to evicted chunk `[vmin..vmax]`.
        var old_arena: u8[>..] = [];
        old_arena.append(h.cache_arena[..]);
        var old_recs: gfork_core::KvRec[>..] = [];
        for r in h.cache_recs { old_recs.push(r); }
        h.cache_arena.clear();
        h.cache_recs.clear();
        h.cache_buckets.clear();
        for r in old_recs {
            if !r.active || (r.lsn >= vmin && r.lsn <= vmax) { continue; }
            let _ = gfork_core::arena_index_put(h.cache_buckets, h.cache_recs, h.cache_arena,
                                                r.table_id, r.deleted, r.lsn, r.ts, 0,
                                                old_arena[r.k_off..r.k_off + r.k_len],
                                                old_arena[r.v_off..r.v_off + r.v_len], true);
        }
    }
}

// Opens node WRITABLE in `<100 ms` by fetching ONLY the Ed25519-verified manifest (0 cold chunks fetched!).
// Persists parent manifest ref in `TX_TABLE_ID = 62`, restores cursors & `next_seg_id`, and enforces `WitnessPin`.
fn open_lazy_restore<D, C, S>(h: LazyDrHandle&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                              store: C&, signer: const S&, aead: const AeadCfg&,
                              branch: const u8[:], expected_min_lsn: u64,
                              pin: WitnessPin = WitnessPin {}) -> bool {
    reset_lazy_handle(h);
    if !valid_branch_name(branch) { return false; }
    var mkey: u8[>..] = [];
    manifest_key(branch, mkey);
    var raw: u8[>..] = [];
    var etag: u8[>..] = [];
    if !::obj_get(store, mkey[..], raw, etag) { return false; }
    var man = DrManifest {};
    if !decode_manifest(raw[..], man) { return false; }
    // Verify exact branch, tenant/epoch binding, Ed25519 signature, & external WitnessPin anti-rollback!
    if man.branch[..] != branch { return false; }
    if aead.enabled && (man.tenant_id != aead.tenant_id || man.epoch != aead.epoch) { return false; }
    if !tls_crypto::verify_bytes(signer, man.manifest_hash[..], man.sig) { return false; }
    if man.max_lsn < expected_min_lsn { return false; }
    if pin.enabled {
        if man.max_lsn < pin.min_lsn || man.version < pin.min_version { return false; }
        if pin.expected_signer_kid != 0 && man.signer_kid != pin.expected_signer_kid { return false; }
        if pin.check_mmr && (man.merkle_n < pin.min_merkle_n || !blake3::digest_eq(man.mmr_root, pin.expected_mmr_root)) {
            return false;
        }
    }
    h.version = man.version;
    h.base_lsn = man.base_lsn;
    h.max_lsn = man.max_lsn;
    h.tenant_id = man.tenant_id;
    h.epoch = man.epoch;
    h.schema_ver = man.schema_ver;
    for i in 0..BLOOM_WORDS { h.bloom[i] = man.bloom[i]; }
    var max_seg_id: u64 = 0;
    for ch in man.chunks {
        h.chunks.push(ch);
        h.hydrated.push(0);
        h.chunk_use_tick.push(0);
        if ch.seg_id > max_seg_id { max_seg_id = ch.seg_id; }
    }
    for fi in 0..man.chunk_fuses.len {
        h.chunk_fuses.push(man.chunk_fuses[fi]);
    }
    h.chunk_fuse_fp.append(man.chunk_fuse_fp[..]);
    h.aead = aead;
    // Restore durable cursors, schema version, and `next_seg_id` ceiling before local writes!
    core.cfg.schema_ver = man.schema_ver;
    for cur in man.cursors {
        gfork_core::apply_cursor_update(core.cursors, gfork_core::cursor_name(cur), cur.acked_lsn, cur.updated_ms);
    }
    if max_seg_id + 1 > core.next_seg_id { core.next_seg_id = max_seg_id + 1; }
    // Advance local core LSN floor so post-restore writes never collide or regress!
    if man.max_lsn > core.bounds.tail {
        if core.bounds.flushed < core.bounds.tail {
            gfork_core::freeze_warm(core);
            if !gfork_core::flush_cold(core, dev, s) { return false; }
        }
        if !gfork_core::advance_lsn_floor(core, dev, s, man.max_lsn) { return false; }
    } else if man.cursors.len > 0 || man.schema_ver != 1 {
        // Persist restored cursors & schema_ver durably to superblock even when `max_lsn <= bounds.tail`.
        if !gfork_core::write_superblock_durable(core, dev, s) { return false; }
    }
    // Durably persist parent manifest in `TX_TABLE_ID = 62` so subsequent `backup_to_s3` (even after a local
    // reboot!) retains 100% of parent chunks and never wipes pre-restore history!
    let _, pok = gfork_core::put(core, dev, s, gfork_core::TX_TABLE_ID, DR_PARENT_KEY, raw[..], man.max_lsn);
    if !pok { return false; }
    gfork_core::set_s3_acked_lsn(core, man.max_lsn);
    h.ready = true;
    return true;
}

// 54A-SIMPLEX-RV-DRIFT: Fail-closed certified S3-DR restore admission gate.
// Resets `LazyDrHandle` (fail-closed) and verifies the standby executable's `.note.gfork.cert`
// via `cert_admit::s3_dr_admit_restore` (requiring pinned Ed25519 signature) BEFORE fetching S3
// manifests or mutating `GforkCore`.
fn open_lazy_restore<D, C, S>(h: LazyDrHandle&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                              store: C&, signer: const S&, aead: const AeadCfg&,
                              branch: const u8[:], expected_min_lsn: u64,
                              standby_bin: const u8[:], admit_pol: const cert_admit::CertAdmitPolicy&,
                              admit_err: u8[>..]&, pin: WitnessPin = WitnessPin {}) -> bool {
    reset_lazy_handle(h);
    admit_err.clear();
    if !admit_pol.require_signature || admit_pol.trusted_pub_pem.len == 0 {
        admit_err.append("s3_dr restore admission requires require_signature=true and pinned trusted_pub_pem");
        return false;
    }
    if !cert_admit::s3_dr_admit_restore(standby_bin, admit_pol, admit_err) {
        return false;
    }
    return open_lazy_restore(h, core, dev, s, store, signer, aead, branch, expected_min_lsn, pin);
}

fn lazy_touch_lru_lsn(h: LazyDrHandle&, lsn: u64) {
    for i in 0..h.chunks.len {
        if h.hydrated[i] != 0 && lsn >= h.chunks[i].min_lsn && lsn <= h.chunks[i].max_lsn {
            h.use_clock += 1;
            h.chunk_use_tick[i] = h.use_clock;
            return;
        }
    }
}

pure fn lazy_chunk_may_contain(h: const LazyDrHandle&, idx: i64, table_id: u8, key: const u8[:], k_blo: u64, k_bhi: u64) -> bool {
    if idx < h.chunk_fuses.len && h.chunk_fuses[idx].fp_len > 0 {
        return bits::bf8_slab_contains(h.chunk_fuses[idx], h.chunk_fuse_fp[..], gfork_core::key_hash64(table_id, key));
    }
    let ch = h.chunks[idx];
    return (ch.bloom_lo == 0 && ch.bloom_hi == 0) ||
           ((ch.bloom_lo & k_blo) == k_blo && (ch.bloom_hi & k_bhi) == k_bhi);
}

// Shared fail-closed DR chunk decoder: decrypts AEAD (if `ch.encrypted`) and decompresses Zstd (if `ch.compressed`).
fn unpack_dr_chunk(aead: const AeadCfg&, ch: const ChunkMeta&, raw: const u8[:], plain_out: u8[>..]&) -> bool {
    plain_out.clear();
    if ch.encrypted {
        if !aead.enabled || !open_chunk_aead(aead, ch.max_lsn, ch.seg_id, ch.digest, raw, plain_out, ch.compressed) {
            return false;
        }
    } else {
        plain_out.append(raw);
    }
    if ch.compressed {
        var dec_seg: u8[>..] = [];
        let max_out = max(65536, (ch.disk_len as i64) + 64);
        if !zstd::decompress(plain_out[..], dec_seg, max_out) {
            plain_out.clear();
            return false;
        }
        plain_out.clear();
        plain_out.append(dec_seg[..]);
    }
    return true;
}

// Linearizable lazy point read: global + per-chunk BinaryFuse8/Bloom skip, bounded LRU cache, and immutable `seg_id` AEAD AAD.
// Never returns a stale/resurrected cached record while any newer unhydrated chunk's filter can match `key`!
fn lazy_get<C>(h: LazyDrHandle&, store: C&, table_id: u8, key: const u8[:], out: u8[>..]&) -> bool, bool {
    out.clear();
    if !h.ready { return false, false; }
    let k_blo, k_bhi = chunk_bloom_bits(key);
    let ci0 = gfork_core::arena_index_find(h.cache_buckets, h.cache_recs[..], h.cache_arena[..], table_id, key, false);
    var min_needed_lsn: u64 = 0;
    if ci0 >= 0 {
        let cached_lsn = h.cache_recs[ci0].lsn;
        var has_newer_cand = false;
        for j in 0..h.chunks.len {
            if h.hydrated[j] == 0 && h.chunks[j].max_lsn > cached_lsn {
                if lazy_chunk_may_contain(h, j, table_id, key, k_blo, k_bhi) {
                    has_newer_cand = true;
                    break;
                }
            }
        }
        if !has_newer_cand {
            let rec = h.cache_recs[ci0];
            lazy_touch_lru_lsn(h, rec.lsn);
            if !rec.deleted { out.append(h.cache_arena[rec.v_off..rec.v_off + rec.v_len]); }
            return !rec.deleted, true;
        }
        min_needed_lsn = cached_lsn;
    } else if !bloom_may_contain(h.bloom, key) {
        h.bloom_skips += 1;
        return false, true;
    }
    // Preserve cached fallback across newer-chunk hydration in case LRU eviction drops `ci0` on a Bloom FP!
    var has_fb = false;
    var fb_deleted = false;
    var fb_val: u8[>..] = [];
    if ci0 >= 0 {
        let rec0 = h.cache_recs[ci0];
        has_fb = true;
        fb_deleted = rec0.deleted;
        if !rec0.deleted { fb_val.append(h.cache_arena[rec0.v_off..rec0.v_off + rec0.v_len]); }
    }

    var kbuf: u8[>..] = [];
    var raw: u8[>..] = [];
    var etag: u8[>..] = [];
    var plain: u8[>..] = [];
    var recs: gfork_core::KvRec[>..] = [];
    var s_arena: u8[>..] = [];
    var i = h.chunks.len - 1;
    while i >= 0 {
        let ch = h.chunks[i];
        if min_needed_lsn > 0 && ch.max_lsn <= min_needed_lsn { break; }
        if h.hydrated[i] == 0 {
            if !lazy_chunk_may_contain(h, i, table_id, key, k_blo, k_bhi) {
                h.chunk_bloom_skips += 1;
                i -= 1;
                continue;
            }
            gfork_core::chunk_obj_key(ch.obj_digest, kbuf);
            if !::obj_get(store, kbuf[..], raw, etag) { return false, false; }
            h.s3_fetches += 1;
            if !unpack_dr_chunk(h.aead, ch, raw[..], plain) { return false, false; }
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
            h.use_clock += 1;
            h.chunk_use_tick[i] = h.use_clock;
            lazy_evict_lru_if_needed(h, i);
            let hi = gfork_core::arena_index_find(h.cache_buckets, h.cache_recs[..], h.cache_arena[..], table_id, key, false);
            if hi >= 0 && h.cache_recs[hi].lsn >= ch.min_lsn {
                let rec = h.cache_recs[hi];
                if !rec.deleted { out.append(h.cache_arena[rec.v_off..rec.v_off + rec.v_len]); }
                return !rec.deleted, true;
            }
        }
        i -= 1;
    }
    let ci_end = gfork_core::arena_index_find(h.cache_buckets, h.cache_recs[..], h.cache_arena[..], table_id, key, false);
    if ci_end >= 0 {
        let rec = h.cache_recs[ci_end];
        lazy_touch_lru_lsn(h, rec.lsn);
        if !rec.deleted { out.append(h.cache_arena[rec.v_off..rec.v_off + rec.v_len]); }
        return !rec.deleted, true;
    }
    if has_fb {
        if !fb_deleted { out.append(fb_val[..]); }
        return !fb_deleted, true;
    }
    return false, true;
}

// ---- `<10 ms` Zero-Copy Copy-on-Write Branching ----

fn branch_from_s3<C, S>(store: C&, signer: const S&, src_branch: const u8[:],
                        new_branch: const u8[:], now_wall: time::WallSec,
                        aead: AeadCfg = AeadCfg {}) -> bool {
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
    if aead.enabled && (bm.tenant_id != aead.tenant_id || bm.epoch != aead.epoch) { return false; }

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

// ---- Safe `WallSec` Grace-Window GC Across ALL Auto-Discovered + Active Branches & Per-Chunk `obj_mtime` ----
pure fn extract_head_branch(mkey: const u8[:]) -> const u8[:] {
    // Matches `"manifests/<branch>/head"` (len > 15).
    if mkey.len <= 15 || mkey[..10] != "manifests/" || mkey[mkey.len - 5..] != "/head" {
        return "";
    }
    return mkey[10..mkey.len - 5];
}

fn gc_mark_branch_manifest<C, S>(store: C&, signer: const S&, br: const u8[:],
                                 live_set: string_dictionary<u8>&, max_created: i64&) -> bool {
    if !valid_branch_name(br) { return false; }
    var mkey: u8[>..] = [];
    manifest_key(br, mkey);
    var raw: u8[>..] = [];
    var etag: u8[>..] = [];
    if !::obj_get(store, mkey[..], raw, etag) { return false; }
    var m = DrManifest {};
    if !decode_manifest(raw[..], m) { return false; }
    if m.branch[..] != br { return false; }
    if !tls_crypto::verify_bytes(signer, m.manifest_hash[..], m.sig) { return false; }
    if m.created_wall > max_created { max_created = m.created_wall; }
    var ckey: u8[>..] = [];
    for ch in m.chunks {
        gfork_core::chunk_obj_key(ch.obj_digest, ckey);
        let _ = insert(live_set, ckey[..], 1 as u8);
    }
    return true;
}

fn gc_unreferenced_chunks<C, S>(store: C&, signer: const S&, active_branches: const (const u8[:])[:],
                                now_wall: time::WallSec, grace_sec: i64) -> i64 {
    if grace_sec < 0 { return 0; }
    var live_set = string_dictionary<u8> {};
    var seen_br = string_dictionary<u8> {};
    var max_created: i64 = 0;
    var n_marked: i64 = 0;

    // 1. Mark EVERY explicitly supplied active branch (fail closed on missing/unverified!).
    for br in active_branches {
        if contains(seen_br, br) { continue; }
        let _ = insert(seen_br, br, 1 as u8);
        if !gc_mark_branch_manifest(store, signer, br, live_set, max_created) { return 0; }
        n_marked += 1;
    }
    // 2. Auto-discover ALL `"manifests/<branch>/head"` keys in bucket (protects active `branch_from_s3` clones!).
    var all_mans: u8[][>..] = [];
    if !::obj_list(store, "manifests/", all_mans) { return 0; }
    for mk in all_mans {
        let br = extract_head_branch(mk[..]);
        if br.len == 0 || contains(seen_br, br) { continue; }
        let _ = insert(seen_br, br, 1 as u8);
        if !gc_mark_branch_manifest(store, signer, br, live_set, max_created) { return 0; }
        n_marked += 1;
    }
    if n_marked == 0 { return 0; }
    if now_wall.sec < max_created || (now_wall.sec - max_created) < grace_sec { return 0; }

    var all_chunks: u8[][>..] = [];
    var all_mtimes: i64[>..] = [];
    if !::obj_list_mtimes(store, "chunks/", all_chunks, all_mtimes) { return 0; }
    var to_del: u8[][>..] = [];
    var idx: i64 = 0;
    for ck_v in all_chunks {
        let ck = ck_v[..];
        if !contains(live_set, ck) {
            let mtime = if idx < all_mtimes.len { all_mtimes[idx] } else { -1 };
            if mtime >= 0 && (mtime == 0 || (now_wall.sec >= mtime && (now_wall.sec - mtime) >= grace_sec)) {
                to_del.push(str(ck));
            }
        }
        idx += 1;
    }
    return ::obj_del_batch(store, to_del[..]);
}

// ============================================================================
// Stage 43D: 35-LOC Gear-Hash FastCDC (`4–8 KiB`), `CompactMmr`, `DbrRope` & `SharedPage<u8>`
// ============================================================================

const FASTCDC_MIN: i64 = 2048;
const FASTCDC_AVG: i64 = 4096;
const FASTCDC_MAX: i64 = 16384;
const FASTCDC_MASK_S: u64 = 0x0000D90303530000; // stricter mask (< AVG: 13 bits -> 1/8192)
const FASTCDC_MASK_L: u64 = 0x0000D90003530000; // looser mask (>= AVG: 11 bits -> 1/2048)

pure inline fn fastcdc_gear(b: u8) -> u64 {
    var x: u64 = (b as u64) + 1;
    x *= 0x9E3779B97F4A7C15;
    x ^= x >> 30;
    x *= 0xBF58476D1CE4E5B9;
    return x ^ (x >> 27);
}

// Normalized 2-mask Gear-Hash FastCDC cut-point finder (O(N), 0 heap allocs, deterministic across OSes!).
pure fn fastcdc_cut_next(data: const u8[:], start: i64) -> i64 {
    let rem = data.len - start;
    if rem <= FASTCDC_MIN { return data.len; }
    let max_end = start + min(rem, FASTCDC_MAX);
    let mid_end = start + min(rem, FASTCDC_AVG);
    var fp: u64 = 0;
    var i = start + FASTCDC_MIN;
    while i < mid_end {
        fp = (fp << 1) + fastcdc_gear(data[i]);
        if (fp & FASTCDC_MASK_S) == 0 { return i + 1; }
        i += 1;
    }
    while i < max_end {
        fp = (fp << 1) + fastcdc_gear(data[i]);
        if (fp & FASTCDC_MASK_L) == 0 { return i + 1; }
        i += 1;
    }
    return max_end;
}

// Content-addressed FastCDC blob upload over `If-None-Match: *` with Zstd-before-AEAD & `CompactMmr` root!
// Returns `(mmr_root, n_uploaded_new, ok)` — identical chunks across compactions/branches upload 0 bytes!
fn fastcdc_backup_blob<C>(store: C&, aead: const AeadCfg&, data: const u8[:],
                          digests_out: u8[32][>..]&, comp_flags_out: u8[>..]&,
                          mmr_root_out: u8[32]&) -> i64, bool {
    digests_out.clear();
    comp_flags_out.clear();
    var cmmr = merkle_log::CompactMmr {};
    merkle_log::compact_init(cmmr);
    var uploaded: i64 = 0;
    var pos: i64 = 0;
    var kbuf: u8[>..] = [];
    var cbuf: u8[>..] = [];
    var pbuf: u8[>..] = [];
    while pos < data.len {
        let cut = fastcdc_cut_next(data, pos);
        let chunk = data[pos..cut];
        let dig = blake3::hash(chunk);
        let _ = merkle_log::compact_append_leaf_digest(cmmr, dig);
        let content_id = binary::u64le(dig[..], 0);
        var base_dig = dig;
        if aead.enabled {
            var aad: u8[32] = [0; 32];
            build_chunk_aad(aead.tenant_id, aead.epoch, 0, content_id, aad);
            base_dig = derive_aead_obj_digest(aead, aad, dig);
        }
        var cfl: u8 = if aead.enabled { CHUNK_FLAG_ENC } else { 0 };
        var obj_dig = base_dig;
        gfork_core::chunk_obj_key(obj_dig, kbuf);
        if !::obj_has(store, kbuf[..]) {
            cbuf.clear();
            var use_zstd = false;
            if chunk.len >= 512 {
                zstd::compress(chunk, cbuf);
                if cbuf.len * 100 < chunk.len * 88 {
                    use_zstd = true;
                    cfl |= CHUNK_FLAG_ZSTD;
                    obj_dig = blake3::derive_key("gfork.s3dr.zstd.v1", base_dig[..]);
                    gfork_core::chunk_obj_key(obj_dig, kbuf);
                }
            }
            if !use_zstd || !::obj_has(store, kbuf[..]) {
                pbuf.clear();
                let plain_in = if use_zstd { cbuf[..] } else { chunk };
                if aead.enabled {
                    if !seal_chunk_aead(aead, 0, content_id, dig, plain_in, pbuf, use_zstd) { return uploaded, false; }
                } else {
                    pbuf.append(plain_in);
                }
                if !upload_chunk_idempotent(store, kbuf[..], pbuf[..]) { return uploaded, false; }
                uploaded += 1;
            }
        }
        digests_out.push(dig);
        comp_flags_out.push(cfl);
        pos = cut;
    }
    mmr_root_out = merkle_log::compact_root(cmmr);
    return uploaded, true;
}

fn fastcdc_restore_blob<C>(store: C&, aead: const AeadCfg&,
                           digests: const u8[32][:], comp_flags: const u8[:],
                           out: u8[>..]&) -> bool {
    out.clear();
    if digests.len != comp_flags.len { return false; }
    var kbuf: u8[>..] = [];
    var raw: u8[>..] = [];
    var etag: u8[>..] = [];
    var plain: u8[>..] = [];
    var dec: u8[>..] = [];
    for i in 0..digests.len {
        let dig = digests[i];
        let cfl = comp_flags[i];
        if cfl > (CHUNK_FLAG_ENC | CHUNK_FLAG_ZSTD) { return false; }
        let is_enc = (cfl & CHUNK_FLAG_ENC) != 0;
        let is_zst = (cfl & CHUNK_FLAG_ZSTD) != 0;
        let content_id = binary::u64le(dig[..], 0);
        var obj_dig = dig;
        if is_enc {
            if !aead.enabled { return false; }
            var aad: u8[32] = [0; 32];
            build_chunk_aad(aead.tenant_id, aead.epoch, 0, content_id, aad);
            obj_dig = derive_aead_obj_digest(aead, aad, dig);
        }
        if is_zst {
            obj_dig = blake3::derive_key("gfork.s3dr.zstd.v1", obj_dig[..]);
        }
        gfork_core::chunk_obj_key(obj_dig, kbuf);
        if !::obj_get(store, kbuf[..], raw, etag) { return false; }
        plain.clear();
        if is_enc {
            if !open_chunk_aead(aead, 0, content_id, dig, raw[..], plain, is_zst) { return false; }
        } else {
            plain.append(raw[..]);
        }
        if is_zst {
            dec.clear();
            if !zstd::decompress(plain[..], dec, FASTCDC_MAX + 1024) { return false; }
            let h_dec = blake3::hash(dec[..]);
            if !blake3::digest_eq(h_dec, dig) { return false; }
            out.append(dec[..]);
        } else {
            let h_pl = blake3::hash(plain[..]);
            if !blake3::digest_eq(h_pl, dig) { return false; }
            out.append(plain[..]);
        }
    }
    return true;
}

// Stage 43D (`CP-127c`): `ilp::DbrRope` S3 replication-lag publisher & zero-copy `os::SharedPage<u8>` lazy read!
fn s3_publish_lag_rope(rope: ilp::DbrRope&, core_tail: u64, s3_acked: u64, max_lag_lsns: u64) -> i64 {
    let lag = if core_tail > s3_acked { core_tail - s3_acked } else { 0 };
    let cap = if max_lag_lsns > 0 { max_lag_lsns } else { 1 };
    let pm = ilp::dbr_stage_permille(lag as! i64, cap as! i64);
    ilp::dbr_publish_permille(rope, pm);
    return pm;
}

fn lazy_get_shared<C>(h: LazyDrHandle&, store: C&, table_id: u8, key: const u8[:]) -> linear SharedPage<u8>, bool, bool {
    var tmp: u8[>..] = [];
    let found, ok = lazy_get(h, store, table_id, key, tmp);
    if !ok || !found {
        return shared_empty<u8>(), false, ok;
    }
    if tmp.len == 0 { return shared_empty<u8>(), true, true; }
    let pg, fok = build_shared<u8>(tmp.len) { pb => page_write_bytes(pb, 0, tmp[..]) };
    return pg, fok, fok;
}

// ============================================================================
// Phase 46 / Stage 46A: Zero-Tax CoW Production Replay Slice Extraction (`s3_dr`)
// ============================================================================

struct ReplayOp {
    lsn:      u64 = 0,
    ts:       u64 = 0,
    op:       u8  = 0,
    table_id: u8  = 0,
    key_idx:  i64 = -1,
    val_idx:  i64 = -1,
}

struct ReplayPullStats {
    wal_batches_fetched: i64  = 0,
    cold_chunks_fetched: i64  = 0,
    total_ops:           i64  = 0,
    branch_created:      bool = false,
}

pure fn parse_u64_strict(s: const u8[:]) -> u64, bool {
    if s.len == 0 || s.len > 20 { return 0, false; }
    if s.len > 1 && s[0] == '0' { return 0, false; }
    var v: u64 = 0;
    for b in s {
        if b < '0' || b > '9' { return 0, false; }
        let d = (b - '0') as u64;
        if v > (gfork_core::U64_MAX - d) / 10 { return 0, false; }
        v = v * 10 + d;
    }
    return v, true;
}

// Strictly parses `"wal/<branch>/<first>_<last>.wal"` (fail-closed on traversal or malformed bounds).
pure fn parse_wal_batch_key(key: const u8[:], branch: const u8[:]) -> u64, u64, bool {
    if !valid_branch_name(branch) { return 0, 0, false; }
    let pfx_len = 4 + branch.len + 1; // "wal/" + branch + "/"
    if key.len <= pfx_len + 4 { return 0, 0, false; }
    if key[..4] != "wal/" || key[4..4 + branch.len] != branch || key[4 + branch.len] != '/' {
        return 0, 0, false;
    }
    if key[key.len - 4..] != ".wal" { return 0, 0, false; }
    let stem = key[pfx_len..key.len - 4];
    let us = find_byte(stem, '_');
    if us <= 0 || us + 1 >= stem.len { return 0, 0, false; }
    let f, ok_f = parse_u64_strict(stem[..us]);
    let l, ok_l = parse_u64_strict(stem[us + 1..]);
    if !ok_f || !ok_l || l < f { return 0, 0, false; }
    return f, l, true;
}

// Lists ONLY WAL microbatches overlapping `[start_lsn .. end_lsn]`, sorted ascending by `(first_lsn, last_lsn)`.
fn list_wal_microbatches<C>(store: C&, branch: const u8[:], start_lsn: u64, end_lsn: u64,
                            out_firsts: u64[>..]&, out_lasts: u64[>..]&) -> i64, bool {
    out_firsts.clear();
    out_lasts.clear();
    if !valid_branch_name(branch) || end_lsn < start_lsn { return 0, false; }
    var pfx: u8[>..] = [];
    format(pfx, "wal/", branch, "/");
    var keys: u8[][>..] = [];
    if !::obj_list(store, pfx[..], keys) { return 0, false; }
    for k in keys {
        let f, l, ok = parse_wal_batch_key(k[..], branch);
        if !ok { continue; }
        if l < start_lsn || f > end_lsn { continue; }
        out_firsts.push(f);
        out_lasts.push(l);
    }
    // Insertion sort ascending by `(first, last)` (small batch count, 0 allocs).
    for i in 1..out_firsts.len {
        let kf = out_firsts[i];
        let kl = out_lasts[i];
        var j = i - 1;
        while j >= 0 && (out_firsts[j] > kf || (out_firsts[j] == kf && out_lasts[j] > kl)) {
            out_firsts[j + 1] = out_firsts[j];
            out_lasts[j + 1] = out_lasts[j];
            j -= 1;
        }
        out_firsts[j + 1] = kf;
        out_lasts[j + 1] = kl;
    }
    return out_firsts.len, true;
}

// Decodes & CRC32C-verifies a raw `gfork_core` WAL frame stream, collecting frames in `[start_lsn .. end_lsn]`.
// When `expect_first > 0`, enforces non-empty stream, strict monotonic LSNs, and exact `[expect_first .. expect_last]` bounds!
// Fails closed on any truncated frame, bad magic, out-of-order LSN, or CRC32C chain mismatch!
fn decode_wal_stream_range(raw: const u8[:], start_lsn: u64, end_lsn: u64,
                           initial_prev_crc: u32, check_chain: bool,
                           ops: ReplayOp[>..]&, keys: csr::CsrBytes&, vals: csr::CsrBytes&,
                           last_crc_out: u32&, expect_first: u64 = 0, expect_last: u64 = 0) -> bool {
    if expect_first > 0 && raw.len == 0 { return false; }
    var pos: i64 = 0;
    var expected_prev = initial_prev_crc;
    var first = true;
    var first_seen: u64 = 0;
    var prev_seen: u64 = 0;
    var n_frames: i64 = 0;
    while pos < raw.len {
        if raw.len - pos < gfork_core::WAL_REC_HDR { return false; }
        let use_prev = if !check_chain && first {
            binary::u32le(raw, pos + 28)
        } else {
            expected_prev
        };
        let fr = gfork_core::decode_wal_frame(raw[pos..], use_prev);
        if !fr.ok || fr.total_len <= 0 || fr.total_len > raw.len - pos { return false; }
        if !first && fr.lsn <= prev_seen { return false; }
        if first { first_seen = fr.lsn; }
        prev_seen = fr.lsn;
        n_frames += 1;
        expected_prev = fr.frame_crc;
        first = false;
        if fr.lsn >= start_lsn && fr.lsn <= end_lsn {
            let k_off = pos + gfork_core::WAL_REC_HDR;
            let v_off = k_off + fr.key_len;
            let k_idx = csr::csr_push(keys, raw[k_off..v_off]);
            let v_idx = csr::csr_push(vals, raw[v_off..v_off + fr.val_len]);
            ops.push(ReplayOp {
                lsn: fr.lsn,
                ts: fr.ts,
                op: fr.op,
                table_id: fr.table_id,
                key_idx: k_idx,
                val_idx: v_idx,
            });
        }
        pos += fr.total_len;
    }
    if pos != raw.len { return false; }
    if expect_first > 0 {
        if n_frames == 0 || first_seen != expect_first || prev_seen != expect_last { return false; }
    }
    last_crc_out = expected_prev;
    return true;
}

pure fn wal_intervals_cover(bfs: const u64[:], bls: const u64[:], lsn: u64) -> bool {
    for i in 0..bfs.len {
        if lsn >= bfs[i] && lsn <= bls[i] { return true; }
    }
    return false;
}

fn replay_sift_down(ops: ReplayOp[:], root_in: i64, end_excl: i64) {
    var root = root_in;
    loop {
        let left = root * 2 + 1;
        if left >= end_excl { break; }
        var best = root;
        if ops[left].lsn > ops[best].lsn { best = left; }
        let right = left + 1;
        if right < end_excl && ops[right].lsn > ops[best].lsn { best = right; }
        if best == root { break; }
        let tmp = ops[root];
        ops[root] = ops[best];
        ops[best] = tmp;
        root = best;
    }
}

// O(N log N) in-place heapsort by ascending `lsn` (0 allocations; avoids O(N^2) on mixed cold+WAL pulls!).
fn replay_sort_by_lsn(ops: ReplayOp[:]) {
    let n = ops.len;
    if n < 2 { return; }
    var sorted = true;
    for i in 1..n {
        if ops[i].lsn < ops[i - 1].lsn { sorted = false; break; }
    }
    if sorted { return; }
    var start = (n - 2) / 2;
    while start >= 0 {
        replay_sift_down(ops, start, n);
        start -= 1;
    }
    var end = n - 1;
    while end > 0 {
        let tmp = ops[end];
        ops[end] = ops[0];
        ops[0] = tmp;
        replay_sift_down(ops, 0, end);
        end -= 1;
    }
}

fn clear_replay_out(ops: ReplayOp[>..]&, keys: csr::CsrBytes&, vals: csr::CsrBytes&, stats_out: ReplayPullStats&) {
    ops.clear();
    csr::csr_clear(keys);
    csr::csr_clear(vals);
    stats_out = ReplayPullStats {};
}

// `<10 ms` CoW branch + selective LSN-range extraction over any `<C>` `ObjectStore` (`SimS3` or live `s3::S3Client`!):
//   1. Creates a zero-copy CoW branch (`branch_from_s3`) when `replay_branch` is non-empty and != `src_branch`,
//      then reads any manifest from `replay_branch` (eliminating TOCTOU against live writers).
//   2. Downloads ONLY WAL microbatches overlapping `[start_lsn .. end_lsn]` (authenticating branch-bound AEAD AAD,
//      exact `[first..last]` frame LSN bounds, AND cross-microbatch CRC32C chain continuity!).
//   3. Detects leading, trailing, AND interior WAL gaps; verifies manifest signature & tenant/epoch (failing closed
//      if manifest is missing when cold chunks are needed or fails verification); fetches ONLY touched cold chunks.
//   4. Sorts in O(N log N) and deduplicates identical overlapping-batch LSNs (failing closed on conflicting LSNs!).
fn pull_cow_replay_slice<C, S>(store: C&, signer: const S&, aead: const AeadCfg&,
                               src_branch: const u8[:], replay_branch: const u8[:],
                               start_lsn: u64, end_lsn: u64, now_wall: time::WallSec,
                               ops: ReplayOp[>..]&, keys: csr::CsrBytes&, vals: csr::CsrBytes&,
                               stats_out: ReplayPullStats&) -> bool {
    clear_replay_out(ops, keys, vals, stats_out);
    if !valid_branch_name(src_branch) || end_lsn < start_lsn { return false; }

    var manifest_branch: u8[>..] = [];
    if replay_branch.len > 0 && replay_branch != src_branch {
        if !branch_from_s3(store, signer, src_branch, replay_branch, now_wall, aead) { return false; }
        stats_out.branch_created = true;
        manifest_branch.append(replay_branch);
    } else {
        manifest_branch.append(src_branch);
    }

    // Step 1: Selective WAL microbatches overlapping `[start_lsn .. end_lsn]` with cross-batch CRC32C chain checks!
    var bfs: u64[>..] = [];
    var bls: u64[>..] = [];
    let nb, ok_l = list_wal_microbatches(store, src_branch, start_lsn, end_lsn, bfs, bls);
    if !ok_l { clear_replay_out(ops, keys, vals, stats_out); return false; }
    var raw_wal: u8[>..] = [];
    var last_crc: u32 = 0;
    var cov_max: u64 = 0;
    var cov_crc: u32 = 0;
    var has_gap = false;
    for bi in 0..nb {
        if !download_wal_microbatch(store, aead, src_branch, bfs[bi], bls[bi], raw_wal) {
            clear_replay_out(ops, keys, vals, stats_out);
            return false;
        }
        let check_chain = (bi == 0 && bfs[0] == 1) ||
                          (bi > 0 && cov_max < gfork_core::U64_MAX && bfs[bi] == cov_max + 1);
        let init_crc = if bi == 0 { 0 as u32 } else { cov_crc };
        if !decode_wal_stream_range(raw_wal[..], start_lsn, end_lsn, init_crc, check_chain,
                                    ops, keys, vals, last_crc, bfs[bi], bls[bi]) {
            clear_replay_out(ops, keys, vals, stats_out);
            return false;
        }
        if bi == 0 {
            if bfs[0] > start_lsn { has_gap = true; }
            cov_max = bls[0];
            cov_crc = last_crc;
        } else {
            if cov_max < gfork_core::U64_MAX && bfs[bi] > cov_max + 1 { has_gap = true; }
            if bls[bi] >= cov_max { cov_max = bls[bi]; cov_crc = last_crc; }
        }
        stats_out.wal_batches_fetched += 1;
    }
    let tail_gap = nb == 0 || cov_max < end_lsn;

    // Step 2: Verify manifest signature & tenant/epoch whenever a manifest exists (or fail closed on gaps!).
    var mkey: u8[>..] = [];
    manifest_key(manifest_branch[..], mkey);
    var mraw: u8[>..] = [];
    var met: u8[>..] = [];
    let got_man = ::obj_get(store, mkey[..], mraw, met);
    if got_man {
        var man = DrManifest {};
        if !decode_manifest(mraw[..], man) || man.branch[..] != manifest_branch[..] ||
           (aead.enabled && (man.tenant_id != aead.tenant_id || man.epoch != aead.epoch)) ||
           !tls_crypto::verify_bytes(signer, man.manifest_hash[..], man.sig) {
            clear_replay_out(ops, keys, vals, stats_out);
            return false;
        }
        if has_gap || tail_gap {
            // Track merged coverage intervals (WAL batches + fetched manifest cold chunks) so unfilled interior gaps fail closed!
            var cov_lo: u64[>..] = [];
            var cov_hi: u64[>..] = [];
            for bi in 0..nb { cov_lo.push(bfs[bi]); cov_hi.push(bls[bi]); }
            var ckey: u8[>..] = [];
            var craw: u8[>..] = [];
            var cet: u8[>..] = [];
            var plain: u8[>..] = [];
            var recs: gfork_core::KvRec[>..] = [];
            var s_arena: u8[>..] = [];
            for ch in man.chunks {
                if ch.max_lsn < start_lsn || ch.min_lsn > end_lsn { continue; }
                // Skip chunk only if a single WAL batch completely covers `[ch.min_lsn .. ch.max_lsn]`.
                var covered = false;
                for bi in 0..nb {
                    if ch.min_lsn >= bfs[bi] && ch.max_lsn <= bls[bi] { covered = true; break; }
                }
                if covered { continue; }
                gfork_core::chunk_obj_key(ch.obj_digest, ckey);
                if !::obj_get(store, ckey[..], craw, cet) ||
                   !unpack_dr_chunk(aead, ch, craw[..], plain) ||
                   !gfork_core::decode_cold_segment(plain[..], ch.digest, recs, s_arena) {
                    clear_replay_out(ops, keys, vals, stats_out);
                    return false;
                }
                stats_out.cold_chunks_fetched += 1;
                cov_lo.push(ch.min_lsn);
                cov_hi.push(ch.max_lsn);
                for rec in recs {
                    if rec.lsn < start_lsn || rec.lsn > end_lsn { continue; }
                    if wal_intervals_cover(bfs[..], bls[..], rec.lsn) { continue; }
                    let ki = csr::csr_push(keys, s_arena[rec.k_off..rec.k_off + rec.k_len]);
                    let vi = csr::csr_push(vals, s_arena[rec.v_off..rec.v_off + rec.v_len]);
                    ops.push(ReplayOp {
                        lsn: rec.lsn,
                        ts: rec.ts,
                        op: if rec.deleted { gfork_core::OP_DEL } else { gfork_core::OP_PUT },
                        table_id: rec.table_id,
                        key_idx: ki,
                        val_idx: vi,
                    });
                }
            }
            // Verify every interior gap in `[start_lsn .. min(end_lsn, max_covered)]` is now contiguous!
            if cov_lo.len == 0 {
                clear_replay_out(ops, keys, vals, stats_out);
                return false;
            }
            for i in 1..cov_lo.len {
                let lo = cov_lo[i];
                let hi = cov_hi[i];
                var j = i - 1;
                while j >= 0 && cov_lo[j] > lo {
                    cov_lo[j + 1] = cov_lo[j];
                    cov_hi[j + 1] = cov_hi[j];
                    j -= 1;
                }
                cov_lo[j + 1] = lo;
                cov_hi[j + 1] = hi;
            }
            var reach: u64 = 0;
            var have_reach = false;
            for i in 0..cov_lo.len {
                if cov_hi[i] < start_lsn || cov_lo[i] > end_lsn { continue; }
                let lo = if cov_lo[i] < start_lsn { start_lsn } else { cov_lo[i] };
                let hi = if cov_hi[i] > end_lsn { end_lsn } else { cov_hi[i] };
                if !have_reach {
                    if lo > start_lsn {
                        clear_replay_out(ops, keys, vals, stats_out);
                        return false;
                    }
                    reach = hi;
                    have_reach = true;
                } else {
                    if reach < gfork_core::U64_MAX && lo > reach + 1 {
                        clear_replay_out(ops, keys, vals, stats_out);
                        return false;
                    }
                    if hi > reach { reach = hi; }
                }
            }
            if !have_reach || (end_lsn != gfork_core::U64_MAX && reach < end_lsn) {
                clear_replay_out(ops, keys, vals, stats_out);
                return false;
            }
        }
    } else if nb == 0 || has_gap || (tail_gap && end_lsn != gfork_core::U64_MAX) {
        // Fail closed when WAL coverage has gaps and no manifest exists to fill them!
        clear_replay_out(ops, keys, vals, stats_out);
        return false;
    }

    // Step 3: O(N log N) sort + fail-closed LSN deduplication (rejects conflicting payloads at the same LSN!).
    replay_sort_by_lsn(ops[..]);
    if ops.len > 1 {
        var wr: i64 = 1;
        for rd in 1..ops.len {
            let prev = ops[wr - 1];
            let cur = ops[rd];
            if cur.lsn == prev.lsn {
                if cur.op != prev.op || cur.table_id != prev.table_id ||
                   csr::csr_get(keys, cur.key_idx) != csr::csr_get(keys, prev.key_idx) ||
                   csr::csr_get(vals, cur.val_idx) != csr::csr_get(vals, prev.val_idx) {
                    clear_replay_out(ops, keys, vals, stats_out);
                    return false;
                }
                continue;
            }
            ops[wr] = cur;
            wr += 1;
        }
        ops.pop_n(ops.len - wr);
    }
    stats_out.total_ops = ops.len;
    return true;
}

// Stage 50C (`CP-195b` `UniSync`): 1-RTT O(d)-wire RIBLT chunk-digest reconciliation between two S3 DR
// manifests (avoids 25k+ per-chunk HEAD calls when syncing two diverged DR branches!).
fn reconcile_chunk_digests_riblt(local_chunks: const ChunkMeta[:], remote_chunks: const ChunkMeta[:],
                                 only_local_h64: u64[>..]&, only_remote_h64: u64[>..]&) -> i64, bool {
    var lk: u64[>..] = [];
    var rk: u64[>..] = [];
    for c in local_chunks { lk.push(binary::u64le(c.obj_digest[..], 0)); }
    for c in remote_chunks { rk.push(binary::u64le(c.obj_digest[..], 0)); }
    return riblt::reconcile_adaptive(lk[..], rk[..], only_local_h64, only_remote_h64);
}
