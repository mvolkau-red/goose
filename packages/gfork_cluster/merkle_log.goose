// Stage 34A2: Opt-In Tamper-Evident Cryptographic Ledger (`packages/gfork_cluster/merkle_log.goose`).
// RFC 6962 append-only BLAKE3-256 Merkle Mountain Range (MMR) over sealed GforkCore
// segments + per-group-commit batch linear `prev_blake3` chain Dual Proof +
// 1-line `Signer` seam (64-byte sig slot: BLAKE3-HMAC witness in 34A2; Ed25519 drop-in
// in Phase 37A with zero struct rewrite) + compaction-safe anchored epochs + opt-in
// per-bucket `RetentionPolicy.Forever` (formal spec in `stdlib/specs/merkle_log_spec.goose`).
//
// Zero-Tax Default Guarantee: 0% overhead unless a bucket/DB explicitly opts into
// tamper-evident verification.
import std, binary, blake3;

namespace merkle_log;

const LEAF_PREFIX:   u8  = 0x00;
const BATCH_PREFIX:  u8  = 0x02;
const EPOCH_PREFIX:  u8  = 0x03;
const CP_MAGIC:      u32 = 0x4D4B4350; // "MKCP"
const MAX_MMR_LEVEL: i64 = 48;

enum RetentionPolicy {
    Compactable,
    Forever,
}

// RFC 6962 domain-separated BLAKE3-256 hashes (node combiner delegates to `blake3::hash_pair`).
fn empty_root() -> u8[32] {
    return blake3::hash("");
}

fn leaf_hash_digest(digest: const u8[32]&) -> u8[32] {
    var buf: u8[33] = [0; 33];
    buf[0] = LEAF_PREFIX;
    for i in 0..32 { buf[1 + i] = digest[i]; }
    return blake3::hash(buf[..]);
}

fn batch_chain_hash(prev_hash: const u8[32]&, batch_lsn: u64, batch_digest: const u8[32]&) -> u8[32] {
    var buf: u8[73] = [0; 73];
    buf[0] = BATCH_PREFIX;
    for i in 0..32 { buf[1 + i] = prev_hash[i]; }
    binary::put_u64le(buf[..], 33, batch_lsn);
    for i in 0..32 { buf[41 + i] = batch_digest[i]; }
    return blake3::hash(buf[..]);
}

fn epoch_anchor_hash(prev_root: const u8[32]&, epoch_id: u64, state_root: const u8[32]&) -> u8[32] {
    var buf: u8[73] = [0; 73];
    buf[0] = EPOCH_PREFIX;
    for i in 0..32 { buf[1 + i] = prev_root[i]; }
    binary::put_u64le(buf[..], 33, epoch_id);
    for i in 0..32 { buf[41 + i] = state_root[i]; }
    return blake3::hash(buf[..]);
}

// Largest power of 2 strictly less than `n` (requires `n >= 2`).
// Track 39B-F*: O(1) hardware `clz` + Z3-provable postcondition (zero signed overflow!).
pure fn largest_pow2_lt(n: i64) -> i64
    requires n >= 2
    ensures result >= 1 && result < n && (result & (result - 1)) == 0 && n - result <= result
{
    let shift = 63 - clz((n - 1) as! u64);
    return (1 as i64) << shift;
}

// Track 39B-F*: 1.7 KiB O(log N) frontier-only Merkle Mountain Range (`CompactMmr`).
// Stores only the <=54 active power-of-2 subtree peaks (`54 * 32 = 1,728 B`), producing
// bit-identical RFC 6962 roots to `MerkleLog::root` at 10^9+ leaves with 0 heap growth!
const COMPACT_MMR_MAX_PEAKS: i64 = 54;

struct CompactMmr {
    peaks:      u8[32][54] = [[0; 32]; 54],
    leaf_count: u64        = 0,
}

fn compact_init(m: CompactMmr&) {
    let z: u8[32] = [0; 32];
    for i in 0..COMPACT_MMR_MAX_PEAKS { m.peaks[i] = z; }
    m.leaf_count = 0;
}

fn compact_append_leaf_digest(m: CompactMmr&, raw_digest: const u8[32]&) -> u64
    requires m.leaf_count < 18014398509481983
{
    let idx = m.leaf_count;
    var h = leaf_hash_digest(raw_digest);
    var lvl: i64 = 0;
    var c = idx;
    while (c & 1) == 1 && lvl + 1 < COMPACT_MMR_MAX_PEAKS {
        h = blake3::hash_pair(m.peaks[lvl], h);
        c >>= 1;
        lvl += 1;
    }
    m.peaks[lvl] = h;
    m.leaf_count = idx + 1;
    return idx;
}

fn compact_root(m: const CompactMmr&) -> u8[32] {
    if m.leaf_count == 0 { return empty_root(); }
    var have = false;
    var acc: u8[32] = [0; 32];
    var bits = m.leaf_count;
    var lvl: i64 = 0;
    while bits != 0 && lvl < COMPACT_MMR_MAX_PEAKS {
        if (bits & 1) != 0 {
            if !have {
                acc = m.peaks[lvl];
                have = true;
            } else {
                acc = blake3::hash_pair(m.peaks[lvl], acc);
            }
        }
        bits >>= 1;
        lvl += 1;
    }
    return acc;
}

pure fn compact_peak_count(m: const CompactMmr&) -> i64 {
    return popcount(m.leaf_count);
}

pure fn is_pow2(n: i64) -> bool {
    return n > 0 && (n & (n - 1)) == 0;
}

@constant_time
pure fn sig64_eq(a: const u8[64]&, b: const u8[64]&) -> bool {
    var diff: u64 = 0;
    for i in 0..64 { diff |= a[i] ^ b[i]; }
    return ct_mask(diff == 0) != 0;
}

// ============================================================================
// 1. 1-Line `Signer` Seam (64B Sig Slot: BLAKE3-HMAC in 34A2; Ed25519 in 37A)
// ============================================================================
// Any signer type `S` implementing `sign_bytes(s, payload) -> u8[64]` and
// `verify_bytes(s, payload, sig: const u8[64]&) -> bool` plugs directly into
// `sign_checkpoint<S>` / `verify_checkpoint<S>` with zero struct rewrite.

struct WitnessSigner {
    key: u8[32] = [0; 32],
}

fn witness_signer_init(witness_id: u64, seed_label: const u8[:]) -> WitnessSigner {
    var mat: u8[>..] = [];
    mat.resize(8, 0);
    binary::put_u64le(mat[..], 0, witness_id);
    mat.append(seed_label);
    return WitnessSigner {
        key: blake3::derive_key("gfork.merkle_log.witness.v1", mat[..]),
    };
}

fn sign_bytes(s: const WitnessSigner&, payload: const u8[:]) -> u8[64] {
    let mac = blake3::keyed_hash(s.key, payload);
    var out: u8[64] = [0; 64];
    for i in 0..32 { out[i] = mac[i]; }
    return out;
}

fn verify_bytes(s: const WitnessSigner&, payload: const u8[:], sig: const u8[64]&) -> bool {
    let expected = sign_bytes(s, payload);
    return sig64_eq(expected, sig);
}

struct SignedCheckpoint {
    epoch_id:   u64    = 0,
    tree_size:  i64    = 0,
    sealed_lsn: u64    = 0,
    lsn:        u64    = 0,
    mmr_root:   u8[32] = [0; 32],
    chain_head: u8[32] = [0; 32],
    witness_id: u64    = 0,
    sig:        u8[64] = [0; 64],
}

fn encode_checkpoint_payload(cp: const SignedCheckpoint&, out: u8[108]&) {
    binary::put_u32le(out[..], 0, CP_MAGIC);
    binary::put_u64le(out[..], 4, cp.epoch_id);
    binary::put_u64le(out[..], 12, cp.tree_size as! u64);
    binary::put_u64le(out[..], 20, cp.sealed_lsn);
    binary::put_u64le(out[..], 28, cp.lsn);
    for i in 0..32 { out[36 + i] = cp.mmr_root[i]; }
    for i in 0..32 { out[68 + i] = cp.chain_head[i]; }
    binary::put_u64le(out[..], 100, cp.witness_id);
}

fn sign_checkpoint<S>(signer: const S&, cp: SignedCheckpoint&) {
    var payload: u8[108] = [0; 108];
    encode_checkpoint_payload(cp, payload);
    cp.sig = signer.sign_bytes(payload[..]);
}

fn verify_checkpoint<S>(signer: const S&, cp: const SignedCheckpoint&) -> bool {
    if cp.tree_size < 0 || cp.sealed_lsn > cp.lsn { return false; }
    var payload: u8[108] = [0; 108];
    encode_checkpoint_payload(cp, payload);
    return signer.verify_bytes(payload[..], cp.sig);
}

// ============================================================================
// 2. Append-Only BLAKE3-256 MMR + Linear Batch Tail + Dual Proof
// ============================================================================

struct BatchLink {
    batch_lsn:    u64    = 0,
    prev_blake3:  u8[32] = [0; 32],
    batch_digest: u8[32] = [0; 32],
    chain_hash:   u8[32] = [0; 32],
}

root struct MerkleLog {
    // In-order binary tree array: completed power-of-2 subtree `(lvl, idx)` lives at
    // exact O(1) index `((2 * idx + 1) << lvl) - 1` (< 2 * leaf_count, 0 hash-table overhead!).
    nodes:         u8[32][>..]         = [],
    leaf_count:    i64                 = 0,
    epoch_id:      u64                 = 0,

    // Active unsealed group-commit batch linear hash chain (Dual Proof tail).
    sealed_lsn:    u64                 = 0,
    last_lsn:      u64                 = 0,
    chain_head:    u8[32]              = [0; 32],
    tail:          BatchLink[>..]      = [],

    // Per-bucket retention policy (default Compactable; Forever blocks compaction GC).
    bucket_policy: RetentionPolicy[64] = [RetentionPolicy.Compactable; 64],
}

pure fn mmr_pos(lvl: i64, idx: i64) -> i64 {
    return ((2 * idx + 1) << lvl) - 1;
}

fn init_log(log: MerkleLog&) {
    log.nodes.clear();
    log.leaf_count = 0;
    log.epoch_id = 0;
    log.sealed_lsn = 0;
    log.last_lsn = 0;
    let emp = empty_root();
    log.chain_head = emp;
    log.tail.clear();
    for i in 0..64 { log.bucket_policy[i] = RetentionPolicy.Compactable; }
}

fn set_bucket_retention(log: MerkleLog&, table_id: u8, pol: RetentionPolicy) {
    if (table_id as i64) < 64 {
        log.bucket_policy[table_id as i64] = pol;
    }
}

pure fn can_compact_bucket(log: const MerkleLog&, table_id: u8) -> bool {
    if (table_id as i64) >= 64 { return true; }
    return match log.bucket_policy[table_id as i64] {
        .Compactable => true,
        .Forever     => false,
    };
}

fn store_node(log: MerkleLog&, lvl: i64, idx: i64, h: u8[32]) {
    let pos = mmr_pos(lvl, idx);
    if pos >= log.nodes.len {
        let zero: u8[32] = [0; 32];
        log.nodes.resize(pos + 1, zero);
    }
    log.nodes[pos] = h;
}

// Appends one already-hashed leaf (e.g. a sealed 64 KiB GforkCore segment's BLAKE3-256 digest)
// into the RFC 6962 MMR in O(1) amortized hashes. Returns the 0-based leaf index.
fn append_leaf_digest(log: MerkleLog&, raw_digest: const u8[32]&, covered_lsn: u64 = 0) -> i64 {
    let leaf_idx = log.leaf_count;
    var h = leaf_hash_digest(raw_digest);
    var lvl: i64 = 0;
    var idx = leaf_idx;
    store_node(log, lvl, idx, h);
    while (idx & 1) == 1 && lvl + 1 < MAX_MMR_LEVEL {
        let left_pos = mmr_pos(lvl, idx - 1);
        h = blake3::hash_pair(log.nodes[left_pos], h);
        lvl += 1;
        idx >>= 1;
        store_node(log, lvl, idx, h);
    }
    log.leaf_count = leaf_idx + 1;
    let new_root = root_at(log, log.leaf_count);
    if covered_lsn > log.sealed_lsn {
        log.sealed_lsn = covered_lsn;
        if covered_lsn > log.last_lsn { log.last_lsn = covered_lsn; }
    }
    // Re-anchor active unsealed linear tail at `new_root`, pruning only batches `<= covered_lsn`
    // (when `covered_lsn == 0`, all unsealed tail batches are preserved and re-anchored!).
    var kept: BatchLink[>..] = [];
    for bl in log.tail {
        if covered_lsn > 0 && bl.batch_lsn <= covered_lsn { continue; }
        kept.push(bl);
    }
    log.tail.clear();
    var cur = new_root;
    for bl in kept {
        var rebuilt = bl;
        rebuilt.prev_blake3 = cur;
        rebuilt.chain_hash = batch_chain_hash(cur, rebuilt.batch_lsn, rebuilt.batch_digest);
        cur = rebuilt.chain_hash;
        log.tail.push(rebuilt);
    }
    log.chain_head = cur;
    return leaf_idx;
}

// Appends a group-commit batch header into the active unsealed linear hash chain.
fn append_batch(log: MerkleLog&, batch_lsn: u64, batch_digest: const u8[32]&) -> bool {
    if batch_lsn <= log.last_lsn { return false; }
    let ch = batch_chain_hash(log.chain_head, batch_lsn, batch_digest);
    log.tail.push(BatchLink {
        batch_lsn: batch_lsn,
        prev_blake3: log.chain_head,
        batch_digest: batch_digest,
        chain_hash: ch,
    });
    log.chain_head = ch;
    log.last_lsn = batch_lsn;
    return true;
}

// Anchors a compaction epoch cleanly into the MMR (`prev_root -> compacted_state_root`).
fn anchor_compaction_epoch(log: MerkleLog&, compacted_state_root: const u8[32]&, covered_lsn: u64) -> i64 {
    let prev = root(log);
    log.epoch_id += 1;
    let anchor = epoch_anchor_hash(prev, log.epoch_id, compacted_state_root);
    return append_leaf_digest(log, anchor, covered_lsn);
}

// Computes exact RFC 6962 Merkle Tree Hash `MTH(D[lo..hi])` in O(log(hi - lo)) via cached MMR nodes.
recursive fn subtree_hash(log: const MerkleLog&, lo: i64, hi: i64) -> u8[32] {
    let n = hi - lo;
    if n <= 0 { return empty_root(); }
    if is_pow2(n) && (lo & (n - 1)) == 0 {
        let lvl = ctz(n as! u64);
        if lvl < MAX_MMR_LEVEL {
            let idx = lo >> lvl;
            return log.nodes[mmr_pos(lvl, idx)];
        }
    }
    let k = largest_pow2_lt(n);
    let left = subtree_hash(log, lo, lo + k);
    let right = subtree_hash(log, lo + k, hi);
    return blake3::hash_pair(left, right);
}

fn root_at(log: const MerkleLog&, tree_size: i64) -> u8[32] {
    if tree_size <= 0 { return empty_root(); }
    assert(tree_size <= log.leaf_count);
    return subtree_hash(log, 0, tree_size);
}

fn root(log: const MerkleLog&) -> u8[32] {
    return root_at(log, log.leaf_count);
}

fn make_checkpoint<S>(log: const MerkleLog&, signer: const S&, witness_id: u64) -> SignedCheckpoint {
    var cp = SignedCheckpoint {
        epoch_id: log.epoch_id,
        tree_size: log.leaf_count,
        sealed_lsn: log.sealed_lsn,
        lsn: log.last_lsn,
        mmr_root: root(log),
        chain_head: log.chain_head,
        witness_id: witness_id,
        ..
    };
    sign_checkpoint(signer, cp);
    return cp;
}

// ============================================================================
// 3. RFC 6962 §2.1.1 Inclusion Proof & §2.1.2 Consistency Proof + Dual Proof
// ============================================================================

recursive fn prove_inclusion_rec(log: const MerkleLog&, m: i64, lo: i64, hi: i64, out: u8[32][>..]&) {
    let n = hi - lo;
    if n <= 1 { return; }
    let k = largest_pow2_lt(n);
    if m < k {
        prove_inclusion_rec(log, m, lo, lo + k, out);
        out.push(subtree_hash(log, lo + k, hi));
    } else {
        prove_inclusion_rec(log, m - k, lo + k, hi, out);
        out.push(subtree_hash(log, lo, lo + k));
    }
}

fn prove_inclusion(log: const MerkleLog&, leaf_idx: i64, tree_size: i64, proof_out: u8[32][>..]&) -> bool {
    proof_out.clear();
    if tree_size <= 0 || tree_size > log.leaf_count || leaf_idx < 0 || leaf_idx >= tree_size {
        return false;
    }
    prove_inclusion_rec(log, leaf_idx, 0, tree_size, proof_out);
    return true;
}

// Verifies an RFC 6962 §2.1.1 Merkle inclusion proof in O(log N) hashes (zero alloc).
fn verify_inclusion(leaf_idx: i64, tree_size: i64, raw_leaf_digest: const u8[32]&,
                    proof: const u8[32][:], expected_root: const u8[32]&) -> bool {
    if tree_size <= 0 || leaf_idx < 0 || leaf_idx >= tree_size { return false; }
    var fn_idx = leaf_idx;
    var sn = tree_size - 1;
    var r = leaf_hash_digest(raw_leaf_digest);
    var pi: i64 = 0;
    while sn > 0 {
        if pi >= proof.len { return false; }
        let p = proof[pi];
        pi += 1;
        if (fn_idx & 1) == 1 || fn_idx == sn {
            r = blake3::hash_pair(p, r);
            while (fn_idx & 1) == 0 && fn_idx != 0 {
                fn_idx >>= 1;
                sn >>= 1;
            }
        } else {
            r = blake3::hash_pair(r, p);
        }
        fn_idx >>= 1;
        sn >>= 1;
    }
    if pi != proof.len { return false; }
    return blake3::digest_eq(r, expected_root);
}

recursive fn prove_consistency_sub(log: const MerkleLog&, m: i64, lo: i64, hi: i64,
                         complete: bool, out: u8[32][>..]&) {
    let n = hi - lo;
    if m == n {
        if !complete { out.push(subtree_hash(log, lo, hi)); }
        return;
    }
    let k = largest_pow2_lt(n);
    if m <= k {
        prove_consistency_sub(log, m, lo, lo + k, complete, out);
        out.push(subtree_hash(log, lo + k, hi));
    } else {
        prove_consistency_sub(log, m - k, lo + k, hi, false, out);
        out.push(subtree_hash(log, lo, lo + k));
    }
}

fn prove_consistency(log: const MerkleLog&, old_size: i64, new_size: i64, proof_out: u8[32][>..]&) -> bool {
    proof_out.clear();
    if old_size <= 0 || new_size < old_size || new_size > log.leaf_count { return false; }
    if old_size == new_size { return true; }
    prove_consistency_sub(log, old_size, 0, new_size, true, proof_out);
    return true;
}

// Verifies an RFC 6962 §2.1.2 Merkle consistency proof that `old_root` (size `old_size`)
// is an exact append-only prefix of `new_root` (size `new_size`).
fn verify_consistency(old_size: i64, new_size: i64,
                      old_root: const u8[32]&, new_root: const u8[32]&,
                      proof: const u8[32][:]) -> bool {
    if old_size <= 0 || new_size < old_size { return false; }
    if old_size == new_size {
        return proof.len == 0 && blake3::digest_eq(old_root, new_root);
    }
    if proof.len == 0 { return false; }
    var fn_idx = old_size - 1;
    var sn = new_size - 1;
    var pi: i64 = 0;
    var fr: u8[32] = [0; 32];
    var sr: u8[32] = [0; 32];
    if is_pow2(old_size) {
        fr = old_root;
        sr = old_root;
    } else {
        fr = proof[0];
        sr = proof[0];
        pi = 1;
    }
    while (fn_idx & 1) == 1 {
        fn_idx >>= 1;
        sn >>= 1;
    }
    while pi < proof.len {
        if sn == 0 { return false; }
        let c = proof[pi];
        pi += 1;
        if (fn_idx & 1) == 1 || fn_idx == sn {
            fr = blake3::hash_pair(c, fr);
            sr = blake3::hash_pair(c, sr);
            while (fn_idx & 1) == 0 && fn_idx != 0 {
                fn_idx >>= 1;
                sn >>= 1;
            }
        } else {
            sr = blake3::hash_pair(sr, c);
        }
        fn_idx >>= 1;
        sn >>= 1;
    }
    return sn == 0 && blake3::digest_eq(fr, old_root) && blake3::digest_eq(sr, new_root);
}

// Dual Proof: stitches an RFC 6962 MMR consistency proof up to `new_size` with the
// active unsealed linear `prev_blake3` batch tail up to `target_lsn`.
root struct DualProof {
    old_size:        i64            = 0,
    new_size:        i64            = 0,
    sealed_lsn:      u64            = 0,
    target_lsn:      u64            = 0,
    old_root:        u8[32]         = [0; 32],
    new_root:        u8[32]         = [0; 32],
    expected_head:   u8[32]         = [0; 32],
    mmr_proof:       u8[32][>..]    = [],
    tail_links:      BatchLink[>..] = [],
}

fn build_dual_proof(log: const MerkleLog&, old_size: i64, dp: DualProof&) -> bool {
    dp.mmr_proof.clear();
    dp.tail_links.clear();
    if old_size <= 0 || old_size > log.leaf_count { return false; }
    dp.old_size = old_size;
    dp.new_size = log.leaf_count;
    dp.sealed_lsn = log.sealed_lsn;
    dp.target_lsn = log.last_lsn;
    dp.old_root = root_at(log, old_size);
    dp.new_root = root_at(log, log.leaf_count);
    dp.expected_head = log.chain_head;
    if !prove_consistency(log, old_size, log.leaf_count, dp.mmr_proof) { return false; }
    for bl in log.tail { dp.tail_links.push(bl); }
    return true;
}

// Verifies Dual Proof end-to-end against a trusted `old_root` (size `old_size`) AND a
// cryptographically authenticated `SignedCheckpoint` (preventing empty-tail `sealed_lsn`/`target_lsn` forgery!).
fn verify_dual_proof<S>(signer: const S&, dp: const DualProof&,
                        trusted_old_size: i64, trusted_old_root: const u8[32]&,
                        cp: const SignedCheckpoint&, expected_target_lsn: u64) -> bool {
    if !verify_checkpoint(signer, cp) { return false; }
    if dp.old_size != trusted_old_size || dp.new_size != cp.tree_size { return false; }
    if dp.sealed_lsn != cp.sealed_lsn || dp.target_lsn != cp.lsn || dp.target_lsn != expected_target_lsn {
        return false;
    }
    if !blake3::digest_eq(dp.old_root, trusted_old_root) { return false; }
    if !blake3::digest_eq(dp.new_root, cp.mmr_root) { return false; }
    if !blake3::digest_eq(dp.expected_head, cp.chain_head) { return false; }
    if !verify_consistency(dp.old_size, dp.new_size, dp.old_root, dp.new_root, dp.mmr_proof[..]) {
        return false;
    }
    var cur = dp.new_root;
    var prev_lsn = dp.sealed_lsn;
    for bl in dp.tail_links {
        if bl.batch_lsn <= prev_lsn { return false; }
        if !blake3::digest_eq(bl.prev_blake3, cur) { return false; }
        let expected_ch = batch_chain_hash(cur, bl.batch_lsn, bl.batch_digest);
        if !blake3::digest_eq(bl.chain_hash, expected_ch) { return false; }
        cur = expected_ch;
        prev_lsn = bl.batch_lsn;
    }
    if prev_lsn != dp.target_lsn { return false; }
    return blake3::digest_eq(cur, cp.chain_head);
}

// ============================================================================
// 4. Stage 37B GDPR Art. 17 Crypto-Shredding Guard (Immutable `.Forever` MMR)
// ============================================================================
// Statically blocks ANY type carrying `#pii` or `#secret` (transitively via `holds_note`)
// from entering a `.Forever` append-only MerkleLog! Store keyed BLAKE3 pseudonyms in
// `.Forever` logs and encrypt mutable PII payloads under per-subject DEKs in `.Compactable`
// storage (`stdlib/oidc.goose::gdpr_*`) so erasing the DEK O(1)-shreds PII with 100% MMR integrity!

fn pseudonymize_pii(hmac_key32: const u8[32]&, subject_id: const u8[:]) -> u8[32] {
    return blake3::keyed_hash(hmac_key32, subject_id);
}

// Compile-time GDPR & secret barrier: rejects any `T` transitively carrying `#pii` or `#secret`
// and hashes `rec` directly so unchecked bytes can never bypass the type barrier!
fn append_audit_record<T>(log: MerkleLog&, batch_lsn: u64, rec: const T&) -> bool
    #requires !holds_note<T, "pii"> && !holds_note<T, "secret">
{
    var buf: u8[>..] = [];
    format(buf, rec);
    let d = blake3::hash(buf[..]);
    return append_batch(log, batch_lsn, d);
}
