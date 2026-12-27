// Stage 34A2: Opt-In Tamper-Evident Cryptographic Ledger (`packages/gfork_cluster/merkle_log.goose`).
// RFC 6962 append-only BLAKE3-256 Merkle Mountain Range (MMR) over sealed GforkCore
// segments + per-group-commit batch linear `prev_blake3` chain Dual Proof +
// 1-line `Signer` seam (64-byte sig slot: BLAKE3-HMAC witness in 34A2; Ed25519 drop-in
// in Phase 37A with zero struct rewrite) + compaction-safe anchored epochs + opt-in
// per-bucket `RetentionPolicy.Forever` (formal spec in `stdlib/specs/merkle_log_spec.goose`).
//
// Zero-Tax Default Guarantee: 0% overhead unless a bucket/DB explicitly opts into
// tamper-evident verification.
import std, binary, blake3, crypto;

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

// Stage 52B (`CP-205`): Unified with Cone-0 `blake3::CompactMmr` (`1,736 B` fixed RAM, 0 duplicate structs!).
const COMPACT_MMR_MAX_PEAKS: i64 = blake3::COMPACT_MMR_MAX_PEAKS;
type CompactMmr = blake3::CompactMmr;

inline fn compact_init(m: blake3::CompactMmr&) { blake3::mmr_init(m); }

fn compact_append_leaf_digest(m: blake3::CompactMmr&, raw_digest: const u8[32]&) -> u64
    requires m.leaf_count < 18014398509481983
{
    return blake3::mmr_append(m, raw_digest);
}

inline fn compact_root(m: const blake3::CompactMmr&) -> u8[32] { return blake3::mmr_root(m); }

pure fn compact_peak_count(m: const blake3::CompactMmr&) -> i64 { return blake3::mmr_peak_count(m); }

pure fn is_pow2(n: i64) -> bool {
    return n > 0 && (n & (n - 1)) == 0;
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
    return crypto::ct_eq(expected[..], sig[..]);
}

struct SignedCheckpoint {
    epoch_id:   u64    = 0,
    tree_size:  i64    = 0,
    sealed_lsn: u64    = 0,
    lsn:        u64    = 0,
    mmr_root:   u8[32] = [0; 32],
    chain_head: u8[32] = [0; 32],
    state_root: u8[32] = [0; 32], // Stage 52B (`C1`): 8-way Sorted-Key Epoch AKMT root (defeats stale-replay!)
    cert_cdi:   u8[32] = [0; 32], // Stage 52B (`C1`): `.note.gfork.cert` CDI (binds checkpoint to proved binary!)
    witness_id: u64    = 0,
    sig:        u8[64] = [0; 64],
}

fn encode_checkpoint_payload(cp: const SignedCheckpoint&, out: u8[172]&) {
    binary::put_u32le(out[..], 0, CP_MAGIC);
    binary::put_u64le(out[..], 4, cp.epoch_id);
    binary::put_u64le(out[..], 12, cp.tree_size as! u64);
    binary::put_u64le(out[..], 20, cp.sealed_lsn);
    binary::put_u64le(out[..], 28, cp.lsn);
    for i in 0..32 { out[36 + i] = cp.mmr_root[i]; }
    for i in 0..32 { out[68 + i] = cp.chain_head[i]; }
    binary::put_u64le(out[..], 100, cp.witness_id);
    for i in 0..32 { out[108 + i] = cp.state_root[i]; }
    for i in 0..32 { out[140 + i] = cp.cert_cdi[i]; }
}

fn sign_checkpoint<S>(signer: const S&, cp: SignedCheckpoint&) {
    var payload: u8[172] = [0; 172];
    encode_checkpoint_payload(cp, payload);
    cp.sig = signer.sign_bytes(payload[..]);
}

fn verify_checkpoint<S>(signer: const S&, cp: const SignedCheckpoint&) -> bool {
    if cp.tree_size < 0 || cp.sealed_lsn > cp.lsn { return false; }
    var payload: u8[172] = [0; 172];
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

// `53B-SEC-CLUSTER` (AUD-03): Structured tamper-evident security audit stream (`GforkImmu` MMR tail).
// Strictly `#pii`-free and `#secret`-free (hashes actor identifiers; never records raw tokens/emails).
enum SecAuditKind {
    AuthFail,
    Revoke,
    BreakGlass,
    KeyRotate,
    CertAdmitFail,
}

pure fn sec_audit_kind_code(k: SecAuditKind) -> u8 {
    return match k {
        .AuthFail      => 1,
        .Revoke        => 2,
        .BreakGlass    => 3,
        .KeyRotate     => 4,
        .CertAdmitFail => 5,
    };
}

struct SecAuditEvent {
    kind:        u8  = 0,
    detail_code: u32 = 0,
    actor_hash:  u64 = 0,
    tenant_id:   u64 = 0,
    wall_sec:    i64 = 0,
}

fn sec_audit_actor_hash(actor_id: const u8[:]) -> u64 {
    if actor_id.len == 0 { return 0; }
    let d = blake3::hash(actor_id);
    return binary::u64le(d[..], 0);
}

fn append_sec_audit_event(log: MerkleLog&, kind: SecAuditKind, actor_hash: u64,
                          tenant_id: u64, detail_code: u32, wall_sec: i64) -> bool {
    let next_lsn = log.last_lsn + 1;
    let ev = SecAuditEvent {
        kind:        sec_audit_kind_code(kind),
        detail_code: detail_code,
        actor_hash:  actor_hash,
        tenant_id:   tenant_id,
        wall_sec:    wall_sec,
    };
    return append_audit_record(log, next_lsn, ev);
}

// ============================================================================
// 5. Stage 52B (`CP-205`, `X6`/`C1`): Cold MMR Node Slab, 8-Way Sorted-Key AKMT
//    `state_root` (Inclusion, Non-Existence & Range-Scan Completeness), & Zero-Trust `ImmuAuditor`
// ============================================================================
const AKMT_LEAF_PREFIX: u8 = 0x10;
const AKMT_NODE_PREFIX: u8 = 0x11;
const AKMT_FANOUT:      i64 = 8;
const AKMT_MAX_DEPTH:   i64 = 16;

// Cold MMR Node Slab: stores serialized `(pos, hash)` node blocks flushed ONLY on Cold flush (`X6`: +3.08% tax,
// 0 OLTP hot-RAM bloat!) and builds flat `<= 2 KiB` `blake3::MmrConsProof` inclusion/consistency proofs on demand.
root struct ColdMmrSlab {
    mmr:         blake3::CompactMmr = blake3::CompactMmr {},
    pending_pos: i64[>..]           = [],
    pending_h:   u8[32][>..]        = [],
    cold_nodes:  u8[32][>..]        = [], // Simulated/backing Cold O_DIRECT node slab (`pos -> 32B hash`)
    flushed_cnt: u64                = 0,
}

fn cold_mmr_init(s: ColdMmrSlab&) {
    blake3::mmr_init(s.mmr);
    s.pending_pos.clear();
    s.pending_h.clear();
    s.cold_nodes.clear();
    s.flushed_cnt = 0;
}

// O(1) RAM append during OLTP commit (updates 1,736 B `CompactMmr`; stages delta nodes for Cold flush).
fn cold_mmr_append(s: ColdMmrSlab&, raw_digest: const u8[32]&) -> u64 {
    return blake3::mmr_append_recorded(s.mmr, raw_digest, s.pending_pos, s.pending_h);
}

// Flushes staged MMR nodes into the Cold slab in one sequential batch (ONLY called on Cold flush!).
fn cold_mmr_flush_slab(s: ColdMmrSlab&) -> i64 {
    let n = s.pending_pos.len;
    if n == 0 { return 0; }
    var max_p: i64 = s.cold_nodes.len - 1;
    for p in s.pending_pos { if p > max_p { max_p = p; } }
    if max_p + 1 > s.cold_nodes.len {
        let z: u8[32] = [0; 32];
        s.cold_nodes.resize(max_p + 1, z);
    }
    for i in 0..n { s.cold_nodes[s.pending_pos[i]] = s.pending_h[i]; }
    s.pending_pos.clear();
    s.pending_h.clear();
    s.flushed_cnt = s.mmr.leaf_count;
    return n;
}

fn cold_mmr_node_at(s: const ColdMmrSlab&, pos: i64) -> u8[32], bool {
    // Check unstaged pending nodes first (hot tail before next Cold flush), then Cold slab.
    var i = s.pending_pos.len - 1;
    while i >= 0 {
        if s.pending_pos[i] == pos { return s.pending_h[i], true; }
        i -= 1;
    }
    if pos >= 0 && pos < s.cold_nodes.len { return s.cold_nodes[pos], true; }
    return [0; 32], false;
}

recursive fn cold_mmr_subtree_hash(s: const ColdMmrSlab&, lo: i64, hi: i64) -> u8[32] {
    let n = hi - lo;
    if n <= 0 { return empty_root(); }
    if is_pow2(n) {
        let lvl = ctz(n as! u64);
        let h, ok = cold_mmr_node_at(s, mmr_pos(lvl, lo >> lvl));
        if ok { return h; }
        return empty_root();
    }
    let k = largest_pow2_lt(n);
    let lh = cold_mmr_subtree_hash(s, lo, lo + k);
    let rh = cold_mmr_subtree_hash(s, lo + k, hi);
    return blake3::hash_pair(lh, rh);
}

fn cold_mmr_prove_inclusion(s: const ColdMmrSlab&, leaf_idx: i64, tree_size: i64,
                            out: blake3::MmrConsProof&) -> bool {
    out.len = 0;
    if leaf_idx < 0 || tree_size <= 0 || leaf_idx >= tree_size || (tree_size as u64) > s.mmr.leaf_count {
        return false;
    }
    recursive fn rec(lo: i64, hi: i64, target: i64) -> bool {
        let n = hi - lo;
        if n <= 1 { return true; }
        let k = largest_pow2_lt(n);
        if target < lo + k {
            if !rec(lo, lo + k, target) { return false; }
            if out.len >= blake3::MMR_MAX_PROOF_NODES { return false; }
            out.hashes[out.len] = cold_mmr_subtree_hash(s, lo + k, hi);
            out.len += 1;
            return true;
        }
        if !rec(lo + k, hi, target) { return false; }
        if out.len >= blake3::MMR_MAX_PROOF_NODES { return false; }
        out.hashes[out.len] = cold_mmr_subtree_hash(s, lo, lo + k);
        out.len += 1;
        return true;
    }
    return rec(0, tree_size, leaf_idx);
}

fn cold_mmr_prove_consistency(s: const ColdMmrSlab&, old_size: i64, new_size: i64,
                              out: blake3::MmrConsProof&) -> bool {
    out.len = 0;
    if old_size < 0 || new_size < old_size || (new_size as u64) > s.mmr.leaf_count { return false; }
    if old_size == 0 || old_size == new_size { return true; }
    recursive fn rec(m: i64, lo: i64, hi: i64, start_from_old: bool) -> bool {
        let n = hi - lo;
        if m == n {
            if !start_from_old {
                if out.len >= blake3::MMR_MAX_PROOF_NODES { return false; }
                out.hashes[out.len] = cold_mmr_subtree_hash(s, lo, hi);
                out.len += 1;
            }
            return true;
        }
        let k = largest_pow2_lt(n);
        if m <= k {
            if !rec(m, lo, lo + k, start_from_old) { return false; }
            if out.len >= blake3::MMR_MAX_PROOF_NODES { return false; }
            out.hashes[out.len] = cold_mmr_subtree_hash(s, lo + k, hi);
            out.len += 1;
            return true;
        }
        if !rec(m - k, lo + k, hi, false) { return false; }
        if out.len >= blake3::MMR_MAX_PROOF_NODES { return false; }
        out.hashes[out.len] = cold_mmr_subtree_hash(s, lo, lo + k);
        out.len += 1;
        return true;
    }
    return rec(old_size, 0, new_size, true);
}

// ---- 8-Way Sorted-Key Epoch `state_root` (AKMT — Defeats ImmuDB Stale-Replay, Non-Existence & Range Omission!) ----

struct AkmtLeaf {
    k_off:    i64    = 0,
    k_len:    i64    = 0,
    val_dig:  u8[32] = [0; 32],
    lsn:      u64    = 0,
    prev_lsn: u64    = 0,
    deleted:  bool   = false,
}

root struct AkmtTree {
    key_arena: u8[>..]        = [],
    leaves:    AkmtLeaf[>..]  = [], // Strictly lexicographically sorted by key!
    levels:    u8[32][>..]    = [], // Packed 8-way Merkle tree nodes (level 0 = leaves .. top = root)
    lvl_off:   i64[>..]       = [],
    lvl_len:   i64[>..]       = [],
    root:      u8[32]         = [0; 32],
}

// Domain-separated AKMT leaf hash binds `(key, val_dig, lsn, prev_lsn, deleted)` cryptographically!
fn akmt_hash_leaf(key: const u8[:], val_dig: const u8[32]&, lsn: u64, prev_lsn: u64, deleted: bool) -> u8[32] {
    var h = blake3::Hasher {};
    blake3::init(h);
    var hdr: u8[22] = [0; 22];
    hdr[0] = AKMT_LEAF_PREFIX;
    hdr[1] = if deleted { 1 } else { 0 };
    binary::put_u32le(hdr[..], 2, key.len as! u32);
    binary::put_u64le(hdr[..], 6, lsn);
    binary::put_u64le(hdr[..], 14, prev_lsn);
    blake3::update(h, hdr[..]);
    blake3::update(h, key);
    blake3::update(h, val_dig[..]);
    var out: u8[32] = [0; 32];
    blake3::finalize(h, out);
    return out;
}

// 8-way internal node combiner (`0x11 || count:u8 || child_0..child_{k-1}`).
fn akmt_hash_group(children: const u8[32][:]) -> u8[32] {
    var buf: u8[258] = [0; 258];
    let cnt = if children.len > AKMT_FANOUT { AKMT_FANOUT } else { children.len };
    buf[0] = AKMT_NODE_PREFIX;
    buf[1] = cnt as! u8;
    for i in 0..cnt {
        for b in 0..32 { buf[2 + i * 32 + b] = children[i][b]; }
    }
    return blake3::hash(buf[..2 + cnt * 32]);
}

fn akmt_clear(t: AkmtTree&) {
    t.key_arena.clear();
    t.leaves.clear();
    t.levels.clear();
    t.lvl_off.clear();
    t.lvl_len.clear();
    t.root = empty_root();
}

// Inserts one live/tombstone `(key, val_dig, lsn, prev_lsn)` entry into `t` (call `akmt_seal` after loading!).
fn akmt_add(t: AkmtTree&, key: const u8[:], val_dig: const u8[32]&, lsn: u64, prev_lsn: u64, deleted: bool) {
    let ko = t.key_arena.len;
    t.key_arena.append(key);
    t.leaves.push(AkmtLeaf { k_off: ko, k_len: key.len, val_dig: val_dig, lsn: lsn, prev_lsn: prev_lsn, deleted: deleted });
}

// Sorts leaves lexicographically (keeping latest LSN per duplicate key) and builds the 8-way AKMT `state_root`!
fn akmt_seal(t: AkmtTree&) -> u8[32] {
    t.levels.clear();
    t.lvl_off.clear();
    t.lvl_len.clear();
    let n = t.leaves.len;
    if n == 0 {
        t.root = empty_root();
        return t.root;
    }
    // Shell-sort leaves by `(key ASC, lsn ASC)` so dedup retains the highest LSN per key cleanly.
    var gap = n >> 1;
    while gap > 0 {
        for i in gap..n {
            let cur = t.leaves[i];
            let ck = t.key_arena[cur.k_off..cur.k_off + cur.k_len];
            var j = i;
            while j >= gap {
                let prev = t.leaves[j - gap];
                let pk = t.key_arena[prev.k_off..prev.k_off + prev.k_len];
                let c = binary::bytes_cmp(pk, ck);
                if c > 0 || (c == 0 && prev.lsn > cur.lsn) {
                    t.leaves[j] = prev;
                    j -= gap;
                } else { break; }
            }
            t.leaves[j] = cur;
        }
        gap >>= 1;
    }
    // Deduplicate equal keys (retain latest LSN).
    var w: i64 = 0;
    for i in 0..n {
        if w > 0 {
            let pk = t.key_arena[t.leaves[w - 1].k_off..t.leaves[w - 1].k_off + t.leaves[w - 1].k_len];
            let ck = t.key_arena[t.leaves[i].k_off..t.leaves[i].k_off + t.leaves[i].k_len];
            if pk == ck {
                t.leaves[w - 1] = t.leaves[i];
                continue;
            }
        }
        t.leaves[w] = t.leaves[i];
        w += 1;
    }
    if w < n { t.leaves.pop_n(n - w); }

    // Level 0: leaf hashes
    let nl = t.leaves.len;
    t.lvl_off.push(0);
    t.lvl_len.push(nl);
    for i in 0..nl {
        let lf = t.leaves[i];
        let k = t.key_arena[lf.k_off..lf.k_off + lf.k_len];
        t.levels.push(akmt_hash_leaf(k, lf.val_dig, lf.lsn, lf.prev_lsn, lf.deleted));
    }
    // Bottom-up 8-way Merkle reduction
    var cur_off: i64 = 0;
    var cur_len = nl;
    while cur_len > 1 {
        let next_off = t.levels.len;
        var next_len: i64 = 0;
        var g: i64 = 0;
        while g < cur_len {
            let end_g = min(g + AKMT_FANOUT, cur_len);
            t.levels.push(akmt_hash_group(t.levels[cur_off + g..cur_off + end_g]));
            next_len += 1;
            g += AKMT_FANOUT;
        }
        t.lvl_off.push(next_off);
        t.lvl_len.push(next_len);
        cur_off = next_off;
        cur_len = next_len;
    }
    t.root = t.levels[cur_off];
    return t.root;
}

const AKMT_MAX_KEY_BYTES: i64 = 128;
const AKMT_MAX_SIBS:      i64 = 64; // Supports up to 8^9 (>134M) sorted keys with 0 heap allocs!

// Zero-alloc POD 8-way AKMT inclusion proof for leaf at sorted index `leaf_idx` (total `total_leaves`).
struct AkmtInclusionProof {
    leaf_idx:     i64        = -1,
    total_leaves: i64        = 0,
    key:          u8[128]    = [0; 128],
    key_len:      i64        = 0,
    val_dig:      u8[32]     = [0; 32],
    lsn:          u64        = 0,
    prev_lsn:     u64        = 0,
    deleted:      bool       = false,
    depth:        i64        = 0,
    slot_pos:     u8[16]     = [0; 16],
    group_cnt:    u8[16]     = [0; 16],
    sibs:         u8[32][64] = [[0; 32]; 64],
    sibs_len:     i64        = 0,
}

fn akmt_find_idx(t: const AkmtTree&, key: const u8[:]) -> i64, i64 {
    var lo: i64 = 0;
    var hi = t.leaves.len;
    while lo < hi {
        let mid = lo + ((hi - lo) >> 1);
        let mk = t.key_arena[t.leaves[mid].k_off..t.leaves[mid].k_off + t.leaves[mid].k_len];
        let c = binary::bytes_cmp(mk, key);
        if c == 0 { return mid, mid; }
        if c < 0 { lo = mid + 1; } else { hi = mid; }
    }
    return -1, lo; // Not found; insertion point is `lo` (predecessor is `lo - 1`, successor is `lo`!)
}

fn akmt_prove_at(t: const AkmtTree&, idx: i64, out: AkmtInclusionProof&) -> bool {
    out.key_len = 0;
    out.sibs_len = 0;
    out.depth = 0;
    if idx < 0 || idx >= t.leaves.len || t.lvl_off.len == 0 { return false; }
    let lf = t.leaves[idx];
    if lf.k_len > AKMT_MAX_KEY_BYTES { return false; }
    out.leaf_idx = idx;
    out.total_leaves = t.leaves.len;
    out.key_len = lf.k_len;
    for b in 0..lf.k_len { out.key[b] = t.key_arena[lf.k_off + b]; }
    out.val_dig = lf.val_dig;
    out.lsn = lf.lsn;
    out.prev_lsn = lf.prev_lsn;
    out.deleted = lf.deleted;
    var cur_idx = idx;
    let n_lvls = t.lvl_off.len - 1;
    if n_lvls > AKMT_MAX_DEPTH { return false; }
    out.depth = n_lvls;
    for d in 0..n_lvls {
        let base = t.lvl_off[d];
        let len_d = t.lvl_len[d];
        let grp_start = (cur_idx / AKMT_FANOUT) * AKMT_FANOUT;
        let grp_end = min(grp_start + AKMT_FANOUT, len_d);
        let pos_in_grp = cur_idx - grp_start;
        out.slot_pos[d] = pos_in_grp as! u8;
        out.group_cnt[d] = (grp_end - grp_start) as! u8;
        for j in grp_start..grp_end {
            if j != cur_idx {
                if out.sibs_len >= AKMT_MAX_SIBS { return false; }
                out.sibs[out.sibs_len] = t.levels[base + j];
                out.sibs_len += 1;
            }
        }
        cur_idx = cur_idx / AKMT_FANOUT;
    }
    return true;
}

fn akmt_prove_inclusion(t: const AkmtTree&, key: const u8[:], out: AkmtInclusionProof&) -> bool {
    let idx, _ = akmt_find_idx(t, key);
    if idx < 0 { return false; }
    return akmt_prove_at(t, idx, out);
}

fn akmt_verify_inclusion(p: const AkmtInclusionProof&, expected_root: const u8[32]&) -> bool {
    if p.leaf_idx < 0 || p.total_leaves <= 0 || p.leaf_idx >= p.total_leaves { return false; }
    if p.key_len < 0 || p.key_len > AKMT_MAX_KEY_BYTES || p.sibs_len < 0 || p.sibs_len > AKMT_MAX_SIBS { return false; }
    if p.depth < 0 || p.depth > AKMT_MAX_DEPTH { return false; }
    var h = akmt_hash_leaf(p.key[..p.key_len], p.val_dig, p.lsn, p.prev_lsn, p.deleted);
    var s_off: i64 = 0;
    var cur_idx = p.leaf_idx;
    var cur_len = p.total_leaves;
    var grp: u8[32][8] = [[0; 32]; 8];
    for d in 0..p.depth {
        let gcnt: i64 = p.group_cnt[d];
        let spos: i64 = p.slot_pos[d];
        let exp_start = (cur_idx / AKMT_FANOUT) * AKMT_FANOUT;
        let exp_cnt = min(exp_start + AKMT_FANOUT, cur_len) - exp_start;
        if gcnt != exp_cnt || spos != (cur_idx - exp_start) || gcnt <= 0 || gcnt > AKMT_FANOUT { return false; }
        if s_off + (gcnt - 1) > p.sibs_len { return false; }
        for j in 0..gcnt {
            if j == spos { grp[j] = h; }
            else { grp[j] = p.sibs[s_off]; s_off += 1; }
        }
        h = akmt_hash_group(grp[..gcnt]);
        cur_idx = cur_idx / AKMT_FANOUT;
        cur_len = (cur_len + AKMT_FANOUT - 1) / AKMT_FANOUT;
    }
    return cur_len == 1 && s_off == p.sibs_len && blake3::digest_eq(h, expected_root);
}

// Trustless Non-Existence Proof: proves `target_key` is strictly absent (empty tree, tombstone `deleted == true`
// inclusion proof, `< first`, `> last`, or strictly between adjacent leaves `pred_idx` and `pred_idx + 1`!).
struct AkmtNonExistProof {
    is_empty:     bool               = false,
    is_tombstone: bool               = false,
    has_pred:     bool               = false,
    has_succ:     bool               = false,
    tomb:         AkmtInclusionProof = AkmtInclusionProof {},
    pred:         AkmtInclusionProof = AkmtInclusionProof {},
    succ:         AkmtInclusionProof = AkmtInclusionProof {},
}

fn akmt_prove_non_existence(t: const AkmtTree&, target_key: const u8[:], out: AkmtNonExistProof&) -> bool {
    out.is_empty = false;
    out.is_tombstone = false;
    out.has_pred = false;
    out.has_succ = false;
    if t.leaves.len == 0 { out.is_empty = true; return true; }
    let idx, ins = akmt_find_idx(t, target_key);
    if idx >= 0 {
        if t.leaves[idx].deleted {
            out.is_tombstone = true;
            return akmt_prove_at(t, idx, out.tomb);
        }
        return false; // Live key EXISTS — cannot prove non-existence!
    }
    if ins > 0 {
        out.has_pred = akmt_prove_at(t, ins - 1, out.pred);
        if !out.has_pred { return false; }
    }
    if ins < t.leaves.len {
        out.has_succ = akmt_prove_at(t, ins, out.succ);
        if !out.has_succ { return false; }
    }
    return out.has_pred || out.has_succ;
}

fn akmt_verify_non_existence(target_key: const u8[:], p: const AkmtNonExistProof&, expected_root: const u8[32]&) -> bool {
    if p.is_empty { let emp = empty_root(); return blake3::digest_eq(expected_root, emp); }
    if p.is_tombstone {
        if !p.tomb.deleted || p.tomb.key_len < 0 || p.tomb.key_len > AKMT_MAX_KEY_BYTES { return false; }
        if p.tomb.key[..p.tomb.key_len] != target_key { return false; }
        return akmt_verify_inclusion(p.tomb, expected_root);
    }
    if !p.has_pred && !p.has_succ { return false; }
    if p.has_pred {
        if !akmt_verify_inclusion(p.pred, expected_root) { return false; }
        if binary::bytes_cmp(p.pred.key[..p.pred.key_len], target_key) >= 0 { return false; }
    }
    if p.has_succ {
        if !akmt_verify_inclusion(p.succ, expected_root) { return false; }
        if binary::bytes_cmp(target_key, p.succ.key[..p.succ.key_len]) >= 0 { return false; }
    }
    if p.has_pred && p.has_succ {
        if p.pred.total_leaves != p.succ.total_leaves || p.succ.leaf_idx != p.pred.leaf_idx + 1 { return false; }
    } else if p.has_pred {
        if p.pred.leaf_idx != p.pred.total_leaves - 1 { return false; }
    } else {
        if p.succ.leaf_idx != 0 { return false; }
    }
    return true;
}

// Trustless Range-Scan Completeness Proof over `[lo_key, hi_key]`:
fn akmt_verify_range_complete(lo_key: const u8[:], hi_key: const u8[:],
                              items: const AkmtInclusionProof[:],
                              has_left: bool, left_b: const AkmtInclusionProof&,
                              has_right: bool, right_b: const AkmtInclusionProof&,
                              expected_root: const u8[32]&) -> bool {
    if binary::bytes_cmp(lo_key, hi_key) > 0 { return false; }
    if items.len == 0 {
        if !has_left && !has_right { let emp = empty_root(); return blake3::digest_eq(expected_root, emp); }
        if has_left {
            if !akmt_verify_inclusion(left_b, expected_root) || binary::bytes_cmp(left_b.key[..left_b.key_len], lo_key) >= 0 { return false; }
        }
        if has_right {
            if !akmt_verify_inclusion(right_b, expected_root) || binary::bytes_cmp(right_b.key[..right_b.key_len], hi_key) <= 0 { return false; }
        }
        if has_left && has_right {
            return left_b.total_leaves == right_b.total_leaves && right_b.leaf_idx == left_b.leaf_idx + 1;
        }
        if has_left { return left_b.leaf_idx == left_b.total_leaves - 1; }
        return right_b.leaf_idx == 0;
    }
    let tot = items[0].total_leaves;
    for i in 0..items.len {
        if !akmt_verify_inclusion(items[i], expected_root) { return false; }
        if items[i].total_leaves != tot { return false; }
        let ik = items[i].key[..items[i].key_len];
        if binary::bytes_cmp(ik, lo_key) < 0 || binary::bytes_cmp(ik, hi_key) > 0 { return false; }
        if i > 0 {
            if items[i].leaf_idx != items[i - 1].leaf_idx + 1 { return false; }
            if binary::bytes_cmp(items[i - 1].key[..items[i - 1].key_len], ik) >= 0 { return false; }
        }
    }
    if items[0].leaf_idx == 0 {
        if has_left { return false; }
    } else {
        if !has_left || !akmt_verify_inclusion(left_b, expected_root) { return false; }
        if left_b.total_leaves != tot || left_b.leaf_idx != items[0].leaf_idx - 1 { return false; }
        if binary::bytes_cmp(left_b.key[..left_b.key_len], lo_key) >= 0 { return false; }
    }
    let last_i = items.len - 1;
    if items[last_i].leaf_idx == tot - 1 {
        if has_right { return false; }
    } else {
        if !has_right || !akmt_verify_inclusion(right_b, expected_root) { return false; }
        if right_b.total_leaves != tot || right_b.leaf_idx != items[last_i].leaf_idx + 1 { return false; }
        if binary::bytes_cmp(right_b.key[..right_b.key_len], hi_key) <= 0 { return false; }
    }
    return true;
}

// ---- Standalone Zero-Trust Stateful `ImmuAuditor` (Defeats 6/6 Adversarial Attacks!) ----
struct ImmuAuditor {
    initialized:    bool   = false,
    enforce_cdi:    bool   = false,
    expected_cdi:   u8[32] = [0; 32],
    pinned_epoch:   u64    = 0,
    pinned_size:    i64    = 0,
    pinned_lsn:     u64    = 0,
    pinned_mmr:     u8[32] = [0; 32],
    pinned_state:   u8[32] = [0; 32],
}

fn auditor_init(a: ImmuAuditor&, expected_cdi: const u8[32]&, enforce_cdi: bool = true) {
    a.initialized = false;
    a.enforce_cdi = enforce_cdi;
    a.expected_cdi = expected_cdi;
    a.pinned_epoch = 0;
    a.pinned_size = 0;
    a.pinned_lsn = 0;
    a.pinned_mmr = [0; 32];
    a.pinned_state = [0; 32];
}

// Audits a newly received `SignedCheckpoint` using public-key-only verifier `V` (e.g. `Ed25519Verifier`),
// checking signature, `.note.gfork.cert` CDI, monotonic epoch/LSN/tree_size, anti-equivocation, & RFC 6962 consistency!
fn auditor_accept_checkpoint<V>(a: ImmuAuditor&, verifier: const V&,
                                cp: const SignedCheckpoint&,
                                cons_proof: const blake3::MmrConsProof&) -> bool {
    if !verify_checkpoint(verifier, cp) { return false; }
    if a.enforce_cdi && !blake3::digest_eq(cp.cert_cdi, a.expected_cdi) { return false; }
    if !a.initialized {
        a.initialized = true;
        a.pinned_epoch = cp.epoch_id;
        a.pinned_size = cp.tree_size;
        a.pinned_lsn = cp.lsn;
        a.pinned_mmr = cp.mmr_root;
        a.pinned_state = cp.state_root;
        return true;
    }
    if cp.tree_size < a.pinned_size || cp.lsn < a.pinned_lsn || cp.epoch_id < a.pinned_epoch { return false; }
    if cp.tree_size == a.pinned_size {
        if !blake3::digest_eq(cp.mmr_root, a.pinned_mmr) { return false; }
        if !blake3::digest_eq(cp.state_root, a.pinned_state) { return false; }
    } else {
        if !blake3::mmr_verify_consistency(a.pinned_size, cp.tree_size, a.pinned_mmr, cp.mmr_root, cons_proof) {
            return false;
        }
    }
    a.pinned_epoch = cp.epoch_id;
    a.pinned_size = cp.tree_size;
    a.pinned_lsn = cp.lsn;
    a.pinned_mmr = cp.mmr_root;
    a.pinned_state = cp.state_root;
    return true;
}

// Verifies a value read against the auditor's pinned AKMT `state_root` (defeats ImmuDB stale-replay attack!).
fn auditor_verify_get(a: const ImmuAuditor&, key: const u8[:], val: const u8[:],
                      p: const AkmtInclusionProof&) -> bool {
    if !a.initialized || p.deleted || p.key_len < 0 || p.key_len > AKMT_MAX_KEY_BYTES ||
       p.key_len != key.len || p.key[..p.key_len] != key { return false; }
    let vdig = blake3::hash(val);
    if !blake3::digest_eq(vdig, p.val_dig) { return false; }
    return akmt_verify_inclusion(p, a.pinned_state);
}

fn auditor_verify_absent(a: const ImmuAuditor&, target_key: const u8[:], p: const AkmtNonExistProof&) -> bool {
    if !a.initialized { return false; }
    return akmt_verify_non_existence(target_key, p, a.pinned_state);
}

fn auditor_verify_range(a: const ImmuAuditor&, lo_key: const u8[:], hi_key: const u8[:],
                        items: const AkmtInclusionProof[:],
                        has_left: bool, left_b: const AkmtInclusionProof&,
                        has_right: bool, right_b: const AkmtInclusionProof&) -> bool {
    if !a.initialized { return false; }
    return akmt_verify_range_complete(lo_key, hi_key, items, has_left, left_b, has_right, right_b, a.pinned_state);
}
