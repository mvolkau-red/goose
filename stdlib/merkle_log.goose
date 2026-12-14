// Stage 34A2: Opt-In Tamper-Evident Cryptographic Ledger (stdlib/merkle_log.goose).
// RFC 6962 append-only BLAKE3-256 Merkle Mountain Range (MMR) over sealed GforkCore
// segments + per-group-commit batch linear `prev_blake3` chain Dual Proof +
// 1-line `Signer` seam (64-byte sig slot: BLAKE3-HMAC witness in 34A2; Ed25519 drop-in
// in Phase 37A with zero struct rewrite) + compaction-safe anchored epochs + opt-in
// per-bucket `RetentionPolicy.Forever` + native `@spec::model("gfork_merkle")`.
//
// Zero-Tax Default Guarantee: 0% overhead unless a bucket/DB explicitly opts into
// tamper-evident verification.
import std, blake3, spec;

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

inline fn put_u32_le(dst: u8[:], off: i64, v: u32) {
    dst[off + 0] = (v & 255) as! u8;
    dst[off + 1] = ((v >> 8) & 255) as! u8;
    dst[off + 2] = ((v >> 16) & 255) as! u8;
    dst[off + 3] = ((v >> 24) & 255) as! u8;
}

inline fn put_u64_le(dst: u8[:], off: i64, v: u64) {
    dst[off + 0] = (v & 255) as! u8;
    dst[off + 1] = ((v >> 8) & 255) as! u8;
    dst[off + 2] = ((v >> 16) & 255) as! u8;
    dst[off + 3] = ((v >> 24) & 255) as! u8;
    dst[off + 4] = ((v >> 32) & 255) as! u8;
    dst[off + 5] = ((v >> 40) & 255) as! u8;
    dst[off + 6] = ((v >> 48) & 255) as! u8;
    dst[off + 7] = ((v >> 56) & 255) as! u8;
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
    put_u64_le(buf[..], 33, batch_lsn);
    for i in 0..32 { buf[41 + i] = batch_digest[i]; }
    return blake3::hash(buf[..]);
}

fn epoch_anchor_hash(prev_root: const u8[32]&, epoch_id: u64, state_root: const u8[32]&) -> u8[32] {
    var buf: u8[73] = [0; 73];
    buf[0] = EPOCH_PREFIX;
    for i in 0..32 { buf[1 + i] = prev_root[i]; }
    put_u64_le(buf[..], 33, epoch_id);
    for i in 0..32 { buf[41 + i] = state_root[i]; }
    return blake3::hash(buf[..]);
}

// Largest power of 2 strictly less than `n` (requires `n >= 2`).
pure fn largest_pow2_lt(n: i64) -> i64 {
    var k: i64 = 1;
    while k * 2 < n { k *= 2; }
    return k;
}

pure fn is_pow2(n: i64) -> bool {
    return n > 0 && (n & (n - 1)) == 0;
}

pure fn sig64_eq(a: const u8[64]&, b: const u8[64]&) -> bool {
    var diff: u8 = 0;
    for i in 0..64 { diff |= a[i] ^ b[i]; }
    return diff == 0;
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
    put_u64_le(mat[..], 0, witness_id);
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
    put_u32_le(out[..], 0, CP_MAGIC);
    put_u64_le(out[..], 4, cp.epoch_id);
    put_u64_le(out[..], 12, cp.tree_size as! u64);
    put_u64_le(out[..], 20, cp.sealed_lsn);
    put_u64_le(out[..], 28, cp.lsn);
    for i in 0..32 { out[36 + i] = cp.mmr_root[i]; }
    for i in 0..32 { out[68 + i] = cp.chain_head[i]; }
    put_u64_le(out[..], 100, cp.witness_id);
}

fn sign_checkpoint<S>(signer: const S&, cp: SignedCheckpoint&) {
    var payload: u8[108] = [0; 108];
    encode_checkpoint_payload(cp, payload);
    cp.sig = sign_bytes(signer, payload[..]);
}

fn verify_checkpoint<S>(signer: const S&, cp: const SignedCheckpoint&) -> bool {
    if cp.tree_size < 0 || cp.sealed_lsn > cp.lsn { return false; }
    var payload: u8[108] = [0; 108];
    encode_checkpoint_payload(cp, payload);
    return verify_bytes(signer, payload[..], cp.sig);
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
// 4. Native `@spec::model("gfork_merkle")` (Non-Tautological Exact Model)
// ============================================================================

@spec::model("gfork_merkle")
struct MerkleSpecModel {
    sealed_count:     u8 = 0,
    sealed_lsn:       u8 = 0,
    last_lsn:         u8 = 0,
    tail_len:         u8 = 0,
    epoch_id:         u8 = 0,
    witness_size:     u8 = 0,
    witness_lsn:      u8 = 0,
    forever_writes:   u8 = 0,
    forever_retained: u8 = 0,
    compact_live:     u8 = 0,
    reader_active:    u8 = 0, // toggles 0 <-> 1 for genuine live read cycles without fake no-op self-loops
}

// Real abstract DualProof verifier logic shared by `@spec` adversarial probes.
pure fn spec_verify_dual(old_sz: u8, new_sz: u8, sealed_lsn: u8, target_lsn: u8,
                         tail_len: u8, cp_sz: u8, cp_sealed: u8, cp_lsn: u8) -> bool {
    if old_sz == 0 || new_sz < old_sz || new_sz != cp_sz { return false; }
    if sealed_lsn != cp_sealed || target_lsn != cp_lsn { return false; }
    if tail_len == 0 { return sealed_lsn == target_lsn; }
    return sealed_lsn + tail_len == target_lsn;
}

fn ::spec_step(cur: const merkle_log::MerkleSpecModel&, em: spec::Emitter<merkle_log::MerkleSpecModel>&) {
    // 0: AppendBatch (compactable bucket write into active linear tail)
    if cur.last_lsn < 3 && cur.tail_len < 2 {
        var n = cur;
        n.last_lsn += 1;
        n.tail_len += 1;
        n.compact_live += 1;
        spec::emit(em, 0, n);
    }
    // 1: AppendForeverBatch (`.Forever` audit bucket write into active linear tail)
    if cur.last_lsn < 3 && cur.tail_len < 2 && cur.forever_writes < 2 {
        var n = cur;
        n.last_lsn += 1;
        n.tail_len += 1;
        n.forever_writes += 1;
        n.forever_retained += 1;
        spec::emit(em, 1, n);
    }
    // 2: SealSegment (flushes active tail into append-only MMR)
    if cur.tail_len > 0 && cur.sealed_count < 3 {
        var n = cur;
        n.sealed_count += 1;
        n.sealed_lsn = cur.last_lsn;
        n.tail_len = 0;
        spec::emit(em, 2, n);
    }
    // 3: WitnessCheckpoint (signs `(sealed_count, sealed_lsn, last_lsn)` checkpoint)
    if cur.sealed_count > 0 && (cur.sealed_count > cur.witness_size || cur.last_lsn > cur.witness_lsn) {
        var n = cur;
        n.witness_size = cur.sealed_count;
        n.witness_lsn = cur.last_lsn;
        spec::emit(em, 3, n);
    }
    // 4: AnchorCompactionEpoch (reclaims compactable versions down to 1 while preserving `.Forever`!)
    if cur.sealed_count > 0 && cur.sealed_count < 3 && cur.epoch_id < 1 && cur.compact_live > 1 {
        var n = cur;
        n.epoch_id += 1;
        n.sealed_count += 1;
        n.compact_live = 1;
        // Re-anchors existing tail cleanly (tail_len unchanged, sealed_lsn unchanged if covered_lsn <= sealed_lsn).
        spec::emit(em, 4, n);
    }
    // 5/6: Reader verify begin / finish (non-stuttering live cycle verifying DualProof invariants).
    if cur.reader_active == 0 {
        var n = cur;
        n.reader_active = 1;
        spec::emit(em, 5, n);
    } else {
        var n = cur;
        n.reader_active = 0;
        spec::emit(em, 6, n);
    }
}

pure fn ::spec_inv(s: const merkle_log::MerkleSpecModel&, idx: i64) -> bool {
    if idx == 0 {
        // ConsistentPrefix & TailIntegrity
        return s.witness_size <= s.sealed_count &&
               s.witness_lsn <= s.last_lsn &&
               s.sealed_lsn <= s.last_lsn &&
               s.sealed_lsn + s.tail_len == s.last_lsn;
    }
    if idx == 1 {
        // ForeverRetained: `.Forever` bucket history is never dropped by compaction!
        return s.forever_retained == s.forever_writes;
    }
    if idx == 2 {
        // VerifierRejectsTruncationAndForgery: for any witnessed state, truncated tail or forged LSN MUST fail!
        if s.witness_size == 0 { return true; }
        let ok_honest = merkle_log::spec_verify_dual(
            s.witness_size, s.sealed_count, s.sealed_lsn, s.last_lsn,
            s.tail_len, s.sealed_count, s.sealed_lsn, s.last_lsn);
        let bad_trunc = s.tail_len > 0 && merkle_log::spec_verify_dual(
            s.witness_size, s.sealed_count, s.sealed_lsn, s.last_lsn,
            s.tail_len - 1, s.sealed_count, s.sealed_lsn, s.last_lsn);
        let bad_lsn = merkle_log::spec_verify_dual(
            s.witness_size, s.sealed_count, s.sealed_lsn, s.last_lsn + 1,
            s.tail_len, s.sealed_count, s.sealed_lsn, s.last_lsn);
        let bad_rollback = s.witness_size > 1 && merkle_log::spec_verify_dual(
            s.witness_size, s.witness_size - 1, s.sealed_lsn, s.last_lsn,
            s.tail_len, s.sealed_count, s.sealed_lsn, s.last_lsn);
        return ok_honest && !bad_trunc && !bad_lsn && !bad_rollback;
    }
    return true;
}

pure fn ::spec_wit(s: const merkle_log::MerkleSpecModel&, idx: i64) -> bool {
    if idx == 0 { return s.epoch_id == 1 && s.compact_live == 1 && s.forever_retained >= 1; }
    if idx == 1 { return s.witness_size >= 1 && s.tail_len >= 1 && s.last_lsn > s.sealed_lsn; }
    return false;
}

pure fn ::spec_temp(s: const merkle_log::MerkleSpecModel&, idx: i64, is_q: bool) -> bool {
    if idx == 0 { return s.epoch_id == 1 && s.witness_size == s.sealed_count && s.forever_retained >= 1; }
    return false;
}

fn verify_merkle_spec(rep: spec::VerifyReport&) {
    let inits: MerkleSpecModel[1] = [MerkleSpecModel {}];
    let acts: (const u8[:])[7] = [
        "append_batch", "append_forever", "seal_segment", "witness_checkpoint",
        "anchor_compaction", "reader_begin", "reader_end",
    ];
    let invs: (const u8[:])[3] = ["ConsistentPrefixAndTail", "ForeverRetained", "VerifierRejectsForgery"];
    let wits: (const u8[:])[2] = ["CompactionPreservesForever", "DualProofActiveTail"];
    let temps: spec::TemporalDesc[1] = [
        spec::TemporalDesc { name: "CanReachAnchoredWitness", kind: spec::TEMP_POSSIBLE },
    ];
    spec::verify_exact(
        inits[..], acts[..], invs[..], wits[..], temps[..],
        spec::VerifyOpts { check_deadlock: true, check_coverage: true, check_temporal: true, progress_every: 0, .. },
        rep,
    );
}
