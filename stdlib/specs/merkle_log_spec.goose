// Stage 34C Step 0: Extracted formal `@spec::model("gfork_merkle")` specification for `merkle_log`.
import std, spec;

namespace merkle_log_spec;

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
    reader_active:    u8 = 0,
}

pure fn spec_verify_dual(old_sz: u8, new_sz: u8, sealed_lsn: u8, target_lsn: u8,
                         tail_len: u8, cp_sz: u8, cp_sealed: u8, cp_lsn: u8) -> bool {
    if old_sz == 0 || new_sz < old_sz || new_sz != cp_sz { return false; }
    if sealed_lsn != cp_sealed || target_lsn != cp_lsn { return false; }
    if tail_len == 0 { return sealed_lsn == target_lsn; }
    return sealed_lsn + tail_len == target_lsn;
}

fn ::spec_step(cur: const merkle_log_spec::MerkleSpecModel&, em: spec::Emitter<merkle_log_spec::MerkleSpecModel>&) {
    if cur.last_lsn < 3 && cur.tail_len < 2 {
        var n = cur;
        n.last_lsn += 1;
        n.tail_len += 1;
        n.compact_live += 1;
        spec::emit(em, 0, n);
    }
    if cur.last_lsn < 3 && cur.tail_len < 2 && cur.forever_writes < 2 {
        var n = cur;
        n.last_lsn += 1;
        n.tail_len += 1;
        n.forever_writes += 1;
        n.forever_retained += 1;
        spec::emit(em, 1, n);
    }
    if cur.tail_len > 0 && cur.sealed_count < 3 {
        var n = cur;
        n.sealed_count += 1;
        n.sealed_lsn = cur.last_lsn;
        n.tail_len = 0;
        spec::emit(em, 2, n);
    }
    if cur.sealed_count > 0 && (cur.sealed_count > cur.witness_size || cur.last_lsn > cur.witness_lsn) {
        var n = cur;
        n.witness_size = cur.sealed_count;
        n.witness_lsn = cur.last_lsn;
        spec::emit(em, 3, n);
    }
    if cur.sealed_count > 0 && cur.sealed_count < 3 && cur.epoch_id < 1 && cur.compact_live > 1 {
        var n = cur;
        n.epoch_id += 1;
        n.sealed_count += 1;
        n.compact_live = 1;
        spec::emit(em, 4, n);
    }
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

pure fn ::spec_inv(s: const merkle_log_spec::MerkleSpecModel&, idx: i64) -> bool {
    if idx == 0 {
        return s.witness_size <= s.sealed_count &&
               s.witness_lsn <= s.last_lsn &&
               s.sealed_lsn <= s.last_lsn &&
               s.sealed_lsn + s.tail_len == s.last_lsn;
    }
    if idx == 1 {
        return s.forever_retained == s.forever_writes;
    }
    if idx == 2 {
        if s.witness_size == 0 { return true; }
        let ok_honest = merkle_log_spec::spec_verify_dual(
            s.witness_size, s.sealed_count, s.sealed_lsn, s.last_lsn,
            s.tail_len, s.sealed_count, s.sealed_lsn, s.last_lsn);
        let bad_trunc = s.tail_len > 0 && merkle_log_spec::spec_verify_dual(
            s.witness_size, s.sealed_count, s.sealed_lsn, s.last_lsn,
            s.tail_len - 1, s.sealed_count, s.sealed_lsn, s.last_lsn);
        let bad_lsn = merkle_log_spec::spec_verify_dual(
            s.witness_size, s.sealed_count, s.sealed_lsn, s.last_lsn + 1,
            s.tail_len, s.sealed_count, s.sealed_lsn, s.last_lsn);
        let bad_rollback = s.witness_size > 1 && merkle_log_spec::spec_verify_dual(
            s.witness_size, s.witness_size - 1, s.sealed_lsn, s.last_lsn,
            s.tail_len, s.sealed_count, s.sealed_lsn, s.last_lsn);
        return ok_honest && !bad_trunc && !bad_lsn && !bad_rollback;
    }
    return true;
}

pure fn ::spec_wit(s: const merkle_log_spec::MerkleSpecModel&, idx: i64) -> bool {
    if idx == 0 { return s.epoch_id == 1 && s.compact_live == 1 && s.forever_retained >= 1; }
    if idx == 1 { return s.witness_size >= 1 && s.tail_len >= 1 && s.last_lsn > s.sealed_lsn; }
    return false;
}

pure fn ::spec_temp(s: const merkle_log_spec::MerkleSpecModel&, idx: i64, is_q: bool) -> bool {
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
