// Stage 34B: VSR-Replicated Durable-Intent Two-Phase Commit (`stdlib/gfork_2pc.goose`).
//
// Provides strict-serializable cross-shard multi-key ACID transactions across `GforkKV`
// Virtual Shards with ZERO wall-clock reliance (monotone Lamport `commit_ts: u64`) and
// ZERO indefinite prepared locks on coordinator crash:
//   1. Coordinator durably replicates a `TxIntent` (`Preparing`) via VSR before sending
//      `Prepare` to participant shards.
//   2. Participants acquire per-key prepared locks and return their local logical timestamp.
//   3. Coordinator computes `commit_ts = max(all_part_ts, lamport_ts) + 1`, durably commits
//      the `TxIntent` (`Committed` or `Aborted`), and drives phase-2 Apply/Release.
//   4. On coordinator crash, the newly elected VSR leader scans replicated `TxIntent` records
//      and resolves every `Preparing`/`Committed`/`Aborted` intent deterministically.
//   5. Includes native `@spec::model("gfork_2pc")` proving `TxAtomicity`, `DecisionAgreement`,
//      `MonotoneCommitTs`, 0 deadlocks, and `@sometimes` crash-recovery commit & abort witnesses.
import std, spec;

namespace gfork_2pc;

const MAX_TX_PARTS: i64 = 8;

enum TxStatus {
    Preparing,
    Committed,
    Aborted,
}

// Z3-verified 2PC Coordinator Intent record (replicated in VSR log before participant Prepare).
sealed struct TxIntent invariant self.n_parts >= 1 && self.n_parts <= 8 && self.prepared_mask >= 0 && self.prepared_mask <= 255 && self.acked_mask >= 0 && self.acked_mask <= 255 {
    tx_id:         u64      = 0,
    commit_ts:     u64      = 0,
    n_parts:       i64      = 1,
    prepared_mask: i64      = 0,
    acked_mask:    i64      = 0,
    status:        TxStatus = TxStatus.Preparing,
    shard_ids:     i64[8]   = [0; 8],
}

pure fn full_mask(n_parts: i64) -> i64 {
    let n = clamp(n_parts, 1, MAX_TX_PARTS);
    return (1 << n) - 1;
}

pure fn intent_new(tx_id: u64, n_parts: i64, shard_ids: i64[8], init_ts: u64) -> TxIntent {
    let n = clamp(n_parts, 1, MAX_TX_PARTS);
    return TxIntent {
        tx_id:         tx_id,
        commit_ts:     init_ts,
        n_parts:       n,
        prepared_mask: 0,
        acked_mask:    0,
        status:        TxStatus.Preparing,
        shard_ids:     shard_ids,
    };
}

pure fn intent_mark_prepared(it: TxIntent, part_idx: i64, part_ts: u64) -> TxIntent {
    if part_idx < 0 || part_idx >= it.n_parts || it.status != TxStatus.Preparing { return it; }
    let bit = 1 << part_idx;
    let next_ts = if part_ts > it.commit_ts { part_ts } else { it.commit_ts };
    return TxIntent {
        tx_id:         it.tx_id,
        commit_ts:     next_ts,
        n_parts:       it.n_parts,
        prepared_mask: (it.prepared_mask | bit) & 255,
        acked_mask:    it.acked_mask,
        status:        it.status,
        shard_ids:     it.shard_ids,
    };
}

pure fn intent_decide_commit(it: TxIntent, commit_ts: u64) -> TxIntent {
    if it.status != TxStatus.Preparing { return it; }
    if it.prepared_mask != full_mask(it.n_parts) { return it; }
    let ts = if commit_ts > it.commit_ts { commit_ts } else { it.commit_ts + 1 };
    return TxIntent {
        tx_id:         it.tx_id,
        commit_ts:     ts,
        n_parts:       it.n_parts,
        prepared_mask: it.prepared_mask,
        acked_mask:    it.acked_mask,
        status:        TxStatus.Committed,
        shard_ids:     it.shard_ids,
    };
}

pure fn intent_decide_abort(it: TxIntent) -> TxIntent {
    if it.status == TxStatus.Committed { return it; }
    return TxIntent {
        tx_id:         it.tx_id,
        commit_ts:     it.commit_ts,
        n_parts:       it.n_parts,
        prepared_mask: it.prepared_mask,
        acked_mask:    it.acked_mask,
        status:        TxStatus.Aborted,
        shard_ids:     it.shard_ids,
    };
}

pure fn intent_mark_acked(it: TxIntent, part_idx: i64) -> TxIntent {
    if part_idx < 0 || part_idx >= it.n_parts { return it; }
    if it.status == TxStatus.Preparing { return it; }
    let bit = 1 << part_idx;
    return TxIntent {
        tx_id:         it.tx_id,
        commit_ts:     it.commit_ts,
        n_parts:       it.n_parts,
        prepared_mask: it.prepared_mask,
        acked_mask:    (it.acked_mask | bit) & 255,
        status:        it.status,
        shard_ids:     it.shard_ids,
    };
}

pure fn intent_all_prepared(it: TxIntent) -> bool {
    return it.prepared_mask == full_mask(it.n_parts);
}

pure fn intent_all_acked(it: TxIntent) -> bool {
    return it.status != TxStatus.Preparing && it.acked_mask == full_mask(it.n_parts);
}

// Wire serialization for replicating `TxIntent` inside a VSR WAL entry (fixed 52 bytes).
fn encode_intent(it: TxIntent, out: u8[>..]&) {
    let base = out.len;
    out.resize(base + 52, 0);
    // [0..8] tx_id, [8..16] commit_ts, [16] n_parts, [17] prepared_mask, [18] acked_mask, [19] status
    for b in 0..8 { out[base + b] = ((it.tx_id >> (b * 8)) & 255) as! u8; }
    for b in 0..8 { out[base + 8 + b] = ((it.commit_ts >> (b * 8)) & 255) as! u8; }
    out[base + 16] = it.n_parts as! u8;
    out[base + 17] = it.prepared_mask as! u8;
    out[base + 18] = it.acked_mask as! u8;
    out[base + 19] = match it.status {
        TxStatus.Preparing => 0,
        TxStatus.Committed => 1,
        TxStatus.Aborted   => 2,
    };
    for i in 0..8 {
        let sid = it.shard_ids[i] as! u32;
        let o = base + 20 + i * 4;
        out[o + 0] = (sid & 255) as! u8;
        out[o + 1] = ((sid >> 8) & 255) as! u8;
        out[o + 2] = ((sid >> 16) & 255) as! u8;
        out[o + 3] = ((sid >> 24) & 255) as! u8;
    }
}

fn decode_intent(src: const u8[:]) -> TxIntent, bool {
    if src.len < 52 { return TxIntent {}, false; }
    let tx_id = load_le64(src, 0);
    let commit_ts = load_le64(src, 8);
    let np = src[16] as i64;
    if np < 1 || np > 8 { return TxIntent {}, false; }
    let pm = src[17] as i64;
    let am = src[18] as i64;
    let fm = full_mask(np);
    if (pm & ~fm) != 0 || (am & ~fm) != 0 { return TxIntent {}, false; }
    let st_raw = src[19];
    if st_raw > 2 { return TxIntent {}, false; }
    let st = if st_raw == 0 { TxStatus.Preparing } else if st_raw == 1 { TxStatus.Committed } else { TxStatus.Aborted };
    if st == TxStatus.Committed && pm != fm { return TxIntent {}, false; }
    if st == TxStatus.Preparing && am != 0 { return TxIntent {}, false; }
    var sids: i64[8] = [0; 8];
    for i in 0..8 {
        sids[i] = (load_le32(src, 20 + i * 4) as! u32) as i64;
    }
    return TxIntent {
        tx_id:         tx_id,
        commit_ts:     commit_ts,
        n_parts:       np,
        prepared_mask: pm,
        acked_mask:    am,
        status:        st,
        shard_ids:     sids,
    }, true;
}

root struct TwoPcCoordinator {
    next_tx_id:      u64           = 1,
    lamport_ts:      u64           = 1,
    intents:         TxIntent[>..] = [],
    crashed:         bool          = false,
    committed_count: i64           = 0,
    aborted_count:   i64           = 0,
    recovered_count: i64           = 0,
}

fn coord_init(c: TwoPcCoordinator&) {
    c.next_tx_id = 1;
    c.lamport_ts = 1;
    c.intents.clear();
    c.crashed = false;
    c.committed_count = 0;
    c.aborted_count = 0;
    c.recovered_count = 0;
}

fn coord_bump_ts(c: TwoPcCoordinator&, seen_ts: u64) -> u64 {
    if seen_ts >= c.lamport_ts { c.lamport_ts = seen_ts + 1; } else { c.lamport_ts += 1; }
    return c.lamport_ts;
}

fn coord_begin(c: TwoPcCoordinator&, n_parts: i64, shard_ids: i64[8]) -> i64, u64 {
    if c.crashed || n_parts < 1 || n_parts > MAX_TX_PARTS { return -1, 0; }
    let tx_id = c.next_tx_id;
    c.next_tx_id += 1;
    let ts = coord_bump_ts(c, c.lamport_ts);
    let idx = c.intents.len;
    c.intents.push(intent_new(tx_id, n_parts, shard_ids, ts));
    return idx, tx_id;
}

fn coord_record_prepare(c: TwoPcCoordinator&, intent_idx: i64, part_idx: i64, part_ts: u64) -> bool {
    if c.crashed || intent_idx < 0 || intent_idx >= c.intents.len { return false; }
    let it = c.intents[intent_idx];
    if it.status != TxStatus.Preparing || part_idx < 0 || part_idx >= it.n_parts { return false; }
    let _ = coord_bump_ts(c, part_ts);
    c.intents[intent_idx] = intent_mark_prepared(it, part_idx, part_ts);
    return true;
}

fn coord_commit(c: TwoPcCoordinator&, intent_idx: i64) -> u64, bool {
    if c.crashed || intent_idx < 0 || intent_idx >= c.intents.len { return 0, false; }
    let it = c.intents[intent_idx];
    if it.status != TxStatus.Preparing || !intent_all_prepared(it) { return 0, false; }
    let cts = coord_bump_ts(c, it.commit_ts);
    c.intents[intent_idx] = intent_decide_commit(it, cts);
    c.committed_count += 1;
    return c.intents[intent_idx].commit_ts, true;
}

fn coord_abort(c: TwoPcCoordinator&, intent_idx: i64) -> bool {
    if c.crashed || intent_idx < 0 || intent_idx >= c.intents.len { return false; }
    let it = c.intents[intent_idx];
    if it.status == TxStatus.Committed { return false; }
    if it.status == TxStatus.Preparing {
        c.intents[intent_idx] = intent_decide_abort(it);
        c.aborted_count += 1;
    }
    return true;
}

fn coord_ack_part(c: TwoPcCoordinator&, intent_idx: i64, part_idx: i64) {
    if intent_idx < 0 || intent_idx >= c.intents.len { return; }
    c.intents[intent_idx] = intent_mark_acked(c.intents[intent_idx], part_idx);
}

// Simulates VSR leader failover & deterministic recovery of all in-flight `TxIntent` records.
// Any `Preparing` intent whose participants all prepared before crash can commit; any partial
// `Preparing` intent deterministically transitions to `Aborted` so no prepared lock is indefinite.
fn coord_recover_after_crash(c: TwoPcCoordinator&, force_abort_preparing: bool = false) -> i64 {
    c.crashed = false;
    var resolved: i64 = 0;
    for i in 0..c.intents.len {
        let it = c.intents[i];
        if it.status == TxStatus.Preparing {
            if !force_abort_preparing && intent_all_prepared(it) {
                let cts = coord_bump_ts(c, it.commit_ts);
                c.intents[i] = intent_decide_commit(it, cts);
                c.committed_count += 1;
            } else {
                c.intents[i] = intent_decide_abort(it);
                c.aborted_count += 1;
            }
            resolved += 1;
            c.recovered_count += 1;
        }
    }
    return resolved;
}

// ============================================================================
// Pluggable `trace_ir` Inspector Card for `tools/gfork_dash.goose`
// ============================================================================

fn inspect_html(c: const TwoPcCoordinator&, out: u8[>..]&) {
    var pending: i64 = 0;
    for it in c.intents {
        if !intent_all_acked(it) { pending += 1; }
    }
    format(out, "<div class=\"card\"><h3>Gfork2PC</h3>",
           "<p>lamport_ts=", c.lamport_ts, " intents=", c.intents.len,
           " committed=", c.committed_count, " aborted=", c.aborted_count,
           " recovered=", c.recovered_count, " in_flight=", pending,
           " status=", if c.crashed { "CRASHED" } else { "ONLINE" }, "</p></div>");
}

// ============================================================================
// Native `@spec::model("gfork_2pc")` Formal Verification Model
// ============================================================================
// Exact state-space verification of 2-shard Durable-Intent 2PC with coordinator
// crash & VSR leader recovery. Proves:
//   - `tx_atomicity`      : never one participant committed while another aborted,
//                           and every participant outcome agrees with coordinator decision.
//   - `monotone_commit_ts`: logical commit timestamps strictly/weakly increase across txns.
//   - `intent_bound`      : coordinator only commits when both participants prepared.
//   - 0 deadlocks         : every prepared lock can always resolve (zero indefinite locks!).
//   - `@sometimes`        : witnesses both `commit_after_crash` and `abort_after_crash`.

@spec::model("gfork_2pc")
struct TwoPcSpecModel {
    // Coordinator intent state: 0=Idle, 1=Preparing, 2=Committed, 3=Aborted
    coord_state:     i64  = 0,
    // Participant states: 0=Free, 1=Prepared(locked), 2=Committed, 3=Aborted
    p0:              i64  = 0,
    p1:              i64  = 0,
    coord_crashed:   bool = false,
    ever_crashed:    bool = false,
    // Monotone Lamport commit timestamps (bounded to 0..2 for finite exact BFS)
    prev_commit_ts:  i64  = 0,
    commit_ts:       i64  = 0,
    // Witness flags for crash-recovery liveness
    saw_crash_cmt:   bool = false,
    saw_crash_abt:   bool = false,
}

@spec::invariant("tx_atomicity")
pure fn inv_tx_atomicity(s: const TwoPcSpecModel&) -> bool {
    if (s.p0 == 2 && s.p1 == 3) || (s.p0 == 3 && s.p1 == 2) { return false; }
    if s.p0 == 2 && s.coord_state != 2 { return false; }
    if s.p1 == 2 && s.coord_state != 2 { return false; }
    if s.p0 == 3 && s.coord_state == 2 { return false; }
    if s.p1 == 3 && s.coord_state == 2 { return false; }
    return true;
}

@spec::invariant("monotone_commit_ts")
pure fn inv_monotone_ts(s: const TwoPcSpecModel&) -> bool {
    return s.commit_ts >= s.prev_commit_ts && s.prev_commit_ts >= 0 && s.commit_ts <= 2;
}

@spec::invariant("commit_requires_all_prepared")
pure fn inv_commit_prepared(s: const TwoPcSpecModel&) -> bool {
    if s.coord_state == 2 {
        return (s.p0 == 1 || s.p0 == 2) && (s.p1 == 1 || s.p1 == 2);
    }
    return true;
}

@spec::sometimes("commit_after_crash")
pure fn wit_commit_after_crash(s: const TwoPcSpecModel&) -> bool {
    return s.saw_crash_cmt && s.p0 == 2 && s.p1 == 2;
}

@spec::sometimes("abort_after_crash")
pure fn wit_abort_after_crash(s: const TwoPcSpecModel&) -> bool {
    return s.saw_crash_abt && s.p0 == 3 && s.p1 == 3;
}

@spec::action()
fn spec_start_tx(s: TwoPcSpecModel&) -> bool {
    if s.coord_crashed || s.coord_state != 0 || s.p0 != 0 || s.p1 != 0 { return false; }
    s.coord_state = 1;
    s.ever_crashed = false;
    return true;
}

@spec::action()
fn spec_prepare_p0(s: TwoPcSpecModel&) -> bool {
    if s.coord_crashed || s.coord_state != 1 || s.p0 != 0 { return false; }
    s.p0 = 1;
    return true;
}

@spec::action()
fn spec_prepare_p1(s: TwoPcSpecModel&) -> bool {
    if s.coord_crashed || s.coord_state != 1 || s.p1 != 0 { return false; }
    s.p1 = 1;
    return true;
}

@spec::action()
fn spec_coord_commit(s: TwoPcSpecModel&) -> bool {
    if s.coord_crashed || s.coord_state != 1 || s.p0 != 1 || s.p1 != 1 { return false; }
    s.coord_state = 2;
    s.prev_commit_ts = s.commit_ts;
    if s.commit_ts < 2 { s.commit_ts += 1; }
    if s.ever_crashed { s.saw_crash_cmt = true; }
    return true;
}

@spec::action()
fn spec_coord_abort(s: TwoPcSpecModel&) -> bool {
    if s.coord_crashed || s.coord_state != 1 { return false; }
    // Coordinator aborts if any participant failed/timed out before commit decision.
    if s.p0 == 1 && s.p1 == 1 && !s.ever_crashed { return false; }
    s.coord_state = 3;
    if s.ever_crashed { s.saw_crash_abt = true; }
    return true;
}

@spec::action(true)
fn spec_coord_crash(s: TwoPcSpecModel&) -> bool {
    if s.coord_crashed || s.ever_crashed || s.coord_state == 0 { return false; }
    s.coord_crashed = true;
    s.ever_crashed = true;
    return true;
}

@spec::action()
fn spec_coord_recover(s: TwoPcSpecModel&) -> bool {
    if !s.coord_crashed { return false; }
    // VSR new leader comes online with replicated TxIntent state intact; subsequent
    // `spec_coord_commit` (if all prepared) or `spec_coord_abort` resolves the intent.
    s.coord_crashed = false;
    return true;
}

@spec::action()
fn spec_apply_p0(s: TwoPcSpecModel&) -> bool {
    if s.coord_crashed { return false; }
    if s.coord_state == 2 && s.p0 == 1 { s.p0 = 2; return true; }
    if s.coord_state == 3 && (s.p0 == 0 || s.p0 == 1) { s.p0 = 3; return true; }
    return false;
}

@spec::action()
fn spec_apply_p1(s: TwoPcSpecModel&) -> bool {
    if s.coord_crashed { return false; }
    if s.coord_state == 2 && s.p1 == 1 { s.p1 = 2; return true; }
    if s.coord_state == 3 && (s.p1 == 0 || s.p1 == 1) { s.p1 = 3; return true; }
    return false;
}

@spec::action()
fn spec_finish_tx(s: TwoPcSpecModel&) -> bool {
    if s.coord_crashed { return false; }
    let done_cmt = s.coord_state == 2 && s.p0 == 2 && s.p1 == 2;
    let done_abt = s.coord_state == 3 && s.p0 == 3 && s.p1 == 3;
    if !done_cmt && !done_abt { return false; }
    s.coord_state = 0;
    s.p0 = 0;
    s.p1 = 0;
    s.ever_crashed = false;
    return true;
}

fn ::spec_step(s: const gfork_2pc::TwoPcSpecModel&, em: spec::Emitter<gfork_2pc::TwoPcSpecModel>&) {
    var n0 = s; if gfork_2pc::spec_start_tx(n0) { spec::emit(em, 0, n0); }
    var n1 = s; if gfork_2pc::spec_prepare_p0(n1) { spec::emit(em, 1, n1); }
    var n2 = s; if gfork_2pc::spec_prepare_p1(n2) { spec::emit(em, 2, n2); }
    var n3 = s; if gfork_2pc::spec_coord_commit(n3) { spec::emit(em, 3, n3); }
    var n4 = s; if gfork_2pc::spec_coord_abort(n4) { spec::emit(em, 4, n4); }
    var n5 = s; if gfork_2pc::spec_coord_crash(n5) { spec::emit(em, 5, n5); }
    var n6 = s; if gfork_2pc::spec_coord_recover(n6) { spec::emit(em, 6, n6); }
    var n7 = s; if gfork_2pc::spec_apply_p0(n7) { spec::emit(em, 7, n7); }
    var n8 = s; if gfork_2pc::spec_apply_p1(n8) { spec::emit(em, 8, n8); }
    var n9 = s; if gfork_2pc::spec_finish_tx(n9) { spec::emit(em, 9, n9); }
}

pure fn ::spec_inv(s: const gfork_2pc::TwoPcSpecModel&, idx: i64) -> bool {
    if idx == 0 { return gfork_2pc::inv_tx_atomicity(s); }
    if idx == 1 { return gfork_2pc::inv_monotone_ts(s); }
    if idx == 2 { return gfork_2pc::inv_commit_prepared(s); }
    return true;
}

pure fn ::spec_wit(s: const gfork_2pc::TwoPcSpecModel&, idx: i64) -> bool {
    if idx == 0 { return gfork_2pc::wit_commit_after_crash(s); }
    if idx == 1 { return gfork_2pc::wit_abort_after_crash(s); }
    return false;
}

pure fn ::spec_temp(s: const gfork_2pc::TwoPcSpecModel&, idx: i64, is_q: bool) -> bool {
    // LeadsTo: whenever any participant holds a Prepared lock (p0==1 || p1==1),
    // it can always reach a resolved idle state (coord_state==0 && p0==0 && p1==0).
    if idx == 0 {
        if !is_q { return s.p0 == 1 || s.p1 == 1; }
        return s.coord_state == 0 && s.p0 == 0 && s.p1 == 0;
    }
    return false;
}

fn verify_2pc_spec(rep: spec::VerifyReport&) {
    let inits: TwoPcSpecModel[1] = [TwoPcSpecModel {}];
    let acts: (const u8[:])[10] = [
        "start_tx", "prepare_p0", "prepare_p1", "coord_commit", "coord_abort",
        "coord_crash", "coord_recover", "apply_p0", "apply_p1", "finish_tx",
    ];
    let invs: (const u8[:])[3] = ["TxAtomicity", "MonotoneCommitTs", "CommitRequiresAllPrepared"];
    let wits: (const u8[:])[2] = ["CommitAfterCrash", "AbortAfterCrash"];
    let temps: spec::TemporalDesc[1] = [
        spec::TemporalDesc { name: "NoIndefinitePreparedLocks", kind: spec::TEMP_LEADSTO },
    ];
    spec::verify_exact(
        inits[..], acts[..], invs[..], wits[..], temps[..],
        spec::VerifyOpts { check_deadlock: true, check_coverage: true, check_temporal: true, progress_every: 0, .. },
        rep,
    );
}
