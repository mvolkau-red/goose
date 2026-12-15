// Stage 34B: VSR-Replicated Durable-Intent Two-Phase Commit (`packages/gfork_cluster/gfork_2pc.goose`).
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
//   5. Extracted `@spec::model("gfork_2pc")` lives in `stdlib/specs/gfork_2pc_spec.goose`.
import std;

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
        sids[i] = load_le32(src, 20 + i * 4) as! u32;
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
