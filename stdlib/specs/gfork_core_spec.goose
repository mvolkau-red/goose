// Stage 34C Step 0: Extracted formal `@spec::model` specifications for `stdlib/gfork_core.goose`.
// Keeps `gfork_core` completely free of `import spec;` runtime/comptime dependencies.
import std, spec;

namespace gfork_core_spec;

@spec::model("gfork_hybrid_log")
struct HybridLogModel {
    wal_appended:  u8 = 0, // Unfsynced WAL append
    disk_lsn:      u8 = 0, // Durable fsynced WAL LSN (committed tail)
    ro:            u8 = 0, // Warm read-only watermark
    cold_written:  u8 = 0, // Cold segment written to disk (pre-superblock flip)
    flushed:       u8 = 0, // Durable superblock-flipped Cold watermark
    head:          u8 = 0, // In-RAM head evicted up to flushed
    mvcc_pins:     u8 = 0, // Short-lived Hot/Warm MVCC reader pins
    snaps_taken:   u8 = 0, // Unpinned temporal `snap_as_of` count
    crashes:       u8 = 0,
}

const HL_MAX_LSN: u8 = 3;

fn hl_step(cur: const HybridLogModel&, em: spec::Emitter<HybridLogModel>&) {
    if cur.wal_appended < HL_MAX_LSN && cur.wal_appended == cur.disk_lsn {
        var n = cur;
        n.wal_appended += 1;
        spec::emit(em, 0, n);
    }
    if cur.disk_lsn < cur.wal_appended {
        var n = cur;
        n.disk_lsn = n.wal_appended;
        spec::emit(em, 1, n);
    }
    if cur.ro < cur.disk_lsn {
        var n = cur;
        n.ro = n.disk_lsn;
        spec::emit(em, 2, n);
    }
    if cur.cold_written < cur.ro {
        var n = cur;
        n.cold_written = n.ro;
        spec::emit(em, 3, n);
    }
    if cur.flushed < cur.cold_written {
        var n = cur;
        n.flushed = n.cold_written;
        n.head = n.cold_written;
        spec::emit(em, 4, n);
    }
    if cur.disk_lsn > 0 && cur.snaps_taken < 1 {
        var n = cur;
        n.snaps_taken += 1;
        spec::emit(em, 5, n);
    }
    if cur.mvcc_pins < 1 {
        var n = cur;
        n.mvcc_pins += 1;
        spec::emit(em, 6, n);
    }
    if cur.mvcc_pins > 0 {
        var n = cur;
        n.mvcc_pins -= 1;
        spec::emit(em, 7, n);
    }
    if cur.crashes < 1 && (cur.wal_appended > cur.disk_lsn || cur.cold_written > cur.flushed || cur.disk_lsn > 0) {
        var n = cur;
        n.crashes += 1;
        n.mvcc_pins = 0;
        n.wal_appended = n.disk_lsn;
        n.cold_written = n.flushed;
        n.head = n.flushed;
        n.ro = n.flushed;
        spec::emit(em, 8, n);
    }
}

fn ::spec_step(cur: const gfork_core_spec::HybridLogModel&, em: spec::Emitter<gfork_core_spec::HybridLogModel>&) {
    gfork_core_spec::hl_step(cur, em);
}

pure fn ::spec_inv(st: const gfork_core_spec::HybridLogModel&, idx: i64) -> bool {
    return match idx {
        0 => st.flushed <= st.head && st.head <= st.ro && st.ro <= st.disk_lsn && st.disk_lsn <= st.wal_appended,
        1 => st.flushed <= st.cold_written && st.cold_written <= st.disk_lsn,
        _ => st.mvcc_pins <= 1,
    };
}

pure fn ::spec_wit(st: const gfork_core_spec::HybridLogModel&, idx: i64) -> bool {
    return match idx {
        0 => st.flushed == gfork_core_spec::HL_MAX_LSN && st.snaps_taken == 1 && st.mvcc_pins == 0,
        _ => st.crashes == 1 && st.disk_lsn > st.flushed && st.ro == st.flushed,
    };
}

pure fn ::spec_temp(st: const gfork_core_spec::HybridLogModel&, idx: i64, is_q: bool) -> bool {
    return st.flushed == gfork_core_spec::HL_MAX_LSN;
}

fn verify_hybrid_log_spec(rep: spec::VerifyReport&) {
    let inits: HybridLogModel[1] = [HybridLogModel {}];
    let acts: (const u8[:])[9] = [
        "stage_wal", "fsync_wal", "freeze_warm", "write_cold",
        "flip_sb", "snap_as_of", "pin", "unpin", "crash",
    ];
    let invs: (const u8[:])[3] = ["zone_order", "cold_sb_order", "bounded_mvcc_pins"];
    let wits: (const u8[:])[2] = ["unpinned_snap_at_cold_flush", "crash_recovers_to_hot"];
    let temps: spec::TemporalDesc[1] = [spec::TemporalDesc { name: "can_flush_cold", kind: spec::TEMP_POSSIBLE }];
    spec::verify_exact(
        inits[..], acts[..], invs[..], wits[..], temps[..],
        spec::VerifyOpts { check_deadlock: true, check_coverage: true, check_temporal: true, progress_every: 0, .. },
        rep
    );
}

@spec::model("gfork_watch")
struct WatchModel {
    staged_lsn:       u8   = 0,
    committed_lsn:    u8   = 0,
    emitted_lsn:      u8   = 0,
    min_retained_lsn: u8   = 1,
    sub_last_lsn:     u8   = 0,
    ring_len:         u8   = 0,
    evicted:          bool = false,
}

const WM_MAX_LSN:  u8 = 4;
const WM_RING_CAP: u8 = 2;

fn wm_step(cur: const WatchModel&, em: spec::Emitter<WatchModel>&) {
    if cur.staged_lsn < WM_MAX_LSN && cur.staged_lsn == cur.committed_lsn {
        var n = cur;
        n.staged_lsn += 1;
        spec::emit(em, 0, n);
    }
    if cur.committed_lsn < cur.staged_lsn {
        var n = cur;
        n.committed_lsn = n.staged_lsn;
        spec::emit(em, 1, n);
    }
    if cur.emitted_lsn < cur.committed_lsn {
        var n = cur;
        n.emitted_lsn += 1;
        if !n.evicted {
            if n.ring_len < WM_RING_CAP {
                n.ring_len += 1;
            } else {
                n.evicted = true;
            }
        }
        spec::emit(em, 2, n);
    }
    if !cur.evicted && cur.ring_len > 0 && cur.sub_last_lsn < cur.emitted_lsn &&
       (cur.sub_last_lsn + 1) >= cur.min_retained_lsn {
        var n = cur;
        n.ring_len -= 1;
        n.sub_last_lsn += 1;
        spec::emit(em, 3, n);
    }
    if cur.evicted || (cur.sub_last_lsn + 1 < cur.min_retained_lsn) {
        var n = cur;
        n.evicted = false;
        n.ring_len = 0;
        n.sub_last_lsn = n.committed_lsn;
        spec::emit(em, 4, n);
    }
    if cur.min_retained_lsn < cur.committed_lsn {
        var n = cur;
        n.min_retained_lsn += 1;
        spec::emit(em, 5, n);
    }
}

fn ::spec_step(cur: const gfork_core_spec::WatchModel&, em: spec::Emitter<gfork_core_spec::WatchModel>&) {
    gfork_core_spec::wm_step(cur, em);
}

pure fn ::spec_inv(st: const gfork_core_spec::WatchModel&, idx: i64) -> bool {
    return match idx {
        0 => st.emitted_lsn <= st.committed_lsn && st.committed_lsn <= st.staged_lsn,
        1 => st.sub_last_lsn <= st.committed_lsn,
        _ => st.ring_len <= gfork_core_spec::WM_RING_CAP,
    };
}

pure fn ::spec_wit(st: const gfork_core_spec::WatchModel&, idx: i64) -> bool {
    return match idx {
        0 => st.evicted,
        _ => !st.evicted && st.sub_last_lsn == gfork_core_spec::WM_MAX_LSN,
    };
}

pure fn ::spec_temp(st: const gfork_core_spec::WatchModel&, idx: i64, is_q: bool) -> bool {
    return if is_q { !st.evicted && st.sub_last_lsn == st.committed_lsn } else { st.evicted };
}

fn verify_watch_spec(rep: spec::VerifyReport&) {
    let inits: WatchModel[1] = [WatchModel {}];
    let acts: (const u8[:])[6] = ["stage_write", "commit_fsync", "emit_notice", "sub_consume", "sub_resync", "compact"];
    let invs: (const u8[:])[3] = ["no_phantom_push", "monotonic_sub", "bounded_ring"];
    let wits: (const u8[:])[2] = ["slow_client_evicted", "caught_up_after_resync"];
    let temps: spec::TemporalDesc[1] = [spec::TemporalDesc { name: "evicted_can_resync", kind: spec::TEMP_LEADSTO }];
    spec::verify_exact(
        inits[..], acts[..], invs[..], wits[..], temps[..],
        spec::VerifyOpts { check_deadlock: false, check_coverage: true, check_temporal: true, progress_every: 0, .. },
        rep
    );
}

// ============================================================================
// Stage 41A: Formal `@spec::model("push_credit_dbr")` — Credit-Paced Push + DBR Rope
// ============================================================================

const PC_CAP: i8 = 3;

@spec::model("push_credit_dbr")
struct PushCreditModel {
    in_flight: i8   = 0,     // 0..PC_CAP (bounded RAM under arbitrarily slow consumers!)
    rope_red:  bool = false, // DbrRope escalated to Red iff in_flight == PC_CAP
    spilled:   i8   = 0,     // Bounded count of SpillToWal/Coalesce/Shed overflow actions
    acked:     i8   = 0,     // Consumer acks returned
}

fn pc_step(cur: const PushCreditModel&, em: spec::Emitter<PushCreditModel>&) {
    // 0: EmitAdmitted (available credit -> increment in_flight, update rope_red)
    if cur.in_flight < PC_CAP {
        var n = cur;
        n.in_flight += 1;
        n.rope_red = n.in_flight >= PC_CAP;
        spec::emit(em, 0, n);
    }
    // 1: OverflowPolicyHandled (window full -> Coalesce/DropOldest/SpillToWal/Shed without stalling or OOM!)
    if cur.in_flight == PC_CAP && cur.spilled < 2 {
        var n = cur;
        n.rope_red = true;
        n.spilled += 1;
        spec::emit(em, 1, n);
    }
    // 2: ConsumerAck (credit_release_rope: releases credit AND clears Red rope once below cap!)
    if cur.in_flight > 0 {
        var n = cur;
        n.in_flight -= 1;
        n.rope_red = n.in_flight >= PC_CAP;
        if n.acked < 3 { n.acked += 1; }
        spec::emit(em, 2, n);
    }
    // 3: IdleTick (stutter at drained state -> 0 deadlocks!)
    if cur.in_flight == 0 {
        spec::emit(em, 3, cur);
    }
}

fn ::spec_step(cur: const gfork_core_spec::PushCreditModel&, em: spec::Emitter<gfork_core_spec::PushCreditModel>&) {
    gfork_core_spec::pc_step(cur, em);
}

pure fn ::spec_inv(st: const gfork_core_spec::PushCreditModel&, idx: i64) -> bool {
    return match idx {
        0 => st.in_flight >= 0 && st.in_flight <= gfork_core_spec::PC_CAP,
        1 => st.rope_red == (st.in_flight >= gfork_core_spec::PC_CAP),
        _ => st.spilled <= 2 && st.acked <= 3,
    };
}

pure fn ::spec_wit(st: const gfork_core_spec::PushCreditModel&, idx: i64) -> bool {
    return match idx {
        0 => st.rope_red && st.spilled > 0,
        _ => !st.rope_red && st.in_flight == 0 && st.acked > 0,
    };
}

pure fn ::spec_temp(st: const gfork_core_spec::PushCreditModel&, idx: i64, is_q: bool) -> bool {
    return if is_q { !st.rope_red && st.in_flight < gfork_core_spec::PC_CAP } else { st.rope_red };
}

fn verify_push_credit_dbr_spec(rep: spec::VerifyReport&) {
    let inits: PushCreditModel[1] = [PushCreditModel {}];
    let acts: (const u8[:])[4] = ["emit_admitted", "overflow_handled", "consumer_ack", "idle_tick"];
    let invs: (const u8[:])[3] = ["bounded_in_flight", "rope_red_iff_at_cap", "bounded_counters"];
    let wits: (const u8[:])[2] = ["overflow_under_slow_consumer", "drained_after_ack"];
    let temps: spec::TemporalDesc[1] = [spec::TemporalDesc { name: "red_pressure_can_drain", kind: spec::TEMP_LEADSTO }];
    spec::verify_exact(
        inits[..], acts[..], invs[..], wits[..], temps[..],
        spec::VerifyOpts { check_deadlock: true, check_coverage: true, check_temporal: true, progress_every: 0, .. },
        rep
    );
}
