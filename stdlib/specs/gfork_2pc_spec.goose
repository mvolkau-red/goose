// Stage 34C Step 0: Extracted formal `@spec::model("gfork_2pc")` specification for `gfork_2pc`.
import std, spec;

namespace gfork_2pc_spec;

@spec::model("gfork_2pc")
struct TwoPcSpecModel {
    coord_state:     i64  = 0,
    p0:              i64  = 0,
    p1:              i64  = 0,
    coord_crashed:   bool = false,
    ever_crashed:    bool = false,
    prev_commit_ts:  i64  = 0,
    commit_ts:       i64  = 0,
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

fn ::spec_step(s: const gfork_2pc_spec::TwoPcSpecModel&, em: spec::Emitter<gfork_2pc_spec::TwoPcSpecModel>&) {
    var n0 = s; if gfork_2pc_spec::spec_start_tx(n0) { spec::emit(em, 0, n0); }
    var n1 = s; if gfork_2pc_spec::spec_prepare_p0(n1) { spec::emit(em, 1, n1); }
    var n2 = s; if gfork_2pc_spec::spec_prepare_p1(n2) { spec::emit(em, 2, n2); }
    var n3 = s; if gfork_2pc_spec::spec_coord_commit(n3) { spec::emit(em, 3, n3); }
    var n4 = s; if gfork_2pc_spec::spec_coord_abort(n4) { spec::emit(em, 4, n4); }
    var n5 = s; if gfork_2pc_spec::spec_coord_crash(n5) { spec::emit(em, 5, n5); }
    var n6 = s; if gfork_2pc_spec::spec_coord_recover(n6) { spec::emit(em, 6, n6); }
    var n7 = s; if gfork_2pc_spec::spec_apply_p0(n7) { spec::emit(em, 7, n7); }
    var n8 = s; if gfork_2pc_spec::spec_apply_p1(n8) { spec::emit(em, 8, n8); }
    var n9 = s; if gfork_2pc_spec::spec_finish_tx(n9) { spec::emit(em, 9, n9); }
}

pure fn ::spec_inv(s: const gfork_2pc_spec::TwoPcSpecModel&, idx: i64) -> bool {
    if idx == 0 { return gfork_2pc_spec::inv_tx_atomicity(s); }
    if idx == 1 { return gfork_2pc_spec::inv_monotone_ts(s); }
    if idx == 2 { return gfork_2pc_spec::inv_commit_prepared(s); }
    return true;
}

pure fn ::spec_wit(s: const gfork_2pc_spec::TwoPcSpecModel&, idx: i64) -> bool {
    if idx == 0 { return gfork_2pc_spec::wit_commit_after_crash(s); }
    if idx == 1 { return gfork_2pc_spec::wit_abort_after_crash(s); }
    return false;
}

pure fn ::spec_temp(s: const gfork_2pc_spec::TwoPcSpecModel&, idx: i64, is_q: bool) -> bool {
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
