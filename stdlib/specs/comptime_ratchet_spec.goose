// Stage 36B Track 2: Self-dogfooded compiler `@spec::model("comptime_ratchet")` modeling
// Stage 34C/36A One-Way Phase Ratchet (`Synthesize -> Freeze -> Verify`), unified BLAKE3-256
// CAS provenance, and fail-closed `--comptime-pure` `@pure_linked` post-CAS poison rejection.
import std, spec;

namespace comptime_ratchet_spec;

// Phases: 0 = Synthesize, 1 = Frozen, 2 = Verified.
@spec::model("comptime_ratchet")
struct ComptimeRatchetModel {
    phase:            i64  = 0,
    ast_gen:          i64  = 0,
    frozen_ast_gen:   i64  = -1,
    verified_gen:     i64  = -1,
    pure_mode:        bool = false,
    cas_gen:          i64  = -1,
    cas_pure_linked:  bool = false,
    last_hit_pure:    bool = false,
    blocked_late_mut: bool = false,
    blocked_poison:   bool = false,
    saw_warm_hit:     bool = false,
    saw_verified:     bool = false,
}

@spec::invariant("frozen_ast_immutable")
pure fn inv_frozen_immutable(s: const ComptimeRatchetModel&) -> bool {
    if s.phase >= 1 { return s.ast_gen == s.frozen_ast_gen; }
    return true;
}

@spec::invariant("verified_matches_current_ast")
pure fn inv_verified_current(s: const ComptimeRatchetModel&) -> bool {
    if s.phase == 2 { return s.verified_gen == s.ast_gen && s.verified_gen == s.frozen_ast_gen; }
    return true;
}

@spec::invariant("pure_mode_never_accepts_impure_cas")
pure fn inv_pure_cas(s: const ComptimeRatchetModel&) -> bool {
    return !(s.pure_mode && s.saw_warm_hit && !s.last_hit_pure);
}

@spec::sometimes("reach_verified_after_synthesis")
pure fn wit_verified(s: const ComptimeRatchetModel&) -> bool {
    return s.saw_verified && s.ast_gen >= 1 && s.phase == 2;
}

@spec::sometimes("reach_poison_blocked_by_pure_tag")
pure fn wit_poison_blocked(s: const ComptimeRatchetModel&) -> bool {
    return s.blocked_poison;
}

@spec::sometimes("reach_warm_cas_hit")
pure fn wit_warm_hit(s: const ComptimeRatchetModel&) -> bool {
    return s.saw_warm_hit && s.blocked_late_mut;
}

@spec::action()
fn act_synthesize_ast(s: ComptimeRatchetModel&) -> bool {
    if s.phase != 0 || s.ast_gen >= 2 { return false; }
    s.ast_gen += 1;
    s.verified_gen = -1;
    return true;
}

@spec::action()
fn act_store_impure_cas(s: ComptimeRatchetModel&) -> bool {
    // Represents a pre-existing CAS entry written in a non-pure run (lacks `@pure_linked`).
    if s.phase != 0 || (s.cas_gen == s.ast_gen && !s.cas_pure_linked) { return false; }
    s.cas_gen = s.ast_gen;
    s.cas_pure_linked = false;
    return true;
}

@spec::action()
fn act_store_pure_cas(s: ComptimeRatchetModel&) -> bool {
    if s.phase != 0 || (s.cas_gen == s.ast_gen && s.cas_pure_linked) { return false; }
    s.cas_gen = s.ast_gen;
    s.cas_pure_linked = true;
    return true;
}

@spec::action()
fn act_lookup_cas(s: ComptimeRatchetModel&) -> bool {
    if s.phase != 0 || s.cas_gen != s.ast_gen { return false; }
    if s.pure_mode && !s.cas_pure_linked {
        // Stage 36A fail-closed guard: reject CAS entry missing `@pure_linked` tag!
        if s.blocked_poison { return false; }
        s.blocked_poison = true;
        return true;
    }
    if s.saw_warm_hit && s.last_hit_pure == s.cas_pure_linked { return false; }
    s.saw_warm_hit = true;
    s.last_hit_pure = s.cas_pure_linked;
    return true;
}

@spec::action()
fn act_freeze_ast(s: ComptimeRatchetModel&) -> bool {
    if s.phase != 0 { return false; }
    s.frozen_ast_gen = s.ast_gen;
    s.phase = 1;
    return true;
}

@spec::action()
fn act_attempt_late_mutation(s: ComptimeRatchetModel&) -> bool {
    if s.phase < 1 || s.blocked_late_mut { return false; }
    // One-Way Ratchet rejects any Stage-3 AST edit once frozen, leaving `ast_gen == frozen_ast_gen`.
    s.blocked_late_mut = true;
    return true;
}

@spec::action()
fn act_verify_passes(s: ComptimeRatchetModel&) -> bool {
    if s.phase != 1 { return false; }
    s.verified_gen = s.ast_gen;
    s.phase = 2;
    s.saw_verified = true;
    return true;
}

@spec::action()
fn act_stutter_verified(s: ComptimeRatchetModel&) -> bool {
    return s.phase == 2;
}

fn ::spec_step(s: const comptime_ratchet_spec::ComptimeRatchetModel&, em: spec::Emitter<comptime_ratchet_spec::ComptimeRatchetModel>&) {
    var n0 = s; if comptime_ratchet_spec::act_synthesize_ast(n0) { spec::emit(em, 0, n0); }
    var n1 = s; if comptime_ratchet_spec::act_store_impure_cas(n1) { spec::emit(em, 1, n1); }
    var n2 = s; if comptime_ratchet_spec::act_store_pure_cas(n2) { spec::emit(em, 2, n2); }
    var n3 = s; if comptime_ratchet_spec::act_lookup_cas(n3) { spec::emit(em, 3, n3); }
    var n4 = s; if comptime_ratchet_spec::act_freeze_ast(n4) { spec::emit(em, 4, n4); }
    var n5 = s; if comptime_ratchet_spec::act_attempt_late_mutation(n5) { spec::emit(em, 5, n5); }
    var n6 = s; if comptime_ratchet_spec::act_verify_passes(n6) { spec::emit(em, 6, n6); }
    var n7 = s; if comptime_ratchet_spec::act_stutter_verified(n7) { spec::emit(em, 7, n7); }
}

pure fn ::spec_inv(s: const comptime_ratchet_spec::ComptimeRatchetModel&, idx: i64) -> bool {
    if idx == 0 { return comptime_ratchet_spec::inv_frozen_immutable(s); }
    if idx == 1 { return comptime_ratchet_spec::inv_verified_current(s); }
    if idx == 2 { return comptime_ratchet_spec::inv_pure_cas(s); }
    return true;
}

pure fn ::spec_wit(s: const comptime_ratchet_spec::ComptimeRatchetModel&, idx: i64) -> bool {
    if idx == 0 { return comptime_ratchet_spec::wit_verified(s); }
    if idx == 1 { return comptime_ratchet_spec::wit_poison_blocked(s); }
    if idx == 2 { return comptime_ratchet_spec::wit_warm_hit(s); }
    return false;
}

pure fn ::spec_temp(s: const comptime_ratchet_spec::ComptimeRatchetModel&, idx: i64, is_q: bool) -> bool {
    if idx == 0 {
        if !is_q { return s.phase == 1; }
        return s.phase == 2;
    }
    return false;
}

fn verify_comptime_ratchet_spec(rep: spec::VerifyReport&) {
    let inits: ComptimeRatchetModel[2] = [
        ComptimeRatchetModel { pure_mode: false, .. },
        ComptimeRatchetModel { pure_mode: true, .. },
    ];
    let acts: (const u8[:])[8] = [
        "synthesize_ast", "store_impure_cas", "store_pure_cas",
        "lookup_cas", "freeze_ast", "attempt_late_mutation", "verify_passes",
        "stutter_verified",
    ];
    let invs: (const u8[:])[3] = [
        "FrozenAstImmutable", "VerifiedMatchesCurrentAst", "PureModeNeverAcceptsImpureCas",
    ];
    let wits: (const u8[:])[3] = [
        "ReachVerifiedAfterSynthesis", "ReachPoisonBlockedByPureTag", "ReachWarmCasHit",
    ];
    let temps: spec::TemporalDesc[1] = [
        spec::TemporalDesc { name: "FrozenAstEventuallyVerified", kind: spec::TEMP_LEADSTO },
    ];
    spec::verify_exact(
        inits[..], acts[..], invs[..], wits[..], temps[..],
        spec::VerifyOpts { check_deadlock: true, check_coverage: true, check_temporal: true, progress_every: 0, .. },
        rep,
    );
}
