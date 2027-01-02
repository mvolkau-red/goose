// Stage 36B Track 2: Self-dogfooded compiler `@spec::model("lifetime_cycle")` modeling
// `src/typecheck_flow.h` — recursive call-cycle provenance fixed-point convergence,
// container read-back stores, and grow-shrink array view invalidation on `push`/`resize`.
import std, spec;

namespace lifetime_cycle_spec;

// Root bitmask: 0 = unknown, 1 = caller_a, 2 = local_root (forbidden escape), 4 = caller_b (via container).
@spec::model("lifetime_cycle")
struct LifetimeCycleModel {
    round:              i64  = 0,
    prev_roots:         i64  = 0,
    callee_roots:       i64  = 0,
    container_roots:    i64  = 0,
    converged:          bool = false,
    arr_gen:            i64  = 0,
    view_gen:           i64  = -1,
    views_taken:        i64  = 0,
    last_read_view_gen: i64  = -1,
    last_read_arr_gen:  i64  = -1,
    blocked_escape:     bool = false,
    blocked_stale_view: bool = false,
}

@spec::invariant("no_dangling_ref_escape")
pure fn inv_no_escape(s: const LifetimeCycleModel&) -> bool {
    return (s.callee_roots & 2) == 0 && (s.container_roots & 2) == 0;
}

@spec::invariant("no_stale_view_read")
pure fn inv_no_stale_view(s: const LifetimeCycleModel&) -> bool {
    return s.last_read_view_gen < 0 || s.last_read_view_gen == s.last_read_arr_gen;
}

@spec::invariant("cycle_roots_monotone")
pure fn inv_cycle_monotone(s: const LifetimeCycleModel&) -> bool {
    return (s.callee_roots & s.prev_roots) == s.prev_roots && s.round >= 0 && s.round <= 3;
}

@spec::sometimes("reach_cycle_fixpoint")
pure fn wit_cycle_fixpoint(s: const LifetimeCycleModel&) -> bool {
    return s.converged && s.callee_roots == 5 && s.container_roots == 4;
}

@spec::sometimes("local_escape_blocked")
pure fn wit_local_escape_blocked(s: const LifetimeCycleModel&) -> bool {
    return s.blocked_escape;
}

@spec::sometimes("push_invalidates_view_blocked")
pure fn wit_push_invalidates(s: const LifetimeCycleModel&) -> bool {
    return s.blocked_stale_view && s.arr_gen > 0;
}

@spec::action()
fn act_seed_caller_root(s: LifetimeCycleModel&) -> bool {
    if s.converged || (s.callee_roots & 1) != 0 { return false; }
    s.callee_roots |= 1;
    return true;
}

@spec::action()
fn act_store_container_caller(s: LifetimeCycleModel&) -> bool {
    if s.converged || (s.callee_roots & 1) == 0 || (s.container_roots & 4) != 0 { return false; }
    s.container_roots |= 4;
    return true;
}

@spec::action()
fn act_cycle_backedge_join(s: LifetimeCycleModel&) -> bool {
    if s.converged || s.container_roots == 0 { return false; }
    let next = s.callee_roots | s.container_roots;
    if next == s.callee_roots { return false; }
    s.callee_roots = next;
    return true;
}

@spec::action()
fn act_reject_local_escape(s: LifetimeCycleModel&) -> bool {
    if s.blocked_escape || s.converged { return false; }
    // Lifetime checker rejects storing/returning local root `2` without polluting `callee_roots`.
    s.blocked_escape = true;
    return true;
}

@spec::action()
fn act_finish_round(s: LifetimeCycleModel&) -> bool {
    if s.converged || s.round >= 3 || s.callee_roots == 0 { return false; }
    if s.callee_roots == s.prev_roots {
        s.converged = true;
        return true;
    }
    s.prev_roots = s.callee_roots;
    s.round += 1;
    return true;
}

@spec::action()
fn act_take_array_view(s: LifetimeCycleModel&) -> bool {
    if s.view_gen >= 0 || s.views_taken >= 2 { return false; }
    s.view_gen = s.arr_gen;
    s.views_taken += 1;
    return true;
}

@spec::action()
fn act_array_push(s: LifetimeCycleModel&) -> bool {
    if s.arr_gen >= 2 { return false; }
    s.arr_gen += 1;
    return true;
}

@spec::action()
fn act_use_view(s: LifetimeCycleModel&) -> bool {
    if s.view_gen < 0 { return false; }
    if s.view_gen != s.arr_gen {
        // Grow-shrink mutation invalidates every outstanding view (`Roots` kill rule).
        s.blocked_stale_view = true;
        s.view_gen = -1;
        return true;
    }
    // Live view matches current array generation: record concrete read generation pair & release.
    s.last_read_view_gen = s.view_gen;
    s.last_read_arr_gen = s.arr_gen;
    s.view_gen = -1;
    return true;
}

@spec::action()
fn act_stutter_done(s: LifetimeCycleModel&) -> bool {
    return s.converged && s.view_gen < 0;
}

fn ::spec_step(s: const lifetime_cycle_spec::LifetimeCycleModel&, em: spec::Emitter<lifetime_cycle_spec::LifetimeCycleModel>&) {
    var n0 = s; if lifetime_cycle_spec::act_seed_caller_root(n0) { spec::emit(em, 0, n0); }
    var n1 = s; if lifetime_cycle_spec::act_store_container_caller(n1) { spec::emit(em, 1, n1); }
    var n2 = s; if lifetime_cycle_spec::act_cycle_backedge_join(n2) { spec::emit(em, 2, n2); }
    var n3 = s; if lifetime_cycle_spec::act_reject_local_escape(n3) { spec::emit(em, 3, n3); }
    var n4 = s; if lifetime_cycle_spec::act_finish_round(n4) { spec::emit(em, 4, n4); }
    var n5 = s; if lifetime_cycle_spec::act_take_array_view(n5) { spec::emit(em, 5, n5); }
    var n6 = s; if lifetime_cycle_spec::act_array_push(n6) { spec::emit(em, 6, n6); }
    var n7 = s; if lifetime_cycle_spec::act_use_view(n7) { spec::emit(em, 7, n7); }
    var n8 = s; if lifetime_cycle_spec::act_stutter_done(n8) { spec::emit(em, 8, n8); }
}

pure fn ::spec_inv(s: const lifetime_cycle_spec::LifetimeCycleModel&, idx: i64) -> bool {
    if idx == 0 { return lifetime_cycle_spec::inv_no_escape(s); }
    if idx == 1 { return lifetime_cycle_spec::inv_no_stale_view(s); }
    if idx == 2 { return lifetime_cycle_spec::inv_cycle_monotone(s); }
    return true;
}

pure fn ::spec_wit(s: const lifetime_cycle_spec::LifetimeCycleModel&, idx: i64) -> bool {
    if idx == 0 { return lifetime_cycle_spec::wit_cycle_fixpoint(s); }
    if idx == 1 { return lifetime_cycle_spec::wit_local_escape_blocked(s); }
    if idx == 2 { return lifetime_cycle_spec::wit_push_invalidates(s); }
    return false;
}

pure fn ::spec_temp(s: const lifetime_cycle_spec::LifetimeCycleModel&, idx: i64, is_q: bool) -> bool {
    if idx == 0 {
        if !is_q { return s.callee_roots != 0; }
        return s.converged;
    }
    return false;
}

fn verify_lifetime_cycle_spec(rep: spec::VerifyReport&) {
    let inits: LifetimeCycleModel[1] = [LifetimeCycleModel {}];
    let acts: (const u8[:])[9] = [
        "seed_caller_root", "store_container_caller", "cycle_backedge_join",
        "reject_local_escape", "finish_round", "take_array_view",
        "array_push", "use_view", "stutter_done",
    ];
    let invs: (const u8[:])[3] = [
        "NoDanglingRefEscape", "NoStaleViewRead", "CycleRootsMonotone",
    ];
    let wits: (const u8[:])[3] = [
        "ReachCycleFixpoint", "LocalEscapeBlocked", "PushInvalidatesViewBlocked",
    ];
    let temps: spec::TemporalDesc[1] = [
        spec::TemporalDesc { name: "CycleFixpointEventuallyConverges", kind: spec::TEMP_LEADSTO },
    ];
    spec::verify_exact(
        inits[..], acts[..], invs[..], wits[..], temps[..],
        spec::VerifyOpts { check_deadlock: true, check_coverage: true, check_temporal: true, progress_every: 0, .. },
        rep,
    );
}
