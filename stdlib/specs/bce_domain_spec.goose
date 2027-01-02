// Stage 36B Track 2: Self-dogfooded compiler `@spec::model("bce_domain")` modeling
// `src/bce.h` — generation-pinned difference constraints (`idx < len`), mutation kills
// (`push`/`pop`/reassign), and Stage 36B `#mono` 1-edge epoch invalidation (`offs[i] <= offs[i+1]`).
import std, spec;

namespace bce_domain_spec;

@spec::model("bce_domain")
struct BceDomainModel {
    // Concrete execution state
    arr_len:           i64  = 2,
    idx:               i64  = 0,
    a0:                i64  = 1,
    a1:                i64  = 2,
    // Abstract BCE generation & epoch state
    len_gen:           i64  = 0,
    idx_gen:           i64  = 0,
    mono_epoch:        i64  = 0,
    fact_valid:        bool = false,
    fact_idx_gen:      i64  = -1,
    fact_len_gen:      i64  = -1,
    mono_valid:        bool = false,
    mono_len_gen:      i64  = -1,
    mono_ep:           i64  = -1,
    // Witness & soundness latches
    saw_elide:         bool = false,
    saw_inv_reprove:   bool = false,
    saw_mono_elide:    bool = false,
    saw_stale_blocked: bool = false,
    saw_mono_blocked:  bool = false,
    unsound_elide:     bool = false,
    unsound_mono:      bool = false,
}

@spec::invariant("sound_bounds_elision")
pure fn inv_sound_elide(s: const BceDomainModel&) -> bool {
    return !s.unsound_elide;
}

@spec::invariant("sound_mono_elision")
pure fn inv_sound_mono(s: const BceDomainModel&) -> bool {
    return !s.unsound_mono;
}

@spec::invariant("live_fact_implies_concrete_bound")
pure fn inv_fact_sound(s: const BceDomainModel&) -> bool {
    if s.fact_valid && s.fact_idx_gen == s.idx_gen && s.fact_len_gen == s.len_gen {
        return s.idx >= 0 && s.idx < s.arr_len;
    }
    return true;
}

@spec::invariant("live_mono_implies_concrete_order")
pure fn inv_mono_sound(s: const BceDomainModel&) -> bool {
    if s.mono_valid && s.mono_len_gen == s.len_gen && s.mono_ep == s.mono_epoch {
        return s.a0 <= s.a1;
    }
    return true;
}

@spec::sometimes("reach_sound_elide")
pure fn wit_sound_elide(s: const BceDomainModel&) -> bool {
    return s.saw_elide;
}

@spec::sometimes("mutation_invalidates_and_reproves")
pure fn wit_inv_reprove(s: const BceDomainModel&) -> bool {
    return s.saw_inv_reprove && s.saw_stale_blocked;
}

@spec::sometimes("reach_sound_mono_elide")
pure fn wit_mono_elide(s: const BceDomainModel&) -> bool {
    return s.saw_mono_elide;
}

@spec::sometimes("stale_mono_slice_blocked")
pure fn wit_stale_mono_blocked(s: const BceDomainModel&) -> bool {
    return s.saw_mono_blocked;
}

@spec::action()
fn act_guard_idx_lt_len(s: BceDomainModel&) -> bool {
    if !(s.idx >= 0 && s.idx < s.arr_len) { return false; }
    if s.fact_valid && s.fact_idx_gen == s.idx_gen && s.fact_len_gen == s.len_gen { return false; }
    if s.saw_stale_blocked { s.saw_inv_reprove = true; }
    s.fact_valid = true;
    s.fact_idx_gen = s.idx_gen;
    s.fact_len_gen = s.len_gen;
    return true;
}

@spec::action()
fn act_pop_array(s: BceDomainModel&) -> bool {
    if s.arr_len <= 1 || s.len_gen >= 2 { return false; }
    s.arr_len -= 1;
    s.len_gen += 1;
    return true;
}

@spec::action()
fn act_bump_idx(s: BceDomainModel&) -> bool {
    if s.idx >= 2 || s.idx_gen >= 2 { return false; }
    s.idx += 1;
    s.idx_gen += 1;
    return true;
}

@spec::action()
fn act_reset_idx(s: BceDomainModel&) -> bool {
    if s.idx == 0 || s.idx_gen >= 2 { return false; }
    s.idx = 0;
    s.idx_gen += 1;
    return true;
}

@spec::action()
fn act_index_access(s: BceDomainModel&) -> bool {
    let can_elide = s.fact_valid && s.fact_idx_gen == s.idx_gen && s.fact_len_gen == s.len_gen;
    if can_elide {
        if !(s.idx >= 0 && s.idx < s.arr_len) {
            s.unsound_elide = true;
            return true;
        }
        if s.saw_elide { return false; }
        s.saw_elide = true;
        return true;
    }
    if s.fact_valid && !s.saw_stale_blocked {
        s.saw_stale_blocked = true;
        return true;
    }
    return false;
}

@spec::action()
fn act_mono_read(s: BceDomainModel&) -> bool {
    if s.a0 > s.a1 { return false; }
    if s.mono_valid && s.mono_len_gen == s.len_gen && s.mono_ep == s.mono_epoch { return false; }
    s.mono_valid = true;
    s.mono_len_gen = s.len_gen;
    s.mono_ep = s.mono_epoch;
    return true;
}

@spec::action()
fn act_write_breaks_mono(s: BceDomainModel&) -> bool {
    if s.mono_epoch >= 1 || s.a0 > s.a1 { return false; }
    // Any write/branch/call bumps `mono_epoch`, invalidating cached `#mono` reads.
    s.a0 = 3;
    s.a1 = 1;
    s.mono_epoch += 1;
    return true;
}

@spec::action()
fn act_mono_slice(s: BceDomainModel&) -> bool {
    let can_elide = s.mono_valid && s.mono_len_gen == s.len_gen && s.mono_ep == s.mono_epoch;
    if can_elide {
        if s.a0 > s.a1 {
            s.unsound_mono = true;
            return true;
        }
        if s.saw_mono_elide { return false; }
        s.saw_mono_elide = true;
        return true;
    }
    if s.mono_valid && !s.saw_mono_blocked {
        s.saw_mono_blocked = true;
        return true;
    }
    return false;
}

@spec::action()
fn act_stutter_terminal(s: BceDomainModel&) -> bool {
    // Only enabled once all bounded mutation budgets (`arr_len`, `idx_gen`, `mono_epoch`) are exhausted.
    return s.arr_len == 1 && s.idx_gen >= 2 && s.mono_epoch >= 1;
}

fn ::spec_step(s: const bce_domain_spec::BceDomainModel&, em: spec::Emitter<bce_domain_spec::BceDomainModel>&) {
    var n0 = s; if bce_domain_spec::act_guard_idx_lt_len(n0) { spec::emit(em, 0, n0); }
    var n1 = s; if bce_domain_spec::act_pop_array(n1) { spec::emit(em, 1, n1); }
    var n2 = s; if bce_domain_spec::act_bump_idx(n2) { spec::emit(em, 2, n2); }
    var n3 = s; if bce_domain_spec::act_reset_idx(n3) { spec::emit(em, 3, n3); }
    var n4 = s; if bce_domain_spec::act_index_access(n4) { spec::emit(em, 4, n4); }
    var n5 = s; if bce_domain_spec::act_mono_read(n5) { spec::emit(em, 5, n5); }
    var n6 = s; if bce_domain_spec::act_write_breaks_mono(n6) { spec::emit(em, 6, n6); }
    var n7 = s; if bce_domain_spec::act_mono_slice(n7) { spec::emit(em, 7, n7); }
    var n8 = s; if bce_domain_spec::act_stutter_terminal(n8) { spec::emit(em, 8, n8); }
}

pure fn ::spec_inv(s: const bce_domain_spec::BceDomainModel&, idx: i64) -> bool {
    if idx == 0 { return bce_domain_spec::inv_sound_elide(s); }
    if idx == 1 { return bce_domain_spec::inv_sound_mono(s); }
    if idx == 2 { return bce_domain_spec::inv_fact_sound(s); }
    if idx == 3 { return bce_domain_spec::inv_mono_sound(s); }
    return true;
}

pure fn ::spec_wit(s: const bce_domain_spec::BceDomainModel&, idx: i64) -> bool {
    if idx == 0 { return bce_domain_spec::wit_sound_elide(s); }
    if idx == 1 { return bce_domain_spec::wit_inv_reprove(s); }
    if idx == 2 { return bce_domain_spec::wit_mono_elide(s); }
    if idx == 3 { return bce_domain_spec::wit_stale_mono_blocked(s); }
    return false;
}

pure fn ::spec_temp(s: const bce_domain_spec::BceDomainModel&, idx: i64, is_q: bool) -> bool {
    return false;
}

fn verify_bce_domain_spec(rep: spec::VerifyReport&) {
    let inits: BceDomainModel[1] = [BceDomainModel {}];
    let acts: (const u8[:])[9] = [
        "guard_idx_lt_len", "pop_array", "bump_idx", "reset_idx",
        "index_access", "mono_read", "write_breaks_mono", "mono_slice",
        "stutter_terminal",
    ];
    let invs: (const u8[:])[4] = [
        "SoundBoundsElision", "SoundMonoElision",
        "LiveFactImpliesConcreteBound", "LiveMonoImpliesConcreteOrder",
    ];
    let wits: (const u8[:])[4] = [
        "ReachSoundElide", "MutationInvalidatesAndReproves",
        "ReachSoundMonoElide", "StaleMonoSliceBlocked",
    ];
    let temps: spec::TemporalDesc[0] = [];
    spec::verify_exact(
        inits[..], acts[..], invs[..], wits[..], temps[..],
        spec::VerifyOpts { check_deadlock: true, check_coverage: true, check_temporal: false, progress_every: 0, .. },
        rep,
    );
}
