// Stage 36B Track 2: Self-dogfooded compiler `@spec::model("linear_flow")` modeling
// `src/typecheck_linear.h` — branch split/merge agreement, early return, `take`/`replace`,
// and `defer` single-consumption obligations for `linear` values.
import std, spec;

namespace linear_flow_spec;

// Slot states: 0 = uninit, 1 = live, 2 = consumed.
// Control-flow PC: 0 = entry, 1 = in_then, 2 = in_else, 3 = merged, 4 = exited_ok, 5 = rejected_compile.
@spec::model("linear_flow")
struct LinearFlowModel {
    pc:                 i64  = 0,
    s0:                 i64  = 0,
    s1:                 i64  = 0,
    saved_s0:           i64  = 0,
    saved_s1:           i64  = 0,
    then_s0:            i64  = 0,
    then_s1:            i64  = 0,
    merged_s0:          i64  = 0,
    merged_s1:          i64  = 0,
    then_returned:      bool = false,
    defer0:             bool = false,
    defer0_runs:        i64  = 0,
    took_replaced_s1:   bool = false,
    saw_split_ret:      bool = false,
    saw_merge_consumed: bool = false,
    saw_mismatch_rej:   bool = false,
}

@spec::invariant("no_use_after_consume")
pure fn inv_no_uac(s: const LinearFlowModel&) -> bool {
    if s.s0 < 0 || s.s0 > 2 || s.s1 < 0 || s.s1 > 2 { return false; }
    // If `defer0` owns `s0`, `s0` must remain live until `defer0` executes (unless compile-rejected).
    if s.defer0 && s.defer0_runs == 0 && s.pc != 5 && s.s0 == 2 { return false; }
    return true;
}

@spec::invariant("no_leak_at_exit")
pure fn inv_no_leak(s: const LinearFlowModel&) -> bool {
    if s.pc == 4 { return s.s0 != 1 && s.s1 != 1; }
    return true;
}

@spec::invariant("branch_merge_consistent")
pure fn inv_branch_merge(s: const LinearFlowModel&) -> bool {
    if s.pc == 3 && !s.then_returned {
        return s.merged_s0 == s.then_s0 && s.merged_s1 == s.then_s1;
    }
    return true;
}

@spec::invariant("defer_runs_exactly_once")
pure fn inv_defer_once(s: const LinearFlowModel&) -> bool {
    if s.defer0_runs < 0 || s.defer0_runs > 1 { return false; }
    if s.pc == 4 && s.defer0 { return s.defer0_runs == 1; }
    return true;
}

@spec::sometimes("split_consume_and_early_return")
pure fn wit_split_early_ret(s: const LinearFlowModel&) -> bool {
    return s.pc == 4 && s.saw_split_ret;
}

@spec::sometimes("take_replace_and_defer_consume")
pure fn wit_replace_defer(s: const LinearFlowModel&) -> bool {
    return s.pc == 4 && s.took_replaced_s1 && s.defer0_runs == 1;
}

@spec::sometimes("both_branches_consume_and_merge")
pure fn wit_both_merge(s: const LinearFlowModel&) -> bool {
    return s.pc == 4 && s.saw_merge_consumed;
}

@spec::sometimes("branch_mismatch_rejected")
pure fn wit_mismatch_rej(s: const LinearFlowModel&) -> bool {
    return s.pc == 5 && s.saw_mismatch_rej;
}

@spec::action()
fn act_init_slots(s: LinearFlowModel&) -> bool {
    if s.pc != 0 || s.s0 != 0 { return false; }
    s.s0 = 1;
    s.s1 = 1;
    return true;
}

@spec::action()
fn act_register_defer0(s: LinearFlowModel&) -> bool {
    if s.pc != 0 || s.s0 != 1 || s.defer0 { return false; }
    s.defer0 = true;
    return true;
}

@spec::action()
fn act_branch_split(s: LinearFlowModel&) -> bool {
    if s.pc != 0 || s.s0 != 1 { return false; }
    s.saved_s0 = s.s0;
    s.saved_s1 = s.s1;
    s.pc = 1;
    return true;
}

@spec::action()
fn act_then_consume_s1(s: LinearFlowModel&) -> bool {
    if s.pc != 1 || s.s1 != 1 { return false; }
    s.s1 = 2;
    return true;
}

@spec::action()
fn act_then_early_return(s: LinearFlowModel&) -> bool {
    if s.pc != 1 { return false; }
    // Early return runs `defer0` on that exiting path; `s1` must already be consumed.
    if s.s1 == 1 { return false; }
    if s.s0 == 1 && !s.defer0 { return false; }
    s.then_returned = true;
    s.saw_split_ret = true;
    // Restore pre-branch state to check the non-exiting `else` branch.
    s.s0 = s.saved_s0;
    s.s1 = s.saved_s1;
    s.pc = 2;
    return true;
}

@spec::action()
fn act_then_end(s: LinearFlowModel&) -> bool {
    if s.pc != 1 { return false; }
    s.then_s0 = s.s0;
    s.then_s1 = s.s1;
    s.then_returned = false;
    s.s0 = s.saved_s0;
    s.s1 = s.saved_s1;
    s.pc = 2;
    return true;
}

@spec::action()
fn act_else_consume_s1(s: LinearFlowModel&) -> bool {
    if s.pc != 2 || s.s1 != 1 { return false; }
    s.s1 = 2;
    return true;
}

@spec::action()
fn act_else_merge(s: LinearFlowModel&) -> bool {
    if s.pc != 2 { return false; }
    if !s.then_returned && (s.s0 != s.then_s0 || s.s1 != s.then_s1) {
        // Compile-time rejection (`pc = 5`), distinct from clean runtime exit (`pc = 4`).
        s.saw_mismatch_rej = true;
        s.pc = 5;
        return true;
    }
    s.merged_s0 = s.s0;
    s.merged_s1 = s.s1;
    if !s.then_returned && s.s1 == 2 { s.saw_merge_consumed = true; }
    s.pc = 3;
    return true;
}

@spec::action()
fn act_take_replace_s1(s: LinearFlowModel&) -> bool {
    // `take` / `replace` swaps an un-deferred live slot `s1` atomically (consuming old, keeping slot live).
    if s.pc != 3 || s.s1 != 1 || s.took_replaced_s1 { return false; }
    s.took_replaced_s1 = true;
    s.s1 = 1;
    return true;
}

@spec::action()
fn act_post_consume_s1(s: LinearFlowModel&) -> bool {
    if s.pc != 3 || s.s1 != 1 { return false; }
    s.s1 = 2;
    return true;
}

@spec::action()
fn act_post_consume_s0(s: LinearFlowModel&) -> bool {
    if s.pc != 3 || s.s0 != 1 || s.defer0 { return false; }
    s.s0 = 2;
    return true;
}

@spec::action()
fn act_normal_exit(s: LinearFlowModel&) -> bool {
    if s.pc != 3 { return false; }
    if s.defer0 {
        if s.s0 != 1 { return false; }
        s.s0 = 2;
        s.defer0_runs += 1;
    }
    if s.s0 == 1 || s.s1 == 1 { return false; }
    s.pc = 4;
    return true;
}

@spec::action()
fn act_stutter_terminal(s: LinearFlowModel&) -> bool {
    return s.pc == 4 || s.pc == 5;
}

fn ::spec_step(s: const linear_flow_spec::LinearFlowModel&, em: spec::Emitter<linear_flow_spec::LinearFlowModel>&) {
    var n0 = s; if linear_flow_spec::act_init_slots(n0) { spec::emit(em, 0, n0); }
    var n1 = s; if linear_flow_spec::act_register_defer0(n1) { spec::emit(em, 1, n1); }
    var n2 = s; if linear_flow_spec::act_branch_split(n2) { spec::emit(em, 2, n2); }
    var n3 = s; if linear_flow_spec::act_then_consume_s1(n3) { spec::emit(em, 3, n3); }
    var n4 = s; if linear_flow_spec::act_then_early_return(n4) { spec::emit(em, 4, n4); }
    var n5 = s; if linear_flow_spec::act_then_end(n5) { spec::emit(em, 5, n5); }
    var n6 = s; if linear_flow_spec::act_else_consume_s1(n6) { spec::emit(em, 6, n6); }
    var n7 = s; if linear_flow_spec::act_else_merge(n7) { spec::emit(em, 7, n7); }
    var n8 = s; if linear_flow_spec::act_take_replace_s1(n8) { spec::emit(em, 8, n8); }
    var n9 = s; if linear_flow_spec::act_post_consume_s1(n9) { spec::emit(em, 9, n9); }
    var n10 = s; if linear_flow_spec::act_post_consume_s0(n10) { spec::emit(em, 10, n10); }
    var n11 = s; if linear_flow_spec::act_normal_exit(n11) { spec::emit(em, 11, n11); }
    var n12 = s; if linear_flow_spec::act_stutter_terminal(n12) { spec::emit(em, 12, n12); }
}

pure fn ::spec_inv(s: const linear_flow_spec::LinearFlowModel&, idx: i64) -> bool {
    if idx == 0 { return linear_flow_spec::inv_no_uac(s); }
    if idx == 1 { return linear_flow_spec::inv_no_leak(s); }
    if idx == 2 { return linear_flow_spec::inv_branch_merge(s); }
    if idx == 3 { return linear_flow_spec::inv_defer_once(s); }
    return true;
}

pure fn ::spec_wit(s: const linear_flow_spec::LinearFlowModel&, idx: i64) -> bool {
    if idx == 0 { return linear_flow_spec::wit_split_early_ret(s); }
    if idx == 1 { return linear_flow_spec::wit_replace_defer(s); }
    if idx == 2 { return linear_flow_spec::wit_both_merge(s); }
    if idx == 3 { return linear_flow_spec::wit_mismatch_rej(s); }
    return false;
}

pure fn ::spec_temp(s: const linear_flow_spec::LinearFlowModel&, idx: i64, is_q: bool) -> bool {
    if idx == 0 {
        if !is_q { return s.s0 == 1 || s.s1 == 1; }
        return (s.pc == 4 && s.s0 != 1 && s.s1 != 1) || s.pc == 5;
    }
    return false;
}

fn verify_linear_flow_spec(rep: spec::VerifyReport&) {
    let inits: LinearFlowModel[1] = [LinearFlowModel {}];
    let acts: (const u8[:])[13] = [
        "init_slots", "register_defer0", "branch_split", "then_consume_s1",
        "then_early_return", "then_end", "else_consume_s1", "else_merge",
        "take_replace_s1", "post_consume_s1", "post_consume_s0", "normal_exit",
        "stutter_terminal",
    ];
    let invs: (const u8[:])[4] = [
        "NoUseAfterConsume", "NoLeakAtExit", "BranchMergeConsistent", "DeferRunsExactlyOnce",
    ];
    let wits: (const u8[:])[4] = [
        "SplitEarlyReturn", "TakeReplaceAndDefer", "BothBranchesConsumeAndMerge",
        "BranchMismatchRejected",
    ];
    let temps: spec::TemporalDesc[1] = [
        spec::TemporalDesc { name: "LiveLinearEventuallyResolved", kind: spec::TEMP_LEADSTO },
    ];
    spec::verify_exact(
        inits[..], acts[..], invs[..], wits[..], temps[..],
        spec::VerifyOpts { check_deadlock: true, check_coverage: true, check_temporal: true, progress_every: 0, .. },
        rep,
    );
}
