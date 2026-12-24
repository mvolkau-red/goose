// Stage 48A (`CP-167`): Axiom A3 `#sm::machine` Planner for `tools/tla/auto.goose`.
// Proved acyclic, cache-sound (zero PASS-cache publish on violation/crash/timeout/truncation),
// and GPU exit-12 replay-safe via exhaustive `sm::flow_harness_bfs`!
import std;
import gfork_sm;

const AP_STAGE_INIT:        i8 = 0;
const AP_STAGE_VERDICT_CAS: i8 = 1;
const AP_STAGE_INV_CAS:     i8 = 2;
const AP_STAGE_STS_CAS:     i8 = 3;
const AP_STAGE_Z3_PROVE:    i8 = 4;
const AP_STAGE_TLC_BUDGET:  i8 = 5;
const AP_STAGE_GPU_TIER3:   i8 = 6;
const AP_STAGE_CPU_TIER2:   i8 = 7;
const AP_STAGE_TLC_FALLBK:  i8 = 8;
const AP_STAGE_DONE_PASS:   i8 = 9;
const AP_STAGE_DONE_VIOL:   i8 = 10;
const AP_STAGE_DONE_ERR:    i8 = 11;

enum AutoPlanCmd {
    Start,
    VerdictHitPass,
    VerdictHitViol,
    VerdictMiss,
    InvHitPass,
    InvMiss,
    StsHitPass,
    StsHitViol,
    StsMiss,
    Z3ProvedAll,
    Z3PartialOrUnknown,
    TlcPass,
    TlcViol,
    TlcTimeout,
    TlcError,
    GpuPass,
    GpuViol,
    GpuFallback,
    CpuPass,
    CpuViol,
    CpuShapeEscape,
    CpuError,
    FallbackPass,
    FallbackViol,
    FallbackError,
}

#sm::machine
struct AutoPlanState {
    stage:           i8   = 0,
    can_cache:       bool = true,
    allow_gpu:       bool = false,
    allow_z3:        bool = true,
    force_interp:    bool = false,
    force_compile:   bool = false,
    warm_bin:        bool = false,
    published_pass:  bool = false,
    published_viol:  bool = false,
    replayed_gpu12:  bool = false,
    steps:           i64  = 0,
}

struct AutoPlanDecision {
    publish_pass:   bool = false,
    publish_viol:   bool = false,
    replay_gpu_12:  bool = false,
    valid:          bool = false,
    next_stage:     i8   = 0,
}

pure fn ap_is_terminal(st: i8) -> bool {
    return st == AP_STAGE_DONE_PASS || st == AP_STAGE_DONE_VIOL || st == AP_STAGE_DONE_ERR;
}

pure fn decide(s: const AutoPlanState&, cmd: AutoPlanCmd) -> AutoPlanDecision {
    if ap_is_terminal(s.stage) || s.steps >= 16 {
        return AutoPlanDecision { valid: false, next_stage: s.stage };
    }
    match cmd {
        .Start => {
            if s.stage != AP_STAGE_INIT { return AutoPlanDecision { valid: false, next_stage: s.stage }; }
            let nxt = if s.can_cache { AP_STAGE_VERDICT_CAS }
                      else if s.allow_z3 { AP_STAGE_Z3_PROVE }
                      else if s.force_interp || (!s.force_compile && !s.warm_bin) { AP_STAGE_TLC_BUDGET }
                      else if s.allow_gpu { AP_STAGE_GPU_TIER3 }
                      else { AP_STAGE_CPU_TIER2 };
            return AutoPlanDecision { valid: true, next_stage: nxt };
        },
        .VerdictHitPass => {
            if s.stage != AP_STAGE_VERDICT_CAS { return AutoPlanDecision { valid: false, next_stage: s.stage }; }
            return AutoPlanDecision { valid: true, next_stage: AP_STAGE_DONE_PASS };
        },
        .VerdictHitViol => {
            if s.stage != AP_STAGE_VERDICT_CAS { return AutoPlanDecision { valid: false, next_stage: s.stage }; }
            return AutoPlanDecision { valid: true, next_stage: AP_STAGE_DONE_VIOL };
        },
        .VerdictMiss => {
            if s.stage != AP_STAGE_VERDICT_CAS { return AutoPlanDecision { valid: false, next_stage: s.stage }; }
            return AutoPlanDecision { valid: true, next_stage: AP_STAGE_INV_CAS };
        },
        .InvHitPass => {
            if s.stage != AP_STAGE_INV_CAS { return AutoPlanDecision { valid: false, next_stage: s.stage }; }
            return AutoPlanDecision { valid: true, next_stage: AP_STAGE_DONE_PASS };
        },
        .InvMiss => {
            if s.stage != AP_STAGE_INV_CAS { return AutoPlanDecision { valid: false, next_stage: s.stage }; }
            return AutoPlanDecision { valid: true, next_stage: AP_STAGE_STS_CAS };
        },
        .StsHitPass => {
            if s.stage != AP_STAGE_STS_CAS { return AutoPlanDecision { valid: false, next_stage: s.stage }; }
            return AutoPlanDecision { publish_pass: s.can_cache, valid: true, next_stage: AP_STAGE_DONE_PASS };
        },
        .StsHitViol => {
            if s.stage != AP_STAGE_STS_CAS { return AutoPlanDecision { valid: false, next_stage: s.stage }; }
            return AutoPlanDecision { publish_viol: s.can_cache, valid: true, next_stage: AP_STAGE_DONE_VIOL };
        },
        .StsMiss => {
            if s.stage != AP_STAGE_STS_CAS { return AutoPlanDecision { valid: false, next_stage: s.stage }; }
            let nxt = if s.allow_z3 { AP_STAGE_Z3_PROVE }
                      else if s.force_interp || (!s.force_compile && !s.warm_bin) { AP_STAGE_TLC_BUDGET }
                      else if s.allow_gpu { AP_STAGE_GPU_TIER3 }
                      else { AP_STAGE_CPU_TIER2 };
            return AutoPlanDecision { valid: true, next_stage: nxt };
        },
        .Z3ProvedAll => {
            if s.stage != AP_STAGE_Z3_PROVE { return AutoPlanDecision { valid: false, next_stage: s.stage }; }
            return AutoPlanDecision { publish_pass: s.can_cache, valid: true, next_stage: AP_STAGE_DONE_PASS };
        },
        .Z3PartialOrUnknown => {
            if s.stage != AP_STAGE_Z3_PROVE { return AutoPlanDecision { valid: false, next_stage: s.stage }; }
            let nxt = if s.force_interp || (!s.force_compile && !s.warm_bin) { AP_STAGE_TLC_BUDGET }
                      else if s.allow_gpu { AP_STAGE_GPU_TIER3 }
                      else { AP_STAGE_CPU_TIER2 };
            return AutoPlanDecision { valid: true, next_stage: nxt };
        },
        .TlcPass => {
            if s.stage != AP_STAGE_TLC_BUDGET { return AutoPlanDecision { valid: false, next_stage: s.stage }; }
            return AutoPlanDecision { publish_pass: s.can_cache, valid: true, next_stage: AP_STAGE_DONE_PASS };
        },
        .TlcViol => {
            if s.stage != AP_STAGE_TLC_BUDGET { return AutoPlanDecision { valid: false, next_stage: s.stage }; }
            return AutoPlanDecision { publish_viol: s.can_cache, valid: true, next_stage: AP_STAGE_DONE_VIOL };
        },
        .TlcTimeout => {
            if s.stage != AP_STAGE_TLC_BUDGET || s.force_interp { return AutoPlanDecision { valid: false, next_stage: s.stage }; }
            let nxt = if s.allow_gpu { AP_STAGE_GPU_TIER3 } else { AP_STAGE_CPU_TIER2 };
            return AutoPlanDecision { valid: true, next_stage: nxt };
        },
        .TlcError => {
            if s.stage != AP_STAGE_TLC_BUDGET { return AutoPlanDecision { valid: false, next_stage: s.stage }; }
            return AutoPlanDecision { valid: true, next_stage: AP_STAGE_DONE_ERR };
        },
        .GpuPass => {
            if s.stage != AP_STAGE_GPU_TIER3 { return AutoPlanDecision { valid: false, next_stage: s.stage }; }
            return AutoPlanDecision { publish_pass: s.can_cache, valid: true, next_stage: AP_STAGE_DONE_PASS };
        },
        .GpuViol => {
            if s.stage != AP_STAGE_GPU_TIER3 { return AutoPlanDecision { valid: false, next_stage: s.stage }; }
            return AutoPlanDecision { publish_viol: s.can_cache, replay_gpu_12: true, valid: true, next_stage: AP_STAGE_DONE_VIOL };
        },
        .GpuFallback => {
            if s.stage != AP_STAGE_GPU_TIER3 { return AutoPlanDecision { valid: false, next_stage: s.stage }; }
            return AutoPlanDecision { valid: true, next_stage: AP_STAGE_CPU_TIER2 };
        },
        .CpuPass => {
            if s.stage != AP_STAGE_CPU_TIER2 { return AutoPlanDecision { valid: false, next_stage: s.stage }; }
            return AutoPlanDecision { publish_pass: s.can_cache, valid: true, next_stage: AP_STAGE_DONE_PASS };
        },
        .CpuViol => {
            if s.stage != AP_STAGE_CPU_TIER2 { return AutoPlanDecision { valid: false, next_stage: s.stage }; }
            return AutoPlanDecision { publish_viol: s.can_cache, valid: true, next_stage: AP_STAGE_DONE_VIOL };
        },
        .CpuShapeEscape => {
            if s.stage != AP_STAGE_CPU_TIER2 { return AutoPlanDecision { valid: false, next_stage: s.stage }; }
            return AutoPlanDecision { valid: true, next_stage: AP_STAGE_TLC_FALLBK };
        },
        .CpuError => {
            if s.stage != AP_STAGE_CPU_TIER2 { return AutoPlanDecision { valid: false, next_stage: s.stage }; }
            return AutoPlanDecision { valid: true, next_stage: AP_STAGE_DONE_ERR };
        },
        .FallbackPass => {
            if s.stage != AP_STAGE_TLC_FALLBK { return AutoPlanDecision { valid: false, next_stage: s.stage }; }
            return AutoPlanDecision { publish_pass: s.can_cache, valid: true, next_stage: AP_STAGE_DONE_PASS };
        },
        .FallbackViol => {
            if s.stage != AP_STAGE_TLC_FALLBK { return AutoPlanDecision { valid: false, next_stage: s.stage }; }
            return AutoPlanDecision { publish_viol: s.can_cache, valid: true, next_stage: AP_STAGE_DONE_VIOL };
        },
        .FallbackError => {
            if s.stage != AP_STAGE_TLC_FALLBK { return AutoPlanDecision { valid: false, next_stage: s.stage }; }
            return AutoPlanDecision { valid: true, next_stage: AP_STAGE_DONE_ERR };
        },
    }
}

pure fn evolve(s: const AutoPlanState&, cmd: AutoPlanCmd) -> AutoPlanState {
    let d = decide(s, cmd);
    if !d.valid { return s; }
    var ns = s;
    ns.stage = d.next_stage;
    ns.steps = if s.steps < 16 { s.steps + 1 } else { 16 };
    if d.publish_pass { ns.published_pass = true; }
    if d.publish_viol { ns.published_viol = true; }
    if d.replay_gpu_12 { ns.replayed_gpu12 = true; }
    return ns;
}

pure fn ap_cmd_by_idx(ci: i64) -> AutoPlanCmd {
    return match ci {
        0 => AutoPlanCmd.Start,
        1 => AutoPlanCmd.VerdictHitPass,
        2 => AutoPlanCmd.VerdictHitViol,
        3 => AutoPlanCmd.VerdictMiss,
        4 => AutoPlanCmd.InvHitPass,
        5 => AutoPlanCmd.InvMiss,
        6 => AutoPlanCmd.StsHitPass,
        7 => AutoPlanCmd.StsHitViol,
        8 => AutoPlanCmd.StsMiss,
        9 => AutoPlanCmd.Z3ProvedAll,
        10 => AutoPlanCmd.Z3PartialOrUnknown,
        11 => AutoPlanCmd.TlcPass,
        12 => AutoPlanCmd.TlcViol,
        13 => AutoPlanCmd.TlcTimeout,
        14 => AutoPlanCmd.TlcError,
        15 => AutoPlanCmd.GpuPass,
        16 => AutoPlanCmd.GpuViol,
        17 => AutoPlanCmd.GpuFallback,
        18 => AutoPlanCmd.CpuPass,
        19 => AutoPlanCmd.CpuViol,
        20 => AutoPlanCmd.CpuShapeEscape,
        21 => AutoPlanCmd.CpuError,
        22 => AutoPlanCmd.FallbackPass,
        23 => AutoPlanCmd.FallbackViol,
        _ => AutoPlanCmd.FallbackError,
    };
}

pure fn ap_invariants_ok(s: const AutoPlanState&) -> bool {
    // 1. Strict progress bound (acyclicity / guaranteed termination in <= 9 transitions along longest 9-hop DAG path).
    if s.steps > 9 { return false; }
    // 2. Cache soundness: NEVER publish PASS/VIOL when `can_cache == false`.
    if !s.can_cache && (s.published_pass || s.published_viol) { return false; }
    // 3. Mutually exclusive PASS vs VIOL publish; NEVER publish PASS on VIOL or ERR!
    if s.published_pass && s.published_viol { return false; }
    if s.published_pass && s.stage != AP_STAGE_DONE_PASS { return false; }
    if s.published_viol && s.stage != AP_STAGE_DONE_VIOL { return false; }
    if s.stage == AP_STAGE_DONE_ERR && (s.published_pass || s.published_viol) { return false; }
    // 4. GPU exit-12 safety: `replayed_gpu12` only occurs on DONE_VIOL, never DONE_PASS!
    if s.replayed_gpu12 && s.stage != AP_STAGE_DONE_VIOL { return false; }
    return true;
}

pure fn ap_harness_step(cur: const AutoPlanState&, ci: i64, _accept: bool) -> sm::HarnessStep<AutoPlanState> {
    if ci < 0 {
        return sm::HarnessStep<AutoPlanState> {
            next: cur,
            status: if ap_invariants_ok(cur) { sm::HARNESS_OK } else { sm::HARNESS_VIOLATION },
        };
    }
    let cmd = ap_cmd_by_idx(ci);
    let d = decide(cur, cmd);
    if !d.valid { return sm::HarnessStep<AutoPlanState> { next: cur, status: sm::HARNESS_NOOP }; }
    // Strict stage monotonicity: every valid transition strictly advances stage index (proves DAG acyclicity!).
    if d.next_stage <= cur.stage {
        return sm::HarnessStep<AutoPlanState> { next: cur, status: sm::HARNESS_VIOLATION };
    }
    let nxt = evolve(cur, cmd);
    if !ap_invariants_ok(nxt) {
        return sm::HarnessStep<AutoPlanState> { next: nxt, status: sm::HARNESS_VIOLATION };
    }
    return sm::HarnessStep<AutoPlanState> { next: nxt, status: sm::HARNESS_OK };
}

// Exhaustively verifies ALL 2^6 = 64 flag configurations of `AutoPlanState` via `sm::flow_harness_bfs`!
fn verify_auto_plan_sm() -> sm::HarnessReport {
    var total = sm::HarnessReport { ok: true };
    for mask in 0..64 {
        let init = AutoPlanState {
            can_cache: (mask & 1) != 0,
            allow_gpu: (mask & 2) != 0,
            allow_z3: (mask & 4) != 0,
            force_interp: (mask & 8) != 0,
            force_compile: (mask & 16) != 0,
            warm_bin: (mask & 32) != 0,
        };
        let r = sm::flow_harness_bfs(init, 25, 0, 4096) { cur, ci, acc => ap_harness_step(cur, ci, acc) };
        total.states += r.states;
        total.transitions += r.transitions;
        total.violations += r.violations;
        if !r.ok || r.truncated { total.ok = false; total.truncated = total.truncated || r.truncated; }
    }
    return total;
}

#check #run sm::check_machines();
