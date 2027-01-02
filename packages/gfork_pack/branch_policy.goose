// Stage 44D: PMU/DSB-Gated Branch-Entropy Policy (`packages/gfork_pack/branch_policy.goose`).
// Applies branchless `select()` / SIMD masking STRICTLY when hardware PMU proves
// `br_miss_per_ki > min_br_miss_ki` (default 2.0) AND hot loop code size stays DSB-safe
// (`<= max_dsb_bytes`, default 4096 B, verified via `goose asm --mca --format=json`).
// Fail-closed: missing PMU telemetry or NaN/Inf inputs keep predictable branches intact!
namespace gfork_pack;

import prof;

const DEFAULT_BR_MISS_KI_MIN:      f64 = 2.0;
const DEFAULT_PRED_BR_MISS_KI_MAX: f64 = 0.5;
const DEFAULT_CMOV_WARN_MIN_OPS:   i64 = 2;
const DEFAULT_DSB_MAX_BYTES:       i64 = 4096;

enum BranchLowering {
    KeepBranch,
    BranchlessCmov,
    BlockedDsbOverflow,
    NoPmuData,
    WarnPredictableCmov,
}

struct BranchEntropyPolicy {
    min_br_miss_ki:          f64 = DEFAULT_BR_MISS_KI_MIN,
    max_dsb_bytes:           i64 = DEFAULT_DSB_MAX_BYTES,
    max_predictable_miss_ki: f64 = DEFAULT_PRED_BR_MISS_KI_MAX,
    min_cmov_warn_ops:       i64 = DEFAULT_CMOV_WARN_MIN_OPS,
}

struct BranchDecision {
    lowering:            BranchLowering = BranchLowering.KeepBranch,
    br_miss_per_ki:      f64            = 0.0,
    est_body_bytes:      i64            = 0,
    hw_pmu_ok:           bool           = false,
    dsb_safe:            bool           = true,
    cmov_ops:            i64            = 0,
    warn_predictable_cmov: bool         = false,
}

pure fn branch_lowering_name(l: BranchLowering) -> const u8[:] {
    match l {
        .KeepBranch          => { return "KEEP_BRANCH"; },
        .BranchlessCmov      => { return "BRANCHLESS_CMOV"; },
        .BlockedDsbOverflow  => { return "BLOCKED_DSB_OVERFLOW"; },
        .NoPmuData           => { return "NO_PMU_DATA"; },
        .WarnPredictableCmov => { return "WARN_PREDICTABLE_CMOV"; },
    }
}

pure fn evaluate_branch_policy(hw_pmu_ok: bool, br_miss_per_ki: f64, est_body_bytes: i64,
                               pol: BranchEntropyPolicy = BranchEntropyPolicy {},
                               cmov_ops: i64 = 0) -> BranchDecision {
    let min_br = if pol.min_br_miss_ki - pol.min_br_miss_ki == 0.0 && pol.min_br_miss_ki >= 0.0 {
        pol.min_br_miss_ki
    } else {
        DEFAULT_BR_MISS_KI_MIN
    };
    let max_pred = if pol.max_predictable_miss_ki - pol.max_predictable_miss_ki == 0.0 && pol.max_predictable_miss_ki >= 0.0 {
        pol.max_predictable_miss_ki
    } else {
        DEFAULT_PRED_BR_MISS_KI_MAX
    };
    let min_cmov = if pol.min_cmov_warn_ops > 0 { pol.min_cmov_warn_ops } else { DEFAULT_CMOV_WARN_MIN_OPS };
    let max_dsb = if pol.max_dsb_bytes > 0 { pol.max_dsb_bytes } else { DEFAULT_DSB_MAX_BYTES };
    let dsb_ok = est_body_bytes > 0 && est_body_bytes <= max_dsb;
    let br_finite = br_miss_per_ki - br_miss_per_ki == 0.0 && br_miss_per_ki >= 0.0;
    if !hw_pmu_ok || !br_finite {
        return BranchDecision {
            lowering:       BranchLowering.NoPmuData,
            br_miss_per_ki: if br_finite { br_miss_per_ki } else { 0.0 },
            est_body_bytes: est_body_bytes,
            hw_pmu_ok:      false,
            dsb_safe:       dsb_ok,
            cmov_ops:       cmov_ops,
            warn_predictable_cmov: false,
        };
    }
    if br_miss_per_ki <= min_br {
        // Symmetric QuestDB W2-CMOV cliff guard (`53C-BENCH-REAVAL-RIVALS`): warn when hot loop emits
        // branchless `cmov`/`csel` on highly predictable branches (costs 2-3x via data-dependency chain!).
        let w2 = cmov_ops >= min_cmov && br_miss_per_ki <= max_pred;
        return BranchDecision {
            lowering:       if w2 { BranchLowering.WarnPredictableCmov } else { BranchLowering.KeepBranch },
            br_miss_per_ki: br_miss_per_ki,
            est_body_bytes: est_body_bytes,
            hw_pmu_ok:      true,
            dsb_safe:       dsb_ok,
            cmov_ops:       cmov_ops,
            warn_predictable_cmov: w2,
        };
    }
    if !dsb_ok {
        return BranchDecision {
            lowering:       BranchLowering.BlockedDsbOverflow,
            br_miss_per_ki: br_miss_per_ki,
            est_body_bytes: est_body_bytes,
            hw_pmu_ok:      true,
            dsb_safe:       false,
            cmov_ops:       cmov_ops,
            warn_predictable_cmov: false,
        };
    }
    return BranchDecision {
        lowering:       BranchLowering.BranchlessCmov,
        br_miss_per_ki: br_miss_per_ki,
        est_body_bytes: est_body_bytes,
        hw_pmu_ok:      true,
        dsb_safe:       true,
        cmov_ops:       cmov_ops,
        warn_predictable_cmov: false,
    };
}

pure fn evaluate_branch_policy_bench(b: prof::Bench, est_body_bytes: i64,
                                     pol: BranchEntropyPolicy = BranchEntropyPolicy {},
                                     cmov_ops: i64 = 0) -> BranchDecision {
    return evaluate_branch_policy(b.hw_pmu_ok, b.br_miss_per_ki, est_body_bytes, pol, cmov_ops);
}
