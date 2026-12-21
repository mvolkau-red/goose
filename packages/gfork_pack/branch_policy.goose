// Stage 44D: PMU/DSB-Gated Branch-Entropy Policy (`packages/gfork_pack/branch_policy.goose`).
// Applies branchless `select()` / SIMD masking STRICTLY when hardware PMU proves
// `br_miss_per_ki > min_br_miss_ki` (default 2.0) AND hot loop code size stays DSB-safe
// (`<= max_dsb_bytes`, default 4096 B, verified via `goose asm --mca --format=json`).
// Fail-closed: missing PMU telemetry or NaN/Inf inputs keep predictable branches intact!
namespace gfork_pack;

import prof;

const DEFAULT_BR_MISS_KI_MIN: f64 = 2.0;
const DEFAULT_DSB_MAX_BYTES:  i64 = 4096;

enum BranchLowering {
    KeepBranch,
    BranchlessCmov,
    BlockedDsbOverflow,
    NoPmuData,
}

struct BranchEntropyPolicy {
    min_br_miss_ki: f64 = DEFAULT_BR_MISS_KI_MIN,
    max_dsb_bytes:  i64 = DEFAULT_DSB_MAX_BYTES,
}

struct BranchDecision {
    lowering:       BranchLowering = BranchLowering.KeepBranch,
    br_miss_per_ki: f64            = 0.0,
    est_body_bytes: i64            = 0,
    hw_pmu_ok:      bool           = false,
    dsb_safe:       bool           = true,
}

pure fn branch_lowering_name(l: BranchLowering) -> const u8[:] {
    match l {
        .KeepBranch         => { return "KEEP_BRANCH"; },
        .BranchlessCmov     => { return "BRANCHLESS_CMOV"; },
        .BlockedDsbOverflow => { return "BLOCKED_DSB_OVERFLOW"; },
        .NoPmuData          => { return "NO_PMU_DATA"; },
    }
}

pure fn evaluate_branch_policy(hw_pmu_ok: bool, br_miss_per_ki: f64, est_body_bytes: i64,
                               pol: BranchEntropyPolicy = BranchEntropyPolicy {}) -> BranchDecision {
    let min_br = if pol.min_br_miss_ki - pol.min_br_miss_ki == 0.0 && pol.min_br_miss_ki >= 0.0 {
        pol.min_br_miss_ki
    } else {
        DEFAULT_BR_MISS_KI_MIN
    };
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
        };
    }
    if br_miss_per_ki <= min_br {
        return BranchDecision {
            lowering:       BranchLowering.KeepBranch,
            br_miss_per_ki: br_miss_per_ki,
            est_body_bytes: est_body_bytes,
            hw_pmu_ok:      true,
            dsb_safe:       dsb_ok,
        };
    }
    if !dsb_ok {
        return BranchDecision {
            lowering:       BranchLowering.BlockedDsbOverflow,
            br_miss_per_ki: br_miss_per_ki,
            est_body_bytes: est_body_bytes,
            hw_pmu_ok:      true,
            dsb_safe:       false,
        };
    }
    return BranchDecision {
        lowering:       BranchLowering.BranchlessCmov,
        br_miss_per_ki: br_miss_per_ki,
        est_body_bytes: est_body_bytes,
        hw_pmu_ok:      true,
        dsb_safe:       true,
    };
}

pure fn evaluate_branch_policy_bench(b: prof::Bench, est_body_bytes: i64,
                                     pol: BranchEntropyPolicy = BranchEntropyPolicy {}) -> BranchDecision {
    return evaluate_branch_policy(b.hw_pmu_ok, b.br_miss_per_ki, est_body_bytes, pol);
}
