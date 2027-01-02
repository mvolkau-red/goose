---- MODULE par_gpu_uniformity ----
\* Stage 50C (Compiler Meta-Refinement / 50A-1 + 50B): `#gpu::kernel` `ParCheck` Warp-Uniformity,
\* 16-Pass Taint Fixpoint Cap (`gpu_emit.h`), & Unique `p_<slice>__len` Parameter Emission.
EXTENDS Integers

VARIABLES taint_pass, converged, divergent_branch, ballot_uniform, len_param_unique, emitted

vars == <<taint_pass, converged, divergent_branch, ballot_uniform, len_param_unique, emitted>>

TypeOK ==
    /\ taint_pass \in 0..16
    /\ converged \in BOOLEAN
    /\ divergent_branch \in BOOLEAN
    /\ ballot_uniform \in BOOLEAN
    /\ len_param_unique \in BOOLEAN
    /\ emitted \in BOOLEAN

Init ==
    /\ taint_pass = 0
    /\ converged = FALSE
    /\ divergent_branch = FALSE
    /\ ballot_uniform = FALSE
    /\ len_param_unique = FALSE
    /\ emitted = FALSE

StepTaintFixpoint ==
    /\ ~converged /\ taint_pass < 16
    /\ taint_pass' = taint_pass + 1
    /\ UNCHANGED <<converged, divergent_branch, ballot_uniform, len_param_unique, emitted>>

MarkConverged ==
    /\ ~converged /\ taint_pass > 0
    /\ converged' = TRUE
    /\ UNCHANGED <<taint_pass, divergent_branch, ballot_uniform, len_param_unique, emitted>>

VerifyWarpBallot ==
    /\ ~emitted /\ ~divergent_branch /\ ~ballot_uniform
    /\ ballot_uniform' = TRUE
    /\ UNCHANGED <<taint_pass, converged, divergent_branch, len_param_unique, emitted>>

VerifyLenUnique ==
    /\ ~emitted /\ ~len_param_unique
    /\ len_param_unique' = TRUE
    /\ UNCHANGED <<taint_pass, converged, divergent_branch, ballot_uniform, emitted>>

EnterDivergentControl ==
    /\ ~emitted /\ ~divergent_branch
    /\ divergent_branch' = TRUE
    /\ ballot_uniform' = FALSE
    /\ UNCHANGED <<taint_pass, converged, len_param_unique, emitted>>

ExitDivergentControl ==
    /\ ~emitted /\ divergent_branch
    /\ divergent_branch' = FALSE
    /\ UNCHANGED <<taint_pass, converged, ballot_uniform, len_param_unique, emitted>>

EmitPtxKernel ==
    /\ converged /\ ~divergent_branch /\ ballot_uniform /\ len_param_unique /\ ~emitted
    /\ emitted' = TRUE
    /\ UNCHANGED <<taint_pass, converged, divergent_branch, ballot_uniform, len_param_unique>>

Done ==
    /\ emitted
    /\ UNCHANGED vars

Next ==
    \/ StepTaintFixpoint
    \/ MarkConverged
    \/ VerifyWarpBallot
    \/ VerifyLenUnique
    \/ EnterDivergentControl
    \/ ExitDivergentControl
    \/ EmitPtxKernel
    \/ Done

Spec == Init /\ [][Next]_vars

EmittedKernelSafe == emitted => (converged /\ ~divergent_branch /\ ballot_uniform /\ len_param_unique)
TaintBounded16    == taint_pass <= 16
====
