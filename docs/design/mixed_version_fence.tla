---- MODULE mixed_version_fence ----
\* Stage 50C (Macro-1 / 46B): Rolling Upgrade, Emergency Rollback & 100%-Quorum Version Fence.
\* Proves: (1) No irreversible V2 op executes while any V1 replica remains;
\*         (2) Fence commits strictly at 100% V2 quorum and blocks post-fence rollback;
\*         (3) Leader version remains consistent with 0% and 100% V2 cluster boundaries.
EXTENDS Integers

CONSTANTS N

VARIABLES n_v2, leader_v2, fenced, v2_op_emitted

vars == <<n_v2, leader_v2, fenced, v2_op_emitted>>

TypeOK ==
    /\ n_v2 \in 0..N
    /\ leader_v2 \in BOOLEAN
    /\ fenced \in BOOLEAN
    /\ v2_op_emitted \in BOOLEAN

Init ==
    /\ n_v2 = 0
    /\ leader_v2 = FALSE
    /\ fenced = FALSE
    /\ v2_op_emitted = FALSE

UpgradeNode ==
    /\ n_v2 < N
    /\ n_v2' = n_v2 + 1
    /\ leader_v2' = IF n_v2 + 1 = N THEN TRUE ELSE leader_v2
    /\ UNCHANGED <<fenced, v2_op_emitted>>

LeaderFailover ==
    /\ n_v2 > 0 /\ n_v2 < N
    /\ leader_v2' = ~leader_v2
    /\ UNCHANGED <<n_v2, fenced, v2_op_emitted>>

EmergencyRollback ==
    /\ n_v2 > 0
    /\ ~fenced
    /\ n_v2' = n_v2 - 1
    /\ leader_v2' = IF n_v2 - 1 = 0 THEN FALSE ELSE leader_v2
    /\ UNCHANGED <<fenced, v2_op_emitted>>

CommitVersionFence ==
    /\ n_v2 = N
    /\ leader_v2 = TRUE
    /\ ~fenced
    /\ fenced' = TRUE
    /\ UNCHANGED <<n_v2, leader_v2, v2_op_emitted>>

EmitIrreversibleV2 ==
    /\ fenced = TRUE
    /\ leader_v2 = TRUE
    /\ ~v2_op_emitted
    /\ v2_op_emitted' = TRUE
    /\ UNCHANGED <<n_v2, leader_v2, fenced>>

Done ==
    /\ v2_op_emitted
    /\ UNCHANGED vars

Next ==
    \/ UpgradeNode
    \/ LeaderFailover
    \/ EmergencyRollback
    \/ CommitVersionFence
    \/ EmitIrreversibleV2
    \/ Done

Spec == Init /\ [][Next]_vars

\* Safety invariants
NoV1SeesIrreversibleV2 == v2_op_emitted => (n_v2 = N /\ fenced)
NoPostFenceRollback    == fenced => (n_v2 = N)
LeaderConsistent       == (n_v2 = 0 => ~leader_v2) /\ (n_v2 = N => leader_v2)
====
