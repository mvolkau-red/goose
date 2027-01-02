---------------------------- MODULE sector09_p3_pipeline ----------------------------
EXTENDS Integers, FiniteSets

\* SECTOR-09 Black-Box P3 Multi-Slot & 0-Frame Lockstep Pipeline Specification
\* Verified via `goose tla` (47B-2 CP-165 / CP-168a 98/2 Engine!)
\* Models:
\*   1. 0-Frame Lockstep GPU -> P3 epoch alignment (gpu_epoch - p3_epoch <= 1)
\*   2. AtomicSnap<Homog8> seqlock visibility (snap_seq = 2 * p3_epoch, snap_epoch = p3_epoch)
\*   3. Multi-slot AdSlotMachine (SLOTS = {1, 2}, INSTS = {1, 2}) + \* @mutex AntiSpanExclusive!

CONSTANTS SLOTS, INSTS, MAX_EPOCH

VARIABLES
    gpu_epoch,       \* Latest rendered GPU frame epoch
    p3_epoch,        \* Frame epoch processed by P3 stream translator
    snap_seq,        \* Seqlock counter (even = stable; strictly 2 * p3_epoch)
    snap_epoch,      \* Published primary homography epoch (strictly p3_epoch)
    slot_phase,      \* [s \in SLOTS -> {"Idle", "Acquiring", "Locked", "Occluded", "Cooldown"}]
    slot_op,         \* [s \in SLOTS -> 0..1000] (opacity_milli)
    slot_inst,       \* [s \in SLOTS -> {0} \cup INSTS] (0 = unbound)
    bleed_alarm      \* BOOLEAN (CRC / DtACI risk breach guard)

vars == <<gpu_epoch, p3_epoch, snap_seq, snap_epoch, slot_phase, slot_op, slot_inst, bleed_alarm>>

Phases == {"Idle", "Acquiring", "Locked", "Occluded", "Cooldown"}

Init ==
    /\ gpu_epoch   = 0
    /\ p3_epoch    = 0
    /\ snap_seq    = 0
    /\ snap_epoch  = 0
    /\ slot_phase  = [s \in SLOTS |-> "Idle"]
    /\ slot_op     = [s \in SLOTS |-> 0]
    /\ slot_inst   = [s \in SLOTS |-> 0]
    /\ bleed_alarm = FALSE

\* GPU renders next frame epoch only when P3 has consumed the prior epoch (0-frame lockstep!)
GpuRenderFrame ==
    /\ gpu_epoch < MAX_EPOCH
    /\ gpu_epoch = p3_epoch
    /\ gpu_epoch' = gpu_epoch + 1
    /\ UNCHANGED <<p3_epoch, snap_seq, snap_epoch, slot_phase, slot_op, slot_inst, bleed_alarm>>

\* P3 consumes latest GPU frame in lockstep & publishes stable seqlock snapshot
P3ConsumeAndPublish ==
    /\ p3_epoch < gpu_epoch
    /\ p3_epoch'   = gpu_epoch
    /\ snap_seq'   = 2 * gpu_epoch
    /\ snap_epoch' = gpu_epoch
    /\ UNCHANGED <<gpu_epoch, slot_phase, slot_op, slot_inst, bleed_alarm>>

\* Acquire an unbound instance into an Idle slot (anti-spanning: instance not owned by another slot!)
SlotAcquire(s, k) ==
    /\ slot_phase[s] = "Idle"
    /\ \A other \in SLOTS : slot_inst[other] # k
    /\ slot_phase' = [slot_phase EXCEPT ![s] = "Acquiring"]
    /\ slot_inst'  = [slot_inst  EXCEPT ![s] = k]
    /\ slot_op'    = [slot_op    EXCEPT ![s] = IF bleed_alarm THEN 200 ELSE 400]
    /\ UNCHANGED <<gpu_epoch, p3_epoch, snap_seq, snap_epoch, bleed_alarm>>

\* Lock onto tracked billboard / bot-back (respects bleed_alarm <= 250 cap!)
SlotLock(s) ==
    /\ slot_phase[s] \in {"Acquiring", "Occluded"}
    /\ slot_phase' = [slot_phase EXCEPT ![s] = "Locked"]
    /\ slot_op'    = [slot_op    EXCEPT ![s] = IF bleed_alarm THEN 250 ELSE 940]
    /\ UNCHANGED <<gpu_epoch, p3_epoch, snap_seq, snap_epoch, slot_inst, bleed_alarm>>

\* Crater/occluder hit transitions Locked -> Occluded (keeps instance binding, damps opacity)
SlotOcclude(s) ==
    /\ slot_phase[s] = "Locked"
    /\ slot_phase' = [slot_phase EXCEPT ![s] = "Occluded"]
    /\ slot_op'    = [slot_op    EXCEPT ![s] = IF bleed_alarm THEN 150 ELSE 500]
    /\ UNCHANGED <<gpu_epoch, p3_epoch, snap_seq, snap_epoch, slot_inst, bleed_alarm>>

\* Lost target transitions to Cooldown (opacity strictly 0, releases instance binding!)
SlotCooldown(s) ==
    /\ slot_phase[s] \in {"Acquiring", "Locked", "Occluded"}
    /\ slot_phase' = [slot_phase EXCEPT ![s] = "Cooldown"]
    /\ slot_op'    = [slot_op    EXCEPT ![s] = 0]
    /\ slot_inst'  = [slot_inst  EXCEPT ![s] = 0]
    /\ UNCHANGED <<gpu_epoch, p3_epoch, snap_seq, snap_epoch, bleed_alarm>>

\* Cooldown completes -> Idle
SlotResetIdle(s) ==
    /\ slot_phase[s] = "Cooldown"
    /\ slot_phase' = [slot_phase EXCEPT ![s] = "Idle"]
    /\ UNCHANGED <<gpu_epoch, p3_epoch, snap_seq, snap_epoch, slot_op, slot_inst, bleed_alarm>>

\* CRC / DtACI bleed alarm triggers & clamps ALL active slot opacities <= 250!
TriggerBleedAlarm ==
    /\ ~bleed_alarm
    /\ bleed_alarm' = TRUE
    /\ slot_op' = [s \in SLOTS |-> IF slot_op[s] > 250 THEN 250 ELSE slot_op[s]]
    /\ UNCHANGED <<gpu_epoch, p3_epoch, snap_seq, snap_epoch, slot_phase, slot_inst>>

ClearBleedAlarm ==
    /\ bleed_alarm
    /\ bleed_alarm' = FALSE
    /\ UNCHANGED <<gpu_epoch, p3_epoch, snap_seq, snap_epoch, slot_phase, slot_op, slot_inst>>

Next ==
    \/ GpuRenderFrame
    \/ P3ConsumeAndPublish
    \/ \E s \in SLOTS, k \in INSTS : SlotAcquire(s, k)
    \/ \E s \in SLOTS : SlotLock(s) \/ SlotOcclude(s) \/ SlotCooldown(s) \/ SlotResetIdle(s)
    \/ TriggerBleedAlarm
    \/ ClearBleedAlarm

Spec == Init /\ [][Next]_vars

\* ---- Tight Safety Invariants (Verified Against 98/2 TLA+ Mutation Analysis) ----
TypeOK ==
    /\ gpu_epoch \in 0..MAX_EPOCH
    /\ p3_epoch  \in 0..MAX_EPOCH
    /\ snap_seq  \in 0..(2 * MAX_EPOCH)
    /\ snap_epoch \in 0..MAX_EPOCH
    /\ \A s \in SLOTS : slot_phase[s] \in Phases /\ slot_op[s] \in 0..1000 /\ slot_inst[s] \in ({0} \cup INSTS)
    /\ bleed_alarm \in BOOLEAN

LockstepEpochExact ==
    /\ p3_epoch <= gpu_epoch
    /\ gpu_epoch - p3_epoch <= 1

SeqlockSnapExact ==
    /\ snap_seq = 2 * p3_epoch
    /\ snap_epoch = p3_epoch

OpacityAndBindingSafety ==
    \A s \in SLOTS :
        /\ (slot_phase[s] \in {"Idle", "Cooldown"} => slot_op[s] = 0 /\ slot_inst[s] = 0)
        /\ (slot_phase[s] \in {"Acquiring", "Locked", "Occluded"} => slot_op[s] > 0 /\ slot_inst[s] # 0)
        /\ (bleed_alarm => slot_op[s] <= 250)

\* @mutex
AntiSpanExclusive ==
    \A s1, s2 \in SLOTS :
        (s1 # s2 /\ slot_inst[s1] # 0) => slot_inst[s1] # slot_inst[s2]
=============================================================================
