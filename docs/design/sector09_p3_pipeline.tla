---- MODULE sector09_p3_pipeline ----
\* Stage 50C (Macro-4 / PR #2 SECTOR-09): LAG=1 Async GPU Readback + AtomicSnap<Homog8> Seqlock
\* + AdSlotMachine (@mutex AntiSpanExclusive) + DtACI bleed_alarm SLA Guard.
EXTENDS Integers

CONSTANTS MAX_FRAME

VARIABLES frame, readback_frame, snap_seq, active_slot, bleed_alarm, slot_active_cnt

vars == <<frame, readback_frame, snap_seq, active_slot, bleed_alarm, slot_active_cnt>>

TypeOK ==
    /\ frame \in 0..MAX_FRAME
    /\ readback_frame \in 0..MAX_FRAME
    /\ snap_seq \in 0..6
    /\ active_slot \in 0..2
    /\ bleed_alarm \in BOOLEAN
    /\ slot_active_cnt \in 0..1

Init ==
    /\ frame = 0
    /\ readback_frame = 0
    /\ snap_seq = 0
    /\ active_slot = 0
    /\ bleed_alarm = FALSE
    /\ slot_active_cnt = 0

SubmitGpuFrame ==
    /\ frame < MAX_FRAME
    /\ frame - readback_frame < 1
    /\ frame' = frame + 1
    /\ UNCHANGED <<readback_frame, snap_seq, active_slot, bleed_alarm, slot_active_cnt>>

CompleteAsyncReadback ==
    /\ readback_frame < frame
    /\ readback_frame' = readback_frame + 1
    /\ snap_seq' = IF snap_seq < 6 THEN snap_seq + 2 ELSE snap_seq
    /\ UNCHANGED <<frame, active_slot, bleed_alarm, slot_active_cnt>>

ActivateAdSlot ==
    /\ ~bleed_alarm
    /\ slot_active_cnt = 0
    /\ active_slot' = IF active_slot = 1 THEN 2 ELSE 1
    /\ slot_active_cnt' = 1
    /\ UNCHANGED <<frame, readback_frame, snap_seq, bleed_alarm>>

ReleaseAdSlot ==
    /\ slot_active_cnt = 1
    /\ active_slot' = 0
    /\ slot_active_cnt' = 0
    /\ UNCHANGED <<frame, readback_frame, snap_seq, bleed_alarm>>

TriggerBleedAlarm ==
    /\ ~bleed_alarm
    /\ bleed_alarm' = TRUE
    /\ active_slot' = 0
    /\ slot_active_cnt' = 0
    /\ UNCHANGED <<frame, readback_frame, snap_seq>>

ClearBleedAlarm ==
    /\ bleed_alarm
    /\ bleed_alarm' = FALSE
    /\ UNCHANGED <<frame, readback_frame, snap_seq, active_slot, slot_active_cnt>>

Next ==
    \/ SubmitGpuFrame
    \/ CompleteAsyncReadback
    \/ ActivateAdSlot
    \/ ReleaseAdSlot
    \/ TriggerBleedAlarm
    \/ ClearBleedAlarm

Spec == Init /\ [][Next]_vars

\* Lag-1 bound, even seqlock stability, @mutex AntiSpanExclusive, & DtACI bleed safety!
LagAtMostOne      == frame >= readback_frame /\ frame - readback_frame <= 1
SeqlockEvenStable == (snap_seq % 2) = 0
AntiSpanExclusive == slot_active_cnt <= 1 /\ (bleed_alarm => slot_active_cnt = 0)
====
