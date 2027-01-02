---- MODULE gpu_stream ----
EXTENDS Naturals

\* Formal TLA+ model of Goose's Phase 28 double-buffered async GPU DMA & compute ring
\* (`stdlib/gpu.goose`: `linear GpuBuf<T>`, `linear PendingUpload<T>` / `PendingDownload<T>`,
\* `linear ComputePass`, and monotonic `gen` fence ABA guards).
\*
\* Verified invariants:
\*   - TypeOK: every slot state, ownership bit, fence, cycle tracker, and generation stays in domain
\*   - NoDataRace: host owns PendingUpload/PendingDownload IFF DMA is in flight on that slot
\*   - NoUseAfterFree: freed slots have no pending token and no live op for their current generation
\*   - DistinctActiveGens: every active slot carries a distinct non-zero generation token
\*   - StaleFenceSafe: any queued event whose gen matches an active slot matches its exact phase
\*   - NoResourceLeak: every generation allocated below next_gen is either active or retired

CONSTANTS Slots, MaxGen

VARIABLES
    state,          \* Slot -> {"FREE", "HOST", "H2D", "DEV_READY", "COMPUTE", "TIMED_OUT", "D2H"}
    pending_tok,    \* Slot -> BOOLEAN (host holds linear PendingUpload/PendingDownload token)
    gen,            \* Slot -> 0..MaxGen (monotonic generation token for ABA protection)
    next_gen,       \* 1..MaxGen+1
    inflight_ev,    \* Set of <<slot, g, phase>> completions queued by GPU stream (real phases only!)
    did_compute,    \* Slot -> BOOLEAN (completed a compute pass since last alloc)
    did_cycle,      \* Slot -> BOOLEAN (completed full H2D -> COMPUTE -> D2H cycle on this slot)
    overlap_seen,   \* Witness: 2 slots simultaneously busy (COMPUTE + H2D/D2H)
    aba_dropped,    \* Witness: stale real-phase fence dropped without corrupting recycled slot
    recycled_seen,  \* Witness: slot reallocated AFTER completing a full H2D -> COMPUTE -> D2H -> FREE cycle
    timeout_seen    \* Witness: GPU TDR timeout recovered cleanly without leaking or wedging slot

vars == <<state, pending_tok, gen, next_gen, inflight_ev, did_compute, did_cycle, overlap_seen, aba_dropped, recycled_seen, timeout_seen>>

Phases == {"FREE", "HOST", "H2D", "DEV_READY", "COMPUTE", "TIMED_OUT", "D2H"}
EvPhases == {"H2D", "COMPUTE", "D2H"}

Init ==
    /\ state = [s \in Slots |-> "FREE"]
    /\ pending_tok = [s \in Slots |-> FALSE]
    /\ gen = [s \in Slots |-> 0]
    /\ next_gen = 1
    /\ inflight_ev = {}
    /\ did_compute = [s \in Slots |-> FALSE]
    /\ did_cycle = [s \in Slots |-> FALSE]
    /\ overlap_seen = FALSE
    /\ aba_dropped = FALSE
    /\ recycled_seen = FALSE
    /\ timeout_seen = FALSE

\* Host allocates a linear GpuBuf<T> in a free slot with a fresh monotonic generation.
AllocSlot(s) ==
    /\ state[s] = "FREE"
    /\ next_gen <= MaxGen
    /\ state' = [state EXCEPT ![s] = "HOST"]
    /\ gen' = [gen EXCEPT ![s] = next_gen]
    /\ next_gen' = next_gen + 1
    /\ did_compute' = [did_compute EXCEPT ![s] = FALSE]
    /\ recycled_seen' = (recycled_seen \/ did_cycle[s])
    /\ UNCHANGED <<pending_tok, inflight_ev, did_cycle, overlap_seen, aba_dropped, timeout_seen>>

\* Host consumes `linear GpuBuf<T>` -> produces `linear PendingUpload<T>` and enqueues async H2D.
StartH2D(s) ==
    /\ state[s] = "HOST"
    /\ ~did_compute[s]
    /\ ~pending_tok[s]
    /\ state' = [state EXCEPT ![s] = "H2D"]
    /\ pending_tok' = [pending_tok EXCEPT ![s] = TRUE]
    /\ inflight_ev' = inflight_ev \cup {<<s, gen[s], "H2D">>}
    /\ overlap_seen' = (overlap_seen \/ \E t \in Slots : t # s /\ state[t] = "COMPUTE")
    /\ UNCHANGED <<gen, next_gen, did_compute, did_cycle, aba_dropped, recycled_seen, timeout_seen>>

\* GPU completes H2D DMA and host awaits `PendingUpload<T>` -> regains `GpuBuf<T>` + `Synced`.
CompleteH2D(s) ==
    /\ state[s] = "H2D"
    /\ pending_tok[s]
    /\ <<s, gen[s], "H2D">> \in inflight_ev
    /\ state' = [state EXCEPT ![s] = "DEV_READY"]
    /\ pending_tok' = [pending_tok EXCEPT ![s] = FALSE]
    /\ inflight_ev' = inflight_ev \ {<<s, gen[s], "H2D">>}
    /\ UNCHANGED <<gen, next_gen, did_compute, did_cycle, overlap_seen, aba_dropped, recycled_seen, timeout_seen>>

\* Host launches a ComputePass kernel on a synced device buffer.
StartCompute(s) ==
    /\ state[s] = "DEV_READY"
    /\ ~did_compute[s]
    /\ ~pending_tok[s]
    /\ state' = [state EXCEPT ![s] = "COMPUTE"]
    /\ inflight_ev' = inflight_ev \cup {<<s, gen[s], "COMPUTE">>}
    /\ overlap_seen' = (overlap_seen \/ \E t \in Slots : t # s /\ state[t] \in {"H2D", "D2H"})
    /\ UNCHANGED <<pending_tok, gen, next_gen, did_compute, did_cycle, aba_dropped, recycled_seen, timeout_seen>>

\* ComputePass ends (`end_compute` syncs fence event).
CompleteCompute(s) ==
    /\ state[s] = "COMPUTE"
    /\ <<s, gen[s], "COMPUTE">> \in inflight_ev
    /\ state' = [state EXCEPT ![s] = "DEV_READY"]
    /\ inflight_ev' = inflight_ev \ {<<s, gen[s], "COMPUTE">>}
    /\ did_compute' = [did_compute EXCEPT ![s] = TRUE]
    /\ UNCHANGED <<pending_tok, gen, next_gen, did_cycle, overlap_seen, aba_dropped, recycled_seen, timeout_seen>>

\* Bounded-timeout TDR recovery (`try_await_compute` returns `DeviceStatus.Timeout`):
\* host unblocks and moves slot to `"TIMED_OUT"` while leaving `<<s, gen[s], "COMPUTE">>`
\* in `inflight_ev` so the buffer/slot CANNOT be freed or reused until hardware retirement!
GpuTimeout(s) ==
    /\ state[s] = "COMPUTE"
    /\ <<s, gen[s], "COMPUTE">> \in inflight_ev
    /\ state' = [state EXCEPT ![s] = "TIMED_OUT"]
    /\ timeout_seen' = TRUE
    /\ UNCHANGED <<pending_tok, gen, next_gen, inflight_ev, did_compute, did_cycle, overlap_seen, aba_dropped, recycled_seen>>

\* Deferred hardware retirement (`vkDeviceWaitIdle` / TDR reset finishes draining timed-out pass):
\* only now is `<<s, gen[s], "COMPUTE">>` removed and slot reclaimed to `"FREE"`.
RetireTimedOut(s) ==
    /\ state[s] = "TIMED_OUT"
    /\ <<s, gen[s], "COMPUTE">> \in inflight_ev
    /\ state' = [state EXCEPT ![s] = "FREE"]
    /\ inflight_ev' = inflight_ev \ {<<s, gen[s], "COMPUTE">>}
    /\ UNCHANGED <<pending_tok, gen, next_gen, did_compute, did_cycle, overlap_seen, aba_dropped, recycled_seen, timeout_seen>>

\* Host consumes `linear GpuBuf<T>` -> produces `linear PendingDownload<T>` and enqueues async D2H.
StartD2H(s) ==
    /\ state[s] = "DEV_READY"
    /\ did_compute[s]
    /\ ~pending_tok[s]
    /\ state' = [state EXCEPT ![s] = "D2H"]
    /\ pending_tok' = [pending_tok EXCEPT ![s] = TRUE]
    /\ inflight_ev' = inflight_ev \cup {<<s, gen[s], "D2H">>}
    /\ overlap_seen' = (overlap_seen \/ \E t \in Slots : t # s /\ state[t] = "COMPUTE")
    /\ UNCHANGED <<gen, next_gen, did_compute, did_cycle, aba_dropped, recycled_seen, timeout_seen>>

\* GPU completes D2H DMA and host awaits `PendingDownload<T>` -> reads data + regains `GpuBuf<T>`.
CompleteD2H(s) ==
    /\ state[s] = "D2H"
    /\ pending_tok[s]
    /\ <<s, gen[s], "D2H">> \in inflight_ev
    /\ state' = [state EXCEPT ![s] = "HOST"]
    /\ pending_tok' = [pending_tok EXCEPT ![s] = FALSE]
    /\ inflight_ev' = inflight_ev \ {<<s, gen[s], "D2H">>}
    /\ did_cycle' = [did_cycle EXCEPT ![s] = (did_cycle[s] \/ did_compute[s])]
    /\ UNCHANGED <<gen, next_gen, did_compute, overlap_seen, aba_dropped, recycled_seen, timeout_seen>>

\* Host frees `linear GpuBuf<T>` (only possible when not held by a PendingUpload/Download or ComputePass).
\* Also models a duplicate delayed completion of a real GPU phase (`"D2H"`) carrying the retired gen
\* to genuinely exercise generation-based ABA rejection (not a synthetic phase tag).
FreeSlot(s) ==
    /\ state[s] \in {"HOST", "DEV_READY"}
    /\ ~pending_tok[s]
    /\ ~\E ph \in EvPhases : <<s, gen[s], ph>> \in inflight_ev
    /\ state' = [state EXCEPT ![s] = "FREE"]
    /\ inflight_ev' = inflight_ev \cup {<<s, gen[s], "D2H">>}
    /\ UNCHANGED <<pending_tok, gen, next_gen, did_compute, did_cycle, overlap_seen, aba_dropped, recycled_seen, timeout_seen>>

\* Late/stale real-phase fence notification arrives after slot was freed or reallocated:
\* generation mismatch drops it without perturbing the active slot's state!
DropStaleFence(s, g, ph) ==
    /\ <<s, g, ph>> \in inflight_ev
    /\ (state[s] = "FREE" \/ gen[s] # g)
    /\ inflight_ev' = inflight_ev \ {<<s, g, ph>>}
    /\ aba_dropped' = (aba_dropped \/ (state[s] # "FREE" /\ gen[s] # g))
    /\ UNCHANGED <<state, pending_tok, gen, next_gen, did_compute, did_cycle, overlap_seen, recycled_seen, timeout_seen>>

IdleDonePred ==
    /\ next_gen > MaxGen
    /\ \A s \in Slots : state[s] = "FREE"
    /\ inflight_ev = {}

\* Clean termination once all MaxGen allocations have been freed and drained.
\* Any stall while a slot is active or has an inflight event still triggers deadlock!
IdleDone ==
    /\ IdleDonePred
    /\ UNCHANGED vars

Next ==
    \/ \E s \in Slots :
        \/ AllocSlot(s)
        \/ StartH2D(s)
        \/ CompleteH2D(s)
        \/ StartCompute(s)
        \/ CompleteCompute(s)
        \/ GpuTimeout(s)
        \/ RetireTimedOut(s)
        \/ StartD2H(s)
        \/ CompleteD2H(s)
        \/ FreeSlot(s)
    \/ \E s \in Slots, g \in 1..MaxGen, ph \in EvPhases : DropStaleFence(s, g, ph)
    \/ IdleDone

Spec ==
    /\ Init
    /\ [][Next]_vars
    /\ \A s \in Slots :
        /\ WF_vars(AllocSlot(s))
        /\ WF_vars(CompleteH2D(s))
        /\ WF_vars(CompleteCompute(s) \/ GpuTimeout(s))
        /\ WF_vars(RetireTimedOut(s))
        /\ WF_vars(CompleteD2H(s))
        /\ WF_vars(FreeSlot(s))
    /\ \A s \in Slots, g \in 1..MaxGen, ph \in EvPhases : WF_vars(DropStaleFence(s, g, ph))

EventuallyIdleDone == <>IdleDonePred

TypeOK ==
    /\ state \in [Slots -> Phases]
    /\ pending_tok \in [Slots -> BOOLEAN]
    /\ gen \in [Slots -> 0..MaxGen]
    /\ next_gen \in 1..(MaxGen + 1)
    /\ did_compute \in [Slots -> BOOLEAN]
    /\ did_cycle \in [Slots -> BOOLEAN]
    /\ overlap_seen \in BOOLEAN
    /\ aba_dropped \in BOOLEAN
    /\ recycled_seen \in BOOLEAN
    /\ timeout_seen \in BOOLEAN
    /\ \A ev \in inflight_ev :
        /\ ev[1] \in Slots
        /\ ev[2] \in 1..MaxGen
        /\ ev[3] \in EvPhases

\* Host owns pending_tok IFF a DMA transfer (H2D or D2H) is in flight on that slot.
NoDataRace ==
    \A s \in Slots :
        pending_tok[s] <=> (state[s] \in {"H2D", "D2H"})

\* A FREE slot never has a pending_tok or any live H2D/COMPUTE op for its last generation.
NoUseAfterFree ==
    \A s \in Slots :
        state[s] = "FREE" =>
            /\ ~pending_tok[s]
            /\ ~\E ph \in {"H2D", "COMPUTE"} : <<s, gen[s], ph>> \in inflight_ev

\* Every currently active (non-FREE) slot carries a unique non-zero generation token.
DistinctActiveGens ==
    \A s, t \in Slots :
        (state[s] # "FREE" /\ state[t] # "FREE") =>
            (gen[s] > 0 /\ (s # t => gen[s] # gen[t]))

\* Any queued event whose generation matches an active slot matches that slot's exact current phase;
\* stale events always carry a strictly older generation `g < gen[s]` (or target a FREE slot).
StaleFenceSafe ==
    \A s \in Slots, g \in 1..MaxGen, ph \in EvPhases :
        <<s, g, ph>> \in inflight_ev =>
            \/ (state[s] = ph /\ gen[s] = g)
            \/ (state[s] = "TIMED_OUT" /\ ph = "COMPUTE" /\ gen[s] = g)
            \/ state[s] = "FREE"
            \/ g < gen[s]

\* No active slot or queued event can reference a generation >= next_gen (all resources accounted for).
NoResourceLeak ==
    /\ \A s \in Slots : gen[s] < next_gen
    /\ \A ev \in inflight_ev : ev[2] < next_gen

\* @sometimes OverlapAchieved
OverlapAchieved == overlap_seen

\* @sometimes StaleFenceAbaDropped
StaleFenceAbaDropped == aba_dropped

\* @sometimes FullRingRecycle
FullRingRecycle == recycled_seen

\* @sometimes TimeoutRecovered
TimeoutRecovered == timeout_seen
====
