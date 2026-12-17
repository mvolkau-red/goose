---- MODULE gpu_hybrid ----
EXTENDS Naturals, FiniteSets

\* Formal specification of Gfork's double-ended `#align(128)` `CachePadded<u64>`
\* CPU+GPU work-stealing scheduler (`stdlib/gpu_hybrid.goose`) over `M` columnar morsels.
\* - `head` advances upward (CPU AVX2 workers claiming 1..CpuChunk morsels)
\* - `tail` retreats downward (GPU feeder claiming EWMA batch with anti-straggler shrink)
\* - Non-blocking GPU submission overlaps with CPU AVX2 waves (`CoExecOverlap`)
\* - Exact Z3 `@monoid` merge guarantees every morsel 0..M-1 is processed exactly once.

CONSTANTS
    M,          \* Total morsels (e.g. 6)
    MinGpu,     \* Bypass threshold (e.g. 4)
    CpuChunk    \* Max CPU wave size (e.g. 2)

VARIABLES
    total,          \* Active job size (explores both bypass `MinGpu` and hybrid `M`)
    head,           \* Next unclaimed morsel from front (0..total)
    tail,           \* One past last unclaimed morsel from back (0..total)
    cpu_claimed,    \* Set of morsels claimed by CPU
    gpu_claimed,    \* Set of morsels claimed by GPU
    done,           \* Set of morsels whose partial results are merged
    gpu_inflight,   \* Currently in-flight GPU batch (subset of 0..total-1)
    gpu_batch,      \* Current EWMA GPU batch size (1..M)
    backoff,        \* True if GPU backed off (gpu_mpms < 0.25 * cpu_mpms)
    bypass_taken,   \* True if 50ns bypass gate was taken
    shrunk_once,    \* True if anti-straggler shrink reduced batch size
    overlapped,     \* True if CPU processed a morsel while GPU batch was in flight
    timeout_recov   \* True if GPU TDR/DeviceLost fault recovered cleanly on CPU AVX2

vars == <<total, head, tail, cpu_claimed, gpu_claimed, done, gpu_inflight,
          gpu_batch, backoff, bypass_taken, shrunk_once, overlapped, timeout_recov>>

Range(lo, hi) == {k \in 0..M : k >= lo /\ k < hi}

Init ==
    /\ total \in {MinGpu - 1, M}
    /\ head = 0
    /\ tail = total
    /\ cpu_claimed = {}
    /\ gpu_claimed = {}
    /\ done = {}
    /\ gpu_inflight = {}
    /\ gpu_batch = 3
    /\ backoff = FALSE
    /\ bypass_taken = FALSE
    /\ shrunk_once = FALSE
    /\ overlapped = FALSE
    /\ timeout_recov = FALSE

\* 50 ns bypass gate when remaining work is below MinGpu threshold (before any GPU claim).
BypassToCpu ==
    /\ head = 0 /\ tail = total /\ gpu_inflight = {} /\ ~bypass_taken
    /\ total < MinGpu
    /\ head' = total
    /\ cpu_claimed' = Range(0, total)
    /\ done' = Range(0, total)
    /\ bypass_taken' = TRUE
    /\ UNCHANGED <<total, tail, gpu_claimed, gpu_inflight, gpu_batch, backoff, shrunk_once, overlapped, timeout_recov>>

\* CPU AVX2 workers claim 1..CpuChunk morsels from `head` (even while GPU is in flight!).
CpuClaimAndRun ==
    /\ head < tail
    /\ total >= MinGpu
    /\ \E k \in 1..CpuChunk :
        /\ head + k <= tail
        /\ LET batch == Range(head, head + k) IN
            /\ head' = head + k
            /\ cpu_claimed' = cpu_claimed \cup batch
            /\ done' = done \cup batch
            /\ overlapped' = (overlapped \/ (gpu_inflight # {}))
    /\ UNCHANGED <<total, tail, gpu_claimed, gpu_inflight, gpu_batch, backoff, bypass_taken, shrunk_once, timeout_recov>>

\* GPU feeder claims EWMA batch from `tail` with anti-straggler shrink `<= max(1, rem \div 2)`.
GpuClaimAndSubmit ==
    /\ head < tail
    /\ total >= MinGpu
    /\ gpu_inflight = {}
    /\ ~backoff
    /\ LET rem == tail - head
           half == IF rem \div 2 >= 1 THEN rem \div 2 ELSE 1
           capped == IF gpu_batch <= half THEN gpu_batch ELSE half
           b == IF capped <= rem THEN capped ELSE rem
           lo == tail - b
           batch == Range(lo, tail)
       IN /\ b >= 1
          /\ tail' = lo
          /\ gpu_claimed' = gpu_claimed \cup batch
          /\ gpu_inflight' = batch
          /\ shrunk_once' = (shrunk_once \/ (capped < gpu_batch))
    /\ UNCHANGED <<total, head, cpu_claimed, done, gpu_batch, backoff, bypass_taken, overlapped, timeout_recov>>

\* Non-blocking GPU batch completes (`try_await_compute` Ok) and updates EWMA batch / backoff state.
GpuHarvest ==
    /\ gpu_inflight # {}
    /\ done' = done \cup gpu_inflight
    /\ gpu_inflight' = {}
    /\ \E next_b \in {1, 2, 3}, next_bo \in {FALSE, TRUE} :
        /\ gpu_batch' = next_b
        /\ backoff' = next_bo
    /\ UNCHANGED <<total, head, tail, cpu_claimed, gpu_claimed, bypass_taken, shrunk_once, overlapped, timeout_recov>>

\* Bounded-timeout GPU TDR / DeviceLost recovery: latches backoff = TRUE and re-executes
\* the failed GPU batch on CPU AVX2 so 100% of morsels complete without deadlock!
GpuTimeout ==
    /\ gpu_inflight # {}
    /\ cpu_claimed' = cpu_claimed \cup gpu_inflight
    /\ gpu_claimed' = gpu_claimed \ gpu_inflight
    /\ done' = done \cup gpu_inflight
    /\ gpu_inflight' = {}
    /\ backoff' = TRUE
    /\ timeout_recov' = TRUE
    /\ UNCHANGED <<total, head, tail, gpu_batch, bypass_taken, shrunk_once, overlapped>>

\* Terminal stuttering once all morsels are claimed and harvested.
DoneStutter ==
    /\ head = tail
    /\ gpu_inflight = {}
    /\ UNCHANGED vars

Next ==
    \/ BypassToCpu
    \/ CpuClaimAndRun
    \/ GpuClaimAndSubmit
    \/ GpuHarvest
    \/ GpuTimeout
    \/ DoneStutter

Spec ==
    /\ Init
    /\ [][Next]_vars
    /\ WF_vars(BypassToCpu)
    /\ WF_vars(CpuClaimAndRun)
    /\ WF_vars(GpuHarvest \/ GpuTimeout)

\* ---- Safety Invariants ----
TypeOK ==
    /\ total \in {MinGpu - 1, M}
    /\ head \in 0..total
    /\ tail \in 0..total
    /\ cpu_claimed \subseteq Range(0, total)
    /\ gpu_claimed \subseteq Range(0, total)
    /\ done \subseteq Range(0, total)
    /\ gpu_inflight \subseteq gpu_claimed
    /\ gpu_batch \in 1..M
    /\ backoff \in BOOLEAN
    /\ bypass_taken \in BOOLEAN
    /\ shrunk_once \in BOOLEAN
    /\ overlapped \in BOOLEAN
    /\ timeout_recov \in BOOLEAN

BoundsOrdered == head <= tail

DisjointClaim == (cpu_claimed \cap gpu_claimed) = {}

DoneMatchesFinished == done = (cpu_claimed \cup (gpu_claimed \ gpu_inflight))

ExactTermination ==
    (head = tail /\ gpu_inflight = {}) => (done = Range(0, total))

\* ---- Anti-Vacuity Reachability Witnesses ----
\* @sometimes
BypassTaken == bypass_taken
\* @sometimes
CoExecOverlap == overlapped
\* @sometimes
AntiStragglerShrink == shrunk_once
\* @sometimes
GpuBackoff == backoff
\* @sometimes
TimeoutRecovered == timeout_recov
\* @sometimes
AllCompleted == head = tail /\ gpu_inflight = {} /\ done = Range(0, total)

\* ---- Temporal Liveness Property ----
EventuallyAllCompleted == <>AllCompleted

====
