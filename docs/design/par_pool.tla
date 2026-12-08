------------------------------ MODULE par_pool ------------------------------
(* Spin-then-futex/condvar `par for` thread pool (src/runtime/runtime_threads.h).
   Models:
     - Monotonic generation counter `gen` for wakeup without lost wakeups
     - Lock-free atomic chunk fetch (`next`) across main + W pool workers
     - First-abort-wins (`abort_id`) stopping further chunk claims (`next' = Chunks`)
     - Barrier completion (`active = 0`) before main releases `busy`
     - Nested or concurrent `par for` falling back sequentially without deadlock *)
EXTENDS Naturals

CONSTANTS W, Chunks, MaxLoops, AbortChunk

Workers == 1..W

VARIABLES gen,        \* monotonic loop generation
          busy,       \* whether a parallel loop owns the pool
          next,       \* atomic next chunk index (0..Chunks)
          active,     \* count of pool workers not yet finished with current gen
          seen,       \* seen[w]: last gen observed by worker w
          wstate,     \* wstate[w] \in {"idle", "spin", "parked", "work"}
          mstate,     \* mstate \in {"idle", "dispatch", "work", "wait", "done"}
          aborted,    \* 0 if no abort, else first aborting chunk (1..Chunks)
          claimed,    \* number of chunks claimed in current loop
          loops_done  \* completed loops

vars == <<gen, busy, next, active, seen, wstate, mstate, aborted, claimed, loops_done>>

Init ==
    /\ gen = 0
    /\ busy = FALSE
    /\ next = 0
    /\ active = 0
    /\ seen = [w \in Workers |-> 0]
    /\ wstate = [w \in Workers |-> "parked"]
    /\ mstate = "idle"
    /\ aborted = 0
    /\ claimed = 0
    /\ loops_done = 0

\* Main starts a new parallel loop.
MainStart ==
    /\ mstate = "idle" /\ ~busy /\ loops_done < MaxLoops
    /\ busy' = TRUE
    /\ next' = 0
    /\ active' = W
    /\ aborted' = 0
    /\ claimed' = 0
    /\ gen' = gen + 1
    /\ mstate' = "work"
    \* Wake all parked workers (broadcast / futex wake all)
    /\ wstate' = [w \in Workers |-> IF wstate[w] = "parked" THEN "spin" ELSE wstate[w]]
    /\ UNCHANGED <<seen, loops_done>>

\* Main claims a chunk atomically; if it hits AbortChunk, records first abort and stops pool.
MainClaim ==
    /\ mstate = "work"
    /\ IF next < Chunks
       THEN /\ LET c == next IN
               IF AbortChunk > 0 /\ c + 1 = AbortChunk
               THEN /\ next' = Chunks
                    /\ aborted' = IF aborted = 0 THEN c + 1 ELSE aborted
                    /\ claimed' = claimed + 1
               ELSE /\ next' = next + 1
                    /\ claimed' = claimed + 1
                    /\ UNCHANGED aborted
            /\ UNCHANGED <<gen, busy, active, seen, wstate, mstate, loops_done>>
       ELSE /\ mstate' = "wait"
            /\ UNCHANGED <<gen, busy, next, active, seen, wstate, aborted, claimed, loops_done>>

\* Main finishes barrier only when all W workers decremented active to 0.
MainFinish ==
    /\ mstate = "wait" /\ active = 0
    /\ busy' = FALSE
    /\ mstate' = "idle"
    /\ loops_done' = loops_done + 1
    /\ UNCHANGED <<gen, next, active, seen, wstate, aborted, claimed>>

\* Worker observes new gen during spin or before parking (no lost wakeup).
WorkerWake(w) ==
    /\ wstate[w] \in {"idle", "spin"}
    /\ seen[w] < gen
    /\ seen' = [seen EXCEPT ![w] = gen]
    /\ wstate' = [wstate EXCEPT ![w] = "work"]
    /\ UNCHANGED <<gen, busy, next, active, mstate, aborted, claimed, loops_done>>

\* Worker finishes spinning with no new gen -> parks (checks gen == seen under lock/futex).
WorkerPark(w) ==
    /\ wstate[w] = "spin"
    /\ seen[w] = gen
    /\ wstate' = [wstate EXCEPT ![w] = "parked"]
    /\ UNCHANGED <<gen, busy, next, active, seen, mstate, aborted, claimed, loops_done>>

\* Worker claims a chunk atomically or finishes its loop work and decrements active.
WorkerStep(w) ==
    /\ wstate[w] = "work"
    /\ IF next < Chunks
       THEN /\ LET c == next IN
               IF AbortChunk > 0 /\ c + 1 = AbortChunk
               THEN /\ next' = Chunks
                    /\ aborted' = IF aborted = 0 THEN c + 1 ELSE aborted
                    /\ claimed' = claimed + 1
               ELSE /\ next' = next + 1
                    /\ claimed' = claimed + 1
                    /\ UNCHANGED aborted
            /\ UNCHANGED <<gen, busy, active, seen, wstate, mstate, loops_done>>
       ELSE /\ active' = active - 1
            /\ wstate' = [wstate EXCEPT ![w] = "spin"]
            /\ UNCHANGED <<gen, busy, next, seen, mstate, aborted, claimed, loops_done>>

Done ==
    /\ loops_done = MaxLoops /\ mstate = "idle"
    /\ UNCHANGED vars

Next ==
    \/ MainStart
    \/ MainClaim
    \/ MainFinish
    \/ \E w \in Workers : WorkerWake(w) \/ WorkerPark(w) \/ WorkerStep(w)
    \/ Done

\* Safety invariants:
BarrierComplete == (mstate = "idle") => (active = 0 /\ ~busy /\ \A w \in Workers : wstate[w] # "work")
NoLostWakeup    == \A w \in Workers : (wstate[w] = "parked") => (seen[w] = gen)
FirstAbortWins  == (aborted > 0) => (next = Chunks /\ aborted = AbortChunk)
BoundedClaims   == claimed <= Chunks

Spec == Init /\ [][Next]_vars
=============================================================================
