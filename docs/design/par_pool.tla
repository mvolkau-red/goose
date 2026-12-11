------------------------------ MODULE par_pool ------------------------------
(* Spin-then-futex/condvar `par for` thread pool (src/runtime/runtime_threads.h).
   Models the exact 2-step Dekker futex-elision protocol:
     - Worker parking: (1) seq_cst increment `waiters` ("arming"),
       (2) seq_cst re-check `gen == seen` -> park or un-arm.
     - Main dispatch: (1) seq_cst increment `gen` ("waking"),
       (2) seq_cst check `waiters > 0` -> futex wake parked workers.
     - Main barrier wait: (1) seq_cst store `caller_wait = TRUE` ("checking"),
       (2) seq_cst re-check `active == 0` -> done or park ("parked").
     - Worker completion: seq_cst decrement `active`; if 0 and `caller_wait`, wake main.
     - Lock-free atomic chunk fetch (`next`) and first-abort-wins (`aborted`). *)
EXTENDS Naturals, FiniteSets

CONSTANTS W, Chunks, MaxLoops, AbortChunk

Workers == 1..W

VARIABLES gen,         \* monotonic loop generation
          busy,        \* whether a parallel loop owns the pool
          next,        \* atomic next chunk index (0..Chunks)
          active,      \* count of pool workers not yet finished with current gen
          waiters,     \* count of workers armed/parked on `gen` futex
          caller_wait, \* TRUE when main is armed/parked on `active` futex
          seen,        \* seen[w]: last gen observed by worker w
          wstate,      \* wstate[w] \in {"spin", "arming", "parked", "work"}
          mstate,      \* mstate \in {"idle", "waking", "work", "wait", "checking", "parked"}
          aborted,     \* 0 if no abort, else first aborting chunk (1..Chunks)
          claimed,     \* number of chunks claimed in current loop
          loops_done   \* completed loops

vars == <<gen, busy, next, active, waiters, caller_wait, seen, wstate, mstate, aborted, claimed, loops_done>>

Init ==
    /\ gen = 0
    /\ busy = FALSE
    /\ next = 0
    /\ active = 0
    /\ waiters = W
    /\ caller_wait = FALSE
    /\ seen = [w \in Workers |-> 0]
    /\ wstate = [w \in Workers |-> "parked"]
    /\ mstate = "idle"
    /\ aborted = 0
    /\ claimed = 0
    /\ loops_done = 0

\* Step 1 of Main dispatch: publish job & seq_cst bump `gen`.
MainPublish ==
    /\ mstate = "idle" /\ ~busy /\ loops_done < MaxLoops
    /\ busy' = TRUE
    /\ next' = 0
    /\ active' = W
    /\ aborted' = 0
    /\ claimed' = 0
    /\ gen' = gen + 1
    /\ mstate' = "waking"
    /\ UNCHANGED <<waiters, caller_wait, seen, wstate, loops_done>>

\* Step 2 of Main dispatch: seq_cst load `waiters`; if > 0, futex-wake parked workers.
MainWake ==
    /\ mstate = "waking"
    /\ IF waiters > 0
       THEN /\ wstate' = [w \in Workers |-> IF wstate[w] = "parked" THEN "spin" ELSE wstate[w]]
            /\ waiters' = waiters - Cardinality({w \in Workers : wstate[w] = "parked"})
       ELSE UNCHANGED <<wstate, waiters>>
    /\ mstate' = "work"
    /\ UNCHANGED <<gen, busy, next, active, caller_wait, seen, aborted, claimed, loops_done>>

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
            /\ UNCHANGED <<gen, busy, active, waiters, caller_wait, seen, wstate, mstate, loops_done>>
       ELSE /\ mstate' = "wait"
            /\ UNCHANGED <<gen, busy, next, active, waiters, caller_wait, seen, wstate, aborted, claimed, loops_done>>

\* Main finishes immediately during spin if active == 0.
MainSpinDone ==
    /\ mstate = "wait" /\ active = 0
    /\ busy' = FALSE
    /\ mstate' = "idle"
    /\ loops_done' = loops_done + 1
    /\ UNCHANGED <<gen, next, active, waiters, caller_wait, seen, wstate, aborted, claimed>>

\* Step 1 of Main barrier park: seq_cst store `caller_wait = TRUE`.
MainArmWait ==
    /\ mstate = "wait" /\ active > 0
    /\ caller_wait' = TRUE
    /\ mstate' = "checking"
    /\ UNCHANGED <<gen, busy, next, active, waiters, seen, wstate, aborted, claimed, loops_done>>

\* Step 2 of Main barrier park: seq_cst re-check `active`; park only if still > 0.
MainCheckWait ==
    /\ mstate = "checking"
    /\ IF active = 0
       THEN /\ caller_wait' = FALSE
            /\ busy' = FALSE
            /\ mstate' = "idle"
            /\ loops_done' = loops_done + 1
       ELSE /\ mstate' = "parked"
            /\ UNCHANGED <<caller_wait, busy, loops_done>>
    /\ UNCHANGED <<gen, next, active, waiters, seen, wstate, aborted, claimed>>

\* Worker observes new gen during spin.
WorkerWake(w) ==
    /\ wstate[w] = "spin"
    /\ seen[w] < gen
    /\ seen' = [seen EXCEPT ![w] = gen]
    /\ wstate' = [wstate EXCEPT ![w] = "work"]
    /\ UNCHANGED <<gen, busy, next, active, waiters, caller_wait, mstate, aborted, claimed, loops_done>>

\* Step 1 of Worker park: seq_cst increment `waiters`.
WorkerArmPark(w) ==
    /\ wstate[w] = "spin"
    /\ seen[w] = gen
    /\ waiters' = waiters + 1
    /\ wstate' = [wstate EXCEPT ![w] = "arming"]
    /\ UNCHANGED <<gen, busy, next, active, caller_wait, seen, mstate, aborted, claimed, loops_done>>

\* Step 2 of Worker park: seq_cst re-check `gen == seen`; park if equal, else un-arm and spin.
WorkerCheckPark(w) ==
    /\ wstate[w] = "arming"
    /\ IF seen[w] = gen
       THEN /\ wstate' = [wstate EXCEPT ![w] = "parked"]
            /\ UNCHANGED waiters
       ELSE /\ wstate' = [wstate EXCEPT ![w] = "spin"]
            /\ waiters' = waiters - 1
    /\ UNCHANGED <<gen, busy, next, active, caller_wait, seen, mstate, aborted, claimed, loops_done>>

\* Worker claims a chunk atomically or finishes its loop work and decrements `active` (seq_cst).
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
            /\ UNCHANGED <<gen, busy, active, waiters, caller_wait, seen, wstate, mstate, loops_done>>
       ELSE /\ active' = active - 1
            /\ wstate' = [wstate EXCEPT ![w] = "spin"]
            /\ IF active = 1 /\ caller_wait /\ mstate = "parked"
               THEN /\ mstate' = "wait"
                    /\ caller_wait' = FALSE
               ELSE UNCHANGED <<mstate, caller_wait>>
            /\ UNCHANGED <<gen, busy, next, waiters, seen, aborted, claimed, loops_done>>

Done ==
    /\ loops_done = MaxLoops /\ mstate = "idle"
    /\ UNCHANGED vars

Next ==
    \/ MainPublish
    \/ MainWake
    \/ MainClaim
    \/ MainSpinDone
    \/ MainArmWait
    \/ MainCheckWait
    \/ \E w \in Workers : WorkerWake(w) \/ WorkerArmPark(w) \/ WorkerCheckPark(w) \/ WorkerStep(w)
    \/ Done

\* Safety invariants (checked together with TLC deadlock checking!):
BarrierComplete == (mstate = "idle") => (active = 0 /\ ~busy /\ ~caller_wait /\ \A w \in Workers : wstate[w] # "work")
\* After MainWake runs, no worker can stay parked on a stale generation (Dekker guarantee).
NoLostWakeup    == (mstate \in {"work", "wait", "checking", "parked"}) =>
                       \A w \in Workers : (wstate[w] = "parked") => (seen[w] = gen)
\* Main can never be parked on the `active` futex after `active` already reached 0 (Dekker guarantee).
NoCallerLost    == ~(mstate = "parked" /\ active = 0)
FirstAbortWins  == (aborted > 0) => (next = Chunks /\ aborted = AbortChunk)
BoundedClaims   == claimed <= Chunks

Spec == Init /\ [][Next]_vars
=============================================================================
