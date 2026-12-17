--------------------------- MODULE sqlite_wal_actor ---------------------------
(* WAL multi-reader pool + dedicated group-commit writer `thread_fn` actor over
   `mput` for Goose's `packages/sqlite` Fourneau Conduit engine.
   Verifies snapshot isolation for concurrent readers and batch-commit atomicity
   & durability for the writer actor. *)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS MaxWrites, MaxBatch

Readers == {1, 2}

VARIABLES
    db_ver,     \* latest committed WAL version (0..MaxWrites)
    next_req,   \* next write sequence number to submit (1..MaxWrites+1)
    pending,    \* sequence of submitted write versions waiting in writer mailbox
    acked,      \* set of write versions acknowledged durable to callers
    batch_ge2,  \* TRUE once a group-commit batch of >= 2 writes committed in 1 fsync
    r_snap,     \* r_snap[r]: 0 if idle, or snapshot version being read (1..MaxWrites)
    conc_rw     \* TRUE once a reader held a snapshot while a write was pending

vars == <<db_ver, next_req, pending, acked, batch_ge2, r_snap, conc_rw>>

Init ==
    /\ db_ver    = 0
    /\ next_req  = 1
    /\ pending   = <<>>
    /\ acked     = {}
    /\ batch_ge2 = FALSE
    /\ r_snap    = [r \in Readers |-> 0]
    /\ conc_rw   = FALSE

\* Client submits a write request via `mput` to the writer actor's mailbox.
SubmitWrite ==
    /\ next_req <= MaxWrites
    /\ pending'  = Append(pending, next_req)
    /\ next_req' = next_req + 1
    /\ UNCHANGED <<db_ver, acked, batch_ge2, r_snap, conc_rw>>

\* Writer actor drains k \in 1..min(Len(pending), MaxBatch) requests in ONE
\* BEGIN IMMEDIATE ... COMMIT transaction, advancing db_ver and acking all k.
GroupCommit ==
    /\ Len(pending) > 0
    /\ \E k \in 1..MaxBatch :
         /\ k <= Len(pending)
         /\ LET last_v == pending[k]
                done_s == { pending[i] : i \in 1..k }
            IN /\ db_ver'    = last_v
               /\ acked'     = acked \cup done_s
               /\ pending'   = SubSeq(pending, k + 1, Len(pending))
               /\ batch_ge2' = (batch_ge2 \/ k >= 2)
               /\ UNCHANGED <<next_req, r_snap, conc_rw>>

\* Reader r starts a WAL snapshot read at the current committed version (never blocks writes).
StartRead(r) ==
    /\ r_snap[r] = 0
    /\ db_ver > 0
    /\ r_snap'  = [r_snap EXCEPT ![r] = db_ver]
    /\ conc_rw' = (conc_rw \/ Len(pending) > 0)
    /\ UNCHANGED <<db_ver, next_req, pending, acked, batch_ge2>>

\* Reader r finishes its snapshot read.
FinishRead(r) ==
    /\ r_snap[r] > 0
    /\ r_snap' = [r_snap EXCEPT ![r] = 0]
    /\ UNCHANGED <<db_ver, next_req, pending, acked, batch_ge2, conc_rw>>

Stutter ==
    /\ next_req > MaxWrites /\ Len(pending) = 0 /\ (\A r \in Readers : r_snap[r] = 0)
    /\ UNCHANGED vars

Next ==
    \/ SubmitWrite
    \/ GroupCommit
    \/ \E r \in Readers : StartRead(r) \/ FinishRead(r)
    \/ Stutter

\* Safety invariants:
ReadersSeeOnlyCommitted ==
    \A r \in Readers : r_snap[r] <= db_ver

AckedImpliesCommitted ==
    \A v \in acked : v <= db_ver

NoLostAck ==
    (Len(pending) = 0) => (\A v \in 1..db_ver : v \in acked)

\* Stateright reachability properties:
\* @sometimes GroupCommitBatchGe2
GroupCommitBatchGe2 == batch_ge2
\* @sometimes ConcurrentReadDuringWrite
ConcurrentReadDuringWrite == conc_rw

Spec == Init /\ [][Next]_vars
=============================================================================
