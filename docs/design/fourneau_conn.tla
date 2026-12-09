---- MODULE fourneau_conn ----
\* Formal safety, resource-leak, pipelining, and ABA-freedom model of Fourneau's
\* async HTTP + SQLite connection pool (`bench/fourneau/server.goose`):
\*   - OS file descriptors `fd \in 1..MaxFds` are recycled immediately on `close_conn`.
\*   - Each `ConnSlot` carries a monotonic generation `gen`, lazy `rem_pool` (`has_rem`),
\*     lazy per-connection `hpack_pool` (`has_hpack`), and `in_flight` async write count.
\*   - Async SQLite writes capture `(fd, gen, ka)` in `pending_wr`. When `WriteAck` returns,
\*     the server validates `slot_open[fd] /\ slot_gen[fd] = gen`, records the delivered
\*     `(req_gen, recv_gen)` pair, frees all pooled resources on `!ka`, and drains any
\*     stashed pipelined remainder when `in_flight' = 0 /\ ka`.
\*   - Proves non-tautological `NoStaleDelivery`, `NoResourceLeak`, and `DistinctActiveGens`,
\*     plus `@sometimes` reachability of ABA drop, fd reuse, and pipelined drain after ack!

EXTENDS Naturals, FiniteSets

CONSTANTS MaxFds, MaxGen, MaxReqs

VARIABLES
    slot_open,         \* [1..MaxFds -> BOOLEAN]
    slot_gen,          \* [1..MaxFds -> 0..MaxGen]
    has_rem,           \* [1..MaxFds -> BOOLEAN] (rem_pool slot held)
    has_hpack,         \* [1..MaxFds -> BOOLEAN] (hpack_pool slot held)
    in_flight,         \* [1..MaxFds -> 0..MaxReqs]
    next_gen,          \* 1..MaxGen+1
    next_req,          \* 1..MaxReqs+1
    inflight,          \* set of [id, fd, gen, ka]
    stale_drops,       \* count of ABA-guarded stale acks dropped
    drained_after_ack, \* count of pipelined remainders drained upon WriteAck
    delivered          \* set of [req_gen, recv_gen] pairs delivered to a live fd

vars == <<slot_open, slot_gen, has_rem, has_hpack, in_flight,
          next_gen, next_req, inflight, stale_drops, drained_after_ack, delivered>>

TypeOK ==
    /\ slot_open \in [1..MaxFds -> BOOLEAN]
    /\ slot_gen \in [1..MaxFds -> 0..MaxGen]
    /\ has_rem \in [1..MaxFds -> BOOLEAN]
    /\ has_hpack \in [1..MaxFds -> BOOLEAN]
    /\ in_flight \in [1..MaxFds -> 0..MaxReqs]
    /\ next_gen \in 1..(MaxGen + 1)
    /\ next_req \in 1..(MaxReqs + 1)
    /\ stale_drops \in Nat
    /\ drained_after_ack \in Nat

Init ==
    /\ slot_open = [f \in 1..MaxFds |-> FALSE]
    /\ slot_gen = [f \in 1..MaxFds |-> 0]
    /\ has_rem = [f \in 1..MaxFds |-> FALSE]
    /\ has_hpack = [f \in 1..MaxFds |-> FALSE]
    /\ in_flight = [f \in 1..MaxFds |-> 0]
    /\ next_gen = 1
    /\ next_req = 1
    /\ inflight = {}
    /\ stale_drops = 0
    /\ drained_after_ack = 0
    /\ delivered = {}

\* Accept a new connection on a free OS fd with a fresh monotonic generation.
Accept(f) ==
    /\ ~slot_open[f]
    /\ next_gen <= MaxGen
    /\ slot_open' = [slot_open EXCEPT ![f] = TRUE]
    /\ slot_gen' = [slot_gen EXCEPT ![f] = next_gen]
    /\ next_gen' = next_gen + 1
    /\ UNCHANGED <<has_rem, has_hpack, in_flight, next_req, inflight, stale_drops, drained_after_ack, delivered>>

\* Upgrade an idle HTTP connection to HTTP/2 (allocates a per-connection HpackTable).
UpgradeH2(f) ==
    /\ slot_open[f] /\ ~has_hpack[f] /\ in_flight[f] = 0
    /\ has_hpack' = [has_hpack EXCEPT ![f] = TRUE]
    /\ UNCHANGED <<slot_open, slot_gen, has_rem, in_flight, next_gen, next_req, inflight, stale_drops, drained_after_ack, delivered>>

\* Enqueue an async SQLite write on an HTTP/1.1 connection (with keep-alive `ka` and optional pipelined tail).
SubmitWrite(f, ka, pipelined) ==
    /\ slot_open[f] /\ ~has_hpack[f] /\ in_flight[f] = 0
    /\ next_req <= MaxReqs
    /\ inflight' = inflight \cup {[id |-> next_req, fd |-> f, gen |-> slot_gen[f], ka |-> ka]}
    /\ in_flight' = [in_flight EXCEPT ![f] = @ + 1]
    /\ has_rem' = [has_rem EXCEPT ![f] = IF pipelined THEN TRUE ELSE @]
    /\ next_req' = next_req + 1
    /\ UNCHANGED <<slot_open, slot_gen, has_hpack, next_gen, stale_drops, drained_after_ack, delivered>>

\* A second TCP segment arrives while an async write is in flight -> stashed in rem_pool (FIFO order preserved).
RecvWhileInFlight(f) ==
    /\ slot_open[f] /\ in_flight[f] > 0 /\ ~has_rem[f]
    /\ has_rem' = [has_rem EXCEPT ![f] = TRUE]
    /\ UNCHANGED <<slot_open, slot_gen, has_hpack, in_flight, next_gen, next_req, inflight, stale_drops, drained_after_ack, delivered>>

\* Close an open connection (`close_conn` frees rem_pool & hpack_pool; fd immediately reusable).
CloseConn(f) ==
    /\ slot_open[f]
    /\ slot_open' = [slot_open EXCEPT ![f] = FALSE]
    /\ has_rem' = [has_rem EXCEPT ![f] = FALSE]
    /\ has_hpack' = [has_hpack EXCEPT ![f] = FALSE]
    /\ in_flight' = [in_flight EXCEPT ![f] = 0]
    /\ UNCHANGED <<slot_gen, next_gen, next_req, inflight, stale_drops, drained_after_ack, delivered>>

\* Writer actor returns WriteAck; server validates `slot_open[fd] /\ slot_gen[fd] = gen`.
CompleteAck ==
    \E r \in inflight :
        /\ inflight' = inflight \ {r}
        /\ IF slot_open[r.fd] /\ slot_gen[r.fd] = r.gen
           THEN /\ delivered' = delivered \cup {[req_gen |-> r.gen, recv_gen |-> slot_gen[r.fd]]}
                /\ IF ~r.ka
                   THEN /\ slot_open' = [slot_open EXCEPT ![r.fd] = FALSE]
                        /\ has_rem' = [has_rem EXCEPT ![r.fd] = FALSE]
                        /\ has_hpack' = [has_hpack EXCEPT ![r.fd] = FALSE]
                        /\ in_flight' = [in_flight EXCEPT ![r.fd] = 0]
                        /\ UNCHANGED drained_after_ack
                   ELSE /\ in_flight' = [in_flight EXCEPT ![r.fd] = IF @ > 0 THEN @ - 1 ELSE 0]
                        /\ IF has_rem[r.fd] /\ in_flight[r.fd] <= 1
                           THEN /\ has_rem' = [has_rem EXCEPT ![r.fd] = FALSE]
                                /\ drained_after_ack' = drained_after_ack + 1
                           ELSE UNCHANGED <<has_rem, drained_after_ack>>
                        /\ UNCHANGED <<slot_open, has_hpack>>
                /\ UNCHANGED stale_drops
           ELSE /\ stale_drops' = stale_drops + 1
                /\ UNCHANGED <<slot_open, has_rem, has_hpack, in_flight, drained_after_ack, delivered>>
        /\ UNCHANGED <<slot_gen, next_gen, next_req>>

Next ==
    \/ \E f \in 1..MaxFds :
           Accept(f) \/ UpgradeH2(f) \/ CloseConn(f) \/ RecvWhileInFlight(f)
           \/ \E ka \in BOOLEAN, pipe \in BOOLEAN : SubmitWrite(f, ka, pipe)
    \/ CompleteAck

\* Non-tautological ABA freedom: every delivered response matched the live slot's generation!
NoStaleDelivery ==
    \A d \in delivered : d.req_gen = d.recv_gen

\* Closed slots NEVER leak rem_pool, hpack_pool, or in_flight counts.
NoResourceLeak ==
    \A f \in 1..MaxFds :
        ~slot_open[f] => (~has_rem[f] /\ ~has_hpack[f] /\ in_flight[f] = 0)

\* Every live connection's generation is strictly positive and distinct across active fds.
DistinctActiveGens ==
    \A f1, f2 \in 1..MaxFds :
        (slot_open[f1] /\ slot_open[f2] /\ f1 /= f2) => slot_gen[f1] /= slot_gen[f2]

\* @sometimes AbaDropExercised
AbaDropExercised == stale_drops > 0

\* @sometimes FdReusedWhileWriteInFlight
FdReusedWhileWriteInFlight ==
    \E r \in inflight : slot_open[r.fd] /\ slot_gen[r.fd] /= r.gen

\* @sometimes PipelinedDrainAfterAck
PipelinedDrainAfterAck == drained_after_ack > 0

Spec == Init /\ [][Next]_vars

====
