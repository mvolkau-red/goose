---------------------------- MODULE addressed_queues_mpsc ----------------------------
\* Stage 47A (CP-139): Formal TLA+ Model of Gfork's Lock-Free Vyukov MPSC Mailbox
\*   - Never-freed 64B-aligned `gs_mbox_slots[S]` with inline `pin_state` (`OPEN` bit + active-sender refcount)
\*   - Lock-free Vyukov MPSC FIFO (`xchg_q` preserves exact `XCHG(tail, n)` order; `linked_set` models
\*     `prev->next = n` visibility so consumer cannot advance past an unlinked head-of-line node!)
\*   - Bounded depth (`count <= LIMIT`) via atomic reservation (`CAS` / `fetch_add` + rollback)
\*   - Consumer-private per-tag FIFO demux (`private_buf[t]` matching C's `priv_tags[16]`)
\*   - 2-phase Dekker wake (`sleeping = 1` + full barrier + recheck head link before sleep;
\*     consumer CAN enter `Sleeping` while head is unlinked, relying on producer's Dekker barrier + wake!)

EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    Producers,      \* e.g. {1, 2}
    Tags,           \* e.g. {1, 2}
    MaxMsgs,        \* e.g. 3 (total messages sent across run)
    Limit           \* e.g. 2 (bounded mailbox depth)

VARIABLES
    \* Inline slot pin_state: open/closing/closed + active pinned producer count
    slot_open,      \* BOOLEAN: TRUE while accepting new producers
    pins,           \* 0..Cardinality(Producers): active producers inside slot
    exited,         \* BOOLEAN: TRUE once worker released mailbox after pins == 0

    \* Per-producer PC & in-flight message state (models Vyukov XCHG preemption window!)
    p_pc,           \* [Producers -> {"Idle", "Pinned", "Reserved", "Exchanged", "Waking"}]
    p_msg,          \* [Producers -> 0..MaxMsgs]
    p_tag,          \* [Producers -> Tags]

    \* Mailbox state: Vyukov FIFO order (`xchg_q`) + linked visibility (`linked_set`) + per-tag private FIFO
    in_flight_cnt,  \* 0..Limit: reserved depth count
    xchg_q,         \* Seq(1..MaxMsgs): exact XCHG(tail, n) arrival order
    linked_set,     \* SUBSET (1..MaxMsgs): messages whose prev->next link has been published
    msg_tag,        \* [1..MaxMsgs -> Tags]
    private_buf,    \* [Tags -> Seq(1..MaxMsgs)]: consumer-private per-tag FIFO (`priv_tags[]`)

    \* 2-phase Dekker sleep/wake protocol
    c_pc,           \* {"Run", "MarkSleep", "Sleeping", "Draining", "Done"}
    c_want_tag,     \* Tags
    sleeping,       \* BOOLEAN
    wake_sig,       \* BOOLEAN: pending wakeup signal (eventfd / condvar)

    \* Ghost verification history
    next_id,        \* 1..(MaxMsgs + 1)
    delivered,      \* SUBSET (1..MaxMsgs)
    rejected        \* SUBSET (1..MaxMsgs)

vars == <<slot_open, pins, exited, p_pc, p_msg, p_tag,
          in_flight_cnt, xchg_q, linked_set, msg_tag, private_buf,
          c_pc, c_want_tag, sleeping, wake_sig, next_id, delivered, rejected>>

HeadVisible == Len(xchg_q) > 0 /\ Head(xchg_q) \in linked_set
UnlinkedSet == { xchg_q[i] : i \in 1..Len(xchg_q) } \ linked_set
PrivateTotal ==
    LET RECURSIVE SumTags(_)
        SumTags(S) == IF S = {} THEN 0
                      ELSE LET t == CHOOSE x \in S : TRUE IN Len(private_buf[t]) + SumTags(S \ {t})
    IN SumTags(Tags)

Init ==
    /\ slot_open = TRUE
    /\ pins = 0
    /\ exited = FALSE
    /\ p_pc = [p \in Producers |-> "Idle"]
    /\ p_msg = [p \in Producers |-> 0]
    /\ p_tag = [p \in Producers |-> 1]
    /\ in_flight_cnt = 0
    /\ xchg_q = <<>>
    /\ linked_set = {}
    /\ msg_tag = [m \in 1..MaxMsgs |-> 1]
    /\ private_buf = [t \in Tags |-> <<>>]
    /\ c_pc = "Run"
    /\ c_want_tag = 1
    /\ sleeping = FALSE
    /\ wake_sig = FALSE
    /\ next_id = 1
    /\ delivered = {}
    /\ rejected = {}

\* ---- Producer Steps (Lock-Free Pin -> Reserve -> Vyukov XCHG -> Link -> Dekker Wake -> Unpin) ----

ProdPin(p, t) ==
    /\ p_pc[p] = "Idle"
    /\ next_id <= MaxMsgs
    /\ slot_open = TRUE
    /\ pins' = pins + 1
    /\ p_pc' = [p_pc EXCEPT ![p] = "Pinned"]
    /\ p_msg' = [p_msg EXCEPT ![p] = next_id]
    /\ p_tag' = [p_tag EXCEPT ![p] = t]
    /\ msg_tag' = [msg_tag EXCEPT ![next_id] = t]
    /\ next_id' = next_id + 1
    /\ UNCHANGED <<slot_open, exited, in_flight_cnt, xchg_q, linked_set, private_buf,
                   c_pc, c_want_tag, sleeping, wake_sig, delivered, rejected>>

ProdReserveOk(p) ==
    /\ p_pc[p] = "Pinned"
    /\ in_flight_cnt < Limit
    /\ in_flight_cnt' = in_flight_cnt + 1
    /\ p_pc' = [p_pc EXCEPT ![p] = "Reserved"]
    /\ UNCHANGED <<slot_open, pins, exited, p_msg, p_tag, xchg_q, linked_set, msg_tag, private_buf,
                   c_pc, c_want_tag, sleeping, wake_sig, next_id, delivered, rejected>>

ProdReserveFull(p) ==
    /\ p_pc[p] = "Pinned"
    /\ in_flight_cnt = Limit
    /\ pins' = pins - 1
    /\ p_pc' = [p_pc EXCEPT ![p] = "Idle"]
    /\ rejected' = rejected \cup {p_msg[p]}
    /\ UNCHANGED <<slot_open, exited, p_msg, p_tag, in_flight_cnt, xchg_q, linked_set, msg_tag, private_buf,
                   c_pc, c_want_tag, sleeping, wake_sig, next_id, delivered>>

\* Step 3: Vyukov XCHG(tail, n) — appends strictly to `xchg_q`, NOT yet in `linked_set`!
ProdVyukovXchg(p) ==
    /\ p_pc[p] = "Reserved"
    /\ xchg_q' = Append(xchg_q, p_msg[p])
    /\ p_pc' = [p_pc EXCEPT ![p] = "Exchanged"]
    /\ UNCHANGED <<slot_open, pins, exited, p_msg, p_tag, in_flight_cnt, linked_set, msg_tag, private_buf,
                   c_pc, c_want_tag, sleeping, wake_sig, next_id, delivered, rejected>>

\* Step 4: Store prev->next = n (publishes link in `linked_set`) -> advance to Dekker wake.
ProdLink(p) ==
    /\ p_pc[p] = "Exchanged"
    /\ linked_set' = linked_set \cup {p_msg[p]}
    /\ p_pc' = [p_pc EXCEPT ![p] = "Waking"]
    /\ UNCHANGED <<slot_open, pins, exited, p_msg, p_tag, in_flight_cnt, xchg_q, msg_tag, private_buf,
                   c_pc, c_want_tag, sleeping, wake_sig, next_id, delivered, rejected>>

\* Step 5: 2-phase Dekker wake check (after full barrier) + unpin.
ProdWakeAndUnpin(p) ==
    /\ p_pc[p] = "Waking"
    /\ wake_sig' = IF sleeping THEN TRUE ELSE wake_sig
    /\ pins' = pins - 1
    /\ p_pc' = [p_pc EXCEPT ![p] = "Idle"]
    /\ UNCHANGED <<slot_open, exited, p_msg, p_tag, in_flight_cnt, xchg_q, linked_set, msg_tag, private_buf,
                   c_pc, c_want_tag, sleeping, next_id, delivered, rejected>>

\* ---- Consumer Steps (O(1) Per-Tag Private Demux + True C Dekker Sleep/Wake + Pin-Safe Exit) ----

ConsSwitchTag(t) ==
    /\ c_pc = "Run"
    /\ c_want_tag # t
    /\ c_want_tag' = t
    /\ UNCHANGED <<slot_open, pins, exited, p_pc, p_msg, p_tag,
                   in_flight_cnt, xchg_q, linked_set, msg_tag, private_buf,
                   c_pc, sleeping, wake_sig, next_id, delivered, rejected>>

\* Consume head of consumer-private O(1) FIFO bucket for `c_want_tag`!
ConsTakePrivate ==
    /\ c_pc = "Run"
    /\ Len(private_buf[c_want_tag]) > 0
    /\ delivered' = delivered \cup {Head(private_buf[c_want_tag])}
    /\ private_buf' = [private_buf EXCEPT ![c_want_tag] = Tail(private_buf[c_want_tag])]
    /\ in_flight_cnt' = in_flight_cnt - 1
    /\ UNCHANGED <<slot_open, pins, exited, p_pc, p_msg, p_tag,
                   xchg_q, linked_set, msg_tag, c_pc, c_want_tag, sleeping, wake_sig, next_id, rejected>>

\* Pop head of Vyukov queue ONLY when `Head(xchg_q)` has been linked (`HeadVisible`)!
ConsPopLinked ==
    /\ c_pc = "Run"
    /\ HeadVisible
    /\ LET m == Head(xchg_q)
           t == msg_tag[m]
       IN
       /\ xchg_q' = Tail(xchg_q)
       /\ linked_set' = linked_set \ {m}
       /\ IF t = c_want_tag THEN
              /\ delivered' = delivered \cup {m}
              /\ in_flight_cnt' = in_flight_cnt - 1
              /\ UNCHANGED private_buf
          ELSE
              /\ private_buf' = [private_buf EXCEPT ![t] = Append(private_buf[t], m)]
              /\ UNCHANGED <<delivered, in_flight_cnt>>
    /\ UNCHANGED <<slot_open, pins, exited, p_pc, p_msg, p_tag,
                   msg_tag, c_pc, c_want_tag, sleeping, wake_sig, next_id, rejected>>

\* 2-phase Dekker step 1: mark `sleeping = TRUE` when head is not visible & private bucket is empty.
ConsMarkSleep ==
    /\ c_pc = "Run"
    /\ ~HeadVisible
    /\ Len(private_buf[c_want_tag]) = 0
    /\ c_pc' = "MarkSleep"
    /\ sleeping' = TRUE
    /\ UNCHANGED <<slot_open, pins, exited, p_pc, p_msg, p_tag,
                   in_flight_cnt, xchg_q, linked_set, msg_tag, private_buf,
                   c_want_tag, wake_sig, next_id, delivered, rejected>>

\* 2-phase Dekker step 2 (matches C `gs_mbox_vyukov_pop`): re-checks ONLY `HeadVisible \/ wake_sig`,
\* deliberately NOT `UnlinkedSet`, so TLC explores the real C preemption window where consumer sleeps
\* while a producer is preempted between XCHG(tail) and prev->next = n!
ConsCommitSleep ==
    /\ c_pc = "MarkSleep"
    /\ IF HeadVisible \/ wake_sig THEN
           /\ c_pc' = "Run"
           /\ sleeping' = FALSE
           /\ wake_sig' = FALSE
       ELSE
           /\ c_pc' = "Sleeping"
           /\ UNCHANGED <<sleeping, wake_sig>>
    /\ UNCHANGED <<slot_open, pins, exited, p_pc, p_msg, p_tag,
                   in_flight_cnt, xchg_q, linked_set, msg_tag, private_buf,
                   c_want_tag, next_id, delivered, rejected>>

ConsWake ==
    /\ c_pc = "Sleeping"
    /\ (wake_sig = TRUE \/ (next_id > MaxMsgs /\ \A p \in Producers : p_pc[p] = "Idle"))
    /\ c_pc' = "Run"
    /\ sleeping' = FALSE
    /\ wake_sig' = FALSE
    /\ UNCHANGED <<slot_open, pins, exited, p_pc, p_msg, p_tag,
                   in_flight_cnt, xchg_q, linked_set, msg_tag, private_buf,
                   c_want_tag, next_id, delivered, rejected>>

ConsBeginExit ==
    /\ c_pc = "Run"
    /\ slot_open = TRUE
    /\ slot_open' = FALSE
    /\ c_pc' = "Draining"
    /\ UNCHANGED <<pins, exited, p_pc, p_msg, p_tag,
                   in_flight_cnt, xchg_q, linked_set, msg_tag, private_buf,
                   c_want_tag, sleeping, wake_sig, next_id, delivered, rejected>>

ConsFinishExit ==
    /\ c_pc = "Draining"
    /\ pins = 0
    /\ exited' = TRUE
    /\ c_pc' = "Done"
    /\ xchg_q' = <<>>
    /\ linked_set' = {}
    /\ private_buf' = [t \in Tags |-> <<>>]
    /\ in_flight_cnt' = 0
    /\ UNCHANGED <<slot_open, pins, p_pc, p_msg, p_tag,
                   msg_tag, c_want_tag, sleeping, wake_sig, next_id, delivered, rejected>>

DoneStutter ==
    /\ c_pc = "Done"
    /\ UNCHANGED vars

Next ==
    \/ \E p \in Producers, t \in Tags : ProdPin(p, t)
    \/ \E p \in Producers : ProdReserveOk(p) \/ ProdReserveFull(p) \/ ProdVyukovXchg(p) \/ ProdLink(p) \/ ProdWakeAndUnpin(p)
    \/ \E t \in Tags : ConsSwitchTag(t)
    \/ ConsTakePrivate \/ ConsPopLinked
    \/ ConsMarkSleep \/ ConsCommitSleep \/ ConsWake
    \/ ConsBeginExit \/ ConsFinishExit \/ DoneStutter

Spec == Init /\ [][Next]_vars

\* ---- Safety Invariants ----

\* 1. Zero-UAF: No producer can ever access the slot after worker finished exit!
ZeroUAF ==
    exited => (pins = 0 /\ \A p \in Producers : p_pc[p] = "Idle")

\* 2. Bounded depth: reserved/queued count NEVER exceeds `Limit` and equals exact live messages!
BoundedDepth ==
    /\ in_flight_cnt >= 0
    /\ in_flight_cnt <= Limit
    /\ (~exited) => (in_flight_cnt =
          Len(xchg_q) + PrivateTotal +
          Cardinality({p \in Producers : p_pc[p] = "Reserved"}))

\* 3. Zero lost wakeup: if consumer is `Sleeping` with NO pending `wake_sig`, there CANNOT be
\*    a visible linked message at head unless some producer is still in `"Waking"` (or `"Exchanged"`
\*    holding the head-of-line link that will still execute ProdLink -> ProdWakeAndUnpin)!
NoLostWakeup ==
    (c_pc = "Sleeping" /\ ~wake_sig) =>
        ((~HeadVisible /\ Len(private_buf[c_want_tag]) = 0) \/
         \E p \in Producers : p_pc[p] \in {"Exchanged", "Waking"})

\* 4. Full message conservation & zero duplicate/overlap!
NoDupOrOverlap ==
    /\ (delivered \cap rejected) = {}
    /\ (~exited) => (Cardinality(delivered) + Cardinality(rejected) + in_flight_cnt +
                     Cardinality({p \in Producers : p_pc[p] = "Pinned"}) = next_id - 1)

\* 5. Non-vacuity reachability witnesses (`@sometimes`)!
\* @sometimes
WitnessVyukovPreempt == UnlinkedSet # {}
\* @sometimes
WitnessSleepWithUnlinked == c_pc = "Sleeping" /\ UnlinkedSet # {}
\* @sometimes
WitnessDekkerWake == c_pc = "Sleeping" /\ wake_sig
\* @sometimes
WitnessPinExit == exited /\ next_id > 1
\* @sometimes
WitnessFullReject == rejected # {}
=============================================================================
