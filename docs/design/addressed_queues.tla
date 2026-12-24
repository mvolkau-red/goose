------------------------------ MODULE addressed_queues ------------------------------
(* Worker mailboxes with a wake-up (docs/design/addressed_queues.md): what runtime_threads.h
   does in gs_mput, gs_mput_all, gs_mget and gs_mail_fd, one atomic step per critical section.

   A sender (main) puts data to one worker or to all of them, and finally a quit to each. A
   worker takes the oldest message of its own mailbox and leaves on a quit. A "cond" worker waits
   in mget (mutex and condition variable: it checks and sleeps in one step, and the sender
   signals after it unlocks); a "poll" worker waits in a socket wait that also watches the
   doorbell (the pipe of mail_fd), which the sender rings under the mailbox lock when it links a
   message and the receiver drains under the lock when it takes the last one.

   Fault selects the correct protocol ("none") or one of seven seeded faults, each a broken copy
   of one rule. A fault is killed when TLC reports a violation of the property named beside it:

     skip_wake_awake    the sender reads "is the owner awake" before it links, and skips the
                        signal when it was        -> NoStranded, NoLostWakeup
     drain_after_check  the poll worker drains the doorbell in a step of its own after it saw
                        the mailbox empty         -> NoStranded, NoLostWakeup
     wake_before_link   the wake (signal, or doorbell) comes before the message is linked
                                                  -> NoStranded (cond), DoorbellExact (poll)
     bcast_signal_one   mput_all signals one mailbox only (signal for broadcast)
                                                  -> NoStranded, Termination
     no_recheck         the cond worker sees the mailbox empty, unlocks, and only then blocks
                                                  -> NoStranded, NoLostWakeup
     refused_dropped    a send the full mailbox refuses is reported as accepted
                                                  -> NoLostMessage
     typed_queue        today's one queue per type: one shared queue, any worker takes the head
                                                  -> NoWrongWorker (the reply-stealing case) *)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS NW, Limit, Budget, Fault

Workers == 1..NW
Faults == { "none", "skip_wake_awake", "drain_after_check", "wake_before_link",
            "bcast_signal_one", "no_recheck", "refused_dropped", "typed_queue" }
ASSUME Fault \in Faults /\ NW \in Nat \ {0} /\ Limit \in Nat \ {0} /\ Budget \in Nat

\* Odd workers wait in mget, even ones in a poll that also watches the doorbell.
Mode(w) == IF Fault = "typed_queue" \/ w % 2 = 1 THEN "cond" ELSE "poll"

Kinds == { "data", "quit" }
Msg(to, seq, kind) == [to |-> to, seq |-> seq, kind |-> kind]
AllMsgs == { Msg(w, s, k) : w \in Workers, s \in 1..(Budget + 1), k \in Kinds }

VARIABLES mbox,       \* mbox[w]: the messages in w's mailbox, oldest first
          shared,     \* the one queue of typed_queue; empty otherwise
          pc,         \* "run", "checked" (saw it empty), "drained", "asleep", "ended"
          bell,       \* bell[w]: the doorbell of a poll worker is readable
          recvd,      \* recvd[w]: what w took, in order
          dropped,    \* dropped[w]: what was left in w's mailbox when it left
          accepted,   \* every message a put said true to
          n,          \* data sends started
          qacc,       \* workers whose quit was accepted
          cur         \* the put in progress: its messages left to link, wakes left to send
vars == <<mbox, shared, pc, bell, recvd, dropped, accepted, n, qacc, cur>>

Idle == [on |-> FALSE, kind |-> "data", seq |-> 0, tgt |-> {}, todo |-> {}, sig |-> {},
         snap |-> [w \in Workers |-> "?"]]

SetOf(s) == { s[i] : i \in 1..Len(s) }
RECURSIVE Sum(_, _)
Sum(S, f) == IF S = {} THEN 0 ELSE LET x == CHOOSE x \in S : TRUE IN f[x] + Sum(S \ {x}, f)
Queue(w) == IF Fault = "typed_queue" THEN shared ELSE mbox[w]
Refuses(w) == pc[w] = "ended" \/ Len(Queue(w)) >= Limit

TypeOK == /\ \A w \in Workers : Len(mbox[w]) <= Limit /\ pc[w] \in { "run", "checked", "drained", "asleep", "ended" }
          /\ Len(shared) <= Limit

Init == /\ mbox = [w \in Workers |-> <<>>] /\ shared = <<>>
        /\ pc = [w \in Workers |-> "run"] /\ bell = [w \in Workers |-> FALSE]
        /\ recvd = [w \in Workers |-> <<>>] /\ dropped = [w \in Workers |-> {}]
        /\ accepted = {} /\ n = 0 /\ qacc = {} /\ cur = Idle

----------------------------------------------------------------------------
\* The sender: a put is started, then each target is linked and each wake sent, in any order.

Start(kind, seq, tgt) ==
    cur' = [Idle EXCEPT !.on = TRUE, !.kind = kind, !.seq = seq, !.tgt = tgt, !.todo = tgt,
            !.sig = IF Fault = "wake_before_link" THEN tgt ELSE {}]

StartData == /\ ~cur.on /\ n < Budget
             /\ \E tgt \in { {w} : w \in Workers } \cup { Workers } :
                   n' = n + 1 /\ Start("data", n + 1, tgt)
             /\ UNCHANGED <<mbox, shared, pc, bell, recvd, dropped, accepted, qacc>>

\* A refused quit is put again; its id is the same, so a retry adds nothing new.
StartQuit == /\ ~cur.on /\ qacc # Workers
             /\ \E tgt \in { {w} : w \in Workers \ qacc } \cup { Workers \ qacc } :
                   Start("quit", Budget + 1, tgt)
             /\ UNCHANGED <<mbox, shared, pc, bell, recvd, dropped, accepted, n, qacc>>

\* skip_wake_awake: the owner's state is read before the message is linked.
Peek(w) == /\ Fault = "skip_wake_awake" /\ cur.on /\ w \in cur.todo /\ cur.snap[w] = "?"
           /\ cur' = [cur EXCEPT !.snap[w] = IF pc[w] = "asleep" THEN "asleep" ELSE "awake"]
           /\ UNCHANGED <<mbox, shared, pc, bell, recvd, dropped, accepted, n, qacc>>

Deliver(w) ==
    /\ cur.on /\ w \in cur.todo /\ (Fault # "skip_wake_awake" \/ cur.snap[w] # "?")
    /\ LET m == Msg(w, cur.seq, cur.kind) IN
       IF Refuses(w)
       THEN /\ accepted' = IF Fault = "refused_dropped" THEN accepted \cup { m } ELSE accepted
            /\ cur' = [cur EXCEPT !.todo = @ \ { w }]
            /\ UNCHANGED <<mbox, shared, pc, bell, recvd, dropped, n, qacc>>
       ELSE /\ accepted' = accepted \cup { m }
            /\ IF Fault = "typed_queue"
               THEN shared' = Append(shared, m) /\ mbox' = mbox
               ELSE mbox' = [mbox EXCEPT ![w] = Append(@, m)] /\ shared' = shared
            /\ qacc' = IF cur.kind = "quit" THEN qacc \cup { w } ELSE qacc
            \* A poll worker's doorbell rings under the lock, in the step that links.
            /\ IF Mode(w) = "poll" /\ Fault # "wake_before_link"
               THEN /\ bell' = [bell EXCEPT ![w] = TRUE]
                    /\ pc' = [pc EXCEPT ![w] = IF @ = "asleep" THEN "run" ELSE @]
               ELSE UNCHANGED <<bell, pc>>
            \* A cond worker is signalled after the unlock: a step of its own.
            /\ cur' = [cur EXCEPT !.todo = @ \ { w },
                       !.sig = IF Mode(w) = "cond" /\ Fault # "wake_before_link"
                                  /\ (Fault # "bcast_signal_one" \/ w = CHOOSE x \in cur.tgt : \A y \in cur.tgt : x <= y)
                               THEN @ \cup { w } ELSE @]
            /\ UNCHANGED <<recvd, dropped, n>>

Signal(w) ==
    /\ cur.on /\ w \in cur.sig
    /\ cur' = [cur EXCEPT !.sig = @ \ { w }]
    /\ IF Fault = "typed_queue"
       THEN \* a signal on the one condition variable wakes some waiter, not the addressee
            /\ bell' = bell
            /\ \/ \E u \in Workers : pc[u] = "asleep" /\ pc' = [pc EXCEPT ![u] = "run"]
               \/ (\A u \in Workers : pc[u] # "asleep") /\ pc' = pc
       ELSE IF Mode(w) = "cond"
            THEN /\ pc' = IF Fault = "skip_wake_awake" /\ cur.snap[w] = "awake" THEN pc
                          ELSE [pc EXCEPT ![w] = IF @ = "asleep" THEN "run" ELSE @]
                 /\ bell' = bell
            ELSE \* wake_before_link only: the doorbell is rung with nothing linked yet
                 /\ bell' = [bell EXCEPT ![w] = TRUE]
                 /\ pc' = [pc EXCEPT ![w] = IF @ = "asleep" THEN "run" ELSE @]
    /\ UNCHANGED <<mbox, shared, recvd, dropped, accepted, n, qacc>>

Finish == /\ cur.on /\ cur.todo = {} /\ cur.sig = {}
          /\ cur' = Idle
          /\ UNCHANGED <<mbox, shared, pc, bell, recvd, dropped, accepted, n, qacc>>

MainStep == StartData \/ StartQuit \/ Finish \/ \E w \in Workers : Peek(w) \/ Deliver(w) \/ Signal(w)

----------------------------------------------------------------------------
\* A worker's loop: lock, take the oldest message or find the mailbox empty, wait.

Hd(w) == Queue(w)[1]
Tl(w) == SubSeq(Queue(w), 2, Len(Queue(w)))

Take(w) ==
    /\ pc[w] = "run" /\ Len(Queue(w)) > 0
    /\ recvd' = [recvd EXCEPT ![w] = Append(@, Hd(w))]
    /\ IF Fault = "typed_queue" THEN shared' = Tl(w) /\ mbox' = mbox
       ELSE mbox' = [mbox EXCEPT ![w] = IF Hd(w).kind = "quit" THEN <<>> ELSE Tl(w)] /\ shared' = shared
    /\ dropped' = [dropped EXCEPT ![w] = IF Hd(w).kind = "quit" THEN @ \cup SetOf(Tl(w)) ELSE @]
    /\ pc' = [pc EXCEPT ![w] = IF Hd(w).kind = "quit" THEN "ended" ELSE "run"]
    \* The doorbell is drained under the lock when the take leaves the mailbox empty.
    /\ bell' = [bell EXCEPT ![w] = IF Mode(w) = "poll" /\ (Tl(w) = <<>> \/ Hd(w).kind = "quit") THEN FALSE ELSE @]
    /\ UNCHANGED <<accepted, n, qacc, cur>>

SawEmpty(w) ==
    /\ pc[w] = "run" /\ Len(Queue(w)) = 0
    /\ pc' = [pc EXCEPT ![w] =
                IF Mode(w) = "cond" /\ Fault # "no_recheck" THEN "asleep"  \* check and sleep under one lock
                ELSE "checked"]                                           \* the lock is gone before the wait
    /\ UNCHANGED <<mbox, shared, bell, recvd, dropped, accepted, n, qacc, cur>>

\* cond worker, no_recheck: blocks on what it saw, without looking again.
Block(w) == /\ pc[w] = "checked" /\ Mode(w) = "cond"
            /\ pc' = [pc EXCEPT ![w] = "asleep"]
            /\ UNCHANGED <<mbox, shared, bell, recvd, dropped, accepted, n, qacc, cur>>

\* poll worker: the wait returns at once when the doorbell is readable, else it sleeps.
Poll(w) == /\ pc[w] = "checked" /\ Mode(w) = "poll"
           /\ IF Fault = "drain_after_check"
              THEN /\ bell' = [bell EXCEPT ![w] = FALSE] /\ pc' = [pc EXCEPT ![w] = "drained"]
              ELSE /\ bell' = bell /\ pc' = [pc EXCEPT ![w] = IF bell[w] THEN "run" ELSE "asleep"]
           /\ UNCHANGED <<mbox, shared, recvd, dropped, accepted, n, qacc, cur>>

Drained(w) == /\ pc[w] = "drained"
              /\ pc' = [pc EXCEPT ![w] = IF bell[w] THEN "run" ELSE "asleep"]
              /\ UNCHANGED <<mbox, shared, bell, recvd, dropped, accepted, n, qacc, cur>>

WorkerStep(w) == Take(w) \/ SawEmpty(w) \/ Block(w) \/ Poll(w) \/ Drained(w)

AllEnded == \A w \in Workers : pc[w] = "ended"
Done == /\ AllEnded /\ ~cur.on /\ qacc = Workers /\ UNCHANGED vars

Next == MainStep \/ (\E w \in Workers : WorkerStep(w)) \/ Done
Spec == Init /\ [][Next]_vars /\ WF_vars(MainStep) /\ \A w \in Workers : WF_vars(WorkerStep(w))
SpecUnfair == Init /\ [][Next]_vars   \* no fairness: Termination must fail (a check of the checker)

----------------------------------------------------------------------------
\* Properties.

NoWrongWorker == \A w \in Workers : \A i \in 1..Len(recvd[w]) : recvd[w][i].to = w

NoLostMessage ==
    accepted = UNION { SetOf(mbox[w]) \cup SetOf(recvd[w]) \cup dropped[w] : w \in Workers } \cup SetOf(shared)

NoDuplicate ==
    Cardinality(accepted) = Sum(Workers, [w \in Workers |-> Len(mbox[w]) + Len(recvd[w]) + Cardinality(dropped[w])])
                            + Len(shared)

Bounded == \A w \in Workers : Len(mbox[w]) <= Limit

\* From one sender to one mailbox, messages are taken in the order they were put.
FIFO == \A w \in Workers : \A i, j \in 1..Len(recvd[w]) : i < j => recvd[w][i].seq <= recvd[w][j].seq

\* The doorbell of a poll worker is readable exactly while its mailbox is not empty.
DoorbellExact == \A w \in Workers : (Mode(w) = "poll" /\ pc[w] # "ended") => (bell[w] <=> mbox[w] # <<>>)

\* A sleeping worker with mail has a wake on its way (the cond signal after the unlock); a poll
\* worker never sleeps with mail, because the doorbell rang in the step that linked it.
NoStranded == \A w \in Workers :
    (pc[w] = "asleep" /\ Len(Queue(w)) > 0) => (Fault = "typed_queue" \/ (cur.on /\ w \in cur.sig))

\* The same, over time: a worker asleep with mail does wake.
NoLostWakeup == \A w \in Workers : [](pc[w] = "asleep" /\ Len(Queue(w)) > 0 => <>(pc[w] # "asleep"))
Termination == <>AllEnded
EventuallyReceived == \A m \in AllMsgs :
    [](m \in accepted => <>(m \in UNION { SetOf(recvd[w]) \cup dropped[w] : w \in Workers }))
=============================================================================
