------------------------------ MODULE tla_bfs_sharded ------------------------------
(* Owner-sharded distributed BFS over persistent `mput`/`mget` workers.
   Each state s \in 0..N-1 is owned exclusively by worker Owner(s) = (s % W) + 1.
   Workers maintain disjoint seen sets, expand only their own states, route
   remote successors via mput to Owner(succ), and report per-worker (sent, recv)
   deltas to the coordinator for Dijkstra/Mattern quiescence termination. *)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS W, N

Workers == 1..W
States  == 0..(N - 1)
Owner(s) == (s % W) + 1

\* Small connected graph over 0..N-1: s -> (s + 1) % N and (s + 2) % N
Succs(s) == { (s + 1) % N, (s + 2) % N }

VARIABLES seen,      \* seen[w]: subset of States owned & discovered by worker w
          queue,     \* queue[w]: subset of States pending expansion at worker w
          mbox,      \* mbox[w]: sequence of States in flight in w's mailbox (preserves duplicates)
          sent,      \* sent[w]: total messages sent by w
          recv,      \* recv[w]: total messages received by w
          done       \* TRUE once coordinator declared termination

vars == <<seen, queue, mbox, sent, recv, done>>

Init ==
    /\ seen  = [w \in Workers |-> IF w = Owner(0) THEN {0} ELSE {}]
    /\ queue = [w \in Workers |-> IF w = Owner(0) THEN {0} ELSE {}]
    /\ mbox  = [w \in Workers |-> <<>>]
    /\ sent  = [w \in Workers |-> 0]
    /\ recv  = [w \in Workers |-> 0]
    /\ done  = FALSE

\* Worker w pops one queued state s and routes all successors to their owners.
Expand(w) ==
    /\ ~done /\ queue[w] # {}
    /\ \E s \in queue[w] :
         LET s1 == (s + 1) % N
             s2 == (s + 2) % N
             local_new == { t \in {s1, s2} : Owner(t) = w /\ t \notin seen[w] }
             r1 == IF Owner(s1) # w THEN 1 ELSE 0
             r2 == IF s2 # s1 /\ Owner(s2) # w THEN 1 ELSE 0
         IN /\ seen'  = [seen EXCEPT ![w] = @ \cup local_new]
            /\ queue' = [queue EXCEPT ![w] = (@ \ {s}) \cup local_new]
            /\ mbox'  = [u \in Workers |->
                           LET m1 == IF Owner(s1) = u /\ u # w THEN Append(mbox[u], s1) ELSE mbox[u]
                           IN  IF s2 # s1 /\ Owner(s2) = u /\ u # w THEN Append(m1, s2) ELSE m1]
            /\ sent'  = [sent EXCEPT ![w] = @ + r1 + r2]
            /\ UNCHANGED <<recv, done>>

\* Worker w receives the head state from its own mailbox.
Recv(w) ==
    /\ ~done /\ Len(mbox[w]) > 0
    /\ LET t == Head(mbox[w]) IN
       /\ mbox' = [mbox EXCEPT ![w] = Tail(@)]
       /\ recv' = [recv EXCEPT ![w] = @ + 1]
       /\ IF t \notin seen[w]
          THEN /\ seen'  = [seen EXCEPT ![w] = @ \cup {t}]
               /\ queue' = [queue EXCEPT ![w] = @ \cup {t}]
          ELSE UNCHANGED <<seen, queue>>
       /\ UNCHANGED <<sent, done>>

RECURSIVE SumW(_, _)
SumW(S, f) == IF S = {} THEN 0 ELSE LET x == CHOOSE x \in S : TRUE IN f[x] + SumW(S \ {x}, f)

\* Coordinator declares termination when all queues are empty and total sent = total recv.
Terminate ==
    /\ ~done
    /\ \A w \in Workers : queue[w] = {}
    /\ SumW(Workers, sent) = SumW(Workers, recv)
    /\ done' = TRUE
    /\ UNCHANGED <<seen, queue, mbox, sent, recv>>

Stutter == done /\ UNCHANGED vars

Next == (\E w \in Workers : Expand(w) \/ Recv(w)) \/ Terminate \/ Stutter

\* Safety invariants:
SingleOwnerFP ==
    \A w \in Workers : \A s \in seen[w] : Owner(s) = w

DisjointSeenSets ==
    \A w1 \in Workers : \A w2 \in Workers : (w1 # w2) => (seen[w1] \cap seen[w2] = {})

NoPrematureTermination ==
    done => (\A w \in Workers : queue[w] = {} /\ Len(mbox[w]) = 0)

AllReachableFound ==
    done => (UNION { seen[w] : w \in Workers } = States)

Spec == Init /\ [][Next]_vars
=============================================================================
