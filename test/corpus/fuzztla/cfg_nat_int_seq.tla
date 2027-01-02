---- MODULE cfg_nat_int_seq ----
EXTENDS Integers, Sequences
VARIABLES x, s
SmallInt == -1..1
BoundedSeq(S) == {<<>>} \cup {<<e>> : e \in S}
Init == x \in Nat /\ x = 0 /\ s \in Seq({1}) /\ s = <<>>
Next ==
    \/ (x < 3 /\ x' = x + 1 /\ UNCHANGED s)
    \/ (x = 3 /\ UNCHANGED <<x, s>>)
Inv == x \in Nat /\ 0 \in Int /\ s \in Seq({1})
====
