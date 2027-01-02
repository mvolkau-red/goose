---- MODULE except_choose_tuple ----
EXTENDS Naturals
VARIABLES f, pair
Pairs == (1..2) \X {10, 20}
Init ==
    /\ f = [i \in 1..2 |-> 0]
    /\ pair = CHOOSE <<a, b>> \in Pairs : a = 1 /\ b = 10
Next ==
    \/ \E <<a, b>> \in Pairs :
        /\ f[a] < 1
        /\ f' = [f EXCEPT ![a] = @ + 1]
        /\ pair' = <<a, b>>
    \/ (f[1] = 1 /\ f[2] = 1 /\ UNCHANGED <<f, pair>>)
Inv == f[1] <= 1 /\ f[2] <= 1
====
