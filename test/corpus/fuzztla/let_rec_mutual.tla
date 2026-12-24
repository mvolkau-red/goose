---- MODULE let_rec_mutual ----
EXTENDS Naturals
VARIABLES x
RECURSIVE Even(_), Odd(_)
Even(n) == IF n = 0 THEN TRUE ELSE Odd(n - 1)
Odd(n)  == IF n = 0 THEN FALSE ELSE Even(n - 1)
SumTo(n) ==
    LET RECURSIVE S(_)
        S(k) == IF k = 0 THEN 0 ELSE k + S(k - 1)
    IN S(n)
Init == x = 0
Next ==
    x' = CASE x = 0 /\ Even(4) -> SumTo(2)
           [] x = 3 /\ Odd(3)  -> SumTo(3)
           [] OTHER            -> x
Inv == x \in {0, 3, 6}
====
