---- MODULE arith_prec ----
EXTENDS Integers
VARIABLES x
Init == x = 10 - 7 % 3
Next == x' = IF x = 9 THEN 10 - 3 + 2 ELSE IF x = 9 THEN 9 ELSE (IF x = 9 THEN 9 ELSE 9)
Next2 ==
    \/ (x = 9 /\ x' = 10 - 3 + 1)
    \/ (x = 8 /\ x' = (10 - 7) % 3)
    \/ (x = 0 /\ x' = 9)
Inv == x \in {0, 8, 9} /\ (10 - 7 % 3 = 9)
====
