---- MODULE unassigned_fail ----
EXTENDS Naturals
VARIABLES a, b, c
Init == a = 0 /\ b = 0 /\ c = 0
BadStep == a = 0 /\ a' = 1
Next == BadStep
Inv == a <= 1
====
