Arbitrary header prose before the TLA+ module header.
Even symbols like 10 / 0 or unmatched "quotes" before ---- MODULE are ignored by TLC!
---- MODULE preamble_nested_comments ----
(* Outer block comment (* nested (* deeply nested *) *) still inside comment! *)
EXTENDS Naturals
VARIABLES s
\* @deadline 2 Ready => Done
Init == s = "init"
Ready == s = "init"
Done == s = "done"
Next == (s = "init" /\ s' = "done") \/ (s = "done" /\ UNCHANGED s)
Inv == s \in {"init", "done"}
====
Trailing prose after ==== is also ignored.
