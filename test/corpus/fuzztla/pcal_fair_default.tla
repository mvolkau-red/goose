---- MODULE pcal_fair_default ----
EXTENDS Naturals
(* --fair algorithm PcalFairDef
variables x, y = 0;
begin
  L1+:
    x := 1;
  L2-:
    y := 1;
end algorithm; *)
Inv == (pc = "L1" => x = defaultInitValue /\ x # "defaultInitValue") /\ (pc = "Done" => x = 1 /\ y = 1)
====
