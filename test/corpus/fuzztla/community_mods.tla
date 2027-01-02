---- MODULE community_mods ----
EXTENDS Naturals, Sequences, FiniteSets, Bags, BagsExt, FiniteSetsExt, SequencesExt, TLCExt
VARIABLES ok
IsEven(n) == n % 2 = 0
AddOp(a, b) == a + b
Init ==
    /\ ok = FALSE
    /\ TLCNoOp(42) = 42
    /\ SumBag(BagAdd(BagAdd(SetToBag({2, 3}), 2), 5)) = 12
    /\ SumBag(BagRemove(BagAdd(SetToBag({2, 3}), 2), 2)) = 5
    /\ SumBag(BagRemoveAll(BagAdd(SetToBag({2, 3}), 2), 2)) = 3
    /\ Cardinality(Ksubsets({1, 2, 3, 4}, 2)) = 6
    /\ Quantify({1, 2, 3, 4, 5}, IsEven) = 2
    /\ ReduceSet(AddOp, {1, 2, 3, 4}, 0) = 10
    /\ Snoc(<<1, 2>>, 3) = <<1, 2, 3>>
    /\ IsPrefix(<<1, 2>>, <<1, 2, 3>>)
    /\ IsSuffix(<<2, 3>>, <<1, 2, 3>>)
    /\ Remove(<<1, 2, 1, 3>>, 1) = <<2, 3>>
    /\ ReplaceAt(<<1, 2, 3>>, 2, 9) = <<1, 9, 3>>
    /\ Len(SetToSeq({10, 20})) = 2
Next == ok' = TRUE
Inv == ok \in BOOLEAN
====
