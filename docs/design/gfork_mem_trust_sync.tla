---- MODULE gfork_mem_trust_sync ----
\* Stage 50C (Macro-2 / 49B): OWASP ASI06 Monotonic Trust Hierarchy & MVReg Conflict Surfacing.
\* Proves: (1) UntrustedTool (tier=0) NEVER enters essential wake pack without explicit cap or receipt;
\*         (2) Concurrent divergent agent claims surface conflict (never silent LWW overwrite);
\*         (3) AST edit strictly invalidates stale cached nodes.
EXTENDS Integers

VARIABLES tier, in_wake, has_cap, has_receipt, stale, conflict_surfaced, writers

vars == <<tier, in_wake, has_cap, has_receipt, stale, conflict_surfaced, writers>>

TypeOK ==
    /\ tier \in 0..3
    /\ in_wake \in BOOLEAN
    /\ has_cap \in BOOLEAN
    /\ has_receipt \in BOOLEAN
    /\ stale \in BOOLEAN
    /\ conflict_surfaced \in BOOLEAN
    /\ writers \in 0..2

Init ==
    /\ tier = 0
    /\ in_wake = FALSE
    /\ has_cap = FALSE
    /\ has_receipt = FALSE
    /\ stale = FALSE
    /\ conflict_surfaced = FALSE
    /\ writers = 0

GrantUserCap ==
    /\ ~has_cap
    /\ has_cap' = TRUE
    /\ UNCHANGED <<tier, in_wake, has_receipt, stale, conflict_surfaced, writers>>

VerifyReceipt ==
    /\ ~has_receipt
    /\ has_receipt' = TRUE
    /\ tier' = 3
    /\ UNCHANGED <<in_wake, has_cap, stale, conflict_surfaced, writers>>

PromoteWithCap ==
    /\ has_cap /\ tier < 2
    /\ tier' = 2
    /\ UNCHANGED <<in_wake, has_cap, has_receipt, stale, conflict_surfaced, writers>>

AddToWake ==
    /\ tier >= 2 /\ ~stale /\ ~in_wake
    /\ in_wake' = TRUE
    /\ UNCHANGED <<tier, has_cap, has_receipt, stale, conflict_surfaced, writers>>

AstEditInvalidate ==
    /\ ~stale
    /\ stale' = TRUE
    /\ in_wake' = FALSE
    /\ UNCHANGED <<tier, has_cap, has_receipt, conflict_surfaced, writers>>

ConcurrentWrite ==
    /\ writers < 2
    /\ writers' = writers + 1
    /\ conflict_surfaced' = IF writers + 1 = 2 THEN TRUE ELSE conflict_surfaced
    /\ UNCHANGED <<tier, in_wake, has_cap, has_receipt, stale>>

Done ==
    /\ stale /\ writers = 2
    /\ UNCHANGED vars

Next ==
    \/ GrantUserCap
    \/ VerifyReceipt
    \/ PromoteWithCap
    \/ AddToWake
    \/ AstEditInvalidate
    \/ ConcurrentWrite
    \/ Done

Spec == Init /\ [][Next]_vars

\* OWASP ASI06: UntrustedTool (tier=0) and SessionDraft (tier=1) NEVER enter wake!
Asi06NoUntrustedWake == in_wake => (tier >= 2 /\ ~stale)
MvRegNoSilentDrop    == (writers = 2) => conflict_surfaced
====
