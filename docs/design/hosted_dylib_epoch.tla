---- MODULE hosted_dylib_epoch ----
\* Stage 50C (Compiler Meta-Refinement / 47A): Hosted Dylib `dlclose` + `setjmp` `pin_state` Epoch Drain.
\* Proves: (1) `dlclose` NEVER unloads code pages while any host thread has an active `pin_state > 0`;
\*         (2) Once `closing = TRUE`, no new host thread can acquire a pin (prevents unload starvation);
\*         (3) `gs_pool_stop` joins all pool workers before `unloaded = TRUE`.
EXTENDS Integers

CONSTANTS MAX_THREADS

VARIABLES pins, pool_workers, closing, unloaded

vars == <<pins, pool_workers, closing, unloaded>>

TypeOK ==
    /\ pins \in 0..MAX_THREADS
    /\ pool_workers \in 0..2
    /\ closing \in BOOLEAN
    /\ unloaded \in BOOLEAN

Init ==
    /\ pins = 0
    /\ pool_workers = 2
    /\ closing = FALSE
    /\ unloaded = FALSE

EnterHostedCall ==
    /\ ~closing /\ ~unloaded
    /\ pins < MAX_THREADS
    /\ pins' = pins + 1
    /\ UNCHANGED <<pool_workers, closing, unloaded>>

ExitHostedCall ==
    /\ pins > 0
    /\ pins' = pins - 1
    /\ UNCHANGED <<pool_workers, closing, unloaded>>

BeginShutdown ==
    /\ ~closing /\ ~unloaded
    /\ closing' = TRUE
    /\ UNCHANGED <<pins, pool_workers, unloaded>>

JoinPoolWorker ==
    /\ closing /\ pool_workers > 0
    /\ pool_workers' = pool_workers - 1
    /\ UNCHANGED <<pins, closing, unloaded>>

CompleteDlclose ==
    /\ closing /\ ~unloaded
    /\ pins = 0 /\ pool_workers = 0
    /\ unloaded' = TRUE
    /\ UNCHANGED <<pins, pool_workers, closing>>

Done ==
    /\ unloaded
    /\ UNCHANGED vars

Next ==
    \/ EnterHostedCall
    \/ ExitHostedCall
    \/ BeginShutdown
    \/ JoinPoolWorker
    \/ CompleteDlclose
    \/ Done

Spec == Init /\ [][Next]_vars

NoUseAfterDlclose == unloaded => (pins = 0 /\ pool_workers = 0 /\ closing)
====
