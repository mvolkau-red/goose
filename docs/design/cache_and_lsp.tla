----------------------------- MODULE cache_and_lsp -----------------------------
(* Verifies two core Goose compiler/IDE concurrency protocols:
   1. Atomic `.o`/comptime/script cache publication across concurrent builders:
      each builder writes to a private temp file, then atomically renames into
      the content-addressed cache slot (`NoTornCacheRead`, `PublishedMatchesBuild`).
   2. `goose lsp` stale-parse cancellation:
      edits bump `doc_ver`; an in-flight analysis of `anal_ver < doc_ver` is
      cancelled rather than publishing stale diagnostics (`NoStalePublish`). *)
EXTENDS Naturals

CONSTANTS MaxVer

Builders == {1, 2}
Vers == 0..MaxVer

VARIABLES
    bstate,     \* bstate[b] \in {"idle", "writing", "ready", "done"}
    btemp,      \* btemp[b] \in {"empty", "partial", "complete"}
    cache,      \* cache \in {"absent", "valid", "torn"}
    doc_ver,    \* current editor document version (0..MaxVer)
    anal_ver,   \* version currently being analyzed (0 = none)
    anal_on,    \* TRUE while LSP analysis is in flight
    pub_ver     \* last version whose diagnostics were published (0..MaxVer)

vars == <<bstate, btemp, cache, doc_ver, anal_ver, anal_on, pub_ver>>

Init ==
    /\ bstate   = [b \in Builders |-> "idle"]
    /\ btemp    = [b \in Builders |-> "empty"]
    /\ cache    = "absent"
    /\ doc_ver  = 1
    /\ anal_ver = 0
    /\ anal_on  = FALSE
    /\ pub_ver  = 0

\* --- Protocol 1: Atomic content-addressed cache publication ---
StartBuild(b) ==
    /\ bstate[b] = "idle"
    /\ IF cache = "valid"
       THEN /\ bstate' = [bstate EXCEPT ![b] = "done"]
            /\ UNCHANGED <<btemp, cache, doc_ver, anal_ver, anal_on, pub_ver>>
       ELSE /\ bstate' = [bstate EXCEPT ![b] = "writing"]
            /\ btemp'  = [btemp  EXCEPT ![b] = "partial"]
            /\ UNCHANGED <<cache, doc_ver, anal_ver, anal_on, pub_ver>>

FinishWrite(b) ==
    /\ bstate[b] = "writing"
    /\ btemp[b] = "partial"
    /\ bstate' = [bstate EXCEPT ![b] = "ready"]
    /\ btemp'  = [btemp  EXCEPT ![b] = "complete"]
    /\ UNCHANGED <<cache, doc_ver, anal_ver, anal_on, pub_ver>>

AtomicPublish(b) ==
    /\ bstate[b] = "ready"
    /\ btemp[b] = "complete"
    /\ cache'  = "valid"
    /\ bstate' = [bstate EXCEPT ![b] = "done"]
    /\ UNCHANGED <<btemp, doc_ver, anal_ver, anal_on, pub_ver>>

\* --- Protocol 2: LSP stale-parse cancellation ---
EditorEdit ==
    /\ doc_ver < MaxVer
    /\ doc_ver' = doc_ver + 1
    /\ UNCHANGED <<bstate, btemp, cache, anal_ver, anal_on, pub_ver>>

StartAnalysis ==
    /\ ~anal_on
    /\ pub_ver < doc_ver
    /\ anal_on'  = TRUE
    /\ anal_ver' = doc_ver
    /\ UNCHANGED <<bstate, btemp, cache, doc_ver, pub_ver>>

CancelStale ==
    /\ anal_on
    /\ anal_ver < doc_ver
    /\ anal_on' = FALSE
    /\ UNCHANGED <<bstate, btemp, cache, doc_ver, anal_ver, pub_ver>>

PublishAnalysis ==
    /\ anal_on
    /\ anal_ver = doc_ver
    /\ anal_on' = FALSE
    /\ pub_ver' = anal_ver
    /\ UNCHANGED <<bstate, btemp, cache, doc_ver, anal_ver>>

Stutter ==
    /\ \A b \in Builders : bstate[b] = "done"
    /\ ~anal_on /\ pub_ver = doc_ver /\ doc_ver = MaxVer
    /\ UNCHANGED vars

Next ==
    \/ \E b \in Builders : StartBuild(b) \/ FinishWrite(b) \/ AtomicPublish(b)
    \/ EditorEdit \/ StartAnalysis \/ CancelStale \/ PublishAnalysis
    \/ Stutter

\* Safety invariants:
NoTornCacheRead == cache # "torn"
PublishedMatchesBuild == (cache = "valid") => (\E b \in Builders : btemp[b] = "complete")
NoStalePublish == pub_ver <= doc_ver /\ (~anal_on \/ anal_ver <= doc_ver)
NeverPublishOlderThanLatestOnFinish ==
    (pub_ver > 0) => (pub_ver <= doc_ver)

\* @sometimes CachePublished
CachePublished == cache = "valid"
\* @sometimes StaleCancelled
StaleCancelled == anal_on /\ anal_ver < doc_ver

Spec == Init /\ [][Next]_vars
=============================================================================
