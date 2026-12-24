---- MODULE gfork_sdlc ----
\* Formal specification of Gfork's Async Multi-Agent SDLC Protocol (Modes C & D):
\*   Lane 1 (Research/Spec Council)  -> MVReg REQ/SPEC/MUTANTS/KILL commits into `gmem`
\*   Lane 2 (Isolated Implementors)  -> Cone-locked git worktrees, IMPL + typed FRICTION
\*   Lane 3 (Independent Verifier)   -> Clean RO worktree (v # impl.agent, mutants=0, fresh spec_hash)
\*   Lane 4 (Async Meta-Learner)     -> Drains FRICTION/REJECT into checks::* / unslop / perf_lesson1:-:
\*   Gate   (sem_merge_3way)         -> Unlocked ONLY by fresh independent VERIFY(PASS) + drained friction.
\*
\* Seeded faults (run via `goose tla audit --faults 'Fault=...' --unfair`):
\*   M_SDLC1_Overwrite      -> LWW overwrites concurrent MVReg write        (killed by NoLostResearch)
\*   M_SDLC2_SelfApprove    -> Self-approval / surviving mutant rubber-stamp (killed by NoUnverifiedMerge)
\*   M_SDLC3_StaleSpecMerge -> Merges v1 verify after researcher amends v2   (killed by NoUnverifiedMerge)
\*   M_SDLC4_ReworkLivelock -> Resets rework counter & omits escalation      (killed by EventuallyResolved)
\*   M_SDLC5_ConeCollision  -> Ignores import-cone worktree lock             (killed by NoConeCollision)
\*   M_SDLC6_WipFlood       -> Bypasses TOC Drum-Buffer-Rope Verifier WIP cap (killed by BoundedWipRope)
EXTENDS Naturals, FiniteSets

CONSTANTS MaxVer, MaxRework, MaxLessons, MaxVerifyWip, Fault

Reqs   == {1, 2}
Cones  == {1, 2}
Faults == {"none", "M_SDLC1_Overwrite", "M_SDLC2_SelfApprove", "M_SDLC3_StaleSpecMerge", "M_SDLC4_ReworkLivelock", "M_SDLC5_ConeCollision", "M_SDLC6_WipFlood"}
ASSUME Fault \in Faults /\ MaxVer = 2 /\ MaxRework >= 1 /\ MaxLessons >= 1 /\ MaxVerifyWip >= 1

Statuses == {"Draft", "Contracted", "Claimed", "ImplSubmitted", "Verified", "Merged", "Rejected", "Killed"}

\* Deterministic Merkle-style hash over reconciled MVReg version set S \subseteq {1, 2}:
\* {1} -> 1, {2} -> 2, {1, 2} -> 3 (strictly distinct from both 1 and 2 regardless of arrival order!).
SpecHashOf(S) ==
    IF S = {1} THEN 1
    ELSE IF S = {2} THEN 2
    ELSE IF S = {1, 2} THEN 3
    ELSE 0

VARIABLES
    reqs,               \* [r \in Reqs |-> Status]
    req_ver,            \* [r \in Reqs |-> [active |-> 0..3, mv |-> SUBSET 1..MaxVer, acked |-> SUBSET 1..MaxVer]]
    researcher_writes,  \* [r \in Reqs |-> SUBSET 1..MaxVer] monotonic history of all researcher writes
    impl_receipts,      \* [r \in Reqs |-> [commit, spec_hash, agent, had_friction, had_reject]]
    verify_receipts,    \* [r \in Reqs |-> [commit, spec_hash, verifier, verdict, mutants_survived]]
    friction_queue,     \* [r \in Reqs |-> SUBSET {"FRICTION", "REJECT"}]
    meta_lessons,       \* 0..MaxLessons rules distilled by Lane 4
    worktree_lock,      \* [c \in Cones |-> 0..2] (0 = free, r = locked by req r)
    req_cone,           \* [r \in Reqs |-> SUBSET Cones] (assigned on initial draft: {1},{1} overlap or {1},{2} Mode D)
    rework              \* [r \in Reqs |-> 0..(MaxRework + 1)] rework count per requirement

vars == <<reqs, req_ver, researcher_writes, impl_receipts, verify_receipts,
          friction_queue, meta_lessons, worktree_lock, req_cone, rework>>

Init ==
    /\ reqs              = [r \in Reqs |-> "Draft"]
    /\ req_ver           = [r \in Reqs |-> [active |-> 0, mv |-> {}, acked |-> {}]]
    /\ researcher_writes = [r \in Reqs |-> {}]
    /\ impl_receipts     = [r \in Reqs |-> [commit |-> 0, spec_hash |-> 0, agent |-> 0, had_friction |-> FALSE, had_reject |-> FALSE]]
    /\ verify_receipts   = [r \in Reqs |-> [commit |-> 0, spec_hash |-> 0, verifier |-> 0, verdict |-> "NONE", mutants_survived |-> 0]]
    /\ friction_queue    = [r \in Reqs |-> {}]
    /\ meta_lessons      = 0
    /\ worktree_lock     = [c \in Cones |-> 0]
    /\ req_cone          = [r \in Reqs |-> {}]
    /\ rework            = [r \in Reqs |-> 0]

-----------------------------------------------------------------------------
\* Lane 1: Research / Spec Council (MVReg writes, reconciliation, empirical KILL)

ResearchWrite(r, v) ==
    /\ reqs[r] \notin {"Merged", "Killed"}
    /\ v \in 1..MaxVer
    /\ v \notin researcher_writes[r]
    /\ LET cone_opts == IF req_cone[r] # {} THEN {req_cone[r]}
                        ELSE IF r = 1 THEN {{1}}
                        ELSE {{1}, {2}}
       IN \E cset \in cone_opts :
            /\ req_cone'          = [req_cone EXCEPT ![r] = cset]
            /\ researcher_writes' = [researcher_writes EXCEPT ![r] = @ \cup {v}]
            /\ req_ver'           = [req_ver EXCEPT ![r].mv =
                                       IF Fault = "M_SDLC1_Overwrite" THEN {v} ELSE (@ \cup {v})]
            /\ UNCHANGED <<reqs, impl_receipts, verify_receipts, friction_queue,
                           meta_lessons, worktree_lock, rework>>

\* Reconciles pending MVReg sibling set into canonical spec_hash (advancing Draft -> Contracted).
ReconcileContract(r) ==
    /\ reqs[r] \notin {"Merged", "Killed"}
    /\ req_ver[r].mv # {}
    /\ LET new_acked == req_ver[r].acked \cup req_ver[r].mv
           new_hash  == SpecHashOf(new_acked)
       IN /\ req_ver' = [req_ver EXCEPT ![r] = [active |-> new_hash, mv |-> {}, acked |-> new_acked]]
          /\ reqs'    = [reqs EXCEPT ![r] = IF @ = "Draft" THEN "Contracted" ELSE @]
    /\ UNCHANGED <<researcher_writes, impl_receipts, verify_receipts, friction_queue,
                   meta_lessons, worktree_lock, req_cone, rework>>

\* User cherry-pick skip / early draft prune: Draft -> Killed without ever exposing to ClaimReq!
DraftSkip(r) ==
    /\ reqs[r] = "Draft"
    /\ req_ver[r].mv # {}
    /\ LET new_acked == req_ver[r].acked \cup req_ver[r].mv
       IN /\ req_ver' = [req_ver EXCEPT ![r] = [active |-> 0, mv |-> {}, acked |-> new_acked]]
          /\ reqs'    = [reqs EXCEPT ![r] = "Killed"]
    /\ UNCHANGED <<researcher_writes, impl_receipts, verify_receipts, friction_queue,
                   meta_lessons, worktree_lock, req_cone, rework>>

\* Empirical kill gate (e.g. Hetzner probe kills requirement before implementation).
ResearchKill(r) ==
    /\ reqs[r] = "Contracted"
    /\ req_ver[r].mv = {}
    /\ friction_queue[r] = {}
    /\ reqs' = [reqs EXCEPT ![r] = "Killed"]
    /\ UNCHANGED <<req_ver, researcher_writes, impl_receipts, verify_receipts,
                   friction_queue, meta_lessons, worktree_lock, req_cone, rework>>

-----------------------------------------------------------------------------
\* Lane 2: Isolated Implementors (Cone-locked worktrees, IMPL + typed FRICTION)

ClaimReq(r) ==
    /\ reqs[r] = "Contracted"
    /\ req_ver[r].active > 0
    /\ req_ver[r].mv = {}
    /\ (Fault = "M_SDLC5_ConeCollision" \/ (\A c \in req_cone[r] : worktree_lock[c] = 0))
    /\ reqs'          = [reqs EXCEPT ![r] = "Claimed"]
    /\ worktree_lock' = [c \in Cones |-> IF c \in req_cone[r] THEN r ELSE worktree_lock[c]]
    /\ impl_receipts' = [impl_receipts EXCEPT ![r] =
                           [commit |-> @.commit, spec_hash |-> req_ver[r].active,
                            agent |-> r, had_friction |-> FALSE, had_reject |-> @.had_reject]]
    /\ UNCHANGED <<req_ver, researcher_writes, verify_receipts, friction_queue,
                   meta_lessons, req_cone, rework>>

\* Typed FRICTION receipt emitted at most once per implementation attempt (never edits plan .md!).
EmitFriction(r) ==
    /\ reqs[r] = "Claimed"
    /\ ~impl_receipts[r].had_friction
    /\ impl_receipts'  = [impl_receipts EXCEPT ![r].had_friction = TRUE]
    /\ friction_queue' = [friction_queue EXCEPT ![r] = @ \cup {"FRICTION"}]
    /\ UNCHANGED <<reqs, req_ver, researcher_writes, verify_receipts,
                   meta_lessons, worktree_lock, req_cone, rework>>

SubmitImpl(r) ==
    /\ reqs[r] = "Claimed"
    /\ (Fault = "M_SDLC6_WipFlood" \/ Cardinality({q \in Reqs : reqs[q] = "ImplSubmitted"}) < MaxVerifyWip)
    /\ reqs'          = [reqs EXCEPT ![r] = "ImplSubmitted"]
    /\ impl_receipts' = [impl_receipts EXCEPT ![r].commit =
                           IF @ < MaxRework + 1 THEN @ + 1 ELSE @]
    /\ UNCHANGED <<req_ver, researcher_writes, verify_receipts, friction_queue,
                   meta_lessons, worktree_lock, req_cone, rework>>

-----------------------------------------------------------------------------
\* Lane 3: Independent Verifier + VOPR/SIGKILL/Mutant Gatekeeper (verifier ID = 3 # agent \in {1,2})

VerifyPass(r) ==
    /\ reqs[r] = "ImplSubmitted"
    /\ impl_receipts[r].spec_hash = req_ver[r].active
    /\ LET ver_id == IF Fault = "M_SDLC2_SelfApprove" THEN impl_receipts[r].agent ELSE 3
           muts   == IF Fault = "M_SDLC2_SelfApprove" THEN 1 ELSE 0
       IN /\ verify_receipts' = [verify_receipts EXCEPT ![r] =
                [commit |-> impl_receipts[r].commit,
                 spec_hash |-> impl_receipts[r].spec_hash,
                 verifier |-> ver_id, verdict |-> "PASS", mutants_survived |-> muts]]
          /\ reqs' = [reqs EXCEPT ![r] = "Verified"]
    /\ UNCHANGED <<req_ver, researcher_writes, impl_receipts, friction_queue,
                   meta_lessons, worktree_lock, req_cone, rework>>

\* Rejects failing impl OR invalidates a Verified impl made stale by a mid-flight researcher amendment.
VerifyReject(r) ==
    /\ reqs[r] = "ImplSubmitted"
       \/ (reqs[r] = "Verified" /\ impl_receipts[r].spec_hash # req_ver[r].active)
    /\ reqs'           = [reqs EXCEPT ![r] = "Rejected"]
    /\ rework'         = [rework EXCEPT ![r] = IF @ < MaxRework THEN @ + 1 ELSE @]
    /\ friction_queue' = [friction_queue EXCEPT ![r] = @ \cup {"REJECT"}]
    /\ worktree_lock'  = [c \in Cones |-> IF worktree_lock[c] = r THEN 0 ELSE worktree_lock[c]]
    /\ impl_receipts'  = [impl_receipts EXCEPT ![r].had_reject = TRUE]
    /\ verify_receipts' = [verify_receipts EXCEPT ![r] =
         [commit |-> impl_receipts[r].commit,
          spec_hash |-> impl_receipts[r].spec_hash,
          verifier |-> 3, verdict |-> "REJECT", mutants_survived |-> 1]]
    /\ UNCHANGED <<req_ver, researcher_writes, meta_lessons, req_cone>>

-----------------------------------------------------------------------------
\* Lane 4: Async Meta-Learner / Semantic Compressor + Rework / Escalation / sem_merge Gate

MetaLearnAndRoute(r) ==
    /\ friction_queue[r] # {}
    /\ friction_queue' = [friction_queue EXCEPT ![r] = {}]
    /\ meta_lessons'   = IF meta_lessons < MaxLessons THEN meta_lessons + 1 ELSE meta_lessons
    /\ UNCHANGED <<reqs, req_ver, researcher_writes, impl_receipts, verify_receipts,
                   worktree_lock, req_cone, rework>>

ReworkClaim(r) ==
    /\ reqs[r] = "Rejected"
    /\ friction_queue[r] = {}
    /\ req_ver[r].mv = {}
    /\ (Fault = "M_SDLC4_ReworkLivelock" \/ rework[r] < MaxRework)
    /\ (Fault = "M_SDLC5_ConeCollision"  \/ (\A c \in req_cone[r] : worktree_lock[c] = 0))
    /\ reqs'          = [reqs EXCEPT ![r] = "Claimed"]
    /\ worktree_lock' = [c \in Cones |-> IF c \in req_cone[r] THEN r ELSE worktree_lock[c]]
    /\ impl_receipts' = [impl_receipts EXCEPT ![r] =
                           [commit |-> @.commit, spec_hash |-> req_ver[r].active,
                            agent |-> r, had_friction |-> FALSE, had_reject |-> @.had_reject]]
    /\ rework'        = [rework EXCEPT ![r] =
                           IF Fault = "M_SDLC4_ReworkLivelock" /\ @ = MaxRework
                           THEN MaxRework - 1 ELSE @]
    /\ UNCHANGED <<req_ver, researcher_writes, verify_receipts, friction_queue,
                   meta_lessons, req_cone>>

\* Rework budget exhausted -> escalates to Judge/Researcher to Kill/Re-scope (prevents LLM loops!).
EscalateKill(r) ==
    /\ reqs[r] = "Rejected"
    /\ rework[r] = MaxRework
    /\ Fault # "M_SDLC4_ReworkLivelock"
    /\ friction_queue[r] = {}
    /\ req_ver[r].mv = {}
    /\ reqs' = [reqs EXCEPT ![r] = "Killed"]
    /\ UNCHANGED <<req_ver, researcher_writes, impl_receipts, verify_receipts,
                   friction_queue, meta_lessons, worktree_lock, req_cone, rework>>

\* ONLY fresh independent VERIFY(PASS) + drained friction + reconciled MVReg unlocks sem_merge!
SemMerge(r) ==
    /\ reqs[r] = "Verified"
    /\ friction_queue[r] = {}
    /\ req_ver[r].mv = {}
    /\ (Fault = "M_SDLC3_StaleSpecMerge" \/ (impl_receipts[r].spec_hash = req_ver[r].active))
    /\ reqs'          = [reqs EXCEPT ![r] = "Merged"]
    /\ worktree_lock' = [c \in Cones |-> IF worktree_lock[c] = r THEN 0 ELSE worktree_lock[c]]
    /\ UNCHANGED <<req_ver, researcher_writes, impl_receipts, verify_receipts,
                   friction_queue, meta_lessons, req_cone, rework>>

DoneStutter ==
    /\ \A r \in Reqs : reqs[r] \in {"Merged", "Killed"} /\ friction_queue[r] = {}
    /\ UNCHANGED vars

Next ==
    \/ \E r \in Reqs, v \in 1..MaxVer : ResearchWrite(r, v)
    \/ \E r \in Reqs :
         \/ ReconcileContract(r)
         \/ DraftSkip(r)
         \/ ResearchKill(r)
         \/ ClaimReq(r)
         \/ EmitFriction(r)
         \/ SubmitImpl(r)
         \/ VerifyPass(r)
         \/ VerifyReject(r)
         \/ MetaLearnAndRoute(r)
         \/ ReworkClaim(r)
         \/ EscalateKill(r)
         \/ SemMerge(r)
    \/ DoneStutter

Spec ==
    /\ Init
    /\ [][Next]_vars
    /\ \A r \in Reqs :
         /\ WF_vars(ReconcileContract(r))
         /\ WF_vars(MetaLearnAndRoute(r))
         /\ WF_vars(ClaimReq(r) \/ ResearchKill(r))
         /\ WF_vars(SubmitImpl(r))
         /\ WF_vars(VerifyPass(r) \/ VerifyReject(r))
         /\ WF_vars(SemMerge(r))
         /\ WF_vars(ReworkClaim(r) \/ EscalateKill(r))

-----------------------------------------------------------------------------
\* Safety Invariants

TypeOK ==
    /\ \A r \in Reqs :
         /\ reqs[r] \in Statuses
         /\ req_ver[r].active \in 0..3
         /\ req_ver[r].mv \subseteq 1..MaxVer
         /\ req_ver[r].acked \subseteq 1..MaxVer
         /\ researcher_writes[r] \subseteq 1..MaxVer
         /\ impl_receipts[r].commit \in 0..(MaxRework + 1)
         /\ impl_receipts[r].spec_hash \in 0..3
         /\ impl_receipts[r].agent \in {0} \cup Reqs
         /\ impl_receipts[r].had_friction \in BOOLEAN
         /\ impl_receipts[r].had_reject \in BOOLEAN
         /\ verify_receipts[r].verdict \in {"NONE", "PASS", "REJECT"}
         /\ friction_queue[r] \subseteq {"FRICTION", "REJECT"}
         /\ req_cone[r] \subseteq Cones
         /\ rework[r] \in 0..(MaxRework + 1)
    /\ \A c \in Cones : worktree_lock[c] \in {0} \cup Reqs
    /\ meta_lessons \in 0..MaxLessons

\* 1. MVReg union monotonicity: no concurrent researcher write is ever silently dropped.
NoLostResearch ==
    \A r \in Reqs : researcher_writes[r] \subseteq (req_ver[r].mv \cup req_ver[r].acked)

\* 2. Independent, fresh, zero-mutant VERIFY(PASS) required before sem_merge.
NoUnverifiedMerge ==
    \A r \in Reqs :
        (reqs[r] = "Merged") =>
            /\ verify_receipts[r].commit = impl_receipts[r].commit
            /\ verify_receipts[r].spec_hash = req_ver[r].active
            /\ verify_receipts[r].verdict = "PASS"
            /\ verify_receipts[r].mutants_survived = 0
            /\ verify_receipts[r].verifier # impl_receipts[r].agent

\* 3. Every FRICTION / REJECT is routed to Researcher / Meta-Learner before close.
NoSilentFriction ==
    \A r \in Reqs :
        /\ (reqs[r] \in {"Merged", "Killed"}) => (friction_queue[r] = {})
        /\ (reqs[r] = "Merged" /\ impl_receipts[r].had_reject)
           => (meta_lessons > 0)

\* 4. Disjoint file-cone ownership across concurrent active worktrees (Mode D safety).
NoConeCollision ==
    \A r1 \in Reqs, r2 \in Reqs :
        (r1 # r2 /\ reqs[r1] \in {"Claimed", "ImplSubmitted", "Verified"}
                 /\ reqs[r2] \in {"Claimed", "ImplSubmitted", "Verified"})
        => (req_cone[r1] \cap req_cone[r2] = {})

LockConsistent ==
    \A r \in Reqs :
        (reqs[r] \in {"Claimed", "ImplSubmitted", "Verified"})
        => (\A c \in req_cone[r] : worktree_lock[c] = r)

\* 5. Bounded rework prevents unbounded LLM retry loops.
BoundedRework ==
    \A r \in Reqs :
        /\ rework[r] <= MaxRework
        /\ (reqs[r] = "Claimed" => rework[r] < MaxRework)

\* 6. Goldratt TOC Drum-Buffer-Rope: unverified WIP never floods the Verifier Drum.
BoundedWipRope ==
    Cardinality({q \in Reqs : reqs[q] = "ImplSubmitted"}) <= MaxVerifyWip

\* Liveness: Every Contracted requirement eventually reaches Merged or Killed.
EventuallyResolved ==
    \A r \in Reqs : (reqs[r] = "Contracted") ~> (reqs[r] \in {"Merged", "Killed"})

-----------------------------------------------------------------------------
\* Anti-Vacuity Reachability Witnesses (`goose tla audit` verifies 8/8 reached!)

\* @sometimes
BothMerged == \A r \in Reqs : reqs[r] = "Merged"
\* @sometimes
ReqKilled == \E r \in Reqs : reqs[r] = "Killed"
\* @sometimes
DraftSkipped == \E r \in Reqs : reqs[r] = "Killed" /\ req_ver[r].active = 0
\* @sometimes
MvRegConflictSurfaced == \E r \in Reqs : Cardinality(req_ver[r].mv) = 2
\* @sometimes
ModeDConcurrentDisjoint == reqs[1] = "Claimed" /\ reqs[2] = "Claimed"
\* @sometimes
FrictionRoutedToMeta == meta_lessons > 0 /\ (\E r \in Reqs : reqs[r] = "Merged")
\* @sometimes
ReworkRecovered == \E r \in Reqs : rework[r] >= 1 /\ reqs[r] = "Merged"
\* @sometimes
EscalationTriggered == \E r \in Reqs : rework[r] = MaxRework /\ reqs[r] = "Killed"
====
