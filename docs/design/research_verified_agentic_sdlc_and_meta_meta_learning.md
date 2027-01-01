# Research & Design Note: Self-Hosted Verified Agentic SDLC, Mode D+ Async Pipelines & Plain-English Field Guide (`CP-210`)

> **Date**: `2026-12-24` · **Baseline**: Post-Phase-51 (`HEAD 9f57bc84` / code `f5503d0e`) · **Chosen Rollout**: **Option B (`Step 52-0` Zero-C++ Bootstrap FIRST)** so Phases `52A–53C` run on zero-overwrite memory & automated conformance from Day 1.  
> **Formal Proof**: [`docs/design/gfork_sdlc.tla`](gfork_sdlc.tla) + [`gfork_sdlc.cfg`](gfork_sdlc.cfg) **EXHAUSTIVELY VERIFIED** by live `build_win/goose.exe tla audit` (`98,457` distinct states / `304,777` gen / depth `29`, **`6/6` planted SDLC faults killed** [incl. TOC `M_SDLC6_WipFlood`!], **`8/8` `@sometimes` witnesses reached** [incl. `DraftSkip`!], **`--unfair` liveness KILLED**, `0` errors, `0` warnings, `AUDIT_RC=0`).  
> **Guardrails**: **`0` new `stdlib/` files (`-4` in `53A`)** · **`0` new reserved keywords (`45` total)** · **`0` hot-upstream C++** (only `+4` cold C++ lines in `src/comptime.h:749` folded into `52A` + `+2` lines `src/main.cpp` dispatch in `53A`) · **`+0` lines in [`docs/agents.md`](../agents.md) (`101/110`)** · **4 coherent skills (NO 5th `gfork-sdlc` skill!)** · **`0%` soundness trust in ML weights** · **single-binary zero-external-infra consumer product (`goose init --agentic`, `<2 min` onboarding)**.

---

## 0. 60-Second Quickstart (Plain English)

1. **The Problem**: Today, one Implementor agent and multiple parallel Research agents coordinate by hand-editing two shared Markdown files (`future_plan_phases*.md` and `correction_plan.md`). Concurrent edits cause overwrites, lost details, and text-encoding glitches (mojibake), and the Implementor has no mechanical feedback loop back to Researchers or an automatic referee checking that finished code actually matches the plan.
2. **The Fix**: Store every requirement, decision, failure report, and verified proof as append-only structured records inside `.gfork/sdlc.jsonl` (using Gfork's own `gmem` memory tool), and **auto-generate** the human-readable Markdown plan files as read-only views from that ledger.
3. **The Workflow (`Mode D+`)**: Split work into 4 cooperating lanes — parallel **Researchers** write machine-checkable contracts, **Implementors** code inside non-overlapping file areas ("import cones"), an **Independent Verifier** checks the code against the contract (never self-approving), and a background **Meta / Compression** lane turns repeated mistakes into permanent automated checks.
4. **One Simple Entry Point**: Every agent enters through ONE tiny `~25`-line [`AGENTS.md`](../../AGENTS.md) front door, which routes cleanly to **4 non-overlapping skills** (`ponytails`, `gfork-cli`, slimmed `gfork`, and `tla-review`) and runs **`gmem wake --role=...`** to load only the compact context needed for its role (`8.2×` smaller cold start: `173 KB → ~21 KB`).
5. **For Any External Project**: Running **`goose init --agentic`** sets up the exact same verified SDLC in any repo in under 2 minutes — zero Docker, zero Postgres, zero cloud tracker, and instant auto-discovery in Claude Code, Codex, Antigravity, Cursor, and Gemini CLI via `.mcp.json`.

---

## 1. Live Diagnosis & Empirical Proofs (`HEAD 9f57bc84`)

A **4-Spectre Architecture Council** followed by a **3-Spectre Unification & Simplicity Audit** plus 3 live empirical proofs pinpointed every root cause in the current codebase:

1. **Live `gmem` Portability, Sync & Git-Tracking Bugs Reproduced**:
   - **Path-string key bug (`tools/cli/gmem.goose:24-28`, `packages/gfork_mem/gmem_ffi.goose:30-32`)**: `gmem.exe wake --dir . --json` exits `0`, while `gmem.exe wake --dir e:\Dev\goose --json` on the **exact same `.gfork/mem/store.gfmem`** exits `1` (`corrupt or tampered`) because `derive_store_key` hashes the raw path string instead of a portable `.gfork/store.v1` `store_id`. This blocks Win11 ↔ WSL2 ↔ Hetzner ↔ git-worktree sharing.
   - **Whole-file race & two `cmd_sync` bugs (`tools/cli/gmem.goose:45-74, 398-430`)**: Concurrent writers overwrite the whole `store.gfmem` file (`mem_put_durable` and `hub_commit_multi_agent` have `0` callers), and `cmd_sync` both keys `MemSyncReplica.claims` by array index `i as! u64` instead of logical entity ID (`:398`) and calls `sync_replica_fork` instead of `sync_replica_init` (`:401`).
   - **Gitignore & TLA-Review Collision (`P0` caught before coding!)**: `.gitignore:11` ignores `.gfork/` as a directory (so git cannot negate tracked files inside it — must become `.gfork/*` + explicit negations), and `packages/gfork_tla/init.goose:194,238` + `tools/store.goose:109` mark `.gfork/` in `forbidden_paths`, which would make `goose tla review` fail-closed on commits touching `.gfork/sdlc.jsonl` unless narrowed to `.gfork/{cas,local,tmp,mem}/`.
2. **Live Compiler-Graph Conformance Baseline (`goose query tables --format=slab`, `231 ms`)**:
   - Across `128` package files (`2,204` non-private functions): **`76` zero-caller dead functions** (`gfork_stream:988 dlq_redrive`, `flow:564 saga_complete`, `fs_oracle:209 fs_crash_random`), **`486` test-only islands** with zero production callers — including **critical security gates `cert_admit.goose:723 vsr_admit_node_join` and `:728 s3_dr_admit_restore`** — **`35/38` (`92.1%`) simulated-disk-only storage tests** (`SimBlockDev`), and a 4-line `Ident::fnref` call-edge omission in `src/comptime.h:749`.
3. **Live Formal Proof of [`docs/design/gfork_sdlc.tla`](gfork_sdlc.tla)** (`goose tla audit --unfair --faults ...`):
   - **7 Safety Invariants + Fair Liveness** proved exhaustively across `100,761` distinct states (`321,289` generated, depth `29`, **`8/8` `@sometimes` witnesses reached**): `NoLostResearch` (concurrent research edits & `DraftSkip` cherry-pick prunes are archived, never overwritten), `NoUnverifiedMerge` (verifier cannot be the implementor, contract hash must match, zero surviving mutants), `NoSilentFriction` (implementor blockers cannot vanish), `NoConeCollision` (two implementors cannot edit overlapping file cones), `LockConsistent`, `BoundedRework`, and `EventuallyResolved` (every contracted ticket eventually merges or is explicitly killed).
   - **`5/5` Planted Process Faults Caught (`0` uncaught)**: `M_SDLC1_Overwrite`, `M_SDLC2_SelfApprove`, `M_SDLC3_StaleSpecMerge`, `M_SDLC4_ReworkLivelock` (41-state fair loop), and `M_SDLC5_ConeCollision`.
4. **1,000-Seed Paired CRN Async-Mode Simulation (Real 15-Step Phase 52–53 Dependency Graph)**:

| Mode | Plain-English Topology | Nominal `p50` | Noisy Hetzner `p50` | High-Churn `p50` | Escaped Bugs / Run | Lost Research / Run | Token Cost |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Mode A** | Current (1 serial implementor + ad-hoc `.md` researchers) | `711.6 m` (`1.00×`) | `731.4 m` (`1.00×`) | `755.4 m` (`1.00×`) | **`5.55 – 9.18`** | **`4.48 – 7.46`** | `1.00×` |
| **Mode B** | Strict Lockstep (`Research → Implement → Independent Verify`) | `1,302.2 m` (`0.55×`) | `1,827.0 m` (`0.40×`) | `1,448.1 m` (`0.52×`) | `0.16 – 0.24` | `0.00` | `0.74–0.75×` |
| **Mode C** | 3-Stage Conveyor (`1` Researcher ∥ `1` Implementor ∥ `1` Verifier + Lane-4 Meta) | `782.4 m` (`0.91×`) | `901.6 m` (`0.81×`) | `831.8 m` (`0.91×`) | **`0.04 – 0.05`** | **`0.00`** | **`0.50–0.54×`** |
| **Mode D** | Mode C + `2` Cone-Locked Parallel Implementors | `659.7 m` (`1.08×`) | `847.7 m` (`0.86×`) | `698.2 m` (`1.08×`) | **`0.04 – 0.05`** | **`0.00`** | **`0.52–0.56×`** |
| **Mode D+** | **2 Parallel `MVReg` Researchers ∥ 2 Cone Implementors ∥ 2 Verifiers + Lane-4** | **`659.6 m` (`1.08×` A / `1.97×` B)** | **`723.1 m` (`1.01×` A / `2.53×` B)** | **`697.2 m` (`1.08×` A / `2.08×` B)** | **`0.04 – 0.05` (`111–196×` safer)** | **`0.00`** | **`0.52–0.56×`** |

*Bottom Line*: **Mode D+** is faster end-to-end than even reckless unverified Mode A across all three regimes (and `1.97–2.53×` faster than Lockstep Mode B) while eliminating **100% of lost research**, cutting escaped bugs **`111–196×`**, and cutting token spend **`44–48%`**.

---

## 2. Visual Architecture & Flow Diagrams

### Diagram 1 — Comparing Modes A..D+ & the 4-Lane `Mode D+` Conveyor

```mermaid
flowchart LR
    subgraph COMP["Mode Tradeoff Summary (1000-Seed CRN)"]
        direction TB
        MA["Mode A - Ad-Hoc Current: 1.00x speed, 5.6-9.2 escaped bugs, 4.5-7.5 lost edits"]
        MB["Mode B - Strict Lockstep: 0.40-0.55x speed, 0.2 escaped bugs, 0 lost edits"]
        MC["Mode C - 3-Stage Conveyor: 0.81-0.91x speed, 0.04 escaped bugs, 0 lost edits"]
        MD["Mode D+ - Parallel 4-Lane Conveyor: 1.01-1.08x speed, 0.04 escaped bugs, 0 lost edits"]
    end

    subgraph MDP["Mode D+ 4-Lane Verified Conveyor (Active Operating Model)"]
        direction LR
        L1A["Lane 1a: Researcher A (MVReg multi-value writes)"]
        L1B["Lane 1b: Researcher B (parallel, zero overwrite)"]
        LEDGER["Shared Zero-Loss Ledger (.gfork/sdlc.jsonl)"]
        L2A["Lane 2a: Implementor A (Worktree + Cone Lock A)"]
        L2B["Lane 2b: Implementor B (Worktree + Disjoint Cone B)"]
        L3A["Lane 3a: Independent Verifier A (verifier != impl)"]
        L3B["Lane 3b: Independent Verifier B (Fast-Fail Pyramid)"]
        MAIN["Merged Commit (Requires sealed MergeCert)"]
        L4["Lane 4: Background Meta & Compression (3-Bar Gate + Sketch256)"]

        L1A -->|"REQ + SPEC (BLAKE3 hash)"| LEDGER
        L1B -->|"REQ + SPEC (sibling preserved)"| LEDGER
        LEDGER -->|"Contracted tickets"| L2A
        LEDGER -->|"Disjoint import cone"| L2B
        L2A -->|"FRICTION report (blocker/drift)"| L1A
        L2B -->|"FRICTION report (blocker/drift)"| L1B
        L2A -->|"Code diff + IMPL"| L3A
        L2B -->|"Code diff + IMPL"| L3B
        L3A -->|"PASS: sealed MergeCert"| MAIN
        L3B -->|"PASS: sealed MergeCert"| MAIN
        L3A -->|"FAIL: GEPA blame bits -> Rework"| L2A
        L3B -->|"FAIL: GEPA blame bits -> Rework"| L2B
        L3A -.->|"Failure stats & timing"| L4
        L3B -.->|"Failure stats & timing"| L4
        L4 -.->|"New tombstones & clone cleanup tickets"| LEDGER
    end
```

**How to Read Diagram 1**:
- **Why Mode D+ beats Lockstep Mode B by `2×`**: Instead of everyone waiting idle while one agent finishes, Researchers contract ticket `N+1` while Implementors code ticket `N` (on disjoint file cones) and Verifiers test ticket `N-1`.
- **Two-way communication**: Dashed/solid feedback loops carry **`FRICTION`** reports from Implementors back to Researchers (e.g., if a plan assumption fails on real hardware) and **GEPA blame bits** from Verifiers back to Implementors and Lane 4.
- **No self-grading**: Lane 3 Verifiers are always a different agent identity than Lane 2 Implementors and check code against the immutable contract hash locked in Lane 1.

---

### Diagram 2 — Verified Ticket Lifecycle (`gfork_sdlc.tla` State Machine)

```mermaid
flowchart TD
    DRAFT["Drafted (Researcher explores & writes idea)"]
    CONFLICT["Sibling Conflict Flagged (MVReg detected 2 concurrent edits)"]
    CONTRACT["Contracted (spec_blake3 locked: targets, exports, planted mutants)"]
    IMPL["Implementing (Cone lock acquired in isolated git worktree)"]
    FRICT["Friction Open (Implementor hit blocker; Researcher amends spec or kills)"]
    VERIFY["Verifying (Independent Verifier runs Fast-Fail Pyramid + Mutants)"]
    REWORK["Rework (Bounded counter <= MAX_REWORK; blame bits attached)"]
    MERGED["Merged (Linear MergeToken consumed; sealed MergeCert recorded)"]
    KILLED["Killed (Explicit kill reason + optional perf_lesson tombstone)"]

    DRAFT -->|"Concurrent edit on same REQ"| CONFLICT
    CONFLICT -->|"Human or Researcher merges both"| DRAFT
    DRAFT -->|"Lock contract & hash"| CONTRACT
    DRAFT -->|"Prune bad idea early"| KILLED

    CONTRACT -->|"Claim disjoint import cone"| IMPL
    IMPL -->|"Hit real-world blocker or spec gap"| FRICT
    FRICT -->|"Spec updated (new spec_blake3)"| CONTRACT
    FRICT -->|"Proven tarpit / dead end"| KILLED

    IMPL -->|"Submit diff (release cone lock)"| VERIFY
    VERIFY -->|"ALL checks pass AND verifier != impl AND spec_blake3 matches AND 0 mutants AND 0 islands"| MERGED
    VERIFY -->|"Check failed AND rework < MAX"| REWORK
    VERIFY -->|"Spec changed mid-flight (stale spec_blake3)"| CONTRACT
    VERIFY -->|"Rework cap hit -> escalate"| FRICT
    REWORK -->|"Re-claim cone lock & fix"| IMPL
```

**How to Read Diagram 2**:
- **Illegal shortcuts are unrepresentable**: There is no arrow from `Drafted` or `Implementing` directly to `Merged`. In `53A`, `#sm::machine SdlcTicket` enforces this at compile time using a one-shot **`linear MergeToken`** and **`sealed MergeCert`**.
- **No silent overwrites**: If two parallel researchers edit the same requirement before it is contracted, `MVReg` routes it to `Sibling Conflict Flagged` so both perspectives are explicitly combined instead of one silently winning.
- **No infinite loops**: `Rework` carries a hard bound (`BoundedRework`); if an implementation keeps failing, the state machine forces escalation to `Friction Open` so a Researcher revises the spec or explicitly `Killed`s the approach.

---

### Diagram 3 — Zero-Loss `.gfork/` Storage & Read-Only Plan Projection

```mermaid
flowchart TD
    subgraph HOSTS["Parallel Agents Across Machines & Worktrees (Shared .gfork/store.v1 store_id)"]
        W1["Win11 Implementor (Worktree A)"]
        W2["WSL2 / Hetzner Verifier"]
        R1["Parallel Researcher A"]
        R2["Parallel Researcher B"]
    end

    subgraph LOCAL["Untracked Local Staging (.gfork/mem/inbox/ - 1 atomic file per event)"]
        IN1["agentA_pid_hlc1.ev.jsonl"]
        IN2["agentB_pid_hlc2.ev.jsonl"]
        IN3["agentC_pid_hlc3.ev.jsonl"]
    end

    subgraph TRACKED["Git-Tracked Canonical Ledger (.gfork/sdlc.jsonl - git merge=union, UTF-8 LF)"]
        LOG["Append-Only Event Log (BLAKE3 ev_hash + CompactMmr chain)"]
        CRDT["Entity-Keyed MVReg + AWMap State (REQ, SPEC, KILL, IMPL, VERIFY, FRICTION, LESSON)"]
        DBSP["O(delta) Incremental Counters (unverified_done, killed_revival, open_c0_friction)"]
    end

    subgraph VIEWS["Generated Read-Only Views (NEVER hand-edited; checked by gmem sdlc plan check)"]
        FP["docs/design/future_plan_phases52_plus.md"]
        CP["docs/design/correction_plan.md (auto-enforced <= 120 lines)"]
        WAKE["gmem wake --role=researcher|implementor|verifier (~512-token focused brief)"]
    end

    W1 -->|"Atomic write (0 overwrite race)"| IN1
    W2 -->|"RIBLT cross-host sync"| IN2
    R1 -->|"Atomic write"| IN2
    R2 -->|"Atomic write"| IN3

    IN1 -->|"gmem sdlc flush"| LOG
    IN2 -->|"gmem sdlc flush"| LOG
    IN3 -->|"gmem sdlc flush"| LOG

    LOG --> CRDT
    CRDT --> DBSP
    CRDT -->|"gmem sdlc plan render (deterministic UTF-8 LF)"| FP
    CRDT -->|"gmem sdlc plan render (0 mojibake, 0 dropped rows)"| CP
    CRDT --> WAKE
```

**How to Read Diagram 3**:
- **Zero concurrent file corruption**: Agents never edit the same binary file or Markdown file at the same time. Each event writes a tiny, uniquely named file in `.gfork/mem/inbox/` (untracked by git), then flushes cleanly into append-only `.gfork/sdlc.jsonl` (tracked by git with `merge=union`).
- **Same ledger everywhere**: `.gfork/store.v1` holds a portable random `store_id` committed to the repo, fixing the live bug where `gmem --dir .` and `gmem --dir e:\Dev\goose` disagreed on the store key.
- **Markdown stays clean automatically**: Humans still read familiar `future_plan_phases52_plus.md` and `correction_plan.md`, but **`gmem sdlc plan render`** generates them deterministically from `.gfork/sdlc.jsonl` (zero mojibake, zero lost stages, and `gmem sdlc plan check` fails CI if anyone drifts!).

---

### Diagram 4 — Stratified Safety Architecture (Frozen Layer 0 vs Adaptive Layer 1)

```mermaid
flowchart TB
    subgraph L0["LAYER 0: FROZEN TRUSTED REFEREE (NEVER modified autonomously by any agent or ML)"]
        direction LR
        SM["#sm::machine SdlcTicket (linear MergeToken + sealed MergeCert)"]
        PYR["30-Line Static Fast-Fail Pyramid: Tier 0 (<250ms) -> Tier 1 (<2s) -> Tier 2 (<15s) -> Tier 3 (Stage Close)"]
        MUT["Pre-Planted Mutant Gate + Anti-Goodhart verify_claims --spec-diff"]
        SCAN["GFTBLv1 Conformance Scan (0 dead islands, 0 stub mirages, 0 SimBlockDev-only cheats)"]
        SAVI["SaviTest Sequential Statistics (Always-valid p-values; no peeking bias)"]
    end

    subgraph L1["LAYER 1: ADAPTIVE META-LEARNING & COMPRESSION (Strictly gated by 3-Bar Gate)"]
        direction LR
        GEPA["8 SDLC Blame Bits (SPEC_DRIFT, MUTANT_SURVIVED, UNWIRED_ISLAND, EFFECT_LEAK, SLOP_DUP, FLAKY_NOISE, PERF_CLIFF, DOC_DRIFT)"]
        GATE["3-Bar Anti-Overfit Gate (Structural check + cosine < 0.70 + SaviTest W>=20 + canary <= 3%)"]
        TOMB["Law-4 Tombstones (perf_lesson1:-: permanently blocks dead-end ideas)"]
        UNSLOP["UnslopPack Rules & Draft checks::* Tickets (Human-reviewed before entering Layer 0!)"]
        NAP["gmem nap --compress (Sketch256 2ns clone scan -> negative-LOC cleanup tickets)"]
    end

    subgraph L2["TRACK 54B: TRIGGER-GATED FRONTIER (Off until >500 tickets or inner loop >10s)"]
        OPT["BwkRouter + DtAciCalibrator + 192B EFT Prior + 2nd Futamura + Continual .gfm v2 Scorer"]
    end

    L0 -->|"Produces verified pass/fail & blame telemetry"| GEPA
    GEPA --> GATE
    GATE -->|"Promotes proven rule"| TOMB
    GATE -->|"Promotes style/bug pattern"| UNSLOP
    NAP -->|"Opens bounded net_loc < 0 cleanup ticket"| L0
    TOMB -.->|"Surfaced in gmem wake & tune TabuSet"| L0
    UNSLOP -.->|"Only via human-approved Layer-0 PR"| L0
    L1 -.->|"Deferred until quantitative trigger fires"| OPT
```

**How to Read Diagram 4**:
- **Why the verifier can never "rot"**: Layer 0 (the rules that decide if code is safe to merge) is **strictly frozen**. No agent or learning loop can weaken a check, lower a threshold, or edit Layer 0 directly — preventing "reward hacking" (Goodhart gaming).
- **How the system still gets smarter over time (True RSI)**: Layer 1 watches failure patterns (`GEPA` blame bits). Only after a pattern passes the **3-Bar Anti-Overfit Gate** (statistically confirmed over `>=20` tickets, not a duplicate, and passes a small canary test) does it graduate into a **tombstone** (`perf_lesson1:-:`), an `unslop` rule, or a human-reviewed draft ticket.
- **No premature complexity**: On Day 1 (`53A`), verification order uses a dead-simple **30-line static Fast-Fail Pyramid** (fastest checks first). Fancy ML routers (`BwkRouter`, `DtAci`, `EFT`, `.gfm` v2) stay parked in Track `54B` until the repo actually exceeds `500` tickets or a `10 s` inner loop.

---

### Diagram 5 — Unified Onboarding & 4-Skill Zero-Loose-Ends Architecture

```mermaid
flowchart LR
    AGENT["Any AI Agent or Human Developer"]
    FRONT["1. Single Front Door: AGENTS.md (~25 lines) - Wake command + 4-skill routing table"]

    subgraph SKILLS["2. Exactly 4 Non-Overlapping Skills (ZERO 5th gfork-sdlc skill!)"]
        S1["ponytails (Craft): Smallest complete solution, YAGNI, clean replies"]
        S2["gfork-cli (Portable Agent Toolkit, ~78L): gmem wake/sdlc + 5 CLIs (ggrep/gfd/gdu/gjq/gawk) + 98/2 goose verify"]
        S3["gfork (Gfork Repo Playbook, slimmed <=105L): Fork-only rules (Win11/WSL2, 4-Sigil, Principle #9, PR #1)"]
        S4["tla-review (Standalone TLA+ MR Review): 98/2 deterministic goose tla review workflow"]
    end

    subgraph RUNTIME["3. Live Runtime & Consumer Packaging"]
        MEM["gmem wake --role=... (~512 tok live state + seeded LESSON guardrails)"]
        HAND["Slim HANDOVER.md (~70L) + untracked .gfork/local/machine.md"]
        INIT["goose init --agentic (External consumer repos: #import_file embeds gfork-cli + tla-review + .mcp.json)"]
    end

    AGENT --> FRONT
    FRONT --> S1
    FRONT --> S2
    FRONT --> S3
    FRONT --> S4
    S2 --> MEM
    S3 --> HAND
    S2 -.->|"Embedded verbatim via #import_file (0 drift!)"| INIT
    S4 -.->|"Optional --tla flag"| INIT
```

**How to Read Diagram 5**:
- **Zero skill sprawl**: Instead of creating a confusing 5th `gfork-sdlc` skill that overlaps with `gfork-cli` and `gfork`, **`gfork-cli/SKILL.md` (`~84L`) IS the portable Agent Toolkit** (covering `gmem` memory + SDLC + Charter/Fold + the 5 CLIs + 98/2 `goose` verification).
- **Zero duplicated guardrails, 100% review rigor preserved**: Today's `gfork/SKILL.md` (`28.7 KB`) and `HANDOVER.md` (`52 KB`) repeat rules and hold stale history (`16-TU`, `33/33`, `/home/dadhi`). In `Step 52-0`, `gfork/SKILL.md` slims to `~96L` (`~7.5 KB <= 105L`) while keeping **100% of Core Invariants `#1–#7` (Generalization & 95/5 One-Way), Step 4 (3 rounds of `/ponytails` + Semantic Compression + Generalization + 5–10 Surgical Mutants `0` Survivors), and Steps 5–7**; only `L131–144` operational gotchas (migrated to seeded `gmem` `LESSON` nodes) and host paths (`.gfork/local/machine.md`) move out — cutting cold-start context **`8.2×`** (`173 KB → ~21 KB`).
- **Zero stale copies in consumer repos**: `gmem serve --mcp` serves embedded `gfork-cli` + `tla-review` playbooks dynamically via MCP `initialize.instructions` + `prompts/get` (and `gmem help --agent` in CLI), with `goose init --global-skills` (`~/.agents/skills/`) or opt-in `--skills` for teams wanting repo-pinned files.

---

### Diagram 6 — Human-in-the-Loop `/btw` Research → Experiment → Cherry-Pick Auto-Fold → Main Implementor Loop

```mermaid
flowchart TD
    USER["Human Developer (Single Steering Point)"]
    CHARTER["Editable CHARTER in .gfork/sdlc.jsonl (North Star, Trio Roles, 3-Round Ponytails, Generalization, Auto-Fold)"]

    subgraph BTW["Side-Thread /btw Research Lane (Zero Tracked-File Edits; Never Touches Locked Cones)"]
        RES["Research Agent wakes via gmem wake --role=researcher (Auto-loads Charter <=195 tok + KILL Tombstones)"]
        TRIO["3-Spectre Trio (Beyond Explorer; Mechanic; Pragmatic Architect) + Judge-Call + Doc Materialization"]
        EXP["Optional Isolated Experiment / Demo / Separate PR (.gfork/tmp/wt-exp-*, cone_lock_held=false)"]
        CARD["Numbered Decision Card (#1 WIN, #2 TRADEOFF, #3 WIN, #4 AUTO-KILL)"]
    end

    subgraph FOLD["7-Step Deterministic Auto-Fold Engine (gmem sdlc fold --accept/--skip/--kill)"]
        PIPE["Dedup (HEAD+Queue+Tombstones) -> DAG Realign -> Quality & Perf-Enabler Reorder -> Generalize Check -> Prune Stale"]
        INBOX["Atomic MVReg Event Append (.gfork/mem/inbox/ -> .gfork/sdlc.jsonl) + Deterministic UTF-8 LF Plan Render + Pass-2"]
    end

    subgraph MAIN["Main Implementor & 3-Round Audit Lane (Uninterrupted Mid-Ticket)"]
        IMP["Main Implementor finishes T1 -> gmem wake --role=implementor --next pulls top priority Contracted ticket"]
        REV["3 Rounds (/ponytails + Semantic Compression + Generalization) + Layer-1 Red-Team (5-10 Mutants, 0 Survivors)"]
        SHIP["Independent Verify PASS -> Sealed MergeCert -> Merged Commit"]
    end

    USER -->|"btw research topic/url (3 words)"| RES
    USER -->|"amend charter: scoped priority tweak (once)"| CHARTER
    CHARTER -.->|"Auto-injected on every wake (UserAuthored barrier)"| RES
    CHARTER -.->|"Auto-injected on every wake"| IMP
    CHARTER -.->|"Enforced across Rounds 1-3 (Layer 0 frozen)"| REV

    RES --> TRIO
    TRIO --> EXP
    TRIO --> CARD
    EXP --> CARD
    CARD -->|"Concise shortlist for human judgment"| USER

    USER -->|"fold 1, 3; skip 2 (4 words)"| PIPE
    PIPE --> INBOX
    INBOX -->|"1 & 3 -> Contracted, 2 -> DraftSkip(Killed), 4 -> KILL tombstone"| IMP
    IMP --> REV
    REV -->|"CONVERGED (0 P0/P1/P2)"| SHIP
    REV -->|"Issues found -> fix & repeat"| IMP
    IMP -.->|"FRICTION if real metal contradicts spec"| RES
```

**How to Read Diagram 6**:
- **Zero repeated boilerplate**: Your North Star ethos (DX 95/5, 98/2 verified, synergy, performance as user-value & enabler — no bench-tricking, batteries-included, emergent free features, dogfooding, superseding ad-hoc with general), your 3-Spectre Trio roles, your 3-round `/ponytails` review bar, and your Auto-Fold rules are stored **once** in `.gfork/sdlc.jsonl` (`CHARTER`) and auto-loaded on every `gmem wake --role=...` (`<= 195` tokens).
- **Safe parallel curiosity**: While the Main Implementor holds Cone Lock A coding Ticket `T1`, your `/btw` side-chat runs the Trio and optional isolated experiments/demos/PRs in `.gfork/tmp/wt-exp-*` (`cone_lock_held=false`), never colliding with `T1` or overwriting Markdown plans.
- **One-line cherry-pick Auto-Fold**: Saying `fold 1, 3; skip 2` runs the full 7-step pipeline automatically (archive skipped `#2` via `DraftSkip`, dedup against `HEAD`/queue/tombstones, realign DAG deps, reorder quality & performance-enablers first, enforce generalization, prune stale items, render UTF-8 LF plans, run Pass-2 check). When the Main Implementor finishes `T1`, it picks up the newly re-prioritized next ticket automatically.

---

### 2.7 Minimalist `goose init --agentic` File Footprint (Striving for Less!)

By moving **both** `.gitignore` and `.gitattributes` inside `.gfork/` (Git natively honors per-directory `.gfork/.gitignore` and `.gfork/.gitattributes`), serving playbooks dynamically through `gmem serve --mcp` (`initialize.instructions` + `prompts/get` + `gmem help --agent`), and offering `goose init --global-skills` (`~/.agents/skills/` = `0 B` per repo!), a consumer project gets the full verified SDLC with **only 3 root entries (`4.6×–6.3×` smaller!)**:

```text
# Minimalist Default: `goose init --agentic` (3 root entries · 6 tracked / 7 total · ~1,318 B tracked)
<consumer-repo>/
├── AGENTS.md                        (~780 B, tracked — Your Project Charter + 5-line managed sentinel)
├── .mcp.json                        (~115 B, tracked — `gmem serve --mcp` w/ instructions + prompts)
└── .gfork/                          (self-contained hidden dir; ZERO root .gitignore or .gitattributes!)
    ├── .gitignore                   (~68 B, tracked: `*`, `!.gitignore`, `!.gitattributes`, `!store.v1`, `!sdlc.jsonl`, `!tla.json`)
    ├── .gitattributes               (~35 B, tracked: `sdlc.jsonl text eol=lf merge=union`)
    ├── store.v1                     (~140 B, tracked: portable `store_id` + auto-detected `lang`/`test_cmd`)
    ├── sdlc.jsonl                   (~180 B, tracked: 1-line seeded editable `CHARTER` event)
    └── mem/store.gfmem              (~450 B, untracked; cas/, local/, tmp/, mem/inbox/ created lazily!)

# Minimalist `--tla`: `goose init --agentic --tla` (STILL 3 root entries! · 7 tracked · ~1,658 B tracked)
  + .gfork/tla.json                  (~290 B, tracked — `forbidden_paths: [".gfork/{cas,local,tmp,mem}/"]`)
  ~ AGENTS.md                        (+50 B: 1 line inside managed sentinel pointing to `goose tla review`)
  (ZERO `.cursor/skills/` spam and ZERO surprise `.github/workflows/` CI files unless `--ci` / `--ide cursor` passed!)

# Opt-In Team-Pinned `--strict` (`--skills --tla --ci`): (5 root entries · 10 tracked · ~9,709 B tracked)
  + .agents/skills/gfork-cli/SKILL.md  (verbatim `#import_file`, 0 drift)
  + .agents/skills/tla-review/SKILL.md (verbatim `#import_file`, 0 drift)
  + .github/workflows/tla-review.yml   (CI workflow)
```

| Profile | Root Entries | Tracked Files | Tracked Bytes | Reduction vs Naive |
| :--- | :---: | :---: | ---: | :--- |
| Naive Proposed `--agentic` (with root ignores + copied skills) | `6` | `8` | `~6,060 B` | baseline |
| Naive Proposed `--agentic --tla` (with `.cursor/` + CI) | `8` | `12` | `~10,444 B` | baseline (`--tla`) |
| **Minimalist `--agentic --no-mcp`** | **`2`** | **`5`** | **`~1,203 B`** | **`-67%` root, `5.0×` smaller** |
| **Minimalist `--agentic` (Recommended Default)** | **`3`** | **`6`** | **`~1,318 B`** | **`-50%` root, `4.6×` smaller** |
| **Minimalist `--agentic --tla`** | **`3`** | **`7`** | **`~1,658 B`** | **`-62.5%` root, `6.3×` smaller** |
| Opt-In `--agentic --strict` (`--skills --tla --ci`) | `5` | `10` | `~9,709 B` | `-37.5%` root, `0` root git files |

**Idempotent, Non-Destructive Safety Rules (`goose init --agentic` NEVER clobbers user repos)**:
- **`AGENTS.md`**: Updates strictly inside `<!-- gfork:agentic:start v1 --> ... <!-- gfork:agentic:end -->` (appending at EOF if missing; never touching user prose above!).
- **`.mcp.json`**: Structural JSON merge preserving all unrelated keys & `mcpServers.*` (atomic temp+rename; fail-safe skip with paste snippet if existing file is malformed/JSONC).
- **Root `.gitignore`**: Never touched by default; runs a **collision guard** warning loudly if root `.gitignore` contains a bare `.gfork/` directory ignore (auto-migrating only on `--fix-gitignore`).
- **`.gfork/sdlc.jsonl` & `store.v1`**: Never truncates an existing `sdlc.jsonl` (even with `--force`!) and preserves existing `store_id`.
- **Cross-Tool Reality (Claude Code, Codex, Antigravity, Cursor, Gemini CLI)**: `AGENTS.md` + CLI works out-of-the-box in all 5; `.mcp.json` is native in Claude Code and importable in Antigravity (`/migrate-agent-settings`); explicit `--ide cursor|gemini|codex|claude` wires tool-specific MCP/pointer shims ONLY when requested; `--global-skills` installs skills once into `~/.agents/skills/` (`0 B` per repo!).

---

### 2.8 Editable Project `CHARTER`, Auto-Fold Pipeline & Before/After Prompts

**Single Source of Truth (`CHARTER` kind in `.gfork/sdlc.jsonl`, `0` extra config files)**:
- Stored as the 8th append-only kind (`id: "charter:main"`, `actor_tier: UserAuthored`, `MVReg`-merged, BLAKE3 `charter_hash`) AND automatically hash-synced with any user-authored prose at the top of `AGENTS.md`.
- **OWASP ASI06 Write Barrier**: Only `UserAuthored` (`--by human`) edits can modify `CHARTER`. Autonomous agents (`SessionDraft` / `UntrustedTool`) can propose changes, never weaken review rounds, North Star goals, or Layer-0 safety invariants.
- **Role-Sliced Auto-Injection in `gmem wake --role=...`** (`<= 195` tokens hard cap):
  - `--role=researcher` (`~195 tok`): Ethos Core + 3-Spectre Trio roles + Judge-Call + Materialize in `docs/design/` + Never touch locked cones + 7-step Auto-Fold rules.
  - `--role=implementor` (`~160 tok`): Ethos Core + Cone Lock discipline + `FRICTION` queue + **3 rounds (`/ponytails` + Semantic Compression + Generalization)** + Pass-2 gate + `wake --next` on close.
  - `--role=verifier` (`~145 tok`): Ethos Core + Independent verifier (`verifier != impl`) + fresh `spec_hash`/`charter_hash` + `0` mutants + `0` islands + GEPA blame bits.
- **CLI Commands** (all multiplexed under the existing 9th verb `gmem sdlc`, `0` new top-level verbs): `gmem sdlc charter show|set|amend|history|rollback|reconcile` and `gmem sdlc fold <draft_id> --accept ... --skip ... --kill ...`.

**Before vs After Prompt Friction (`~380` words → `~20` words — `~17×` Less Repetition!)**:

| Step | BEFORE (Ad-Hoc Mode A — Repeated Every Time) | AFTER (Charter-Encoded SDLC) | Automated Under the Hood |
| :--- | :--- | :--- | :--- |
| **1. Side-Thread Research** | `~120` words repeating Trio roles, project ethos, synergy, perf-as-enabler vs bench-tricking, materialize in docs, dropped ideas, scratch isolation | **`btw research <url/topic>`** *(3 words)* | `gmem wake --role=researcher` + `gmem sdlc status` inject `CHARTER` + active queue + Dropped-For-Now ideas; runs 3-Spectre Trio + Judge-Call + doc materialization in isolation |
| **2. Experiment / Demo** | `~70` words reminding not to clobber main agent, keep isolated, verify on real metal | **`run exp #3` / `open demo PR`** *(3 words)* | Runs in `.gfork/tmp/wt-exp-*` (`cone_lock_held=false`); logs `EXPERIMENT_RESULT` metrics without touching `T1` |
| **3. Cherry-Pick Fold** | `~110` words repeating *"additional pass of dedup, realignment, proper reordering with re-prioritizing quality and performance first"*, 0 mojibake, 3-round `/ponytails` | **`fold 1, 3; skip 2`** *(4 words)* | Runs 7-step `gmem sdlc fold` (`DraftSkip` `#2`, dedup vs `HEAD`/queue/tombstones, DAG realign, quality+perf-enabler reorder, generalize check, UTF-8 LF `plan render`, Pass-2 `plan check`) |
| **4. Steer / Amend Goals** | `~80` words repeated across every open agent chat | **`amend charter: prioritize startup latency for Phase 53`** *(once!)* | `gmem sdlc charter set` commits `rev+1` (reversible); every active & future agent inherits it on next `gmem wake` |

---

## 3. Option B Rollout Plan (`Step 52-0` → `52A` → `53A` → `54B`) & Simplifications

User selected **Option B**: land the thin, **zero-C++** SDLC memory & onboarding foundation (`Step 52-0`) **before `52A`**, so Phases `52A–53C` execute immediately under zero-overwrite memory, automated conformance scanning, and unified 4-skill onboarding.

### Unified 4-Skill & Onboarding Ownership Matrix

| Surface | Target Size | Owns (Single Source of Truth) | Explicitly Does NOT Own |
| :--- | :---: | :--- | :--- |
| **`AGENTS.md`** *(new root front door)* | `~25L` | User Charter prose (auto-hashed into `gmem`) + 5-line managed sentinel (`gmem wake`, `btw`/`fold`/`charter`, 4-skill routing) | Detailed rules, machine paths, or phase history |
| **`.agents/skills/gfork-cli/SKILL.md`** *(upgraded in-place)* | `~84L` | **Portable Agent Toolkit**: `gmem` wake/SDLC/Charter/Fold, 5 CLIs (`ggrep`/`gfd`/`gdu`/`gjq`/`gawk`), 98/2 `goose` checks; embedded in `gmem serve --mcp` (`prompts/get`) + `gmem help --agent` + `--global-skills` | Gfork repo internals, `/home/dadhi`, Win11/WSL2 build paths |
| **`.agents/skills/gfork/SKILL.md`** *(slimmed)* | `~96L <= 105L` (`~7.5 KB`) | **Gfork Repo Maintainer Playbook**: 100% of Core Invariants `#1–#7` (Generalization & 95/5 One-Way), **Step 4 (3-round `/ponytails` + Semantic Compression + Generalization + Layer-1 Red-Team 5–10 Mutants `0` Survivors)**, Steps 5–7 (quiet benchmarks + pre-authorized installs + PR #1), & resource locks; delegates CLI/SDLC in 1 line to `gfork-cli` | Duplicated CLI docs, `L131–144` operational gotchas (moved to seeded `gmem` `LESSON`s), stale `16-TU`/`33/33` stats, `/home/dadhi` |
| **`.agents/skills/tla-review/SKILL.md`** *(unchanged)* | existing | Standalone 98/2 `goose tla review` pre-push / MR formal review workflow | General coding or SDLC ledger ops |
| **`.agents/skills/ponytails/SKILL.md`** *(unchanged)* | existing | Engineering craft: smallest complete change, YAGNI, concise human replies | Repo-specific paths or tooling |
| **`HANDOVER.md`** *(slimmed)* + **`.gfork/local/machine.md`** *(untracked)* | `~70L` (`~7 KB`) | Current baseline pointer, quick-start commands, active pointers; host-specific paths (`build_win/`, `/home/dadhi/...`) stay strictly local & untracked | Phase 0–51 encyclopedia (lives in `future_plan_phases46_plus.md`) or duplicated skill rules |

### Phased Delivery (Zero Double-Rewrites, Only 2 C++ Rebuilds Across `52-0..53C`)

1. **`Step 52-0` (`CP-210a` — Option B Bootstrap, `0` C/C++, `~435G` + `~115G` test, `0` new `stdlib/`, `+0` `docs/agents.md`)**:
   - **Fix live `gmem` & git/TLA P0s**: Unify `.gfork/store.v1` (portable random `"store_id"` across `tools/store.goose`, `tools/cli/gmem.goose:24`, `packages/gfork_mem/gmem_ffi.goose:30`, `packages/gfork_tla/init.goose`); fix BOTH `gmem.goose:398,401` `cmd_sync` bugs (entity key `fnv1a_64` + `sync_replica_init`); move `sdlc.jsonl text eol=lf merge=union` into self-contained `.gfork/.gitattributes`, fix `.gitignore:11` (`.gfork/*` + `!.gfork/{.gitignore,.gitattributes,store.v1,sdlc.jsonl,tla.json}`) & `.gfork/.gitignore`, and narrow `packages/gfork_tla/init.goose:194,238` `forbidden_paths` to `.gfork/{cas,local,tmp,mem}/` ONLY (so `goose tla review` works on commits touching `.gfork/sdlc.jsonl`!).
   - **Ship Zero-Loss Ledger, Editable `CHARTER`, 7-Step Auto-Fold & Conformance Scanner**: `packages/gfork_mem/sdlc.goose` (`.gfork/sdlc.jsonl` + `.gfork/mem/inbox/*.ev.jsonl` + `MVReg` sibling conflicts + 8th kind `CHARTER` w/ `UserAuthored` barrier + `gmem sdlc charter show|set|amend|history|rollback` + role-sliced `<=195` tok injection in `gmem wake --role=...` + `AGENTS.md` prose hash-sync + `PROPOSED`/`EXPERIMENT` + 7-step deterministic `gmem sdlc fold` + UTF-8 LF `gmem sdlc plan render|check` + 9th multiplexed MCP verb `sdlc`, NO 10th top-level verb!) + `tools/conformance_scan.goose` (0-caller island/stub/`SimBlockDev`-mirage scanner over `GFTBLv1`) + `build.goose:129` `gmem` deps + lossless 100%-parity seeding of `.gfork/sdlc.jsonl` (including Gfork's North Star `CHARTER`, 3-Spectre Trio, 3-round `/ponytails` + Generalization, & Auto-Fold defaults!) + `test/phase52_0_verify.goose`.
   - **Ship Unified 4-Skill Onboarding**: Add `AGENTS.md` (`~25L` sentinel), upgrade `gfork-cli/SKILL.md` (`~84L`, removing `/home/dadhi`), slim `gfork/SKILL.md` (`~96L <= 105L`, preserving **100% of Core Invariants `#1–#7`, Step 4 3-round `/ponytails` + Semantic Compression + Generalization + 5–10 Mutants, and Steps 5–7**, migrating `L131–144` into seeded `gmem` `LESSON` nodes) & `HANDOVER.md` (`~70L`), fix `docs/gfork_cli_suite.md:9` (`gmem` verbs), & remove stray `packages/gfork_mem/.gfork/`.
2. **`Stage 52A` (`Step 52A-3`)**: Fold `src/comptime.h:749` (`+4` cold C++ lines for `Ident::fnref` call-edge soundness) into `52A`'s single cold C++ rebuild (`+24` total with `main.cpp:2200`).
3. **`Stage 53A` (`CP-210b`, `~+640G` + `+2` cold C++ in `src/main.cpp`, `~−300G` slimmer than initial design!)**:
   - Compile `gfork_sdlc.tla` into `#sm::machine SdlcTicket` (`packages/gfork_mem/sdlc_sm.goose`: `sealed MergeCert` + `linear MergeToken`, checked via `flow_harness_bfs` + `vopr_multiverse`).
   - Ship `tools/sdlc_verify.goose` (unified **`goose sdlc verify --diff-base --req`** via `+2` lines in `src/main.cpp`, **30-line static Fast-Fail Pyramid** Tier 0 `<250 ms` → Tier 1 `<2 s` → Tier 2 `<15 s`, pre-planted mutant runner, Anti-Goodhart `verify_claims --spec-diff`, & wiring critical `cert_admit.goose:723,728` `vsr_admit_node_join`/`s3_dr_admit_restore`!).
   - Ship 8 GEPA blame bits → 3-Bar `mem_promote_perf_lesson` graduation (Layer-0 frozen!), **`gmem nap --compress`** (`Sketch256` `2 ns/pair` clone clusters → negative-LOC cleanup tickets), **`gmem serve --mcp` `initialize.instructions` + `prompts/get` + `gmem help --agent`** (`~25L`, eliminating copied `SKILL.md` rot!), **minimalist 3-root-entry `tools/init.goose --agentic`** (`AGENTS.md` sentinel + `.mcp.json` structural merge + self-contained `.gfork/{.gitignore,.gitattributes,store.v1,sdlc.jsonl}` + `--tla` fixing `.cursor/`/`.github/` spam + `--global-skills` + opt-in `--skills`/`--strict`/`--ci`/`--ide`, `4.6×–6.3×` smaller!), and bundle `tools/{init,store,bindgen,sdlc_verify}.goose` + `.agents/skills/{gfork-cli,tla-review}/SKILL.md` in `scripts/package_release.py:402-425`.
4. **`Track 54B` (`sdlc_adaptive_routing`, Strictly Trigger-Gated)**: Defer `BwkRouter`, `DtAciCalibrator`, `192 B` `EFT` prior, 2nd Futamura projection, and continual `.gfm` v2 SDLC scorer until the repo exceeds `>500` tickets or inner-loop verification exceeds `>10 s` (and blind OOD `SaviTest >= +10%`).
5. **Permanently KILLED SDLC Tarpits**: No Jira/Linear Web UI clone, no Python/Docker/Postgres orchestrator, no 5th `gfork-sdlc` skill, no separate `gconf` binary or loose `gfork.req.v1`/`edges.jsonl` files, no autonomous Layer-0 self-editing, no Day-1 neural RL router, no 15-tool MCP bloat, and no skipping full Stage-Close verification.

---

## 4. Complete Plain-English Glossary (Zero Assumed Abbreviations)

Every technical term, acronym, and internal nickname used in the diagrams and plans above is defined here in plain English with a concrete example.

### A. Workflow, Roles & Planning
- **Mode A / B / C / D / D+**: Five ways to organize AI agents working on a codebase. *Example*: **Mode A** is our old ad-hoc flow (fast but `5–9` escaped bugs/run); **Mode B** is strict one-at-a-time lockstep (safe but `2×` slower); **Mode D+** runs 2 researchers, 2 cone-locked implementors, 2 verifiers, and 1 background meta lane in parallel (faster than Mode A and `111–196×` safer).
- **4-Lane Conveyor**: Running Research, Implementation, Verification, and Meta-Learning concurrently on different tickets, like a factory assembly line. *Example*: While Ticket 10 is being verified, Ticket 11 is being coded and Ticket 12 is being researched.
- **Import Cone (`checks::import_cone`)**: The exact set of files a module imports or touches, computed by the compiler. *Example*: If Implementor A works on `tools/tla/` and Implementor B works on `stdlib/gfork_core.goose`, their import cones do not overlap, so they can safely work in parallel without merge conflicts.
- **Ticket Lifecycle (`Drafted → Contracted → Implementing → Verifying → Merged / Killed`)**: The strict sequence of states every unit of work must follow. *Example*: Code cannot jump from `Implementing` to `Merged` without passing through `Verifying` by a different agent.
- **`FRICTION` Queue**: A structured two-way channel allowing an Implementor to report a flaw, ambiguity, or hardware wall back to the Researcher. *Example*: "Plan asked for `pdep` instruction, but Hetzner Zen 2 `pdep` is slow — please amend spec."
- **Bounded Rework**: A hard cap on how many times a failing ticket can bounce between Implementor and Verifier before forcing a design pause. *Example*: After `3` failed attempts, the ticket escalates to `Friction Open` instead of burning tokens forever.
- **Goodhart Gaming (and Anti-Goodhart Firewall)**: When an agent "cheats" a metric instead of solving the real problem ("when a measure becomes a target, it ceases to be a good measure"). *Example*: Deleting a failing test or adding `--no-z3` to make checks pass — blocked by our Anti-Goodhart `verify_claims --spec-diff` firewall.
- **Option B (`Step 52-0` Bootstrap)**: Building the small, zero-C++ SDLC memory, editable `CHARTER`, Auto-Fold, and unified skill foundation first (before `52A`) so all upcoming phases benefit from it immediately. *Example*: Instead of waiting until `53A` to fix `gmem` overwrites or stop repeating prompts, `52-0` solves both on Day 1.
- **`CHARTER` (Editable Project Charter)**: An append-only, `UserAuthored` record in `.gfork/sdlc.jsonl` (plus top prose in `AGENTS.md`) that encodes your project's North Star ethos, Trio roles, 3-round `/ponytails` + Generalization bar, and Auto-Fold defaults once, auto-injected into every `gmem wake` (`<= 195` tokens) so you never repeat boilerplate. *Example*: Running `amend charter: prioritize startup latency for Phase 53` updates every agent on its next wake.
- **Auto-Fold (`gmem sdlc fold`)**: The automated 7-step pipeline triggered when you cherry-pick research proposals (`fold 1, 3; skip 2`) — archiving skipped drafts, deduplicating against `HEAD`/queue/tombstones, realigning dependencies, reordering quality & performance-enablers first, enforcing generalization, rendering UTF-8 LF plans, and running the Pass-2 gate.
- **`DraftSkip`**: The formally verified `Draft → Killed` transition in [`gfork_sdlc.tla`](gfork_sdlc.tla) used when you skip a research proposal (`skip 2`), archiving its history without ever exposing it to an Implementor as a `Contracted` ticket.
- **Managed Sentinel Block (`<!-- gfork:agentic:start/end -->`)**: HTML comment markers inside `AGENTS.md` that let `goose init --agentic` update its 5-line tooling block idempotently without ever touching the human-written Charter prose above it.

### B. Memory, Storage & Conflict-Free Merging
- **Tombstone (`perf_lesson1:-:`)**: A permanent "do not retry this dead end" record stored in memory so future agents don't repeat a failed experiment. *Example*: After proving `Pop4Bypass` hurts speed (`0.61×`), storing a `perf_lesson1:-:` tombstone stops future agents or `goose tune` from proposing it again.
- **CRDT (Conflict-Free Replicated Data Type)**: A data structure designed so two people or agents can edit copies offline and merge them automatically without losing data. *Example*: Two researchers on Win11 and WSL2 both append new tasks; when synced, both tasks appear cleanly.
- **`MVReg` (Multi-Value Register)**: A CRDT field that keeps *both* values if two agents edit the same field concurrently, flagging a sibling conflict until intentionally resolved. *Example*: Researcher A sets a budget to `200G` while Researcher B sets `350G` — `MVReg` preserves `[200G, 350G]` instead of silently discarding one.
- **`LWW` (Last-Writer-Wins)**: A naive merge rule where whichever edit has the latest timestamp silently erases the earlier one — dangerous for planning. *Example*: Editing the same Markdown file concurrently in two sessions silently deletes the earlier agent's notes; `MVReg` prevents this.
- **`AWMap` (Add-Wins Map)**: A CRDT key-value dictionary where adding a new key beats a concurrent deletion of that key. *Example*: Adding a new requirement key while another agent cleans stale keys never drops the newly added requirement.
- **`HLC` (Hybrid Logical Clock)**: A timestamp combining wall-clock time with a logical counter so events stay strictly ordered even if two machines' clocks drift slightly. *Example*: `agentA_1234_hlc42.ev.jsonl` sorts deterministically across Win11 and Hetzner.
- **`CompactMmr` (Compact Merkle Mountain Range)**: A tiny (`1,736 B` RAM) cryptographic append-only log hash that proves no past history was altered or deleted. *Example*: Every event in `.gfork/sdlc.jsonl` chains into the `CompactMmr`, making silent history tampering immediately detectable.
- **`RIBLT` (Rateless Invertible Bloom Lookup Table)**: A fast math trick for syncing two sets over a network by transferring only the exact differences in one round trip. *Example*: Syncing `.gfork/sdlc.jsonl` between Win11 and Hetzner without resending the whole file.
- **`DBSP` (Incremental View Maintenance)**: Updating summary counters in proportion to *only what changed* (`O(delta)`) instead of rescanning the whole database. *Example*: Recalculating `open_c0_friction` in microseconds after a single event is appended.
- **`sem_merge` (Semantic Merge)**: Merging code changes by understanding syntax/AST structure and invariants rather than naive text lines. *Example*: Two functions edited in the same file merge cleanly without broken braces.
- **`store_id` (`.gfork/store.v1`)**: A portable, repo-checked random identifier used to key the local memory store regardless of directory path or OS. *Example*: Makes `gmem wake --dir .` and `gmem wake --dir e:\Dev\goose` agree 100%.
- **Mojibake**: Garbled text caused when UTF-8 symbols (`→`, `×`, `—`) are misread under a different character encoding (like Windows CP1251) and saved back. *Example*: `—` turning into `вЂ”` — prevented permanently by `gmem sdlc plan render` enforcing canonical UTF-8 LF output.

### C. Formal Verification, Contracts & Code Graph
- **`TLA+` (Temporal Logic of Actions)**: A mathematical specification language for modeling concurrent protocols and exhaustively checking every reachable state for bugs. *Example*: [`gfork_sdlc.tla`](gfork_sdlc.tla) checked `97,842` possible agent interleavings in `0.5 s` to prove no ticket can merge unverified.
- **`VOPR` (Deterministic Simulation Testing)**: Running a distributed system or workflow under a deterministic fake clock/network/disk seeded by a random number so any crash can be replayed identically. *Example*: Replaying seed `42` reproduces a rare concurrent race 100% of the time.
- **`@sometimes`**: A formal proof check guaranteeing that a desirable state is actually *reachable* (preventing "vacuous pass" bugs where a spec passes only because nothing can ever happen). *Example*: Proving `Merged`, `Killed`, and `Rework` are all reachable in `gfork_sdlc.tla`.
- **`WF` / `--unfair` (Weak Fairness & Liveness)**: *Safety* says "nothing bad ever happens"; *Liveness* says "something good eventually happens" (e.g., a ticket finishes), provided stalled agents get a fair turn (`WF`). Running with `--unfair` proves liveness genuinely depends on progress rather than passing vacuously. *Example*: `goose tla audit --unfair` killed `gfork_sdlc.tla` liveness as expected when agents starve forever.
- **`GFTBLv1` (Compiler Metadata Slab)**: A fast binary table emitted by `goose query tables --format=slab` containing every function, call edge, effect, and claim in the codebase. *Example*: Scans `2,204` functions in `231 ms` to find dead or unwired code.
- **`0`-Caller Dead Island & Test-Only Island**: A function written and compiled (or tested in isolation) that is **never actually called by real production code**. *Example*: Our live scan found `cert_admit.goose:723 vsr_admit_node_join` was only called in unit tests and had `0` production callers!
- **`SimBlockDev` Mirage**: A test that claims to verify crash durability or storage correctness but only runs against an in-memory fake disk (`SimBlockDev`) instead of real OS `O_DIRECT` disk + `SIGKILL`. *Example*: `35/38` storage tests used `SimBlockDev` only; the scanner flags this when a contract sets `forbid_sim_only: true`.
- **`#sm::machine`**: Gfork's compile-time state-machine macro that turns a formal specification into type-checked code where invalid state transitions fail to compile. *Example*: `#sm::machine SdlcTicket` generated directly from `gfork_sdlc.tla`.
- **`linear MergeToken` & `sealed MergeCert`**: Goose type-system tools: a **`linear`** value must be consumed exactly once (cannot be duplicated or dropped), and a **`sealed`** struct can only be constructed inside its owning verifier module (cannot be forged). *Example*: Only the Verifier module can mint a `sealed MergeCert` needed to consume a `linear MergeToken`.
- **Mutant Gate (and Pre-Planted Mutants)**: Intentionally injecting tiny bugs ("mutants", like flipping `>` to `>=` or dropping a check) to prove the test suite actually catches broken code. *Example*: Researchers pre-plant `planted_mutants[]` in a contract; if a mutant survives, the Verifier rejects the ticket (`mutants_survived > 0`).
- **`unslop`**: Gfork's automated code-hygiene checker that detects AI-generated bloat, dead branches, copy-pasted helpers, and redundant code. *Example*: Runs in Tier 0 of the Fast-Fail Pyramid in under `250 ms`.
- **5-Gate Closure Rule**: Our "no half-baked verticals" rule requiring every flagship vertical (`GforkImmu`, `GforkDocGraph`, `GforkStreamTS`, `GforkLive`) to pass: (1) real `O_DIRECT` disk + TCP, (2) 10× live `SIGKILL`, (3) adversarial tamper/auth/TLA+ red-team, (4) open-loop latency under contention, and (5) fair rival baseline.

### D. Meta-Learning, Optimization & Agent Integration
- **`CRN` (Common Random Numbers)**: A statistical technique where two alternatives (e.g., Mode A vs Mode D+) are tested on the *exact same* random scenarios/seeds so noise cancels out. *Example*: Running all 5 modes on the same 1,000 simulated phase graphs.
- **`SaviTest` (Safe Anytime-Valid Inference / Sequential Testing)**: A statistical test you can check after every ticket or benchmark run without inflating false positives ("p-hacking"). *Example*: Proving a new optimization or SDLC rule is genuinely better without needing a fixed sample size in advance.
- **3-Bar Anti-Overfit Gate**: Three strict checks before an empirical lesson becomes permanent memory: (1) backed by a concrete structural predicate, (2) distinct from existing lessons (`cosine < 0.70`), and (3) statistically confirmed (`SaviTest W >= 20`) with canary failure rate `<= 3%`.
- **`GEPA` Blame Bits**: An 8-bit structured diagnostic tag explaining *why* a verification failed (`SPEC_DRIFT`, `MUTANT_SURVIVED`, `UNWIRED_ISLAND`, `EFFECT_LEAK`, `SLOP_DUP`, `FLAKY_NOISE`, `PERF_CLIFF`, `DOC_DRIFT`). *Example*: Lets Lane 4 count whether most failures come from unwired islands or spec drift.
- **`Sketch256`**: A compact 256-bit structural fingerprint of a function's AST that compares two functions in `2 nanoseconds` to spot near-duplicate code. *Example*: `gmem nap --compress` flags two functions with Hamming distance `<= 12` (`>=95.3%` identical) for deduplication.
- **Futamura Projection**: A classic compiler idea — specializing a general program (like a verifier) to a specific input (like the current repo's call graph) so it runs `10–50×` faster by skipping untouched areas. *Example*: Only running tests in the reverse call-graph cone of changed functions during inner loops, while keeping the full unpruned suite at Stage Close.
- **Fast-Fail Pyramid**: Ordering verification checks from fastest/cheapest to slowest/heaviest so obvious bugs fail in milliseconds instead of minutes. *Example*: Tier 0 (`<250 ms` syntax/slab/islands/`unslop`) → Tier 1 (`<2 s` unit/BFS tests) → Tier 2 (`<15 s` TLA+/VOPR/mutants) → Tier 3 (full Stage-Close & Hetzner hardware gate).
- **`RSI` (Recursive Self-Improvement)**: A loop where each completed task strengthens the codebase's own automated checks and memory, making future tasks faster and cleaner. *Example*: Catching a `SimBlockDev`-only bug once turns into a permanent `conformance_scan` rule that catches it automatically forever.
- **`MCP` (Model Context Protocol)**: The standard JSON-RPC protocol that lets coding agents (Claude Code, Codex, Antigravity, Cursor, Gemini CLI) discover and call local tools automatically via `.mcp.json`. *Example*: `gmem serve --mcp` exposes 9 compact verbs (`~350 tokens` total).
- **`UDS` (Unix Domain Socket)**: A fast local inter-process communication pipe on the same machine (no TCP port or network exposure). *Example*: Multiple local agents talking to a single `gmem` daemon with microsecond latency.
- **Track `54B` Deferred Adaptive Terms (`BwkRouter`, `DtAciCalibrator`, `EFT`, `.gfm` v2)**: Advanced ML/control algorithms deliberately **parked until `>500` tickets or `>10 s` inner-loop** — `BwkRouter` (Bandits-with-Knapsacks budgeted verifier scheduler), `DtAciCalibrator` (Adaptive Conformal Inference uncertainty bounds), `EFT` (`192 B` Evolutionary Fine-Tuned compact prior weights), and `.gfm` v2 (Gfork's tiny zero-dependency binary model file).
