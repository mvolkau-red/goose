# Gfork Operator's Field Card (Daily Commands, Compaction & Fresh Workers)

> **Pin this file** — everything you need to steer Gfork's agentic SDLC on one screen.  
> **Single Live Plan Dashboard**: [`docs/design/future_plan_phases52_plus.md`](design/future_plan_phases52_plus.md) · **Full Architecture & Glossary**: [`docs/design/research_verified_agentic_sdlc_and_meta_meta_learning.md`](design/research_verified_agentic_sdlc_and_meta_meta_learning.md) · **MDL Self-Learning Bench**: [`docs/design/research_kolmogorov_mdl_consultants_and_beyond_deltadb.md`](design/research_kolmogorov_mdl_consultants_and_beyond_deltadb.md).

---

## 1. Starting & Sustaining the Main Implementor (Zero Context Decay)

- **Start any Implementor session (`K=1`, `K=2`, or `K=3` — DX 95/5 Singularity)**:
  > **`Wake as implementor and work the queue.`**
  *(Same 6-word prompt for Worker 1, Worker 2, AND Worker 3! Each worker invokes `.\build_win\gmem.exe`, opens/reuses a warm `.work/wt_w{1..3}` slot + seeded `goose_home_w{1..3}` & auto-claims via **`gmem sdlc wt open [--lane=...] --json`** respecting `<=1` active `cpp`/`gpu` lane caps & disjoint cones, sets `GOOSE_JOBS=2`, receives `[gmem delta]` new-research alerts, lands via serialized `sdlc land --sync-pr` [auto-refreshing fenced README/future_plan/PR #1 + post-lock amortized CAS GC in 1 command!], resets via `sdlc wt reset --slot=w{1..3}`, and loops continuously until drained! Optional 5% lane override: `Wake as implementor (goose lane) and work the queue.` or `Wake as implementor (gpu lane) and work the queue.` Tip: pair with `/goal` for unattended marathon runs.)*
- **Mid-phase compaction**:
  > Use `/compact` whenever a chat gets long — `gmem wake` re-anchors the exact Charter, active ticket, and lessons in `~512` tokens so compaction never causes amnesia.
- **At any phase boundary (or whenever a chat feels sluggish)**:
  > Just open a **fresh Implementor chat** and type `Wake as implementor and work the queue.` Because 100% of memory lives in non-rotting `gmem` + git, a brand-new session resumes in seconds with **zero handover work and zero context decay** — *ephemeral fresh workers backed by infinite non-rotting memory*.
- **Steering mid-run without derailing**:
  - *Immediate steer (main chat)*: queue a short correction (e.g., *"reuse `gfork_pack::pac` here, then continue"*).
  - *Non-disruptive steer (`/btw`)*: `btw amend charter: ...` or `btw log friction on current ticket: ...` (writes atomically to `.gfork/mem/inbox/`, picked up at next checkpoint).

---

## 2. The 4-Command `/btw` Research & Auto-Fold Loop

*(Zero boilerplate — `gmem wake --role=researcher` + `gmem sdlc status` auto-load your North Star Charter, 3-Spectre Trio roles, 3-round `/ponytails` + Generalization bar, active queue, and Dropped-For-Now ideas with reasons.)*

| Goal | What You Type | What Runs Automatically |
| :--- | :--- | :--- |
| **Live status** | `btw give me plan status` | Runs `gmem sdlc status` (`✅ DONE`, `🔄 IN PROGRESS`, `📋 PLANNED`, `🚧 FRICTION`, `⏸️ DROPPED`). |
| **Research** | `btw research <url or topic>` | Runs 3-Spectre Trio + Judge-Call + doc materialization in isolation (`0` locked-cone edits) → numbered Decision Card (`APPLY` vs `DROP`). |
| **Experiment / Demo** | `run exp #3` / `open demo PR for #1` | Runs in isolated `.gfork/tmp/wt-exp-*` (`cone_lock_held=false`); logs verified metrics without touching active ticket. |
| **Apply / Drop** | `apply` · `apply 1, 3; drop 2 --teach "why"` | `apply` accepts Judge's picks (placed earlier if accelerating/verifying later steps, after deps, or at the end) & drops/parks the rest with exact reasons for later re-check/revival; dedups, re-aligns, renders UTF-8 LF plan, runs Pass-2 check. |
| **Re-check Dropped** | `btw re-check dropped ideas` | Reviews dropped-for-now ideas against current Gfork primitives & economics, proposing revivals only where the original drop reason changed. |
| **Edit Charter** | `amend charter: <goal/override>` | Appends reversible `UserAuthored` `rev+1` to `.gfork/sdlc.jsonl`; preview impact anytime via `gmem sdlc leaderboard --what-if-charter=<csv>`. |

*(After `apply` in a `/btw` thread, run `/compact` or open a fresh `/btw` for the next unrelated topic.)*

---

## 3. Terminal Quick-Checks (`gmem sdlc` & Verification)

```powershell
gmem sdlc status                              # 15-line live plan board
gmem sdlc status --next=3                     # top-3 mutually disjoint ready tickets (lane-aware MIS)
gmem sdlc stats --velocity                    # parallel swarm throughput, wait & conflict telemetry
gmem sdlc wt open [--slot=w1|w2|w3] [--lane=goose]  # 1-cmd warm slot (.work/wt_w{1..3}) + seeded goose_home + claim --auto
gmem sdlc wt reset --slot=w1 | wt prune       # reset clean slot (refuses dirty!) or prune prunable/stale .work/ orphans
gmem sdlc doctor [--fix] [--online] [--json]  # zero-LLM 7-check self-healer (+ STALE_BIN warn, PR #1 22KB check)
gmem sdlc pr-sync                             # retryable O(1) PR #1 fenced refresh (pr-live/pr-recent/pr-queue)
gmem sdlc claim --auto --lane=goose --actor=w2 # atomic lock-safe disjoint claim + worktree identity
gmem sdlc land <id> --sync-pr --actor=w2      # serialized rebase + MERGED + fenced docs + O(1) PR #1 + post-lock CAS GC
gmem sdlc charter show                        # inspect active Project Charter
gmem sdlc charter set --by human --max-wip=3 --max-verify-queue=3  # unlock K=3 parallel workers
gmem sdlc charter amend --by human "<override>"  # append scoped priority override (rev+1)
gmem sdlc charter history                     # list all versions
gmem sdlc charter rollback --by human <rev>   # non-destructive revert
gmem sdlc plan render --docs                  # refresh fenced README.md & future_plan blocks
gmem sdlc plan check                          # verify 0 drift / 0 mojibake
gmem sdlc leaderboard                         # (post-53A) blind-OOD Consultant scores & SaviTest wealth
goose tla review                              # 98/2 deterministic TLA+ pre-push review
```

---

## 4. Running `K=3` Parallel Implementors (`2.4–2.9×` Throughput, Zero Collision)

- **Hardware Envelope (Intel 6C/12T, 32 GB RAM, 1× GTX 1050 Ti)**:
  - **Lane Rule**: at most **`1` active `cpp`** worker (C++ build + Ninja link) and **`1` active `gpu`** worker (GTX 1050 Ti VRAM); remaining slots run **`goose`** (pure-Goose) tickets. Override only explicitly with `--force-lane`.
  - **Concurrency Guard**: set `GOOSE_JOBS=2` in parallel workers (`<= 2` concurrent `-O2`/`--release` compiles) and run each worker in its own warm linked worktree **inside `.work/`** (`.work/wt_w2`, `.work/wt_w3`) — all worktrees automatically share the main repo's `.gfork/` via `sdlc_resolve_state_root` and keep private `<wt_gitdir>/gfork_worker.json` isolation for `PreToolUse`.
- **Self-Service Merge Train & Non-Mangling Docs**:
  - Workers **never** hand-edit shared `README.md`, `future_plan_phases52_plus.md`, or `PR #1` on feature branches.
  - On verified completion (`0` mutants, Win11+WSL2 green), the worker calls `.\build_win\gmem.exe sdlc land --sync-pr --dir <wt>` which acquires `.gfork/local/land.lock.d`, rebases cleanly onto `origin/fork` (aborting cleanly on conflict), updates only the fenced `README.md`/`future_plan` blocks, pushes `HEAD:fork`, records `MERGED`, atomically refreshes fenced `PR #1` status/title (`<!-- gfork:pr-live:start/end -->`), and logs `swarm_land` velocity telemetry.
- **Live New-Research Awareness**:
  - Whenever a researcher folds new `REQ`/`KILL`/`LESSON`/`CHARTER` events or a peer lands a ticket, `.gfork/local/mmr.tip` advances and `gmem sdlc hook` (`PreInvocation`) injects a `<=55` tok `[gmem delta]` alert (`0` tok when unchanged).
- **Soft Drain**: run `gmem sdlc charter set --by human --max-wip=1 --max-verify-queue=1` to let active workers finish and prevent new claims cleanly.
