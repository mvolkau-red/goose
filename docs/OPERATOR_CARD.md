# Gfork Operator's Field Card (Daily Commands, Compaction & Fresh Workers)

> **Pin this file** — everything you need to steer Gfork's agentic SDLC on one screen.  
> **Single Live Plan Dashboard**: [`docs/design/future_plan_phases52_plus.md`](design/future_plan_phases52_plus.md) · **Full Architecture & Glossary**: [`docs/design/research_verified_agentic_sdlc_and_meta_meta_learning.md`](design/research_verified_agentic_sdlc_and_meta_meta_learning.md) · **MDL Self-Learning Bench**: [`docs/design/research_kolmogorov_mdl_consultants_and_beyond_deltadb.md`](design/research_kolmogorov_mdl_consultants_and_beyond_deltadb.md).

---

## 1. Starting & Sustaining the Main Implementor (Zero Context Decay)

- **Start any Implementor session** *(post-`52-0`)*:
  > `Wake as implementor and work the queue.`
  *(Runs continuously through every `CONTRACTED` item until the queue is empty or you stop/steer it — never stops arbitrarily before `54+`! Tip: use `/goal` for unattended marathon runs. For a 2nd/3rd parallel implementor — e.g. *"Implementor: finish PR #2"* — just open a new chat and ask; it auto-creates & auto-cleans its own `../goose_wt_<slug>` worktree!)*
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
gmem sdlc charter show                        # inspect active Project Charter
gmem sdlc charter amend --by human "<override>"  # append scoped priority override (rev+1)
gmem sdlc charter history                     # list all versions
gmem sdlc charter rollback --by human <rev>   # non-destructive revert
gmem sdlc plan check                          # verify 0 drift / 0 mojibake
gmem sdlc leaderboard                         # (post-53A) blind-OOD Consultant scores & SaviTest wealth
goose tla review                              # 98/2 deterministic TLA+ pre-push review
```
