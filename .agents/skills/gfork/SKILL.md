---
name: gfork
description: >-
  Development, review, verification, and benchmarking workflow for Gfork
  (this Goose fork on branch `fork`, PR #1, tracking upstream `aardappel/goose`
  `master`). Use whenever implementing features or phases, syncing upstream,
  running multi-round `/ponytails` + semantic compression audits, benchmarking,
  or updating docs and PR #1 in this repository.
version: "2026-12-24.1"
---

# Gfork Development Playbook

**Gfork** is this Goose fork (`origin/fork`, PR #1, tracking upstream `aardappel/goose` `master`).
Always pair this skill with [ponytails](../ponytails/SKILL.md) and [gfork-cli](../gfork-cli/SKILL.md) (for `gmem` wake/SDLC/Charter/Fold, 5 CLIs, and 98/2 queries). Local machine build/venv paths live in untracked `.gfork/local/machine.md`; live operational gotchas live as seeded `LESSON` nodes in `gmem` (`.gfork/sdlc.jsonl`).

## Core Design Invariants (Never Violate)

1. **One general mechanism per need — 95/5 One-Way Pit-of-Success.** Ship ONE canonical safe, fastest-by-default API for 95% of cases (`#for`/`#if`/`#assert`, strict `json::decode<T>`, `///` `doc_of` + `#json`, explicit share-nothing handles), with explicit opt-out knobs for the remaining 5%. Never add benchmark-only flags, HTTP-specific C bypasses, one-off DSL hacks, or parallel lenient/strict/old/new wrappers. Every optimization must generalize across Goose workloads (web, TLA+, CLI, parsers, DB, GPU).
2. **0 new reserved keywords (`45` total) & strict 4-sigil discipline.** `#`/`#!` = comptime/codegen/routes/GPU; `@`/`@!` = formal verification & proofs ONLY; `$` = interpolation/templates; `const` = immutability & value generics. Contextual words (`is`, `invariant`, `from`) keep identifier compatibility.
3. **Use the fastest fork defaults everywhere — never leave 2×+ perf on the floor.** Reuse `search.goose` (AVX2/Teddy/SWAR), `vsimd.goose`, `io_ring.goose`, `json::skip_container_simd`, `sqlite::reg_stmt`, `linear`/`sealed` zero-byte witnesses, `soa struct`, `bitmap_pool`, `swar.goose`, and `csr.goose`. Hunt for linear field chains, runtime escaping of compile-time ASCII literals, scalar `skip()`, and $O(N^2)$ scans.
4. **Dogfood formalization, verification & CAS soundness.** Model concurrent protocols in `docs/design/*.tla` (wired into `test/tla_ci.goose` with non-vacuous `\* @sometimes`), prove invariants/bounds with Z3 (`requires`/`ensures`/`sealed struct invariant`/`@monoid`), enforce protocols statically with `linear`+`sealed`, and wire any new reflection/note/doc feature into `src/ast_hash.h` (keeping `//` comments 0-recompile invariant).
5. **20%→80% Leverage & Net-Negative-LOC Bias.** Before adding abstractions, check whether a tiny lever lets us **delete** duplicate helpers/parsers (net-negative LOC). Keep `stdlib/` pristine (`docs/agents.md` <= 110 lines, `0` new `stdlib/` files) and isolate domain engines in strict 1-cone opt-in `packages/`. Drop obsolete wrappers cleanly while preserving upstream test suites.
6. **Runtime header sync.** Any edit to `src/runtime/*.h` MUST immediately run `goose --gen-runtime-header` so `src/runtime_inline.cpp` stays bit-for-bit in sync before rebuilding.
7. **Idiomatic, compact Gfork.** Prefer `?`/`??`, optional semicolons, `fn f() = expr`, `.{ ... }`, bare `.Variant`, `x is .Some(v)`, `a, b = x, y`, `#for`/`#if`/`#assert`, `$for`/`$if`. Never cram multiple statements onto one line with `;`.

## The 7-Step Gfork Phase Loop

### 1. Upstream Sync, Wake & Pass-2 Pre-Stage Gate
- Fetch/check `origin/master` and integrate upstream cleanly into `fork` before each new phase.
- Run `gmem wake --role=implementor --next` and re-read [`docs/design/future_plan_phases52_plus.md`](../../../docs/design/future_plan_phases52_plus.md) + [`docs/design/correction_plan.md`](../../../docs/design/correction_plan.md) before EVERY stage.
- Run Pass-2 distillation over `CAPTURED` rows in `correction_plan.md` (verify `file:line`, enforce `C1` `<=50`L/`>=2×`, `20/80`, 1-cone, Principle #9 firewall, `<=120` soft / `<=200` hard lines).

### 2. Plan & Scope
- Confirm exact files touched, verification tests, TLA+/Z3 coverage, and exit gates before coding. Prefer deletion/compression over wrappers.
- Parallelize upcoming kill-gate experiments in isolated background subagents (strictly writing only to scratch, never tracked files concurrently!).

### 3. Implement & Dogfood
- Claim ticket via `gmem sdlc claim <id>` (respecting TOC WIP rope & disjoint cones); dogfood `gmem` + 5 CLIs (`gfork-cli` skill).
- Add focused tests (`test/phase<N>_verify.goose` propagating `exit(rc)`) testing both positive and negative/fail-closed guards.
- Update `docs/design/*.tla` + `test/tla_ci.goose` for protocol changes and `tree-sitter/grammar.js` for syntax changes.

### 4. Mandatory Multi-Round `/ponytails` Review + Semantic Compression + Mutant Gate
Run independent read-only `research` subagents (never trust self-review alone) until **`CONVERGED (0 P0, 0 P1, 0 P2)`**:
- **Round 0 (`--unslop` Pre-Flight, single pass)**: Run once `goose query unslop <touched_files> --diff-base=HEAD --budget=15 --format=json` to sweep exact `proven_lossless` slop upfront.
- **Rounds 1–2 (Split Parallel Auditors)**:
  - **C/C++ Auditor**: `src/` & `packages/*/src/` for P0 safety/UB/races/leaks, P1 hot-path/SIMD/alloc gaps, P2 cleanups.
  - **Goose/TLA+/Docs Auditor**: `stdlib/`, `packages/`, `tools/`, `bench/`, `docs/design/*.tla`, `test/` for P0 correctness/security/RFC/linearity/TLA+ vacuity, P1 perf/copy/branching gaps, P2 duplication/drift.
- **4-Point Semantic & Syntax Compression + Generalization Pass (every round)**:
  1. **95/5 One-Way**: One canonical safe/fast API; zero parallel legacy/lenient duplicates.
  2. **20%→80% & Generalization**: Delete duplicated helpers; keep `stdlib/` pristine (`docs/agents.md <= 110L`) and packages strictly 1-cone.
  3. **Perf-on-the-Floor**: Eliminate linear field chains, scalar `skip()`, runtime literal escaping, and $O(N^2)$ loops.
  4. **CAS & Soundness**: Verify `src/ast_hash.h` hashing and non-vacuous `@sometimes`.
- **Fix → Rebuild Win11 + WSL2 (`0` warnings, never concurrently!) → Re-verify → Round 3+ Convergence Reviewer** until `CONVERGED (0 P0, 0 P1, 0 P2)`.
- **Layer-1 Adversarial Red-Team & Mutant Gate (Mandatory Before Stage Commit)**:
  Spawn a fresh isolated subagent (`Workspace: "share"` or `"branch"`, setting `GOOSE_STDLIB="$PWD/stdlib"`) to verify:
  1. **Diff-Integrity, Firewall & Anti-Slop**: No weakened `expect`/`requires`/`ensures`/`@sometimes`/`tla_ci`, `docs/agents.md <= 110L`, `runtime_inline.cpp` synced, Principle #9 upstream firewall respected, `goose check --unslop --fail-on-proven` = `0` regressions.
  2. **5–10 Surgical Mutants (`0` Survivors)**: Mutate newly shipped guards/bounds/wire/CAS/barriers and prove new tests/Z3/TLA+ fail on EVERY mutant.
  3. **Pass-1 Capture (`<30 s`)**: Emit up to 3 out-of-scope `C0–C3` findings (`file:line`) into `correction_plan.md` / `gmem sdlc`.

### 5. Quiet, Uncontended Cross-Platform Benchmarks
- Run benchmarks ONLY on an idle machine (drain all parallel pilots/builds first!).
- **Pre-Authorized External Tools**: Never skip real parity or rival benchmarks because a tool/service is missing (`pyarrow`, `duckdb`, `k6`, Valkey, Postgres, MinIO, Keycloak, etc.) — install/build/pull in WSL2/Win11/Podman, run real apples-to-apples comparisons, and tear down temporary containers afterward.
- Report **absolute metrics AND exact `×` / `%` deltas** + concise "why", verify byte-for-byte parity, and log transferable lessons as `C1`/`C2` or `LESSON` tombstones.

### 6. Full Cross-Platform Verification Gate
- **0 warnings** on Windows (`build_win` Ninja/ccache/lld) and WSL2 modular 17-TU + PCH + `ccache` + `lld` (paths in `.gfork/local/machine.md`; never rebuild Win11 & WSL2 concurrently; iterate on one fast platform with `goose run`/`--fast`, run full `-O3` gate once per stage).
- **Windows & WSL2**: phase-specific `test/phase*_verify.goose`, `test/tla_ci.goose` (freshly built `tlc`, auto-discovering all `docs/design/*.tla`), `goose format --verify` on touched `.goose` files, `test/format.py` on WSL2, and `npx tree-sitter test` when syntax changes.

### 7. Docs, Matrices, Research Feedback, PR #1, Clean, Commit & Push
- Update [`README.md`](../../../README.md) (live SDLC-synced surface: move merged tickets from `🟡 In Progress / Partial` to `✅ Live`, keep unimplemented `53C`/`54+` items explicitly marked `🟡 Partial` or `🗺️ Planned`, refresh `HEAD`/upstream SHA & repo counts — `lesson_live_readme_sync`), [`docs/design/future_plan_phases52_plus.md`](../../../docs/design/future_plan_phases52_plus.md) (`✅ DONE (<sha>)` + Mermaid), [`docs/design/correction_plan.md`](../../../docs/design/correction_plan.md), live capability matrices (`docs/gfork_capability_matrix.md`, `docs/gfork_tla_adoption_guide.md`), and flag/correct any empirical blueprint findings directly in `docs/design/research_*.md`.
- Record `gmem sdlc verify --pass` + `gmem sdlc merge` + `gmem sdlc plan check` (`0` drift, `0` mojibake), and emit a compact **5-line SDLC & Learning Telemetry Digest** at EVERY step & phase close: (1) Episodes captured (`.gfork/episodes/` total + `steer_tier=3` human `teach:` count + `mmr`), (2) SDLC health (`DONE/PLANNED/FRICTION/KILLED/LESSONS`, TOC WIP, rework rounds, mutants killed `N/N`), (3) Compression & token economy (`wake_tok/512`, net LOC delta, `unslop` regressions), and (4) post-`53A`: `gmem sdlc leaderboard` (`KOLMO-UNSLOP`/`SILICON-CROWN`/`META-IT` blind-OOD `MagSaviW`, net MDL bits saved, LOO/Ratchet actions, & `GFTBLv1` skeleton token savings).
- At **Phase-Close**: re-bench on `--release --cpu=native`, refresh `docs/benchmarks.md` §1 Current-State tables **in-place**, sync `README.md` (live status badges, active `53C`/`54+` queue, headline numbers & freshness note), living docs & **PR #1** title + body (`<= 25 KB`, full `https://github.com/mvolkau-red/goose/blob/fork/...` URLs, `BROKEN_404=0`, `BAD_CHARS=0`).
- Remove `.work/` and `comptime-generated/`, verify clean `git status --short`, commit on `fork`, and push `git push origin fork`.

## Operational Hygiene & Resource Locks
- **Time-Boxing**: Always set `NotificationTimeoutSeconds` (`60–90s` quick, `120–180s` full) on every non-daemon `run_command`; bound loops/tests with explicit timeouts.
- **PowerShell 5.1 & WSL2**: No `&&`/`||` or POSIX flags in PowerShell; write small `.sh` scripts in scratch for complex WSL2 bash commands instead of nested quoting.
- **Contention Locks**: Cap background pilots to `<=4` threads; serialize 4 GiB dGPU (`GTX 1050 Ti`) workloads; keep UMA `vk_rt` disjoint from DDR4 CPU benches; drain ALL pilots before quiet benchmarks.
- **Parallel Implementors (Auto-Worktree & Auto-Cleanup)**: Before touching `e:\Dev\goose`, check `gmem sdlc status` + `git status --short`. If another task is `CLAIMED` or uncommitted in `e:\Dev\goose`, **automatically** spin up `git worktree add ../goose_wt_<slug> -b <branch> origin/fork` (or checkout the target PR branch), work strictly inside that worktree with an isolated build dir (`build_win_<slug>/` if building C++, serialized against any active benchmark), verify + rebase cleanly onto `origin/fork`, land at a clean commit boundary, and **automatically clean up** (`git worktree remove ../goose_wt_<slug>`, delete `build_win_<slug>/`, and `git branch -d <branch>`).
- **Auto-Proceed (No Artificial Phase Stops)**: Once a stage passes all gates and commits cleanly, run `gmem wake --role=implementor --next` and proceed automatically to the next `CONTRACTED` ticket. **Never stop arbitrarily at a phase boundary** (e.g. before `54+`) — keep working continuously until the active `CONTRACTED` queue is empty or the user explicitly stops/steers you.
