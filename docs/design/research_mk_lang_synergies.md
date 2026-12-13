# Mk-Lang Synergy, Overlap & CLI Pruning Audit for Gfork

> **Date**: 2026-12-13  
> **Source Reviewed**: `zerodayokay/Mk-Lang` (`https://zerodayokay.github.io/Mk-Lang/` — `README.md`, `doc/agents.md`, `doc/overview.md`, `doc/compiler.md`, `doc/rationale.md`, `doc/tools.md`, `Dogfoods/{README,COVERAGE}.md`)  
> **Grounded Against Current Gfork State (Phase 31B Complete)**:
> - [Gfork CLI Flags & Env Reference](../gfork_cli_flags.md)
> - [Gfork Comptime Capabilities](../gfork_comptime.md)
> - [Gfork Verification & Formal Methods](../gfork_verification_and_formal.md)
> - [Phases 31+ Roadmap](followup_plan_phases31_plus.md)

---

## 1. Executive Summary (90/10 Discipline & `/ponytails` Pruning)

`Mk-Lang` is an AI-agent-first systems language designed around **compiler-as-query-engine**, **token-budgeted CLI output**, **systematic schedule exploration**, **semantics-preserving auto-fixes (`proven` vs `compiles`)**, and **checked-release testing profiles**.

Auditing `Mk-Lang` strictly against Gfork's *actual* post-Phase-31B capabilities shows that **~60% of Mk-Lang's headline features already exist in Gfork** (often at much deeper formal or performance levels — e.g., Z3 SMT/Spacer, 116–814× TLA+ checker, `linear`/`sealed invariant`, 33–77 ms `ResidentDevSession`, `TCC_OUTPUT_EXE`, `--audit-policy`, `--verdict --format=sarif`, `--contracts-prop` with 96-step shrinking, and `stdlib/checks.goose`).

Therefore, rather than copying Mk-Lang's CLI verbatim and bloating Gfork with duplicate flags, this audit applies three rules:
1. **Prune** every Mk-Lang feature already covered by Gfork (0 duplicate commands).
2. **Unify & Extend** existing Gfork commands where Mk-Lang exposes a 10% polish gap (`--audit --format=json`, `--verdict` surviving traps, `--comptime-trace` summary footer, `--profile checked`, `prof.goose --baseline`).
3. **Adopt Selectively** only the genuinely new, high-ROI ideas that multiply Gfork's AI-agent DX, `GforkCore`/`io_ring` storage safety, and Phase 36 content-addressed architecture (`goose query`, `goose sim --explore-schedules`/`--replay-schedule`, `proven`/`compiles` fix classes + `goose explain`, `docs/agents.md` + `docs/llms.txt`, and dogfood stdlib coverage).

---

## 2. Ground-Truth Overlap & Pruning Matrix (What NOT to Duplicate)

| Mk-Lang Feature | Existing Gfork Equivalent (Post-31B) | Overlap | Decision | Unified Action & Rationale |
| --- | --- | ---: | --- | --- |
| `mk query perimeter` | `goose --audit` + `--audit-policy <file>` (`src/audit.h`) | **90%** | **Prune & Unify** | Do **not** add `query perimeter` or `--audit-json`. Honor existing `--format=json` on `--audit` and include C-package `csources`/build-hash metadata (Phase 31D). |
| `mk query expand` | `goose --dump-comptime <dir>` (`src/main.cpp`) | **95%** | **Prune** | Already writes exact `#insert #run` output. Add only a lightweight `generated-by <Name>` lookup inside `goose query` (Phase 36B). |
| `mk query panics` | `goose --verdict` + `--bce-hot` + `--bce-lines` | **80%** | **Prune & Unify** | Do **not** add a separate `panics` flag/subcommand. Add a `surviving_traps` breakdown (kept bounds + explicit `abort`/`assert`/div/ovf sites post-BCE/post-Z3) into `--verdict --format=json\|sarif` (Phase 31D). |
| `mk --timings` | `goose --stats` (`parse`, `resolve`, `tc`, `purity`, `opt`, `bce`, `z3`, `cg`, `shard`, `hash`, `cc`, `link`, `total`, `rss`) | **100%** | **Prune** | Gfork's `--stats` is already finer-grained and tracks Peak RSS + `bench/compile_cost.goose`. |
| `mk query comptime-cost` | `goose --comptime-trace` (Phase 31A) | **90%** | **Prune & Unify** | Do **not** add a new subcommand. Emit a sorted per-block time/RSS summary footer at the end of `--comptime-trace` (Phase 31D). |
| `mk test --prop` | `goose --contracts-prop` (`--seed`, `--replay`, `--repeat`, `--prop-cases`, `--filter`) | **100%** | **Prune** | Gfork already has contract-driven generation + 96-step binary/delta shrinking + Z3 proving. |
| `mk apidiff` | `stdlib/checks.goose::api_diff(baseline)` | **95%** | **Prune** | Already implemented in pure Goose via Stage-1/2 reflection tables (`#check #run`). |
| `mk --backend native` | `goose build --fast` (`TCC_OUTPUT_EXE`) + `ResidentDevSession` (`33–77 ms`) | **100%** | **Prune** | Gfork's native PE32+/ELF TinyCC + single-spec incremental dev compiler already runs with 0 external linker forks. |
| `mk sim` basic virtual time/PRNG | `goose sim` + `stdlib/sim.goose` + `web::entry_sim` | **85%** | **Extend** | Keep `goose sim --seed` as 90% default; add Mk's systematic schedule tree search + choice-vector replay as 10% opt-in (Phase 33C). |

---

## 3. Unified Extensions & Newly Adopted Features (90/10 Defaults + Wins / Cost)

### Group A — Existing Flag Unifications & 90/10 Profile Polish (Target: Stage 31D)

Small, high-leverage improvements that **shrink cognitive load** without creating parallel subcommands:

| Feature / Flag | 90/10 Tier | Exact Behavior | Wins | Cost |
| --- | --- | --- | --- | --- |
| **`--audit --format=json`** (+ C-package `csources`/hash) | **90%** (CI / Agent) | Reuses existing `--format=json` flag on `--audit` to emit structured JSON of reachable `extern fn` (symbol, `dylib`, C source files, package hash) and `trusted fn` grouped by `stdlib`/`package`/`program`. | Closes 100% of `mk query perimeter` with **0 new CLI flags**; machine-auditable supply-chain & TCB diffing in CI. | ~40 LOC in `src/audit.h` + `src/main.cpp`; zero compile-time overhead when `--audit` isn't passed. |
| **`--verdict` `surviving_traps` section** | **90%** (CI / Agent) | Extends `--verdict --format=json\|sarif` (and concise text summary) with counts & locations of remaining runtime trap sites (`bounds`, `div`, `overflow`, explicit `abort`/`assert`) after BCE + Z3. | Closes `mk query panics` inside Gfork's single canonical CI gate; gives agents an exact target list for reaching `checkfree`. | ~50 LOC reusing existing BCE/Z3 metadata; zero extra compiler pass. |
| **`--comptime-trace` summary footer** | **90%** (Dev) | Appends a compact top-N sorted summary (duration + peak RSS per `#run`/`#check` block) when `--comptime-trace` finishes. | Closes `mk query comptime-cost` with **0 new CLI flags**; immediately exposes slow comptime blocks. | ~20 LOC in `src/comptime.h`; zero overhead when `--comptime-trace` is off. |
| **`--profile checked`** *(shorthand profile)* | **90%** (Chaos / VOPR) | Single build profile combining `--release` (`-O3` / `/O2 /Ob3`) with runtime contracts, `GS_DEBUG` overflow/bounds/tag checks, and assertions **KEPT ON** (keyed in `ProfileTag`). | Eliminates error-prone manual flag combos for VOPR/Jepsen chaos testing; runs chaos campaigns at `-O3` speed while keeping every safety assertion live (**3–8× faster** chaos throughput than `--debug`). | ~25 LOC in `src/main.cpp` + `src/build.h`; adds one distinct `ProfileTag` cache directory under `GOOSE_HOME/build`. |
| **`stdlib/prof.goose --baseline <file.json>`** | **10%** (CI Perf) | Adds JSON baseline save/compare with configurable regression threshold (e.g. `--max-regress 5%`, exit non-zero on regression) to existing A/B profiler. | Turns existing `prof.goose` into an automated CI perf-regression gate across dragrace, CLI suite, and `GforkRecords`. | ~60 LOC in `stdlib/prof.goose`; zero compiler complexity. |
| **`docs/agents.md` & `docs/llms.txt`** | **90%** (AI Agents) | Concise, token-budgeted *"Writing Goose/Gfork from Rust/Go/Zig Priors"* cheat sheet (4-sigil rules, linear/sealed, `#platform`, common pitfalls) + machine-readable `docs/llms.txt` index linking the 3 coverage docs. | Cuts AI-agent hallucinated syntax & wasted search turns dramatically; enforces strict `#`/`@`/`$` discipline from turn 1. | Pure documentation (~150 lines); maintained alongside the 3 coverage docs via the standing doc-sync rule. |

---

### Group B — Storage/Concurrency Hardening & Dogfood Coverage (Target: Phase 33C)

Directly strengthens `GforkCore`, `GforkRecords`, `GforkKV`, and `io_ring` verification:

| Feature / Flag | 90/10 Tier | Exact Behavior | Wins | Cost |
| --- | --- | --- | --- | --- |
| **`goose sim --explore-schedules N --explore-depth D`** & **`--replay-schedule '0,0,1'`** | **10%** (Specialized; `--seed N` stays 90% default) | Systematic bounded schedule-tree explorer over `stdlib/sim.goose` scheduling points (`next_event` / actor/fault choices), shrinking any concurrency/crash failure to a minimal deterministic choice vector (`'0,0,1'`). | Finds subtle 2–5 step interleaving bugs deterministically without waiting for lucky random seeds, and shrinks reproductions to a 3-number CLI flag (`--replay-schedule`). | Branching factor grows exponentially with depth (`D`), so bounded by `N`/`D` (complements, never replaces, random-seed VOPR & GPU multi-seed fuzzing). |
| **`goose query validity <Fn> <sources> <invalidators>`** | **10%** (Systems / Storage) | Intra-procedural dataflow query over Stage-2 body/call graph reporting any path where a handle/slot-index/slice-offset from `<sources>` is used *after* a call to `<invalidators>` (e.g., slab compaction, `resize`, `close`, ring wrap) without re-acquisition. | Catches an entire class of real storage/runtime bugs (stale slot indices in `GforkRecords`, stale WAL offsets across compaction, stale `io_ring` slots) that type safety alone cannot express without borrow-checker friction. | Intra-procedural approximation (may report conservative warnings across opaque indirect calls; ~150 LOC over existing `BODY_*` / `CallEdgeRow`). |
| **Dogfood Stdlib API Coverage Matrix (`checks::stdlib_coverage`)** | **10%** (Release / Audit) | Stage-2 `#check #run` / build script reporting which public `stdlib/*.goose` functions are exercised across our dogfood suite (`fourneau`, `tlc`, `ggrep`/`gjq`, `GforkCore`), complementing Phase 33C runtime V4 `--check-coverage`. | Spots dead, untested, or drifting stdlib APIs before they accumulate bloat (enforces `/ponytails` stdlib minimalism). | Small script over `decl_fns` + `decl_call_edges`; zero runtime cost. |

---

### Group C — Focused Agent Query Engine & Self-Repairing Diagnostics (Target: Phase 35C / 36B)

Strictly pruned to the **6 non-overlapping queries** that neither `--audit`, `--verdict`, `--stats`, nor `--dump-comptime` already answer, plus fix-class diagnostics:

| Feature / Flag | 90/10 Tier | Exact Behavior | Wins | Cost |
| --- | --- | --- | --- | --- |
| **`goose query <subcmd> [target] [--format=json]`** | **90%** (Agents / IDE CLI) | One unified read-only introspection verb with **concise, line-capped text default** (agent token hygiene) and `--format=json` opt-in:<br>1. `sig <Name>`: signature, `requires`/`ensures`, purity, span.<br>2. `members <T>`: fields, variants, methods, `#note`s.<br>3. `shape <T>`: size, align, field byte offsets, `linear`/`sealed`/`soa`/coro frame bytes (reuses `src/type_queries.h`).<br>4. `effects <F> [--require noalloc,noblock,nopanic,nosuspend]`: transitive effect summary & pass/fail assertion (reuses `src/purity.h` + Phase 36B `effects<F>()`).<br>5. `generated-by <Name>`: traces originating `#insert #run` / `#platform` / `#html` site.<br>6. `cache`: explains shard/comptime/proof cache hit/miss keys (ties directly into Phase 36A `GforkKV` cache). | Lets humans & AI agents inspect types, ABI layouts, transitive effects, macro origins, and cache invalidations in **10–50 tokens** instead of reading thousands of lines of source or C output; `effects --require` doubles as a zero-boilerplate CI check. | ~350–450 LOC in a dedicated `src/query.h` module reading existing AST/TC/Purity/Cache structures; runs frontend up to Stage-2 check (fast via incremental cache). |
| **Fix Classes (`proven` vs `compiles`) in `--diagnostics json` & `goose fix --apply-proven`** | **10%** (Auto-repair) | Tags compiler suggested fixes as either **`proven`** (strictly semantics-preserving: missing `;`, unused import, explicit `_ =`, `#`/`@` sigil hint, missing `linear` close hint) or **`compiles`** (changes runtime behavior/types; suggest-only). `goose fix --apply-proven` applies only `proven` edits atomically + formats. | Safe automated repair loops for agents and CI without risking silent behavior corruption from heuristic "make-it-compile" edits. | Requires disciplined classification per diagnostic site (~80 LOC in diagnostic structs + `goose fix` runner). |
| **`goose explain <CODE>`** | **90%** (Onboarding / Agents) | Offline lookup printing concise cause, minimal bad/good Goose snippet, and doc pointer for stable diagnostic codes (e.g., linear move, sealed invariant violation, `#`/`@` sigil rule, GPU barrier divergence). | Instant zero-network explanation for both humans and agents; eliminates guessing on Goose-specific linear/sealed/formal errors. | Maintaining a compact table of ~25–40 core error codes (~200 LOC or embedded doc table); only assign codes to stable, frequent errors. |

---

## 4. Consolidated 90/10 CLI Surface After Pruning

To ensure Gfork's CLI stays crisp and orthogonal:
- **Zero duplicate verbs**: `perimeter` stays in `--audit --format=json`; `panics` stays in `--verdict`; `comptime-cost` stays in `--comptime-trace`; `timings` stays in `--stats`; `expand` stays in `--dump-comptime`; `prop` stays in `--contracts-prop`; `apidiff` stays in `checks::api_diff`.
- **Single formatting convention**: All new/extended commands (`--verdict`, `--audit`, `--tla-prove`, `tools/tla/*`, `goose query`) standardize on **`--format=text|json|sarif`** (concise human/agent text by default).
- **Four crystal-clear build profiles (90% path)**:
  1. `goose build --fast` — TinyCC shards, instant dev iteration.
  2. `goose build` — Default balanced `-O2` + BCE + Z3.
  3. `goose build --profile checked` — `-O3` speed + runtime contracts & `GS_DEBUG` checks ON (for VOPR / Jepsen / staging).
  4. `goose build --release [--cpu=native] [--lto=thin]` — Peak `-O3` production binary.
- **Exact phase placement in [followup_plan_phases31_plus.md](followup_plan_phases31_plus.md)**:
  - **Stage 31D**: `--audit --format=json`, `--verdict` `surviving_traps`, `--comptime-trace` summary footer, `--profile checked`, `prof.goose --baseline`, `docs/agents.md` + `docs/llms.txt`, and 31C/31D coverage doc-sync.
  - **Phase 33C**: `goose sim --explore-schedules` / `--replay-schedule`, `goose query validity` (protecting `GforkCore`/`GforkRecords`/`io_ring`), and dogfood stdlib coverage matrix.
  - **Phase 35C / 36B**: `goose query {sig,members,shape,effects --require,generated-by,cache}` (unified with Phase 36A `GforkKV` cache & Phase 36B `effects<F>()`), `proven`/`compiles` fix classes (`goose fix --apply-proven`), and `goose explain <CODE>`.
