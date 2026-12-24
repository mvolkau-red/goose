---
name: gfork
description: >-
  Development, review, verification, and benchmarking workflow for Gfork
  (this Goose fork on branch `fork`, PR #1, tracking upstream `aardappel/goose`
  `master`). Use whenever implementing features or phases, syncing upstream or
  prominent forks, running multi-round `/ponytails` + semantic compression
  audits, benchmarking (dragrace, compiler, TLA+, SIMD, GPU), or updating docs
  and PR #1 in this repository.
version: "2026-12-22.2"
---

# Gfork Development Playbook

**Gfork** is the official name of this Goose fork (`origin/fork`, PR #1, tracking upstream `aardappel/goose` `master`).
Always pair this skill with [ponytails](../ponytails/SKILL.md) (read it before coding or reviewing).

---

## Core Design Invariants (Never Violate)

1. **One general mechanism per need — 95/5 One-Way Pit-of-Success.** Do ONE thing in ONE canonical way for 95% of cases (safe, fastest-by-default: e.g. `#for`/`#if`/`#assert` over legacy `const for`/`const if`, strict `json::decode<T>`/`encode<T>`, explicit `///` `doc_of` + `#json` over `#desc`/`#rubric` proliferation, explicit share-nothing handles over hidden globals), with explicit opt-out knobs/reasoning for the remaining 5%. Never add benchmark-only flags, HTTP-specific C bypasses, one-off DSL hacks, or parallel lenient/strict/old/new duplicate APIs. Every optimization or abstraction must generalize across Goose workloads (web, TLA+, CLI, parsers, DB, GPU).
2. **0 new reserved keywords & strict 4-sigil discipline.** `#`/`#!` = compile-time & codegen (`#if`, `#for`, `#assert`, `#requires`, `#run`, `#insert`, `#check`, `#platform`, `#gpu::kernel`, `#hot`, `#web::*`, `#comptime(native)`); `@`/`@!` = formal verification & proofs ONLY (`@monoid`, `@must_use`, `@expect`, `@spec::*`, `@vopr::*`); `$` = string/template interpolation & control flow (`$for`/`$if`/`$else`/`$do`/`${=raw}`); `const` = immutability & compile-time value generics (prefer `#if`/`#for`/`#assert` over legacy `const if`/`const for` per `docs/agents.md`). Contextual words (`is`, `invariant`, `from`) keep identifier compatibility.
3. **Use the fastest fork defaults everywhere — never leave 2×+ perf on the floor.** If a fast primitive exists in Gfork (`stdlib/search.goose` AVX2/Teddy + `< 16 B` inline SWAR, `stdlib/vsimd.goose`, `stdlib/io_ring.goose`, `json::skip_container_simd`, `sqlite::reg_stmt`, `linear`/`sealed` zero-byte witnesses, `soa struct`, `bitmap_pool`, `swar.goose`), every semantically similar path must use it. Actively hunt for linear field-compare chains (use compile-time `len` + first-byte dispatch), runtime escape-scanning of compile-time ASCII literals (bake `.rodata` prefix/key literals at `#run`), scalar `skip()` where SIMD scanners exist, and $O(N^2)$ scans (replace with `stdlib/csr.goose`).
4. **Dogfood formalization, verification & CAS soundness.** Cover state machines with TLA+ specs (`docs/design/*.tla`, wired into `test/tla_ci.goose` with non-vacuous `\* @sometimes` checks), prove algebraic/bounds/invariant properties with Z3 (`requires`/`ensures`/`sealed struct invariant`/`@monoid`), enforce protocols statically with `linear` + `sealed`, and ensure ANY new reflection/note/doc feature (`Q_DOC_OF`, `SVariant::notes`, invariants) is wired into `src/ast_hash.h` so Stage 36A BLAKE3 CAS never serves stale artifacts while keeping ordinary `//` comments 0-recompile invariant.
5. **20%→80% Leverage & Net-Negative-LOC Bias (No Stale Back-Compat Layers).** Before adding a new package or abstraction, check whether a tiny 20% compiler/stdlib lever unlocks 80% of current + future phases and lets us **delete** duplicate parsers, helpers, or wrappers (net-negative LOC). Keep `stdlib/` pristine (`docs/agents.md` ≤ 110 lines) and isolate specialized engines cleanly in opt-in `packages/` with 1 distinct dependency cone per package. Gfork has no public version lock yet — drop obsolete wrappers, dead code, and indirect adapters cleanly (except preserving upstream test compatibility where upstream suites run).
6. **Runtime header sync.** Any edit to `src/runtime/*.h` MUST immediately run `.\build_win\goose.exe --gen-runtime-header` (or WSL2 `goose --gen-runtime-header`) so `src/runtime_inline.cpp` stays bit-for-bit in sync before rebuilding.
7. **Write idiomatic, compact Gfork — use what the language gives you.** Avoid Go/C ceremony: prefer `?` / `? { ... }` / `? return` / `??` over `let v, ok = ...; if !ok { ... }`, optional semicolons at newline, `fn f() = expr`, `.{ ... }` structural records, bare `.Variant`, `x is .Some(v)`, `const` type inference, `let a, b = x, y` (and parallel `a, b = x, y` multi-assign once landed), `#for`/`#if`/`#assert`/`#requires`, and `$for`/`$if`/`$do` templates. Never artificially cram multiple statements onto one line with `;` (e.g. `a = 1; b = 2;`) — give each statement its own line or use multi-target assignment (`a, b = 1, 2`).

---

## The 7-Step Gfork Phase Loop

Execute these 7 steps in order for every phase or substantial change:

### 1. Upstream & Ecosystem Sync
- Check upstream `origin/master` (and periodically survey prominent `aardappel/goose` forks/PRs for high-value fixes or idioms).
- Merge upstream cleanly into `fork` without dropping Gfork features or tests.
- **Mandatory Pre-Stage Plan Rescan (BEFORE EVERY STAGE, Not Just Phase Start)**: Re-read active roadmap docs (`docs/design/future_plan_phases52_plus.md`, `docs/design/correction_plan.md`, `HANDOVER.md`) before starting **every** stage or wave — side-thread research agents may have folded new `CP-*` items, live `C0` catches, or empirical kill-gates mid-phase; deduplicate, mark completed/obsolete items, and capture newly uncovered synergies.
- **Pass-2 Correction Distillation (`docs/design/correction_plan.md`, Mandatory Pre-Phase / Major-Stage Gate)**: Before coding a new phase (or major multi-subsystem stage), run Pass 2 over all `CAPTURED` rows in [docs/design/correction_plan.md](../../../docs/design/correction_plan.md): deduplicate, verify `file:line`/symbols/dependency cones against live `HEAD`, enforce `C1` (`<=50` LOC & `>=2×`) and `20/80` net-negative-LOC bars, fold surviving `C0`/`C1`/`C2` items into the next natural file-touch stage in `future_plan_phases52_plus.md` (`INTEGRATED(<stage>)` — zero double-rewrites!), batch-patch `C3` doc/research drift (`FIXED_IN_DOC`), reject bloat (`KILLED(reason)`), and prune resolved items so steady-state `correction_plan.md` stays `<=120` lines soft / `<=200` hard.

### 2. Plan & Scope
- Confirm exact files touched, verification tests, TLA+/Z3 coverage, and benchmark exit gates before writing code.
- Prefer deleting/compressing code over adding wrappers. Keep changes atomic per stage.
- **Parallelize upcoming kill-gate experiments**: Whenever a later phase depends on an unverified empirical gate (e.g., local SLM `pass@16`, rival benchmark, or prototype feasibility), spawn an isolated background subagent to run the experiment in parallel with current-stage implementation so results land *before* reaching that phase and cut total wall time.

### 3. Implement & Dogfood
- Implement using Gfork's core primitives (see Invariants #3 & #4).
- **Dogfood Gfork's Agent CLI Suite (`gfork-cli`)**: Once `gmem` and the 5 CLIs (`ggrep`/`gfd`/`gdu`/`gjq`/`gawk`) are staged in `build_win/` (Win11) / `/home/dadhi/goose_wsl_mod/` (WSL2) (or on `PATH`), follow [gfork-cli/SKILL.md](../gfork-cli/SKILL.md) — use `gmem` (`wake`/`find`/`zoom`) for stateful navigation and `ggrep`/`gfd`/`gdu`/`gjq`/`gawk` for bounded workspace search, logs, JSON, and CSV instead of raw PowerShell `Select-String`/`Get-ChildItem` or unbounded `grep`/`find`.
- Add focused tests (`test/phase<N>_verify.goose` with `exit(rc)` propagation) exercising both positive paths and compile-fail/runtime safety guards.
- Add or update TLA+ specs in `docs/design/` + `test/tla_ci.goose` for any new concurrency, I/O, or state-machine protocol.
- Keep `tree-sitter/grammar.js` in sync whenever syntax changes (`cd tree-sitter && npx tree-sitter test`).

### 4. Mandatory Multi-Round `/ponytails` Review + Semantic Compression
Run read-only `research` subagents (never trust self-review alone) until **`CONVERGED (0 P0, 0 P1, 0 P2)`**:
- **Round 0 (Mechanical `--unslop` Pre-Flight — Single-Pass, Always Active)**:
  Run **once** (never inside an iterative thrash loop!) `goose query unslop <touched_files> --diff-base=HEAD --budget=15 --format=json` to sweep exact `proven_lossless` mechanical slop (`U1–U5`) upfront so Round 1–2 auditors spend 100% of their context on deep P0/P1 bugs and algorithmic/semantic compression. Log accept-rate/FPR telemetry via `scripts/profile_agent_tools.py`.
- **Round 1 & 2 (Split Auditors in parallel)**:
  - **C/C++ Auditor**: inspects `src/` & `packages/*/src/` for P0 bugs (memory safety, UAF, leaks, races, SQ/CQ overflow, stale OVERLAPPED, linker/flag mismatches, UB), P1 hot-path/SIMD/allocation gaps, and P2 cleanups.
  - **Goose/TLA+/Docs Auditor**: inspects `stdlib/`, `tools/`, `bench/`, `docs/design/*.tla`, `test/` for P0 correctness/security/RFC/linearity/TLA+ vacuity bugs, P1 N+1/copy/FFI/branching gaps, and P2 duplication/doc drift.
- **Semantic & Syntax Compression Pass** (explicitly check every round):
  - **95/5 One-Way Check**: Are we shipping one canonical Pit-of-Success API/syntax for 95% of cases with explicit opt-out for the 5%, or did we introduce parallel ways to do the same job (e.g., duplicate `write`/`write_obj`, `#desc` vs `///`, legacy `const for` vs canonical `#for`)?
  - **20%→80% & Pruning Check**: Can a small shared lever replace multiple duplicate helpers, manual parsers, or speculative packages (net-negative LOC)? Is every package scoped to 1 clean dependency cone (0 `stdlib/` bloat, `docs/agents.md` ≤ 110 lines)?
  - **Perf-on-the-Floor Check**: Did we leave 2×+ perf on the floor via linear field dispatch, scalar `skip()`, runtime re-serialization of compile-time constants/schemas, O($N^2$) loops, or missing SIMD/SWAR/`io_ring`/`PageBuf` reuse?
  - **CAS & Soundness Check**: Does every new compile-time reflection/note/doc query hash cleanly in `src/ast_hash.h` (0 stale CAS hits, `//` comments remain private & 0-recompile)?
- **Fix → Rebuild Win & WSL2 (0 warnings) → Re-verify** after each round.
- **Round 3+ Convergence Reviewer**: single subagent verifying every fix and confirming **`CONVERGED (0 P0, 0 P1, 0 P2)`**. Never stop while any P0, P1, or P2 remains.
- **Layer 1 Adversarial Red-Team & Mutant Gate (Mandatory Before Stage/Track Commit)**: Spawn a fresh independent subagent (`self` in `Workspace: "branch"` or `"share"`, or read-only diff auditor + isolated mutant runner — zero shared implementer bias!) to run two checks on the stage diff before committing:
  1. **Diff-Integrity, Firewall & Anti-Slop Audit**: Verify no existing `expect`, `requires`, `ensures`, `@sometimes`, or `tla_ci` assertions were silently weakened or deleted, `docs/agents.md <= 110` lines, `src/runtime_inline.cpp` matches `--gen-runtime-header`, edits to hot upstream files (`src/typecheck*.h`, `src/bce.h`, `src/ast.h`, `src/lexer.h`, `src/main.cpp`) respect the **Upstream Merge-Conflict Firewall** (Principle #9), and `goose check --unslop --fail-on-proven --format=json` reports **`0` new `proven_lossless` slop regressions** on the stage's touched `.goose` targets.
  2. **5–10 Surgical Mutants (`0` Survivors)**: Inject 5–10 targeted mutations into the newly shipped logic inside the isolated workspace (e.g., flip `<`→`<=`, drop a `#policy`/bounds/CT/barrier check, corrupt a wire/cold-segment byte, tweak a CAS key) and confirm the new tests, Z3 proofs, or TLA+ specs **fail** on every single mutant. Any surviving mutant indicates a vacuous test/proof — strengthen the test/spec before committing!
  3. **Pass-1 Zero-Friction Capture (`<30 s`)**: Emit up to 3 out-of-scope `C0–C3` candidate rows (`Bucket | Target file:line | 1-line finding`) for [docs/design/correction_plan.md](../../../docs/design/correction_plan.md) without derailing the active stage; never defer a blocking `C0` for the active stage into the ledger.

### 5. Quiet, Uncontended Cross-Platform Benchmarks
- Run benchmarks ONLY when no compiler builds or heavy background tasks are running (idle CPU; pin server/loader cores on Linux).
- **Never skip real external checks or comparisons (Pre-Authorized Installs)**: Whenever a verification check, parity test, or benchmark calls for an external library, database, CLI tool, load generator, or service container that is not yet installed (e.g., `pyarrow`, `duckdb`, `memtier_benchmark`, `k6`, Valkey, Dragonfly, Garnet, RocksDB/LMDB, Polars, `ugrep`, `brotli`, MinIO, Postgres, Keycloak 26, Qdrant, Tantivy, TigerBeetle), **install, build, or pull it** in WSL2 (e.g. via `uv` into `/home/dadhi/.venv_gfork` or `apt-get`), Windows, or Podman to run real apples-to-apples verification & head-to-head comparisons instead of skipping or substituting synthetic estimates. Tear down temporary containers/artifacts afterward.
- **Always report BOTH absolute metrics AND exact win/loss factors (`×` and `%` delta) vs baseline & competitors, plus a concise "why"**:
  - **WSL2 HTTP Dragrace** (`fourneau-zig` head-to-head + TLS 1.3/kTLS + official Conduit `schema.sql`):
    ```bash
    GOOSE_BIN=/home/dadhi/fourneau_goose30 WARMUP=2s DURATION=5s bash bench/fourneau/run_fourneau_zig_wsl.sh
    ```
  - **Windows 11 HTTP (`windows-iocp` 4w vs `GOOSE_WEB_LEGACY_IO=1` `WSAPoll`)**:
    Run `bench/fourneau/compare.goose` (`--scale 2 --full-verify`) against `--workers 4` IOCP and `--workers 1` legacy `WSAPoll`.
  - **Compiler & Resident Dev**: `bench/compile_cost.goose --telemetry` + `goose dev --bench-edit` (WSL2 ext4 + Windows, cold/warm/1-edit + Peak RSS).
  - **TLA+ / SIMD / GPU**: run the affected suite (`tools/tla/`, `bench/gpu/`, `stdlib/prof.goose` A/B harness) whenever those subsystems change.
- Verify byte-for-byte parity (`/catalog` 8,700 B, `/sse` 988 B, Conduit `/api/articles` 6,873 B, GPU 0 mismatches) on every benchmark run.
- **Closed-Loop Benchmark-to-Optimization Feedback**: Treat every benchmark as an active learning loop, not a passive scoreboard — declare explicit expectation targets vs. the fastest rivals before running, diagnose every `MISS` or `SURPRISE_WIN` via `prof::triage_bottleneck` / `trace_ir` (copy amp, syscalls/`flush` coalescing, SIMD utilization, lock/boundary tax), fix immediate bottlenecks in-stage, and log transferable cross-domain perf lessons as `C1`/`C2` rows in [docs/design/correction_plan.md](../../../docs/design/correction_plan.md) so wins compound across subsystems!

### 6. Full Cross-Platform Verification Gate
All of the following must pass before committing:
- **0 C++ compiler warnings** on Windows (`cmake --build build_win --target goose goose_lsp_test -j 8`) and WSL2 (`cmake --build /home/dadhi/goose_wsl_mod --target goose goose_lsp_test -j 8` — prefer modular 16-TU + PCH + `ccache` + `lld` over legacy unity `/home/dadhi/goose_wsl_unity`!).
- **Windows**: `phase30_verify`, `phase29a_verify`, `phase29b_verify`, `phase27c_verify`, `phase27d_verify` (plus any phase-specific suites), `goose format --verify` on all touched `.goose` files, and `cd tree-sitter && npx tree-sitter test` (**50/50 = 100%**).
- **WSL2**: `phase30_verify`, `tla_ci` (**33/33** using a freshly built `tlc` from `tools/tla/tlc.goose` — never legacy `/home/dadhi/tlc_27c`!), `phase29a_verify`, `phase29b_verify`, and `PYTHONPATH=scripts:test python3 test/format.py /home/dadhi/goose_wsl_mod/goose`.

### 7. Docs, Capability Matrices, Research Feedback, PR #1, Clean, Commit & Push
- **Mandatory Per-Stage Roadmap, Capability Matrix & Research Feedback Loop**: On EVERY completed stage, track, or wave commit:
  1. Mark the completed section **`✅ DONE (<sha>)`** and refresh the top `Status` header + Mermaid node inside [docs/design/future_plan_phases52_plus.md](../../../docs/design/future_plan_phases52_plus.md).
  2. **Update Live Capability Matrices**: Whenever a stage ships, wires, lifts a ceiling, or uncovers a new wall across storage/cluster/query/stream/ledger/search/CRDT/bridges OR TLA+/formal verification, update the affected rows immediately in [docs/gfork_capability_matrix.md](../../../docs/gfork_capability_matrix.md) and the live TLA+ Capability Matrix in [docs/gfork_tla_adoption_guide.md](../../../docs/gfork_tla_adoption_guide.md) so no gap falls through the cracks.
  3. **Research-Doc Feedback Loop (Flag & Correct Empirical Findings)**: Whenever implementation uncovers a wrong assumption, stale `file:line` citation, dead-end, hidden ceiling, unexpected perf/LOC delta, or better simplification vs. the backing blueprint (`docs/design/research_*.md`), **flag or correct it directly in that `docs/design/research_*.md` file** (inline correction or concise `> [!NOTE] Implementation Feedback (<stage>, <sha>)` callout) so empirical knowledge is preserved and never lost!
  4. **Pass-1 Correction Ledger Sync**: Append any out-of-scope `C0–C3` discoveries (`CAPTURED`) and prune `INTEGRATED(<this-stage>)` rows in [docs/design/correction_plan.md](../../../docs/design/correction_plan.md) (`<=120` soft / `<=200` hard steady-state lines).
- **Mandatory Phase-Close Re-Benchmark & Live-Doc-Sync Gate**: Before closing **ANY phase** or advancing to the next, re-run all phase-affected benchmarks on `--release --cpu=native` and update the master benchmark ledger ([docs/benchmarks.md](../../../docs/benchmarks.md) — **always update the single top-level "Current State" full benchmark tables *in-place* so visitors see live numbers immediately, and log phase-over-phase deltas below in the Historical Progression appendix; never append new numbers at the bottom over stale top tables!**), **live capability matrices** ([docs/gfork_capability_matrix.md](../../../docs/gfork_capability_matrix.md), [docs/gfork_tla_adoption_guide.md](../../../docs/gfork_tla_adoption_guide.md)), living coverage references ([docs/gfork_cli_flags.md](../../../docs/gfork_cli_flags.md), [docs/gfork_comptime.md](../../../docs/gfork_comptime.md), [docs/gfork_verification_and_formal.md](../../../docs/gfork_verification_and_formal.md), [docs/gfork_gpu.md](../../../docs/gfork_gpu.md), [docs/gfork_syntax_and_dx.md](../../../docs/gfork_syntax_and_dx.md), [docs/gfork_pattern_matching.md](../../../docs/gfork_pattern_matching.md), [docs/stdlib.md](../../../docs/stdlib.md), [docs/index.md](../../../docs/index.md)), any affected `docs/design/research_*.md` feedback notes, [docs/agents.md](../../../docs/agents.md) (strictly ≤110 lines!), [docs/fork_changes.md](../../../docs/fork_changes.md), subsystem READMEs ([bench/fourneau/README.md](../../../bench/fourneau/README.md), [bench/gpu/README.md](../../../bench/gpu/README.md)), and [HANDOVER.md](../../../HANDOVER.md) with measured numbers and `×` factors.
- Update **PR #1 title AND description** (`gh pr edit 1 --title "..." --body-file ...` — **never** leave the PR title stuck on an older phase, and keep the PR body **<= 25 KB** by replacing Current-State tables/highlights *in-place* instead of appending stacked per-phase walls of text — archive verbose stage history in `docs/design/`!). Before editing, programmatically verify: (1) every link uses a full `https://github.com/mvolkau-red/goose/blob/fork/...` URL (never relative file links) **and** every linked file path exists in `git ls-tree -r --name-only origin/fork` (**`BROKEN_404=0`** — commit referenced docs first or keep uncommitted docs unlinked), (2) PR #1's Headline Benchmarks table matches `docs/benchmarks.md` §1 Current-State tables **100%** with zero stale rows, and (3) **0 corrupted UTF-8 bytes** (`BAD_CHARS=0`, no U+FFFD, no C1 controls `0x80..0x9F`, and `0` `\d·` middle-dot-for-`×` corruptions)!
- Delete all temporary `.work/` and `comptime-generated/` directories before committing; verify spotless `git status --short`.
- Commit cleanly on `fork` and push `git push origin fork`.

---

## Operational & Platform Hygiene

- **Optimal Build & Tool Parameters (Prevent 5–25× Dev-Loop Slowdowns)**:
  | Operation | Optimal Command / Parameters | Avoid |
  | --- | --- | --- |
  | **WSL2 C++ builds** | Modular 16-TU + PCH (`/home/dadhi/goose_wsl_mod`, `-DGOOSE_UNITY_BUILD=OFF -DCMAKE_CXX_COMPILER_LAUNCHER=ccache -DCMAKE_EXE_LINKER_FLAGS=-fuse-ld=lld`); build `--target goose -j 8` during iteration, add `goose_lsp_test` at gate (`3–12 s` vs `2–4 min`!) | Never iterate on `GOOSE_UNITY_BUILD=ON` (`goose_wsl_unity`) or re-run `cmake -S ... -B ...` when `CMakeLists.txt` didn't change |
  | **Windows C++ builds** | Enable `ccache` + `-fuse-ld=lld` on `build_win` (optional `-O1` `build_win_dev` for inner C++ debug); always `cmake --build build_win --target goose -j 8` | Avoid `-j 4`/`-j 6`, redundant `--config Release` on single-config Ninja, or unnecessary `cmake build_win` reconfigures |
  | **Inner-loop Goose tests** | Use `goose run <test>` (TinyCC JIT, `<150 ms`) or `goose build --fast <test>` (`~180 ms`) while iterating; run default `-O2` / `--profile checked` / `--release` once at the wave/stage gate | Avoid default `-O2` `goose build` on every single edit-test cycle |
  | **Cross-platform cadence** | Iterate strictly on **one** fast platform; run full Win `-O3` + WSL2 `-O3` + `tla_ci` + `format.py` + `lsp_protocol.py` **once** per wave/stage gate (never concurrently!) | Never rebuild both Windows and WSL2 mid-debug |
- **Strict Time-Boxing (Mandatory)**: ALWAYS set `NotificationTimeoutSeconds` on EVERY non-daemon `run_command` (e.g., `60`–`90`s for single tests/incremental builds, `120`–`180`s for full builds/suites/benchmarks), and pass explicit process timeouts / step bounds inside tests and loops so a hang or runaway spill/search NEVER stalls silently without an immediate wakeup and kill/diagnose.
- **Parallel Experiment Subagent Isolation**: When delegating background empirical/falsification experiments while implementing another stage:
  - Keep ALL experiment scripts, `.goose` harnesses, datasets, and logs strictly in the subagent's own scratch/temp dir (NEVER edit tracked `src/`/`stdlib/`/`packages/`/`test/` files concurrently with the main driver).
  - Copy the built `goose.exe` / `goose` binary into scratch before invoking it on Windows so concurrent `cmake --build` runs never hit executable file locks; pass `GOOSE_STDLIB` explicitly (*not* `GOOSE_STDLIB_PATH`, which is ignored at runtime!).
  - **Strict Resource-Contention Locks (Principle #8)**: Cap concurrent pilot CPU threads (`OMP_NUM_THREADS=4`, `MKL_NUM_THREADS=4`, or `<=4` Goose workers) so `>=2` physical cores stay free for `goose check`/`test`, and never run two CPU-saturating pilots simultaneously; serialize all 4 GB GTX 1050 Ti workloads (`ollama`/`llama-server`/PyTorch vs. `vk_rt`/`cuda_rt` tests — OOM/TDR risk); keep Intel UHD 630 UMA (`vk_rt`) disjoint from DDR4-bound CPU benchmarks (`GforkColumns`/Parquet/Arrow); and **HARD LOCK: pause/drain ALL parallel pilots before running Step 5 quiet uncontended benchmarks (`dragrace`, `goose bench`, `compile_cost`, etc.)!**
- **Windows PowerShell 5.1**: Never use `&&`/`||` chaining or POSIX flags; set `$env:GOOSE_HOME = 'e:\Dev\goose\.work\goose_home_win'` for isolated Windows test builds.
- **WSL2 invocations**: Never embed `$VAR`, `|`, or unescaped `(` inside `wsl.exe -- bash -lc '...'` from PowerShell; write a small `.sh` script (e.g., under scratch) and invoke `wsl.exe -- bash /mnt/.../script.sh`.
- **Linux `<linux/io_uring.h>` gotchas**:
  - `IORING_REGISTER_PBUF_RING` / `IORING_REGISTER_FILES` / `IORING_OP_*` are C `enum` values, not `#define`s — guard feature macros with `#define` constants (`IORING_FILE_INDEX_ALLOC`, `IOSQE_FIXED_FILE`, `IOSQE_IO_LINK`, `IORING_ACCEPT_MULTISHOT`, `IORING_CQE_F_BUFFER`).
  - `IORING_SETUP_DEFER_TASKRUN` and `IORING_SETUP_COOP_TASKRUN` are mutually exclusive (`-EINVAL`); use `SINGLE_ISSUER | DEFER_TASKRUN` and pass `IORING_ENTER_GETEVENTS` on submit.
- **Build & test quirks**:
  - `test/phase27c_verify.goose` and `test/phase27d_verify.goose` take `<exe>` as positional arg `av[1]` (not `--exe <exe>`).
  - `test/phase29*_verify.goose` and `test/phase30_verify.goose` take `-- --exe <exe>`.
  - See [HANDOVER.md](../../../HANDOVER.md) for current machine paths, pre-existing upstream fixture notes, and parked future opportunities.

### Pre-Flight Reviewer-Catch Guardrails (Avoid Recurring Round-1/2 Rework)
- **SWAR & Dispatch**: Never apply `| 0x20` to non-letter bytes like `'-'` (`'\r' | 0x20 == '-'` smuggling — use `0x00` on non-letters); guard every Tier-0 SWAR `match` arm with exact `s.len == <len>` (blocks `"GET\0"`); escape `\0` in generated string literals.
- **Fail-Closed Parsing & Narrowing**: Validate untrusted counts/bounds BEFORE `.resize(...)`; guard `f64 >= limit` BEFORE `floor(x) as! i64`; guard `u64 > 0xFFFFFFFF` / signed `< 0` BEFORE `as! u32`; validate `bool` strictly (`true`/`false` else error); make CSV skips quote-aware; reject `{ } ? | ^ if match` in comptime invariant parsers.
- **Goose Gotchas**: `stdlib/os.goose` and `stdlib/comptime.goose` have NO namespace (never write `os::` / `comptime::`); `return` inside a trailing closure returns from the enclosing function; avoid redundant `as!` on implicit widenings (`u8->i32`, `u32->u64/i64`).
- **TLS BIO & Backpressure**: Memory-BIO `tls_read_app`/`tls_write_app` return `-2` (`WANT_READ`/`WANT_WRITE`) and `0` (`close_notify` EOF) — never treat `-2` as fatal; gate H1 & H2 `recv_muted` symmetrically on BOTH `in_flight >= cap` and `credit_avail <= 0`.
- **Mutant-Proof Tests**: Negative wire/parser tests MUST append valid trailing frames (e.g. PG `'Z'`) AND assert the exact `last_err` substring so a disabled check can't pass via accidental EOF; always assert exact `min`/`max` zone-map boundaries, empty/singleton, and `>sample_step` duplicate clusters.
- **Zero-Warning & Phase-Start Discipline**: Always fetch `origin/master` (`git log fork..origin/master`), re-read the top rules of `docs/design/future_plan_phases52_plus.md` + `docs/design/correction_plan.md`, and run `goose check` for 0 warnings before Round-1 review.
- **Taint & Proof-Cache Soundness**: In `#secret` taint, only skip whole-struct taint on statically `#secret` fields and whole-var `Is<Ident>(lval)` copies (never field-projected lvals or non-`#secret` writes/inits); never reuse graph proof caches across flow/fact mutations without an explicit snapshot/epoch check.
- **Read-Only Parallel Workers**: Parallel compiler/Z3 workers MUST stay 100% read-only on shared AST (`pending_*` / local result sets merged deterministically on the main thread after `join`).
- **Comptime-Pure Packages & `#gpu::kernel`**: Any `#insert #run` inside a package imported under `--comptime-pure` MUST avoid non-pure `&`-ref helpers (build output in local `var out` or `pure fn`); never pass `--no-z3` on files importing `#gpu::kernel` (`abortfree` needs Z3!).
- **Isolated Mutant Gates & Uncoupled Guards**: In `Workspace: "share"` mutant gates, always set `GOOSE_STDLIB="$PWD/stdlib"` + `GOOSE_BIN` so child processes test mutated stdlib/packages; uncouple interacting fail-closed guards (e.g., budget-cap vs beam-prune, exact SAVI `n=9` boundary, non-extern stdlib wrappers for `sandbox_policy`).
- **Effects, Outward-Rounded Certs & Single-Read Parsers**: `effects<F>().has(...)` takes one effect (`!has(Alloc) && !has(Blocking)`, never `|`); test Step-2 outward-rounded certificate guards (`gfork_prism`) with outward-bracketed `lo/hi` (`+-1e-6`) so Step-1 1-ULP checks don't make Step-2 mutants vacuous; never re-read `MAP_SHARED` bytes after `SingleReadCursor` (stream BLAKE3 during single-read with a cumulative node+byte budget).
- **Async GPU/DMA, SIMD `par for` & Fail-Closed Tools**: Never reuse a timed-out Vulkan fence/staging buffer mid-DMA (retire `{cmd, pool, fence, stage}` and sync `xfer_inflight` before free/memset/ctx_sync/submit + emit `TRANSFER_WRITE->SHADER` barrier); never replace 1T AVX2 with scalar `par for` without benchmarking (`blake3` 1MiB: 1T AVX2 `3.85 GB/s` > 12T scalar `2.02 GB/s`); initialize tool proof gates (`dsb_safe`, `verdict_pass`) to `false` and test `--dsb-max-bytes=1` / invalid `--fn` fail-closed.
- **Network, Comptime Routers & Mailboxes**: Always compile a `#platform web` target (`bench/fourneau/server.goose`) after editing `web_routes.goose` (variable-size `rspecs[i]` indexing only fires inside `#run`); never drop `bool` from `tcp::connect` or confuse `OBJ_OK == 0`; drain `mpoll<T>()` after `thread_wait` on timeout; track a separate KV apply watermark when `gfork_vsr::handle_msg` already advances `rep.applied_no`.
