---
name: gfork
description: >-
  Development, review, verification, and benchmarking workflow for Gfork
  (this Goose fork on branch `fork`, PR #1, tracking upstream `aardappel/goose`
  `master`). Use whenever implementing features or phases, syncing upstream or
  prominent forks, running multi-round `/ponytails` + semantic compression
  audits, benchmarking (dragrace, compiler, TLA+, SIMD, GPU), or updating docs
  and PR #1 in this repository.
---

# Gfork Development Playbook

**Gfork** is the official name of this Goose fork (`origin/fork`, PR #1, tracking upstream `aardappel/goose` `master`).
Always pair this skill with [ponytails](../ponytails/SKILL.md) (read it before coding or reviewing).

---

## Core Design Invariants (Never Violate)

1. **One general mechanism per need — 95/5 One-Way Pit-of-Success.** Do ONE thing in ONE canonical way for 95% of cases (safe, fastest-by-default: e.g. `const for`/`const if` over `#for`, strict `json::decode<T>`/`encode<T>`, explicit `///` `doc_of` + `#json` over `#desc`/`#rubric` proliferation, explicit share-nothing handles over hidden globals), with explicit opt-out knobs/reasoning for the remaining 5%. Never add benchmark-only flags, HTTP-specific C bypasses, one-off DSL hacks, or parallel lenient/strict/old/new duplicate APIs. Every optimization or abstraction must generalize across Goose workloads (web, TLA+, CLI, parsers, DB, GPU).
2. **0 new reserved keywords & strict 4-sigil discipline.** `#`/`#!` = compile-time & codegen (`#if`, `#for`, `#assert`, `#requires`, `#run`, `#insert`, `#check`, `#platform`, `#gpu::kernel`, `#hot`, `#web::*`, `#comptime(native)`); `@`/`@!` = formal verification & proofs ONLY (`@monoid`, `@must_use`, `@expect`, `@spec::*`, `@vopr::*`); `$` = string/template interpolation & control flow (`$for`/`$if`/`$else`/`$do`/`${=raw}`); `const` = immutability & upstream compat (`const for` / `const if` preferred in new code). Contextual words (`is`, `invariant`, `from`) keep identifier compatibility.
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
- Re-read active roadmap docs (`docs/design/future_plan_phases37_plus.md`, `docs/design/followup_plan_phases31_plus.md`, `HANDOVER.md`) in case research or phase notes changed; deduplicate, mark completed/obsolete items, and capture newly uncovered synergies.

### 2. Plan & Scope
- Confirm exact files touched, verification tests, TLA+/Z3 coverage, and benchmark exit gates before writing code.
- Prefer deleting/compressing code over adding wrappers. Keep changes atomic per stage.
- **Parallelize upcoming kill-gate experiments**: Whenever a later phase depends on an unverified empirical gate (e.g., local SLM `pass@16`, rival benchmark, or prototype feasibility), spawn an isolated background subagent to run the experiment in parallel with current-stage implementation so results land *before* reaching that phase and cut total wall time.

### 3. Implement & Dogfood
- Implement using Gfork's core primitives (see Invariants #3 & #4).
- Add focused tests (`test/phase<N>_verify.goose` with `exit(rc)` propagation) exercising both positive paths and compile-fail/runtime safety guards.
- Add or update TLA+ specs in `docs/design/` + `test/tla_ci.goose` for any new concurrency, I/O, or state-machine protocol.
- Keep `tree-sitter/grammar.js` in sync whenever syntax changes (`cd tree-sitter && npx tree-sitter test`).

### 4. Mandatory Multi-Round `/ponytails` Review + Semantic Compression
Run read-only `research` subagents (never trust self-review alone) until **`CONVERGED (0 P0, 0 P1, 0 P2)`**:
- **Round 1 & 2 (Split Auditors in parallel)**:
  - **C/C++ Auditor**: inspects `src/` & `packages/*/src/` for P0 bugs (memory safety, UAF, leaks, races, SQ/CQ overflow, stale OVERLAPPED, linker/flag mismatches, UB), P1 hot-path/SIMD/allocation gaps, and P2 cleanups.
  - **Goose/TLA+/Docs Auditor**: inspects `stdlib/`, `tools/`, `bench/`, `docs/design/*.tla`, `test/` for P0 correctness/security/RFC/linearity/TLA+ vacuity bugs, P1 N+1/copy/FFI/branching gaps, and P2 duplication/doc drift.
- **Semantic & Syntax Compression Pass** (explicitly check every round):
  - **95/5 One-Way Check**: Are we shipping one canonical Pit-of-Success API/syntax for 95% of cases with explicit opt-out for the 5%, or did we introduce parallel ways to do the same job (e.g., duplicate `write`/`write_obj`, `#desc` vs `///`, `#for` vs `const for`)?
  - **20%→80% & Pruning Check**: Can a small shared lever replace multiple duplicate helpers, manual parsers, or speculative packages (net-negative LOC)? Is every package scoped to 1 clean dependency cone (0 `stdlib/` bloat, `docs/agents.md` ≤ 110 lines)?
  - **Perf-on-the-Floor Check**: Did we leave 2×+ perf on the floor via linear field dispatch, scalar `skip()`, runtime re-serialization of compile-time constants/schemas, O($N^2$) loops, or missing SIMD/SWAR/`io_ring`/`PageBuf` reuse?
  - **CAS & Soundness Check**: Does every new compile-time reflection/note/doc query hash cleanly in `src/ast_hash.h` (0 stale CAS hits, `//` comments remain private & 0-recompile)?
- **Fix → Rebuild Win & WSL2 (0 warnings) → Re-verify** after each round.
- **Round 3+ Convergence Reviewer**: single subagent verifying every fix and confirming **`CONVERGED (0 P0, 0 P1, 0 P2)`**. Never stop while any P0, P1, or P2 remains.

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

### 6. Full Cross-Platform Verification Gate
All of the following must pass before committing:
- **0 C++ compiler warnings** on Windows (`cmake --build build_win --config Release -j 8`) and WSL2 (`cmake --build /home/dadhi/goose_wsl_unity -j 8`).
- **Windows**: `phase30_verify`, `phase29a_verify`, `phase29b_verify`, `phase27c_verify`, `phase27d_verify` (plus any phase-specific suites), `goose format --verify` on all touched `.goose` files, and `cd tree-sitter && npx tree-sitter test` (**47/47 = 100%**).
- **WSL2**: `phase30_verify`, `tla_ci` (**19/19** using `/home/dadhi/tlc_27c`), `phase29a_verify`, `phase29b_verify`, and `PYTHONPATH=scripts:test python3 test/format.py /home/dadhi/goose_wsl_unity/goose`.

### 7. Docs, PR #1, Clean, Commit & Push
- **Mandatory Roadmap Completion Tracking**: On EVERY completed stage, track, or wave commit, mark the completed section **`✅ DONE (<sha>)`** and refresh the top `Status` header + Cursor Alignment Note inside [docs/design/future_plan_phases37_plus.md](../../../docs/design/future_plan_phases37_plus.md) (and [docs/design/followup_plan_phases31_plus.md](../../../docs/design/followup_plan_phases31_plus.md) when applicable).
- **Mandatory Phase-Close Re-Benchmark & Live-Doc-Sync Gate**: Before closing ANY phase (37, 38, 39, 40) or advancing to the next, re-run all phase-affected benchmarks on `--release --cpu=native` and update the master benchmark ledger ([docs/benchmarks.md](../../../docs/benchmarks.md)), living coverage references ([docs/gfork_cli_flags.md](../../../docs/gfork_cli_flags.md), [docs/gfork_comptime.md](../../../docs/gfork_comptime.md), [docs/gfork_verification_and_formal.md](../../../docs/gfork_verification_and_formal.md), [docs/gfork_gpu.md](../../../docs/gfork_gpu.md), [docs/gfork_storage.md](../../../docs/gfork_storage.md), [docs/gfork_pattern_matching.md](../../../docs/gfork_pattern_matching.md), [docs/stdlib.md](../../../docs/stdlib.md), [docs/index.md](../../../docs/index.md)), [docs/agents.md](../../../docs/agents.md) (strictly ≤110 lines!), [docs/fork_changes.md](../../../docs/fork_changes.md), subsystem READMEs ([bench/fourneau/README.md](../../../bench/fourneau/README.md), [bench/gpu/README.md](../../../bench/gpu/README.md)), and [HANDOVER.md](../../../HANDOVER.md) with measured numbers and `×` factors.
- Update **PR #1** description (`gh pr edit 1 --body-file ...`) — verify **0 corrupted UTF-8 bytes** (`BAD_CHARS=0`, no U+FFFD or C1 controls `0x80..0x9F`) before editing!
- Delete all temporary `.work/` and `comptime-generated/` directories before committing; verify spotless `git status --short`.
- Commit cleanly on `fork` and push `git push origin fork`.

---

## Operational & Platform Hygiene

- **Strict Time-Boxing (Mandatory)**: ALWAYS set `NotificationTimeoutSeconds` on EVERY non-daemon `run_command` (e.g., `60`–`90`s for single tests/incremental builds, `120`–`180`s for full builds/suites/benchmarks), and pass explicit process timeouts / step bounds inside tests and loops so a hang or runaway spill/search NEVER stalls silently without an immediate wakeup and kill/diagnose.
- **Parallel Experiment Subagent Isolation**: When delegating background empirical/falsification experiments while implementing another stage:
  - Keep ALL experiment scripts, `.goose` harnesses, datasets, and logs strictly in the subagent's own scratch/temp dir (NEVER edit tracked `src/`/`stdlib/`/`packages/`/`test/` files concurrently with the main driver).
  - Copy the built `goose.exe` / `goose` binary into scratch before invoking it on Windows so concurrent `cmake --build` runs never hit executable file locks; pass `GOOSE_STDLIB_PATH` explicitly.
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
