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

1. **One general mechanism per need.** Never add benchmark-only flags, HTTP-specific C bypasses, or one-off DSL hacks. Every optimization or abstraction must generalize across Goose workloads (web, TLA+, CLI, parsers, DB, GPU).
2. **0 new reserved keywords & strict 4-sigil discipline.** `#`/`#!` = compile-time & codegen (`#if`, `#for`, `#assert`, `#requires`, `#run`, `#insert`, `#check`, `#platform`, `#gpu::kernel`, `#hot`, `#web::*`, `#comptime(native)`); `@`/`@!` = formal verification & proofs ONLY (`@monoid`, `@must_use`, `@expect`, `@spec::*`, `@vopr::*`); `$` = string/template interpolation & control flow (`$for`/`$if`/`$else`/`$do`/`${=raw}`); `const` = immutability & upstream compat. Contextual words (`is`, `invariant`, `from`) keep identifier compatibility.
3. **Use the fastest fork defaults everywhere.** If a fast primitive exists in Gfork (`stdlib/search.goose` AVX2 + `< 16 B` inline SWAR, `stdlib/dispatch.goose`, `stdlib/io_ring.goose`, `sqlite::reg_stmt` persistent statements, `linear`/`sealed` zero-byte witnesses, `soa struct`, `bitmap_pool`, `swar.goose`), every semantically similar path must use it.
4. **Dogfood formalization & verification.** Cover state machines with TLA+ specs (`docs/design/*.tla`, wired into `test/tla_ci.goose` with non-vacuous `\* @sometimes` checks), prove algebraic/bounds/invariant properties with Z3 (`requires`/`ensures`/`sealed struct invariant`/`@monoid`), and enforce protocols statically with `linear` + `sealed`.
5. **No stale back-compat layers.** Gfork has no public version lock yet — drop obsolete wrappers, dead code, and indirect adapters cleanly.
6. **Runtime header sync.** Any edit to `src/runtime/*.h` MUST immediately run `.\build_win\goose.exe --gen-runtime-header` (or WSL2 `goose --gen-runtime-header`) so `src/runtime_inline.cpp` stays bit-for-bit in sync before rebuilding.
7. **Write idiomatic, compact Gfork — use what the language gives you.** Avoid Go/C ceremony: prefer `?` / `? { ... }` / `? return` / `??` over `let v, ok = ...; if !ok { ... }`, optional semicolons at newline, `fn f() = expr`, `.{ ... }` structural records, bare `.Variant`, `x is .Some(v)`, `const` type inference, `let a, b = x, y` (and parallel `a, b = x, y` multi-assign once landed), `#for`/`#if`/`#assert`/`#requires`, and `$for`/`$if`/`$do` templates. Never artificially cram multiple statements onto one line with `;` (e.g. `a = 1; b = 2;`) — give each statement its own line or use multi-target assignment (`a, b = 1, 2`).

---

## The 7-Step Gfork Phase Loop

Execute these 7 steps in order for every phase or substantial change:

### 1. Upstream & Ecosystem Sync
- Check upstream `origin/master` (and periodically survey prominent `aardappel/goose` forks/PRs for high-value fixes or idioms).
- Merge upstream cleanly into `fork` without dropping Gfork features or tests.
- Re-read active roadmap docs (`docs/design/followup_plan_phases31_plus.md`, `HANDOVER.md`) in case research or phase notes changed; deduplicate, mark completed/obsolete items, and capture newly uncovered synergies.

### 2. Plan & Scope
- Confirm exact files touched, verification tests, TLA+/Z3 coverage, and benchmark exit gates before writing code.
- Prefer deleting/compressing code over adding wrappers. Keep changes atomic per stage.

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
- **Semantic Compression Pass** (explicitly check every round):
  - Is code in the right file/module/hierarchy, or should it be inlined, merged, or lifted into `stdlib/`?
  - Are there duplicate helpers (e.g., dual loops, repeated parsers) or stale back-compat shims to delete?
  - Are SIMD/SWAR/comptime/quality checks applied consistently across all semantically similar paths?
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
- Update active roadmap doc ([docs/design/followup_plan_phases31_plus.md](../../../docs/design/followup_plan_phases31_plus.md)), master benchmark ledger ([docs/benchmarks.md](../../../docs/benchmarks.md) whenever performance changes), living coverage references ([docs/gfork_cli_flags.md](../../../docs/gfork_cli_flags.md), [docs/gfork_comptime.md](../../../docs/gfork_comptime.md), [docs/gfork_verification_and_formal.md](../../../docs/gfork_verification_and_formal.md), [docs/gfork_pattern_matching.md](../../../docs/gfork_pattern_matching.md) whenever CLI/comptime/verification/pattern matching changes), [docs/fork_changes.md](../../../docs/fork_changes.md), subsystem READMEs ([bench/fourneau/README.md](../../../bench/fourneau/README.md), [bench/gpu/README.md](../../../bench/gpu/README.md)), and [HANDOVER.md](../../../HANDOVER.md) with measured numbers and `×` factors.
- Update **PR #1** description (`gh pr edit 1 --body-file ...`) — verify **0 corrupted UTF-8 bytes** (`BAD_CHARS=0`, no U+FFFD or C1 controls `0x80..0x9F`) before editing!
- Delete all temporary `.work/` and `comptime-generated/` directories before committing; verify spotless `git status --short`.
- Commit cleanly on `fork` and push `git push origin fork`.

---

## Operational & Platform Hygiene

- **Strict Time-Boxing (Mandatory)**: ALWAYS set `NotificationTimeoutSeconds` on EVERY non-daemon `run_command` (e.g., `60`–`90`s for single tests/incremental builds, `120`–`180`s for full builds/suites/benchmarks), and pass explicit process timeouts / step bounds inside tests and loops so a hang or runaway spill/search NEVER stalls silently without an immediate wakeup and kill/diagnose.
- **Windows PowerShell 5.1**: Never use `&&`/`||` chaining or POSIX flags; set `$env:GOOSE_HOME = 'e:\Dev\goose\.work\goose_home_win'` for isolated Windows test builds.
- **WSL2 invocations**: Never embed `$VAR`, `|`, or unescaped `(` inside `wsl.exe -- bash -lc '...'` from PowerShell; write a small `.sh` script (e.g., under scratch) and invoke `wsl.exe -- bash /mnt/.../script.sh`.
- **Linux `<linux/io_uring.h>` gotchas**:
  - `IORING_REGISTER_PBUF_RING` / `IORING_REGISTER_FILES` / `IORING_OP_*` are C `enum` values, not `#define`s — guard feature macros with `#define` constants (`IORING_FILE_INDEX_ALLOC`, `IOSQE_FIXED_FILE`, `IOSQE_IO_LINK`, `IORING_ACCEPT_MULTISHOT`, `IORING_CQE_F_BUFFER`).
  - `IORING_SETUP_DEFER_TASKRUN` and `IORING_SETUP_COOP_TASKRUN` are mutually exclusive (`-EINVAL`); use `SINGLE_ISSUER | DEFER_TASKRUN` and pass `IORING_ENTER_GETEVENTS` on submit.
- **Build & test quirks**:
  - `test/phase27c_verify.goose` and `test/phase27d_verify.goose` take `<exe>` as positional arg `av[1]` (not `--exe <exe>`).
  - `test/phase29*_verify.goose` and `test/phase30_verify.goose` take `-- --exe <exe>`.
  - See [HANDOVER.md](../../../HANDOVER.md) for current machine paths, pre-existing upstream fixture notes, and parked future opportunities.
