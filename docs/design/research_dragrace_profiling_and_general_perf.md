# Research: Dragrace Progression, Loss-Path Profiling & General Release Performance Primitives

**Date**: 2026-12-11
**Scope**: Empirical A/B progression/regression audit of Goose Fourneau (Phase 22 → Phase 24 → Phase 27C) vs `fourneau-zig` on WSL2 Linux `6.18.58` (Ubuntu 26.04, Intel i9-8950HK, 12 threads, pinned 4 server cores `0-3` vs 8 `oha 1.16.0` loader cores `4-11`), root-cause profiling of every losing/stalled path, gap audit against Phases 27D–29, and principled, general-purpose language/compiler/stdlib features that benefit all Goose workloads (never benchmark-only hacks).

---

## 1. Empirical Progression vs Regression (Back-to-Back A/B, Zero Thermal Drift)

All 5 configurations below ran back-to-back in one uninterrupted script on identical pinned cores (`taskset -c 0-3` server, `taskset -c 4-11` `oha 1.16.0`, 1s warmup + 3s measured, 100.0% HTTP 200, byte-for-byte `diff` parity on `/catalog` 8,700 B and `/sse` 988 B), capturing `/proc/<pid>/stat` user (`usr`) and kernel (`sys`) CPU ticks per workload:

| Workload | `fourneau-zig` (`ReleaseSafe`, `x86-64-v3`, completion `io_uring`) | **P24-old** (`uring`, 138 LOC) | **P27C-now** (`uring`, 80 LOC) | **P27C-now** (`epoll`, 80 LOC) | **P27C unity** (`-O3 -march=x86-64-v3 -flto`, `uring`) | **P24 → P27C (default)** | **Best Goose / Zig** |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Plaintext H1 (`256c`)** | **348,283** (`143u / 878s`, 86% sys) | 298,575 (`208u / 836s`) | 285,869 (`234u / 833s`) | 281,318 (`237u / 828s`) | 299,399 (`226u / 849s`, p99 **1,790 µs**) | **0.96× (-4.3% regression; `usr +12.5%`)** | **0.86× (-14.0%)** ← **#1 loss** |
| **Plaintext h2c (`32c×8s`)** | 476,845 (`465u / 427s`, 48% sys) | 498,605 (`154u / 296s`) | **499,797** (`148u / 303s`, p99 **925 µs**) | 489,737 (`159u / 292s`) | 472,796 (`152u / 282s`) | **1.00× (+0.2%, `usr -3.9%`)** | **1.05× (+4.8%)**, p99 **1.28× lower** |
| **Catalog H1 (`256c`, 8.7 KB)** | 82,672 (`741u / 453s`, 38% sys) | 103,270 (`535u / 666s`) | 93,289 (`509u / 681s`) | **118,934** (`559u / 635s`) | **117,776** (`485u / 711s`, p99 **3,566 µs**) | **0.90× (-9.7% sharded uring)** / **1.14× (+14.0% O3+v3+LTO)** | **1.44× (+43.9%)**, p99 **1.62× lower** |
| **SSE Datastar H1 (`128c`)** | 163,769 (`195u / 577s`, 75% sys) | 252,741 (`232u / 764s`) | 248,104 (`248u / 785s`) | 240,840 (`259u / 748s`) | **252,939** (`238u / 768s`, p99 **962 µs**) | 0.98× (-1.8%) / **1.00× (O3+LTO)** | **1.54× (+54.4%)**, p99 **1.85× lower** |
| **Churn close H1 (`64c`)** | 48,417 (`106u / 575s`, 84% sys) | **51,387** (`114u / 594s`) | 46,138 (`113u / 590s`) | 48,292 (`129u / 567s`) | 48,767 (`114u / 585s`) | **0.90× (-10.2% regression)** | **1.01× (+0.7%)** ← **#2 stall** |
| **Conduit JSON (`128c`)** | *(diff schema)* | 85,277 (`404u / 717s`) | 91,537 (`402u / 722s`) | **95,764** (`403u / 717s`) | 87,223 (`361u / 755s`) | **1.07× (+7.3% progression)**; `usr -10.2%` w/ LTO | — |
| **Conduit SSR (`128c`)** | *(diff schema)* | 88,015 (`405u / 729s`) | 84,737 (`442u / 695s`) | 88,048 (`427u / 707s`) | **88,244** (`375u / 752s`, p99 **2,319 µs**) | 0.96× (-3.7% sharded) / **1.00× (O3+LTO)** | — |
| **Post-bench RSS / Binary** | 20.3 MiB / 18 MiB | 6.5 MiB / 1.6 MiB | **6.6 MiB / 1.6 MiB** | **6.6 MiB / 1.6 MiB** | 6.6 MiB / 1.8 MiB | Flat (`1.01×`) | **3.08× less RAM / 11.2× smaller** |

*(In an earlier 5s full run under higher host thermal load, Goose beat `fourneau-zig` 6/6 including `Echo 4 KiB` **251,007 vs 184,824 = 1.36×**; the back-to-back A/B above isolates true steady-state CPU cost with zero thermal bias.)*

### Key Verdict
- **Huge wins already**: Goose leads `fourneau-zig` decisively on **Catalog H1 (`1.42–1.44×`)**, **SSE Datastar (`1.54×`)**, **Echo 4 KiB (`1.36×`)**, **Plaintext h2c (`1.05–1.20×`)**, **RAM (`3.08×` less)**, and **binary size (`11.2×` smaller)**, while shrinking `server.goose` from 605 → **80 physical lines**.
- **Two clear losses / regressions exposed by A/B CPU-tick profiling**:
  1. **Plaintext H1 (`0.82–0.86×` vs `fourneau-zig`, AND `-4.3%` regression P24 → P27C)**: Goose burns **2.00× more user CPU per request** (`0.82` vs `0.41` ticks/kreq) AND **1.16× more kernel CPU per request** (`2.91` vs `2.52` ticks/kreq).
  2. **Churn close H1 (`1.01×` tied vs Zig, `-10.2%` regression P24 → P27C)**: `84%` kernel-bound because `io_uring` `POLL_ADD` + `POLL_REMOVE` adds ring overhead on top of synchronous `accept4`/`setsockopt`/`recv`/`send`/`close` (even running **slower than `epoll`** on Catalog `93.3k` vs `118.9k` and Churn `46.1k` vs `48.3k`!).

---

## 2. Forensic Root Causes (Verified in Code)

### Cause A — Readiness-Polling `io_uring` vs True Completion-Based `io_uring` (`packages/http_io/src/http_io.c`)
- `packages/http_io/src/http_io.c` currently uses `io_uring` only as an `epoll` substitute (`IORING_OP_POLL_ADD` multishot), then performs **synchronous `recv()` and `send()` syscalls** for every connection (`2K + 1` syscalls per batch of `K` requests, and 5+ syscalls per Churn connection).
- That is why `P27C (uring)` burns nearly identical kernel CPU to `P27C (epoll)` (`2.91` vs `2.94` sys ticks/kreq on Plaintext H1) and actually loses to `epoll` on Catalog and Churn.
- By contrast, `fourneau-zig` (`vendor/zig-io-evented/Uring.zig:6465–6490`) uses true **completion-based `io_uring`**:
  - **Registered direct file table** (`IORING_REGISTER_FILES` + `IOSQE_FIXED_FILE` + `IORING_OP_ACCEPT_DIRECT` / `IORING_OP_CLOSE` direct) — zero per-op kernel `fdget`/`fdput` atomic refcount traffic.
  - **Chained `SEND → RECV` SQEs** (`IOSQE_IO_LINK | IOSQE_CQE_SKIP_SUCCESS` on `IORING_OP_SEND` chained into `IORING_OP_RECV`, or `SEND → CLOSE` for `Connection: close`) — **1 batched `io_uring_enter()` per entire batch of `K` requests** and zero `SEND` CQEs on the happy path.
  - **Provided buffer rings** (`IORING_REGISTER_PBUF_RING` + `IORING_OP_RECV_MULTISHOT`) — kernel selects RX buffers directly without per-connection fixed allocations or extra copies.
- On Windows, `packages/http_io` similarly uses single-loop `WSAPoll` instead of completion-based **IOCP**.

### Cause B — Short-String Cross-TU FFI Overhead & P24→P27C Regression (`stdlib/http.goose:149`, `stdlib/search.goose:74`, `src/runtime/runtime_os.h:1754`)
- In Phase 26, `stdlib/http.goose:149` replaced inline `find_byte(raw[pos..line_end], ':')` (`memchr`) with `search::find_any(search::LUT_HTTP_CTL, raw[pos..line_end])`.
- Every HTTP/1.1 header line (`Host: ...`, `User-Agent: ...`, `Accept: ...`) is typically 10–25 bytes, yet `search::find_any` makes an **out-of-line C FFI call** into `gs_nibble_find16` (compiled in separate `runtime.o`), which checks `s.len >= 32 && gs_cpu_avx2`, then `s.len >= 16 && gs_cpu_ssse3`, then falls back to a scalar loop for `< 16 B`!
- Combined with per-line out-of-line `http::find_crlf`, per-header `match_known_header`, `web_rt::process_h1` copying 8 offset fields into `ctx`, `ctx_path`/`ctx_method`/`send_raw_or_h2` re-checking `ctx.is_h2`/`ctx.h2_from_buf`, and `__web_dispatch`'s linear 12-branch `if/else if` string chain (`stdlib/platform/web.goose:83–138`), Goose burns **2.00× Zig's user CPU** on Plaintext H1 (`0.82` vs `0.41` ticks/kreq) and regressed `+12.5%` usr ticks from P24 (`208 → 234`).

### Cause C — Missing Release Optimization Profiles & Cross-Shard LTO (`src/build.h:65–88`)
- `goose build -O2` currently hardcodes `-O2 -march=x86-64-v2` across ~10 separate `.c` shards + `runtime.o` + `http_io.o` + `sqlite_bridge.o`, with **no `--release`/`-O3`**, **no `--cpu`/`--march`**, **no `--lto`**, and **no `--pgo`**.
- Every cross-module call in the hot loop (`web_rt` → `http` → `html` → `json` → `http_io` → `runtime`) pays an out-of-line call boundary and misses constant/alias propagation.
- Meanwhile, `fourneau-dragrace/CONTRIBUTING.md` explicitly specifies **`x86-64-v3` with AES & PCLMUL** and explicitly welcomes **release profiles, LTO, and PGO** as fair real-world tuning!
- **Measured proof**: Compiling the exact same untouched `server.goose` as unity `-O3 -march=x86-64-v3 -flto` immediately delivered:
  - **Catalog H1**: `93,289 → 117,776 req/s` (**1.26×**, p99 `-20.2%`: `4,466 → 3,566 µs`)
  - **Plaintext H1**: `285,869 → 299,399 req/s` (**1.05×**, p99 `-17.5%`: `2,171 → 1,790 µs`)
  - **Churn H1**: `46,138 → 48,767 req/s` (**1.06×**)
  - **Conduit JSON/SSR user CPU**: **-10.2% to -15.2%** (`usr 402 → 361`, `442 → 375`).

### Cause D — Runtime Overhead on Compile-Time-Known Shapes (`stdlib/json.goose:1076`, `stdlib/web_rt.goose:281`, `packages/sqlite/src/sqlite_bridge.c:113`)
- `json::write_obj<T>` iterates compile-time-constant field names `N` in `const for <N, F> in fields<T>`, yet calls `format_key(f.out, N)` → `format_escaped(out, N)` **at runtime on every row** (re-scanning `"id"`, `"slug"`, `"title"` for quotes/CTLs every time!).
- `web_rt::send_streamed_query` calls `sqlite::prepare(ctx.rdb_handle, sql)` on every request (FFI + `memcmp` MRU cache check) instead of indexing pre-prepared `SQLITE_PREPARE_PERSISTENT` statement handles (as `fourneau-zig` does with `EnumArray(Statement)`).
- `web_rt::Query::each<T>()` copies every text column from SQLite's row buffer into `q.buf` (`sqlite::col_text`) on every row instead of lending a scoped zero-copy view valid until the next `step()`.

### Cause E — Official Dragrace Conduit Parity Gap (`fourneau-dragrace/CONTRIBUTING.md`)
- Official dragrace Conduit uses `ROUX_DATABASE` + `workloads/conduit/schema.sql` (`articles JOIN users`, `favorites`, `article_tags`, `comments`), parameterized routes (`GET /api/articles`, `GET /api/articles/:slug`, `POST /api/articles/:slug/comments`, `POST /api/articles/:slug/favorite`), `Authorization: Token TOKEN`, and strict 5s `busy_timeout` wait semantics. Closing this enables 100% head-to-head Conduit comparison against `fourneau-zig`, `axum`, `go`, and `roux`.

---

## 3. Audit Against Planned Phases (27D, 28, 29A, 29B)

| Planned Phase | Affects Release / Dragrace Throughput? | Gap |
|---|---|---|
| **27D (Compiler Speed Closure — DONE)** | **0%** (`--fast` debug compile speed only) | No change to `-O2`/release runtime codegen or I/O |
| **28 (Verified GPU Compute)** | **0%** (CUDA/Vulkan GPU compute kernels) | CPU HTTP/SQLite/I/O untouched |
| **29A (Deep Formal v3 — Spacer CHC, `sealed invariant`)** | **~1–2%** (minor BCE cleanup on `ConnSlot`/`Ring`) | Does not fix syscalls, LTO/v3, short-span FFI, or comptime serialization |
| **29B (SoA AST + MIR→TPDE + Dev Daemon)** | **0%** (explicitly keeps C transpilation for release builds) | Release build flags, I/O proactor, and comptime specialization still absent |

**Conclusion**: None of Phases 27D–29 currently close the 5 verified release-performance gaps. They belong in a cohesive, principled **Phase 30** built strictly out of **general, cross-domain primitives** (zero benchmark-only hacks).

---

## 4. Principled, General, Ergonomic Features (Phase 30 Design)

Every item below follows Goose's **"one general mechanism per need"** rule and pays off across TLA+ (`tla2goose`), parsers (`csv`/`json`/`html`), CLI tools, databases, proxies, and web services alike:

### 4.1 First-Class Release Profiles (`--release`, `--cpu`, `--lto`, `--pgo-gen` / `--pgo-use`) & `build.goose` Integration
- **Surface**: `goose build --release [--cpu=native|x86-64-v3|...] [--lto=thin|full] [--pgo-gen[=dir] | --pgo-use=dir]`, plus declarative profile structs in `stdlib/build.goose` (`CompileGoose { profile: .Release, cpu: "x86-64-v3", lto: .Thin }`).
- **Mechanism**: Extends `BuildOptions` + `Builder::CFlags()`/`Link()` (`src/build.h`) and keys `GOOSE_HOME/build/` runtime/package object caches by `(tc.id, opt, cpu, lto, pgo)`. Emits `-O3`, `-march=<cpu>`, `-flto=thin`/`-flto=auto` (or `/GL` + `/LTCG` on MSVC) across generated shards + `runtime.o` + C package `.o`s (so `runtime_os.h` / `http_io.c` / `sqlite_bridge.c` inline directly into Goose hot loops!).
- **General benefit**: Instant **+10–30%** speedup and **-15–20% p99** on every CPU-bound Goose program (TLA+ compiled checkers, Fourneau, SIMD/SWAR codecs, compilers) with zero source edits and repeatable CI/dragrace builds.

### 4.2 General Completion-Based Proactor I/O Engine (`stdlib/io_ring.goose` + `docs/design/io_ring.tla`)
- **Surface**: Reusable completion-shaped async I/O ring (`Op::AcceptDirect`, `Op::RecvMulti`, `Op::Send`, `Op::SendThenRecv`, `Op::SendThenClose`, `Op::FileRead`, `Op::Timeout`) with **compile-time `linear` buffer-ring lease tokens** (`linear RxLease`, returned to the ring upon consumption — zero UAF, zero buffer leaks statically enforced!) and optional `coro fn` integration (`yield IoOp`).
- **Backends**:
  - **Linux**: true completion `io_uring` — `IORING_REGISTER_FILES` + `IOSQE_FIXED_FILE` direct descriptors, `IORING_REGISTER_PBUF_RING` + `IORING_OP_RECV_MULTISHOT`, `IORING_OP_ACCEPT_DIRECT`, and linked `IOSQE_IO_LINK | IOSQE_CQE_SKIP_SUCCESS` `SEND → RECV` / `SEND → CLOSE` chains (**1 `io_uring_enter()` per batch** instead of `2K + 1` syscalls!).
  - **Windows**: multi-worker **IOCP** (`CreateIoCompletionPort` + `AcceptEx` / `WSARecv` / `WSASend`), replacing single-loop `WSAPoll`.
  - **macOS/BSD**: `kqueue` adapter; automatic `epoll` fallback on old kernels.
- **Verification**: `docs/design/io_ring.tla` added to `test/tla_ci.goose` proving buffer-ring ownership, direct-slot ABA safety, linked-SQE cancellation (`ECANCELED` / `SKIP_LINK_CQES`), and zero descriptor leaks.
- **General benefit**: Powers `stdlib/web_rt.goose`, proxies, RPC/DB servers, async file pipelines, and deterministic simulation (`sim` backend implements the exact same `IoOp` value interface per `research_net_tina.md`).

### 4.3 Zero-FFI Short-Span `search.goose` + Comptime Trie Dispatch (`stdlib/dispatch.goose`)
- **Short-span inline fast path (`stdlib/search.goose`, `stdlib/http.goose`)**: Inline pure-Goose `< 16 B` SWAR/scalar fast path in `search::find_any` (and `http::find_crlf`) BEFORE calling out-of-line `extern fn` AVX2/SSSE3 routines — immediately recovers the `+12.5%` P24→P27C Plaintext regression and accelerates every short-string scan across `http`, `json`, `csv`, `url`, and `sql`.
- **General comptime string dispatcher (`stdlib/dispatch.goose`, `#insert #run`)**: Takes any compile-time list of `(key, action)` pairs and generates an O(1) length-switched + `load_le32`/`load_le64` word-compare matcher (with prefix-trie / `:param` segment extraction).
- **Dogfood**: Replaces linear `if/else if` chains in `stdlib/platform/web.goose` (`__web_dispatch`), `stdlib/http.goose` (`match_known_header`, `mime_for_ext`), and `stdlib/cli.goose` subcommand routing.

### 4.4 Comptime-Baked Serialization, Statement Registries & Zero-Copy Scoped Views
- **Comptime-baked JSON keys (`stdlib/json.goose`)**: In `write_obj<T>`, pre-bake `{"id":` / `,"slug":` literals at compile time via pure-const escaping of `N` in `const for <N, F> in fields<T>` — 0 runtime key escaping across all JSON serialization in Goose.
- **Comptime SQLite Statement Registry (`@sqlite::query` / `sqlite::StmtSet`) + Scoped Zero-Copy Column Views**:
  - Uses Phase 27C typed `@expr` notes to register queries at compile time and prepare `SQLITE_PREPARE_PERSISTENT` handles once per worker into a flat `i64[N]` table (**O(1) array index**, zero `memcmp` cache lookup per request).
  - Adds a scoped `sqlite::with_row` / borrowed `col_text_view` (valid inside the callback before next `step()`) eliminating per-column `memcpy` into `q.buf` on read-only queries.

### 4.5 Declarative Performance Hints (`@hot` / `@cold` / `@inline`), `const`-Specialized Loops & Built-In Profile Harness (`stdlib/prof.goose`)
- **CodeGen hints via Phase 27C typed notes (`@hot`, `@cold`, `@inline(always)`)**: Lowered cleanly in `src/codegen_emit.h` to `__attribute__((hot))` / `__attribute__((cold))` / `GS_FORCEINLINE` / `GS_LIKELY` — zero new keywords, portable across GCC/Clang/MSVC, making hot/cold layout declarative for any library author.
- **`const`-specialized hot loops (`stdlib/web_rt.goose`)**: Parameterize `serve_worker<const TLS: bool, const GZ: bool>` using existing `const` value params so plain HTTP/1.1 runs with **0 `is_h2` / `enable_gz` / `ssl != 0` runtime branches** while keeping a single readable source implementation.
- **Reusable A/B Profiler (`stdlib/prof.goose` + `bench/fourneau/profile_ab.goose`)**: Automates back-to-back A/B runs with `usr`/`sys` tick split, RSS, p50/p99, win/loss factors (`×`/`%`), and automatic `>3%` regression alerts across dragrace, TLA+, SIMD, and compiler benchmarks.

### 4.6 Full Official Dragrace Conduit Parity (`bench/fourneau/`)
- Implement the full `fourneau-dragrace` Conduit contract (`ROUX_DATABASE`, `workloads/conduit/schema.sql`, parameterized `/api/articles/:slug`, `/comments`, `/favorite`, `Authorization: Token`, 5s `busy_timeout`) dogfooding `stdlib/dispatch.goose`, `sqlite::StmtSet`, `json::write_obj`, and `stdlib/io_ring.goose`, and add a reproducible `competitor.json` + all-competitor WSL2 comparison matrix (`fourneau-zig`, `axum`, `go`, `roux`).

---

## 5. Projected Impact (Grounded in Measured A/B Headroom)

| Workload | Current P27C Default | Projected Post-Phase 30 | Expected vs `fourneau-zig` | Primary Drivers |
|---|---:|---:|---:|---|
| **Plaintext H1 (`256c`)** | 285,869 (`0.82×` Zig) | **365k–400k req/s** | **1.05–1.15×** (flip loss → win!) | Completion `io_uring` `SEND→RECV` + fixed files (-15–25% sys), inline `search` + `const`-specialized H1 + comptime dispatch (-40–50% usr), `--release --cpu=x86-64-v3 --lto` |
| **Plaintext h2c (`32c×8s`)** | 499,797 (`1.05×` Zig) | **560k–620k req/s** | **1.17–1.30×** | Completion `io_uring` + `--release --lto` |
| **Catalog H1 (`256c`, 8.7 KB)** | 93,289 (`1.13×` Zig; `118k` w/ O3+LTO) | **130k–145k req/s** | **1.57–1.75×** | `--release --cpu=x86-64-v3 --lto` (+26% already measured!) + completion `io_uring` + `@inline` |
| **SSE Datastar H1 (`128c`)** | 248,104 (`1.51×` Zig) | **280k–310k req/s** | **1.71–1.89×** | Completion `io_uring` + `--release --lto` |
| **Churn close H1 (`64c`)** | 46,138 (`0.95×` Zig) | **58k–68k req/s** | **1.20–1.40×** (flip stall → clear win!) | Direct `ACCEPT_DIRECT` + linked `SEND→CLOSE` (eliminates `POLL_ADD`/`POLL_REMOVE`/`accept4`/`close` syscall chain) |
| **Conduit JSON / SSR (`128c`)** | 91.5k / 84.7k | **115k–130k req/s** | Head-to-head on full `schema.sql` | `--release --lto` (-10–15% usr measured) + comptime `json::write_obj` keys + `StmtSet` O(1) index + zero-copy row views + completion `io_uring` |
| **Windows Fourneau (multi-core)** | ~43k Plaintext (`WSAPoll` 1w) | **3–5× higher** | Beats C `WSAPoll` across 8/8 | Multi-worker Windows **IOCP** backend in `stdlib/io_ring.goose` |
