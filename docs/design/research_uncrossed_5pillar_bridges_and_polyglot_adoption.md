# Uncrossed 5-Pillar Bridges, Hosted `--shared` Dylib Safety & Wide Polyglot Ecosystem Adoption (C#/.NET, JVM Panama, Python, TS/WASM, Go, Rust)

> **Date**: 2026-12-20 (`HEAD 20404b2d` — Post-Stage-42B)  
> **Synthesized By**: 5-Agent Research Pass (`Frontier Cross-Bridge Explorer`, `Live-Substrate & Unexploited-Synergy Explorer`, `Pragmatic Trajectory & Anti-Bloat Scrutinizer`, `C#/.NET & JVM Native Ecosystem Architect`, `Polyglot Wedge & Dylib-Safety Scrutinizer`)  
> **Downstream Plans**: Tier-1 Fusions & `Step 42-Ship` folded into [`future_plan_phases37_plus.md`](future_plan_phases37_plus.md) (`42D`, `42-Ship`, `43A–43D`, `44A–44B`); Tier-2 Uncrossed Bridges & Full Polyglot Ecosystem Adoption scheduled in **[`future_plan_phases46_plus.md`](future_plan_phases46_plus.md)** (**Phases 46–48+**).

---

## 1. Pragmatic Trajectory Audit & The Shipping/Distribution Gap (`Step 42-Ship`)

Before pushing further into frontier capabilities, the Pragmatic Trajectory audit identified **5 concrete distribution gaps** that currently block outside developers from adopting Gfork even though Phases 31–42B are already built and verified:

| Gap | Exact Repo Reality (`HEAD 20404b2d`) | Fix (`Step 42-Ship`, `~250–350` non-compiler LOC, `0` C++) |
| :--- | :--- | :--- |
| **Stale First Contact** | `README.md:11-12` still shows outdated pre-4-Sigil / early-fork framing rather than verified `#sm::machine`/`#record`/`--verdict=full` reality. | Refresh `README.md:11-12` with live verified examples + direct links to `docs/benchmarks.md` & `docs/gfork_capability_matrix.md`. |
| **Missing `blessed.txt` Packages** | `src/blessed.txt` omits first-party Gfork packages (`gfork_ledger`, `gfork_search`, `gfork_opt`, `gfork_prism`, `gfork_evolve`, `gfork_decide`, `gfork_crdt`, `gfork_sm`, `gfork_cluster`, `gfork_tla`, `gfork_bridge`). | Register all shipped `packages/gfork_*` in `src/blessed.txt` for zero-config imports. |
| **Phase-29-Frozen CI** | `.github/workflows/ci.yml` only exercises legacy Phases 0–29 tests and lacks Z3 `--verdict=full` + `tla_ci` across Win/Linux/macOS. | Extend `ci.yml` to run Phases 30–42 suites, Z3 `--verdict=full`, `tla_ci`, `dr_gameday_sim`, and `docs/agents.md <= 110` on Win/Linux/macOS. |
| **Incomplete Release Tarballs** | `.github/workflows/release.yml` & `scripts/package_release.py` do not bundle `libz3`, `tools/tla/`, `packages/gfork_*`, or `SHA256SUMS`. | Bundle platform-matched `libz3`, `tools/tla/`, `packages/gfork_*`, and deterministic `SHA256SUMS` so offline `goose check --verdict=full` & `goose tla` work out of the box. |
| **Stale Editor Syntax** | `vscode/` lacks grammar scopes for Phase 34–42 constructs (`#sm::machine`, `#record`, `#policy`, `#migrate`, `#view`, `#query`, `@spec::*`, `@law::*`, `checkfree`, `linear`, `sealed`) and `-g` launch template. | Update `vscode/` TextMate grammar & `-g` debugger launch config. |

**Production-First Re-Ordering Decision**: Close **`Step 42-Ship`** immediately after `42D`, then elevate **12/12 Production Domain Core + BLAKE3/Codecs/9-Engine Fusion/Compression (`Phase 43`)** ahead of **Verified Sub-Microsecond ML Economy (`Phase 44`)** and **Active-Pair / 2% Bridges (`Phase 45`)**, ensuring every real-world backend/storage/messaging domain reaches `✅` before ML polish.

---

## 2. Seven Tier-1 Net-Negative & Zero-C++ 5-Pillar Fusions (Folded into Phases `42D–44B`)

Gfork's 5 converging pillars — **Comptime Reflection (`#run`/`#insert`)**, **Formal Verification (Z3 + BCE + Axiom A3 `effects<F>()` + TLA+)**, **Proof-Carrying Anti-Slop**, **Executable State Machines (`#sm::machine`)**, and **Zero-Copy Native/GPU/WASM Storage** — already enable 7 immediate fusions that require **0 C++ compiler LOC** (and several **delete** net code!):

1. **Shared `comptime::PtrHash` Kit (`42D`, `-280..-390` net LOC!)**: Deduplicate all 4 copy-pasted 42A/42B `PtrHash` comptime builders (`web_routes.goose`, `json.goose`, `cli.goose`, `tools/tla/front.goose`) into one `stdlib/comptime.goose` helper (`0%` runtime delta).
2. **CALM Theorem Coordination Pruning — Concern #8 (`42D`, `~60–120` LOC)**: Extend Stage 42C's 7-concern algebraic pruning with the CALM theorem (Hellerstein et al.): when a `#sm::machine` transition is Z3-proved monotone (`@law::inflationary + commutative + associative` join-semilattice over `gfork_crdt`, `n_fx == 0`, no non-monotone `sealed invariant`/financial/inventory/auth check), elide VSR consensus RTT (`5–20×` lower multi-region write latency!) and emit local-apply + async `OP_WAL_PUSH`/CRDT sync. Fail closed to strict VSR whenever any non-monotone predicate exists.
3. **Static Z3 `#migrate` Invariant Proofs (`42D`, `~85–125` LOC)**: For every `#migrate(from = V_n, to = V_{n+1})`, auto-emit Stage-2 Z3 `requires V_n::inv(old) ensures V_{n+1}::inv(new)` obligations checked by `--verdict=full`, catching breaking migrations before disk writes.
4. **Cross-Boundary Dead-`#policy` / Double-Check Anti-Slop (`42D`, `-45`L dedup + `~90–140`L)**: Use `DT_CALL_EDGE` + `VerifiedViewer` flow in `stdlib/checks.goose` to flag redundant inner `#policy`/`can_read` checks already discharged by an outer `web::p()` route boundary (never touching `#secret`/`#pii` fail-closed guards).
5. **Shared `stdlib/bits.goose` 8/16-Bit Binary Fuse Filters (`43C`, `~90`L total, `0` extra LOC across 4 engines!)**: One pure-Goose Binary Fuse Filter primitive (`~9`/`~18` bits/key, `0` FN, `2–3×` smaller than Bloom) backing `GforkLedger` cold `xfr_ht`, `s3_dr` cold chunks, `GforkKV` cold segments, AND `GforkColumns` dictionary pruning.
6. **4-Way `DT_FIELD_ACCESS` + Unified `egraph` Relational/DBSP & ML Op Optimizer (`43B`, `43D`, `44B`)**: Reuse `Step 43-0`'s lazy `DT_FIELD_ACCESS` bit across `#record` partial projection, `gfork_views` dirty-field skip, `#query` projection pushdown, and `checks::anti_slop`; unify `#query` (`GforkColumns`), DBSP `#view`, AND `gfork_ml::bake` operator fusion (`MatMul+Bias+Act`) over ONE `stdlib/egraph.goose` + `EggMind` substrate.
7. **Closed-Loop `SafetyCtrl<RuntimeKnobs>` Autotune (`43B`, `~80–120`L) & Unified `FalsifyCampaign` (`44A`, `-150..-250`L avoided!)**: Wire `gfork_opt` `BwK`/`SmoothE` + `DtACI` to live `GforkKV`/`GforkSearch`/`gfork_stream` runtime knobs with `<3 ns` `AtomicSnap` rollback; consolidate TLA+ coverage VOPR, DR compound-fault search, and `gfork_tla/audit.goose` mutant ranking behind ONE `FalsifyCampaign` engine.

---

## 3. Five Tier-2 Uncrossed 5-Pillar Bridges (Scheduled in Phases `46–48` of [`future_plan_phases46_plus.md`](future_plan_phases46_plus.md))

Where rival languages and databases stop at isolated silos — e.g. FoundationDB/TigerBeetle have DST without proof-carrying `#sm::machine`s, Temporal has replay without Z3/TLA+ proofs, ElectricSQL/Zero have local-first sync without a shared server/WASM verified decider, and Envoy/Kubernetes lack cryptographic proof-carrying binary admission — Gfork's 5 pillars cross 5 uniquely high-leverage bridges:

| # | Uncrossed Bridge | Why Rivals Stopped Here | Gfork 5-Pillar Composition | Target Phase |
| :---: | :--- | :--- | :--- | :---: |
| **B1** | **Zero-Tax Production Record-and-Replay (`goose replay`)** | Requires separate record/replay proxies or deterministic VMs (`rr`, Temporal); breaks GDPR/PII compliance when pulling prod traces to laptops. | `gfork_core` WAL + `s3_dr::branch_from_s3` (`<10 ms` CoW) + `sim::shrink_ops` + `TraceMonitor<M>` + `trace_ir::emit_mermaid_seq` + `#pii`/`#secret` Z3-verified scrubbing → **`<5 ms` local deterministic repro + auto-generated `@scenario`** (`0%` prod overhead!). | **Phase 46A** |
| **B2** | **Full Mixed-Version Rolling-Upgrade / Rollback Proofs (`V_n ↔ V_{n+1}`)** | TLA+ & unit tests only verify homogeneous version `V_{n+1}`; real outages happen when old `V_n` and new `V_{n+1}` nodes coexist mid-deploy or during emergency rollback! | `git archive <prod_sha>` + `MixedVersionHarness` driving live `V_n` & `V_{n+1}` `#sm::machine` + `#migrate` + `gfork_vsr` wire codecs simultaneously in VOPR/BFS; automatically detects non-convertible transitions and emits mandatory irreversible `version_fence` barriers. | **Phase 46B** |
| **B3** | **Zero-IndexedDB Browser `GforkCore`/`#record` (`OpfsBlockDev`) & Local-First Verified Sync** | IndexedDB forces slow async transactions & JS structured-clone overhead (forcing Linear-style full-RAM object graphs); client JS/TS and server code diverge in state logic & auth policies. | Plug a ~40-LOC **`OpfsBlockDev` (`FileSystemSyncAccessHandle`)** into `GforkCore`'s static `BlockIo` seam inside a Dedicated Worker (zero IndexedDB, zero `COOP`/`COEP`!) + Web-Locks/`BroadcastChannel` multi-tab leader election (`SimBlockDev` ephemeral private-mode fallback); compile the **exact same `#record` + `#sm::machine` + DBSP `#view` + `gfork_crdt` + `#policy`** to browser `wasm32` + native server, benchmarked head-to-head vs IndexedDB/Dexie, SQLite-WASM OPFS, PGlite & DuckDB-Wasm with closed-loop optimization feedback! | **Phase 47D** |
| **B4** | **Proof-Carrying Executables (`.note.gfork.cert` Cluster Admission)** | Cluster admission checks image tags or SBOMs, not whether the exact `.text` bytes actually passed Z3 contracts, CT gates, and spec locks. | Embed signed `.note.gfork.cert` ELF/PE/Mach-O section binding `BLAKE3(.text)` + `hardened_spec_lock_blake3` + `goose asm --verify-gates` + named TCB allowlist; verify at `gfork_vsr` / `s3_dr` / `ModelSlotRing` mTLS admission (**fail-closed rejection of tampered or unverified binaries!**). | **Phase 48A** |
| **B5** | **Per-Tenant DRR Resource Isolation + Conformal SLA Certs** | Multi-tenant noisy neighbors bypass app-level rate limits inside storage I/O, vector search, and columnar scans. | Thread `VerifiedViewer.tenant_id` directly through `DirectIoRing`, `GforkSearch`, and `GforkColumns` weighted Deficit Round-Robin (`DRR`) schedulers + `gfork_prism` Conformal multi-tenant p99.9 SLA certification (`0%` tax in single-tenant mode!). | **Phase 48B** |

*(Demand-gated enterprise niches — Linear $(\varepsilon,\delta)$-Differential Privacy over `#pii`, Authenticated Merkle B-Tree state roots, and Advisory Data-Structure PGO PRs over `s3_dr` `<10 ms` CoW branches — are parked cleanly in **Phase 48C** with strict trigger criteria.)*

---

## 4. Wide Polyglot Ecosystem Adoption (First-Class C#/.NET, JVM Panama, Python, TS/WASM/Bun, Go, Rust/C/Zig)

Teams in existing enterprise ecosystems (**C#/.NET**, **Java/Kotlin**, **Python**, **TypeScript/Node/Bun**, **Go**, **Rust/C/Zig**) will not rewrite their entire platform on day 1. Gfork wins adoption through **3 progressive wedges** — **zero custom IDL (`.proto`/`.wit`/`.yaml`)**, **zero per-language C++ compiler code**, and **0.0% native executable tax**:

1. **Wedge 1 — Out-of-Process Drop-In Wire & CLI (`0` risk, adopt in 5 minutes)**:
   - **Standalone `goose tla` CI** (`10–100×` faster non-Java TLA+ model checker & PR gate for Go/C#/Java/Rust teams).
   - **Drop-In RESP2/RESP3 (`43C`) & `0x474B` ("GK") Binary Sidecar/Server**: Zero-dependency `~160–220`-LOC idiomatic client per language (C# `Gfork.Client` on `System.IO.Pipelines` over TCP/`AF_UNIX` UDS/TLS; Python `asyncio`; TS `net.Socket`/WS; Go `net.Conn` with `CGO_ENABLED=0`!). Adding `AF_UNIX` UDS to `packages/tcp` (`~40 C`) unlocks `<15 µs` co-located sidecar IPC.
2. **Wedge 2 — Universal Pure-Goose `goose bindgen` Over Hardened `--shared` Dylib (`Phase 47A–47C`)**:
   - **Only `~60` Gfork-only C++ LOC** (`sf->cname` exposure in `comptime.h` + `goose bindgen` CLI passthrough) unlocks **`packages/gfork_bridge/glue.goose`** (already `912` LOC live!) as ONE universal pure-Goose ABI emitter: it emits a canonical **`gfork_abi.v1` JSON** + flat `(ptr, len)` C-ABI (`--flat-c-abi`) + C11 `_Static_assert(sizeof/offsetof)` header, and pure-Goose generators emit native, idiomatic wrappers for every target language!
   - **Gfork's Unique Axiom A3 Superpower (`effects<F>()`)**: Because Gfork statically proves whether an exported function is `!effects(Blocking | Net | Fs | Abort)` (`checkfree` / non-blocking / bounded), `goose bindgen` **automatically and soundly** emits:
     - **`[SuppressGCTransition]`** on C#/.NET `[LibraryImport]` P/Invoke (**`~2–3 ns`** call overhead instead of `~15–25 ns` — impossible to emit safely by hand in generic C FFI tools!), AND
     - **`Linker.Option.critical(true)`** on JDK 22+ Panama FFM (**zero-copy direct pinning of Java on-heap `byte[]` arrays at `~15–25 ns`** — no off-heap `MemorySegment` copy!).
   - **Zero-Copy Apache Arrow C Data Interface (`packages/gfork_bridge/arrow_c.goose`, `~140` Goose + `~20` C release cb, `0` `libarrow` C++ deps!)**: Live `stdlib/gfork_columns.goose:548-569` `Table` ALREADY matches the Arrow C Data ABI 1-to-1 (LSB validity bitmaps `valid_words`, contiguous numeric/offset slabs, dictionary arrays). Exporting `ArrowSchema` + `ArrowArray` unlocks **instant `0`-copy handoff** into:
     - **C#/.NET**: `Apache.Arrow`, DuckDB.NET, ML.NET, `TensorPrimitives`;
     - **Java/JVM**: Apache Arrow Java (`CDataDictionaryProvider` / `Data.importVectorSchemaRoot`);
     - **Python**: **`__arrow_c_array__` `PyCapsule` protocol** (Polars, PyArrow, DuckDB, DataFusion, NumPy, PyTorch — zero CPython C-API refcounting inside Goose!).
3. **Wedge 3 — First-Class Per-Ecosystem Packaging & DX (`Phase 47C`)**:

| Ecosystem | In-Process ABI & DX | Out-of-Process / Distribution | Killer Differentiator |
| :--- | :--- | :--- | :--- |
| **C# / .NET 8/9/10 & NativeAOT** *(Flagship)* | `[LibraryImport]` source-gen (AOT-safe, 0 runtime marshaler), `ReadOnlySpan<byte>`/`Span<byte>`, zero-copy `TryVisit` scoped `ref struct`, `SafeHandle`, `IBufferWriter<byte>`, automatic **`[SuppressGCTransition]`** via Axiom A3! | Multi-RID NuGet (`runtimes/{win-x64,linux-x64,osx-arm64}/native/`) + **NativeAOT `<DirectPInvoke>` static-lib** bundling + `Gfork.Client` (`System.IO.Pipelines` TCP/UDS/TLS) + `Apache.Arrow` C Data! | Zero-GC-alloc `~2–3 ns` verified engine calls + zero-copy Arrow tables inside ASP.NET Core / Aspire / Unity / NativeAOT microservices! |
| **JVM (Java 22+ / Kotlin)** | Pure **JDK 22+ Panama FFM** (`MemorySegment`, `Arena`, `SymbolLookup`, `0` JNI C glue!), automatic **`Linker.Option.critical(true)`** via Axiom A3 for zero-copy `byte[]`! | Maven/Gradle multi-classifier JARs (`linux-x86_64`, `osx-aarch_64`, `windows-x86_64`) + Arrow Java C Data + `0x474B` Netty/NIO client. | Zero JNI boilerplate, zero off-heap copy for `checkfree` pure calls, full Z3/TLA+-verified ledger/search/columnar core. |
| **Python 3.10+** | **`ctypes` / thin ABI3** (`0` `Python.h` refcounting in Goose!), `memoryview` zero-copy slices, **`__arrow_c_array__` `PyCapsule`** for Polars/PyArrow/DuckDB/NumPy/PyTorch! | Universal **`py3-none-<plat>` wheels** (1 wheel per OS/arch works across ALL Python 3.10–3.14+ versions!) + `asyncio` `0x474B` client. | Beats Rust/Cython extension maintenance (no per-CPython wheel matrix!) while handing Polars/PyTorch zero-copy Arrow slabs. |
| **TypeScript / Node / Bun / Browser** | `<80 KiB` `wasm32` reactor + zero-copy `<fn>_view()` over `WebAssembly.Memory`; native **`bun:ffi`** direct dylib binding (no `node-gyp`!). | Single npm package (`.wasm` + optional platform native prebuilds) + zero-dep `0x474B` TCP/WS client + Phase 47D Local-First Sync! | Same verified `#sm::machine` & `gfork_crdt` runs natively on server AND inside browser/edge workers. |
| **Go** | **`0x474B` UDS/TCP client (`CGO_ENABLED=0`)** primary + **`ebitengine/purego`** (`CGO_ENABLED=0`) in-process dylib binding for hot embedded calls! | Pure `go get` module (no C compiler required on Go devs' machines!) + standalone `goose tla` CI wedge. | Preserves Go's sacred `CGO_ENABLED=0` static-build culture while accessing Gfork's verified engines. |
| **Rust / C / Zig** | Auto-generated `#[repr(C)]` + `Drop` safe wrappers, C11 header with **`_Static_assert(sizeof/offsetof)`**, Zig `@cImport`-clean flat C-ABI. | Crate / CMake / `build.zig` static or shared library artifacts. | Compile-time ABI layout proof + zero-copy flat slices. |

---

## 5. Hosted `--shared` Dylib Safety Audit: 6 P0/P1 Hazards (H1–H6) & The `~210`-LOC Fix (`Phase 47A`)

Before shipping ANY in-process C#/.NET, JVM, Python, Bun, or Go (`purego`) shared library, our empirical audit of `src/runtime/{runtime,runtime_impl}.h`, `src/codegen_{emit,types}.h`, `src/build.h`, and `packages/gfork_bridge/gfork_bridge.goose` uncovered **6 host-killing hazards** in Gfork's current `--shared` mode:

| Hazard | Severity | Verified Repo Location | Exact Host Failure Mode | Surgical `#ifdef GS_HOSTED_LIB` Fix (`~210` C/C++ LOC, **`0.0%` Native Exe Tax!**) |
| :---: | :---: | :--- | :--- | :--- |
| **H1** | **P0 FATAL** | `src/codegen_emit.h:1291-1329`, `src/runtime/runtime_impl.h:59-62` | `EmitExports()` installs NO `gs_contained` `setjmp` boundary, and `gs_panic` bypasses `gs_contain` unconditionally → **any `assert`/OOB/panic kills the entire CoreCLR / HotSpot JVM / Python / Go host process!** | Wrap non-`checkfree` exports in `gs_contained` `gs_setjmp` (rewinding `gs_stks[i].top` cleanly on trap!) + route `gs_panic` to TLS `goose_last_error()` returning error status → host throws clean `GforkException`/`RuntimeError`. Skip `setjmp` automatically on Axiom A3 `!EF_ABORT` `checkfree` fns (`0 ns` overhead!). |
| **H2** | **P0 FATAL** | `src/runtime/runtime_impl.h:365-431, 573-619, 2282-2292` | `gs_regions_init()` overwrites process-global `SIGSEGV`/`SIGBUS` (uninstalling itself on first foreign JVM/CLR null-check fault at `:595`!) and installs Windows `AddVectoredExceptionHandler(1, ...)` calling `ExitProcess(1)` ahead of CoreCLR/HotSpot; `gs_rt_start()` mutates host `stdout` to `_IONBF` & `_O_BINARY`! | Under `GS_HOSTED_LIB`: auto-enable `GS_GROW_CHECK=1` + Win32 chunk `VirtualAlloc(MEM_COMMIT)` growth; **never** install `sigaction`/VEH handlers and **never** call `setvbuf`/`_setmode` on host stdio! |
| **H3** | **P0 FATAL** | `src/codegen_emit.h:1152`, `src/runtime/runtime_impl.h:2341`, `packages/gfork_bridge/gfork_bridge.goose:16-25` | Unattached CLR/JVM ThreadPool threads hit `gs_export_refused` → `_Exit(1)`; `gs_program_initialized` has an unsynchronized init race; NO `pthread_key_create`/`FlsAlloc` thread-exit destructor exists (leaking stacks & panicking `goose_exit()`); `gfork_bridge` `G_ACTIVE_HANDLE` is thread-pinned (breaks C# `async`/`await` & Java Virtual Threads!). | `InitOnceExecuteOnce` / `pthread_once` init + lazy `gs_export_auto_attach()` on first foreign-thread entry + `FlsAlloc` / `pthread_key_create` thread-exit auto-detach + thread-safe generation-tagged handle table in `gfork_bridge.goose` (`0` thread-pinning!). |
| **H4** | **P1** | `src/runtime/runtime.h:142`, `gs_par_start` | `GS_STACK_RESERVE = 2048 MiB` × 16–30 regions × 64 CLR/JVM threads = **3.8 TiB VA reservation**, exhausting Linux `vm.max_map_count` / `RLIMIT_AS`! Detached `gs_par_start` workers UAF on `dlclose`. | Under `GS_HOSTED_LIB`: default compact `GS_STACK_RESERVE = 16–64 MiB` (configurable via env/init) + join/drain `gs_par_start` workers cleanly in `goose_exit()` (`atexit`/library teardown). |
| **H5** | **P1** | `src/codegen_types.h:670` | `const u8[:]` parameters pass by value as `#pragma pack(1)` 16-byte `sl_u8` (`MEMORY` class on SysV, hidden pointer on Win64, **rejected by JDK 22+ Panama FFM**!), whereas returns already flatten to `(out_len) -> ptr`. | Add `--flat-c-abi` flattening `const T[:]` params into `(const T *ptr, int64_t len)` registers + enforce `DylibValueOk` on exported signatures + emit `_Static_assert(sizeof/offsetof)` in `ExportHeader()`. |
| **H6** | **P1** | `src/build.h:569`, `src/codegen_emit.h:1148` | Missing `-fvisibility=hidden` and explicit `visibility("default")` on POSIX exports; loading 2 separate Gfork dylibs (`Gfork.KV` + `Gfork.Ledger`) into one process collides on `goose_init`/`goose_exit`. | Add `-fvisibility=hidden` + `visibility("default")` on exported symbols + `--symbol-prefix=<pfx>` (prefixing `goose_init`/`goose_exit`/`goose_last_error` & runtime internals so arbitrary Gfork dylibs coexist cleanly!). |

**Zero Native-Exe Tax Guarantee**: Every single hosted guard compiles behind `#ifdef GS_HOSTED_LIB` (`--shared` / `--static-lib` builds ONLY) — standalone Gfork native executables retain **`0.0%`** overhead, unchanged guard-page growth, and unchanged Dragrace numbers!

---

## 6. Explicitly KILLED Tarpits (Never Build!)

### 6.1. Academic / Speculative Tarpits Killed (4)
1. **Dependent-Type / Interactive Proof-Assistant Core (Lean 4 / Coq / Idris2 inside Goose)**: Explodes compiler complexity & violates Gfork's automated `<15 ms` Z3/BCE/TLA+ pit-of-success.
2. **Distributed Consensus / Multi-Region Global Transactions Over Arbitrary Unbounded SQL**: Already served by VSR + Point-Key OCC + CALM CRDTs + `pgwire` edge bridge; cloning CockroachDB/Spanner SQL planner is a multi-year tarpit.
3. **Custom Hardware ISA / Bare-Metal Kernel / OS Microkernel Target**: Distracts from Gfork's Linux/Windows/macOS/WASM/GPU production sweet spot.
4. **Full General-Purpose Browser DOM/CSS Engine Clone**: BEDD HTML/SSE + Clay/GPUI-Lite demand-gated islands already cover 95% of UI cleanly.

### 6.2. Polyglot Ecosystem Tarpits Killed (8)
1. **CLR / JVM Bytecode Backends (`IL` / `.class` codegen)**: Multi-year runtime reimplementation with worse performance than native `--shared` + `[SuppressGCTransition]` / Panama `critical(true)`.
2. **JNI C Boilerplate Generators**: Obsoleted by JDK 22+ Panama FFM (`MemorySegment` + `Linker.Option.critical(true)`).
3. **Linking `libarrow` C++ or Exposing C++ ABI (`std::string`/`std::vector`)**: `50+ MB` binary bloat & ABI fragility; pure-Goose `arrow_c.goose` (`~140`L + `~20`L C) achieves 100% zero-copy Arrow interop with `0` C++ deps!
4. **Embedding `Python.h` / CPython Refcounting Inside Goose**: Ties builds to per-minor-version CPython ABI matrices; `py3-none` wheels + `PyCapsule` `__arrow_c_array__` + `memoryview` work across ALL Python 3.10–3.14+!
5. **`node-gyp` / N-API C++ Addon Toolchains**: Fragile native builds on user laptops; `<80 KiB` WASM reactor + `bun:ffi` + `0x474B` cover JS/TS cleanly.
6. **`cgo`-First Go Bindings**: Violates Go's `CGO_ENABLED=0` deployment model and incurs `~60–80 ns` cgo transition tax; use `0x474B` UDS/TCP + `ebitengine/purego` (`CGO_ENABLED=0`).
7. **gRPC / Protobuf / FlatBuffers IDL Clones**: Gfork's `0x474B` binary wire + `#bits` + `gfork_abi.v1` reflection eliminate external `.proto`/`.fbs` files entirely.
8. **Per-Language C++ Codegen Inside `src/` or Cross-Process Mutable Shared Memory**: Keep `src/` language-agnostic (`~60`L `sf->cname` + `bindgen` hook only) — ALL language emitters live in pure Goose under `packages/gfork_bridge/`! Cross-process mutable SHM remains permanently banned (`sidecar` 16 KiB SHM deleted in `42C`).
