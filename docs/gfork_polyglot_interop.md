# Gfork Polyglot Interop, Hosted Dylibs & Browser OPFS Guide

> **Status**: **Phases 47–51 ✅ 100% LIVE (`02ed0d2e..f5503d0e`)** — hosted `--shared` (`47A–47D`), `gmem` FFI (`49C`), `E4` `distinct` guards (`50A-2`), WASM 3.0 `--tail-call` + `tla_playground.wasm` (`50B`), nullable/compressed Arrow C (`50C-3`), & Polyglot Formal Oracle (`51D` `CP-204`) · `0.0%` native executable / Dragrace tax (`#ifdef GS_HOSTED_LIB`) · `0` new keywords · `0` C++ per-language codegen (`packages/gfork_bridge/`).

---

## 1. Building Hosted Shared & Static Libraries (`--shared --flat-c-abi`)

Compile any Goose module with `export fn` entrypoints into a zero-crash, multi-dylib-safe host library:

```bash
goose build --release --shared --flat-c-abi --symbol-prefix=kv_ --header out/my_engine.h my_engine.goose -o out/libmy_engine.so
```

**Hosted Runtime Guarantees (`#ifdef GS_HOSTED_LIB`, `0.0%` tax on native executables)**:
- **H1 (Trap Containment)**: Non-`checkfree` exports wrap execution in `gs_setjmp`, rewinding `gs_stks` and routing panics to TLS `goose_last_error(&len)` so CLR/JVM/Python/Go/Rust raise typed exceptions instead of aborting the host process. Axiom A3 pure `checkfree` scalar exports automatically elide `setjmp`.
- **H2 (Zero Signal/VEH/Stdio Hijack)**: Enables `GS_GROW_CHECK=1`, skips `SIGSEGV`/`SIGBUS`/Win32 VEH handlers, and leaves host `stdout`/`stdin` untouched (preserving CoreCLR & HotSpot safepoints).
- **H3 (Foreign ThreadPool Safe)**: `InitOnceExecuteOnce` / `pthread_once` init + automatic lazy attach (`gs_export_auto_attach`) + FLS/`pthread_key_create` thread-exit auto-detach + lock-free generation-tagged handle table (`packages/gfork_bridge/gfork_bridge.goose`).
- **H4 (Bounded VA)**: Compact `16 MiB` default hosted stack reserve (overridable via `--stack-reserve`) + clean `dlclose` worker drain.
- **H5 & H6 (Flat C-ABI & Coexistence)**: `--flat-c-abi` flattens `const T[:]` / `T[:]` params into `(ptr, elem_len)` registers and slice returns into `(..., int64_t *out_len) -> const T*`; `-fvisibility=hidden` + `--symbol-prefix=<pfx>` allows multiple independent Gfork dylibs inside one process with C11 `_Static_assert` layout verification.

---

## 2. Universal Pure-Goose `goose bindgen` & Thin `0x474B` Clients

Generate idiomatic SDKs directly from Stage-2 comptime reflection (`gfork_abi.v1` JSON):

```bash
goose bindgen my_engine.goose --lang=all --lib=my_engine --out sdk_out/
# Supported --lang values: abi | c | csharp | java | python | ts | go | rust | zig | roc | wasm | wit | all
```

| Target | Generated Files | Highlights | Thin `0x474B` Wire Client |
| :--- | :--- | :--- | :--- |
| **C# / .NET 8/9/10 & NativeAOT** | `<Lib>.Native.g.cs`, `Gfork.<Lib>.csproj`, `Gfork.<Lib>.props` | `[LibraryImport]`, automatic Axiom A3 `[SuppressGCTransition]` (`12.95 ns/call`, `0` Gen0 allocs), `ReadOnlySpan<T>`/`Span<T>`, `TryVisit` scoped `ref struct`, `SafeHandle`, `GforkArrowArray.ValuesSpan<T>()`, NativeAOT `<DirectPInvoke>` | [`sdk/dotnet/Gfork.Client/`](../sdk/dotnet/Gfork.Client/GforkClient.cs) (zero NuGet deps, TCP/`AF_UNIX`/TLS, serialized `SemaphoreSlim`) |
| **JDK 22+ Panama FFM** | `<Lib>Native.java`, `pom.xml` | Pure `java.lang.foreign` (`0` JNI C glue), automatic `Linker.Option.critical(true)` on Axiom A3 exports, `ARROW_SCHEMA_LAYOUT`/`ARROW_ARRAY_LAYOUT` | — *(or connect via Java Socket / HTTP)* |
| **Python 3.10+** | `<lib>.py`, `pyproject.toml` | Zero-ABI-lock `ctypes` (`py3-none-<plat>`), typed writable `memoryview` slices, ownership-safe **`GforkArrowArray.__arrow_c_array__` PyCapsule** (0-copy into PyArrow, DuckDB, Polars, NumPy, PyTorch) | [`sdk/python/gfork_client.py`](../sdk/python/gfork_client.py) (zero-dep `asyncio`, TCP & `AF_UNIX`) |
| **TypeScript / WASM / Bun** | `<lib>.mjs`, `<lib>.d.ts`, `<lib>.bun.ts` | `<80 KiB` `wasm32-wasi --shared --flat-c-abi` reactor (`27.3 KiB` minimal) with zero-copy `<fn>_view()` over `WebAssembly.Memory`; `bun:ffi` native dylib (`0` `node-gyp`) | [`sdk/ts/gfork_client.ts`](../sdk/ts/gfork_client.ts) (Node 22+ / Bun, TCP & `AF_UNIX`) |
| **Go (`CGO_ENABLED=0`)** | `<lib>.go`, `<lib>_unix.go`, `<lib>_windows.go` | Pure `ebitengine/purego` (`unsafe.Pointer` + `runtime.LockOSThread()`/`KeepAlive`) with cross-OS Unix + Windows `syscall.LoadLibrary` loader | [`sdk/go/gforkclient/`](../sdk/go/gforkclient/client.go) (stdlib-only TCP & `AF_UNIX`) |
| **Rust / C11 / Zig** | `<lib>.rs`, `Cargo.toml`, `<lib>.h`, `<lib>.zig` | `#[repr(C, packed)]` + `const _: () = assert!(size_of)` + `!Send` RAII `Drop` guard; C11 `_Static_assert` headers compatible with `clang -std=c11` & `zig cc -std=c11` | — *(in-process static/shared link)* |

---

## 3. Zero-Copy Apache Arrow C Data (`packages/gfork_bridge/arrow_c.goose`)

Export columnar slices directly via standard `ArrowSchema` + `ArrowArray` structs referencing `SharedPage<u8>` refcounts (`0` `libarrow` C++ deps, `0` copies):
- Verified live on **10,000,000 `i64` rows (`80 MiB`)**: `export_i64_slice` -> Python `GforkArrowArray.__arrow_c_array__` -> `PyArrow 26.0.1` (`16.78 ms` total) -> `DuckDB 2.0.1` `SUM` (`55.25 ms`), with `arrow_c::live_exports()` returning `1 -> 0` (`0` leaks); extended in `50C-3` (`f66764aa`) with nullable validity-bitmap & compressed column export (`arrow_c.goose`).
- **`distinct` Aliasing Guards (`50A-2`, `CP-192a` `E4`)**: `DT_PARAM` propagates `p.isdistinct` into C (`restrict`) and the 6 SDK emitters (`emit_{csharp,go,java,python,rust,ts}.goose` — Rust `&mut`, C# `Span.Overlaps`, Python/Java/Go/TS O(1) range guards; Zig/Roc/WASM/WIT wrapper parity tracked in `CP-192r`).
- **`gmem` C-ABI FFI (`49C`) & Polyglot Formal Oracle (`51D`, `CP-204`)**: `packages/gfork_mem/gmem_ffi.goose` (`--shared --symbol-prefix=gmem_`) embeds anti-poisoned agent memory in-process; `packages/gfork_bridge/formal_oracle.goose` exports C-ABI `gfork_oracle_check_linearizable` / `gfork_oracle_check_elle` / `gfork_oracle_audit_tla` so C#/Java/Python/TS/Go/Rust services run Gfork's Porcupine + Adya DSG oracles in-process (`ArrowArray` & `bindgen` auto-emit tracked in `CP-204r`).

---

## 4. Zero-IndexedDB Browser `OpfsBlockDev` & Local-First Verified Sync (`Stage 47D`)

Compile ONE `#record` / `GforkCore` / `gfork_crdt` module to BOTH native server AND browser `wasm32`:
- **`OpfsBlockDev`** (`stdlib/storage_sim.goose` + `stdlib/gfork_core.goose` `open_opfs`): plugs directly into `GforkCore`'s static `BlockIo` seam over standard WASI `path_open`/`fd_read`/`fd_write`/`fd_datasync`/`fd_filestat_set_size` backed by OPFS **`FileSystemSyncAccessHandle`** in a Dedicated Web Worker ([`examples/local_first_todo_sync/opfs_worker.mjs`](../examples/local_first_todo_sync/opfs_worker.mjs)) — **0 IndexedDB, 0 `COOP`/`COEP`**, automatic in-RAM fallback in incognito mode, fail-closed on non-virgin corrupt images.
- **Multi-Tab Single-Leader Election** ([`examples/local_first_todo_sync/tab_leader.mjs`](../examples/local_first_todo_sync/tab_leader.mjs)): atomic `navigator.locks.request(..., { ifAvailable: true })` + `BroadcastChannel` proxy + background WASM pre-warming on follower tabs for instant failover on leader close/crash.
- **Single-Codebase Verified Sync** ([`packages/gfork_sm/sync_wasm.goose`](../packages/gfork_sm/sync_wasm.goose) + [`examples/local_first_todo_sync/todo_engine.goose`](../examples/local_first_todo_sync/todo_engine.goose)): `67.6 KiB` Brotli-11 (`268 KiB` raw) running crash-safe A/B superblocks + CRC32C WAL + BLAKE3 Cold segments + clamped-HLC CRDT delta sync (`0` divergence across 100-seed VOPR) + `O(Δ)` incremental DBSP `#view` counters — beating Chromium IndexedDB **`30.0×` on 10k-row batch ingest (`22.8 vs 685.1 ms`)**, **`160×` on 1k in-WASM point gets (`0.9 vs 144.3 ms`)**, and **`167.5×` on 10k prefix scan (`0.6 vs 100.5 ms`)** (see [Benchmarks](benchmarks.md#116-phase-47-polyglot-ffi--zero-indexeddb-browser-opfsblockdev-benchmarks)).
- **WASM 3.0 Activation & `tla_playground.wasm` (`50B`, `f8bd4b9f`, `CP-193a`)**: Unblocked `wasm32-wasi` builds (`gs_region_limit` + `GS(0)` slab protection), wired `__wasm_relaxed_simd__` + opt-in `--tail-call` (`-mtail-call`) + WASM128 `gs_scan_*`, and shipped `tools/tla/wasm_api.goose` (`tla_playground.wasm`) for browser TLA+ BFS.
