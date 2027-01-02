# Research: External Storage Bridges — Embedding `GforkKV` / `GforkRecords` / `GforkColumns` Across C-ABI, Zig, Roc 0.1.0 & `goose` Sidecar Boundaries

> **Date**: 2026-12-15  
> **Companion Guides**: [Gfork Mechanical Sympathy](../gfork_mechanical_sympathy.md) · [GforkKV Hybrid Sharded KV](research_gforkkv_hybrid_sharded_kv.md) · [Roc 0.1.0 Analysis](research_roc_0_1.md) · [Phases 31–36 Roadmap](followup_plan_phases31_plus.md) · [Phases 37–38+ Future Roadmap](future_plan_phases37_plus.md)

---

## 1. Strategic Motivation: Wider Utility → Real Dogfooding → Core Feedback Loop

Stage 34B–34C proved empirically that Gfork's storage stack (`GforkCore` / `GforkKV` / `GforkRecords`) outperforms embedded SQLite 3.49.1 WAL by **40–69×** on hot KV reads and **2.89–7.37×** throughput (**6.3–69.7×** lower p99) on full-stack Conduit HTTP workloads (`178k–286k req/s` vs `fourneau-zig + SQLite` at `10k–47k req/s`).

Exposing Gfork storage cleanly across external language boundaries (especially **Zig** and **Roc 0.1.0**, plus C/Rust/polyglot callers) is not benchmark vanity — it creates a high-leverage engineering feedback loop:
- **Wider utility & real dogfooding**: External frameworks (`fourneau-zig`, Roc platforms, C/Rust services) stress ABI ergonomics, TLS/threading ownership, zero-copy lifetimes, error surfaces, and packaging in ways internal Goose-only harnesses never hit.
- **Core hardening**: Every bottleneck or friction exposed across the boundary feeds directly back into `export fn`, `runtime_threads.h`, `build.h`, `gfork_wire`, and `GforkRecords` — keeping benchmarks honest as **guidance toward real performance, robustness, and usability** rather than ends in themselves.

---

## 2. Ground-Truth Inventory: What Goose Already Supports Today

From [docs/reference.md](../reference.md#L4806-L4845) and [docs/command_line.md](../command_line.md#L121-L144):
- **`export fn` / `export "sym" fn`**: Emits C-callable wrappers for top-level non-generic Goose functions. Scalars and flat fixed-size structs pass by value; `const u8[:]` returns `(const uint8_t *ptr, int64_t *len)` (**zero-copy** pointer into Goose's arena, no NUL copy).
- **Standalone C99 + header** (no `main`): `goose --standalone --release --header gfork.h -o gfork.c gfork_bridge.goose` — links directly into Zig/C/Roc host binaries with cross-language LTO (`-flto`).
- **Native shared library + header**: `goose build --shared --release --header gfork.h gfork_bridge.goose` → `libgfork.so` / `.dylib` / `gfork.dll`.
- **Pipelined binary wire & RESP3**: `packages/gfork_cluster/gfork_wire.goose` (`#bits` `0x474B`, 20–32M ops/s internal P16 + RESP3) and standalone `bench/gfork_kv/gfork_node.goose`.
- **Current runtime constraint (`docs/reference.md:4833`)**: `goose_init(argc, argv)` initializes TLS/data stacks on a single owning OS thread; `export fn` calls must run on that thread and cannot re-enter from a C callback.

---

## 3. Four Integration Paths (Including Embedding in the `goose` Executable)

| Option | Boundary Mechanism | Read Latency | % of Dragrace Win Kept | Available Today? | Best Fit |
| --- | --- | --- | ---: | --- | --- |
| **1. Static C / `.a` Embed (`--standalone` / `--static-lib`)** | Compile `gfork_bridge.goose` → `gfork.c` / `libgfork.a` + `gfork.h`; link directly into Zig exe or Roc Zig Host with `-flto` | **10–40 ns** (0 syscalls, 0 copies) | **95–100%** | **Yes** (`--standalone`; `--static-lib` in 35C) | **Zig (`fourneau-zig`)** & **Roc 0.1.0 Platform Host** (single binary!) |
| **2. Shared Lib Drop-In (`build --shared`)** | Ship `libgfork_storage.so/.dll` + `gfork.h` (SQLite drop-in footprint: 1 `.so` + 1 `.h`) | **15–45 ns** (~2 ns PLT) | **90–95%** | **Yes** | Polyglot `dlopen` / `@cImport` / FFI without `goose` in the build graph |
| **3A. Inverse Embed (Inside `goose` Exe)** | Goose owns `main` + `io_ring` + `Gfork*` storage; calls Zig (`zig build-lib`) or Roc (`roc build --lib`) handlers via `extern "lib"` / sidecar package | **10–30 ns** (storage stays 100% native Goose!) | **98–100%** | **Yes** (full Goose `thread_fn` multi-core!) | Hosting Zig/Roc pure business logic inside Gfork's full runtime, VSR & SSE stack |
| **3B. `goose` Sidecar / SHM-MVCC** | Single `goose` binary serves storage over **SHM read-only Warm MVCC (`AtomicSnap`) + UDS `#bits` `0x474B`** or TCP `#bits`/RESP3 | **40–120 ns** (SHM reads) / **3–8 µs** (UDS P1) / **10–30 µs** (TCP P1) | **80–90%** (SHM) / **40–65%** (UDS/TCP P16) | TCP `#bits`/RESP3 **Yes**; UDS+SHM in **37A** | Multi-process polyglot apps, zero-FFI isolation, live `gfork_dash` & VSR HA |

---

## 4. Concrete Integration Guidelines: Zig & Roc 0.1.0

### 4.1 Zig Framework Integration (e.g., `fourneau-zig`)
1. **Define schema, `#policy`, & coarse-grained C-ABI façade (`gfork_bridge.goose`, ~80–120 LOC)**:
   - Generic KV (`gfork_open`, `gfork_get_view`, `gfork_put`, `gfork_mget_batch`, `gfork_scan_range`, `gfork_tx_exec`) plus domain-shaped `GforkRecords` endpoints (e.g. `gfork_articles_list_json(viewer_id, limit, offset, &len) -> const u8*` returning ready-to-send bytes straight from Hot `soa` RAM).
2. **Wire into `build.zig` (3 lines — works today)**:
   - Build `gfork.c` + `gfork.h` via `goose --standalone --release --cpu=native --header gfork.h -o gfork.c gfork_bridge.goose` (or link `libgfork.a`/`.so`).
   - Add `exe.addCSourceFile(.{ .file = b.path("gfork.c"), .flags = &.{"-O3", "-march=native"} });` and `@cImport(@cInclude("gfork.h"))`.
   - Call `goose_init(0, null)` once on the owning thread and slice returned `(ptr, len)` zero-copy as `ptr[0..@intCast(len)]`.
3. **Multi-core Zig scaling**:
   - **Today (0 compiler edits)**: N-process `SO_REUSEPORT` (each process owns a `goose_init` shard/replica) OR 1 dedicated `goose_init` storage thread behind a lock-free SPSC ring.
   - **Stage 35C unlock**: `goose_thread_attach()` / `goose_thread_detach()` gives each Zig worker OS thread its own `gs_tls_state()` data stack + share-nothing opaque shard handle (0 locks, 0 cross-thread hops).

### 4.2 Roc 0.1.0 Framework Integration (Native Platform Host Match)
In Roc 0.1.0 ([research_roc_0_1.md](research_roc_0_1.md#L38)), **the app is 100% pure** and **the Platform Host (written in Zig) owns `main`, all I/O, and allocation**:
- Link `gfork.c` / `libgfork.a` directly into the Roc Zig Platform Host (`platform "gfork-web"` `host.zig`).
- Expose `GforkKV` / `GforkRecords` / `GforkColumns` as typed Roc Platform Effects (`Gfork.get!`, `Gfork.put!`, `Gfork.query!`, `Gfork.tx!`, `Gfork.watch_sse!`).
- **Payoff**: Pure Roc app code gets **10–40 ns embedded storage + CRC32C WAL + BLAKE3 Cold `O_DIRECT` + Z3 `#policy` + VSR HA** with zero SQL strings, zero ORM, zero FFI escapes, and single-binary deployment.

---

## 5. The Four 80/20 Bridge Rules (Preserving 85–98% of the Dragrace Win)

SQLite loses 40–69× to Gfork because of **SQL parse/VM + chatty N+1 crossings + double marshaling**. Every external bridge keeps 85–98% of the win by obeying 4 rules:

1. **Coarse-Grained "1 Call per Request" Surface**: Never bridge row-by-row SQL. Export batched ops (`gfork_mget_batch` preserving 8-in-flight MLP) or view-level calls returning packed `#bits` flat records or pre-formatted JSON/HTML bytes.
2. **Zero-Alloc Read Contract**: Consume Goose's returned `const u8[:]` `(ptr, len)` view directly into Zig/Roc socket buffers before the next mutation, or pass a caller-owned request-arena scratch buffer `(uint8_t *dst, int64_t cap)` into `export fn`.
3. **Share-Nothing Threading (Zero Global Mutexes)**: Bind 1 Goose storage owner per shard/thread (`goose_thread_attach()`), dedicate 1 storage thread + SPSC ring, or map read-only SHM Warm MVCC (`AtomicSnap`) for lock-free N-reader processes.
4. **Single Source of Truth + Auto-Generated Foreign Glue**: Keep `#record`, `#index`, `#policy` (Z3 non-interference), `#migrate`, and VOPR specs in `.goose`, and auto-generate `gfork.h`, `gfork.zig`, and `Gfork.roc` via Stage-1 reflection (zero manual type/layout drift).

---

## 6. Minimal Core Upgrades & Phased Placement (~240 LOC Total, 0 `stdlib/` Bloat)

| Target Stage | Deliverable | Est. Cost | Dogfood / Feedback Target |
| --- | --- | --- | --- |
| **Stage 35C** | `goose_thread_attach()` / `goose_thread_detach()` (`runtime_threads.h` + `codegen_emit.h`), `goose build --static-lib --header` (`src/build.h`), and opt-in `packages/gfork_bridge/` (opaque handle table + coarse-grained `GforkKV`/`GforkRecords` C-ABI `export fn`s) | ~80 LOC C++ + ~120 LOC Goose | **`fourneau-zig` + embedded `libgfork` (`GforkRecords`)** head-to-head vs `fourneau-zig + SQLite` in `bench/fourneau/` (proving 85–98% dragrace win survives Zig C-ABI!) |
| **Stage 36B** | Comptime foreign glue generator (`packages/gfork_bridge/glue.goose`) reading Stage-1 `export fn` & `#record` reflection tables to emit typed `gfork.zig` and `Gfork.roc` | ~120 LOC pure Goose (0 C++) | Zero-drift Zig & Roc bindings checked in CI alongside `goose query` |
| **Stage 37A** | **Roc 0.1.0 `platform "gfork-web"` Zig Host dogfood** + optional zero-FFI **UDS `#bits` `0x474B` + read-only SHM Warm MVCC (`AtomicSnap`)** sidecar mode (`packages/gfork_cluster/`) | ~180 LOC Zig/Roc/Goose | Real external Roc app + polyglot 40–120 ns SHM reads feeding usability/robustness findings back into Gfork core |
