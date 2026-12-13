# Research Report: The Blood Programming Language — Architecture, Speed & Benchmarks

**Date**: 2026-12-12  
**Subject**: Blood (`blood-lang.org` · `github.com/anomalyco/blood` · `github.com/jkindrix/blood`)  
**License**: MIT  
**Related Roadmap**: [Follow-Up Roadmap (Phases 31–36 — Phases 32 & 36)](followup_plan_phases31_plus.md)

> [!IMPORTANT]
> Blood is a pre-release, research-driven safe systems language. All published application benchmarks below come from **first-party author benchmarks** on `blood-lang.org` (primarily Apple M5 Max, 18 cores, warm medians). Independent third-party suites (e.g., Computer Language Benchmarks Game, TechEmpower) do not yet include Blood.

---

## 1. Executive Summary

**Blood** is a compiled, GC-free, memory-safe systems programming language targeting high-reliability domains (avionics, medical devices, financial infrastructure, autonomous systems) and high-performance native CLI/Wasm tooling. Rather than inventing a single isolated mechanism, Blood synthesizes five modern PL pillars into one zero-`unsafe` systems compiler:

| Pillar | Inspiration | Core Mechanism in Blood |
| --- | --- | --- |
| **Memory Safety (No GC, No Borrow Checker)** | Vale + Hylo | **Mutable Value Semantics (MVS)** + **Inter-Procedural Escape Analysis** + **Generational References** (128-bit fat pointers with 32-bit generation tags for escaping heap allocations) |
| **Algebraic Effects & Capabilities** | Koka | Typed, composable effects (`needs` / `fails`, `perform` / `resume`, deep & shallow handlers) — explicit control over FS/Net/Clock/Arenas |
| **Refinement Types** | Liquid Haskell / F* | Compile-time predicate proofs for bounds & invariants without runtime checks where proven |
| **Multiple Dispatch** | Julia | Type-stable open extensibility across argument tuples |
| **Content-Addressed Code & Builds** | Unison | BLAKE3-256 definition hashing + SQLite-backed content-addressable store for millisecond incremental rechecks & reproducible builds |

**Bottom line on speed:** Blood targets C/Rust bare-metal performance by stripping generational checks on stack/non-escaping data via escape analysis, compiling to native machine code (and Wasm) via **LLVM 18+**, and demonstrating strong first-party results across five pure-Blood, zero-`unsafe`, zero-C-dependency CLI tools (`bgrep`, `bfd`, `bdu`, `bjq`, `bawk`) that beat `ripgrep`, `fd`, `dua`/`dust`, `jaq`/`jq`, and `mawk`/`gawk` by **1.12× to 29.97×** while producing smaller binaries and lower RSS.

---

## 2. Runtime Performance Architecture (Where Blood's Speed Comes From)

Blood's runtime performance story rests on **paying for safety only where static analysis cannot prove it** (its *Synthetic Safety Model* in `docs/spec/MEMORY_MODEL.md`):

### 2.1 Three-Tier Allocation & Reference Model

```mermaid
flowchart LR
    A["Allocation / Ref"] --> B{"Inter-procedural Escape Analysis\n(bloodc/src/mir/escape.rs)"}
    B -- "Non-escaping\n(local / thread-confined)" --> T0["Tier 0: Stack\n64-bit thin ptr\n0 runtime gen checks"]
    B -- "Scoped lifetime" --> T1["Tier 1–2: Region / Arena\nBulk scoped dealloc\nNo GC pauses"]
    B -- "Escaping / Persistent" --> T3["Tier 3: Generational Heap (CBGR)\n128-bit fat ptr (32-bit gen)\n~1–2 cycles/deref"]
```

- **Tier 0 (Stack / Thin Pointers — 0 overhead):** Inter-procedural escape analysis (`bloodc/src/mir/escape.rs`) promotes non-escaping values to stack allocations using standard 64-bit thin pointers and elides generation checks completely.
- **Tier 1–2 (Region / Arena Allocation):** Scoped region allocations avoid global allocator contention and eliminate tracing GC pauses.
- **Tier 3 (Generational References / CBGR — bounded runtime cost):** Escaping heap references use a **128-bit Blood Pointer** carrying a 32-bit generation field plus metadata:
  - Checked dereference overhead: **~1–2 CPU cycles** per validated access (branch-predicted integer compare against slot generation).
  - Atomic 128-bit updates (e.g., `CMPXCHG16B` on x86-64): **~15–20 CPU cycles**, deterministic and bounded (no stop-the-world pauses).
  - *Known limitation / WIP*: Aggregate escape analysis and fine-grained snapshot liveness (e.g., `&str` stale detection via `mir/snapshot.rs`) are still active compiler tuning areas.

### 2.2 Zero-`unsafe`, Zero-GC & LLVM 18 Backend
- **No garbage collector:** Deterministic deallocation via value semantics, regions, and generational slots.
- **Zero `unsafe` escape hatch:** Neither the standard library nor the flagship CLI tools use `unsafe` blocks or C library bindings (e.g., `bgrep` uses pure-Blood regex and pure-Blood `.zst` decompression instead of PCRE2/libzstd C FFI).
- **LLVM 18+ backend:** Emits LLVM IR for native targets (x86-64, arm64) and WebAssembly, inheriting LLVM's vectorization, inlining, and target-specific codegen.
- **Compile-time refinement & effect discharge:** Bounds proven by refinement types eliminate runtime bounds checks; explicit typed effects allow services (FS, clocks, allocators) to be statically resolved or mocked at compile time.

---

## 3. Compiler Speed & Incremental Architecture

| Dimension | Blood Design | Significance |
| --- | --- | --- |
| **Bootstrap & Self-Hosting** | Rust-seeded bootstrap compiler (`bloodc`) → **3-generation byte-identical self-hosted binary** targeting LLVM 18 | Zero Rust runtime dependency in self-hosted compiler; deterministic reproducible builds (aimed at DO-178C traceability) |
| **Code Store** | **BLAKE3-256 content-addressed definitions** persisted in an **SQLite-backed store** | Function identity is structural hash, not file path/timestamp |
| **Incremental Recheck** | Per-definition cached typecheck, ownership check, and unit test results | **Millisecond-scale** incremental rechecks and test reruns on edits (avoiding Rust/C++ crate/TU cascade rebuilds) |
| **Cold Full Codegen** | LLVM 18 IR emission | Fast incremental *checking*, though cold full-program native optimization still pays standard LLVM backend cost (no published cold LOC/s numbers yet) |

---

## 4. Published Benchmarks (First-Party CLI Suite)

Blood's primary public performance evidence is its dogfooded CLI replacement suite — all written in **100% safe Blood**, **zero `unsafe`**, **zero C dependencies**, benchmarked by the Blood authors primarily on an **Apple M5 Max (18 cores, warm medians)** (with Linux binary size comparisons noted where reported).

### 4.1 Summary Matrix Across All 5 Flagship Tools

| Blood Tool | Incumbent Competitor(s) | Reported Speedup Factor | Memory (RSS) Factor | Binary Size (Stripped) |
| --- | --- | ---: | ---: | ---: |
| **`bgrep`** (grep/search) | `ripgrep 16.0.0` (Rust) | **1.15× – 1.99×** standard · **3.26×** `.zst` archives | Less RAM on unsorted repo search | **2.45–2.73 MB** vs 4.57 MB (**1.67–1.87× smaller**) |
| **`bfd`** (file finder) | `fd` (Rust) | **1.55× – 2.40×** *(headline: 1.88×–2.40×)* | **3.58× less RAM** (< 1/3 of `fd`) | **1.42 MiB** (macOS arm64) · **1.66 MiB** vs 3.99 MiB on Linux (**2.40× smaller**) |
| **`bdu`** (disk usage) | `du` / `dua` / `dust` (C / Rust) | **7.16×** vs `du` · **1.12×** vs `dua` | **12.6× less RAM** than `dust` | Standalone native binary |
| **`bjq`** (streaming JSON) | `jq 1.8.2` (C) · `jaq` (Rust) | **7.28×** vs `jaq` · **13.3× – 29.97×** vs `jq` (NDJSON) | Streaming (minimal heap) | Standalone native binary |
| **`bawk`** (POSIX awk) | `mawk` / `gawk` / `goawk` | **3.04×** vs fastest rival *(5.9× suite avg)* | Low footprint | Standalone native binary (built-in regex) |

### 4.2 Detailed Workload Breakdown — `bgrep` vs `ripgrep 16.0.0` (Linux Kernel Source Tree, M5 Max)

| Workload | `bgrep` (Blood) | `ripgrep 16.0.0` (Rust) | Win Factor |
| --- | ---: | ---: | ---: |
| Literal search (`'fn '`) | **21.50 ms** | 24.81 ms | **1.15× faster** |
| Files with matches (`-l fn`) | **19.63 ms** | 35.19 ms | **1.79× faster** |
| Match count (`-c fn`) | **20.14 ms** | 36.21 ms | **1.80× faster** |
| File listing (`--files`) | **3.98 ms** | 7.91 ms | **1.99× faster** |
| Compressed search (`-z`, 40 `.zst` files) | **5.51 ms** | 17.97 ms | **3.26× faster** |
| Stripped binary size | **2.447 MB** | 4.569 MB | **1.87× smaller** |

### 4.3 Detailed Workload Breakdown — `bjq` vs `jq 1.8.2` (22.7 MB NDJSON / 150,000 API-Log Records, M5 Max)

| Workload | `bjq` (Blood) | `jq 1.8.2` (C) | Win Factor |
| --- | ---: | ---: | ---: |
| Field extract (`.user.name -r`) | **20.25 ms** | 269.99 ms | **13.33× faster** |
| Slurp/stream extract (`.user.name -S -r`) | **18.50 ms** | 250.66 ms | **13.55× faster** |
| Filter + project (`select · project -c`) | **19.05 ms** | 412.78 ms | **21.67× faster** |
| Compact reformat (`-c '.'`) | **21.40 ms** | 641.44 ms | **29.97× faster** |
| `from_entries` (5,000 entries) | **4.68 ms** | 8.34 ms | **1.78× faster** |
| Overall vs `jaq` (Rust) | — | — | **7.28× faster** *(up to **14.96×** on NDJSON)* |

---

## 5. Critical Analysis & Benchmark Caveats

> [!WARNING]
> **Interpreting Blood's benchmark wins rigorously:** Large speedups on CLI tools do **not** mean Blood's generated machine code is 2×–15× faster than Rust/C instruction-for-instruction (both compile through LLVM). Rather, they show that **Blood's safety model does not prevent world-class systems engineering**, combined with algorithmic/architectural advantages in those specific tools:

1. **Algorithmic & architectural wins dominate the gap:**
   - `bgrep -z` beats `ripgrep -z` by **3.26×** largely because `ripgrep` spawns external `zstd` subprocesses per archive, whereas `bgrep` decompresses `.zst` in-process in pure Blood.
   - `bjq` beats `jq` by **13–30×** (and `jaq` by **7.3×**) because `jq` materializes heavyweight reference-counted AST/JSON DOM trees per line, whereas `bjq` uses streaming/SIMD-friendly zero-DOM scanning.
   - `bfd` and `bgrep --files` beat `fd`/`rg` on 18-core Apple Silicon (M5 Max) via lower per-thread allocation/directory-walk overhead and tighter binary/memory footprints.
2. **Missing compute-bound & worst-case benchmarks:**
   - There are **no published independent microbenchmarks** isolating **Tier 3 generational-reference overhead** on pointer-chasing / graph-heavy / mutable-aliasing workloads (where escape analysis cannot demote references to Tier 0 stack pointers and 128-bit fat pointers double pointer footprint in L1/L2 cache).
   - There are **no published benchmarks** measuring **algebraic effect handler overhead** (`perform`/`resume` with deep/shallow multi-shot continuations vs direct calls) or **cold full-build compile throughput** (LOC/s through LLVM 18).
3. **Ecosystem & maturity caveats:**
   - Pre-release research compiler; aggregate escape analysis and certain snapshot-liveness checks are still marked WIP.
   - Single-organization/author-driven benchmarks on macOS arm64 (M5 Max); x86-64 Linux head-to-head numbers are sparser.

---

## 6. Architectural Comparison: Blood vs. Peer Systems Languages (Incl. Gfork)

| Dimension | **Blood** | **Gfork (Goose Fork)** | **Rust** | **Vale** | **Zig** |
| --- | --- | --- | --- | --- | --- |
| **Memory Safety** | MVS + escape analysis + 128-bit generational refs (Tier 0–3) | Value semantics + `linear` types + Z3/BCE proofs + `sealed` witnesses | Affine borrow checker + lifetimes + `unsafe` | Generational refs + regions | Manual (safety checks in Debug/ReleaseSafe) |
| **Pointer Size (Heap Ref)** | 128-bit (Tier 3) / 64-bit (Tier 0 stack) | 64-bit / value slices (`ptr+len`) | 64-bit (128-bit for slices/trait objs) | 128-bit generational | 64-bit |
| **`unsafe` Escape Hatch** | None (0 `unsafe`) | Explicit `extern fn` (with Z3 contracts) | Yes (`unsafe {}`) | Explicit `unsafe` FFI | Unchecked by default |
| **Side-Effect Tracking** | Algebraic effects (`perform`/`resume`, `needs`/`fails`) | `pure fn`, `coro fn`, linear ports (Phase 36B `effects<F>()`) | None (traits / `async`) | None | Explicit allocators / Io interfaces |
| **Compile-Time Verification** | Refinement types | Z3 SMT + Spacer CHC + k-induction + TLA+ model checker | Type/borrow checker | Region/gen checks | `comptime` asserts |
| **Backend** | LLVM 18+ (native & Wasm) | C transpiler (`--release`/`--lto`/`--pgo`) + vendored `libtcc` (`--fast`) + direct PTX/SPIR-V | LLVM / Cranelift | LLVM | Self-hosted + LLVM |
| **Incremental Dev Speed** | Content-addressed BLAKE3/SQLite store (ms rechecks) | Resident dev compiler (`33–45 ms` warm 1-fn edit on `tlc`/96k LOC) + Phase 36A `GforkKV` BLAKE3 AST/proof store | Incremental crate/CGU cache (seconds) | LLVM per-module | Incremental self-hosted backend |

### Key Takeaways Worth Watching (and Direct Synergies with Phases 32 & 36)
1. **Content-addressed definition hashing (BLAKE3 + DB) for incremental checking/testing:** Blood's strongest developer-experience innovation is caching typecheck and test verdicts *per definition hash*, not per file. Gfork's Phase 29B resident dev compiler already achieves `33–45 ms` single-function edits; **Phase 36A** (`GforkKV` BLAKE3-256 semantic AST/proof/object store) directly captures this win without abandoning plain `.goose` files in git.
2. **In-process decompression & streaming zero-DOM pipelines beat incumbent Rust/C tools even in 100% safe code:** `bgrep` and `bjq` prove that avoiding subprocess spawns, C FFI transitions, and DOM materialization outweighs any minor safety-check tax by an order of magnitude — directly materialized in **Phase 32** (`tools/cli/{ggrep,gfd,gdu,gjq,gawk}.goose` + `stdlib/regex.goose` + `stdlib/zstd.goose`) so coding agents immediately benefit from faster search/file/JSON/text CLI tooling while dogfooding Gfork's AVX2/SWAR stdlib end-to-end.
3. **128-bit generational pointers vs. value semantics + `linear` / `slot_pool`:** Blood's Tier 3 generational pointers cost 2× pointer RAM and 1–2 cycles/deref (15–20 cycles for atomic 128-bit ops) on pointer-heavy graphs — whereas value semantics + explicit `slot_pool` with generational handles (as Gfork uses in `ConnSlot` and `web_rt`) keeps pointers 64-bit/32-bit-indexed and cache-line-dense (`49 B` per connection) without paying 128-bit fat-pointer overhead globally.
