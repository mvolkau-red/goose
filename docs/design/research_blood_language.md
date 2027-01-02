# Research Report: The Blood Programming Language — Architecture, Speed & Benchmarks

> [!WARNING]
> **Errata & Supersession (`2026-12-25`)**: This Dec 12 note **conflated two unrelated projects named Blood** — academic **`jkindrix/blood`** (Vale-style 128-bit generational fat pointers / CBGR, Koka algebraic effects `perform`/`resume`, Julia multiple dispatch, Unison content-addressed code) and **`anomalyco/blood`** (`v0.0.23`, Dec 25, 2026, 11k+ stars: compile-time origin-inferred ownership with no 128-bit generational pointers, static `needs`/`fails`/`provide` capabilities, runtime-trap `requires`/`ensures`, LLVM backend, 3.6M-LOC monorepo, `bgrep`/`bfd`/`bdu`/`bjq`/`bawk`, `anomalyco/blood-benchmarks`).
>
> **Superseded by [`docs/design/research_blood_lang_v023_and_benchmarks.md`](research_blood_lang_v023_and_benchmarks.md)** for the verified `anomalyco/blood v0.0.23` architecture audit and live trick-free dual-silicon (Intel i9-8950HK WSL2 + bare-metal AMD EPYC-Rome Zen 2 `perf stat`) head-to-head benchmarks against Gfork.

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
1. **Content-addressed definition hashing (BLAKE3 + DB) for incremental checking/testing:** Blood's strongest developer-experience innovation is caching typecheck and test verdicts *per definition hash*, not per file. Gfork's Phase 29B resident dev compiler already achieves `33–45 ms` single-function edits; **Phase 36A** (`$GOOSE_HOME/cas/<blake3>` semantic AST/proof/object store) directly captures this win without abandoning plain `.goose` files in git.
2. **In-process decompression & streaming zero-DOM pipelines beat incumbent Rust/C tools even in 100% safe code:** `bgrep` and `bjq` prove that avoiding subprocess spawns, C FFI transitions, and DOM materialization outweighs any minor safety-check tax by an order of magnitude — directly materialized in **Phase 32** (`tools/cli/{ggrep,gfd,gdu,gjq,gawk}.goose` + `stdlib/regex.goose` + `stdlib/zstd.goose`) so coding agents immediately benefit from faster search/file/JSON/text CLI tooling while dogfooding Gfork's AVX2/SWAR stdlib end-to-end.
3. **128-bit generational pointers vs. value semantics + `linear` / `slot_pool`:** Blood's Tier 3 generational pointers cost 2× pointer RAM and 1–2 cycles/deref (15–20 cycles for atomic 128-bit ops) on pointer-heavy graphs — whereas value semantics + explicit `slot_pool` with generational handles (as Gfork uses in `ConnSlot` and `web_rt`) keeps pointers 64-bit/32-bit-indexed and cache-line-dense (`49 B` per connection) without paying 128-bit fat-pointer overhead globally.

> [!NOTE]
> **Clarifying "Metal" in social/X benchmarks (`Zig + Metal`, `Blood + Metal`):** In viral bouncing-ball / N-body / particle benchmarks on X, **Metal** refers to **Apple Metal** (Apple's low-level GPU graphics & compute API on macOS / Apple Silicon, using unified-memory `.storageModeShared` `MTLBuffer`s for zero-copy CPU↔GPU sharing). When both physics and instanced rendering execute inside Metal compute/render shaders, such benchmarks primarily measure Apple Silicon GPU/Metal throughput rather than host-language CPU codegen; host-language differences only surface if spatial-hash physics runs on the CPU or draw/FFI marshaling dominates.

---

## 7. Deep Dive: Native Worktrees, Parallel Agents, Merge/VCS Research & Unison

Running 4–10 autonomous coding agents concurrently on one repository exposes **four distinct layers** of concurrency and integration. Most tooling today only solves Layer 1.

### 7.1 The 4-Layer Architecture of Parallel Agent Concurrency

```mermaid
flowchart LR
    L1["Layer 1: Workspace Isolation\n(Git worktrees, CoW reflinks,\nOverlayFS, jj workspaces)"] --> L2["Layer 2: Shared Content-Addressed Cache\n(BLAKE3-256 AST / obj / proof CAS\nzero redundant rebuilds across N agents)"]
    L2 --> L3["Layer 3: Structural / AST Merge\n(Unison namespaces, Mergiraf,\nLastMerge, Spork, Pijul pushouts)"]
    L3 --> L4["Layer 4: Semantic Verification Gate\n(Incremental typecheck, effects<F>(),\nZ3 --verdict, tests -> machine-repairable errors)"]
```

| Layer | Core Problem | How It Is Solved in Principle |
| :--- | :--- | :--- |
| **1. Workspace Isolation** | Concurrent agents editing the same files or `build/` directory corrupt each other's state | Git worktrees (`git worktree add`), copy-on-write FS snapshots (APFS/Btrfs/ZFS reflinks, OverlayFS), `jj workspace`, or DB-backed virtual namespaces |
| **2. Build & Check Sharing** | $N$ isolated worktrees × cold rebuild wastes $N\times$ CPU, RAM, and disk | Shared **content-addressed store (CAS)** keyed by semantic BLAKE3-256 hashes of definitions/objects/proofs (Blood, Bazel, Gfork Stage 36A) |
| **3. Structural Merging** | Line-based `diff3` triggers false-positive conflicts on adjacent functions, imports, formatting, or moved blocks | **Syntax-aware / AST / definition-level merging** (Unison, Mergiraf, LastMerge, Spork, JDime) |
| **4. Semantic Conflict Detection** | A syntactically clean merge can still break types, invariants, or contracts (e.g., Agent A tightens a precondition while Agent B adds a caller) | **Compiler-in-the-loop semantic gate** (fast incremental typecheck + effect/contract proofs + tests) combined with non-blocking **first-class conflicts** (`jj`) |

---

### 7.2 How "Native Worktrees" Work in Principle (and Why Content-Addressed Languages Make Them Cheap)

In standard Git, `git worktree add` isolates files on disk while sharing `.git/objects`, **but** two structural taxes remain:
1. Each worktree maintains an isolated build directory unless the compiler/build tool shares a content-addressed cache externally.
2. When agents finish, Git merges **flat lines of text** — two agents adding unrelated functions at the bottom of the same file collide immediately.

When a language/toolchain is **content-addressed at the definition level** (Unison's AST database or Blood's BLAKE3 definition store), "native worktrees" become nearly zero-cost:
- **$O(1)$ fork:** A branch/worktree is a lightweight pointer map `symbol_name -> blake3_hash` (plus any local uncommitted overlay), sharing 100% of immutable definitions, typecheck verdicts, and compiled artifacts across every concurrent agent.
- **Definition-granularity merge:** If Agent A modifies `fn foo` and Agent B modifies `fn bar` inside the same module/file, their definition hashes are disjoint — **zero merge conflict**, regardless of line proximity, import ordering, or formatting.
- **Transitive-delta re-verification:** After merging two agent branches, only definitions whose transitive dependency hash actually changed are re-typechecked, re-proved, or re-tested.

*(Ground-truth distinction: in plain-file toolchains like Blood today, parallel agent swarms still pair OS/Git worktrees for filesystem isolation with the shared BLAKE3 compiler cache; true file-less virtual worktrees live end-to-end in Unison's codebase database.)*

---

### 7.3 How Unison Solves This — and the Crucial Merge Lesson Unison Learned

**What Unison genuinely eliminates:**
- Unison stores code in an **immutable SQLite graph of alpha-normalized ASTs** identified by cryptographic hash (e.g., `#7i0ceb20mm`), not as text files.
- **Namespaces** are simply trees of human-readable labels pointing to immutable hashes.
- Two agents adding distinct definitions **never conflict**. Even if Agent A and Agent B edit the *same* function `foo` differently, Unison never corrupts source with `<<<<<<` markers: **both immutable hashes coexist safely** in the store, existing callers continue compiling against the exact hash they referenced, and the only conflict is a **name collision** (`foo` pointing to two candidate hashes).

**The practical catch Unison discovered (key architectural lesson):**
- Unison originally relied on **Patch-based merging** (recording explicit `old_hash -> new_hash` edit maps and propagating them across dependents). On long-lived divergent branches, patch histories grew complex and unintuitive.
- Unison subsequently pivoted toward **3-way structural namespace merging** comparing `(LCA, Local, Remote)` name-to-hash maps:
  - Only `Local` updated `foo` → take `Local`'s hash.
  - `Local` updated `foo`, `Remote` updated `bar` → clean automatic union.
  - Both updated `foo` → render a 3-way conflict (`LCA`, `Local`, `Remote`) into a scratch file (or `$UCM_MERGETOOL` / `diff3`) for resolution, then propagate typechecking fallout across dependents via UCM's `todo` list.
- **Fundamental boundary:** Content-addressing completely eliminates **accidental** conflicts (formatting, whitespace, import order, renames, adjacent declarations, diamond-dependency version hell), but it **cannot** magically eliminate (a) concurrent edits inside the *same* function body or (b) **semantic conflicts** where Agent A changes `foo`'s contract while Agent B adds a new call to `foo`.

---

### 7.4 Landscape of VCS, Structured Merge & CRDT Research

| System / Paper | Paradigm | Core Mechanism | Strengths & Tradeoffs for Parallel Agents |
| :--- | :--- | :--- | :--- |
| **Jujutsu (`jj`)** | Git-compatible DAG VCS with **first-class conflicts** | Working copy is always a commit; conflicts are algebraic multi-sided tree objects (`adds - removes`) stored *inside* commits | **Best-in-class VCS substrate for agent swarms:** merging $N$ agent branches never halts/blocks mid-merge; conflicted commits can be rebased, tested, or handed to a dedicated resolver agent; lightweight `jj workspace add` |
| **Pijul** & **Darcs** *(Mimram & Di Giusto, MFPS 2013: "A Categorical Theory of Patches")* | **Categorical Patch Theory** | Repo states are objects, patches are morphisms, merges are **categorical pushouts** in a free cocompletion | Independent patches commute mathematically (eliminating rebase order dependence / "phantom conflicts"); mathematically principled, but patch-graph scaling and Git ecosystem interop remain friction points |
| **FSTMERGE** *(Apel et al., ESEC/FSE 2011)* | **Semi-structured 3-way merge** | Parses top-level containers/declarations into a tree; falls back to text `diff3` inside method bodies | Eliminates declaration/import adjacency conflicts cheaply; language grammar plugins required |
| **JDime** *(Apel, Leßenich, Lengauer, ASE 2012: "Structured Merge with Auto-Tuning")* | **Auto-tuned structured AST merge** | Dynamically escalates from line-based → semi-structured → full AST matching only on conflicting regions | Strong precision/speed balance, but historically tied to Java-specific AST infrastructure |
| **Spork** *(Larsén et al., IEEE TSE 2022/2023)* | **Format-preserving 3-way AST merge** | Uses Lindholm's **3DM** tree-merge algorithm (2004) over Java ASTs while preserving comments and formatting | Proved structured AST merge can keep clean human-readable formatting without re-pretty-printing whole files |
| **Mergiraf** *(Rust, production Git & `jj` merge driver)* | **Tree-sitter 3DM structured merge** | Generalizes Spork/3DM across dozens of languages using Tree-sitter CSTs + drop-in `.gitattributes` driver | Immediately usable in Git and `jj` today; resolves most import, declaration, struct-field, and argument-list false conflicts automatically |
| **LastMerge** *(Duarte, Borba, Cavalcanti, 2025)* | **Declarative language-agnostic Tree-sitter merge** | Generic Tree-sitter structured merge parameterized by a thin config marking ordered vs. unordered AST children | Matches JDime's accuracy across languages without per-language hand-engineering; strongest recent academic blueprint for universal AST merging |
| **Tree CRDTs** *(Kleppmann et al., IEEE TPDS 2022: "A Highly-Available Move Operation for Replicated Trees"; Automerge / Loro)* | **Replicated Tree CRDT** | Solves concurrent directory/AST node moves with deterministic cycle prevention | Ideal for real-time multiplayer editing & concurrent tree refactors, but blind to programming-language types and invariants |
| **PDG Semantic Merge** *(Horwitz, Prins, Reps, TOPLAS 1989: "Integrating Noninterfering Versions of Programs")* | **Program Dependence Graph (PDG) slice integration** | Proves behavior preservation when data/control dependence slices of two edits do not interfere | Gold-standard theoretical definition of semantic merge, but intractable at scale for full systems languages with aliasing/concurrency |

---

### 7.5 Practical Reference Stack for Parallel Agent Swarms (and Gfork Alignment)

The highest-leverage architecture available today — capturing Unison/Blood's parallel-agent benefits **without** locking source code out of Git — combines all four layers cleanly:

1. **Workspace Isolation:** `jj workspace` (with first-class non-blocking conflicts) or Git worktrees / CoW reflinks.
2. **Shared Semantic CAS:** One host-wide content-addressed cache shared by every agent worktree — already shipped in **Gfork Stage 36A** (`$GOOSE_HOME/cas/<aa>/<blake3>` with alpha-renamed AST hashing, Z3 SMT canonical CAS, and `<1 ms` LSP verdict badges).
3. **Syntax-Aware Merge Driver:** Tree-sitter 3-way AST merge (**Mergiraf** / **LastMerge**), directly compatible with Gfork's existing maintained `tree-sitter/grammar.js` without changing `.goose` file workflows.
4. **Compiler-in-the-Loop Semantic Gate:** Fast incremental typecheck + transitive **`effects<F>()`** + **Z3 `--verdict`** + **`goose fix --apply-proven`** (Gfork Stage 36B Track 1), turning any residual semantic conflict after AST merge into a structured JSON diagnostic that a resolver agent can repair deterministically.
