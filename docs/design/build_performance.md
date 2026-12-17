# Build Performance Engineering (80/20 Plan & Measured Results)

Status: shipped on `fork` (2026-12-07). Covers both **compiler self-build speed** (developer and
agent iteration on `src/*.cpp`) and **Goose user-program build speed** (from tiny scripts to
100k-LOC multi-file codebases), plus where we intentionally stop before the 80%-complexity /
20%-gain cliff.

---

## 1. Compiler Self-Build: Modular TU Split + PCH + Out-of-Line Runtime Table

Previously, `src/main.cpp` `#include`d the entire compiler (~30k LOC across 30+ headers plus a
296 KB embedded runtime string header `src/runtime_inline.h`) into **one C++ translation unit**.
Any 1-line edit anywhere in the compiler triggered a **~145 s** Release `-O3` rebuild.

### Changes shipped (Phase B1)

1. **Out-of-line runtime table (`src/runtime_inline.cpp`)**: moved the 296 KB embedded runtime
   string table out of headers so runtime edits recompile one tiny TU and relink (~1.5 s).
2. **15 subsystem translation units (`src/tu_*.cpp`) + `GOOSE_IMPL` macro**: split the monolithic
   include graph into `tu_ast`, `tu_parser`, `tu_tc_types`, `tu_tc_exprs`, `tu_tc_flow`,
   `tu_tc_calls`, `tu_tc_builtins`, `tu_optimize`, `tu_bce`, `tu_z3`, `tu_cg_values`,
   `tu_cg_stmts`, `tu_cg_nodes`, `tu_cg_emit`, and `tu_lsp`, with thin shared declarations in
   `src/passes.h` and `src/ast_ops.h`. Single-TU unity builds remain available via
   `-DGOOSE_UNITY_BUILD=ON` for release packaging / LTO.
3. **CMake precompiled header (`src/includes.h`)**: standard library headers are parsed once across
   all TUs.

### Measured Release `-O3` timings (GCC 15.2.0, Ninja `-j8`, Linux ext4)

| Scenario | Before (1 TU) | After (15+ TUs + PCH) | Speedup |
|---|---:|---:|---:|
| Clean build | 148.0 s | **67.9 s** | **2.18x** |
| Incremental edit to `runtime_inline.cpp` | 145.0 s | **1.55 s** | **93.5x** |
| Incremental edit to `z3prove.h` | 145.0 s | **5.88 s** | **24.7x** |
| Incremental edit to `bce.h` | 145.0 s | **11.2 s** | **12.9x** |
| Incremental edit to `typecheck_flow.h` | 145.0 s | **13.7 s** | **10.6x** |
| Incremental edit to `main.cpp` | 145.0 s | **19.7 s** | **7.4x** |

### Synergy beyond wall-clock speed

Splitting the compiler into explicit subsystem TUs (`tu_tc_*`, `tu_cg_*`, `tu_z3`, `tu_bce`,
`tu_lsp`) also enforces clean header boundaries (`src/passes.h`, `src/ast_ops.h`):
- Each pass can be read, edited, and reasoned about in isolation without pulling unrelated passes
  into compiler memory or LLM context windows.
- Compile errors in one subsystem fail fast in 3–10 s instead of stalling behind a 2.5-minute
  single-TU compile.

---

## 2. User Builds: TinyCC TLS, Odin-Style Shards, `--fast`, Linker & Caches

### Changes shipped (Phases B2 & B3)

1. **TinyCC JIT TLS lift (`gs_tls_state()` in `src/runtime/runtime.h` & `runtime_impl.h`)**:
   TinyCC lacked `_Thread_local` support for generated thread-state globals (`gs_stks`, `gs_nstks`,
   `gs_gl`, `gs_rf`, `gs_entry_state`), forcing every program using `thread_fn` or `par for` to
   fall back to slow GCC builds instead of `goose run`. Routing those fields through a single
   `GS_API gs_prog_tls *gs_tls_state(void)` accessor inside the host runtime lifted the restriction:
   **47/47** previously skipped threaded JIT tests and both threaded samples
   (`23_mandelbrot_threads`, `32_pool_worker_snapshots`) now run directly in `goose run` with zero
   skips.
2. **Odin-style sharded multi-TU C codegen + parallel compilation + content-addressed `.o` cache
   (`src/codegen.h`, `src/build.h`)**:
   - Multi-file programs (`>= 4` source files or `>= 200` specializations, or any `--fast` build)
     emit one shared header (`gs_shard_common.h`, rewritten only when its hash changes), one
     `main_shard.c` (globals/init/exports/main), and one `.c` shard per Goose source file.
   - Each shard is keyed by a 128-bit hash of `(common_hash, shard_body, toolchain_id, mode)` under
     `GOOSE_HOME/build/obj/<cfg>/<h[0..1]>/<hash>.o`.
   - Missing shards compile in parallel across all CPU cores with collision-free atomic renames;
     editing one file recompiles only that one shard.
   - Escape hatch: `--no-shards` emits and compiles a single C TU. Small single-file scripts stay
     single-TU automatically to avoid extra process-spawn overhead.
3. **`goose build --fast` (in-process TinyCC `TCC_OUTPUT_OBJ` backend, `src/jit.h`, `src/build.h`)**:
   - Compiles missing shards directly to native `.o` files in-process via vendored `libtcc`
     (inlining `gs_shard_common.h` + `jit_c.h` with zero disk header reads and zero compiler
     subprocesses), defaults to `-O0` unless `-O*` is specified, and links with the system linker.
   - Produces a standalone native executable with identical runtime semantics in a fraction of a
     second per changed shard (~16 ms per changed shard on the 100k-LOC benchmark).
4. **Fast linker auto-detection + toolchain probe cache (`src/toolchain.h`, `src/build.h`)**:
   - Auto-selects `mold` -> `wild` -> `ld.lld` via `-fuse-ld=...` on Linux/FreeBSD when installed on
     `PATH` (override with `GOOSE_LD=<name>` or disable with `GOOSE_LD=none`).
   - Caches `cc --version` banner probes keyed by `(cc_path, size, mtime)` under `GOOSE_HOME/build/`
     to eliminate redundant subprocess startups.
5. **Z3 verification-condition disk cache (`src/z3prove.h`)**:
   - Memoizes `ContractProver::Query` results both in-memory and under `GOOSE_HOME/build/z3cache/`
     keyed by `(Z3_get_full_version(), rlimit, want_model, canonical SMT-LIB2 solver text)`
     (disable via `GOOSE_NO_Z3_CACHE=1`).
6. **`#!` shebang support (`src/lexer.h`)**:
   - Skips a leading `#!...` line on line 1 while preserving exact line numbers on lines 2+,
     enabling directly executable `#!/usr/bin/env -S goose run` scripts.

### Measured User-Build Benchmarks (GCC 15.2.0, `ld.bfd`, Linux ext4)

#### `test/goose_in_goose/main.goose` (14 files, self-hosted Goose subset)

| Mode | Before (`--no-shards`) | After | Speedup |
|---|---:|---:|---:|
| `goose build` (`-O2` cold) | 4,605.8 ms | **2,287.1 ms** | **2.01x** |
| `goose build` (`-O2` warm) | 4,605.8 ms | **663.2 ms** | **6.94x** |
| `goose build --debug` (cold) | 2,346.4 ms | **1,395.9 ms** | **1.68x** |
| `goose build --debug` (warm) | 2,346.4 ms | **669.4 ms** | **3.51x** |
| `goose build --fast` (cold!) | 4,605.8 ms | **692.1 ms** | **6.65x** |

#### Synthetic 100k-LOC live codebase (101 files, 96,204 LOC, 6,000 live reachable functions)

| Mode | Before (`--no-shards`) | After | Speedup |
|---|---:|---:|---:|
| `goose --check -O0 --no-bce` (frontend floor) | — | 500.3 ms | — |
| `goose build` (`-O2` cold) | 30,216.8 ms | **11,859.6 ms** | **2.55x** |
| `goose build` (`-O2` warm, 1-file edit) | 30,216.8 ms | **2,364.5 ms** | **12.8x** |
| `goose build --debug` (warm, 1-file edit) | 8,512.8 ms | **2,848.5 ms** | **3.0x** |
| `goose build --fast` (cold, 102 shards!) | 30,216.8 ms | **1,918.6 ms** | **15.7x** |
| `goose build --fast` (warm, 0-edit) | 30,216.8 ms | **1,436.9 ms** | **21.0x** |
| `goose build --fast` (warm, 1-file edit) | 30,216.8 ms | **1,452.8 ms** | **20.8x** |

Notice the incremental cost of editing 1 file in a 96k-LOC codebase under `--fast`:
**+15.9 ms** (1,436.9 ms -> 1,452.8 ms) to recompile the modified shard via in-process `libtcc`!

#### Z3 Contract Verification Cache (13 contract test files, `--check`)

| Run | Wall time | Speedup |
|---|---:|---:|
| Cold (empty `z3cache`) | 990.2 ms | 1.00x |
| Warm (cached VCs) | **668.3 ms** | **1.48x** (includes 13 process startups; solver time drops to ~0 ms on hit) |

---

## 3. Where the 80/20 Cliff Is (Why We Stop Here)

Stage breakdown of the **1,452.8 ms** warm 1-file-edit build on 96,204 LOC (6,000 live functions):

| Stage | Time | Share |
|---|---:|---:|
| Lex + Parse + Typecheck (whole program, single-threaded) | 500.3 ms | 34% |
| BCE pass (`-O0`) | 200.5 ms | 14% |
| C CodeGen + Shard split + hashing | 259.0 ms | 18% |
| Recompile 1 changed shard (`libtcc` in-process) | 15.9 ms | 1% |
| Link 102 `.o` files (`ld.bfd`; ~40–60 ms with `mold`/`lld`) | 265.6 ms | 18% |
| Driver / toolchain / I/O overhead | ~211 ms | 15% |

**Why reaching sub-100 ms on 100k LOC crosses the 80%-complexity / 20%-gain cliff:**

1. **The C backend is no longer the bottleneck.** Under `--fast`, recompiling a changed shard takes
   **16 ms**. Writing a custom x86-64/ARM64/QBE backend (tens of thousands of lines + ABI/debug
   maintenance) would save <15 ms on incremental builds while duplicating TinyCC and losing GCC/Clang
   `-O2` code quality.
2. **True sub-100 ms on 100k LOC requires an incremental query-based frontend (Salsa/Rust-analyzer
   architecture) + daemon.** Even parsing + typechecking 100k LOC from scratch takes **500 ms**
   single-threaded. Turning Goose's whole-program monomorphizing typechecker + BCE + codegen into an
   incremental, dependency-tracked, persistent daemon is a multi-month compiler rewrite with high
   invalidation-bug risk (wrong incremental caches break soundness).
3. **One cheap optional win remains on user machines:** installing `mold` or `lld` cuts the 265 ms
   `ld.bfd` link step to ~40–60 ms with zero additional compiler code (already auto-detected by
   `DetectFastLinker`).

---

## 4. Dogfooding & Cross-Area Synergies

- **TLA+ model checking (`tlc.goose` / `tla2goose`)**:
  - Lifting TinyCC's TLS restriction means multi-threaded Goose checkers and `par for` workloads now
    run directly under `goose run` (no GCC wait for small/medium specs).
  - Generated per-model compiled checkers benefit directly from `--fast` and sharded builds when
    iterating on specs, cutting turnaround from 3–18 s to ~1 s.
- **LSP & contracts workflow**:
  - Z3 VC disk caching makes repeated `--check` / contract verification runs near-instant on
    unchanged functions, unblocking tighter CI and editor verification loops.
- **Scripting & automation**:
  - `#!` shebang support lets build scripts, test harnesses, and future `build.goose` workflows run
    directly as executable scripts via `goose run`.
