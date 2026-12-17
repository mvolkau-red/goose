# SoA Parser/AST, V-Style Fast-Build Steals, Direct Native Backend & the 1,000,000 LOC/sec Target

Status: architecture research & performance audit (2026-12-10; updated with V compiler audit & steals/non-steals). Grounded in
[build_performance.md](build_performance.md), [jit_backend.md](jit_backend.md),
[followup_plan_phases22_plus.md](followup_plan_phases22_plus.md), and direct inspection of
`src/ast.h`, `src/lexer.h`, `src/parser.h`, `src/build.h`, and `src/main.cpp`.

---

## 1. Executive Summary

1. **Current frontend bottleneck is layout + allocator churn, not recursive descent.** Goose's AST allocates every node/type/detail via individual `new`/`delete`, packs ~80 bytes of base fields + 12 virtual methods into `Node`, and stores cold typecheck/BCE/optimizer/codegen `std::vector`s directly inside syntax nodes (`Call` is **~360+ bytes** with 8 `std::vector`s; `Binary` is **~136 bytes**). Meanwhile, `Lexer` probes a `std::unordered_map` for every identifier and copies the entire `Lexer` struct (including `std::string sval`/`numbuf`) inside `PeekTok()`.
2. **Half of Goose's 1.92 s cold `--fast` time (~1.15 s) is self-inflicted — and fixable via V's best compiler tricks before any AST rewrite.** Comparing V's real `v self` timings (`~412 ms`, ~300k LOC/s with TCC) against Goose (`1,918.6 ms`, ~50k LOC/s) reveals that Goose's `--fast` currently re-parses the entire `sp.common_h` preamble **102 times** serially inside `libtcc` (~693 ms) and shells out to `ld.bfd` (265.6 ms), whereas V feeds **1 C file** to TCC and links directly via `TCC_OUTPUT_EXE` (**95 ms total**). Stealing V's single-TU `TCC_OUTPUT_EXE` cold path, parallel per-file C CodeGen, and CLI leak-on-exit drops 100k-LOC cold `--fast` from **~1,919 ms → ~600–750 ms (~130–160k LOC/s)** without changing the AST.
3. **Zig/Roc-style SoA + packed 32-bit `TypeId` gives 8–15× lower AST memory and 4–8× faster single-threaded parsing (15–40× parallel)** — and **Goose should stay in C++20** to get 100% of those gains without a multi-year rewrite or losing Z3 C++, vendored `libtcc`, and `cute_spirv`.
4. **1,000,000 LOC/sec cold debug builds (~100 ms per 100k LOC) are achievable in C++** on 8–16 cores by combining: parallel SoA lex+parse (8–12 ms) + parallel per-function body typechecking with interned 32-bit `TypeId` & SoA side tables (30–40 ms) + skipping BCE at `-O0` (0 ms) + parallel SoA MIR → **TPDE** (or a structured single-pass x86-64/ARM64 emitter, 25–35 ms) + `lld`/`mold` or an in-memory hot-reload loader (10–20 ms).
5. **Three-wave delivery split (respecting Phase 22 already in flight):**
   - **Wave 1 — Phase 22 (in flight, ~150 LOC):** `--fast` skips BCE (-200 ms), `Lexer` fast-path, `Ast` bump arena, LSP stdlib AST cache, `goose dev` Tier 1.
   - **Wave 2 — Phase 23 (`build` toolchain, ~250 LOC, zero AST redesign):** V's highest-ROI steals — single-TU `TCC_OUTPUT_EXE` cold `--fast` path + in-process TCC linking, parallel per-file shard C CodeGen, and CLI leak-on-exit teardown (accelerates Phase 23–26 builds and Phase 24 hot-swap dev loop).
   - **Wave 3 — Next Big Stage (Post-Phase-26 / Phase 27+):** flat-token SWAR lexer, 16-byte SoA AST + packed 32-bit interned `TypeId` + pass side tables, parallel two-phase body typecheck, and compact SoA MIR → TPDE / structured native backend (**≥ 1,000,000 LOC/sec** cold debug).

---

## 2. Current Lexer, Parser & AST Audit

### 2.1 Measured 100k-LOC Baseline (`docs/design/build_performance.md`)
Benchmark: 101 files, **96,204 LOC**, 6,000 live reachable functions, GCC 15.2.0, Linux ext4:

| Stage | Cold `--fast` (ms) | Warm 1-file `--fast` (ms) | Throughput / Notes |
| --- | ---: | ---: | --- |
| Lex + Parse + Typecheck (`--check -O0 --no-bce`, 1 thread) | 500.3 | 500.3 | ~192k LOC/s combined frontend |
| BCE pass (`-O0`) | 200.5 | 200.5 | Still runs under `--fast` (`src/main.cpp:1882`) |
| C CodeGen + Shard split + hash | 259.0 | 259.0 | Whole-program C text emission every edit |
| `libtcc` in-process (`TCC_OUTPUT_OBJ`) | ~693 | **15.9** | 102 shards cold (preamble re-parsed 102×!) vs. 1 shard warm |
| Link 102 `.o` files (`ld.bfd`) | 265.6 | 265.6 | ~40–60 ms if `lld`/`mold` is installed (`tc.ldflag`) |
| **Total** | **1,918.6 (~50k LOC/s)** | **1,445** | Warm rebuild dominated by frontend + BCE + C gen + `ld.bfd` |

### 2.2 Concrete Memory & CPU Hotspots Found in Source

1. **Per-node heap `new`/`delete` (zero arena allocation):**
   - `Ast::New<T>` (`src/ast.h:3341-3345`), `NewType` (`src/ast.h:3172-3176`), `NewDetail` (`src/ast.h:3256-3260`), `NewVarDef`, `NewFnSpec` all call global `new` and push pointers into 16 ownership vectors. `~Ast()` (`src/ast.h:3153-3170`) runs individual `delete` calls over every allocation.
2. **Heavy polymorphic nodes mixing all compiler passes:**
   - `struct Node` (`src/ast.h:906-963`) weighs **~80 bytes** before leaf fields: 8B vptr (12 virtual methods), two 12B `Line` spans (`line`, `end`), `TypeExpr *exprtype`, `bool nftemp`, `NodeKind nkind`, `const Node *origin`, `string_view expansiontrace` (16B), `int expansionbinding`.
   - Common leaf nodes carry cold pass-specific vectors/pointers on every instance:
     - `IntLit` (`src/ast.h:1008-1015`): **~120 B**
     - `Binary` (`src/ast.h:1105-1128`): **~136 B** — embeds `std::vector<VarDef *> rightkills` (24B) on every `+`, `-`, `*`, `<`, even though only `&&`/`||` ever populate it.
     - `Ident` (`src/ast.h:1038-1057`): **~160 B**
     - `StructLit` (`src/ast.h:1067-1092`): **~180+ B** — 3 `std::vector`s (`inits`, `fieldindices`, `sourcefieldindices`).
     - `Call` (`src/ast.h:1161-1256`): **~360+ B** — **8 `std::vector`s** (`tyargs`, `args`, `dispatch`, `fvparams`, `rettypes`, `fvremap`, `fmtspecs`, `fmtcontexts` = 192B inline) plus separate heap buffers for `args`/`tyargs`.
   - Generic specialization deep-clones function bodies (`Node::Clone`), duplicating these pointer graphs per instantiation.
   - Generic tree walks (`Node::Children`, `src/ast.h:936`) take `const std::function<void(Node *)> &`, combining virtual dispatch with type-erased callbacks.
3. **Un-interned heap-allocated `TypeExpr` + `TypeDetail` wrappers (`src/ast.h:3218-3295`):**
   - Every `ConstOf`, `PlainOf`, `LinearOf`, `RefTo`, and `SliceOf` heap-allocates a fresh `TypeExpr` (and often a fresh virtual `TypeDetail`), forcing recursive structural `TypeEq` comparisons instead of integer equality.
4. **Lexer & lookahead friction (`src/lexer.h`):**
   - **Hash-table lookup on every identifier:** `Lexer::Next()` (`src/lexer.h:502-508`) probes `static const unordered_map<string_view, TType> keywords` for every variable, field, type, and function name.
   - **Full-struct copy + exception frame on lookahead:** `PeekTok()` (`src/lexer.h:158-166`) executes `auto copy = *this;` (copying `std::string sval` and `std::string numbuf`) and calls `copy.Next()` inside `try/catch (CompileError &)`.
   - **String-copy + libc number parsing:** `ScanDigits` appends digits byte-by-byte into `std::string numbuf` and invokes `strtoull`/`strtod` (`src/lexer.h:416-497`).
   - **Interleaved pull-lexing:** prevents O(1) arbitrary lookahead, forces re-scanning on tentative parses, and prevents parallel per-file lexing.
5. **Serial 102× preamble re-parsing in `--fast` (`src/build.h:425-445`):**
   - Under `--fast`, `BuildShardedExecutable` loops serially over every missing shard (`libtcc` is non-reentrant), concatenating `sp.common_h` + `j.body` and compiling each shard to an `.o` via `TCC_OUTPUT_OBJ`, then spawns `gcc` + `ld.bfd` to link all 102 `.o` files.

---

## 3. V Language ("1.2M LOC/s") Audit: What to Steal vs. What Not to Steal

### 3.1 Marketing Claim vs. Real Measured Numbers
V's headline ("1.2M LOC/s per core") reflects synthetic/trivial single-core throughput. On real code — compiling V's own ~120k LOC compiler (`v self` with `-show-timings` + TCC) — V measures **~412 ms (~250k–350k LOC/s)** end-to-end (and becomes C-compiler-bound under `-prod` with GCC/Clang `-O3`, just like Goose):

| Stage | V (`v self`, ~120k LOC, TCC) | Goose (`--fast`, 96.2k LOC) | Root Cause of Gap |
| --- | ---: | ---: | --- |
| **Parse + Check** | **214 ms** *(152 + 62)* | **500.3 ms** | V packs types into a 32-bit `type Type = int` handle, leaks AST on exit (`-gc none`), and lacks lifetime/provenance checks (`Roots`/`Prov`) or `Node::Clone` monomorphization. |
| **BCE / Opt** | **0 ms** | **200.5 ms** | V runs zero optimization/BCE passes in dev mode; Goose's `--fast` still ran BCE. |
| **C CodeGen** | **103 ms** | **259.0 ms** | V runs `v/gen/c` **in parallel** across files into one flat C file; Goose ran single-threaded + shard split/hash. |
| **TCC + Link** | **95 ms** *(total!)* | **~958 ms** *(693 `libtcc` + 266 `ld.bfd`)* | V feeds **1 C file** to TCC (parses preamble **once**) and links inside TCC (`TCC_OUTPUT_EXE`, 0 ms `ld.bfd`). Goose re-parsed `sp.common_h` **102×** serially and invoked `ld.bfd`. |
| **Total** | **~412 ms (~300k LOC/s)** | **1,918.6 ms (~50k LOC/s)** | **~1.15 s of Goose's 1.92 s is avoidable inside `--fast`.** |

### 3.2 Concrete Tricks to Steal from V (Ranked by ROI)

| # | V Technique | Goose Target & Expected Gain | Where Scheduled |
| --- | --- | --- | --- |
| **1** | **Single-TU `TCC_OUTPUT_EXE` + in-process TCC link** | When `opts.fast` has a cold build (or `missing.size() > ~8` shards and no external MSVC/TLS blockers), compile **one unified C unit** directly via vendored `libtcc` `TCC_OUTPUT_EXE` (parses preamble **once**, zero `ld.bfd` spawn → **~958 ms → ~90–130 ms**, **~8×** faster backend+link). For warm 1-shard edits, link cached `.o` files via `libtcc` (`tcc_add_file` + `TCC_OUTPUT_EXE`) or `lld`/`mold`. *(Verify `SHF_TLS` / threaded programs fall back cleanly to `lld`/`mold` where needed; see [jit_backend.md](jit_backend.md).)* | **Phase 23** (`build` toolchain) |
| **2** | **Zero optimization / BCE in dev mode** | Default `nobce = true` under `--fast` (`src/main.cpp:1882`) → **-200 ms** on 100k LOC immediately. | **Phase 22** (in flight) |
| **3** | **Parallel per-file C CodeGen (`v/gen/c` `-parallel`)** | Emit per-file shard bodies concurrently across threads into per-thread `string` buffers once typechecking finishes (AST is read-only; pre-assign C type/symbol names) → **259 ms → ~60–80 ms**. | **Phase 23** (`build` toolchain) |
| **4** | **Leak-on-exit in short-lived CLI (`-gc none`)** | With the Phase 22 bump arena in place, skip `~Ast()` per-node teardown in one-shot CLI invocations (`goose build`/`check`, letting the OS reclaim slabs in <1 ms on exit), while keeping full cleanup in `goose lsp` and tests. | **Phase 23** (`build` toolchain) |
| **5** | **Packed 32-bit interned `TypeId` (`type Type = int`)** | Encode types as a deduplicated 32-bit handle (`idx` + qualifier/wrapper bits: `const`, `linear`, `optional`, `ref`) in a flat `TypeStore`, turning recursive `TypeEq(a, b)` into **`a == b`** (1 instruction) and eliminating `new TypeExpr` / `new TypeDetail` churn in `ConstOf`/`RefTo`/`SliceOf`. | **Phase 27A** (with SoA AST) |
| **6** | **Dead-function pruning (`-skip-unused`) & module cache (`-usecache`)** | **Already matched/beaten by Goose:** Goose only specializes/emits reachable functions from `main`, already caches `RuntimeObject` + content-addressed `.o` shards, and adds stdlib AST caching in Phase 22. | Already on `fork` / Phase 22 |

### 3.3 What *Not* to Steal from V

1. **Do NOT weaken semantic, lifetime, or provenance checks to chase V's 62 ms `CHECK`:** V's checker is fast partly because V lacks Goose's provenance/lifetime solver (`Roots`/`Prov`), linear types, and alias soundness. Speed up Goose's checker via **interned 32-bit `TypeId` + SoA side tables + parallel per-function body checking**, never by sacrificing safety.
2. **Do NOT imitate V's ad-hoc `v/gen/native` AST-to-bytes backend:** V's direct AST-to-machine-code backend has remained perpetually incomplete (generics, closures, C FFI ABI edge cases, debug info) because bypassing an IR makes maintenance explode. In Phase 27+, lower through a clean **SoA MIR → TPDE** (or structured MIR backend) instead.

---

## 4. Zig / Roc-Style SoA Frontend Architecture (in C++20)

| Component | Current Goose | SoA Target (Zig `std.zig.Ast` / Roc `Store` + V `TypeId`) | Expected Gain |
| --- | --- | --- | --- |
| **Tokens** | Pull-lexer, 1 live token, `PeekTok()` copies `Lexer` | Flat parallel arrays per file: `uint8_t tag[]`, `uint32_t byte_off[]` (**5 B/token**); lazy newline offset table for diagnostics only | O(1) `tags[i+k]` lookahead, zero backtracking copies, parallel per-file lexing |
| **Lexer scan** | Scalar byte loop + `unordered_map` keywords + `numbuf`/`strtoull` | 16B/8B SWAR whitespace/ident skipping + length-switched / SWAR keyword match + direct `uint64_t` integer parse | **4–8×** faster single-threaded lexing |
| **AST nodes** | ~120–360 B heap objects with vptr + embedded `std::vector`s | Fixed **16 B** SoA rows indexed by `uint32_t NodeIdx`: `tag: u8[]`, `main_tok: u32[]`, `data: { u32 lhs, rhs }[]` + flat `uint32_t extra_data[]` for lists | **8–15×** smaller RAM, zero `malloc`/`free` per node, contiguous L1/L2 prefetch |
| **Types** | Heap `TypeExpr` + virtual `TypeDetail` + recursive `TypeEq` | Interned 32-bit `TypeId` (`idx` + `const`/`linear`/`opt`/`ref` bits) in flat `TypeStore` | O(1) `a == b` equality, eliminates qualifier/ref heap churn |
| **Semantic state** | Stored directly on `Node` + cloned per generic specialization | Pass-owned dense/sparse side tables indexed by `NodeIdx` (immutable syntax tree; per-spec tables instead of `Node::Clone`) | **2–4×** faster typecheck/BCE, eliminates specialization clone bloat |
| **Dispatch** | 12 virtual methods + `std::function` `Children` | Tight `switch (tag[idx])` over flat arrays | Full inlining, branch-predictor friendly |

### Staying in C++ vs. Roc's Rust-to-Zig Rewrite
- **What Roc actually did:** Roc rewrote its ~300k LOC compiler from Rust to Zig primarily to fix **compiler-developer incremental rebuild times** (watch-mode rebuilds dropped from ~3.4 s in Rust to ~35 ms with Zig's `-fincremental`) and to move away from Rust's pointer-heavy `Box`/global-allocator AST patterns into unified SoA stores (`AST` → `CIR` → `TypeStore` → `MonoIR`) with explicit arenas and a fast direct x86-64/ARM64 dev backend.
- **Why Goose should stay in C++20:** SoA, bump arenas, `uint32_t` index handles, `std::span`, and flat `std::vector`s are **data-layout techniques, not Zig exclusives**. C++20 emits identical machine code while preserving Goose's Z3 C++ API, vendored `libtcc`, `cute_spirv`, unity build, and ~30k LOC of proven passes without a 1–2 year language rewrite.

---

## 5. Direct Fast Backend (Avoiding C Transpilation)

Skipping C text generation (~259 ms) and TinyCC's C lexer/parser completely for debug/hot-reload builds can be approached in three tiers:

### Tier A — Compact SoA MIR → TPDE (Recommended C++ Path, ~2–4 months, ~6–12k LOC)
- Lower checked Goose AST into a flat, SSA/virtual-register **SoA MIR** where Goose-specific semantics are lowered **once**:
  - `coro fn` state-machine transforms, `soa struct` column addressing, `defer` scope exits, `match` jump tables, `gs_stack` data-stack bumps, `reusable` pools, and `par for` chunk dispatch.
- Feed MIR directly into **TPDE** (native C++20 fast compiler backend, ~10–20× faster than LLVM `-O0`, emitting x86-64 & ARM64 ELF/Mach-O object files directly at ~500k–1M+ IR insts/sec) — or optionally Cranelift/QBE.
- Keep C transpilation for release builds (`-O2`/`-O3` via GCC/Clang/Zig CC) and portable C host embedding (`-o out.c`), and keep `libtcc` as a zero-toolchain fallback until TPDE reaches full Windows COFF + Linux ELF + macOS Mach-O parity.

### Tier B — Hand-Written Single-Pass x86-64 / ARM64 Emitter (~4–9 months, ~10–18k LOC/arch)
- Jai / Roc-dev / Go-style direct instruction encoder from SoA MIR (not ad-hoc AST-to-bytes like V's `v/gen/native`).
- Arithmetic, control flow, slices, and calls are straightforward; **~70% of the engineering cost** is in:
  1. **C FFI ABI compliance** for `extern` calls (SysV AMD64 struct-in-registers eightbyte classification + Win64 shadow space / XMM rules),
  2. **Object format & relocation emitters** (ELF, COFF/PE, Mach-O), and
  3. **DWARF / PDB debug info** so native debuggers and stack traces work in debug builds.

### Tier C — Keep `libtcc` (with V Steals) + Incremental Frontend (~Phase 23–24 Bridge)
- Combining V's single-TU `TCC_OUTPUT_EXE` cold path (~90–130 ms) + parallel C CodeGen (~70 ms) + Phase 22's `--no-bce` / lexer / bump arena already lifts cold `--fast` to **~600–750 ms (~130–160k LOC/s)**, while a resident compiler daemon (reusing LSP's cached ASTs) + `libtcc` 15.9 ms/shard + in-process TCC link / `--shared` hot swap delivers **<30 ms warm hot-reload edits** long before Phase 27C lands.

---

## 6. Can Goose Hit 1,000,000 LOC/sec for Debug / Hot-Reload Builds?

**1,000,000 LOC/sec = 100 ms per 100k LOC** (1 µs per 10 lines). Progression from today's 96.2k LOC `--fast` build through Wave 2 (Phase 23 V steals) to Wave 3 (Phase 27+ SoA + direct backend on 8–16 cores):

| Pipeline Stage (100k LOC) | Today (1-thread `--fast`) | After Phase 22–23 Shortcuts (V Steals, Still C+TCC) | Phase 27+ Target (8–16 cores, SoA + Direct Backend) | Enabler |
| --- | ---: | ---: | ---: | --- |
| **Lex + Parse** | ~150 ms *(of 500 ms)* | ~100 ms | **8–12 ms** | Parallel per-file SWAR lexer + 16B SoA AST |
| **Typecheck + Mono + Prov** | ~350 ms *(of 500 ms)* | ~320 ms | **30–40 ms** | Interned 32-bit `TypeId` + parallel per-function body checking + SoA side tables (no `Node::Clone`) |
| **BCE / Optimizer** | 200 ms | **0 ms** | **0 ms** | Skipped by default under `--fast` / `-O0` |
| **CodeGen / IR + Machine Code** | ~952 ms *(259 C + 693 `libtcc`)* | **~160–200 ms** *(parallel C + 1-TU TCC)* | **25–35 ms** | Parallel SoA MIR → TPDE or structured single-pass x86-64/ARM64 emitter |
| **Link / Load** | 266 ms *(`ld.bfd`)* | **0–40 ms** *(`TCC_OUTPUT_EXE` / `lld`)* | **10–20 ms** | `mold`/`lld`, or in-memory ELF/PE/JIT hot-reload patcher |
| **Total** | **~1,919 ms (~50k LOC/s)** | **~600–660 ms (~150k LOC/s)** | **~75–105 ms (~1.0–1.3M LOC/s)** | **~3× in Phase 23 → ~20× in Phase 27+ (all C++20)** |

**Key architectural insight:** The parser and machine-code emitter are *not* the hardest part of hitting 1M LOC/s in Goose — **Typecheck + Provenance (`Roots`/`Prov`) + Monomorphization** is. Hitting 30–40 ms per 100k LOC requires:
1. Interned 32-bit `TypeId` + fast serial top-level signature/type-declaration resolution, followed by
2. **Parallel per-function body checking** writing into thread-local arenas / SoA side tables, with deterministic specialization merging.

---

## 7. Rearranged Execution Plan (Respecting Phase 22 in Flight)

### Wave 1 — Phase 22 (In Flight, ~150 LOC)
Already scheduled in Phase 22 item 5:
1. Default `nobce = true` under `--fast` (`src/main.cpp:1882`, **-200 ms** on 100k LOC).
2. `src/lexer.h` fast-path (length-switched keywords, direct `uint64_t` int parse, zero-copy `PeekTok()`).
3. `src/ast.h` pooled bump arena for `Ast::New<T>`, `NewType`, `NewDetail`.
4. LSP stdlib AST cache + `goose dev` Tier 1 + `lld`/`mold` auto-detection (`tc.ldflag`).

### Wave 2 — Phase 23 (`build` Toolchain, ~250 LOC — High-ROI V Steals, Zero AST Redesign)
Placed right after Phase 22 inside Phase 23's `build` toolchain work (accelerates all of Phases 23–26 and Phase 24's `web` hot-swap dev loop):
1. **Single-TU `TCC_OUTPUT_EXE` cold `--fast` path + in-process TCC linking (`src/build.h`, `src/jit.h`):** bypass 102× repeated `sp.common_h` parsing and `ld.bfd` on cold `--fast` builds (when `missing.size() > ~8` and no external MSVC/TLS blockers), plus in-process `libtcc` `.o` linking / `lld`/`mold` on warm rebuilds.
2. **Parallel per-file shard C CodeGen (`src/codegen.h`, `src/main.cpp`):** emit independent file shards concurrently into thread-local buffers after pre-assigning C names.
3. **CLI leak-on-exit teardown (`src/main.cpp`, `src/ast.h`):** skip per-node `~Ast()` destructors on one-shot CLI exit (`goose build`/`check`), keeping full cleanup in `goose lsp` and tests.
- **Measured gate:** 96.2k LOC cold `--fast` build drops from **1,919 ms → ≤ 750 ms** (**≥ 2.5×** speedup).

### Wave 3 — Next Big Stage (Post-Phase-26 Architecture Track / Phase 27+)
Deferred until after Platforms (Phases 23–24), TLA+ parity (Phase 25), and Verification v2 (Phase 26) stabilize the language surface:
1. **Stage 27A — Flat Token Buffer + Parallel SWAR Lexer + 16-Byte SoA AST + Packed 32-Bit `TypeId`:** decouple syntax trees from semantic pass tables; intern types into a flat 32-bit `TypeStore`; eliminate vtables, `std::function` `Children`, and `Node::Clone`.
2. **Stage 27B — Parallel Two-Phase Typecheck & Provenance:** serial signature/type resolution + parallel per-function body checking into thread-local arenas.
3. **Stage 27C — SoA MIR + Direct Native Backend (TPDE / Structured Single-Pass x86-64 & ARM64) + In-Memory Hot-Reload:** eliminate C transpilation from `--fast`/debug/hot-reload builds (explicitly avoiding V's ad-hoc AST-to-bytes `v/gen/native` trap); gate on **≥ 1,000,000 LOC/sec** cold debug build on the 100k-LOC benchmark (`≤ 100 ms` total on 8+ cores) and **< 15 ms** warm hot-reload edits.
