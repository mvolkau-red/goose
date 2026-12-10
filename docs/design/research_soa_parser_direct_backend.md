# SoA Parser/AST, Direct Native Backend (No-C Debug/Hot-Reload) & the 1,000,000 LOC/sec Target

Status: architecture research & performance audit (2026-12-10). Grounded in
[build_performance.md](build_performance.md), [jit_backend.md](jit_backend.md),
[followup_plan_phases22_plus.md](followup_plan_phases22_plus.md), and direct inspection of
`src/ast.h`, `src/lexer.h`, `src/parser.h`, `src/build.h`, and `src/main.cpp`.

---

## 1. Executive Summary

1. **Current frontend bottleneck is layout + allocator churn, not recursive descent.** Goose's AST allocates every node/type/detail via individual `new`/`delete`, packs ~80 bytes of base fields + 12 virtual methods into `Node`, and stores cold typecheck/BCE/optimizer/codegen `std::vector`s directly inside syntax nodes (`Call` is **~360+ bytes** with 8 `std::vector`s; `Binary` is **~136 bytes**). Meanwhile, `Lexer` probes a `std::unordered_map` for every identifier and copies the entire `Lexer` struct (including `std::string sval`/`numbuf`) inside `PeekTok()`.
2. **Zig/Roc-style SoA gives 8–15× lower AST memory and 4–8× faster single-threaded parsing (15–40× parallel)** — and **Goose should stay in C++20** to get 100% of those gains without a multi-year rewrite or losing Z3 C++, vendored `libtcc`, and `cute_spirv`.
3. **1,000,000 LOC/sec cold debug builds (~100 ms per 100k LOC) are achievable in C++** on 8–16 cores by combining: parallel SoA lex+parse (8–12 ms) + parallel per-function body typechecking with SoA side tables (30–40 ms) + skipping BCE at `-O0` (0 ms) + parallel SoA MIR → **TPDE** (or a single-pass x86-64/ARM64 emitter, 25–35 ms) + `lld`/`mold` or an in-memory hot-reload loader (10–20 ms).
4. **Split delivery cleanly:**
   - **Pragmatic Shortcuts (Phase 22, ~150 LOC, zero AST redesign):** skip BCE by default under `--fast` (-200 ms on 100k LOC immediately), add an AST bump arena, optimize `Lexer` keyword lookup / `PeekTok()` / int parsing, and pair with Phase 22's LSP stdlib AST cache + `goose dev` Tier 1 + `lld`/`mold`. This shortens every build/test/edit loop across Phases 22–26.
   - **Next Big Stage (Post-Phase-26 Architecture Track / Phase 27+):** full flat-token SWAR lexer, 16-byte SoA AST + pass-owned side tables, parallel body typechecking, and a compact SoA MIR → direct native machine-code backend (TPDE or custom x86-64/ARM64) eliminating C transpilation from debug/hot-reload builds.

---

## 2. Current Lexer, Parser & AST Audit

### 2.1 Measured 100k-LOC Baseline (`docs/design/build_performance.md`)
Benchmark: 101 files, **96,204 LOC**, 6,000 live reachable functions, GCC 15.2.0, Linux ext4:

| Stage | Cold `--fast` (ms) | Warm 1-file `--fast` (ms) | Throughput / Notes |
| --- | ---: | ---: | --- |
| Lex + Parse + Typecheck (`--check -O0 --no-bce`, 1 thread) | 500.3 | 500.3 | ~192k LOC/s combined frontend |
| BCE pass (`-O0`) | 200.5 | 200.5 | Still runs under `--fast` (`src/main.cpp:1882`) |
| C CodeGen + Shard split + hash | 259.0 | 259.0 | Whole-program C text emission every edit |
| `libtcc` in-process (`TCC_OUTPUT_OBJ`) | ~693 | **15.9** | 102 shards cold (~140k LOC/s) vs. 1 shard warm |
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
3. **Lexer & lookahead friction (`src/lexer.h`):**
   - **Hash-table lookup on every identifier:** `Lexer::Next()` (`src/lexer.h:502-508`) probes `static const unordered_map<string_view, TType> keywords` for every variable, field, type, and function name.
   - **Full-struct copy + exception frame on lookahead:** `PeekTok()` (`src/lexer.h:158-166`) executes `auto copy = *this;` (copying `std::string sval` and `std::string numbuf`) and calls `copy.Next()` inside `try/catch (CompileError &)`.
   - **String-copy + libc number parsing:** `ScanDigits` appends digits byte-by-byte into `std::string numbuf` and invokes `strtoull`/`strtod` (`src/lexer.h:416-497`).
   - **Interleaved pull-lexing:** prevents O(1) arbitrary lookahead, forces re-scanning on tentative parses, and prevents parallel per-file lexing.

---

## 3. Zig / Roc-Style SoA Frontend Architecture (in C++20)

| Component | Current Goose | SoA Target (Zig `std.zig.Ast` / Roc `Store` model) | Expected Gain |
| --- | --- | --- | --- |
| **Tokens** | Pull-lexer, 1 live token, `PeekTok()` copies `Lexer` | Flat parallel arrays per file: `uint8_t tag[]`, `uint32_t byte_off[]` (**5 B/token**); lazy newline offset table for diagnostics only | O(1) `tags[i+k]` lookahead, zero backtracking copies, parallel per-file lexing |
| **Lexer scan** | Scalar byte loop + `unordered_map` keywords + `numbuf`/`strtoull` | 16B/8B SWAR whitespace/ident skipping + length-switched / SWAR keyword match + direct `uint64_t` integer parse | **4–8×** faster single-threaded lexing |
| **AST nodes** | ~120–360 B heap objects with vptr + embedded `std::vector`s | Fixed **16 B** SoA rows indexed by `uint32_t NodeIdx`: `tag: u8[]`, `main_tok: u32[]`, `data: { u32 lhs, rhs }[]` + flat `uint32_t extra_data[]` for lists | **8–15×** smaller RAM, zero `malloc`/`free` per node, contiguous L1/L2 prefetch |
| **Semantic state** | Stored directly on `Node` + cloned per generic specialization | Pass-owned dense/sparse side tables indexed by `NodeIdx` (immutable syntax tree; per-spec tables instead of `Node::Clone`) | **2–4×** faster typecheck/BCE, eliminates specialization clone bloat |
| **Dispatch** | 12 virtual methods + `std::function` `Children` | Tight `switch (tag[idx])` over flat arrays | Full inlining, branch-predictor friendly |

### Staying in C++ vs. Roc's Rust-to-Zig Rewrite
- **What Roc actually did:** Roc rewrote its ~300k LOC compiler from Rust to Zig primarily to fix **compiler-developer incremental rebuild times** (watch-mode rebuilds dropped from ~3.4 s in Rust to ~35 ms with Zig's `-fincremental`) and to move away from Rust's pointer-heavy `Box`/global-allocator AST patterns into unified SoA stores (`AST` → `CIR` → `TypeStore` → `MonoIR`) with explicit arenas and a fast direct x86-64/ARM64 dev backend.
- **Why Goose should stay in C++20:** SoA, bump arenas, `uint32_t` index handles, `std::span`, and flat `std::vector`s are **data-layout techniques, not Zig exclusives**. C++20 emits identical machine code while preserving Goose's Z3 C++ API, vendored `libtcc`, `cute_spirv`, unity build, and ~30k LOC of proven passes without a 1–2 year language rewrite.

---

## 4. Direct Fast Backend (Avoiding C Transpilation)

Skipping C text generation (~259 ms) and TinyCC's C lexer/parser (~650 ms cold) for debug/hot-reload builds can be approached in three tiers:

### Tier A — Compact SoA MIR → TPDE (Recommended C++ Path, ~2–4 months, ~6–12k LOC)
- Lower checked Goose AST into a flat, SSA/virtual-register **SoA MIR** where Goose-specific semantics are lowered **once**:
  - `coro fn` state-machine transforms, `soa struct` column addressing, `defer` scope exits, `match` jump tables, `gs_stack` data-stack bumps, `reusable` pools, and `par for` chunk dispatch.
- Feed MIR directly into **TPDE** (native C++20 fast compiler backend, ~10–20× faster than LLVM `-O0`, emitting x86-64 & ARM64 ELF/Mach-O object files directly at ~500k–1M+ IR insts/sec) — or optionally Cranelift/QBE.
- Keep C transpilation for release builds (`-O2`/`-O3` via GCC/Clang/Zig CC) and portable C host embedding (`-o out.c`), and keep `libtcc` as a zero-toolchain fallback until TPDE reaches full Windows COFF + Linux ELF + macOS Mach-O parity.

### Tier B — Hand-Written Single-Pass x86-64 / ARM64 Emitter (~4–9 months, ~10–18k LOC/arch)
- Jai / Roc-dev / Go-style direct instruction encoder without an external backend library.
- Arithmetic, control flow, slices, and calls are straightforward; **~70% of the engineering cost** is in:
  1. **C FFI ABI compliance** for `extern` calls (SysV AMD64 struct-in-registers eightbyte classification + Win64 shadow space / XMM rules),
  2. **Object format & relocation emitters** (ELF, COFF/PE, Mach-O), and
  3. **DWARF / PDB debug info** so native debuggers and stack traces work in debug builds.

### Tier C — Keep `libtcc`, Make Frontend + Codegen Incremental (~3–6 weeks)
- In `build_performance.md`, `libtcc` already compiles 1 changed shard in **15.9 ms**. Warm rebuilds took **1,445 ms** only because frontend (500 ms) + BCE (200 ms) + full C codegen (259 ms) + `ld.bfd` (266 ms) re-ran over all 101 files.
- Pairing a resident compiler daemon (reusing LSP's cached ASTs) + incremental module re-check + `lld`/`mold` (or `TCC_OUTPUT_MEMORY` / `--shared` hot swap) delivers **<30 ms warm hot-reload edits** without building a new code generator yet.

---

## 5. Can Goose Hit 1,000,000 LOC/sec for Debug / Hot-Reload Builds?

**1,000,000 LOC/sec = 100 ms per 100k LOC** (1 µs per 10 lines). Comparing today's 96.2k LOC `--fast` build against an 8–16 core SoA + direct-backend budget:

| Pipeline Stage (100k LOC) | Today (1-thread `--fast`) | 1M LOC/s Cold Target (8–16 cores) | Enabler |
| --- | ---: | ---: | --- |
| **Lex + Parse** | ~150 ms *(of 500 ms)* | **8–12 ms** | Parallel per-file SWAR lexer + 16B SoA AST |
| **Typecheck + Mono + Prov** | ~350 ms *(of 500 ms)* | **30–40 ms** | Serial decl/sig pass → parallel per-function body checking + SoA side tables (no `Node::Clone`) |
| **BCE / Optimizer** | 200 ms | **0 ms** | Skipped by default at `-O0` / debug / hot-reload |
| **IR + Machine Code** | ~900 ms *(259 C gen + ~650 `libtcc`)* | **25–35 ms** | Parallel SoA MIR → TPDE or single-pass x86-64/ARM64 emitter |
| **Link / Load** | 266 ms *(`ld.bfd`)* | **10–20 ms** | `mold`/`lld`, or in-memory ELF/PE/JIT hot-reload patcher |
| **Total** | **~1,919 ms (~50k LOC/s)** | **~75–105 ms (~1.0–1.3M LOC/s)** | **Achievable in C++20** |

**Key architectural insight:** The parser and machine-code emitter are *not* the hardest part of hitting 1M LOC/s in Goose — **Typecheck + Provenance (`Roots`/`Prov`) + Monomorphization** is. Hitting 30–40 ms per 100k LOC requires splitting typechecking into:
1. A fast serial top-level signature/type-declaration pass, followed by
2. **Parallel per-function body checking** writing into thread-local arenas / SoA side tables, with deterministic specialization merging.

---

## 6. Execution Split: Pragmatic Shortcuts Now (Phase 22) vs. Next Big Stage (Post-Phase-26)

### 6.1 Pragmatic Shortcuts (Phase 22 — ~150 LOC, High ROI for Phases 22–26 Feedback Loop)
Low-risk, zero-AST-redesign improvements that immediately speed up every build, test, and LSP edit during Phases 22–26:
1. **Default `--no-bce` under `--fast`** (`src/main.cpp:1882`): `--fast` already sets `-O0` for unoptimized TinyCC builds; skipping BCE unless explicitly requested immediately saves **~200 ms** on 100k LOC (~14% off warm rebuilds) in 1 line.
2. **Lexer fast-path (`src/lexer.h`, ~80 LOC):** replace `unordered_map` keyword probe with a length-bucketed `switch`; parse decimal/hex integers directly into `uint64_t` (avoiding `numbuf` + `strtoull`); make `PeekTok()` save/restore only scalar cursor fields instead of copying `std::string sval`/`numbuf`.
3. **AST Bump Arena (`src/ast.h`, ~60 LOC):** back `Ast::New<T>`, `NewType`, and `NewDetail` with a pooled slab allocator (destructors run only for non-trivially-destructible nodes, or flat slab free), cutting allocator churn across `goose build`, `goose test`, and `goose lsp`.
4. **Already in Phase 22:** LSP stdlib AST cache (<30 ms edit-check), `goose dev` Tier 1 shard-cached restarts, and `lld`/`mold` auto-selection via `tc.ldflag` (`src/build.h:192`) once installed in WSL2/Linux.

### 6.2 Next Big Stage (Post-Phase-26 Architecture Track / Phase 27+)
Deferred until after Platforms (Phases 23–24), TLA+ parity (Phase 25), and Verification v2 (Phase 26) stabilize the language surface:
1. **Stage 27A — Flat Token Buffer + Parallel SWAR Lexer + 16-Byte SoA AST:** decouple syntax trees from semantic pass tables; eliminate vtables, `std::function` `Children`, and `Node::Clone`.
2. **Stage 27B — Parallel Two-Phase Typecheck & Provenance:** serial signature/type resolution + parallel per-function body checking into thread-local arenas.
3. **Stage 27C — SoA MIR + Direct Native Backend (TPDE / Single-Pass x86-64 & ARM64) + In-Memory Hot-Reload:** eliminate C transpilation from `--fast`/debug/hot-reload builds; gate on **≥ 1,000,000 LOC/sec** cold debug build on the 100k-LOC benchmark (`≤ 100 ms` total on 8+ cores) and **< 15 ms** warm hot-reload edits.
