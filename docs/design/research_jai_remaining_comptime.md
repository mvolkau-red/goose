# Remaining Jai Comptime Features for Goose: Audit, 80/20 Wins & Simplification Opportunities

> **Context:** Grounded in the live `fork` branch of `e:\Dev\goose` (after Stages 0–3 comptime, `const for`/`const if`/`const assert`, `embed_file`, `src_file`/`src_line`, `@note`, `#check #run`, and `stdlib/build.goose` have already landed).
> **Scope:** Strictly examines what **genuinely remains** from Jonathan Blow's Jai compile-time toolkit — separating **high-leverage 80/20 simplifications & speedups** from Jai features Goose already surpasses or should explicitly reject.

---

## 1. Live Scorecard: Jai Comptime vs. Goose Fork Today

Reading [src/comptime.h](../../src/comptime.h), [stdlib/comptime.goose](../../stdlib/comptime.goose), [src/typecheck_expansion.h](../../src/typecheck_expansion.h), [src/builtins.h](../../src/builtins.h), and [stdlib/build.goose](../../stdlib/build.goose) shows Goose has already implemented **~65–70%** of Jai's practical metaprogramming value — often with a cleaner architecture:

| Jai Feature | Goose Status Today | Honest Gap Assessment |
|---|---|---|
| `#run expr` (baked constant) | **Built** (`B_CT_BAKE` -> `__baked<T>`) | No automatic pure-const baking (`const T = pure_fn()`); spawns a fresh JIT unit per `#run`; cannot run inside generic specialization with concrete `T`. |
| `#insert #run ...` (file/stmt/expr) | **Built** (`src/comptime.h`, `//#line`, `gensym`, `comptime-generated/`) | Parse-time only (runs before monomorphization, so it cannot inspect instantiated generic parameter `T`). |
| `#string` / embedded assets | **Built** (`"""..."""`, `embed_file`, `embed_shader`, `#import_file`) | **Done.** |
| `#caller_location` (`#file`/`#line`) | **Built** (`src_file()`, `src_line()` in parameter defaults — [call_location.md](call_location.md)) | **Done** (optional tiny add: `src_fn()` for structured logging/tracing). |
| Compiler Message Loop & AST Hooks | **Surpassed** by bounded Stages 0–3 (`#check #run`, lazy SoA `decl_*` tables, `ct_add_requires/ensures`, `ct_insert_before`, `ct_wrap_fn`, `goose fix --codemod`, LSP replay) | Missing type-layout table (`size`, `align`, `field_offset`) in Stage 1. |
| `@Note` metadata | **Built** (`@note` in `parser.h:826`, `comptime.decl_notes()`) | **Big missing bridge:** `const for` / `const if` **cannot read `@note`s or field types** yet! |
| `#if` / `#assert` | **Built** (`const if`, `const assert` in statements/arms/initializers) | **Missing** at **file scope** and **struct-field scope** (platform/feature conditional declarations & fields). |
| `#must` (must-use returns) | **95% built!** `CallEdgeRow.discarded` is **already recorded** ([comptime.goose:95](../../stdlib/comptime.goose#L95)) | Just needs a ~15-line `@must_use` `#check #run` rule (or 10-line native check). |
| `#bake_arguments` / `#bake_constants` | **Not built** | **High-ROI runtime speedup & simplification gap!** |
| `#modify` (polymorphic constraints & type rewriting) | **Not built** | **Medium-high ROI** for clean generic errors & optimal representation selection. |
| `sizeof` / `alignof` / `offsetof` comptime queries | **Not exposed in `const if`/`const assert`** | **Tiny LOC, huge payoff** for wire/binary/SIMD layout contracts. |
| Multi-workspace `build.jai` driver | **Partial** (`stdlib/build.goose` DAG runner exists) | Lacks direct compiler-invocation API (`compile_target`) & parallel target execution inside one build script. |
| `#expand` + backticks (`` `defer ``, `` `return ``) | **Not built** (covered mostly by block-splicing HOFs + `return ... from`) | **Reject** full macro syntax (see §4). |
| `#code` / mutable `Code_Node*` AST | **Not built** | **Reject** by design (see §4). |
| Always-on runtime `_type_table` | **Not built** | **Reject** as default (opt-in via `const for` only). |
| Implicit `context` allocator | **Not built** (Goose has no heap!) | **Reject** allocator context; evaluate tiny scoped env only for DST/tracing. |

---

## 2. Four Places Where Goose Already *Beats* Jai (Protect These!)

Before adopting any remaining Jai ideas, never compromise the four structural advantages Goose already won over Jai:

1. **Native TinyCC Execution vs. Bytecode VM:** Goose runs `#run` natively via embedded TinyCC (`src/jit.h`), avoiding interpreter slowdown on heavy generators (like compiling `.tla` specs or synthesizing 64 KB lookup tables).
2. **Deterministic Caching & Explicit File Authority:** Jai allows arbitrary ambient I/O inside `#run`, making build caching fragile. Goose's `#import_file`, `--comptime-strict`, `--comptime-pure`, `--comptime-steps` (`GS_CT_TICK`), and content-hashed `GOOSE_HOME/comptime` cache give reproducible builds by construction.
3. **Bounded Staged SoA Tables vs. Brittle `Code_Node*` Message Loops:** Jai metaprograms routinely break across compiler updates because they mutate internal AST pointers during re-entrant `TYPECHECKED` message cycles. Goose's read-only flat SoA tables + max-1-pass Stage 3 edits (`ct_insert_before`/`ct_wrap_fn`) preserve LSP support, formatting, and compiler evolvability.
4. **Proved `checkfree` + Z3 vs. Unsafe `#no_abc`:** Where Jai tells users to sprinkle `#no_abc` to strip array bounds checks unsafely, Goose *proves* them away via BCE + Z3 bitvector proofs.

---

## 3. Eight Remaining Jai Comptime Ideas Worth Adopting (80/20 Filter)

Ordered by **impact-per-line-of-compiler-code** and direct synergy with Phases 14–15 (Fourneau HTTP/HTML/SQLite, SIMD/SWAR, TLA+):

---

### 1. Bridge `@note`, Field Types & Layout Queries into `const for` / `const if`
**Jai equivalent:** `Type_Info_Struct_Member.notes` + `member.type` + `size_of`/`align_of`/`offset_of`.
**Why it is the single biggest ergonomics & simplification win:**
Right now, Goose has **two half-connected worlds**: `@note` exists on struct fields (`parser.h:826`), and `const for <N, A> in fields<T>` exists (`typecheck_expansion.h:360`), **but `const for` cannot see `@note`s or a field's type `Ty`!** As a result, any struct-driven schema (`json`, `sqlite`, `http` form/query decoding, binary wire codecs) must either hardcode conventions or fall back to verbose `#insert #run` string generation.

**The 80/20 Addition (~150 LOC in `src/typecheck_expansion.h`, 0 new keywords):**
- Optional 3rd binder on `fields<T>`: `const for <N, A, Ty> in fields<T>` (backwards-compatible with 2-binder `<N, A>`).
- Contextual queries inside `const if` / `const for`:
  - `has_note(A, "skip")` / `note_arg(A, "rename")` (or `notes<T, A>`)
  - `sizeof<Ty>`, `alignof<Ty>`, `offsetof<T, A>`
  - `is_int<Ty>`, `is_struct<Ty>`, `is_slice<Ty>` (or existing `Ty == i64` type equality in `const if`)

**What this immediately simplifies in Phases 14–15:**
- **Zero-boilerplate JSON & SQLite ORM (`stdlib/derive.goose`, `stdlib/json.goose`, `packages/sqlite`):**
  ```goose
  struct Article {
      @pk id: i64,
      @json("created_at") created: i64,
      @skip internal_cache: i64,
  }
  ```
  One 25-line generic `json::write<T>` / `sqlite::bind_row<T>` handles renaming, skipping, primary keys, and validation **with zero `#insert #run` strings and zero runtime reflection overhead**!
- **Wire & SIMD Layout Static Asserts:**
  `const assert sizeof<Header> == 12;` and `const assert offsetof<H2Frame, stream_id> == 5;` catch struct padding/alignment regressions at compile time (huge for HTTP/2, SQLite pages, and `soa struct` cache-line tuning).

---

### 2. Compile-Time Argument Baking (`#bake_arguments` / `const` Value Params)
**Jai equivalent:** `add10 :: #bake_arguments add(a = 10);` and `$val: T` compile-time value parameters.
**Why it is the single biggest *runtime speedup* win:**
Many hot kernels in Goose take a configuration parameter that is **constant at the call site** but passed as a runtime argument to avoid copy-pasting the function:
- CSV delimiter (`','` vs `'\t'` vs `'|'` in `stdlib/csv.goose`)
- `ByteSet` / nibble mask constants in `swar.goose` / `http.goose`
- Hash seed / table load threshold / bit-width `idbits` in `tools/tla/engine.goose`
- Route pattern literals in `http::match_route("/api/articles/{slug}", path)`
- Sort comparator / filter predicate / SIMD kernel tile size

Because those parameters arrive as ordinary runtime arguments, C codegen cannot fold them into immediates, cannot unroll on them, cannot hoist `pshufb` tables into static vector registers, and BCE/Z3 lose their exact values unless the whole function happens to get inlined!

**The 80/20 Goose Design (~180 LOC in `typecheck_calls.h` / monomorphizer, 0 new keywords):**
Goose **already monomorphizes functions by generic type arguments and HOF callbacks**. Extending specialization keys to allow **`const` value parameters** (e.g., `fn parse_csv<const SEP: u8>(...)` or `fn f(const sep: u8, ...)` — reusing the existing `const` keyword!):
1. Every call site with a compile-time constant (`parse_csv<','>(text)`) specializes a dedicated `FnSpec` where `SEP` is substituted as a literal constant **before** Optimizer, BCE, Z3, and `simd fn` codegen!
2. **Compounds with everything we already built:**
   - **Z3 + BCE** sees the exact constant (proving shifts, masks, and `i + K <= len` bounds checks away!).
   - **`simd fn`** folds `SEP` directly into `vpbroadcastb` immediates and strips dead `const if` branches (e.g., `const if QUOTED { ... }` compiles away the entire quote state machine for unquoted TSV!).
   - **Compiled Route Matchers (`http.goose`):** Baking the route pattern `const pattern: u8[:]` lets the compiler turn `match_route<"/api/articles/{slug}">(path)` into 2 fixed `load_le64` integer comparisons + 1 `'/'` scan — **zero pattern-loop overhead**!
   - **TLA+ `pack_push` (`tools/tla/engine.goose`):** Baking common `idbits` widths (`4, 8, 12, 16`) eliminates dynamic shift loops cleanly.

---

### 3. Batched Single-JIT `#run` Compilation + Automatic Pure-Const Baking
**Jai equivalent:** Jai's hallmark sub-second rebuilds even with dozens of `#run` calls.
**The Current Bottleneck in Goose ([src/comptime.h](../../src/comptime.h)):**
Today, every `#run` or `#insert #run` directive in a file constructs a **brand-new `Ast`**, re-parses imports, generates C, initializes a fresh TinyCC `TCCState`, compiles, links, and runs it. That's fast for 1 big `#insert #run tla_compile(...)`, **but scales linearly ($O(K)$)** when a library uses 10–20 small `#run` calls to bake SIMD nibble LUTs, HPACK Huffman tables, UTF-8 DFAs, and `#run` exhaustive reflection tests!

**The 80/20 Speedup (~120 LOC in `src/comptime.h`):**
1. **Batch Same-File `#run` Value Directives into One TinyCC Unit:** Collect all independent `#run expr` value expressions in a module (same import set) into **one** synthesized `main` with a dispatch array (`emit_baked(0, expr0); emit_baked(1, expr1); ...`). **1 parse + 1 C codegen + 1 TinyCC compile instead of $K$ -> 5–10× faster cold comptime builds!**
2. **Fast-Path Pure-Const Folding (`const X = pure_fn(lit)`):** As noted in [research_meta_roc_roadmap.md §1.1](research_meta_roc_roadmap.md#L117-L120), allow `const` globals initialized by a `pure fn` on constant literals to bake automatically via the same batched JIT (with `--comptime-steps` cap) — eliminating `#run` boilerplate on lookup tables like `const HPACK_DFA = build_hpack_dfa();`!

---

### 4. Lightweight Polymorphic Constraints (`#modify` Lite)
**Jai equivalent:** `#modify { ... return ok, "error message"; }` on polymorphic procs/structs.
**The Problem in Goose:**
Generic functions/structs in Goose currently have no signature-level type constraint mechanism. Passing the wrong type (e.g., a non-numeric type to a SIMD kernel, a `root struct` into a copy-requiring container, or a struct missing a required field) produces a cryptic error deep inside the monomorphized body — and generic data structures cannot automatically pick a compact representation based on `T` (e.g., choosing `u16` vs `u32` offsets based on fixed capacity).

**The 80/20 Goose Slice (~100 LOC, 0 new keywords):**
Instead of Jai's full AST-mutating `#modify`, reuse Goose's existing **`const assert` / `const requires` at the function/struct header** (evaluated during specialization right before checking the body):
```goose
fn vec_dot<T>(a: const T[:], b: const T[:]) -> T
    const requires is_float<T> || is_int<T>, "vec_dot requires a numeric element type"
{ ... }
```
- **Clear error at the call site** (naming the caller's line, not line 412 of a stdlib internal!).
- **Pairs with `const if` inside structs** (Idea #5) so a generic struct can adapt its fields/widths cleanly without arbitrary type-rewriting chaos.

---

### 5. File-Scope & Struct-Field `const if` (Zero-Overhead Platform & Feature Flags)
**Jai equivalent:** Top-level `#if OS == .WINDOWS { ... }` and struct-body `#if DEBUG { ... }`.
**The Problem Today:**
Goose's `const if` currently works only inside **statement lists, `match` arms, and constructor initializers** (`typecheck_expansion.h:309,425,455`). It does **not** work inside `struct` declarations or at file top level!
Look at the real pain this creates in Phase 14–15:
- `packages/http_io` needs different OS socket/poller fields (`epoll` fd on Linux, `kqueue` on macOS, `WSAPoll`/IOCP handle on Windows).
- Zero-cost debug/telemetry fields (`@debug` / `const if DEBUG { alloc_count: i64, }`) currently either stay in release structs (wasting cache lines in `soa struct`!) or require ugly `#insert #run` string generation.

**The 80/20 Goose Addition (~120 LOC in `parser.h` + `typecheck_types.h`):**
Allow `const if <pred> { ... } else { ... }` inside:
1. **Struct field lists** (fields in the untaken branch simply do not exist in the struct's layout — 0 bytes, 0 columns in `soa struct`!).
2. **Top-level file declarations** (choosing OS-specific `extern fn` bindings or implementation functions cleanly using built-in constants `OS_WINDOWS`, `OS_LINUX`, `OS_MACOS`, `ARCH_X64`, `ARCH_ARM64`, `BUILD_DEBUG`).

---

### 6. `@must_use` Built in 15 Lines on Goose's Already-Existing `CallEdgeRow.discarded`!
**Jai equivalent:** `#must` on procedure return values.
**The Hidden Gem Already in the Compiler:**
Look at [stdlib/comptime.goose:95](../../stdlib/comptime.goose#L95):
```goose
struct CallEdgeRow { caller: i64, callee: i64, file: DeclStr, line: i64, discarded: i64 }
```
**The compiler ALREADY tracks whether every call site discarded its return value (`discarded == 1`) AND already exposes `@note` via `decl_notes()`!**
- That means a **~20-line pure-Goose `#check #run` stdlib checker (`stdlib/lint_must_use.goose`)** can enforce `@must_use` across the entire repo **TODAY with 0 lines of C++ compiler changes**!
- Immediately prevents silent bugs like dropping `qput(Job{...})` in `tools/tla/engine.goose:379`, dropping `http_io::write` error returns, or ignoring `sqlite::exec` status codes!

---

### 7. Workspace-Lite In-Process Build Driver for `stdlib/build.goose`
**Jai equivalent:** `compiler_create_workspace()` + `set_build_options()` + `add_build_file()` in `build.jai` (zero CMake/Makefile/Ninja).
**Current State in Goose:**
[stdlib/build.goose](../../stdlib/build.goose) already implements a clean content-addressed FNV-1a build DAG with manifest caching — **great foundation!** Right now, however, `build.goose` targets only record opaque command strings (`cmd: const u8[:]`) and shell out via `os`.

**The 80/20 Upgrade (~150 LOC):**
Add a first-class Goose build-target helper (`build::goose_exe`, `build::goose_test`, `build::goose_wasm`, `build::goose_check`) with:
1. **Automatic transitive `import` + `#import_file` + `embed_file` dependency discovery** (so `build.goose` never forgets an input file in its content hash — eliminating stale builds!).
2. **Parallel leaf execution** via Goose's own worker threads / `par` process pool (`goose build --project` runs `build.goose` automatically when present).
3. **One command** builds Phase 15 Fourneau apps end-to-end: compiles TLA+ specs, bakes assets/shaders, builds native server + WASM client + runs `--verdict` / `--contracts-prop` tests!

---

### 8. Stage 1 Type Layout Table (`decl_layouts`) + Opt-In Runtime Schema
**Jai equivalent:** `Type_Info` byte sizes, alignments, and field byte offsets.
**Current Gap:**
Stage 1 reflection ([stdlib/comptime.goose:32-98](../../stdlib/comptime.goose#L32-L98)) exports struct names, fields, call edges, effects, and body nodes, **but not resolved `size`, `align`, `is_soa`, or `field_offset`**!
- Adding one lazy Stage 1 table (`DeclLayoutRow { type_id, size, align, is_soa }`, `FieldLayoutRow { owner, field_idx, byte_offset, size, align }`, ~80 LOC in `src/comptime.h`) unlocks:
  - **Automated cache-line / padding / false-sharing lints** in `#check #run` (e.g., warn when a hot `@cache_aligned` struct crosses 64 bytes or wastes >25% in padding!).
  - **C FFI / binary protocol ABI checker** (`#check #run` verifies Goose structs match C struct layouts for `sqlite3` / `http_io`!).
  - **Zero-bloat opt-in runtime schemas** (only types marked `@schema` emit a baked static descriptor table via `#run`, avoiding Jai's binary bloat from `_type_table` on every type!).

---

## 4. Explicit "Do NOT Copy from Jai" List (Protecting Goose's Simplicity)

| Jai Feature | Why We Should Explicitly Reject It | Better Goose Idiom Already Available |
|---|---|---|
| **`#expand` Hygienic Macros + Backticks (`` `a ``, `` `defer ``, `` `return ``)** | Turns every codebase into an unreadable custom DSL; complicates scoping, tooling, and AI code comprehension. | Goose's **block-splicing HOFs** (`each`, `with_tx`) + **`return ... from`** + **`own` linear handles** already cover 90% of control-flow & cleanup macros cleanly with ordinary function syntax. |
| **First-Class `#code` AST Values & `compiler_modify_procedure`** | Exposes internal compiler AST layout; breaks user metaprograms on every compiler refactor and creates re-entrant fixpoint bugs. | Goose's **versioned flat SoA Stage 1 tables** + bounded Stage 3 (`ct_insert_before`, `ct_wrap_fn`) + **`goose fix --codemod`** (`ct_edit_bytes`). |
| **Implicit Thread-Local `context.allocator`** | Goose has **no heap allocator** — flat virtual regions & data stacks eliminate the entire reason Jai invented `context.allocator`! | Keep memory flat & explicit. For the narrow Phase 15 web/DST need (`trace_id`, `logger`, deterministic `clock`/`rng`), prefer explicit `ReqCtx&` structs or `ct_wrap_fn` tracing — never hidden mutable thread-locals that break `pure fn` reasoning and Z3! |
| **Always-On Runtime `_type_table`** | Bloats every binary with metadata for unused types and encourages slow runtime reflection over zero-cost specialization. | Compile-time `const for` (`derive.goose`) + opt-in `@schema` static tables only where needed. |
| **Unsafe `#no_abc` / `#no_aoc` Escape Hatches** | Silently turns memory/overflow safety off instead of proving it. | Goose's `checkfree` + Z3 bounds/overflow proofs (`--z3-bounds`, `z3:nochk`) eliminate checks *soundly*. |

---

## 5. Prioritized Roadmap: Natural Fit with Phases 14–15 & Beyond

```mermaid
flowchart LR
    A["Immediate (0-200 LOC, Zero Risk)\n1. @must_use via CallEdgeRow.discarded\n2. @note + Ty + sizeof/offsetof in const for\n3. Struct/File const if"] --> B["Speed Multipliers (120-200 LOC)\n4. Batched Single-JIT #run + pure-const bake\n5. const value params (#bake_arguments)"]
    B --> C["Ecosystem Polish (80-150 LOC)\n6. const requires (#modify lite)\n7. Stage 1 decl_layouts (ABI/padding lints)\n8. build.goose auto-dep + parallel DAG"]
```

| Rank | Feature | Target Compiler / Stdlib Files | ~LOC | Primary Win |
|---|---|---|---|---|
| **1** | `@must_use` checker (`#check #run`) | `stdlib/lint_must_use.goose` (new) | **~20** | Catches dropped errors/queue puts (`qput`, `http_io`, `sqlite`) **today**, 0 compiler changes. |
| **2** | `@note` + `<N, A, Ty>` + `sizeof`/`alignof`/`offsetof` in `const for`/`const if` | [src/typecheck_expansion.h](../../src/typecheck_expansion.h) | **~150** | Unifies `const for` & `@note`; eliminates `#insert #run` string boilerplate in JSON, SQLite ORM, HTTP, and wire-layout asserts. |
| **3** | Batched single-JIT `#run` + pure-const global baking | [src/comptime.h](../../src/comptime.h) | **~120** | **5–10× faster** compile times on LUT-heavy files (SIMD/SWAR/HPACK/UTF-8); removes `#run` ceremony on pure `const` tables. |
| **4** | `const` value params (`#bake_arguments` specialization) | `src/typecheck_calls.h`, `src/ast.h` | **~180** | **1.5–4× runtime speedup** on parameterized kernels (CSV delimiters, HTTP route patterns, SIMD `ByteSet`, TLA+ `idbits`) via constant folding + BCE/Z3 + `simd fn`. |
| **5** | Struct-field & file-scope `const if` | `src/parser.h`, `src/typecheck_types.h` | **~120** | Clean zero-byte OS/platform fields (`http_io` Windows/Linux/macOS) and zero-cost debug/metrics fields in `soa struct`. |
| **6** | Signature-level `const requires` (`#modify` lite) | `src/parser.h`, `src/typecheck_calls.h` | **~100** | Clean call-site generic constraint errors without AST-rewriting complexity. |
| **7** | Stage 1 `decl_layouts` table | [src/comptime.h](../../src/comptime.h), [stdlib/comptime.goose](../../stdlib/comptime.goose) | **~80** | Compile-time cache-line/padding/C-ABI lints for `soa struct`, `sqlite`, and `http_io`. |
| **8** | `build.goose` auto-dep discovery + parallel target runner | [stdlib/build.goose](../../stdlib/build.goose) | **~150** | True single-command Goose builds (TLA+ + native + WASM + `--verdict` tests) with zero CMake/Make. |

---

## 6. Bottom Line

Goose doesn't need to chase Jai's full AST-mutating macro machinery — it already beat Jai on **determinism, caching, native JIT speed, and safety**. Closing just **four crisp gaps** — **(1) bridging `@note` + types + `sizeof`/`offsetof` into `const for`**, **(2) `const` value-parameter specialization (`#bake_arguments`)**, **(3) batching `#run` into a single JIT pass**, and **(4) struct/file-scope `const if`** (plus the 20-line `@must_use` check on `CallEdgeRow.discarded`!) — delivers **90% of Jai's remaining simplification and speedup superpowers** for roughly **~600 LOC total** and **zero new keywords**.
