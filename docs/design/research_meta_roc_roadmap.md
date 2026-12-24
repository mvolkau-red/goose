# Metaprogramming Beyond Jai & Roc-Inspired Ergonomics: Unified Roadmap

Status: architectural blueprint (2026-12-03). Synthesizes and reconciles
[research_metaprogramming.md](research_metaprogramming.md),
[research_roc.md](research_roc.md),
[research_roc_0_1.md](research_roc_0_1.md),
[research_linear_capability_types.md](research_linear_capability_types.md),
[contracts_smt_comptime.md](contracts_smt_comptime.md),
[research_vx_dst.md](research_vx_dst.md), and
[deficiencies.md](deficiencies.md) into one coherent, minimal roadmap grounded in
Goose's actual compiler pipeline.

---

## 0. Design Thesis: Resolving the Core Tension

Previous research notes exposed a genuine architectural fork:

- **The Jai direction** (`research_metaprogramming.md`) pushes compile-time execution
  (`#run` / `#insert`), typed reflection tables, and compiler hooks for verification,
  instrumentation, and build-as-code.
- **The Roc direction** (`research_roc_0_1.md`) warns against growing three overlapping
  metaprogramming systems (`const for`, generics, and `#run`) and highlights how
  checked purity, platform boundaries, fast warm feedback, and small ergonomic sugars
  deliver high reliability at a fraction of the complexity.

This roadmap resolves the tension with one governing rule:

> **`const for` + static dispatch (`stdlib/derive.goose`) owns type-directed code
> generation. `#run` + staged read-only reflection owns whole-program inspection,
> external schemas/specs, build orchestration, and declarative instrumentation.**

Neither mechanism duplicates the other. Both rest on the same small core already in
Goose: flat value memory, monomorphized specializations, inferred `pure fn`,
`soa struct` tables, `--audit`, `own`/`sealed` types, and the embedded TinyCC JIT.

### Grounding in Goose's Actual Pipeline

Every feature in this roadmap hooks into an existing phase boundary of `src/main.cpp`
with zero phase inversions and no re-entrant mutable-AST message loops:

```text
  Source + #import_file
         │
         ▼
  1. Lexer & Parser (lexer.h, parser.h)
     └─► Stage 0 Comptime (#insert #run, #run baked values, pre-res decl_* tables)
         │
         ▼
  2. Name Resolution (resolve.h)
         │
         ▼
  3. Typechecker (typecheck*.h)
     └─► Monomorphization, roots/lifetimes, const for/if/assert, own/sealed
         │
         ▼
  4. ParCheck (par.h) ──► 5. Purity (purity.h) ──► AuditReport (--audit)
         │
         ├──► Stage 1 Reflection Export (read-only flat SoA tables, lazy)
         │       ├──► Stage 2 Checks & Lints (#check #run, read-only diagnostics)
         │       └──► Stage 3 Declarative Edits (insert/wrap/clause, max 1 re-check)
         │            └──► AST Codemods (goose fix: non-overlapping source edits)
         ▼
  6. ContractProver::Snapshot ──► 7. Optimizer (optimize*.h) ──► 8. BCE (bce.h)
         │
         ▼
  9. Z3 ContractProver::Run (z3prove.h) / --contracts-prop (propgen.h)
         │
         ▼
 10. CodeGen (codegen*.h, identical-body folding)
         ├──► TinyCC JIT (jit.h) — goose run, cached script runs, #run
         └──► AOT C Compiler (build.h) — goose build, build.goose DAG
```

---

## 1. Staged Metaprogramming Architecture (Beyond Jai, Without Chaos)

Jai proved that writing build scripts, linters, and generators in the language itself
eliminates an entire tier of fragile external tooling. Its failure modes are equally
well documented: arbitrary ambient I/O during compilation breaks caching and supply-chain
safety; exposing internal `Code_Node*` layouts ties metaprograms to compiler versions;
and mutating ASTs mid-`TYPECHECKED` message loop causes re-entrant fixpoint bugs.

Goose goes beyond Jai by replacing an unbounded mutable message loop with **four
strictly ordered stages**, a **versioned flat SoA reflection ABI**, and **explicit
compile-time authority**.

### 1.1 The Four Stages

| Stage | Pipeline Point | Sees | Can Produce | Status |
|---|---|---|---|---|
| **Stage 0: Syntax & Baked Data** | Parse (`ParseRunDirective`) | `#import_file` bytes, pre-resolution `comptime.decl_*` tables | Spliced Goose text (`#insert #run`), static data (`#run` value), `comptime.fail` | **Built** (`src/comptime.h`, `stdlib/comptime.goose`); needs deterministic step quota & `gensym` |
| **Stage 1: Typed Reflection Tables** | Post-Purity / pre-Optimizer (lazy) | Read-only flat SoA tables of resolved types, layouts, functions, call graph, effects, contracts, and typed bodies | Read-only queries (`stdlib/comptime.goose` v2 tables) | **Planned** (Phase 2) |
| **Stage 2: Verification & Build-as-Code** | Post-Stage 1 (`#check #run`) & standalone `build.goose` | Stage 1 tables (for checks); explicit `Build` DAG handle (for `build.goose`) | Diagnostics (`error`/`warn`/`note`), contract clauses (`ct_add_requires`/`ensures`), build DAG steps | **Planned** (Phases 3 & 4) |
| **Stage 3: Instrumentation & Codemods** | Pre-Optimizer (single edit pass) & `goose fix` | Stage 1 tables + CFG/node IDs | Declarative insertion/wrap hooks (coverage, tracing, fault injection, V2/V4 mutants); byte-range `SourceEdit` migrations | **Planned** (Phase 5) |

#### Stage 0: Hardening What Exists
Stage 0 is already operational (`#insert #run` at file/statement/expression scope,
`#run` baked static values via `B_CT_BAKE` -> `__baked<T>(id)`, `comptime-generated/`
files, `//#line` source maps, `GOOSE_HOME/comptime` cache, `--comptime-strict`,
`--comptime-pure`). Four targeted fixes make Stage 0 rock-solid:

1. **Deterministic step budget (fixes recursion blind spot).** Replace the wall-clock
   check in `GS_CT_TICK` with an integer step counter incremented on loop back-edges
   *and* function entries (`--comptime-steps N`, default e.g. `100_000_000`). Same code
   gives the same pass/fail verdict on a fast desktop and a loaded CI runner, and
   infinite recursion without loops terminates cleanly instead of hitting the OS stack
   guard.
2. **Hygiene helpers for emitted text.** Add `comptime.gensym(prefix)` (monotonic per
   `#run` directive) and optional `#placeholder` / declared-output checks so generated
   identifiers never silently shadow user locals.
3. **Lightweight notes/attributes (`@note` / `@tag(...)`).** Allow attaching plain
   compile-time metadata tags to structs, fields, enums, and functions (stored as
   strings/key-values in `Ast`, zero runtime representation). Both `const for`
   (`notes<T, A>`) and Stage 1 tables read them.
4. **Pure constant global baking (middle path on implicit comptime).** Following
   `research_roc_0_1.md` §3.3, keep `#run` explicit for arbitrary computation, while
   allowing `const` globals initialized by calls to `pure fn`s with constant arguments
   to be evaluated automatically within a small step budget. No arbitrary expression
   auto-evaluation, no binary-bloat surprises.

#### Stage 1: Typed Declaration & Body Reflection (Flat SoA Tables)
Because TinyCC runs comptime programs natively inside the compiler process, Goose
**never** exposes internal C++ `Node*`, `Type*`, or `FnSpec*` pointers. Instead, the
compiler builds read-only, versioned, little-endian flat tables—extending the exact
`ComptimeDecl` + `DeclStr` string-pool + `from_bytes` mechanism already in
`src/comptime.h` and `stdlib/comptime.goose`:

```goose
// stdlib/comptime.goose (Stage 1 extension — flat SoA rows, integer IDs, zero pointers)
soa struct TypeRow {
    name: DeclStr,
    kind: u8,         // scalar, struct, soa_struct, root_struct, enum, array, slice, ref, own
    size_class: u8,   // fixed, variable, grow_only, grow_shrink, root
    flags: u16,       // FLAT, SEALED, GENERIC_INST, ...
    size: i64,
    align: i64,
    elem_type: i32,   // -1 if none
    member_off: i32,  // range into field_rows / variant_rows
    member_len: i32,
}

soa struct FnRow {
    name: DeclStr,
    file: DeclStr,
    line: i32,
    flags: u32,       // DECL_* bits + INFERRED_PURE + TRUSTED + REACHES_EXTERN
    param_off: i32,
    param_len: i32,
    ret_off: i32,
    ret_len: i32,
    clause_off: i32,
    clause_len: i32,
    body_off: i32,    // range into BodyNodeRow (-1 for extern)
    body_len: i32,
}

soa struct CallEdgeRow { caller_fn: i32, callee_fn: i32, node_id: i32, line: i32 }
soa struct EffectRow   { fn_id: i32, kind: u8, target_sym: i32 } // writes_global, writes_param, extern_call
soa struct BodyNodeRow { kind: u16, flags: u16, type_id: i32, parent: i32, first_child: i32, next_sibling: i32, sym_id: i32, line: i32 }
```

Key architectural properties:
- **Lazy materialization.** Tables are only serialized when a `#check #run` or Stage 3
  hook actually requests them (`gs_ct_table(which)`). Programs without Stage 1 hooks
  pay **0 ms**.
- **Granular cache keys.** `BodyNodeRow` is keyed separately from `TypeRow`/`FnRow`/
  `CallEdgeRow`/`EffectRow`. A lint checking only module effects or API signatures
  hashes only the signature/effect tables, so editing a function body without changing
  its effects hits the cache.
- **SoA dogfooding.** Using Goose's own `soa struct` arrays for the reflection tables
  means scanning all `flags` or `kind` fields across thousands of nodes is a tight
  linear scan over a single contiguous column.

#### Stage 2: Compile-Time Verification, Lints & Build-as-Code

**Compile-time verification hooks (`#check #run f();`).**
A `#check #run` directive runs after Purity (and optionally after BCE) with read-only
access to Stage 1 tables. It cannot emit arbitrary top-level declarations (preventing
the Jai re-typechecking cascade), but it can:
1. Emit compiler-native diagnostics: `comptime.error(msg, file, line)`,
   `comptime.warn(msg, file, line)`, `comptime.note(msg, file, line)`.
2. Attach contract clauses to existing functions: `comptime.add_requires(fn_id, expr_src)`
   and `comptime.add_ensures(fn_id, expr_src)`. Clauses are parsed in the target
   function's scope and handed to the trusted Z3/BCE/runtime contract pipeline—never
   exposing Z3 solver handles (preserving Lean's trusted-kernel principle: a buggy
   metaprogram can propose stronger obligations, never forge a proof).

Immediate real-world checks written as ordinary Goose libraries (zero compiler C++):
- **Must-use lint:** reject ignored `bool` return values on annotated `@must_use`
  functions (such as bounded `qput`), catching silent dropped-message bugs at compile
  time.
- **Module effect / architecture policies:** walk `CallEdgeRow` + `EffectRow` to enforce
  Nim-style `forbids` rules ("domain modules reach no `extern fn`", "worker entrypoints
  never call UI/graphics modules", "hot-loop module calls no `alloc`/resizing helpers").
- **Protocol & API checks:** verify paired resource calls, enforce assertion density, or
  compute public API diffs for semantic versioning (`goose bump`).

**Build-as-code (`build.goose`).**
Instead of making in-source `#run` spawn subprocesses or manage multi-binary workspaces
(Jai's most chaotic corner), workspace builds live in a conventional `build.goose`
executed by `goose build` (when present) via TinyCC:
- `build.goose` constructs an explicit, content-addressed **DAG of build steps**
  (Zig's `build.zig` insight, written in Goose): compile targets, generate schemas into
  the build directory, run `goose test` / `--contracts-prop` / `goose sim`, package
  artifacts, and declare native C sidecars—superseding static `.build` sidecar files
  when dynamic logic is needed.
- Because `build.goose` is explicit workspace orchestration rather than hidden inside
  `goose check` or `goose lsp`, editors stay fast and safe, while multi-target projects
  gain full programmatic builds with zero external build tools (no Make, CMake, or
  Python glue required for Goose projects).

#### Stage 3: Structured Instrumentation & Version-to-Version Codemods

**Declarative instrumentation (no in-place AST rewriting).**
Rather than letting metaprograms mutate AST pointers mid-compilation, Stage 3 exposes a
small, composable **edit list** collected after Stage 1 and lowered in one deterministic
pass before the Optimizer:
- `comptime.insert_before(node_id, stmt_src)` / `comptime.insert_after(node_id, stmt_src)`
- `comptime.wrap_fn(fn_id, prologue_src, epilogue_src)`
- `comptime.register_mutant(node_id, replacement_src, label)` (feeds domain-specific
  mutants directly into V2 `--contracts-mutate` and V3 kill matrices)

All inserted fragments are parsed in the target scope, typechecked once (hard cap: 1
re-check pass, never an unbounded loop), and written to `comptime-generated/` with
`//#line` maps so stack traces and debuggers stay legible. This unlocks:
- Zero-compiler-change branch/line coverage and **V4 check fire counters** (measuring
  which kept checks are reached and fired under test/simulation).
- Automatic profiling/tracing spans on functions marked `@trace`.
- Automatic fault-injection probes (`sim_fault`) for `goose sim`.

**Version-to-version AST migration codemods (`goose fix`).**
A special driver verb `goose fix --codemod migrate.goose <files>` runs a Stage 1
metaprogram that inspects resolved types, calls, and symbol IDs, and emits structured
source edits:

```goose
struct SourceEdit { file: u8[>..], start_byte: i64, end_byte: i64, replacement: u8[>..] }
```

The compiler verifies that all emitted byte ranges are in bounds and non-overlapping,
applies them atomically, and formats touched files with `goose format`. Because the
codemod reads Stage 1 *typed* tables, migrations like `reusable[]` -> `slice_pool<T>`
or deprecated overload renames act only on matching types and never corrupt comments,
strings, or shadowed identifiers.

### 1.2 Determinism, Caching & Safety Ladder (Improving on Jai)

Native code inside the compiler cannot be OS-sandboxed by TinyCC alone; honesty about
the trust model is essential. Goose establishes a clear **three-tier compile-time
authority ladder** reusing `Purity`, `#import_file`, and `ComptimeEnv`:

| Tier | How Selected | Allowed Operations | Cache Guarantee | Editor (`goose lsp`) Safe? |
|---|---|---|---|---|
| **Tier 1: Pure** | `pure fn` generator or `--comptime-pure` (default for dependencies) | Pure Goose + `comptime.*` hooks + `#import_file` byte slices | **Complete** content-addressed key (source + compiler + `#import_file` hashes + queried table hashes) | **Yes** (may run cached or even on-demand under low step budget) |
| **Tier 2: Declared** | `#import_file` / `dir("...")` host grant + `--comptime-strict` | Tier 1 + host-checked `ct_read(dir_cap, relpath)` inside granted directory; ambient `extern` refused by `Purity` | **Complete** for all host-mediated reads (path traversal rejected, every read hashed into key) | **Cache-only** (never executes automatically in LSP) |
| **Tier 3: Build Host** | `build.goose` or explicit `--comptime-unsafe` | Full `os` / process / build-dir writes via explicit `Build` handle | Explicit step inputs/outputs declared on the build DAG | **Never** run by `goose check` or `goose lsp` |

Default policy for third-party packages (`packages.md`): packages compile under
**Tier 1 (`--comptime-pure`)** unless the root project explicitly grants `--comptime-strict`
or lists an input file. A dependency cannot silently read `~/.ssh`, touch the network,
or spawn shell commands during `goose check`.

### 1.3 Opening to the Scripting World

Goose already embeds TinyCC (`goose run`) and ships `std`, `os`, `json`, `dust`, `csv`,
`regex`, `base64`, `binary`, and `derive` in `stdlib/`. Three small additions turn
Goose into a genuine, fearless replacement for Python/bash glue scripts—with native
speed, static types, and zero runtime install:

1. **Shebang & cached script execution.**
   - Ignore a leading `#!...` line in `lexer.h` so `#!/usr/bin/env -S goose run` works
     directly on Unix and Git Bash.
   - Cache compiled script artifacts under `GOOSE_HOME/scripts/<source+import+version hash>`:
     either a fast-linked native binary (built once in the background or on first run) or
     serialized TinyCC/C cache, cutting repeat `goose run script.goose` startup from full
     re-parse/re-compile down to ~5–15 ms.
2. **Zero-boilerplate scripting stdlib over `derive.goose`.**
   - `cli::parse<Args>(os::args()) -> Args, bool`: derives flags, short aliases, types,
     defaults (reusing struct field defaults), and `--help` output from `fields<Args>` +
     optional `@doc("...")` notes—zero runtime reflection, zero hand-written arg loops.
   - `json::read<T>`, `dust::read<T>`, `csv::read<T>`: already built on `derive.goose`
     for `json`/`dust`; extend `csv` to the same format-type protocol so scripts stream
     structured data directly into flat structs with zero intermediate DOM trees.
   - `os::exec` (capture stdout/stderr/exit code safely with argument arrays, no shell
     injection) + ergonomic path helpers (`path::join`, `path::walk`, `path::glob`).
   - Blocking `tcp` + thin `http::get`/`http::post`/`http::serve` built directly on
     upstream's `net` module (consistent with `plans_for_thought.md` and
     `research_net_tina.md`: simple blocking I/O for scripts and single-hub servers,
     no async runtime complexity).
3. **Inline `#run` recipes in single-file scripts.**
   - A 40-line script can bake a lookup table (`let LUT = #run build_lut();`), validate a
     regex literal at compile time, or embed a schema via `#import_file` with zero build
     system at all.

---

## 2. Roc-Inspired Ergonomics & Platform Boundary (Goose Idioms)

Roc achieves remarkable safety, testability, and approachability through two pillars:
(1) strict separation of pure application logic from effectful host platforms, and
(2) low-ceremony everyday syntax (`?`/`??`, pattern matching, static dispatch, `expect`).
Goose can achieve the **same practical guarantees** using its own value-oriented,
imperative primitives—without adding a Hindley-Milner effect system, refcounting, or
hidden heap allocations.

### 2.1 Explicit Platform & Capability Boundary (Zero Effect-System Bloat)

Roc forbids FFI in application code and routes all I/O through a host platform. In
Goose, the same boundary emerges cleanly by composing four existing/planned pieces:

1. **`pure fn` (built, `src/purity.h`)** separates pure computation from side effects
   with whole-program call-graph inference. Pure modules require zero annotations on
   internal helpers and can be checked by a single module-level policy.
2. **`--audit` (built, `AuditReport`) + policy enforcement** reports every `extern fn`
   and `trusted fn` reachable per module. Adding `--audit-allow <policy>` (or a Stage 2
   `#check #run` policy) enforces Roc's supply-chain guarantee: *"only modules in
   `platform/` may call `extern fn`; every application and library module must reach
   zero `extern`s."*
3. **Unforgeable capability tokens via `own` + `sealed` fields**
   (`research_linear_capability_types.md`, `ownership.md`):
   - A capability is an ordinary struct with a `sealed` field constructed only by
     `trusted fn`s inside the platform/runtime module:

     ```goose
     // stdlib/cap.goose (platform boundary)
     struct Fs    { sealed handle: i64 }
     struct Net   { sealed handle: i64 }
     struct Clock { sealed handle: i64 }
     struct Rng   { sealed handle: i64 }
     root struct RootCap { sealed fs: Fs, sealed net: Net, sealed clock: Clock, sealed rng: Rng }
     ```

   - **Narrowing** (`fs.subdir("data/") -> Fs`) creates a scoped child capability with
     path confinement checked at the boundary.
   - **Zero-breakage opt-in:** simple scripts keep `fn main()` with ambient `os::*`.
     Applications opting into the platform boundary declare `fn main(caps: own RootCap)`
     (or enforce via `--audit-policy` that application modules never import `os` directly,
     receiving `fs: Fs&`, `clock: Clock&`, `rng: Rng&` instead).
4. **Direct bridge to Deterministic Simulation Testing (`goose sim`).**
   - Because all external effects enter through capability tokens (`Fs&`, `Net&`,
     `Clock&`, `Rng&`) and share-nothing worker mailboxes/queues (`mput`/`qput`), swapping
     the real OS platform for the deterministic simulator runtime (`research_vx_dst.md`)
     requires **zero changes to application logic**:
     - `Clock&` reads virtual discrete-event time (jumps instantly across sleeps/timeouts).
     - `Rng&` draws from the simulator's single seed (byte-for-byte replayable).
     - `Fs&` / `Net&` route through in-memory fault-injecting models (torn appends,
       atomic rename crashes, dropped/reordered packets, full-queue refusals).
     - Swarm testing varies active fault masks per seed; **V4 fire counters** prove every
       kept contract check actually fires under fault; shrinking minimizes failing seeds.
   - Result: Roc's platform isolation *and* TigerBeetle/FoundationDB-style DST, powered
     by plain structs, `sealed` fields, `pure fn`, and `--audit`.

### 2.2 Inference & Fearless Ergonomics

Goose's local type inference and per-instantiation checking are a feature, not a
limitation: they keep compile times fast (0.32 s front-end) and error messages anchored
at concrete call chains. The goal is **removing ceremony where local types are already
known**, without adopting global Hindley-Milner unification or open structural unions.

#### 1. Richer Pattern Matching (`match`)
Currently (`goose_spec.md` §8.1), `match` supports ADT variants (flat payload binder),
integer constants/ranges (`1..10`), and `const for`/`const if` arms. Six compact
extensions make `match` expressive enough for compilers, parsers, protocol handlers, and
scripts—all compiling to straight-line tag/length/value checks that BCE already
understands:

| Extension | Example | Lowering & Safety Rule |
|---|---|---|
| **Struct & nested variant destructuring** | `Circle { r, .. } =>`, `Some(Pair { a: 0, b }) =>` | Copy vs `&`-binder stays explicit (`&Circle { r } =>` on variable-mode ADTs). No hidden copies. |
| **Multi-value scrutinee matching** | `match a, b { (0, _) => ..., (x, y) => ... }` | Matches Goose's native multi-returns (`match parse(s) { (v, true) => v, (_, false) => 0 }`) without adding a tuple type! |
| **Slice prefix/length patterns** | `match args { [] => ..., ["run", file, ..rest] => ..., [a, b] => ... }` | Compiles to `.len` comparisons + sub-slices (`args[2..]`); BCE elides every element check automatically. |
| **Interpolated string capture patterns** | `match line { "GET {path} HTTP/{ver}" => ..., "err:{msg}" => ..., "{k}={v}" => ... }` | Zero-copy `u8[:]` slice bindings lowered to prefix/suffix `memcmp` + delimiter `find_byte`/`find_bytes` (reusing `gs_scan_any` / `byte_mask64`). Each `{var}` captures up to the next literal delimiter (non-backtracking left-to-right; adjacent `{a}{b}` without a literal separator is a compile error, and `{_}` discards). Optional typed parse suffix or follow-up `if` guard (e.g. `"port={p}" if parse_i64(p) ...`). Zero allocations, zero regex engine, zero new keywords. |
| **Match guards** | `Val x if x > 0 => ...` | Guarded arms do not count toward exhaustiveness; `_` or an unguarded fallback remains required. |
| **Inclusive ranges** | `0..=255 =>`, `'a'..='z' =>` | Extends existing integer range exhaustiveness/overlap checker (handles `i64.max`/`u64.max` cleanly without overflow). |

#### 2. Zero-Ceremony Error & Optional Propagation (`?` and `??`)
Today (`goose_spec.md` §6.7), `e?` and `a ?? d` work only on `(T, bool)` multi-returns
via ~50 lines of parser desugaring. Extend the same zero-cost desugaring to cover all
three idiomatic Goose failure shapes:

- **Optionals (`T?`):** `let user = find_user(id)?;` (early-returns `null` if enclosing
  function returns `U?`, or `default, false` if it returns `U, bool`); `find_user(id) ?? guest`.
- **Two-variant Result-shaped ADTs (`Ok`/`Err` or `-> T, E` multi-returns):**
  `let cfg = load_config(path)?;` propagates `Err e` unchanged, and
  `let n = parse_int(s) ? |e| AppErr.BadPort { msg: e };` (or `parse_int(s) ? AppErr.BadPort`)
  remaps the error inline—matching Roc's `?` / `? Tag` / `??` ergonomics while keeping
  closed nominal ADTs and single-branch tag checks.
- **Keep `return E from f`** for deep multi-frame exits (`goose_spec.md` §7.9); `?`
  handles the 90% single-frame propagation case.

#### 3. Local Functions, Closures & Trailing Blocks Without a Performance Cliff
In Goose, trailing blocks and nested functions never allocate on the heap and never use
indirect calls. To make functional-style scripting and data pipelines truly fearless,
close the remaining optimization and inference gaps identified in `research_roc.md`:

- **Capture-mode inference:** pass read-only captured scalars by value (`T`, not `T*`)
  and mark mutable pointer captures `restrict` (Goose's root analysis already proves
  distinct locals do not alias). Fixes reload stalls in recursive walkers and `par for`.
- **Selective environment packing:** when free variables + params exceed register budget
  (>4 on Win64 / >6 on SysV), pack captures into one environment struct (reusing
  `par for`'s `gs_parenv_N` codegen).
- **Structural block deduplication:** canonical-hash identical trailing-block bodies so
  repeated `sort(xs) { a, b => a.k < b.k }` sites share one specialization—directly
  attacking C code size and `cc` compile time.
- **Ergonomic return & block inference:** allow omitted return types to unify across
  all non-diverging return paths (not only the first return checked, e.g., `return null`
  followed by `return &val` infers `T&?`), and allow shorthand `it` / multi-arg `{ a, b => ... }`
  uniformly across stdlib combinators.

#### 4. `derive`, `default` & Struct Update Ergonomics
- **Zero-boilerplate `hash<T>`:** provide `hash_fields<T>` over `fields<T>` as the
  default fallback in `stdlib/dictionary.goose` when no custom `hash` overload exists.
- **Note-driven `@derive(...)`:** `@derive(json, dust, cli)` expands via existing
  `derive.goose` forwarding one-liners (`fn ::read_value<F>...`), eliminating even the
  2-line opt-in boilerplate while keeping full opt-in control for nominal types whose
  semantics differ from structural layout (Roc's `1/2 == 2/4` insight).
- **Functional struct update (`Point { x: 10, ..base }`):** copies unspecified fields
  from `base` in declaration order (pure parser/TC sugar, works seamlessly with
  `default` field initializers and immutable `let` config values).

#### 5. Built-in `expect` & Compile-Time Literal Checkers
- **Roc-style `expect`:**
  - Top-level `expect expr;` — if `expr` is pure and constant, evaluated at compile time
    (failing the build immediately); otherwise registered as a cached test case under
    `goose test` (keyed by hash of generated C, matching upstream PR 455).
  - Inline `expect expr;` — non-fatal diagnostic in debug/test runs (reports actual
    values and continues), stripped in release builds or whenever Z3 proves it.
  - Pair with `sometimes(expr)` in `goose sim` for V4 reachability assertions.
- **Compile-time literal validation (`@const_check` on `pure fn`):**
  - Any call to a `@const_check pure fn` whose arguments are all compile-time constants
    runs at compile time via Stage 0 `#run` (e.g., `regex::compile("[a-z+")`,
    format templates, SQL/HTML template fragments). A failure calls `comptime.fail` and
    becomes a compile error at the literal's exact source location, while runtime
    arguments fall through to the ordinary runtime function with zero syntax change.

---

## 3. Coherence Check: Zero Bloat

### 3.1 Primitive Reuse Matrix

Every major capability in this roadmap is assembled from primitives Goose already has
(or is already merging), rather than introducing parallel subsystems:

| Roadmap Capability | Reuses Existing Goose Primitive | New Compiler Surface |
|---|---|---|
| Stage 1 reflection tables | `soa struct`, `DeclStr` pool, `from_bytes`, `gs_ct_table` (`src/comptime.h`) | Read-only serializer for resolved `Ast`/`Purity`/`BCE` tables |
| Stage 2 lints & policies | `comptime.fail`, `Purity`, `ComputeEffects`, `AuditReport` | `#check #run` hook point + `warn`/`note` severities |
| Stage 2 contract injection | `IfExpr::contract`, `ContractProver` (`z3prove.h`) | `ct_add_requires`/`ct_add_ensures` source-text queue |
| Stage 3 instrumentation & V4 | `Node::origin`, `comptime-generated/`, `//#line`, `--contracts-mutate` | Pre-Optimizer single-pass edit list (`insert_before`/`wrap_fn`) |
| Stage 3 AST codemods | Stage 1 tables + `goose format` | `goose fix` driver applying non-overlapping byte `SourceEdit`s |
| Comptime sandboxing | `pure fn`, `--comptime-pure`, `#import_file`, `--comptime-strict` | Deterministic step counter + `dir("...")` host grant |
| Roc platform boundary & DST | `pure fn`, `--audit`, `own` + `sealed` fields, share-nothing workers | `--audit-policy`, `stdlib/cap.goose`, `goose sim` baton runtime |
| Scripting & CLI/JSON/DUST/CSV | `goose run` (TinyCC), `const for`, `stdlib/derive.goose`, field defaults | Shebang skip, script cache, `stdlib/cli.goose`, `os::exec` |
| Richer `match`, `?`/`??`, `..base` | Existing `match` lowering, §6.7 parser desugar, BCE length checks | Parser/TC extensions only; zero new runtime/codegen concepts |
| `expect` & property testing | `--contracts-prop` (`propgen.h`), Stage 0 `#run`, `goose test` | `expect` keyword/directive + C-hash test cache |

### 3.2 Keyword Budget (Near Zero)

- **New reserved keywords: 0.**
- **Contextual directives / tokens (at most 3):**
  1. `@name` / `@name(...)` lightweight notes on declarations (unifies `@derive`,
     `@must_use`, `@const_check`, `@trace`, `@doc`, and user Stage 2 lint tags into one
     syntax instead of adding a keyword per feature).
  2. `#check` (contextual directive alongside existing `#insert`, `#run`, `#import`,
     `#import_file`).
  3. `expect` (contextual at top-level or statement head, like `guard` / `defer`).
- Everything else reuses existing tokens (`pure`, `own`, `sealed`, `const for`, `match`,
  `if`, `..`, `..=`, `?`, `??`).

### 3.3 Explicit Non-Goals (What We Will Not Build)

1. **No mutable AST pointer API or Jai-style re-entrant `TYPECHECKED` message loops.**
   Flat read-only SoA tables + one bounded declarative edit pass eliminate compiler-ABI
   fragility and fixpoint chaos.
2. **No Hindley-Milner whole-program inference or open structural tag/record unions.**
   Closed nominal ADTs and local inference keep layout predictable, exhaustiveness
   simple, and error locations sharp.
3. **No Perceus reference counting, GC, or escaping heap closures / lambda-set inference.**
   Goose's data stacks and non-escaping static function values are already faster and
   simpler.
4. **No user-defined syntax extensions / hygienic token macros.**
   Code remains readable without executing arbitrary DSL parsers (`C3`'s regret).
5. **No raw Z3 handles exposed to metaprograms.**
   Metaprograms propose clauses as source text; the trusted prover verifies them.
6. **No implicit arbitrary-expression compile-time execution.**
   Only explicit `#run` (and step-bounded pure constant globals / `@const_check`
   literals) run at compile time.

---

## 4. Phased Implementation Plan & Compile-Time Cost Budget

### Compile-Time & Runtime Cost Budget

Goose's front-end is ~0.32 s while C compilation (`cc`) takes ~11.8 s on ~30k C lines
(`bench/compile_cost.json`). Every phase must respect these hard budgets:

- **Zero-use overhead:** **+0 ms** front-end time and **byte-identical generated C**
  for programs that do not use a new feature.
- **Warm edit-check loop (`goose check`):** target **<50 ms** on typical modules;
  cached `#run` / `#check #run` hits must stay **<15 ms** total.
- **C-size budget:** capture-by-value + structural block deduplication should **reduce**
  emitted C lines by **≥15%** on HOF-heavy codebases, offsetting any C emitted by
  Stage 3 instrumentation or `derive`.
- **Deterministic comptime bound:** every `#run` / `#check #run` enforces an integer
  step counter (`--comptime-steps`), never wall-clock jitter.

### Phased Vertical Slices

| Phase | Milestone (Smallest Vertical Slice) | Dependencies | Primary Touchpoints | Measurable Success Criteria |
|---|---|---|---|---|
| **M1: Fearless Everyday Ergonomics & Fast Local Functions** | (a) `?`/`??` extended to `T?`, Result ADTs, and `? Tag` remap; (b) `match` guards, `..=`, struct destructuring, multi-value, slice & interpolated string capture (`"GET {path} HTTP/{ver}"`) patterns; (c) read-only captures by value + `restrict` + structural block dedup; (d) `hash_fields<T>` fallback + `..base` struct update. | None (builds on `main`) | `parser.h`, `typecheck*.h`, `codegen*.h`, `stdlib/dictionary.goose` | `par x1` vs plain `for` gap drops from 1.5x to **<1.1x**; recursive nested-fn loads/call match top-level fn in `objdump`; ≥15% C-line drop on HOF-heavy benchmarks; 0 ms regression on plain code. |
| **M2: Scripting Fast-Path & Stage 0 Comptime Hardening** | (a) Shebang `#!` skip + `GOOSE_HOME/scripts` compiled-script cache; (b) `stdlib/cli.goose` (over `derive`/`fields<T>`), `csv` derive, `os::exec`; (c) deterministic step counter (loops + fn entries) replacing wall-clock `GS_CT_TICK`; (d) `comptime.gensym`, lightweight `@note` metadata, and `@const_check` literal validation (`regex`). | M1 (field defaults & `?` for clean scripts) | `lexer.h`, `comptime.h`, `jit.h`, `main.cpp`, `stdlib/comptime.goose`, `stdlib/cli.goose`, `stdlib/regex.goose` | Repeat `goose run script.goose` startup **<15 ms**; malformed literal `regex::compile` becomes compile error; infinite-recursion `#run` aborts deterministically at exact step count; `#run` cache hit stays 8–12 ms. |
| **M3: Explicit Platform Boundary & Deterministic Simulation (`goose sim`)** | (a) Merge `own` + enforce `sealed` field-write rule; (b) `--audit-policy` (restrict `extern`/`trusted` to designated platform modules) + `stdlib/cap.goose` (`RootCap`, `Fs`, `Clock`, `Rng`, `Net`); (c) host-checked `dir("...")` capability for Tier 2 `#run`; (d) `goose sim` baton scheduler + virtual clock + seeded faults + `expect` + V4 fire counters. | M2 (`@note`, step budget) | `typecheck_own.h`, `purity.h`, `main.cpp`, `comptime.h`, `src/runtime/runtime_sim.h`, `stdlib/cap.goose` | Forged capability or unpermitted module `extern` fails compile; Tier 2 `#run` path traversal refused & reads hashed into key; `goose sim` replays failing multi-worker seeds byte-for-byte (2x hash self-check); V4 reports reached/fired counts per kept check. |
| **M4: Stage 1 Typed Reflection Tables & Stage 2 Verification / `build.goose`** | (a) Lazy Stage 1 flat SoA tables (`TypeRow`, `FnRow`, `CallEdgeRow`, `EffectRow`, `BodyNodeRow`) via `gs_ct_table`; (b) `#check #run` post-Purity hook with `error`/`warn`/`note` and `ct_add_requires`/`ct_add_ensures`; (c) ship 3 built-in stdlib checks (`@must_use`, module effect `forbids`, API semver diff); (d) `build.goose` DAG runner with content-addressed step cache. | M2 (`@note`), M3 (`own`/`sealed`, `--audit-policy`) | `comptime.h`, `purity.h`, `bce.h`, `main.cpp`, `build.h`, `stdlib/comptime.goose`, `stdlib/build.goose` | 0 ms overhead when no `#check #run` is present; Stage 1 table export **<10 ms** for 10k-line program; unchecked `qput` caught by a <80-line Goose `@must_use` check; `build.goose` builds multi-target repo with 100% cache hit on no-op rebuild. |
| **M5: Stage 3 Declarative Instrumentation & Typed AST Codemods (`goose fix`)** | (a) Pre-Optimizer single-pass edit list (`insert_before`, `wrap_fn`, `register_mutant`) with hard cap of 1 re-check pass; (b) coverage/tracing and V2/V4 domain mutant plugins built in pure Goose; (c) `goose fix --codemod` applying validated non-overlapping `SourceEdit`s + `goose format`. | M4 (Stage 1 `BodyNodeRow` & `CallEdgeRow`) | `comptime.h`, `typecheck*.h`, `z3prove.h`, `main.cpp`, `stdlib/comptime.goose` | Instrumentation pass adds **<5%** to compile time when enabled and 0% when off; V4 coverage & `@trace` work with zero compiler C++ changes; reference codemod migrates `reusable` -> `slot_pool` cleanly across test fixtures and passes `--roundtrip`. |

### Sequencing Rationale
- **M1 and M2 first** deliver immediate daily developer joy (scripting speed, pattern
  matching, `?`/`??`, faster closures, compile-time regex checks) while keeping the
  compiler smaller and faster before adding reflection surfaces.
- **M3 before M4** locks down trust boundaries (`own`/`sealed`, `--audit-policy`,
  Tier 1/2 comptime authority) *before* exposing rich Stage 1 reflection and `build.goose`,
  preventing Jai's ambient-I/O sprawl from taking root.
- **M4 before M5** validates that read-only Stage 1 tables + Stage 2 diagnostics cover
  80% of real metaprogramming needs before introducing Stage 3 code-injection edits.
