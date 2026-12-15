# Gfork Comptime Capabilities Reference

> **Status**: Authoritative reference through **Stage 34C ✅ COMPLETE** (strict 4-sigil hygiene, observable unbounded comptime + `--comptime-trace` summary footer, `#comptime(native)`, Stage-1.5 `#insert(whole_program[, produce|assemble]) #run`, Stage-0 C++ const-eval `<0.1 ms` & source-only BLAKE3-256 warm-cache `<0.2 ms`, LSP stale-last-good + disk `comptime-generated/` fallback, progressive 3-level metaprogramming `BUILD_MODE` + `app::wire(...)`, `#config`/`#record`/`#policy`/`#migrate`/`#web::sse`, Stage 2/3 LSP inlay badges `ct_badge`/`ct_badge_sym`, bare qualified pure-fn notes, 20 SoA reflection tables, Stage 32D `#extract`/`#bits`/`#match_expansion` + `#body(i)`, and Stage 34A2 `#align(N)` + transitive `holds_note<T, "name">`).
> **Standing Maintenance Rule**: Whenever a phase adds, modifies, or prunes any `#` comptime directive, `$` template feature, `const` parameter/query, or `stdlib/comptime.goose` API, this document **must** be updated in the same commit.
> **Companion Guides**: [Agent Guide](agents.md) · [llms.txt](llms.txt) · [CLI Flags & Env Reference](gfork_cli_flags.md) · [Verification & Formal Methods](gfork_verification_and_formal.md) · [Mk-Lang Synergy & Pruning Audit](design/research_mk_lang_synergies.md) · [Phases 31+ Roadmap](design/followup_plan_phases31_plus.md)

---

## 1. The 4-Sigil Design Discipline (Phase 31A — Enforced by Parser & LSP)

Gfork enforces a strict, grep-able separation of concerns with **0 new reserved keywords**:

| Sigil / Keyword | Exclusive Domain | Examples | Rule |
| --- | --- | --- | --- |
| **`#`** | **Comptime, codegen, build, layout & target hints** | `#if`, `#for`, `#assert`, `#requires`, `#run`, `#insert #run`, `#check #run`, `#comptime(native)`, `#budget(...)`, `#import_file`, `#import_dir`, `#platform`, `#html`, `#template`, `#hot`, `#cold`, `#inline`, `#gpu::kernel`, `#note` / `#!note` | Everything evaluated or transformed at compile time starts with `#`. |
| **`@`** | **Verification, contracts & formal specifications ONLY** | `@monoid(0)`, `@associative`, `@commutative`, `@must_use`, `@expect`, `@sometimes`, `@spec::model`/`action`/`invariant`/`sometimes`/`temporal`/`refines`, `@history`, `@deadline`, `@weight`, `@prob` | Never used for codegen hints, routes, or templates (migrated off `@` in Phase 31A). |
| **`$`** | **String & template interpolation / control flow** | `"hi ${name}"`, `${=raw}`, `$for`, `$if`, `$else`, `$do { ... }` | Uniform template & interpolation sigil inside `#html` / `#template` / strings. |
| **`const`** | **Immutable values, generic value params & upstream compatibility** | `const N = 64`, `fn f<const GZ: bool>()`, `const if` / `const for` (upstream alias) | Preserves clean merges with upstream `aardappel/goose`; prefer `#if`/`#for`/`#assert`/`#requires` in Gfork code. |

---

## 2. 90/10 Quick-Start Guide

- **90% Everyday Comptime**: `#if` (platform/generic specialization with `TARGET_OS`, `TARGET_ARCH`, `BUILD_DEBUG`, `BUILD_RELEASE`, **`BUILD_MODE`**), `#for` (zero-overhead struct field/enum variant iteration), `#assert` (layout/size/ABI guards like `#assert sizeof<ConnSlot> <= 64`), `#requires` (generic constraints), `const` value params (`<const GZ: bool>`), `#html`/`#template` (`$for`/`$if`/`${x}`), Level-0 `#platform {script,test,build,web}` & Level-1 **`app::wire([plugins...], BUILD_MODE)`**, declarative `#note`/`#!note` (`#config`, `#record`/`#pk`/`#unique`/`#index`/`#cold`, `#policy`, `#migrate`, `#web::get`/`#web::sse`/`#!web::static_text`), and `#import_file` / `#import_dir`.
- **10% Power-User Comptime**: `#insert #run` & `#insert(whole_program[, produce|assemble]) #run` (pure-Goose codegen with `//#line` diagnostics and LSP stale-last-good fallback), `#check #run` Stage-2/3 whole-program policy & instrumentation (`stdlib/checks.goose`, one-way `Synthesize -> Freeze -> Verify` ratchet), `#comptime(native)` + `#budget(...)` + `comptime::progress`/`checkpoint_dir`, and Stage-1 `goose fix --codemod` AST migrations.

---

## 3. Core Comptime Control Flow, Constraints & Constants

| Capability | Syntax & Semantics | Wins | Cost |
| --- | --- | --- | --- |
| **Conditional compilation (`#if`)** | File-scope, struct-field-scope, and statement-scope `#if cond { ... } else #if ... { ... } else { ... }`. Evaluates built-in target/host flags (`TARGET_OS`, `TARGET_ARCH`, `HOST_OS`, `BUILD_DEBUG`), `const` values, and type queries. Dead branches are not typechecked/instantiated. | Zero runtime branch cost; clean cross-platform OS/WASI/SIMD code (e.g., `#if TARGET_OS != "wasi"`) and generic monomorphization. | Dead branches can silently rot on non-tested targets unless CI builds multiple `--target` triples. |
| **Compile-time unrolling (`#for`)** | `#for` over compile-time ranges, struct fields (`fields<T>` with 2-binder `<N, A>` or 3-binder `<N, A, Ty>`), or enum variants. Fully unrolled during specialization. | Zero-allocation, reflection-free generic serializers (`json::write_obj<T>`, `sqlite::query_into<T>`) with exact inlined field access. | Instantiates per-field code for every distinct `T`; large structs expand C function size (mitigated by per-file sharding). |
| **Compile-time assertions (`#assert`)** | Both statement-scope and file-scope (`ast.top_const_asserts`): `#assert sizeof<ConnSlot> <= 64, "exceeds 1 cache line";`. | Enforces cache-line budgets, 0-byte `sealed` witnesses (`#assert sizeof<RxLease> == 0`), and ABI invariants at compile time for 0 runtime bytes. | Fails build if layout changes across targets (e.g., 32-bit WASI vs 64-bit x64) unless gated with `#if`. |
| **Generic constraints (`#requires`)** | Function/struct signature constraint: `fn write_obj<T>(...) #requires is_struct<T>`. | Clean call-site diagnostics before instantiating deep generic bodies; enables overload/dispatch clarity. | Evaluated per specialization; complex predicate chains slightly add `tc` work. |
| **`const` value parameters** | Generic non-type parameters (`fn serve<const GZ: bool, F>(...)`, `struct SharedTile<T, const N: i64>`). | Eliminates hot-path runtime branches (`if GZ`) and enables compile-time fixed array sizing (SMEM tiles, ring capacities) with zero runtime indirection. | Each distinct `const` value creates a separate specialization (avoid unbounded value spaces). |
| **Pure-const automatic baking** | Pure `const` expressions & pure constant function calls automatically fold to compile-time constants during analysis (no `#run` boilerplate needed). | Zero-cost precomputed LUTs, bitmasks, and config math with normal Goose syntax. | Slightly increases front-end work when folding heavy loops (bounded deterministically via `--comptime-steps` if desired). |
| **`const` type inference & structural `.{ ... }`** | `const MSG = "ok"`, `const A = [1, 2, 3]`, target-typed anonymous records `.{ id = 1, name = s }`, inline `struct { ... }` types, and positional newtypes `struct Kr(i64)`. | Cuts boilerplate in routes, queries (`Query::each<T>()`), and typed notes while staying 100% statically typed and zero-alloc. | Anonymous records are structural & hidden from `decl_layouts()` (use named structs when reflection/ABI visibility is needed). |

---

## 4. Type & Layout Queries (All 18 `ConstQuery` Operations)

Grounded directly in `src/ast.h` (`enum QueryKind`) and `src/type_queries.h` (`StableTypeGraph`, matching Goose's `#pragma pack(1)` + `pad` ABI):

| Query | Signature | Return | Wins | Cost |
| --- | --- | --- | --- | --- |
| **Layout** | `sizeof<T>`, `alignof<T>`, `offsetof<T, field>` | `i64` | Exact compile-time byte layout matching C codegen (`#pragma pack(1)` + `pad`); guarantees cache-line & DMA alignment statically. | Requires `T` to have a `StableTypeGraph` (no unresolved generics/incomplete cycles). |
| **Identity & Name** | `same<A, B>`, `typename<T>` | `bool` / `const u8[:]` | Exact generic specialization branching and canonical type keys for `comptime::notes<T>`. | `typename<T>` interns canonical string into the binary's rodata if used at runtime. |
| **Type Traits** | `is_int<T>`, `is_signed<T>`, `is_float<T>`, `is_bool<T>`, `is_struct<T>`, `is_enum<T>`, `is_slice<T>`, `is_array<T>` | `bool` | Powers `#requires` and `#if` generic codecs (`json`, `sqlite`, `csv`, SIMD helpers) with 0 runtime RTTI. | None at runtime; O(1) AST node check at `tc`. |
| **Ownership / Default** | `has_default<T>`, `holds_linear<T>` | `bool` | Lets containers/serializers soundly detect linear types and `sealed` witnesses (which have `has_default == false`). | O(type graph) check, memoized in `StableTypeGraph`. |
| **Note Queries** | `has_note<T, "name">`, `note_arg<T, "name">`, **`holds_note<T, "name">`** *(Stage 34A2, transitive)* (and field-level variants inside `#for`) | `bool` / `const u8[:]` | Drives per-field/per-type serialization overrides (JSON rename/omit, DB column mapping) and **compile-time `#secret`/`#pii` redaction across arbitrarily nested structs/enums/arrays/refs** (`config::format_summary`) at zero runtime cost. | String-arg based; prefer typed `#note` + `comptime::notes<T>` for structured multi-field metadata. |

---

## 5. Execution Tiers: `#run`, `#insert #run`, `#check #run` & `#comptime(native)`

All comptime execution is **content-addressed cached** under `GOOSE_HOME/comptime/` (and `GOOSE_HOME/checkbin/` for native checks), with **batched single-JIT execution** (one TinyCC session per stage instead of N separate compiles).

| Mechanism | Compiler Stage | What It Can Do | Wins | Cost |
| --- | --- | --- | --- | --- |
| **`#run expr;`** | Stage 0/1 (Parse/Check) | Runs Goose code at compile time (e.g., `#run search::assert_all_luts()` exhaustive 0..256 SIMD LUT verification). | Turns invariants and self-tests into compile-time proofs with cached ~0 ms repeat cost. | Cold run pays TinyCC JIT compile (~15–40 ms per batch). |
| **`#insert #run f(args)`** | Stage 1 (Parse: decl, stmt, or expr) | Emits valid Goose source via `comptime::emit(...)` spliced directly into the AST (and dumped to `comptime-generated/` or `--dump-comptime` for IDE jump-to-def). Nesting capped at depth 8. | Full-power zero-macro-syntax code generation in normal Goose (powers `stdlib/dispatch.goose`, `#platform web` routers, `#html` templates). | Generated code must re-parse & typecheck; debuggers step into `comptime-generated/` files. |
| **`#insert(whole_program[, produce\|assemble]) #run f(args);`** *(Stage 34A1/34C)* | Stage 1.5 (Post-parse, pre-TC, file scope only) | Deferred until ALL imported files have populated Stage-1 reflection tables; Phase 0 (`produce`) drains to fixpoint before Phase 1 (`assemble`), preserves originating file namespace/aliases, propagates emitted imports, supports LSP stale-last-good + disk `comptime-generated/` fallback (0 cascading `"unknown symbol"` mid-edit), and powers `app::wire([config::p(), gfork_records::p()], BUILD_MODE)`. | Eliminates single-file ordering hacks for multi-file `#config`, `#record`/`#policy`/`#migrate`, and `#query`/`#view` with 0 new keywords and `<0.2 ms` warm BLAKE3-256 cache hits (`0.0–0.67%` of `--fast` build). | File-scope only; runs before typechecking. |
| **`#check #run f(args)`** | Stage 2 (Post-TC & Post-Purity) / Stage 3 (Pre-Opt instrumentation) | Inspects all 20 reflection tables (`decl_call_edges`, `decl_effects`, `decl_layouts`, `decl_body_nodes`, `decl_note_vals`) and can fail the build (`comptime::fail`) or inject bounded pre-opt instrumentation (`trace_noted`, `fn_coverage`, `domain_mutant`). | Whole-program architectural lints (`checks::forbid_blocking_in_handlers`, `checks::max_coro_frame`, `checks::api_diff`, `checks::assert_layout`) with zero compiler plugins. | Runs after typechecking; complex whole-program graph walks add build latency unless cached. |
| **`#comptime(native)`** *(or `--comptime-opt`)* | Stage 2 `#check #run` | Compiles the `#check` program once with `--release` into `GOOSE_HOME/checkbin/<hash>` (locked via `FileLock`), passing reflection tables via `GOOSE_CT_*` files. | **10–50× faster** than TinyCC JIT; unlocks multi-core `par for`, `cuda_rt` GPU kernels, `io_ring`, and `sqlite` inside compile-time verifiers! | Cold native build takes ~0.5–2 s (cached thereafter); cannot combine with `--comptime-strict` or `--comptime-pure`. |
| **`#budget(...)`** | Per `#check #run` | Explicit per-block resource contract: `#budget(unlimited)`, `#budget(time = 60s)`, `#budget(mem = 4G)`. | Makes heavy compile-time proofs explicit in source code instead of hidden global CLI flags; overrides default CLI limits cleanly. | Misconfigured `unlimited` on buggy code relies on `--comptime-stack-depth` or manual Ctrl-C. |
| **`comptime::progress` & `checkpoint_dir()`** | Runtime inside `#run`/`#check` | Emits live progress heartbeats (`--comptime-trace`, with sorted top-10 duration + peak RSS summary footer in Stage 31D) and returns a persistent, content-keyed checkpoint directory under `GOOSE_HOME`. | Enables multi-minute / multi-billion-state resumable compile-time verification with live user feedback & cost profiling (no "silent hang"). | Checkpoint serialization format is owned by the user's check script. |
| **`ct_badge` & `ct_badge_sym`** *(Stage 31C)* | Stage 2 `#check #run` | Emits sanitized inline LSP inlay badges (e.g. `✓ @spec 42 exact states`, `✓ refines M::act`) merged via `Ast::SaveSpecBadges()` into `$GOOSE_HOME/build/z3cache/verdicts/<hash>.txt` and served live by `goose lsp` `textDocument/inlayHint`. | Unifies `@spec` / TLA+ / custom `#check` verification badges with Z3 contract badges in `<1 ms` disk lookup. | Control bytes stripped; empty badges ignored. |

### Guardrails & Safety Defaults (Phase 31A)
- **No silent arbitrary time cutoffs**: CLI `--comptime-limit` defaults to **`0` (unlimited)**; `goose lsp` uses a **2-second cache-only bound** so the editor never stalls.
- **Pathological bug guards stay ON by default**: `--comptime-stack-depth` defaults to **4096** (catches infinite recursion immediately) and `--comptime-mem` defaults to **80% system RAM** (prevents workstation OOM).

---

## 6. Declarative `#note` / `#!note`, Codegen Hints & `#platform`

| Feature | Syntax | Behavior | Wins | Cost |
| --- | --- | --- | --- | --- |
| **Typed `#note` & Standalone `#!note`** | `#web::get("/api/articles")` on a decl, bare qualified pure-fn notes (`@spec::model` / `@spec::action`), or standalone `#!web::static_text("/health", "ok")`. Evaluated in Stage-0 batched `EvaluateComptimeNotes` (1 cached JIT run; **0 ms** when unused). | Full typechecked Goose structs as metadata (`comptime::notes<T>(pool)` + `note_field_{str,i64,bool,f64}`); eliminated ~145 lines of string parsing in `platform/web.goose` and powers `@spec::*` reflection cleanly. | Uses TinyCC once when typed notes are present (cached by content hash); `goose format --verify` canonicalizes formatting. |
| **Codegen & Layout Hints (`#hot`, `#cold`, `#inline`, `#align(N)`)** | `#hot`, `#cold`, `#inline`, `#inline(always)`, `#inline(never)` on functions (Phase 31A); **`#align(N)`** *(Stage 34A2, power-of-two `1..4096`)* on fixed non-root non-SoA structs (powers `std::CachePadded<T>` & `std::AtomicSnap<T>`, with aligned stack/global/growable-array/thread-spawn ABI and zero-initialized padding). | Lowered via `ParseFnHintNotes` / `ParseStructAlign` to `GS_HOT`/`GS_COLD`/`GS_INLINE`/`GS_NOINLINE` and `GS_ALIGN_PRE`/`GS_ALIGN_POST`, overriding `#pragma pack(1)` cleanly without weakening `sizeof`/`alignof`/`offsetof`. | Exact hot/cold code layout, guaranteed zero-FFI short-span inlining, and zero-MESI-false-sharing cache-line isolation (`#align(128)` SPSC rings & atomic snapshots). | Overusing `#inline(always)` bloats icache; `#align(N)` is intentionally rejected on `A_LIMITED`/`A_VAR`, enum variants, and non-fixed non-FrameObj structs. |
| **GPU Kernel Marker (`#gpu::kernel`)** | `#gpu::kernel` (or `#gpu::kernel(256)`) on verified data-parallel functions. | Triggers `ParCheck::JudgeGpuKernel` + `VerifyGpuAbortFree` + PTX 6.0 / GLSL 450 / SPIR-V codegen. | Single-source pure Goose GPU kernels with 0 CUDA SDK and static abort/race proofs. | Restricted to GPU-safe scalar/SoA/`SharedTile` subset. |
| **3-Level Progressive Metaprogramming (`#platform` → `app::wire` → manual `main`)** *(Stage 34C)* | Level-0 `#platform web(...)` (frozen sugar) → Level-1 `#insert(whole_program) #run app::wire([gfork_records::p()], BUILD_MODE);` → Level-2 manual `fn main()`. | `BUILD_MODE` (`"run"\|"build"\|"test"\|"sim"\|"check"`) replaces string hacks; plugins emit lifecycle hooks (never `fn main()`), domain note names are stripped from C++ (`stdlib/`-owned `#config`, `#record`, `#policy`, `#migrate`, `#web::sse`), and `stdlib/dispatch.goose` is retired in favor of native Stage 32D `StrPat` `match`. | Cuts Fourneau 15-route server to ~95 LOC and zero-SQL `GforkRecords` / `live_auction` / `live_grid` to pure stdlib metaprograms with 0 C++ domain coupling. | Generated code lives in `comptime-generated/` with `//#line` source mapping (never hand-edit generated files). |
| **`#extract`, `#bits` & `#match_expansion` + `#body(i)`** *(Stage 32D)* | `#extract pure fn divmod(x: i64) -> i64, i64, bool`, `#bits(ver: u4, len: u16be, body: bytes(len) is "/rpc/${op}", ..rest)`, and Stage-1 `match #expand_fn(sc) { 10 => expr, _ => fallback }` where `expand_fn` emits `break #body(idx);`. | Inline zero-closure extractors, single-bounds-check bit/byte frame matching, and Jai `for_expansion`-style whole-match fusion into one decision tree/DFA/probe; full `linear`/BCE/Z3 visibility. | Reuses Stage-1 `#insert #run` & `LowerRichMatch`; 0 new reserved keywords. |

---

## 7. Static Assets, Templates & Generated Dispatch

| Feature | Syntax / Module | Behavior | Wins | Cost |
| --- | --- | --- | --- | --- |
| **`#import_file` / `#import_dir`** | `#import_file "schema.sql" as SCHEMA;`, `#import_file "logo.png" as LOGO;`, `#import_dir "views";` | Embeds static text/bytes (`const u8[:]`) at compile time and declares hermetic file dependencies for `#run`, `goose dev` watcher, and `--comptime-strict`. | Single self-contained binary (no runtime asset path bugs); automatic rebuild/hot-reload when assets change. | Large embedded assets increase binary size and C rodata compile time. |
| **`#html` & `#template` (`stdlib/template.goose`)** | `$for item in items { ... }`, `$if cond { ... } $else { ... }`, `$do { <any Goose stmt> }`, `${expr}` (HTML-escaped in `#html`), `${=raw}` (unescaped). | Compiles templates directly into zero-alloc Goose buffer appends at Stage 1 with AVX2 `LUT_HTML` escaping (**12.0 GB/s** Win / **9.55 GB/s** WSL2). | **1.77× faster** than `fourneau-zig` on 8.7 KB `/catalog` (`145.9k req/s`); typechecked at compile time; 100% XSS-escaped by default. | Template syntax errors point into generated code if braces are unbalanced (mitigated by comment/string-aware lexer). |
| **`stdlib/dispatch.goose`** *(largely superseded in Stage 32D)* | `#insert #run dispatch::emit_match(...)` / `emit_route_dispatch(...)`. | Legacy Stage-1 word-compare code generator; **`http::mime_for_ext` and `#platform web` (`stdlib/platform/web.goose`) now use native Stage 32D O(1) `StrPat` prefix-trie `match` directly** (keeping `stdlib/dispatch.goose` only for legacy callers). | Zero `#insert #run` boilerplate for standard string/method routing with native compile-time shadow warnings. | Use native `match` for new routers/tables; reserve `#match_expansion` for custom DS/DB probes. |

---

## 8. Reflection Tables (`stdlib/comptime.goose`, 20 Flat SoA Tables)

Populated as zero-copy flat SoA tables accessible in `#insert #run` (Stage 1: tables `0..11`, `16..19`), `#check #run` (Stage 2: all `0..19` including call graph & effects), and `goose fix --codemod`:

| Table IDs | Accessors (`stdlib/comptime.goose`) | Contents | Primary Uses |
| --- | --- | --- | --- |
| `0` | `decl_pool()`, `decl_str(pool, s)` | Shared UTF-8 string arena (`DeclStr { off, len }`) | Zero-alloc O(1) string slicing across all reflection rows. |
| `1–6` | `decl_structs`, `decl_fields`, `decl_enums`, `decl_variants`, `decl_aliases`, `decl_globals` | All parsed type & global declarations | Codegen, ORM/codec generation, API snapshots (`checks::api_diff`). |
| `7–11` | `decl_fns` (`DECL_*` flags), `decl_params`, `decl_rets`, `decl_clauses`, `decl_notes` | Function signatures, `requires`/`ensures` clauses, raw notes | Route discovery, RPC stub generation, contract inspection. |
| `12–15` *(Stage 2)* | `decl_call_edges`, `decl_effects` (`EFFECT_*`), `decl_fn_locs` (`FN_LOC_*`), `decl_body_nodes` (`BODY_*`) | Whole-program call graph (with `discarded` call flag), purity/extern/trusted/thread effects, source locations, control-flow nodes | `checks::must_use`, `checks::forbid_effects`, `checks::forbid_blocking_in_handlers`, `checks::must_use_queues`, `goose fix` codemods. |
| `16–17` | `decl_layouts` (`LAYOUT_SOA`, `LAYOUT_CORO`), `decl_field_layouts` | Exact `size`, `align`, `byte_offset`, SoA flag, and coroutine frame size | `checks::assert_layout`, `checks::max_coro_frame(max_bytes)`. |
| `18–19` | `decl_note_vals`, `decl_note_fields`, `notes<T>`, `note_field_*` | Evaluated typed `#note` / `#!note` struct values & scalar fields (`NT_*`) | Type-safe declarative routing, schema attributes, compile-time registries. |

**Wins of SoA reflection tables**: Constant-time bulk scans, identical ABI across TinyCC JIT and `#comptime(native)`, zero GC/heap pointer chasing, directly powers `goose fix --codemod` (`ct_edit_bytes`/`ct_edit_lines`) and `stdlib/checks.goose`.
**Cost**: Read-only snapshot per compilation stage (Stage-1 `#insert #run` sees declarations parsed so far; Stage-2 `#check #run` sees the whole program after typechecking/purity).
