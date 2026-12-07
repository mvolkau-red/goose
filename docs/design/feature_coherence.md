# Feature Coherence & Keyword Minimization Matrix

Status: living architecture tracker (2026-12-03). Tracks every Goose core feature, fork addition,
in-flight upgrade, and researched direction in one place so features reinforce each other instead
of overlapping or bloating the language.

Related deep dives:
- [docs/fork_changes.md](../fork_changes.md) — what is on `fork` today
- [research_elixir_types.md](research_elixir_types.md) — Elixir set-theoretic types, `guard` vs `requires`, lightweight formalization
- [research_simd_swar_perf.md](research_simd_swar_perf.md) — Lemire playbook, SwissTable/Boost/SWAR-RH hash tables, Eduardo Madrid SWAR, alignment & prefetch
- [research_meta_roc_roadmap.md](research_meta_roc_roadmap.md) — Staged metaprogramming (beyond Jai) & Roc-inspired platform boundaries / ergonomics
- [build_performance.md](build_performance.md) — 80/20 build performance engineering (compiler TU split, TinyCC TLS, sharded parallel builds, `--fast`, Z3 VC cache)
- [tla_and_embedded_dsls.md](tla_and_embedded_dsls.md) — TLA+ completeness & compiler internalization + generalized embedded DSLs (Jai/Lit tagged raw strings + Roc `from_interpolation` + Roux SQL)
- [deficiencies.md](deficiencies.md) — known gaps and open issues

---

## 1. Design Principle: Small Core, High Leverage

Every feature added to the fork must pass three gates:

1. **Multiplies existing primitives:** does it unlock faster/safer stdlib data structures, stronger
   proofs, or simpler metaprograms by composing what Goose already has?
2. **Near-zero keyword cost:** reuse existing tokens, contextual clauses, or one uniform `@note`
   attribute rather than reserving new global keywords.
3. **Zero-use overhead:** programs that do not use the feature pay **0 ms** front-end time and
   generate **byte-identical C** (tracked by `bench/compile_cost.py`).

---

## 2. Master Feature Table

Status legend: **Core** = upstream `aardappel/goose`; **Fork** = shipped on `fork`;
**Next** = prioritized short-term implementation; **Planned** = staged roadmap item.

### 2.1 Data Layout, Flat Memory & Foundational Collections

| Feature | Status | Syntax / Surface | Feeds Into / Synergies | Notes / Overlap Check |
|---|---|---|---|---|
| Contiguous flat regions & data stacks | Core | `T[>..]`, `T[>..<]`, `T[..k]`, `T[]` | Zero-GC memory, top-of-stack SIMD overrun slack, `to_bytes`/`from_bytes` | Core Goose invariant; never break packed flat representation. |
| Cursor slices on sequential arrays | Core | `s[a..b]` (`a` cursor-checked) | Variable-size element views without copying | Merged from upstream `3fcfb2fd`. |
| Index & bound types | Core | `u32 in a`, `u32 upto a`, `as` | Zero-cost BCE, smaller 32-bit/16-bit relative indices instead of 64-bit pointers, intrusive flat graphs/trees | Replaces pointer-heavy structures when paired with `soa struct` and `reusable[]`. |
| Reusable slot & slice pools | Core | `slot_pool`, `slice_pool`, `linear` handles | Flat arenas, intrusive index-linked structures, `linear` handles | Pair with `u32 in pool` for compact, cache-friendly intrusive graphs/lists. |
| `soa struct` (Structure of Arrays) | Fork | `soa struct R { ... }` | 1-byte hash-table `ctrl` column, SIMD-friendly columnar scans, intrusive parallel arrays (`next: u32`, `tag: u8`, `val: T`), one shared `.len` & bounds check | Unifies data-oriented layout without `root struct` boilerplate. |
| Zero-size empty structs | Fork | `struct empty {}` | `set<K>` = `dictionary<K, empty>` with zero value storage | Eliminates maintaining separate hash-set vs hash-map codebases. |
| 64-byte `soa` column alignment | Fork | Runtime (`gs_cols_place` `& ~63`, 0 syntax) | Guarantees 64B cache-line aligned 1-byte `ctrl` groups, bit-planes, and SIMD vectors (`soa_align_mod64=0,0,0`) | Avoids general `alignas(N)` on user packed structs. |
| SwissTable default `dictionary` & `set` | Fork | `stdlib/dictionary.goose` + `match_byte16`/`match_high_bit16` | Unified default: aligned 16-byte SIMD `sealed tag: u8` on 64B-aligned `soa`, 87.5% load, `WasNeverFull` erase, in-place rehash, **9 B/slot** sets (**1.63x** faster sets, **1.56x** faster 1M misses, **2.5–3.8x** faster iterate, **2.35x** less RAM at 800K) | Single default table; no duplicate `swiss_dictionary` module. |
| `ordered_dictionary` & `string_dictionary` | Fork | `stdlib/ordered_dictionary.goose`, `stdlib/string_dictionary.goose` | Dense insertion-ordered `entries` array (4–10x faster iteration, deterministic order, caller-hashed `find_hashed`/`get_or_insert_hashed` via 31-bit tags); `string_dictionary` adds owned byte arena for text keys | Clear 3-table split: random/set/field (`dictionary`) vs ordered/dense/caller-hashed (`ordered_dictionary`) vs owned text keys (`string_dictionary`). |

### 2.2 Array-Oriented, Branchless, SIMD & SWAR

| Feature | Status | Syntax / Surface | Feeds Into / Synergies | Notes / Overlap Check |
|---|---|---|---|---|
| `bool` -> integer conversion | Fork | `cond as i64` / `as!` (`0` or `1`) | Branchless accumulation, write-then-advance `filter`/`retain`, mask building | Zero new keywords; reuses `as`. |
| Bit arrays (`stdlib/bits.goose`) | Fork | `bits::from`, `and`/`or`/`xor`/`andnot`, `count`, `each_set` | Stage-1 classify-to-bitmask pipelines, dense set algebra, `ctz` walks | Pairs with `byte_mask64` and `x86-64-v2` hardware `popcnt` (**3.45x** faster `bits::count` measured). |
| Write-then-advance `filter` / `retain` | Fork | `stdlib/std.goose` | Branchless compaction using `bool as i64` | Avoids branch mispredictions on 50/50 predicates. |
| Bit & word primitives + `x86-64-v2` default | Core / Fork | `popcount`, `clz`, `ctz`, `mul_hi`, `mul_wide`, `load_le64/32`, `mul_add`, `-march=x86-64-v2` | Portable 64-bit SWAR kernels, fast hashing, `parse_int`, `valid_utf8`, `each_split`, Schubfach float formatting | Default `-march=x86-64-v2` on x86-64 release builds (`src/build.h`, respects explicit `-march=`/`-mcpu=`); 1-instruction `popcnt`/`pshufb`/SSE4.2. |
| `simd for`, `simd fn`, `GS_IVDEP`, `restrict` | Core / Fork | `simd for`, `simd fn` | Auto-vectorized numeric/stencil loops + runtime AVX2/AVX-512 dispatch on **both Clang and GCC** | Unlocked GCC `GS_SIMD=2` dispatch (`src/runtime/runtime.h`, macro `gs_mul_add_fused`). |
| `par for` & `reduce(op)` data parallelism | Fork | `par [simd] for i in a..b [reduce(op)]` | 64B cache-line chunking + padded `gs_par` pool state, deterministic chunk-order integer reductions (`+`/`*`/`&`/`|`/`^`/`min`/`max`), chunk-sound BCE thunk propagation, compile-time disjoint-write check, abort-safe | 0 new reserved keywords (`reduce` is contextual); floats rejected for determinism. |
| `byte_mask64`, `prefetch_read`/`write`, `add_sat`/`sub_sat`, `match_byte16`/`match_high_bit16` | Fork | `runtime_impl.h` / `runtime_ext.h` + `stdlib/bits.goose` / `std.goose` + `B_PREFETCH_*` | `bits::from_byte_set` **6.43x** faster on 10 MB JSON (~10.8 GB/s, reusing `gs_scan_any` SSSE3/NEON tables); safe lvalue/ref prefetch; auto-vectorizable saturating math | Replaces need for raw target intrinsics or explicit `f32x8` vector types. |
| Z3-verified `stdlib/swar.goose` | Fork | Pure Goose (`stdlib/swar.goose`, `test/optimizer/contracts_swar_z3.goose`) | Portable 4/8/16-bit lane-parallelism (Eduardo Madrid / Knuth `eq8`, `ge8`, `ge8_msb_off`, `in_range8`, `select8`, `add8_wrap`, `sub8_wrap`, `compress_msb8`) | **11/11** SWAR & saturating kernels mechanically proved by Z3 at `-O0` (`--contracts-report`). |
| BCE `i + K <= len` window & proven `assert` elision | Fork | Compiler (`src/bce.h`, `src/codegen_builtins.h`, 0 syntax) | Inductive `lelen` greatest-fixpoint + `PureCond`/`ProvenCond` eliminates `load_le64`/`load_le32`/`match_byte16`/`match_high_bit16`/`valid_utf8` asserts completely | Pure optimizer win; zero language surface; debug-build overflow traps preserved via `NoWrap`. |

### 2.3 Safety, Ownership, Concurrency & Platform Boundaries

| Feature | Status | Syntax / Surface | Feeds Into / Synergies | Notes / Overlap Check |
|---|---|---|---|---|
| Linear types (`linear`, `take`, `replace`, `trusted fn`) | Core | `linear T&`, `take(x)`, `replace(x, v)`, `trusted fn` | Linear resource safety, linear pools, unforgeable Roc-style capabilities (`RootCap`, `Fs`, `Net`) | Merged from upstream `fe4f36ad`; stays unforgeable when paired with fork `sealed` fields. |
| `sealed` struct fields | Fork | `sealed field: T` | Writable only by declaring file & `trusted fn`s; guards invariants in `dictionary` tags & capability tokens | Zero runtime cost; enforces abstraction boundaries. |
| `--audit` & `--audit-policy` | Fork | CLI `--audit`, `--audit-policy <file>` | Lists every `extern fn` / `trusted fn` reached by file and enforces first-match-wins `allow-extern`/`deny-extern`/`allow-trusted`/`deny-trusted` policy rules (`stdlib`, `package`, `*`, or path substrings) | Completed Step 7 (`M3`). Enforces Roc-style platform boundary without effect polymorphism. |
| Share-nothing `thread_fn` & global queues | Core | `thread_fn`, `qput`, `qget<T>`, `qlimit` | Isolated OS workers with flat copy-on-send | Same logical isolation as BEAM actors, with flat-memory sympathy. |
| Per-worker mailboxes & blocking TCP + wake | Fork | `mput`, `mput_all`, `mget`, `mpoll`, `os::worker_id`, `os::mail_fd`, `packages/tcp` + `tcp::watch` | Addressed worker messaging, idle SSE fan-out, TLA+-verified queue protocol (`addressed_queues.tla`) | Next: check `mput` message types against target `thread_fn`'s `mget` set; `@must_use` warning on bounded `mput`/`qput` `bool`. |
| Deterministic simulation (`goose sim`) & TLA+ verification (`tlc`, `tla2goose`, `#check #tla`) | Fork | `goose sim [--seed N] [--steps N] [--trace out.jsonl] [--verify-tla Spec.tla]`, `stdlib/cap.goose`, `stdlib/sim.goose`, `stdlib/tla.goose`, `tools/tla/{tlc,tla2goose}.goose` | Sealed capability handles (`RootCap`, `Fs`, `Clock`, `Rng`, `Net`), deterministic baton scheduler + SplitMix64 RNG + fault injection + V4 fire counters (`verify_fired`), internalized TLA+ checker (persistent `mput`/`mget` sharded parallel BFS, `ModelValue`, `Sequences`, `TLC :>/@@`, multi-binder `[x \in S, y \in T |-> ...]`, tuple destructuring `<<a, b>> \in S`, `SelectSeq(s, LAMBDA ...)`, `CONSTRAINT`/`VIEW`, `--trace`, `--emit-test` `goose sim` replay), `tla2goose --contracts` (`\* @type:` -> Z3 inductive proofs), inline `#check #tla"""..."""` finite BFS + per-handler Z3 `REFINES` proof | Completed Steps 7 & 9 (`M3` + `T2` + `T3` + `T4b`). Zero new keywords; unifies finite model checking, simulation replay, and Z3 inductive proofs. |

### 2.4 Contracts, Purity & Lightweight Formal Methods

| Feature | Status | Syntax / Surface | Feeds Into / Synergies | Notes / Overlap Check |
|---|---|---|---|---|
| Function & loop contracts | Fork | Contextual `requires`, `ensures` (`result`, `old(e)`), `invariant` | Modular Z3 proving, `--z3-bounds`, `--contracts-prop` input filtering, V1/V2 mutation kills, Stage 2 `ct_add_requires` | **0 reserved keywords** (contextual after fn/loop header). Distinct from `guard` (§4.1). |
| Checked `pure fn` | Fork | Contextual `pure fn` (`src/purity.h`) | Uninterpreted functions in Z3 (no state havoc), `--comptime-pure` `#run` sandboxing, safe constant folding, Roc-style pure core | One purity pass powers verification, comptime sandboxing, and future auto-const-eval. |
| Z3 bitvector & array-length prover | Fork | `src/z3prove.h`, `--contracts-report`, `--z3-bounds`, `--contracts-mutate` | Mechanical wraparound bitvector proofs (SWAR, overflow freedom, bounds, loop invariants, `MatchExpr` first-match complement narrowing on int/enum matches, implicit lossless widening, `-O1` `InlineBlock` value preservation) + V1 vacuity & V2 mutant kills | All Step 2 SWAR kernels (11/11) and Step 3 `match` proofs verified at `-O0` and `-O1`. |
| Property-test contract generator | Fork | `--contracts-prop` (`src/propgen.h`) | Tests array contents & nonlinear logic where Z3 is incomplete; complements Z3 with zero solver dependency | Measured 50/50 complementary kill power vs Z3 on 55 mutants. |
| Exact integer exhaustive `match` & compiler-law tests | Fork | `CheckMatch` exact domain check + `unreachable _ arm` warning + `test/contracts_match_laws.py` | Omit dead `_` on full finite-width coverage (`u8`/`i8`/`u16`/`i16`/`u32`/`i32`/`u64`/`i64`), `else {` codegen for final arm, `ensures` literal-return coercion, Elixir `lynx_stt`-style differential law checks | Lightweight engineering alternative to a Lean compiler proof; 38 randomized laws verified. |

### 2.5 Metaprogramming, Reflection & Tooling

| Feature | Status | Syntax / Surface | Feeds Into / Synergies | Notes / Overlap Check |
|---|---|---|---|---|
| `const for` / `const if` + `fields<T>` / `variants<E>` | Core | `const for`, `fields<T>`, `variants<E>` | **Owns type-directed codegen:** `stdlib/derive.goose`, `hash_fields<T>`, `json`, `dust`, future `cli`/`csv` | Never duplicate this in `#run` text splicing. |
| Stage 0 `#run` / `#insert` & baked values | Fork | `#insert #run`, `let X = #run`, `#import`, `#import_file`, `--comptime-strict`, `--comptime-pure`, `--comptime-steps N`, `comptime.decl_*`, `comptime.gensym` | External schema/spec codegen, 1M-row zero-reparse baked tables, compile-time checks, content-addressed cache, deterministic step budget (loops + fn entries), `#run` with threads/par-for on TinyCC JIT | Completed Step 6 (`M2`). |
| Lightweight declaration metadata `@note` & `@const_check` | Fork | `@name` / `@name(...)`, `decl_notes()` (`DT_NOTE`), `@const_check pure fn` | Unifies `@const_check`, `@must_use`, `@trace`, `@doc`, and user lint tags into **one syntax**; batched content-cached `@const_check` validates constant calls and `from_interpolation` static segments | Completed Step 6 (`M2`). Prevents keyword creep across tooling/verification features. |
| Stage 1 read-only flat SoA reflection tables | Fork | `stdlib/comptime.goose` v2 (`CallEdgeRow`, `EffectRow`, `FnLocRow`, `BodyNodeRow` via `gs_ct_table`) | Lazy post-Purity export (`DT_CALL_EDGE`, `DT_EFFECT`, `DT_FN_LOC`, `DT_BODY_NODE`); powers Stage 2 lints, API diffing, instrumentation, codemods | Completed Step 8 (`M4`). Replaces Jai's fragile mutable `Code_Node*` message loop. |
| Stage 2 `#check #run` & `build.goose` DAG | Fork | `#check #run`, `stdlib/checks.goose`, `stdlib/sql.goose`, `stdlib/build.goose` | Whole-program lints (`checks::must_use`, `checks::forbid_effects`, `checks::api_diff`), synthetic contract injection (`ct_add_requires`/`ct_add_ensures` with single bounded re-check), Roux-style compile-time `STRICT` SQLite checker (`sql"""..."""` + `sql::define_query`), content-addressed DAG runner | Completed Step 8 (`M4` + `T4a`). Runs read-only post-Purity; zero phase inversions; `#check #tag"""..."""` ready for Step 9 `#tla`. |
| Stage 3 declarative instrumentation & `goose fix` | Fork | `ct_insert_before`/`ct_wrap_fn`/`ct_register_mutant` (max 1 re-check before Optimizer), `stdlib/instrument.goose`, `goose fix --codemod <script.goose> [--check]` (`ct_edit_bytes`/`ct_edit_lines` + `goose format`) | Pure-Goose coverage (`instrument::fn_coverage`), `@trace` entry/exit wrapping (`instrument::trace_noted`), V2–V4 guarded domain mutants (`instrument::domain_mutant`), deterministic non-overlapping byte/line `SourceEdit` codemods formatted automatically via `goose format` | Completed Step 10 (`M5`). Reuses Stage 1 SoA tables & `RunCheckDirectives` bounded single re-check; zero compiler ABI lock-in. |

### 2.6 Ergonomics, Pattern Matching & Fearless Scripting

| Feature | Status | Syntax / Surface | Feeds Into / Synergies | Notes / Overlap Check |
|---|---|---|---|---|
| `guard c else { ... }` & flow narrowing | Core | `guard` (`T_GUARD`), `if`/`while`/`assert` narrowing (`T?` -> `T&`) | Clean early-exit control flow without deep nesting; narrowing improvements automatically benefit `requires` too | Keep separate from `requires` (§4.1). |
| `match` & closed-world case functions | Core / Fork | `match`, `fn f(x: E.V)`, `..=`, `if cond` guards, `"GET {path} HTTP/{ver}"` | O(1) tag jump table, exhaustive ADT & exact int checking, inclusive `..=` ranges, guarded arms with Z3 narrowing, zero-copy string `{capture}` slice patterns with provenance checking | 0 new reserved keywords; future: struct destructuring & multi-value patterns. |
| Extended `?` and `??` sugar | Fork | `e?`, `e ?? fallback` | Works across `(T, bool)`, optional references `T?` (preserving `T&` on `?`), and 2-variant `Ok`/`Err` & `Some`/`None` enums | Eliminates boilerplate in parsers, lookups, and error propagation. |
| `stdlib/derive.goose`, `json`, `dust`, `cli`, auto `hash_fields<T>` | Fork | `derive`, `json::read/write`, `dust::read/write`, `cli::parse`/`parse_into`/`usage`, automatic `hash_fields<T>` | Zero-tree streaming typed serialization, struct-derived CLI flags, and automatic struct hashing over `fields<T>`/`variants<E>` | Custom `fn hash` still wins; `cli::parse_into` supports `root struct` configs cleanly. |
| `..base` struct update & local functions | Core / Fork | `Point { x: 1, ..base }`, `{ a, b => ... }`, nested `fn` | Single-eval base, zero-copy ref borrow, generic inference, `sealed`/`linear` safe; zero-heap closures | Next: read-only captures by value + `restrict`, structural block dedup, multi-return inference. |
| Fearless scripting & `expect` | Fork | `#!` shebang + `GOOSE_HOME/scripts` cache (`--cache`/`--no-cache`), contextual top-level `expect expr;` + `@expect pure fn` (`--expects`) | Directly executable `#!/usr/bin/env -S goose run` scripts cached as native binaries (~3 ms warm startup, automatic `.deps` invalidation); batched content-cached `expect` checks (auto-run by `goose sim`) | Completed Steps 6–7 (`M2` + `M3`). Aligns with upstream PR `#455` (`goose test`). |
| Build performance (TU split, shared `goose_core`, sharded `.o` cache, `--fast`, Z3 VC cache) | Fork | `goose_core` OBJECT library (`CMakeLists.txt`), `goose build [--fast\|--no-shards]`, `GOOSE_LD`, `GOOSE_NO_Z3_CACHE`, `gs_tls_state()`, `goose toolchain` linker report | 2x faster compiler + LSP-test header rebuilds (14 shared TUs + PCH compiled once); 12.8–20.8x faster 100k-LOC incremental user builds; TinyCC JIT runs all 47/47 threaded & `par for` tests + `#run` with threads; Z3 VC disk cache | See [build_performance.md](build_performance.md); intentionally stops before the 80/20 cliff (no custom backend/linker/Salsa daemon). |
| Generalized embedded DSLs (`tag"""..."""` + `#tag"""..."""` + `#check #tag"""..."""`) | Fork | `html"""..."""`, `regex"""..."""`, `sql"""..."""`, `#check #tla"""..."""` (0 reserved keywords) | Two-tier dispatch: value `tag"""..."""` (`from_quote`/`from_interpolation` + lazy `__GsInterpN` + `@const_check`) & comptime `#tag"""..."""` / `#check #tag"""..."""` (`tag::expand`); `stdlib/{html,regex,sql,tla}.goose`, tree-sitter `injections.scm` + VS Code TextMate | Completed Steps 6, 8, 9 (`T1`, `T4a`, `T4b`). |

---

## 3. Five Cross-Feature Synergy Loops

Rather than isolated features, the table above forms five closed feedback loops:

1. **Flat Data-Oriented Collections Loop:**
   `soa struct` + 64-byte column alignment + zero-size `empty` + `u32 in a` index types +
   `reusable[]` pools + SwissTable 1-byte `ctrl` group match -> yields both 9 B/slot sets,
   cache-optimal dictionaries, and pointer-free intrusive graphs/trees out of the same primitives.
2. **Branchless & Vectorized Compute Loop:**
   `bool as i64` + `bits` + `load_le64`/`popcount`/`ctz` + `byte_mask64` + `x86-64-v2` +
   `simd for`/`simd fn` + `par for` + Z3 bitvector proofs -> delivers Lemire/Madrid-class
   throughput in portable Goose without raw intrinsics soup or target-specific vector types.
3. **One Formal Core, Four Consumers Loop:**
   `pure fn` + `requires`/`ensures`/`invariant` feeds (a) Z3 modular proving & `--z3-bounds`,
   (b) `--contracts-prop` property tests, (c) V1/V2/V4 vacuity & mutation/fire checks, and
   (d) `--comptime-pure` `#run` sandboxing. Every improvement to `NarrowCond` or `z3prove.h`
   (like modeling `match`) lifts all four at once.
4. **Zero-Duplication Metaprogramming Loop:**
   `const for` + `stdlib/derive.goose` handles all per-type codegen (`hash`, `json`, `dust`,
   `cli`, `csv`), while `#run` + Stage 1 flat SoA tables handle whole-program inspection,
   external schemas, `build.goose`, instrumentation, and `goose fix` migrations.
5. **Roc-Style Platform Boundary Loop:**
   `pure fn` + `linear` + `sealed` fields + `--audit-policy` + share-nothing `thread_fn` mailboxes
   give effect sandboxing and deterministic simulation (`goose sim`) with zero effect-polymorphism
   syntax.

---

## 4. Keyword Minimization & Overlap Audit

### 4.1 Current Reserved Keyword Count (`src/lexer.h`)

Goose has **45 reserved keywords** in `TOKENS_KEYWORDS` (including 12 primitive type names `bool`,
`varint`, `i8..i64`, `u8..u64`, `f32`, `f64`).

**Reserved keywords added by this fork so far: `0`.**
Every fork addition uses a contextual identifier (`requires`, `ensures`, `invariant`, `old`,
`result`, `pure`, `sealed`, `soa`, `par`, `reduce`), an existing `#` directive (`#run`,
`#insert`, `#import`, `#import_file`), or an operator (`?`, `??`).

### 4.2 Resolved Overlap Decisions

| Question | Decision | Rationale |
|---|---|---|
| **`guard` vs `requires`** | **Keep distinct.** | `guard` is body-local control flow (caller allowed to fail; runs arbitrary `else` block; may be impure). `requires` is a pure caller-blame contract (0 reserved keywords; proven/erased at call sites by Z3; input filter for `--contracts-prop`). Because `requires` lowers to `if Q {} else { abort }`, `NarrowCond` already shares narrowing logic across `guard`, `if`, `assert`, and `requires`. See [research_elixir_types.md](research_elixir_types.md) §2.1. |
| **`const for` vs `#insert #run`** | **Strict split.** | `const for` + `stdlib/derive.goose` owns type-directed generic derivation; `#run` owns external inputs, baked tables, and whole-program Stage 1–3 reflection. |
| **`@note` vs per-feature keywords** | **One `@name(...)` syntax.** | Replaces separate keywords for `derive`, `must_use`, `const_check`, `trace`, `doc`, and custom lint tags. |
| **Explicit SIMD vector types (`f32x8`) vs `simd for` + narrow ops** | **Skip `f32x8` for now.** | `simd for` + `GS_IVDEP` + `simd fn` + 4 narrow runtime helpers (`match_byte16`, `byte_mask64`, `add_sat`/`sub_sat`, `lut16`) capture the performance without vector-width ABI sprawl. |
| **Set-theoretic union/intersection types or Lean backend** | **Skip.** | Contradicts Goose's flat known-size memory layout and fast-compile ethos. Steal Elixir's *engineering wins* instead (`match` complement narrowing in `z3prove.h`, full small-int exhaustiveness, dead-arm warnings, compiler-law property tests). |
| **Jai mutable AST message loop vs staged SoA tables** | **Staged SoA tables.** | Read-only Stage 1 tables + bounded single-pass Stage 3 edits avoid compiler-ABI lock-in and re-entrant fixpoint bugs. |
| **Planned new reserved keywords across entire roadmap** | **`0`.** | At most 3 contextual forms total: `@note(...)`, `#check`, and `expect`. |

---

## 5. Upstream & Fork Watch Integration

Periodic checks run via `python3 scripts/upstream_watch.py` (tracking `aardappel/goose` commits,
PRs, and active community forks):

- **Recently merged from upstream (`fe4f36ad`):** `linear` handles (renamed from `own`),
  `goose run -g` backtraces (`#459`), `mul_hi`/`mul_wide`/`add_carry`/`sub_borrow` (`#437`),
  `goose_gfx v4`, self-relative offset truncation fix (`#420`), and constant `if`/`match`
  optimization (`6b7cb735`).
- **Upstream PRs to watch for alignment/reuse:**
  - `#455` (`goose test`) — align our `expect` & C-hash test caching directly with upstream's runner.
  - `#469` (`Defer fn coroutines`) — monitor interaction with `linear`, `pure`, and `tcp::watch` async I/O.
  - `#362` (handle views) — check synergy with `u32 in a` index handles and `soa struct`.
