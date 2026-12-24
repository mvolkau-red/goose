# Feature Coherence & Keyword Minimization Matrix

> [!NOTE]
> **ARCHIVED (Phase 21 Snapshot, 2026-12-09 — Superseded)**: Replaced by the live **[Gfork Syntax Additions & Live DX Gap Matrix](../gfork_syntax_and_dx.md)** and **[DX Singularity & Jai/Odin/Roc Blueprint](research_dx_singularity_and_jai_odin_roc.md)** (`HEAD 8ee2abb8`, Phases 0 & 11–43 ✅ COMPLETE). Historical notes below predate the Phase 31A strict 4-sigil split (`#`/`@`/`$`/`const`), `vsimd`, and the empirical kill of `#syntax jai(indent)`.

Status: archived Phase 21 snapshot (2026-12-09, Phases 11–21 complete; synced with upstream `fb318d84`). Tracks every Goose core feature, fork addition,
in-flight upgrade, and researched direction in one place so features reinforce each other instead
of overlapping or bloating the language.

Related deep dives:
- [docs/fork_changes.md](../fork_changes.md) — what is on `fork` today
- [next_horizon_plan.md](next_horizon_plan.md) — Phases 11–15 execution log
- [next_stage_plan_phases16_19.md](next_stage_plan_phases16_19.md) — Phases 16–21 verified mechanical sympathy, TLA+ parity & Fourneau dragrace
- [followup_plan_phases22_plus.md](followup_plan_phases22_plus.md) — Phases 22–26 follow-up roadmap (Jai comptime, Jai+Zig metaprogram build, stdlib/upstream forks, Fourneau profiling, DX report), built around platforms
- [platforms.md](platforms.md) — `#platform name(params);` comptime metaprograms (`script`, `test`, `build`, `web`, `sim`), top-level statements, interpolation in string literals, `sh"..."`, comma imports
- [research_pluggable_syntax_hooks.md](research_pluggable_syntax_hooks.md) — post-platforms Stage -1 `#syntax` research (`#syntax jai(braces|indent)`, `#syntax default` sections, Volar `SpanMap` LSP, `goose desugar`)
- [research_dx_usability_hotreload_effects_scripting.md](research_dx_usability_hotreload_effects_scripting.md) — DX, hot reload, effects, scripting (reviewed 2026-12-09; its script SDK superseded by platforms.md)
- [research_mechanical_sympathy_simd_swar_apl.md](research_mechanical_sympathy_simd_swar_apl.md) & [research_bend2_interaction_nets_laws.md](research_bend2_interaction_nets_laws.md) — Phases 16–19 research reports
- [research_jai_remaining_comptime.md](research_jai_remaining_comptime.md), [research_jai_zig_metaprogram_build.md](research_jai_zig_metaprogram_build.md) & [research_stdlib_gaps_and_upstream_forks.md](research_stdlib_gaps_and_upstream_forks.md) — Phases 22–26 research reports
- [bench/fourneau/README.md](../../bench/fourneau/README.md) — Fourneau dragrace submission kit & profiled 4-way comparative benchmarks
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
| `ordered_dictionary`, `string_dictionary` & `bitmap_pool<T>` | Fork | `stdlib/ordered_dictionary.goose`, `stdlib/string_dictionary.goose`, `stdlib/slot_pool.goose` | Dense insertion-ordered `ordered_dictionary` (4–10x faster iteration, caller-hashed `find_hashed`); SwissTable 5 B/slot `string_dictionary` (`soa struct sd_meta`, 87.5% load); 2-level 64-way `bitmap_pool<T>` (1.016 bits/slot, lowest-slot `ctz` reuse) | Clear data-structure split; `bitmap_pool` powers Fourneau connection churn. |
| Eytzinger BFS search & LSD Radix Sort | Fork | `stdlib/std.goose` (`eytzinger_build`/`eytzinger_lower_bound`, `radix_sort_u32`/`radix_sort_u64`) | Branchless BFS layout + 4-level prefetch + `ctz` recovery; 8-bit LSD radix sort with constant-byte pass skipping (**4.0× faster AOT / 6.3× faster JIT** on 200K `u32` vs `std::sort`) | Zero new keywords; pure stdlib algorithms. |
| Flat-arena E-Graph (`stdlib/egraph.goose`) | Fork | `stdlib/egraph.goose` | Dense `u32` union-find + SwissTable hash-consing + bounded equality saturation + hardware-cost extraction + Z3-verified bitvector/TLA+/SQL rulesets | Zero pointer chasing; ready for Phase 24 compiler pass integration. |

### 2.2 Array-Oriented, Branchless, SIMD & SWAR

| Feature | Status | Syntax / Surface | Feeds Into / Synergies | Notes / Overlap Check |
|---|---|---|---|---|
| `bool` -> integer conversion | Fork | `cond as i64` / `as!` (`0` or `1`) | Branchless accumulation, write-then-advance `filter`/`retain`, mask building | Zero new keywords; reuses `as`. |
| Bit arrays (`stdlib/bits.goose`) | Fork | `bits::from`, `and`/`or`/`xor`/`andnot`, `count`, `each_set` | Stage-1 classify-to-bitmask pipelines, dense set algebra, `ctz` walks | Pairs with `byte_mask64` and `x86-64-v2` hardware `popcnt` (**3.45x** faster `bits::count` measured). |
| Write-then-advance `filter` / `retain` | Fork | `stdlib/std.goose` | Branchless compaction using `bool as i64` | Avoids branch mispredictions on 50/50 predicates. |
| Bit & word primitives + `x86-64-v2` default | Core / Fork | `popcount`, `clz`, `ctz`, `mul_hi`, `mul_wide`, `load_le64/32`, `mul_add`, `-march=x86-64-v2` | Portable 64-bit SWAR kernels, fast hashing, `parse_int`, `valid_utf8`, `each_split`, Schubfach float formatting | Default `-march=x86-64-v2` on x86-64 release builds (`src/build.h`, respects explicit `-march=`/`-mcpu=`); 1-instruction `popcnt`/`pshufb`/SSE4.2. |
| `simd for`, `simd fn`, `GS_IVDEP`, `restrict` | Core / Fork | `simd for`, `simd fn` | Auto-vectorized numeric/stencil loops + runtime AVX2/AVX-512 dispatch on **both Clang and GCC** | Unlocked GCC `GS_SIMD=2` dispatch (`src/runtime/runtime.h`, macro `gs_mul_add_fused`). |
| `par for` & `reduce(op)` data parallelism | Fork | `par [simd] for i in a..b [reduce(op)]` | 64B cache-line chunking + padded `gs_par` pool state, deterministic chunk-order integer reductions (`+`/`*`/`&`/`|`/`^`/`min`/`max`), chunk-sound BCE thunk propagation, compile-time disjoint-write check, abort-safe | 0 new reserved keywords (`reduce` is contextual); floats rejected for determinism. |
| `byte_mask64`, `gs_lut16`, `prefetch_read`/`write`, `add_sat`/`sub_sat`, `match_byte16`/`match_high_bit16` | Fork | `runtime_impl.h` / `runtime_ext.h` + `stdlib/{bits,swar,std}.goose` + `B_PREFETCH_*` | `bits::from_byte_set` **6.43x** faster (~10.8 GB/s); portable 16B SSSE3/NEON `gs_lut16` shuffle (AOT + JIT); `bits::{where,compress,prefix_xor,select_kth}`; 16-state-ahead `prefetch_read` MLP in TLA+ `drain()` | Replaces raw intrinsics soup or explicit `f32x8` vector types. |
| Z3-verified `stdlib/swar.goose` & SWAR codecs (`http`, `csv`, `json`, `html`) | Fork | Pure Goose (`stdlib/{swar,http,csv,json,html}.goose`) | `swar` (`ascii_lower8`, `parse_eight_digits` ~5.3 GB/s, `prefix_xor64`, `odd_backslash_mask`, `select64`, `@monoid(0)` `add8_sat`); `crypto::to_hex` (`gs_lut16`); `http::parse_request` (**5.40M req/s**) + RFC 7541 HPACK Huffman; `nietras/Sep` `csv::scan_tape` (**2,465 MB/s**); SWAR `json` (**3.5–4.9 GB/s**); compiled `#html"""..."""` (**136.9K renders/s**) | Mechanically proved by Z3 `--verdict`; powers the Fourneau dragrace suite (`2.4–2.6×` faster than fair C on Templates). |
| BCE `i + K <= len` window & proven `assert` elision | Fork | Compiler (`src/bce.h`, `src/codegen_builtins.h`, 0 syntax) | Inductive `lelen` greatest-fixpoint + `PureCond`/`ProvenCond` eliminates `load_le64`/`load_le32`/`match_byte16`/`match_high_bit16`/`valid_utf8` asserts completely | Pure optimizer win; zero language surface; debug-build overflow traps preserved via `NoWrap`. |

### 2.3 Safety, Ownership, Concurrency & Platform Boundaries

| Feature | Status | Syntax / Surface | Feeds Into / Synergies | Notes / Overlap Check |
|---|---|---|---|---|
| Linear types (`linear`, `take`, `replace`, `trusted fn`) & Protocol Ports | Core / Fork | `linear T&`, `take(x)`, `replace(x, v)`, `trusted fn`, `http::ResponsePort`/`StreamPort` | Linear resource safety, linear pools, unforgeable capabilities (`RootCap`, `ReadCap`), and compile-time dual-port HTTP/SSE obligations (`open_response`/`send_response`/`start_sse_response`/`finish_stream`) | Merged from upstream `fe4f36ad`; 0 new keywords; forgotten/double replies are compile errors. |
| `sealed` struct fields & Proof Witnesses | Fork | `sealed field: T`, `http::ValidUtf8Witness`, `html::SafeHtmlWitness` | Writable only by declaring file & `trusted fn`s; guards invariants in `dictionary` tags, capability tokens, and unforgeable compile-time proof witnesses | Zero runtime overhead; Phase 24 targets 0-byte witness C erasure. |
| `--audit` & `--audit-policy` | Fork | CLI `--audit`, `--audit-policy <file>` | Lists every `extern fn` / `trusted fn` reached by file and enforces first-match-wins `allow-extern`/`deny-extern`/`allow-trusted`/`deny-trusted` policy rules (`stdlib`, `package`, `*`, or path substrings) | Completed Step 7 (`M3`). Enforces Roc-style platform boundary without effect polymorphism. |
| Share-nothing `thread_fn` & global queues | Core | `thread_fn`, `qput`, `qget<T>`, `qlimit` | Isolated OS workers with flat copy-on-send | Same logical isolation as BEAM actors, with flat-memory sympathy. |
| Per-worker mailboxes & blocking TCP + wake | Fork | `mput`, `mput_all`, `mget`, `mpoll`, `os::worker_id`, `os::mail_fd`, `packages/tcp` + `tcp::watch` | Addressed worker messaging, idle SSE fan-out, TLA+-verified queue protocol (`addressed_queues.tla`) | Next: check `mput` message types against target `thread_fn`'s `mget` set; `@must_use` warning on bounded `mput`/`qput` `bool`. |
| Deterministic simulation (`goose sim`), Linearizability & TLA+ verification (`tlc`, `tla2goose`, `#check #tla`) | Fork | `goose sim`, `stdlib/{cap,sim,linearizability,tla}.goose`, `tools/tla/{tlc,tla2goose}.goose` | Sealed capability handles, baton scheduler + SplitMix64 + fault injection + V4 `verify_fired` + `sim::sometimes` + `monitor_expect`, Wing–Gong/Porcupine `linearizability`, internalized TLA+ checker (owner-sharded parallel BFS, 16-state prefetch MLP, `Bags`, `TLC!{Permutations, SortSeq, Print, PrintT, Assert, RandomElement}`, `FiniteSets!IsFiniteSet`, floor `\div`/`^`/`Int`, parameterized `LET`, `CHECK_DEADLOCK`, `ALIAS`, `SYMMETRY` by the generated group (also compiled, tier 1), `--simulate`, `\* @sometimes`, `--trace`, `--emit-test`), `tla2goose --contracts`, inline `#check #tla"""..."""` | Phases 11–20 complete (`tla_ci` 15/15, `tla_examples_verify` 35/35 incl. Burnside-exact TwoPhase `SYMMETRY` 288→80, refinement of instances, induction checks; TLC's results on 93 of 94 external cfgs in both modes). |
| `goose --verdict` & Z3 Algebraic Laws | Fork | `goose check --verdict [--contracts-mutate]`, `@associative`, `@commutative`, `@monoid(id)` | Single-command audit gate (contracts, algebraic laws, BCE elision, `extern`/`trusted`/`as!` escapes), Z3 `EvalPureCall` + `const_globals` folding, struct & `QF_ABV` array modeling, `--contracts=prove\|check\|off` | 0 new keywords (reuses `@note`); mechanically proves SWAR/monoid confluence. |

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
| Stage 3 declarative instrumentation & `goose fix` | Fork | `ct_insert_before`/`ct_wrap_fn`/`ct_register_mutant` (max 1 re-check before Optimizer), `stdlib/checks.goose`, `goose fix --codemod <script.goose> [--check]` (`ct_edit_bytes`/`ct_edit_lines` + `goose format`) | Pure-Goose coverage (`checks::fn_coverage`), `@trace` entry/exit wrapping (`checks::trace_noted`), V2–V4 guarded domain mutants (`checks::domain_mutant`), deterministic non-overlapping byte/line `SourceEdit` codemods formatted automatically via `goose format` | Completed Step 10 (`M5`). Reuses Stage 1 SoA tables & `RunCheckDirectives` bounded single re-check; zero compiler ABI lock-in. |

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
| Stage -1 pluggable surface syntax (`#syntax`) | Planned *(post-Platforms)* | `#syntax jai(braces\|indent)` ... `#syntax default`, `goose desugar` (0 reserved keywords) | Pure pre-parse translation -> canonical Goose + flat `SpanMap` + LSP semantic tokens; shares resident TinyCC JIT with Phase 23 batched `#run`; stays outside core `stdlib/` so upstream merges stay clean | See [research_pluggable_syntax_hooks.md](research_pluggable_syntax_hooks.md); Gherkin/BDD tracked separately; TLA+ remains a proof compiler, not Stage -1 syntax sugar. |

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

- **Recently merged from upstream (`fb318d84`):** stackless value-frame `coro fn` (`#469`), `RewindFlow` (`#499`), `linear` handles (`fe4f36ad`), `goose run -g` backtraces (`#459`), `mul_hi`/`mul_wide`/`add_carry`/`sub_borrow` (`#437`), `#433`, `#467`, `#468`, `#473`, `#491`, and `cute_spirv v1.15`.
- **Upstream PRs to watch for alignment/reuse:**
  - `#455` (`goose test`) — align our `expect` & C-hash test caching directly with upstream's runner.
  - `#362` (handle views) — check synergy with `u32 in a` index handles and `soa struct`.
