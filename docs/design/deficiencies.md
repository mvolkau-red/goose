# Known deficiencies of the fork, 2026-12-09

What is still missing, wrong, or weak in what was built on the `fork` branch (pruned of items shipped in Phases 11–21). Each line says where it showed up. Ordered by area; within an area, the most limiting first.

## Comptime

1. **Flat-data baking only:** `let T = #run f();` bakes flat data (numbers, structs, fixed arrays, slices of flat fixed-size elements); references, `T[]`, limited arrays, and nested resizables are not baked.
2. **Body-blind `#insert #run`:** `#insert #run` works in function bodies as statements or expressions, and `#run` works in expressions, but the generator's arguments are literals and module declarations rather than the enclosing function's local symbols.
3. **Unresolved AST types in `comptime.decl_*`:** `comptime.decl_*` exposes declarations as flat structs (parameters, returns, contract clauses, flags, call-graph edges), but types are still source text before name resolution, and full typed def-use / effect summaries are not yet exposed.
4. **No shared state between `#run`s:** a first directive cannot set options for later ones except via files or declarations.
5. **No threads or native packages at comptime** (TinyCC). They are refused with an error.
6. **TinyCC does not optimize or vectorize**, so a generator cannot benchmark generated kernels to pick one.
7. **Non-pure `#run` sandboxing:** `#import_file` / `#import_dir` track file inputs and `--comptime-pure` restricts `#run` to `pure fn` + compiler hooks (cached with `@pure`), while non-pure runs do not sandbox `extern` C calls, clock, or env vars.
8. **CPU limit counts loop ticks only:** infinite recursion without a loop ends at the stack limit.
9. **A `main` emitted into an imported file is ignored** (note: `#insert #run` globals already initialize at the directive's position in `src/main.cpp`, verified by `test/phase11_verify.goose`).
10. **LSP `#run` visibility:** the language server sees `#run`-generated names only from a cached run until `goose check` re-runs after an input changes.

## Contracts and Z3

1. **Calls are modular only where the callee has clauses.** Such a call judges the callee's `requires`, assumes its `ensures` (with `old(e)`), and forgets what its BCE effect summary names; a callee without clauses forgets every global and length (unless `pure fn`, which is modeled as an uninterpreted function).
2. **Array contents and quantifiers are not modeled** (struct fields are not tracked symbolically either): clauses about contents (sortedness, membership) remain runtime checks and are tested via `--contracts-prop` / `--contracts-mutate`.
3. **Loops are proved by one havocked pass.** Facts not stated as an `invariant` are lost; the prover infers no invariants.
4. **Overflow freedom is a goal only for `+`, `-`, `*`, `+=`, `-=`, `*=`, `++` and `--` on signed integers.** Unary minus and elementwise forms on structs and arrays keep their debug check.
5. **Requires are judged per inlined copy.** A function's entry check is dropped when every call site proves the clause, except for external/thread entries or unmodeled call expressions.
6. **Struct and type invariants are missing.** Sealed fields exist, but invariants are not automatically checked at every declaring-file exit.
7. **Bounds proofs are opt-in outside contract functions (`--z3-bounds`)**, because of front-end time cost on large uncontracted programs.

## Ownership and sealed fields

1. **Manual `release` is not formally proved by Z3** (linear types enforce consumption structurally; `release` soundness relies on tests).
2. **No sealed capabilities wired into compiler `#run` file access yet** (`stdlib/cap.goose` provides sealed `Fs`/`Clock`/`Rng`/`Net` capabilities for user programs).
3. **Trust leaks:** `slice_pool`'s externs take sealed fields by reference.
4. **Upstream RFC tracking:** upstream ownership syntax may evolve; the fork stays aligned on syncs.

## SIMD and `par for`

1. **No chunk builtin and no proven-disjoint 2D indexing**, so `dst[y*W+x]` in `par for` is rejected (1D disjoint slices and `reduce(...)` with Z3-verified `@monoid`/`@associative`/`@commutative` work).
2. **Nested `par for` is an error**, rather than degrading sequentially.
3. **No growable locals inside a `par for` body**, and the loop variable is always `i64`.
4. **No explicit portable vector types (`v4f32`/`v8i32`), SPMD, `par simd for`, or `target_clones`** (Phase 23+).
5. **No GPU compute path:** GLSL kernel emission remains proposal-only.

## Stdlib and runtime

1. **SoA structs are partial:** no inline head `R[..k]`, no `&xs[i]` or row slices, and no WASM packed-moving fallback.
2. **`ordered_dictionary` and `string_dictionary` are `root struct`s** (cannot be nested inside containers or returned by value; no `remove_hashed` or arena compaction).
3. **`stable_sort` allocates `n` elements.**
4. **No dedicated hash for small integer keys** beyond default hash / SwissTable probes.
5. **SIMD UTF-8 transcoding** is not yet implemented (`swar`, `bits`, `csv`, `json`, `http`, `eytzinger`, `radix_sort` are shipped).
6. **True Linux `io_uring` ring + TLS 1.3 handshake** in `packages/http_io` remain planned for Phase 24 (`epoll` + `SO_REUSEPORT` + `kTLS` socket offload helper are shipped).

## External TLA+ checker

1. **Tier 2** shows mixed gains over tier 1 on small models and high worker counts.
2. **Liveness:** `□P ⇒ ◇□Q`, `P ~> Q`, `◇P` and `◇□[¬A]_v` under weak and strong fairness run on
   one thread with per-edge memory, without checking that a fairness action is part of `Next`;
   symmetry with liveness is refused (as in TLC).
3. **No proof cross-features:** the checker does not yet use Z3-proved inductive invariants to
   skip BFS, and generated code carries no contracts.
4. **Refused `qput` return value** can be silently dropped when `qlimit` is set
   (see `research_linear_capability_types.md`); motivates a `@must_use` check.
5. **Interpreter or compiled is a choice the user makes.** On an external corpus (94 cfgs), the
   interpreter is best below about a million transitions (77 of 93 under a second; a gcc build costs
   1.5-3 s, up to 15 s) and the compiled checker 3-35x faster above it; `--fast` (TinyCC) checkers
   run 6-9x slower than gcc's. Interpreting first and compiling past a budget would take the corpus
   from 390 s to 105-122 s; not built (followup_plan Phase 25 item 4).
6. **Induction checks interpreted:** a predicate `Init` with 1.38M initial states is enumerated 13x
   slower than compiled and on one thread; with 8 workers memory reaches 2.0-2.6 GB.
7. **The parity numbers came from another copy.** Until 2026-12-09 the docs gave parity figures
   measured with a copy of the checker kept beside the external specs, which had diverged from
   `tools/tla`; `tools/tla` itself then gave TLC's results on 82 (interpreted) and 70 (compiled) of
   94, and gives them on 93 of 94 now. Run the corpus on `tools/tla` itself before quoting a figure.
8. **`SYMMETRY` limits:** a spec with `SYMMETRY` compiles to tier 1, since the orbit hash reads value
   ids and not tier-2 masks and slots; permutation sets over overlapping domains are refused (unions
   of `Permutations` over disjoint sets are the supported, common case).

## Process and infrastructure

1. **Local benchmark timings have ±15–30% run-to-run noise** on a shared Windows host; quiet-run numbers are noted explicitly.
2. **Some early research notes** cite background sources marked `[memory]` that were not re-fetched; implementation decisions were verified directly against code and benchmarks.
