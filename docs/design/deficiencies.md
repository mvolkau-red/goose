# Known deficiencies of the fork, 2026-12-11

What is still missing, wrong, or weak in what was built on the `fork` branch (pruned of items shipped in Phases 11–25). Each line says where it showed up. Ordered by area; within an area, the most limiting first.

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
2. **Quantifiers are not modeled** (struct scalar fields and QF_ABV arrays are tracked symbolically in `src/z3prove.h`, but quantified clauses over contents such as sortedness remain runtime checks tested via `--contracts-prop` / `--contracts-mutate`).
3. **Loops are proved by one havocked pass.** Facts not stated as an `invariant` are lost; bounded k-induction / Z3 Spacer CHC is scheduled for Phase 29A.
4. **Overflow freedom is a goal only for `+`, `-`, `*`, `+=`, `-=`, `*=`, `++` and `--` on signed integers.** Unary minus and elementwise forms on structs and arrays keep their debug check.
5. **Requires are judged per inlined copy.** A function's entry check is dropped when every call site proves the clause, except for external/thread entries or unmodeled call expressions.
6. **Automatic struct `invariant` clauses are missing.** Sealed fields and 0-byte `sealed struct` witnesses are implemented; automatic `invariant` preservation at declaring-file exits is scheduled for Phase 29A.
7. **Full-program `--z3-bounds` is opt-in outside contract functions**, because of front-end time cost on large uncontracted programs; `--bce-hot` and `--z3-bounds=hot` (Phase 26) focus Z3 strictly on kept bounds checks inside loops (`loopdepth >= 1`).

## Ownership and sealed fields

1. **Manual `release` is not formally proved by Z3** (linear types enforce consumption structurally; `release` soundness relies on tests).
2. **No sealed capabilities wired into compiler `#run` file access yet** (`stdlib/cap.goose` provides sealed `Fs`/`Clock`/`Rng`/`Net` capabilities for user programs).
3. **Trust leaks:** `slice_pool`'s externs take sealed fields by reference.
4. **Upstream RFC tracking:** upstream ownership syntax may evolve; the fork stays aligned on syncs.

## SIMD and `par for`

1. **No chunk builtin and no proven-disjoint 2D indexing**, so `dst[y*W+x]` in `par for` is rejected (1D disjoint slices and `reduce(...)` with Z3-verified `@monoid`/`@associative`/`@commutative` work).
2. **Nested `par for` is an error**, rather than degrading sequentially.
3. **No growable locals inside a `par for` body**, and the loop variable is always `i64`.
4. **No explicit portable vector types (`v4f32`/`v8i32`), SPMD, or `par simd for`** (`simd fn` already multi-versions AVX2/AVX-512 via `GS_SIMD_TARGET1`/`gs_cpuid`).
5. **GPU compute path** (`packages/cuda_rt/` `dlopen` PTX + `stdlib/gpu.goose` + proven `abortfree` `@gpu_kernel` → PTX/GLSL) is scheduled for Phase 28.

## Stdlib and runtime

1. **SoA structs are partial:** no inline head `R[..k]`, no `&xs[i]` or row slices, and no WASM packed-moving fallback.
2. **`ordered_dictionary` and `string_dictionary` are `root struct`s** (cannot be nested inside containers or returned by value; no `remove_hashed` or arena compaction).
3. **`stable_sort` allocates `n` elements.**
4. **No dedicated hash for small integer keys** beyond default hash / SwissTable probes.
5. **SIMD UTF-8 transcoding** is not yet implemented (`valid_utf8` Keiser–Lemire SIMD, `swar`, `bits`, `csv`, `json`, `http`, `eytzinger`, `radix_sort`, Linux `io_uring`, and TLS 1.3+kTLS are all shipped).

## External TLA+ checker

1. **Tier 2** shows mixed gains over tier 1 on small models and high worker counts.
2. **Liveness:** `□P ⇒ ◇□Q`, `P ~> Q`, `◇P` and `◇□[¬A]_v` under weak and strong fairness run on
   one thread with per-edge memory, without checking that a fairness action is part of `Next`;
   combining liveness with `SYMMETRY` emits a TLC-style warning.
3. **No proof cross-features yet:** the checker does not yet use Z3 Spacer inductive invariants to
   skip BFS (scheduled for Phase 29A).
4. **Overlapping `SYMMETRY` domains:** permutation sets over overlapping domains are refused (disjoint
   unions of `Permutations(...)` are supported at both Tier 1 and Tier 2).
5. **Interpreter predicate `Init`:** a predicate `Init` with 1.38M initial states is enumerated slower
   interpreted than compiled; `tools/tla/auto.goose` handles interpret-then-compile caching automatically.

## Process and infrastructure

1. **Local benchmark timings have ±15–30% run-to-run noise** on a shared Windows host; quiet-run numbers are noted explicitly.
2. **Some early research notes** cite background sources marked `[memory]` that were not re-fetched; implementation decisions were verified directly against code and benchmarks.
