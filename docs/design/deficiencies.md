# Known deficiencies of the fork, 2026-12-01

What is missing, wrong or weak in what was built, from the problems met while building it. Each
line says where it showed up. Ordered by area; within an area, the most limiting first.

## Comptime

1. Fixed: `let T = #run f();` bakes what `f` returns as static data (a number, struct or
   fixed array as itself, a `T[>..]` or slice of flat fixed-size elements as a `const T[:]`),
   with no printing and parsing of literals. What is left: the value is flat data (no
   references, no `T[]`, no limited arrays, no nested resizables), and its type must be
   spellable in the including file.
2. Fixed: `#insert #run` stands in a function body, as statements or as an expression, and
   `#run` as a value anywhere in an expression. The run's program still sees nothing of the
   body: its arguments are literals and what the generator's modules define.
3. Partly fixed: `comptime.decl_*` give the declarations as flat structs (functions with
   parameter, return and clause rows, flags as bits). Types are still text as written, before
   names resolve. Typed bodies, effects and def-use (P3) are not exposed, so metaprograms
   cannot check linearity, effects or contracts on bodies.
4. **No shared state between `#run`s.** A first directive cannot set options for later ones;
   the workarounds are a file or `decls`.
5. **No threads or native packages at comptime** (TinyCC). They are refused with an error.
6. **TinyCC does not optimize or vectorize**, so a generator cannot benchmark the kernels it
   generates in order to pick one.
7. Partly fixed: `#import_file "x" as name;` declares a `#run`'s file inputs, whose content is in
   the key, and a read of a file nobody declared is a warning (an error under
   `--comptime-strict`); `--comptime-pure` lets a `#run` call only `pure fn`s and the compiler's
   hooks (no file, no clock), kept with `@pure` in its cache entry. What is left: the environment
   variables, the clock, directory listings and C called through `extern` are not tracked for
   non-pure runs, and native code is not sandboxed; the capability design is in
   research_linear_capability_types.md.
8. **The limit misses recursion.** The CPU limit counts loop ticks only, so infinite recursion
   without a loop ends at the stack limit.
9. **Globals initialize in an odd order.** Globals in emitted text initialize after the
   including file's.
10. **A `main` emitted into an imported file is ignored**; only the root file's counts.
11. **Editor and parser gaps.** The editor sees `#run` names only from a cached run, and shows
    nothing until `goose check` after an input changes. The tree-sitter grammar is not updated.

## Contracts and Z3

1. **Calls are modular only where the callee has clauses.** Such a call judges the callee's
   `requires`, assumes its `ensures` and forgets what its BCE effect summary names; a callee
   without clauses forgets every global and length, as before. `old(e)` exists. Annotations hold
   at -O0 and -O1.
2. **Array contents are not modeled.** Neither are struct fields or quantifiers: an element read
   is an unknown. Clauses about contents (sortedness, membership) and typestate cannot be
   proved.
3. **Loops are proved by one havocked pass.** Facts not stated as an `invariant` are lost; the
   prover infers no invariants.
4. **Overflow freedom is a goal only for `+`, `-`, `*`, `+=`, `-=`, `*=`, `++` and `--` on signed
   integers.** Unary minus and the elementwise forms on structs and arrays keep their debug check.
   Only bodies the prover walks (those with clauses, clause calls or, with `--z3-bounds`, kept
   bounds checks) are judged.
5. **Requires are judged per inlined copy.** A function's own entry check is dropped when every
   call site proves the clause, except for functions reached some way a site cannot describe
   (export, thread entry), and a call the prover does not judge (a global initializer, a call
   inside an expression it does not model) keeps it.
6. **Struct and type invariants are missing.** There are sealed fields, but no invariant checked
   at the declaring file's exits.
7. **Only V1 and V2 of the mutation ladder exist.**
   - V2 deletes a call, assignment or `++`/`--` statement, one at a time; not a `let`, a `return`,
     a loop or a branch.
   - Mutants are operator flips and ±1 literals only.
   - There is no V3 run-time kill matrix and no V4 fire counters. The design is in
     research_vx_dst.md.
8. **Bounds proofs are opt-in.** Outside functions with contracts it is `--z3-bounds`, because
   the yield is 11 of 153 for 9x the front-end time on the TLA+ checker.
9. **No `--contracts=prove|off` modes.** `checkfree` does not interact with contracts.
   `--audit` lists the extern and trusted functions a program reaches, by file; it does not
   list what a trusted function assumes (Vx).
10. **Pure calls only are modeled.** A call of a `pure fn` (or one inferred pure, purity.h) is an
    uninterpreted function of its arguments, and forgets nothing; any other call without a modular
    contract still forgets every global and length.
11. **No verdict cache.** Z3 verdicts are not cached by a hash of the verification condition, so
    every build re-proves.
12. **Some flags lack docs.** `--contracts-test` annotations exist, but `--z3-bounds` and the
    mutants flags are not in the spec, only in command_line.md.

## Ownership and sealed fields

1. **Not proved.** `release` is not proved by contracts or mutants; a script deletes each
   release in one sample instead.
2. **No sealed capabilities for `#run` file access.**
3. **Trust leaks.** The slice pool's externs take sealed fields by reference, which is a trust
   leak noted by the writer.
4. **The RFC is unstable upstream.** Upstream may rewrite it, and the fork follows its syntax.

## SIMD and `par for`

1. **One thread is up to 1.5x slower than a plain loop.**
   - The chunk function keeps its bounds checks and gets no `lo <= hi <= len` contract.
   - Captured variables are passed as non-restrict pointers (research_roc.md).
2. **No chunk builtin and no proven-disjoint indexing**, so `dst[y*W+x]` is rejected.
3. **No reductions** (parallel sum), and no growable locals in a body.
4. **Nesting is limited.** A nested `par for` is an error, where the design says to run it
   sequentially.
5. **The loop variable is always `i64`.**
6. **No explicit vector types, SPMD or `par simd for`.** `target_clones` is not done, and
   nothing was measured on MSVC.
7. **The pool parks on condition variables**; there is no spinning phase for short bodies.
8. **No GPU path**: printing kernels to GLSL is proposal only.

## Stdlib and runtime

1. Fixed: the dictionary keeps its tags apart from its slots in a `soa struct` (misses
   1.6-1.9x faster, hits unchanged), and zero-size fields make `set` (`dictionary<K, empty>`)
   12 B a slot for u64 keys (soa_structs.md).
2. **Soa structs are partial:** no inline head `R[..k]`, no `&xs[i]` or slices of rows, no
   wasm form (it needs a packed, moving fallback), and the tree-sitter parser does not know
   them yet.
3. Fixed: `ordered_dictionary` (insertion order, iteration 4-10x faster) and `string_dictionary`
   (owns its keys in a byte arena). Both are root structs, so not fields or results; no
   `remove_hashed`, no arena compaction.
4. **No dedicated hash for small keys.** The string hash is close to wyhash.
5. **SIMD-style code written in Goose needs primitives that don't exist yet:**
   - a 64-byte bitmask API walked with count-trailing-zeros (simdjson's stage 1)
   - a multi-byte `find_any`
6. **No JSON fast path, no URL or CSV parsers, no SIMD UTF-8 transcoding** (research_lemire.md).
7. **`stable_sort` allocates n elements.** The fixed 16 KB stack buffer variant was only 1.3x,
   so it was dropped.
8. **Local functions that stay calls** pass every capture as a non-restrict pointer
   (research_roc.md): read-only captures by value and shared copies of identical blocks are
   not done. (`?`, `??` and a checked `pure fn` are built: goose_spec.md 6.7 and 7.16.)

## External TLA+ checker benchmark notes

1. Fixed: multi-worker queue unpacking bottleneck (workers unpack their own rows now).
2. **Tier 2** shows mixed gains over tier 1 on small models and high worker counts.
3. **Liveness:** `□P ⇒ ◇□Q`, `P ~> Q`, `◇P` and `◇□[¬A]_v` under weak and strong fairness run on
   one thread with per-edge memory, without checking that a fairness action is part of `Next`;
   symmetry with liveness is refused (as in TLC).
4. **No proof cross-features:** the checker does not yet use Z3-proved inductive invariants to
   skip BFS, and generated code carries no contracts.
5. **Refused `qput` return value** can be silently dropped when `qlimit` is set
   (see `research_linear_capability_types.md`); motivates a `@must_use` check.
6. **Interpreter or compiled is a choice the user makes.** On an external corpus (94 cfgs), the
   interpreter is best below about a million transitions (77 of 93 under a second; a gcc build costs
   1.5-3 s, up to 15 s) and the compiled checker 3-35x faster above it; `--fast` (TinyCC) checkers
   run 6-9x slower than gcc's. Interpreting first and compiling past a budget would take the corpus
   from 390 s to 105-122 s; not built (followup_plan Phase 25 item 4).
7. **Induction checks interpreted:** a predicate `Init` with 1.38M initial states is enumerated 13x
   slower than compiled and on one thread; with 8 workers memory reaches 2.0-2.6 GB.
8. **The parity numbers came from another copy.** Until 2026-12-09 the docs gave parity figures
   measured with a copy of the checker kept beside the external specs, which had diverged from
   `tools/tla`; `tools/tla` itself then gave TLC's results on 82 (interpreted) and 70 (compiled) of
   94, and gives them on 93 of 94 now. Run the corpus on `tools/tla` itself before quoting a figure.
9. **`SYMMETRY` limits:** a spec with `SYMMETRY` compiles to tier 1, since the orbit hash reads value
   ids and not tier-2 masks and slots; permutation sets over overlapping domains are refused (unions
   of `Permutations` over disjoint sets are the supported, common case).

## Process and infrastructure

1. **One machine for everything.** Eight parallel compiler builds and suites hung WSL for two
   hours and filled the disk; since then one heavy job runs at a time (`~/heavy.sh`, a flock)
   with one session kept attached, so work lands in sequence, about 10 minutes per job.
2. **Timings are noisy (±30-50%)** on a shared laptop; quiet-run numbers are marked as such.
3. **CI exists but is not green yet:** the draft overview PR (github mvolkau-red/goose #1) runs
   upstream's GitHub Actions on Linux, macOS, Windows, ASan and tree-sitter; the fixes for all
   five are merged here and wait for the next push to be confirmed.
4. **Only one review pass.** The work has not had the three review rounds (review-comments plus
   ponytails) the owner asks for.
5. **Upstream PRs to take when they merge:** 455 (`goose test`), 437 (`mul_wide`, already the
   same API), 459 (backtraces under `goose run -g`). The watcher runs only while a session is
   open.
6. **Some research was not verified.** Several research notes cite sources marked [memory] that
   were not fetched.
