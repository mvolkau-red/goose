# Known deficiencies of the fork, 2026-11-30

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
7. **The cache does not track everything.** Environment variables, the clock and files not
   read through `os.read_file` are not in the key. Nothing restricts what a `#run` reads; the
   capability design is in research_linear_capability_types.md.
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
9. **No `--contracts=prove|off` modes.** `checkfree` does not interact with contracts. There is
   no `--audit` listing of trusted code (Vx).
10. **No verdict cache.** Z3 verdicts are not cached by a hash of the verification condition, so
    every build re-proves.
11. **Some flags lack docs.** `--contracts-test` annotations exist, but `--z3-bounds` and the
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

1. **The dictionary leaves 2.7x on misses.** Its tags should sit in their own array, but a
   struct may own only one growable array, so that needs a language change.
2. **No zero-cost `set`.** A zero-size field is not allowed (spec §3.3), so a set costs 16
   bytes a slot.
3. **Dictionary iteration is slow:** 16 ns per entry against 2.3 ns for a dense map. There is
   no insertion-ordered dictionary.
4. **No dedicated hash for small keys.** The string hash is close to wyhash.
5. **SIMD-style code written in Goose needs primitives that don't exist yet:**
   - a 64-byte bitmask API walked with count-trailing-zeros (simdjson's stage 1)
   - a multi-byte `find_any`
6. **No JSON fast path, no URL or CSV parsers, no SIMD UTF-8 transcoding** (research_lemire.md).
7. **`stable_sort` allocates n elements.** The fixed 16 KB stack buffer variant was only 1.3x,
   so it was dropped.
8. **Untried ideas:**
   - the cost of local functions (research_roc.md): read-only captures by value, `restrict` on
     mutable ones, sharing copies of identical blocks
   - Roc's `?`, `expect` and checked `pure fn`

## The TLA+ checker (kept in a private repo)

1. Fixed: the packed queue's 12-worker slowdown; workers unpack their own rows now (3.25 s, 435 MB).
2. **Tier 2 is no faster than tier 1** on a smaller model, and on 12 workers for the largest model.
3. **Liveness covers one shape:**
   - `□P ⇒ ◇□Q` with weak fairness only; strong fairness and other shapes are refused
   - it runs on one thread
   - the graph costs memory per edge
   - it doesn't check that the fairness action is part of `Next`
   - the 16 non-the liveness configs (other company models) all stop in the front end first: the `×`
     character (a vocabulary module), `CONSTANTS` in a cfg, and `~>` are not read; their
     properties are `~>` and `◇P`, shapes the liveness engine does not take yet
4. **Unsupported TLA+:** `LET` in actions is one example found; the full list is in the README.
5. **No proof cross-features.** The checker does not use inductive invariants proved by Z3 to
   skip BFS, and the generated code carries no contracts.
6. Fixed: the checkers use `#import`, an emitted `main` and `comptime.fail` (`Spec.tla:5: error: ...`).
7. **A refused `qput` in engine.goose can silently drop a job** (research_linear_capability_types.md);
   unchecked.
8. **One case is unconfirmed:** `par_property`, because TLC's reference run never finishes.
9. **Not in CI:** nothing runs the compiled checkers in the private TLA+ project's CI.

## Process and infrastructure

1. **WSL crashed once under load 15-20.** A writer killed other runs by process-name pattern.
   Suites run detached now, but a WSL crash still kills everything.
2. **Timings are noisy (±30-50%)** because the laptop is shared. There is no quiet benchmark
   machine and no CI for the fork.
3. **Only one review pass.** Nothing has had the three review rounds (review-comments plus
   ponytails) the owner asks for.
4. **Only local.** Nothing is pushed: the fork's branches exist only on this disk.
5. **Upstream is not tracked yet:** PR 455 (`goose test`) and PR 437 (`mul_wide`) to take when
   they merge; the watcher runs only while this session is open.
6. **Some research was not verified.** Several research notes cite sources marked [memory] that
   were not fetched.
