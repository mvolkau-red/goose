# What to take from Roc (and others): local functions, errors, speed

Research note, 2026-11-30. No builds were run; the C below came from `goose -o x.c` at
`-O2` (default) and `-O0`, using the WSL `goose-build-main` binary. The costs come from
reading the C, `docs/implementation.md` and `docs/design/*`. No new timings.

## 1. What local functions cost in Goose today

Goose already has the Lobster model (spec §7.6). Function values are compile-time only. A
block or a named function passed to a HOF specializes the HOF and is spliced into it
(`EmitFvCall`, impl §6.6). There are no function pointers, no closure objects, no heap and
no indirect calls at any `-O` level. A nested function is lambda-lifted: each free variable
becomes a hidden reference parameter (spec §7.5 "Implementation model", `SigParams` in
impl §6).

Test program:

```goose
fn apply<F>(xs: i64[:]) -> i64 { var s = 0; for x in xs { s += F(x); } return s; }
fn main() {
    var k = 3; var total = 0;
    fn bump(v: i64) { total += v * k; }
    let xs = [5, 1, 4];
    bump(2);
    let a = apply(xs) { it * k };
    print(a + total);
}
```

At `-O2`, everything is inlined and `k` is constant-folded. The generated C is what you
would write by hand:

```c
total_g = gs_add_i64(total_g, 6, gs_file0, 5);             /* bump(2), k folded */
for (int64_t t4 = 0; t4 < (xs_g_2.len); t4++) { x_g = xs_g_2.data[t4];
    { it_g = x_g; t8 = gs_mul_i64((gs_i64)(it_g), 3, gs_file0, 8); }   /* the block */
    s_g = gs_add_i64(t7, t8, gs_file0, 1); }
```

At `-O0`, or for a nested function that is not inlined, the C looks like this:

```c
static void bump_g(gs_i64 v_g, gs_i64 *total_g, gs_i64 *k_g);
static gs_i64 apply_g(void *xs_g_data, int64_t xs_g_len, gs_i64 *k_g); /* block's free var */
bump_g(2, &total_g, &k_g);
```

A nested function stays a call when it is recursive, above the size thresholds
(`-O2`: 16 nodes, or 96 x uses; 4x that inside a loop), on a cold path, or the body of a
`par for` (never inlined). Test with a recursive walker:

```c
static void walk_g(gs_i64 d_g, gs_i64 *lim_g, gs_i64 *count_g) {   /* lim is a `let`! */
    if (d_g >= (*lim_g)) return;
    (*count_g) = gs_add_i64((*count_g), 1, ...);
    ... if (d_g_2 >= (*lim_g)) {} else walk_g(d_g_2, lim_g, count_g); ...
```

Here is the exact cost of a nested function that is not inlined:

1. **One pointer argument per free variable, every call.** This holds even for an
   immutable `let` scalar (`lim_g`). Win64 passes 4 arguments in registers and SysV
   passes 6. A parser function with 5 captures plus its own arguments spills the rest to
   the stack on every recursive call.
2. **Loads and stores through the pointers.** `*count_g` and `*lim_g` have the same C type
   and are not `restrict`, so clang must reload `*lim_g` after each store to `*count_g`.
   It cannot keep either one in a register across the recursive calls.
3. **The caller's captured locals become address-taken.** They live in memory instead of
   registers, in the caller too.
4. **Goose's own optimizer gives up on captured variables.** The checks are on "not
   captured". Constant propagation keeps the declaration (impl §4). `sumred` and lane-mod
   vectorization need an uncaptured accumulator or counter (`ForLoop`). BCE step counters
   need uncaptured index variables (§5.7). Dupable loop splitting refuses any body with a
   captured local, nested function or function value (§6). Named-result placement needs an
   uncaptured local (`MayReachLocal`). `Reach` treats captured storage as visible to every
   callee, so `SyncReach` flushes and reloads cached stack tops around calls. The
   `<fv>_stk` cache needs no `return from` in the body.
5. **Measured:** `par x1` runs up to **1.5x slower** than a plain `for` on cheap kernels.
   The chunk sits in a nested function, and BCE cannot see that `lo..hi` lies inside the
   arrays, so bounds checks stay in and vectorization is blocked
   (`research_simd_parallel.md`). No measurement exists for the per-call overhead of a
   plain recursive nested function. That is the first thing to measure (§4).
6. **Blocks: no run-time cost, but compile time and C size grow.** Every block call site
   specializes the HOF anew. "Each check clones the body afresh" (impl §3.12), so two
   textually identical `sort(xs) { a, b => a.k < b.k }` calls give two specializations.
   For a 3,000-line `stable_sort` that is the C-size risk `research_sort.md` names.
   `bench/compile_cost.json` shows where the time goes: the C compiler takes 11.8 s on
   `main` (29.7k C lines) against 0.32 s for Goose. Fewer specializations means fewer C
   lines, which is the compile-time lever.

So "the cost of local functions" is not indirect calls; Goose never had those. It is the
cost of lambda lifting by reference once inlining stops, and the optimizations that the
"captured" flag switches off.

## 2. Roc's answers, item by item

| Roc feature | What it gives | Goose today | Cost and fit | Verdict |
|---|---|---|---|---|
| **Lambda-set specialization** (defunctionalization) | A closure is a tagged union of its captures, and a call through it is a `switch`. No heap and no indirect call, even for function values that are stored, returned or chosen with `if` ([PLDI'23 paper](https://dl.acm.org/doi/10.1145/3591260), speedups up to 6.85x in MLton and 3.45x in OCaml; Roc `crates/compiler/mono`) | Not needed for calls: values that cannot escape are already static. Run-time choice is written by hand as an ADT plus case functions (spec A.4 "Case functions as virtuals") | Adding escaping values would need flow inference across the whole program. Roc found it too hard to keep: the [Zig-rewrite notes](https://gist.github.com/rtfeldman/77fb430ee57b42f5f2ca973a3992532f) say monomorphization "needs a rewrite to fix lambda sets", and lambda-set inference is being removed. | **Take only the cheap part:** sugar that turns `let f = if c { g } else { h }` into a compiler-made ADT plus a `match`, limited to named functions with no captures. |
| **Closure = struct of captures** | One environment value instead of N arguments | `par for` already packs captures (`gs_parenv_N` plus a thunk); plain nested functions do not | Small: the codegen already exists | **Take it** (change 2) |
| **Morphic alias analysis** | Proves a refcounted value is unique, so updates happen in place ([morphic](https://github.com/morphic-lang/morphic), Roc `crates/compiler/alias_analysis`) | In place is the default: values, data stacks, no sharing. `own`/`take` (ownership RFC) makes uniqueness a type, not an inference | Roc is removing Morphic too (buggy, unmaintained solver, a "not critical" speedup; same gist) | **Skip** |
| **Perceus RC** ([Reinking et al., PLDI'21](https://www.microsoft.com/en-us/research/publication/perceus-garbage-free-reference-counting-with-reuse/)) and reuse | Exact RC plus in-place reuse with no GC | No heap sharing, so there is nothing to count. Copies are explicit (`copy(x)`) | RC would add a header and a branch to every value | **Skip.** Goose's flat values with watermarks are cheaper. |
| **Static dispatch** (replaces abilities, same gist) | `x.f()` resolves on the type of `x` at compile time, with no dictionaries | Overloads, case functions and monomorphization already do this. The spec rejects member calls of a function value (`a.F()`) | None | **Have it** |
| **Tag unions and `Result` with `?` / `try`** | Errors are values; `?` propagates them with no boilerplate | ADTs (§3.5), multiple results, `return E from f` (§7.9), `exception::try` (stdlib). A `try`-like sugar is an open item (spec App. B) | About 50 lines of parser desugaring: `e?` = `match e { Err x => return Err x, Ok v => v }`. No run-time cost | **Take it** (change 5) |
| **Platform/app split** | The app is pure; all I/O comes from the platform. Effects are capabilities, so a sandbox costs nothing | `research_linear_capability_types.md` plans this (Austral root capability plus `own`) | Already designed | **Have it** (planned) |
| **Purity inference** (`!` suffix; [langref](https://roc-lang.org/docs/main/langref/functions/), [proposal v3](https://roc-lang.github.io/zulip-export/stream/304641-ideas/topic/Purity.20inference.20proposal.20v3.html)) | You can see from a function's name or type whether it has effects; pure code cannot call effectful code | Effect summaries are inferred (impl §5.8) but not surfaced. The contracts roadmap item 5 wants "pure calls in clauses" | Cheap: the facts exist. Expose `pure fn` as a checked claim, not a naming rule | **Take it** (change 6) |
| **`expect`** | Top-level `expect` runs under `roc test`. An inline `expect` reports and continues in dev, and is stripped in release | Contracts proved by Z3, `assert`, fixture tests | Small: top-level `expect` = `#run` at compile time when constant, else a test entry | **Take it** (change 7) |
| **Dev backend, no LLVM in dev; interpreter plan** | Fast feedback: "Compile times are a huge deal" | TinyCC JIT backend (`jit_backend.md`) already skips the C toolchain | Done. The remaining lever is fewer C lines | **Have it** |
| **Compiler data layout** (SoA, Zig rewrite) | A faster compiler | Goose `goose_s` is 0.3 s | No payoff while the C compiler dominates | **Skip** |

## 3. Where other languages beat Roc on the same costs

- **Rust closure capture inference.** Rust picks a capture mode per variable: read-only
  `Copy` values by value, and only the field path that is used (2021 disjoint capture,
  [RFC 2229](https://rust-lang.github.io/rfcs/2229-capture-disjoint-fields.html)). Goose
  passes every free variable as `T*`. Roc never faces this: its captures are immutable
  values. This is the direct fix for cost 1.1 and 1.2.
- **Selective lambda lifting** (Graf and Peyton Jones,
  [arXiv 1910.11717](https://arxiv.org/abs/1910.11717)). GHC lifts a local function to
  pass free variables as arguments only when that does not exceed the argument registers.
  Otherwise it keeps one closure pointer. Goose always lifts. Choose per function: lift
  when there are 4 or fewer register arguments in total, otherwise pass an environment.
- **MLton contification** ([Fluet and Weeks, ICFP'01](https://dl.acm.org/doi/10.1145/507635.507639)).
  A local function that always returns to the same continuation becomes a block of its
  caller, even when it is too big to inline, and tail-recursive local functions become
  loops. Goose has the single-use rule and tail-recursion elimination at `-O1`, so this
  mostly matches. The gap is a big nested function called from 2 or more sites that all
  return to one join point.
- **Swift non-escaping closures**
  ([SE-0103](https://github.com/apple/swift-evolution/blob/main/proposals/0103-make-noescape-default.md)).
  A non-escaping closure keeps its context on the stack and carries no RC. Goose already
  guarantees non-escape for every function value, which is stronger.
- **Zig.** Zig has no closures: a `comptime` function parameter plus a context struct.
  That is Goose's model with less sugar, so there is nothing to take.
- **Koka FBIP** ([FP², ICFP'23](https://dl.acm.org/doi/10.1145/3607840)). Fully in-place
  functional code checked by the compiler. In Goose, in place is the default, so nothing
  beats it here.

## 4. Ranked changes for the fork

1. **Read-only captures by value, mutable captures `restrict`.** A free variable that
   neither the nested function nor any code that runs during its calls writes (for
   example a `let`; Goose's effect summaries already know) is passed as `T`, not `T*`.
   Pointer free variables get `restrict`: two distinct captured locals never alias, and
   Goose proves it (roots, §9.2).
   - What it fixes: costs 1.1 and 1.2 (reloading `*lim`).
   - Measure: ns per call of the recursive `walk` above, against the same function
     written top-level with explicit arguments; loads per call in `objdump`; clang `-O2`
     and TinyCC.
   - Prerequisite: the "is it written while captured" check, the same one used for
     definite assignment.
2. **Environment struct when free variables exceed the register budget** (selective
   lambda lifting). Above about 3 captures plus arguments, pass one pointer to a frame
   struct holding the captured locals. The caller's captured locals live in that struct,
   so this is one address instead of N. Reuse `gs_parenv_N` and the thunk code from
   `par for`.
   - Measure: ns per call on a recursive-descent parser with 5 or more captures (spills
     on Win64); C size.
3. **Scalar promotion inside out-of-line nested functions.** Copy a captured scalar into
   a local on entry and write it back on exit (and around calls whose summaries say they
   do not touch it). The "captured" flag then stops blocking `sumred`, lane-mod, BCE step
   counters and `Dupable` inside the body.
   - Measure: `par x1` against `for` on the `research_simd_parallel.md` kernels; target a
     gap below 1.1x.
4. **BCE across the nested-function boundary with contracts.** Every call site of a nested
   function is known (whole program, no escape). Derive `requires lo <= hi <= len(xs)`
   for the `par for` chunk function (and for any nested function whose callers all prove
   it) and let Z3 or BCE use it in the body.
   - Measure: bounds checks left (`checkfree`-style count) and `par x1` time.
   - This is the clean fix for the measured 1.5x.
5. **Share structurally identical block specializations.** Key a HOF specialization on a
   canonical hash of the block (variables renamed, free variables by type and root) rather
   than on the clone's identity. Today each call site gets a fresh clone.
   - Measure: `c_lines` and `cc_s` in `bench/compile_cost.py` on programs with many
     `sort`/`each` calls; C bytes per `stable_sort` instantiation (`--stats`).
   - Comptime and Z3 help here: two blocks are equal if their checked ASTs are equal; no
     prover needed.
6. **`e?` on Result-like ADTs plus a checked `pure fn`.** The `?` is parser sugar
   (Roc/Rust style, no run-time cost). It fits beside `return from` for local error
   paths. `pure fn` asserts an empty effect summary (it exists already) and unlocks
   contracts roadmap item 5 (pure calls in `ensures`).
   - Measure: lines removed from stdlib error paths; no perf change expected.
7. **Roc-style `expect`.** A top-level constant `expect` runs at compile time through
   `#run`, and the other top-level ones become a `goose test` entry. An inline `expect` is
   a non-fatal assert in debug and dropped at `-O2` unless Z3 has already proved it, in
   which case it is dropped silently.
   - Measure: compile time of the test suite.
8. **(Optional) Defunctionalized function-value choice.** Allow
   `let f = if c { g } else { h }` (named functions without captures) as sugar for a
   generated ADT plus a `match` at each call: a lambda set of size N with no inference.
   Still nothing escapes, and `own` rules apply if the value is stored.
   - Measure: `switch` against a hand-written ADT case function; they should be identical.

Skip: Morphic, Perceus/RC, abilities (static dispatch is already in), a rewrite of the
Goose compiler for speed (0.3 s against 11.8 s in cc).

Sources: Roc [functions langref](https://roc-lang.org/docs/main/langref/functions/), [Zig
rewrite notes](https://gist.github.com/rtfeldman/77fb430ee57b42f5f2ca973a3992532f), [purity
inference v3](https://roc-lang.github.io/zulip-export/stream/304641-ideas/topic/Purity.20inference.20proposal.20v3.html),
[remove morphic?](https://roc-lang.github.io/zulip-export/stream/395097-compiler-development/topic/remove.20morphic.3F.html),
Brandon, Driscoll, Dai, Berkow, Milano, "Better Defunctionalization through Lambda Set
Specialization", PLDI'23 ([MIT](https://dspace.mit.edu/handle/1721.1/150980)); Richard
Feldman, "Outperforming Imperative with Pure Functional Languages" (Strange Loop 2021, from
memory); Perceus, FP², selective lambda lifting and contification as linked above. Goose:
spec §7.5-7.7 and §7.9, impl §3.12, §4, §5.7, §6.6, `research_simd_parallel.md`,
`research_sort.md`, `bench/compile_cost.json`.
