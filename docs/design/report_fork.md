# The fork: contracts with Z3, comptime, faster sorts, data parallelism, compiled TLA+

Status, 2026-11-30. Branch `contracts-comptime` of the fork, local only. Each section says what
was built, what it buys, and what it costs at compile time. Costs come from
[bench/compile_cost.py](../../bench/compile_cost.py) (CPU seconds; the laptop was shared with
four builds, so compare rows from one run only).

## 1. Contracts, proved by Z3 at compile time

```goose
fn squares(n: i64) -> i64[>..]
    requires n >= 0
    ensures result.len == n
{
    var xs: i64[>..] = [];
    for i in n
        invariant xs.len == i      // holds on entry, kept by each pass
    {
        xs.push(i * i);
    }
    return xs;                     // so the ensures is proved, and its check is gone
}
```

- **Lowering.** The parser turns each clause into a check that aborts with the clause text and
  its line. The Z3 pass (`src/z3prove.h`) runs after bounds-check elimination, over the
  inlined code. It removes each check it proves; the rest stay as run-time checks.
- **The model.** Integers are bitvectors, so wraparound is real: Z3 refuses `i >= 0` as enough
  for `i * 2`. It also models array lengths with push/pop/resize, ifs as values, `for` ranges,
  `while` conditions, and loop invariants (proved on entry, then kept by one pass from an
  unknown state).
- **Every contract broken at least once** (the private TLA+ project's rule):
  - V1: a proof that holds for any values, or only on unreachable paths, is reported as
    vacuous.
  - V2: `--contracts-mutate` flips each operator and moves each integer literal by one in a
    contract's function. A mutant no check kills marks a clause too weak, or an equivalent
    change.
- **Bounds checks.** Bounds checks that BCE kept are judged too:
  - In functions with contracts, a stated fact removes the check. `invariant 0 <= i <= xs.len`
    removes `xs[i * 2]`.
  - `--z3-bounds` tries every function.

| Cost / benefit | Number |
| --- | --- |
| Fixture, 16 clauses at -O1 | 11 proved (2 flagged vacuous), 5 kept, each with values that break it |
| Front end, program without contracts | +0 s (the Z3 context is made only when a check exists; it was +0.3 s) |
| Front end, the 16-clause fixture | 0.05 s to 0.27 s |
| `--z3-bounds` on the TLA+ checker | 11 of 153 kept bounds checks proved, for ~9x front-end time: off by default |
| an outbox model's 6 actions as contracts (kept with the private TLA+ checker) | every action proved to keep the invariant and the 4 step properties for every state, 0.29 s CPU at compile time; without the strengthening the spec lacks, Z3 gives the unreachable counterexample (fact 0 emitted, money 0 not moved) |
| rlimit | 2,000,000 per query: 200,000 left an easy invariant unknown |

All features merged (contracts, comptime, sort, par for, ownership; 2026-11-30, load ~15, CPU s,
best of 5): the self-hosted compiler and the TLA+ checker compile in the same time with or
without Z3 (0.65/0.55 s vs 0.93/0.64 s, inside the noise); only the 16-clause contracts fixture
pays, ~0.5 s. The self-hosted compiler's C grew by 86 lines (29,697 to 29,783) across all of them.

## 2. Compile-time execution

```goose
#import tla2goose;                                   // for #run only: not in the program
#insert #run tla2goose_compile("Spec.tla", "Spec.cfg", "lib");
```

- `#insert #run f(args);` at file scope. The functions `f` needs are compiled as their own
  program on the TinyCC inside the compiler and run. The text they emit through
  `comptime.emit` is spliced in. Comptime code may read files, relative to the including file.
- **Cache:** keyed by the sources, the arguments, every file read and the compiler version. A
  hit skips TinyCC and the run.
- **Limit:** `--comptime-limit S`, in CPU seconds, default 60. Loops count ticks and check the
  clock, so no watchdog thread is needed.
- **Jai's dump:** every run's text goes to `comptime-generated/<file>.run<N>.goose`, on a hit
  too.
  - Errors, run-time aborts and `-g` line info point there.
  - Generated text can carry `//#line N "Spec.tla"` to point at its source instead.
  - `comptime.fail(msg, file, line)` makes `Spec.tla:12: error: …` the primary error.
- **Compiler internals:** `comptime.decls` gives a generator the program's declarations,
  including the `requires`/`ensures` text, as rows. Typed bodies and effects (P3) are next.
- **Editor:** the language server splices cached text, so names a `#run` declares resolve.

| Cost / benefit | Number |
| --- | --- |
| Programs without `#run` | +0 s |
| Small generator | 40 ms cold, 8-12 ms on a cache hit |
| The TLA+ compiler as a `#run` | 0.4-0.7 s cold, 0.14-0.24 s hit; a whole checker build 2.8-15 s (gcc dominates) |

## 3. Sorting and other stdlib wins

Ported from Odin's hodgepodge sort (zlib and public domain), measured, and kept only where they
win:

| Change | Before → after | Kept |
| --- | --- | --- |
| `stable_sort`: fluxsort partition and branchless cross merge | random i64 2.2-2.8x, few unique 4.4-4.9x, structs 1.6-5x; now faster than `std::sort` on i64; C lines 7,618 → 7,410 | yes |
| radix path for `sort` | 1.4x slower at 1M | no |
| float to text: Schubfach instead of bignums | 910 → 44 ns (21x); same digits on 6.5M cases | yes |
| `each_split` on a byte via memchr | 22.5 → 8.8 ns per word | yes |
| `parse_int` base 10, one overflow check | 1.6-1.8x | yes |
| `valid_utf8` (new), `load_le64/32`, `mul_hi/mul_wide` (upstream PR 437's API) | ASCII path 1.7x; the others are primitives | yes |
| dictionary lookup with a caller's hash and equality | lets interning tables use the stdlib, speed unchanged | yes |
| `rand_int` by Lemire | 0.7-0.9x of `%` on this CPU (fast divider) | no |
| dictionary tags in their own array, a zero-cost `set` | misses 2.7x | blocked: a struct may own one growable array, and a zero-size field is not allowed; both are language changes |

## 4. SIMD and data parallelism

- **Vectorize hints.** `GS_IVDEP` goes on loops whose iterations provably don't alias, and
  `restrict` on slice parameters. Loops vectorized over 78 bench programs: gcc 243 → 245,
  clang 188 → 196.
- **`par for`**, over a range, a count or an array (`par for i in n`, `par for &x, i in arr`):
  - runs on a lazy thread pool, with chunk edges rounded to 64 bytes
  - a body that writes anything other than its own elements is a compile error naming the
    write
  - an abort in a chunk is raised by the caller
  - runs sequentially under TinyCC or with `GOOSE_THREADS=1`
- **`simd for`**: the same admission rules, always hinted.
- **Bounds checks.** The Z3 tier proves bounds checks that BCE kept where contracts give the
  facts. Making `par for` chunk functions carry `lo <= hi <= len` is the next step: today one
  thread is up to 1.5x slower than a plain loop.

| 12 threads vs sequential (wall, load 10-16) | Speed-up |
| --- | --- |
| 128 MB transform with an 8 MB table | 4.6x |
| mandelbrot | 3.9x |
| saxpy, stencil | 2.0-2.2x (memory-bound, flat from 4 threads) |

## 5. TLA+ compiled to Goose: the 7 the models

`tla2goose` runs the TLA+ interpreter on partial knowledge. Constants fold, small constant sets
unroll, and each action becomes Goose guards with the successor written inside them. There are
two tiers:
- **Tier 1** keeps hash-consed values.
- **Tier 2** reads shapes off `TypeOK`: functions over constant domains become slots, and sets
  over a constant universe become bit masks.

It runs as a `#run`, so one `goose build` turns the `.tla` file into a checker.

| the largest model: 12,122,090 transitions, 1,913,736 states, depth 27 | 1 core | 12 workers |
| --- | --- | --- |
| TLC | 23 min 16 s | 7 min 29 s |
| Goose interpreter | 267-378 s | 83 s |
| **Compiled, tier 2** | **12.7 s (110x TLC)** | **7.4 s (61x)** |
| Packed state queue, peak memory (wall) | 437 → 214 MB (5.5 s) | 631 → 435 MB (3.4 → 3.25 s median of 6) |

- **Correctness.** TLC's counts on all 7 models with both tiers. All 59 of the repo's seeded
  faults agree with TLC on the broken rule, interpreted and compiled.
- **Liveness.** `□P ⇒ ◇□Q` under weak fairness. The checker stores the graph during the
  search and runs Tarjan's SCC with the fairness test, printing the lasso in TLC's format.
  a liveness outbox model and its two faults now check. Strong fairness and other shapes are refused by
  name.
- **Inductive invariants.** an outbox model's actions are written as contracts, and Z3 proves at
  compile time that each keeps the invariant (section 1).

## 6. Upstream

`scripts/upstream_watch.py` lists what changed in aardappel/goose since the last check:
- commits not yet merged here
- pull requests merged, opened or updated, and issues
- a `!` on anything that touches the fork's work

It runs every 3 hours in the working session. Upstream master was merged on 2026-11-30 (14
commits, no conflicts). They include a 64 MB Linux main-thread stack (issue 271) and the
removal of false sharing in the runtime heap (PR 329). Issue 234 (data parallelism with shared
reads and disjoint writes) is upstream's statement of `par for`: section 4 follows its
child_threads.md design.

Merged again on 2026-12-01: 26 commits (defers reaching named results, self-relative links into
removed elements, limited-array receives, MSVC fill copies, and upstream's final version of the
call-argument-flow checks). Six type-checker files conflicted with the ownership RFC the fork had
merged before upstream rebased it; both sides were kept, and the suite passes with no expected
failures left.

The fork is public as github.com/mvolkau-red/goose, branch `fork`.

Open upstream PRs worth taking when they merge: 455, a `goose test` command and testing module
(the natural home for V4 fire counters and a simulation mode); 437, wide multiply and carry
helpers in std (the fork already has the same API); 459, Goose backtraces for `goose run -g` on
a crash or abort (frames in generated code should name the comptime-generated/ file, as the
fork's aborts and #line already do).

## 7. Research for the next steps

| Note | Finding that changes the plan | First step |
| --- | --- | --- |
| research_liveness.md (private repo) | One model has liveness (an outbox model); all 17 liveness cfgs are `~>`, `◇`, `□⇒◇□` under fairness: no tableau needed | edges stored during the parallel BFS, one SCC pass per property with the fairness test; 27 liveness-only faults as the oracle |
| research_tla_z3.md (private repo) | A proved inductive invariant replaces the safety part of BFS; a smaller model's is already checked with TLC | an outbox model actions as contracts (kept with the private TLA+ checker) |
| [research_contracts_roadmap.md](research_contracts_roadmap.md) | Non-inlined calls forget everything, although BCE computes effect summaries | per-rule counters (`--stats=json`), then modular calls with `old()`, then a differential config matrix with a generator |
| [research_linear_capability_types.md](research_linear_capability_types.md) | Upstream's unmerged `rfc-ownership` branch already builds `own`/`take`/`release` (~1,850 lines) | merge it into a fork branch, add the field-write rule, then capabilities for `#run` file reads |

## 8. The test suite

All four failures that master also had are fixed; they were bugs or test assumptions, not the
environment:
- `goose format` crashed on 10,000 nested blocks. It recursed on the main thread's stack and now
  runs on the compiler thread, as compiling does.
- A JIT run that also writes its C file (`-o`) emits headers relative to that file. TinyCC
  compiles from memory, so it now gets that file's directory as an include path.
- The runtime I/O test checked file modes on a WSL Windows drive, which keeps no modes. It now
  skips that check where the filesystem cannot keep them.
