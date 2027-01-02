# Contracts after the Z3 tier: gaps, modular calls, refinements, compiler instrumentation

> [!NOTE]
> **Implementation Feedback (`HEAD baead99c`, 2026-12-21)**: `R2` (modular calls + `old()` + `bce.effects` + `@z3::opaque`/`@z3::fuel`), `R3` (Z3 overflow proof goals), `--z3-stats`/`--z3-quake`, AND **`Step 43-0` (`fc7a46c8`: `--opt-limit N` `R4` bisection + Z3 index-type element assumptions `v < a.len`)** are all **✅ SHIPPED**!  
> **2026-12-21 Trio Superseding Updates** (see [`research_agda_and_peer_pl_synergies.md`](research_agda_and_peer_pl_synergies.md) & [`correction_plan.md`](correction_plan.md)):
> - **Supersedes §1 row 7 & §5 `"Not planned: decreases"`**: Opt-in zero-parser **`@z3::decreases(x)` / `@z3::decreases(hi - lo)`** (`CP-143`, `~60–80` Gfork-only C++ in `src/z3prove.h`) is now scheduled in **`Step 44-0`**, upgrading `CP-024`'s `partial_recursive_fns` into total-correctness proofs alongside COI `st.pc` slicing and unused-assumption diagnostics.
> - **SPARK Silver `nochk` Gap (`CP-027`)**: While Z3 overflow proving shipped, `src/bce.h` still sets `nochk = true` **0 times** (leaving 358 `as!` casts & 0 `checkfree` fns across 5 stdlib codecs); a minimal `bce.h` hook delegating to Gfork-only `src/bce_claims.h` + `u64`/`|`/`<<` intervals is scheduled in **`Step 44-0`**. `R5`–`R8` remain parked/deferred.

2026-11-30. Research note, no code. Read with [contracts_smt_comptime.md](contracts_smt_comptime.md)
(design, V1/V2), [report_fork.md](report_fork.md) (numbers) and
[research_metaprogramming.md](research_metaprogramming.md) (P1-P4 tables). Code facts are from
`src/z3prove.h`, `src/bce.h`, `src/optimize.h`, `src/main.cpp`, `stdlib/std.goose`,
`bench/bce_fuzz.py`, `test/goose_in_goose/README.md`. External sources were not fetched for this
note: they are cited from memory **[memory]** with the canonical URL, to be checked before any of
it is quoted upstream.

## 0. What the tier is today (the baseline every gap is measured against)

- Walks each live specialization **after inlining and BCE**; a proved check becomes `true`.
- Integers are bitvectors; `.len` of a variable is an unknown in 0..2^48 with push/pop/pop_n/
  clear/resize effects; ifs merge as `ite`; loops: one pass from a havocked state, invariants
  proved on entry and preserved.
- **A non-inlined call** (`NK_Call`, z3prove.h:296): arguments walked, result `Fresh`,
  `ForgetEffects()` drops **every global and every length**, by-reference arguments forgotten.
  The callee's `ensures` is not assumed. Fields, elements, floats are fresh unknowns.
- V1 vacuity and V2 body mutants exist; the annotations hold at -O1 only.
- Numbers: 16-clause fixture 11 proved, 5 kept; `--z3-bounds` on tlc.goose: 11 of 153 kept bounds
  checks for ~9x front-end time; rlimit 2M per query.

## 1. Gap list against the established verifiers

What each one proves that this tier cannot. "Goose" column: does the tier have it.

| Capability | Dafny | SPARK | Frama-C WP | Why3 | Verus | Prusti | Creusot | LiquidH | F* | Viper | Goose |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Array contents in clauses | yes | yes | yes | yes | yes | yes | yes | measures | yes | yes | no (elements fresh) |
| Quantifiers (`forall i in range`) | yes | yes | yes | yes | yes, triggers | yes | yes | via refinements | yes | yes | no |
| Frames: what a call may write | `modifies` | `Global` (inferred by flow) | `assigns` | `writes` | ownership | ownership | ownership | pure | effects | permissions | inferred in BCE, **unused by the prover** |
| `old(e)` in ensures | yes | `'Old` | `\old` | `old` | `old` | `old` | `^`/`*` prophecy | n/a | `old`/heap | `old` | no |
| Modular calls (assume ensures) | yes | yes | yes | yes | yes | yes | yes | yes | yes | yes | **no: inlined or forgotten** |
| Termination (`decreases`) | yes | `Subprogram_Variant` | `loop variant` | `variant` | `decreases` | no | `variant` | yes | yes | no | no |
| Absence of overflow as a goal | yes | Silver | RTE plugin | yes | yes | yes (opt-in) | yes | no | machine ints | no | side condition only, not a goal |
| Purity / functions in specs | `function` | `Pure_Function`, ghost | logic functions | `function` | `spec fn` | `#[pure]` | `#[logic]` | measures | `Tot` | heap-dep functions | no calls in clauses |
| Abstract predicates | yes | `Ghost` + `Type_Invariant` | predicates | yes | `spec` | `#[predicate]` | yes | yes | yes | `predicate` fold/unfold | no |
| Ghost code, lemmas | yes | yes | yes | yes | `proof fn` | `prusti_assert` | yes | proof terms | yes | yes | **rejected by design** |
| Separation logic / permissions | dynamic frames | no (no aliasing) | no | no | linear ghost | via Rust types | via Rust types | no | Steel/Pulse | yes (core) | no |
| Flow analysis (init, data deps) | n/a | Bronze: `Depends`, init | Eva/RTE | n/a | Rust | Rust | Rust | n/a | n/a | n/a | definite-init in typecheck only |

SPARK's adoption levels (Stone: SPARK subset; Bronze: flow analysis; Silver: absence of run-time
errors; Gold: key integrity properties; Platinum: full functional correctness) **[memory]**,
AdaCore "Implementation Guidance for the Adoption of SPARK",
https://www.adacore.com/books/implementation-guidance-spark. Goose today sits between Bronze and
Silver: bounds and overflow checks exist and BCE removes most; the Z3 tier removes some of the rest.
**Silver is the right target**: every kept check proved or justified, which is also what unlocks
vectorization (research_simd_parallel.md).

Sources **[memory]**: Dafny reference manual https://dafny.org/latest/DafnyRef/DafnyRef;
SPARK UG https://docs.adacore.com/spark2014-docs/html/ug/; ACSL and WP
https://frama-c.com/html/acsl.html, https://frama-c.com/fc-plugins/wp.html; Why3
https://www.why3.org/doc/; Verus (Lattuada et al., OOPSLA 2023)
https://verus-lang.github.io/verus/guide/; Prusti (Astrauskas et al., OOPSLA 2019)
https://viperproject.github.io/prusti-dev/user-guide/; Creusot (Denis, Jourdan, Marché, ICFEM 2022)
https://github.com/creusot-rs/creusot; Liquid Types (Rondon, Kawaguchi, Jhala, PLDI 2008),
https://ucsd-progsys.github.io/liquidhaskell/; F* https://fstar-lang.org/tutorial/; Viper
(Müller, Schwerhoff, Summers, VMCAI 2016) https://www.pm.inf.ethz.ch/research/viper.html.

### Ranked by value for real Goose code vs cost

Value judged on three targets: the TLA checker (the TLA+ checker's `tlc.goose`, 153
kept bounds checks, state arrays indexed by values read from other arrays), the stdlib sort
(`stdlib/std.goose` 683ff: index arithmetic `n8 * 7`, `sort_partition` returning `lt - 1`, an
explicit range stack, no recursion) and goose-in-goose (3.3k lines, large non-inlined functions,
recursive descent parser and checker).

| # | Gap | Value | Cost | Why |
|---|---|---|---|---|
| 1 | Modular calls: assert requires, assume ensures, havoc only the callee's effects | high | medium | Anything not inlined is a wall today: every global and every length is lost. Recursive parser/checker in goose-in-goose, big out-of-line functions in tlc. Effects already exist (§2). |
| 2 | Overflow freedom as a proof goal (SPARK Silver) | high | low | Same query shape as `IndexCheck`; a kept overflow check blocks vectorizing just as a bounds check does. `sort_pivot`'s `n8 * 7` is provable from `n8 = len / 8`. |
| 3 | Element arrays + bounded `forall` over a range | high | medium-high | tlc indexes `xs[ys[i]]`: needs `forall k in 0..ys.len: ys[k] < xs.len`. Z3 arrays plus quantifiers bounded by a range; rlimit holds the cost. Index types already cover the grow-only case (§3). |
| 4 | `old(e)` in ensures | medium | low | A snapshot at entry; `ensures xs.len == old(xs.len) + 1`. Needed as soon as calls are modular. |
| 5 | Pure calls in clauses (uninterpreted function + its ensures) | medium | medium | `ensures is_sorted(v)` style; purity is decidable from Effects (empty, not opaque). |
| 6 | Frames written by hand (`modifies`) | low | low | Inference beats annotation here: SPARK generates `Global` by flow analysis for the same reason. Report the inferred effect set instead (`--contracts-report`). |
| 7 | Termination (`decreases`) | low | medium | A hang is seen in testing; partial correctness is what removes checks. Skip. |
| 8 | Abstract predicates, ghost code, lemmas | low | high | Design rejects them (a clause needing a proof script is the wrong clause). Keep rejecting. |
| 9 | Separation logic / permissions | low | very high | Goose's ownership and RF checks already rule out the aliasing SL exists for, as Rust does for Prusti/Creusot. Use those facts, do not build SL. |

Full functional correctness of the sort (sorted and a permutation) is Platinum, costs ghost
state (multisets) in every verifier above, and is out. Gold-level facts that are cheap and useful:
`sort_partition` ensures `0 <= result < v.len`, `sort_median3` ensures the result is one of a, b, c.

## 2. Modular vs inlined

**When inlining breaks** (`Optimizer::TryInline`, optimize.h ~804): never into a recursive cycle
(`incycle`/`isrec`), not past `MAXNEST`, not big multi-use bodies, not `noinline`, not dynamic
dispatch, not at -O0. Each of those leaves an `NK_Call`, and after it the prover knows nothing about
globals or any length. Consequences: annotations differ between -O0 and -O1; a clause proved at
one call site is unproved at another; recursion is never verified; per-copy work grows with
inlining depth (the 9x on tlc).

**What "assume ensures, havoc effects" needs**:

1. **The callee's clauses as expressions.** The parser lowers them into the callee's body as
   `IfExpr` tagged `contract` (ast.h:1271, 1 requires, 2 ensures). Collect them per `FnSpec` once
   (walk the body, take the conditions), and keep `result` as a binder.
2. **At the call**: evaluate arguments, judge the requires with parameters bound to them (as a
   check at the site, so it is proved or kept there, and the callee copy can then drop it under
   `--contracts=prove`), make the result fresh, then assume each ensures with parameters and
   `result` bound.
3. **Havoc exactly the effects.** `BCE::effects` (bce.h:763, `map<FnSpec*, Effects>`) already
   holds, per live specialization to a fixpoint over the call graph (`ComputeEffects`,
   bce.h:3558): `params`/`intparams` (argument positions resized/overwritten or int-written),
   `vars`/`intvars` (globals), `opaque`/`intopaque` (anything). Today `BCE bce(ast)` is a local in
   main.cpp:1740 and the prover is constructed after it: pass `bce.effects` to `ContractProver`.
   Then replace `ForgetEffects()` at a call by: forget `vars ∪ intvars` and the arguments in
   `params ∪ intparams`; forget all only when `opaque`. Lengths survive unless the global/param
   is in `params`/`vars` (a resize). This alone should help bounds proofs after calls.
4. **`old(x)`**: at the callee's entry, bind `old_x` to the parameter's/global's value; at a call
   site, `old` in the assumed ensures is the pre-call value, which the walker still holds.
5. **Recursion**: assuming the callee's ensures at a recursive call is sound for partial
   correctness (induction on call depth), which is all that dropping a check needs: a
   non-terminating run never reaches the dropped check. Dafny/Why3 do the same and add `decreases`
   only for total correctness.
6. **Inline or modular per site**: keep the inlined walk (it is stronger: it sees the body), and
   use the modular rule only for the calls that stayed calls. Callers then depend on callee
   clauses only, so the VC cache key becomes (body hash, callee clause hashes), as Dafny's
   modular verification caches per method.

Soundness note: `ensures` of a callee whose own check is kept at run time may still be assumed,
because the program aborts before returning a value that breaks it. That matches the tier's
existing rule ("a check is assumed to hold after it").

## 3. Refinement types as sugar

Goose already has one refinement type: **index types** (goose_spec §1099). `u32 in nodes` means
`{ v: u32 | v < nodes.len }`; it is checked where it is made (`x as (u32 in nodes)`), carried
through fields, elements and parameters, and assumed where it is used. It is sound without a
prover because `nodes` is a grow-only global: the predicate is **stable** (no write can make it
false). That is Liquid Haskell's key restriction in another form: refinements are drawn from a
fixed set of qualifiers so checking stays decidable (Rondon et al. 2008, **[memory]**).

Liquid-style `i64{ v >= 0 }` as sugar over requires/ensures:

| Written on | Lowers to | Notes |
|---|---|---|
| parameter `x: i64{ P(v) }` | `requires P(x)` | free, same machinery |
| result `-> i64{ P(v) }` | `ensures P(result)` | free |
| local `let x: i64{ P } = e` | check after `e`, fact after | an assert |
| field / element / global | check at every store, fact at every load | needs P stable (below) |
| type alias `type Nat = i64{ v >= 0 }` | the above wherever `Nat` appears | |

**Minimal set worth having**: predicates over `v`, constants, and lengths of grow-only globals,
combined with `&&` and comparisons. Every such predicate is stable, so stores are the only check
points and loads need no proof (exactly like index types). Excluded: predicates over mutable
variables (`v < n` with `n` writable), which would need re-checking at every write to `n`; and over
other fields of the same struct (dependent records), which is F*/Liquid territory.

Cheap prover win first: the prover reads an element of index type as fresh today; it should
assume `v < a.len` (and `v <= a.len` for `upto`) for any value of index or bound type. Then
generalize: a refined element type is `forall` sugar (`i64{v < 8}[>..]` = every element < 8),
which gives gap 3 without writing quantifiers.

Do not build: inference of refinements (Liquid's fixpoint over qualifiers), dependent function
types. Achavasse's Goose (`sint(32) where [@val>0]`, research_metaprogramming.md) has the same sugar.

## 4. Instrumenting the compiler itself

What exists: `--stats` (optimizer: inlined, basecases, folded, propagated, tailloops,
reassociated; BCE elided/total; contracts proved/vacuous/refuted/unknown/overbudget; mutants),
`--bce-lines` (per-line outcomes "for comparing two builds of the pass"), `--contracts-report`,
`--dump`/`--specs`, `bench/compile_cost.py`, `bench/bce_ab.py`, **`bench/bce_fuzz.py`**
(differential fuzzing of BCE: generated loop shapes with off-by-one mutations, JIT run with BCE
on and off, outputs compared), and the goose-in-goose 3-stage bootstrap fixed point plus JIT vs
native C equality.

| Technique | Prior art | Goose form | Finds | Bugs per hour | Cost |
|---|---|---|---|---|---|
| Per-rule counters + time | LLVM `STATISTIC` / `-stats`, `-time-passes` (https://llvm.org/docs/ProgrammersManual.html) **[memory]**; GCC `-fopt-info`, `-fdump-tree-*` (https://gcc.gnu.org/onlinedocs/gcc/Developer-Options.html) **[memory]** | a counter per BCE fact kind/rule, per optimizer rewrite kind, per prover query (rlimit used from `Z3_solver_get_statistics`, result, wall time); `--stats=json`; summed over the test suite | rules that never fire (dead code or no test), rules that fire with no test, slow queries | medium (indirect) | low |
| Coverage of compiler paths | gcov/llvm-cov | build the C++ compiler with coverage, run `test/run_tests.py`; per-file line/branch report for `bce.h`, `optimize*.h`, `z3prove.h` | untested branches in passes | medium | low (one build) |
| Bisect a miscompile to one rewrite | LLVM `-opt-bisect-limit` (https://llvm.org/docs/OptBisect.html), GCC `-fdbg-cnt` **[memory]** | `--opt-limit N`: apply only the first N rewrites/elisions/proofs, global counter | triage time: a fuzz diff to the one rewrite | high (multiplier) | low |
| Differential testing, config matrix | Csmith's method; EMI (Le, Afshari, Su, PLDI 2014) **[memory]** | same program under -O0/-O1, BCE on/off, z3 on/off, TinyCC JIT/native cc, ASan; compare output **including the abort message**, since Goose aborts are defined | miscompiles, unsound elisions/proofs | **highest** | low (bce_fuzz.py exists) |
| Random program generator | Csmith (Yang, Chen, Eide, Regehr, PLDI 2011: 325+ bugs) **[memory]**; YARPGen (Livinskii, Babokin, Regehr, OOPSLA 2020) **[memory]** | generalize bce_fuzz.py to inliner, TRE, base-case, reassoc, contracts (random clauses: a wrong proof turns an abort into a wrong output); later a Goose program run by `#run` | optimizer and prover bugs | high | medium |
| goose-in-goose vs C++ | differential compilers (Csmith used GCC vs LLVM) | compile the test corpus with both on the shared subset; compare program output, not just the self-compile fixed point | front-end and codegen disagreements in both | medium (subset is narrow, README: not a spec) | low |
| Translation validation | Alive2 (Lopes et al., PLDI 2021) for LLVM InstCombine **[memory]**; CompCert proves the compiler instead (Leroy, CACM 2009) **[memory]** | reuse z3prove's symbolic executor: per specialization, prove the pre-optimizer body and the post-optimizer body return the same value for loop-free bodies | wrong rewrites, with a counterexample | high for optimizer bugs | medium |
| Mutation testing of the compiler | V2 for passes; Dredd (mutant schemata for Clang/LLVM, Donaldson group) **[memory]** | schemata: each mutable operator in `bce.h`/`z3prove.h` reads `getenv("GOOSE_MUTANT")`, one build, N test runs; a surviving mutant in BCE is an untested rule | test-suite gaps (unsound mutants not caught) | low-medium (finds gaps, not bugs) | medium; many test runs |
| Comptime self-tests | Zig's `test` blocks and behavior tests per backend **[memory]** | `#run` asserts over P2/P3 tables (every `Node::origin` valid, every live spec has effects) | internal invariant breaks | low until P3 exists | needs P3 |

Ranking by bugs per hour **here**: (1) the differential config matrix driven by a generator, since
the harness exists and Goose aborts make every program defined, so no UB filter is needed (the
hardest part of Csmith); (2) `--opt-limit` to cut triage time per diff; (3) per-rule counters and
coverage to aim the generator at rules nothing reaches; (4) translation validation of the
optimizer with the prover already built; (5) compiler mutation last: it measures the tests, it
does not find bugs.

Metaprogramming's part: the counters and coverage need no comptime. Comptime earns its place for
the generator (a Goose program producing Goose programs, `#insert #run gen(seed)` so one build
both makes and compiles the case) and for P3-based self-checks; instrumentation *of user code*
(`ct_insert_before`, `ct_wrap_function`, research_metaprogramming.md §3.2 iv) is the same
insertion list the compiler's own counters would use.

## 5. Roadmap

Each step lists what to measure on the three targets (tlc.goose, std sort tests, goose-in-goose)
and the fixture: proved checks, run-time checks removed, compile-time cost
(`bench/compile_cost.py`, CPU s, same run only).

| Step | Content | Measure | Done when |
|---|---|---|---|
| R1 | **Counters and time**: per BCE rule, optimizer rewrite, prover query (result, rlimit spent, ms); `--stats=json`; baseline file per target | queries, unknowns, rlimit histogram, front-end s; rules with 0 hits over the suite | baseline committed; a test fails if a counter on the fixture moves |
| R2 | **Modular calls**: collect clauses per FnSpec, assert requires / assume ensures at `NK_Call`, havoc by `bce.effects`; `old()` | clauses proved at -O0 vs -O1 (the gap should close); kept bounds checks after calls in tlc and goose-in-goose; front-end s | contracts_z3.goose annotations hold at -O0 too; recursion fixture proved |
| R3 | **Overflow as a goal** (Silver): signed `+ - *` side conditions judged like `IndexCheck`; index/bound-typed values assumed in range | overflow checks removed; loops that vectorize (research_simd_parallel.md); s | `// z3:elide` on overflow in a fixture |
| R4 | **Differential matrix + generator**: generalize bce_fuzz.py (inliner, TRE, contracts with random clauses), add `--opt-limit N` | distinct bugs found per CPU hour; time to bisect | runs nightly; each found bug a regression test |
| R5 | **Elements and bounded forall**: Z3 arrays for element reads/writes, `forall k in a..b: P` in clauses, refined element types as sugar | kept bounds checks on tlc (baseline 153, 11 proved under `--z3-bounds`); rlimit per query | `xs[ys[i]]` fixture elided |
| R6 | **Refinement sugar** with the stable-predicate rule (§3) for params, results, locals, then fields | clauses written vs checks removed; false "unstable predicate" errors | sort helpers annotated, checks measured |
| R7 | **Translation validation** of optimizer rewrites on loop-free bodies, reusing the walker | rewrites validated / refuted / unknown; s | runs in CI on the suite under a flag |
| R8 | **Compiler mutation schemata** for bce.h and z3prove.h | killed / survived per rule; survivors turned into tests | survivor list reviewed |

Not planned: `decreases`, ghost code and lemmas, separation logic, refinement inference, full
sort correctness.
