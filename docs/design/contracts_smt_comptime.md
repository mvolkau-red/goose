# Contracts with an SMT tier, and compile-time execution

Status: proposal, 2026-11-30. Fork-local experiment (mvolkau-red/goose), driven by a TLA+
model checker written in Goose (kept in a private repo). Upstream later, if it earns it.

Two features, in this order:

1. **Contracts**: `requires` and `ensures` on functions. Each clause is proven at compile time
   where possible, and kept as a runtime check where not.
2. **Compile-time execution** (Jai's `#run` / `#insert`): Goose code runs during compilation
   and returns Goose source that is spliced into the program. The first user: generating a
   specialized model checker from a `.tla` file.

Both depart from this repo's own stated design. [llm_frontier.md §3.2](llm_frontier.md)
specifies contracts but [§3.7](llm_frontier.md) keeps an SMT solver out, and
[goose_spec.md](../goose_spec.md) says "there is no arbitrary compile-time execution". So this
note starts with how each objection is answered.

## 1. Contracts

### 1.1 Syntax and meaning

```goose
fn fun_at(f: i64, x: i64) -> i64
    requires f >= 0 && f < vh.len
    ensures result >= -1
{ ... }
```

- `requires P` after the signature, before the body; several clauses mean their conjunction.
  P is a boolean Goose expression over the parameters and globals.
- `ensures Q` is the same, and may also name `result`: the returned value, or `result.0`,
  `result.1`, ... for multiple returns. Not `@`, as achavasse's Goose has it: a word reads better
  and costs nothing, since `result` is a contextual identifier only inside `ensures`.
- As in llm_frontier §3.2, a `requires` is judged **at the call site**, in the caller's state.
  It is the callee's entry fact. An `ensures` is judged at each return and becomes a fact
  after the call.
- **Unproven clause:** a check runs (call site for `requires`, before the return for
  `ensures`) and aborts with the clause text and both locations. Inside a `checkfree` function
  an unproven clause is a compile error, as the design doc wants.
- **Modes:** `--contracts=check` (default: prove what can be proven, check the rest),
  `--contracts=prove` (anything unproven is an error), `--contracts=off` (clauses are
  assumptions only: unsafe, for measuring).

### 1.2 Three tiers of proof

| Tier | Engine | Decides | Cost |
| --- | --- | --- | --- |
| 0 | the BCE fact engine, as llm_frontier §3.2 designs it | linear facts over integers and lengths | already paid |
| 1 | **Z3**, only for clauses tier 0 left open | nonlinear arithmetic, bit operations, `%`, contents of arrays, quantifiers over ranges | bounded by a resource limit |
| 2 | runtime check | everything else | one compare and branch, outside hot loops where it can be hoisted |

§3.7's objections, answered:
- **Determinism.** Z3 is run with a resource limit (`rlimit`), not a time limit. The rlimit
  counts solver steps, so the same input and the same Z3 version give the same answer on any
  machine. The Z3 version is pinned in the build, and the answer is keyed by a hash of the
  verification condition, so an unchanged clause is never re-solved.
- **Bounded time.** A clause that exhausts its rlimit is "unknown", which is not an error: it
  falls to tier 2. Compile time stays bounded by (clauses left open after tier 0) × rlimit.
- **An error that names a fact.** A failed proof yields a counterexample model: concrete values
  of the parameters and globals that break the clause. "`fun_at(f = 7, x = 3)` with
  `vh.len = 7` breaks `f < vh.len`" names more than a missing fact does.

What §3.7 is right about, and this keeps:
- **Instability.** Solver behaviour can change between Z3 versions. Every clause tier 1 proves
  is logged (`--contracts-report`) and gated in the tests by an expected list, so a Z3 upgrade
  that loses a proof fails a test instead of silently adding a runtime check.
- **No ghost code, no lemmas.** A clause needing a proof script is the wrong clause.
  Tier 2 exists for it.

### 1.3 Verification conditions

Goose has no SSA IR. The VCs are built from the **monomorphized, inlined specialization
bodies**, which is where BCE already runs (`Node::origin` maps back to source):
- **Straight-line code and `if`/`match`:** weakest precondition over the AST.
- **Calls:** modular. A call is replaced by: assert the callee's `requires`, then assume its
  `ensures`, with the variables it may write (its effect summary, `ComputeEffects`) havocked.
- **Loops:** no invariants are inferred beyond what BCE already infers. A loop either has an
  `invariant` clause (step 3) or havocs what it writes. Clauses that need facts from inside a
  loop then fall to tier 2.
- **Integers:** a variable of type uN/iN is an N-bit bitvector, because Goose's unsigned
  arithmetic wraps by definition. Signed overflow, which aborts in debug builds, is a side
  condition; it is not assumed away. `i64` arithmetic can use the integer theory with range
  axioms when bitvectors are too slow; measure first.
- **Arrays:** `.len` is an integer with `0 <= len <= 2^48`, BCE's axiom. Element reads are the
  array theory. That makes "content" clauses expressible, which §3.7 keeps out for tier 0.

### 1.4 Linking Z3

Z3's C API (`z3.h`, `libz3`) goes **into the compiler** (CMake, next to `libtcc`), never into
built programs. A compiler built without Z3 still works: tier 1 is skipped and its clauses
become checks. Built programs therefore do not change with the Z3 version, only how many
checks they keep.

### 1.5 Steps

| Step | Content | Done when |
| --- | --- | --- |
| C1 | parse `requires` / `ensures` (contextual identifiers, as `checkfree` is), dump/roundtrip, format, LSP; lower both to runtime checks | tests: abort with clause text and location, `--roundtrip` |
| C2 | tier 0: `requires` as entry facts and call-site judgments in BCE, `ensures` as post-call facts | proven clauses emit no check (`// bce:elide` tests); more checks removed in the TLA checker, measured |
| C3 | tier 1: Z3 for open clauses, rlimit, VC cache, counterexamples | the tier-1 expected list holds; compile time measured |
| C4 | `invariant` on loops, `--contracts=prove`, checkfree interplay | |

### 1.6 Every contract broken at least once

The rule of the private TLA+ project this fork serves: a check that passes proves little until a
deliberately broken spec makes it fail, so every invariant is killed by a seeded fault there. A
proved contract has the same weakness: `ensures result >= 0` on a `u64` is proved and says
nothing. A subtler case came up in the fixture: under `if k < 0 { diff(k, -k) }` the kept
requires `k >= -k` leaves one state, `k = i64 min`, so the ensures was proved for that one value,
by a path no test takes. Three levels, cheapest first; the prover already has every piece they
need:

| Level | What it asks Z3 | Catches | Cost |
| --- | --- | --- | --- |
| V1 vacuity | is Q valid with no facts? is the requires satisfiable? is the check point reachable (path condition satisfiable)? does the invariant follow from the loop condition alone? | tautologies, uncallable functions, proofs by an infeasible path | one query more per clause |
| V2 body mutants | the same proof over each mutant of the specialized body (`<` to `<=`, `+1` dropped, a branch swapped, the last assignment deleted): a mutant still proved is a survivor | clauses too weak to pin the body, e.g. `ensures result <= hi` on clamp survives deleting the `x < lo` branch | proofs × mutants, only under `--contracts-mutate` |
| V3 kill matrix | V2 for run-time checks: build each mutant, run the tests, the kept check must abort | kept clauses and what the tests do not reach | a build and a test run per mutant, CI only |

- V1 is built (src/z3prove.h, `Vacuous`): `--contracts-report` says "proved vacuously" with the
  reason, `--stats` counts it, and `// contract:vacuous` annotates it. A clause is vacuous when it
  holds for any values, or when every proved copy is unreachable: one unreachable copy is a branch
  that inlining and folding made dead at one call site, not a weak clause. Still to do: a warning,
  and the satisfiable-requires and invariant-from-condition-alone questions.
- V1 does not see the subtle case above (one state is still reachable); V2 does, since a mutant of
  `a - b` still passes there.
- V2 is built (`--contracts-mutate`, `Mutate` in src/z3prove.h): operators flipped, integer
  literals moved by one, at -O0; `// mutants:killed|survive` annotations. V2 writes the kill matrix the tla scripts write: mutant, clause expected to kill it, verdict.
  A survivor either needs a stronger clause or is an equivalent mutant, listed by name as the project's rule list
  lists the step rules no fault can reach.
- Mutants are made on the clone the prover already walks, so no source is rewritten; with
  comptime (section 2) a metaprogram can supply domain mutants (the tla faults) the same way.

### 1.7 Contracts as property tests

`--contracts-prop` runs the contracts of a file as property tests, a second tool beside Z3
that needs no solver: for each function with `requires`, `ensures` or loop `invariant`
clauses it generates arguments, keeps those the `requires` accepts, runs the body, and lets
the lowered `ensures` and `invariant` checks judge the result. A failed check reports the
arguments (as Z3 reports a model) and the seed that replays it. Roc plans built-in property
tests for 2027 and leaves proving out ([research_roc_0_1.md](research_roc_0_1.md)); this is
the same idea fed by our clauses.

- **How.** The compiler makes a harness out of the file's own text (src/propgen.h): the
  file, its `main` renamed, then one `fn prop_<name>(seed)` per function and a `main` that
  runs them. In this mode the parser lowers a failed contract check to `__contract_fail(msg)`,
  which records the message and lets the body go on, so one run reports the clause and the
  arguments (printed from a case string built before the call). It runs at -O0, with BCE
  and Z3 off, so nothing is assumed from a clause that does not hold.
- **Generated.** Integers of every width (edge values 0, 1, -1, min, max and their
  neighbours a quarter of the time, small values around zero another third, any bits the rest),
  bools, floats, and growable or fixed-size arrays of them (0 to 7 elements), by value or
  `&`. Skipped, and listed: generics, functions in a namespace, struct, enum, optional and
  `own` parameters, slices, `T[]` and limited arrays.
- **Names and options** follow `goose test` of upstream PR 455, so that the fork merges
  cleanly when it lands: a case is `file.goose::prop_<function>`; `--seed N` (default 1),
  `--repeat N` (attempts, each seeded one higher), `--replay SEED`, `--filter ID`, and a failure
  prints `replay: --replay SEED --filter name`. PR 455 reads the seed with
  `testing::seed(ctx)` in a `prop_` function; the generator here is that code, and moving it
  under `goose test --contracts` is a matter of calling it from a `prop_` case with the
  context's seed. No `goose test` command is added here and nothing of the PR is vendored.
- **Measured against Z3** (`python3 bench/contracts_prop_vs_z3.py --exe build/goose --repeat 10 --seed 1`,
  55 mutants across `contracts_mutants.goose`, `contracts_z3.goose` and `contracts_prop_fixture.goose`):
  Z3 killed 14 in 1.46 s; `--contracts-prop` killed 14 (plus 11 run-time aborts) in 140.4 s
  (0.03 s on `contracts_mutants.goose`, 0.86 s on `contracts_prop_fixture.goose`, 139.5 s on
  `contracts_z3.goose` because its unconstrained loop runs up to huge random `n`). Overlap: 8 killed by
  both, 6 by Z3 only (loop invariants and one `u8` literal overflow), 6 by property tests only (array
  content clauses Z3 does not model, such as `sorted`).

## 2. Compile-time execution

### 2.1 What Jai does, and what we take

Jai (Jonathan Blow):
- `#run expr` evaluates any expression at compile time; the value is baked in as a constant.
- `#insert` splices code (a string or a `Code` value) where it stands.
- A build "metaprogram" receives compiler messages (file parsed, declaration typechecked, phase
  complete) and can add source mid-build (`add_build_string`).
- Compile-time code runs on a bytecode interpreter, and may call foreign libraries.

Zig's `comptime` is stricter: no I/O at comptime, evaluation in the compiler's own interpreter.
We take Jai's freedom: comptime code may read files, which is what loading a `.tla` needs.

### 2.2 The engine: the TinyCC already in the compiler

Goose embeds TinyCC so that `goose run` needs no C compiler. The same path can run comptime
code natively, where Jai and Zig interpret:
1. The comptime functions and everything they call are compiled as a separate program: a fresh
   `Ast`, as `--multi-test` already does per file. A synthesized `main` calls the requested
   function.
2. Its C is compiled in memory by TinyCC (`CompileJit`) and run (`RunJit`).
3. The program hands source text back through a host function injected with
   `tcc_add_symbol` (`goose_ct_emit(ptr, len)`); stdout is not captured today.
4. The text is parsed through a `SourceProvider` as a virtual file and spliced. An abort in
   comptime code longjmps back into the compiler and becomes a compile error at the `#run`.

Limits that carry over: no threads at comptime (TinyCC cannot place thread-local storage), one
program at a time per process (`gs_rt_start`), so comptime runs are sequential.

### 2.3 Syntax and phases

- **Phase 1:** top-level splices only, before the rest of the program is typechecked.
  `#insert #run tla_compile("Spec.tla");` at file scope. The comptime program cannot
  see the types of the program it generates into, so it is an ordinary program, compiled first.
  This is all the TLA compiler needs.
- **Phase 2:** splices inside function bodies, and `#run` values as constants (`let T = #run f();`).
- **Phase 3:** a metaprogram that sees typechecked declarations (Jai's message loop). Only if a
  use case needs it.

### 2.4 Before the language feature: the same generator as a plain program

The TLA-to-Goose generator does not need comptime to exist. Written as an ordinary Goose program
(`tla2goose Spec.tla > Spec.goose`), it is the same code that `#run` would later call. So the
generator is built first, as a program, and becomes a `#run` target once phase 1 lands; the
generated code and its benchmarks do not wait for the language change. Comptime then earns its
place by what a build step cannot do:
- one build command, with the generated code cached by the compiler
- errors in generated code mapped back to the `.tla` line
- generated code that uses the program's own constants and types (phase 2)

### 2.5 Wild ideas comptime unlocks for the model checker

- **Addressed queues by type.** Goose queues are one per type, with no addressing. A generator
  can emit one message type per worker (`Shard0` ... `ShardN`), so a sharded fingerprint set
  needs no runtime patch to the language.
- **State layout from `TypeOK`.** Each variable's domain gives its bit width; the generator packs
  the state into the fewest words, as `outbox_compiled.goose` does by hand.
- **Constant tables baked in:** the model's vocabulary (`Fact`, `CommittedFact(k)`), `ASSUME`s
  checked during the build (a false one fails the build), and the action enumeration unrolled
  over constant sets.
- **Work split fixed at compile time:** which actions or which state-space partitions go to
  which worker, chosen from the spec's structure instead of at run time.
- **Z3 on the spec itself, at compile time:** tier 1's solver can check that a TLA invariant is
  inductive (Apalache's method) before any state is explored.

## 3. Status and cross-features

- **Built (comptime, phase 1):** `#insert #run f(args);` at file scope, as specified in
  [goose_spec.md 11.4](../goose_spec.md#114-compile-time-execution-insert-run): the expression is the
  `main` of a fresh `Ast` with the file's imports, built to C and run on TinyCC in the compiler's
  process (`src/comptime.h`); the text it gives to `comptime.emit` is parsed as a virtual file of the
  including one, with a `runsites` map for diagnostics. Hooks in the hosted runtime
  (`GooseJitHooks`, `src/jit_runtime.h`) carry the emitted text, the files read, an abort's message
  and the `comptime.decls` table (P2 of research_metaprogramming.md, as text rows: names, fields,
  signatures, `requires`/`ensures` clause text of what is parsed before the directive). A cache
  under `GOOSE_HOME/comptime` is keyed by the text of every file of the comptime program and the
  hashes of the files it read. A loop counter in the comptime program's C (`GS_CT_TICK`, every loop
  iteration, the clock asked every 2^18) enforces `--comptime-limit`; `//#line N "file"` comments in the
  text map errors to the spec's lines (`Ast::linemaps`); the text is always written to
  `comptime-generated/<stem>.run<n>.goose` beside the including file, which is the file errors, run-time
  aborts and `-g`'s `#line` directives name (as Jai's `.added_strings` files); the language server splices kept results
  without running anything. Phase 2 is built too: `#run f(args)` in an expression bakes the value as
  static data (the run's program hands the compiler the bytes of its image, `B_CT_BAKE`; the
  program being compiled gets a `__baked<T>(id)` call that views or copies them, `B_BAKED`),
  `#insert #run` stands in a body as statements or as an expression, and `comptime.decl_*` give
  the declarations as flat structs. Measured against printing the same table as Goose literals
  through `#insert #run`: bench/comptime_bake.md. Not done: the
  typechecked view (P3), a sandbox for what comptime code does to the machine, a step budget for
  recursion that never loops.
- **Built:** C1 (parse and lower, commit 4cd76029); C3 before C2 (the Z3 tier straight over the
  inlined specializations, src/z3prove.h, no tier 0 yet), with integers as bitvectors, lengths,
  push/pop/resize effects, value-ifs, for ranges and while conditions; C4's `invariant` on
  `for`/`while`/`loop`, proved on entry and kept by one havocked pass; V1 above. Annotations are
  checked at `-O1` and `-O0` (`--contracts-test`). rlimit 2,000,000 per query (200,000 left an easy
  invariant unknown).
- **Built: modular calls** (R2 of [research_contracts_roadmap.md](research_contracts_roadmap.md)). At a
  call that stays a call, to a function that has clauses, the prover judges the callee's `requires` in
  the caller (counted in `--stats` as `calls:`; `--contracts-report` says "at the call on line N"),
  assumes its `ensures` with `result` bound to the call's value, and forgets only what the callee may
  write: the globals and the by-reference arguments of its BCE effect summary (all of it for an opaque
  summary). A callee with no clauses is the worst case, as before. The clauses are read as formulas
  before the optimizer runs (`Snapshot`), over placeholder constants for the entry and the return
  state, and substituted per call. A callee's own entry check is dropped when every one of its call
  sites proves the clause (`bce.nsites` is the site count; a function reached any other way, such as
  an export or a thread entry, keeps it). Assuming `ensures` at a recursive call is sound for partial
  correctness, which is what dropping a check needs: a run that does not return reaches no later
  check. A parameter the body writes is not the argument at return, so a clause naming it gets an
  unknown there. At `-O0` the proved set now equals the `-O1` one on the fixtures
  (`test/optimizer/contracts_z3.goose`: 13 of 18 proved at -O0 where 10 were, and the five kept clauses are the same at both levels).
- **Built: overflow freedom as a goal.** Each signed `+ - *` (also `+= -= *=`, `++`, `--`) in a walked
  body is asked of Z3 as a no-overflow query under the path's facts, the shape of the bounds query. A
  proved one sets `nochk` on its node and codegen emits the wrapping form a release build has, without
  the debug check. Values wrap in the model and nothing is assumed after the operation, so the proof
  holds in a release build too. A clause or invariant read at a state of the prover's own choosing (loop
  entry, after the loop, vacuity) is not judged: the program evaluates it elsewhere. `--stats` prints
  `overflow: N of M`, `--contracts-report` each query with its time; `// z3:nochk` and `// z3:chk` annotate a line
  (`test/optimizer/z3_overflow.goose`). A query gets a tenth of a clause's rlimit: the keepers are SAT in
  milliseconds, and a product of two unknowns can burn the whole budget. Cost on `contracts_z3.goose`
  (13 queries, 4 proved): about 0.25 s of compile CPU, 0.41 to 0.64 s at `-O1`.
- **Built: statement-deletion mutants** in `--contracts-mutate`: each call, assignment and `++`/`--`
  statement of a function with clauses is deleted in turn, reported per clause like the others.
- **Built: `old(e)`** in an `ensures`: e's value at entry, a local `__old<k>` the body starts with, so the
  run-time check works unchanged and a modular call evaluates e before the call.
- **Prover for the other checks.** Bounds and overflow checks that BCE keeps are what stop a loop
  from vectorizing ([research_simd_parallel.md](research_simd_parallel.md)). The same prover, fed
  the `requires`/`invariant` facts, can judge them: contracts then pay for themselves in speed,
  not only in safety.
- **Metaprogramming** ([research_metaprogramming.md](research_metaprogramming.md)): staged,
  read-only tables of compiler internals (types, signatures, then typed bodies and effects) for
  metaprograms, which then also instrument, meter and introspect the compiler's own code; TLA
  invariants turned into contracts for Z3; metaprograms supplying domain mutants for V2.
- **Sort** ([research_sort.md](research_sort.md)): Goose `sort` is already 2-3x faster than
  `std::sort` on random i64; `stable_sort` was the weak spot and now partitions as Odin's
  hodgepodge (fluxsort) does, 2-3x faster on random input; an integer radix path for `sort` did
  not win. The compiler does not sort on a hot path.

## 4. Open questions

- Contracts in generic code: judged per specialization (simple, but a clause can be proven for
  one instantiation and not another) or on the generic body (needs reasoning over unknown types).
- `result` for the multiple returns of `-> T, bool`.
- How a Z3 counterexample is printed for arrays and structs.
- Whether comptime code may import the program's own modules (phase 2) or only libraries
  (phase 1). Phase 1 as built: the comptime program has the including file's imports, so the modules
  it imports (any it has already parsed) but not the file itself; the declarations of the file
  so far arrive as the `comptime.decls` table.
