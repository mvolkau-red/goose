# Linear and capability types for the fork: survey, uses, and a first step

2026-11-30. Research only, nothing built. Read with [ownership.md](ownership.md) (the `own`
design), [llm_frontier.md §5.4-5.5](llm_frontier.md#55-prior-art) (handles and a prior-art survey
this note does not repeat), [contracts_smt_comptime.md](contracts_smt_comptime.md) and
[research_metaprogramming.md](research_metaprogramming.md) §3.2 (iii). External sources marked
**[memory]** were not fetched today; the others are cited in those notes or read in this repo.

## 0. The finding that changes the question

**Linear types already exist, upstream, unmerged.** `upstream/rfc-ownership` (16 commits by the
upstream author, 2026-11-09) builds ownership.md's direction 1: the `own` qualifier, `trusted fn`
as where an obligation starts and ends, `take`/`replace`, exactly-once on every path with
Austral's branch-agreement rule, `defer` claims, `own` elements in growable arrays, and owning
`take`/`release` on `slot_pool` and `slice_pool` (with `const assert !holds_own<T>` on the plain
operations). Size: about 1,850 lines of C++ (`src/typecheck_own.h` 720, `typecheck_calls.h` +305,
`typecheck_flow.h` +182), 90 lines of Goose, about 114 test files, `samples/33_owned_handles.goose`.
It is not in upstream master and not in this fork (`git merge-base --is-ancestor d5389157
upstream/master` fails). Its own §10.1 names the gap that blocks the guarantee, and it is the
same gap that blocks capabilities:

> a way to say that a struct's fields are written only by the functions declared with it, or only
> by `trusted` ones

(`pool.free_slots.push(0)` compiles anywhere, so a slot can be freed that nobody released; a
capability struct can be built by anyone, so it can be forged.) So the order below is: take
upstream's `own`, add the one field-write rule, then put capabilities and typestate on top.

## 1. Survey

What Goose already guarantees by construction (so none of it is added): a reference never
outlives its data (stack invariant, nested lifetimes, spec §1.3, §9); memory is never freed under
a live reference, only reused at the same type (§9.4); threads share nothing, messages and spawn
arguments are flat copies (§11.2), so there are no data races and no cross-thread aliases;
writability is inferred per function (child_threads.md §2.2); a copy is a `memcpy`, a drop is
nothing. What it does not guarantee: no aliasing control inside a thread (spec §0: "does *not*
mean Rust-style aliasing control"), no release of anything (handles leak or are freed twice),
stale handles are caught only at run time by generations (gfx, physics, audio), no protocol
order, no restriction on who may do I/O.

| System | Guarantees | Rules | Ergonomic cost | For Goose |
|---|---|---|---|---|
| **Austral** linear + capabilities ([spec](https://austral-lang.org/spec/spec.html)) | linear values used exactly once; capabilities rooted in `RootCapability` passed to `main`, narrowed (Filesystem to Path) | one page; checker ~600 lines OCaml (llm_frontier §5.5) | destructors called by hand; no exceptions | **The model.** `own` is Austral's linear rule; Austral's capabilities are linear values plus "cannot be created from nothing", which Austral leaves unenforced and Goose's field-write rule would enforce |
| **Vale** generational refs, regions ([gen refs](https://verdagon.dev/blog/generational-references) [memory], [regions](https://vale.dev/guide/regions)) | owning ref is linear; non-owning refs check a generation at deref; read-only regions skip checks | small core, regions "planned" | ~10.8% for checks (llm_frontier §5.5) | Goose has the generation half in gfx/physics/audio and `gen_pool`; regions are Goose's data stacks already |
| **Rust** ownership + borrows | memory safety, no data races, aliasing XOR mutation; `Drop` | large (lifetimes, variance, two-phase borrows, NLL) | the known one | Memory and race half are by construction in Goose; the obligation half is `own`; affine `Drop` rejected (scope_exit_cleanup.md §4.7) |
| **Pony** reference capabilities ([tutorial](https://tutorial.ponylang.io/reference-capabilities/) [memory]) | race freedom with shared heap: `iso val ref box trn tag`, viewpoint adaptation | 6 caps, adaptation tables, `recover`, `consume` | high, the most cited learning cost | **Not needed**: share-nothing plus flat copies gives race freedom without caps. `iso` destructive read is `take` (already in rfc-ownership) |
| **Hylo/Val** mutable value semantics ([bindings](https://docs.hylo-lang.org/language-tour/bindings)) | one binding mutates a value at a time; `let inout sink set` conventions; projections, not references | 4 conventions, law of exclusivity | low for value code | Goose is value-semantic already; exclusivity is the piece it lacks. Worth it only where Z3 or `par for` needs no-alias facts (child_threads.md §4.4) |
| **Koka/Lean** Perceus, FBIP ([Perceus PLDI'21](https://www.microsoft.com/en-us/research/publication/perceus-garbage-free-reference-counting-with-reuse/), [FP² ICFP'23](https://www.microsoft.com/en-us/research/publication/fp2-fully-in-place-functional-programming/), Lean "Counting immutable beans" [memory]) | refcount 1 means update in place; `fip` functions proved to allocate nothing | `fip`/`fbip` checker | none for users | Goose has no refcounts and no heap: values are already updated in place. Nothing to take |
| **Clean** uniqueness (Barendsen, Smetsers [memory]) | `*World`, `*File` unique, so I/O is pure | attribute inference | threading the world by hand | The idea behind IO capabilities; its world-passing is what Austral's root capability simplifies |
| **ATS** viewtypes, proofs (ats-lang.org [memory]) | linear proofs of memory views (`a @ l`) | large, dependent | very high | Out of scope; its proof half is what Z3 contracts do |
| **Linear Haskell** ([POPL'18](https://arxiv.org/abs/1710.09756) [memory]) | linearity on the arrow `a %1 -> b` | small addition | API duplication | Arrow-linearity is `own` parameters |
| **Granule** graded modalities (granule-project.github.io [memory]) | usage counts, security levels as grades | general semiring | research | Grades = how many times; `own` is the grade 1 only, enough |
| **Mezzo** permissions (Pottier, Protzenko ICFP'13 [memory]) | permissions as types, `adopts`, typestate by changing a value's type | large | research | Typestate is the useful part; done by contracts here (3c) |
| **Cyclone** regions, unique pointers (PLDI'02 [memory]) | region-scoped pointers never dangle; swap for unique fields | regions + effects | annotations | Data stacks are the regions; swap is `replace` |
| **Verona** regions + caps (github.com/microsoft/verona, OOPSLA'23 [memory]) | `iso` region entry points, concurrent owners | medium | research | Goose's share-nothing is the simpler answer |
| **Object capabilities, E** (Miller, "Robust Composition" 2006 [memory]) | authority only by reference; no ambient authority | "only connectivity begets connectivity" | API threading | The principle for comptime IO (2.6) |
| **Nim** effects/tags ([manual](https://nim-lang.org/docs/manual.html)) | inferred `tags: [ReadIOEffect]`, `forbids` over the call graph | small | low, inferred | Cheapest IO discipline; Goose has `ComputeEffects` (src/bce.h:3558) |

Net: Goose needs exactly two things from this list, an obligation (Austral linear, as `own`) and
an authority rule (a capability that cannot be forged, plus an effect check). Pony, Rust borrows,
Perceus, Cyclone regions and Verona solve problems Goose's data model already removed.

## 2. Use cases with the bug each catches

| # | Where | Today | Bug | Mechanism |
|---|---|---|---|---|
| 2.1 | `slot_pool.free(pool, i: i64)`, `free_ref` (stdlib/slot_pool.goose:52,57) | plain index, nothing tracked | double free, use after free (a stale but typed read), leak | `own T&` from `take`, consumed by `release`: built in rfc-ownership |
| 2.2 | physics `Body`, `World` (`destroy(b)`, stdlib.md:2374) | generation check, abort: `test/expected/physics_misuse.stderr` "a body that was destroyed, or never created" | use after destroy at run time | `trusted fn destroy(b: own Body)`: the misuse test becomes a compile error |
| 2.3 | gfx `Buffer`, `release(b)` (stdlib.md:2030-2037) | run-time check | GPU buffer leaked or used after release | `own Buffer` from `buffer()`, consumed by `release` |
| 2.4 | gfx draw order | abort "draw with no pipeline bound" (`test/expected/gfx_misuse.stderr`) | protocol order | typestate: a contract on a state field (3c), or a token returned by `bind_pipeline` and borrowed by `draw` |
| 2.5 | audio handles die at `close()` (stdlib.md:2199) | stale handles harmless at run time | handle outliving its session | handles borrowed from an `own Audio` session; ownership.md 4.8 (release is a shrink) |
| 2.6 | `#run` reading files (comptime branch, `src/jit.h` `tcc_add_symbol`) | any file, unrecorded | non-deterministic builds, cache keyed without the input | a directory capability granted at the `#run` site, checked by the host (4.2) |
| 2.7 | TLA checker dispatch, the TLA+ checker's `engine.goose`:379,383` | `qput(Job{...});` drops the result | a bounded queue refuses and a job (or a worker's stop sentinel) is silently lost; the collector then waits forever at `qget<Batch>` (:394) | not linearity: a must-use result. One rule (a dropped `bool` from `qput` is an error once `qlimit` is set) or a metaprogram lint (3b) |
| 2.8 | same, jobs put = batches got (:375-394) | a counter | a lost or doubled batch | a contract `invariant`, not a type: Z3 territory |
| 2.9 | queue messages | flat copies | none: a message cannot alias | nothing to add. `own` is not flat (ownership.md 4.7), so a handle cannot be sent, which is right: the receiver cannot release into the sender's pool |
| 2.10 | file/socket handles | `os.read_file` takes a path, no descriptors | none today | when descriptors come (owning_dynamic_data.md option C), they are `own` externs from day one |

2.1-2.3 are one feature already built upstream. 2.4 and 2.8 are contracts. 2.6 is a capability.
2.7 is a lint. Linearity proper catches 2.1-2.3 and 2.5.

## 3. Three ways to build it

**(a) A checker in the compiler.** For `own`: merge `upstream/rfc-ownership` instead of writing
one. Its diff touches the parser, `typecheck_flow.h`, `typecheck_calls.h`, `bce.h`, which the
fork's contracts also touched (C1 parser, z3prove after BCE), so expect conflicts in the parser and
flow; the logic does not overlap. Then the missing rule: fields of a struct written only by
functions declared with it or `trusted` (reads stay open). Estimate: merge 1-2 days; field-write
rule 150-300 lines in the typechecker (one test at assignment, `.push`/`.pop` on a field, and
`&`-taking for write), modeled on how writability is already inferred. Capabilities then cost no
new type machinery: a capability is a struct whose fields only `trusted` code writes, held `own`
if it must not be duplicated, borrowed (`Fs&`) to use. That is Austral's model with its
unenforced rule enforced.

**(b) A library over the metaprogramming API.** Needs P3 and P4 of research_metaprogramming.md
§3.1, none of which exist yet (the comptime branch has the JIT and `tcc_add_symbol` only):
- typed body node table per specialization (kind, type, parent, children, origin, symbol);
- a CFG or at least join points and exits per block, with `return … from` propagation flags
  (`FnSpec::needs`);
- def-use per local (which node reads, moves, passes by reference);
- call graph and `ComputeEffects` summaries;
- notes on types and functions (`@linear`, `@cap`) and `compiler_report(msg, loc)`.

The linear checker itself is Austral's algorithm, ~600-1,000 lines of Goose; the API is
1,500-2,500 lines of C++ plus versioning. It would re-implement `JoinFlow`, HOF splicing and the
copy sites that the compiler already knows (ownership.md §3 lists 8 + 10), and it would run after
type checking, so it cannot change what a copy means. Verdict: wrong tool for linearity, right
tool for project rules on top of it: must-use results (2.7), Nim-style effect tags
("this module does no I/O", "a worker calls no gfx"), domain typestate lints. Those need only the
call graph, effects and notes, which is P2 plus one table, so they can come early.

**(c) Contracts and Z3: typestate as state in `ensures`.** Contracts forbid ghost code
(contracts_smt_comptime.md §1.2), so the state is a real field or global:
`fn draw(...) requires g.pipeline_bound`, `fn bind_pipeline(...) ensures g.pipeline_bound`.
Today this falls to a run-time check, because `z3prove.h` treats fields as fresh unknowns and a
call forgets all globals (src/z3prove.h:17-19, :212). Needed: fields (and globals) as Z3
constants per path, and a call that forgets only what its effect summary writes, then assumes the
callee's `ensures`. Estimate 200-400 lines in `z3prove.h`. It proves order (2.4) and counts
(2.8); it cannot prove exactly-once of a value, which is a flow property over names, not a
verification condition. Cross-feature with (a): `trusted fn release` gets `ensures
pool.free_slots.len == old + 1`-style facts, and V2 mutation applies to `own` code as to any
contract (a mutant that deletes a `release` must be a compile error; keep that as a test).

| Option | Size | Catches | Depends on | Order |
|---|---|---|---|---|
| (a) merge `own` + field-write rule | merge ~1.9k upstream lines; +150-300 | 2.1-2.3, 2.5 (with 4.8), forgery of caps | nothing | **1** |
| comptime capability at the host (4.2) | ~100-200 C++ | 2.6 | comptime phase 1 | **2** |
| (c) fields and modular calls in Z3 | 200-400 | 2.4, 2.8 | contracts (built) | 3 |
| (b) metaprogram lints | API 1.5-2.5k + lints ~100-300 each | 2.7, effect tags | P2/P3/P4 | 4 |

## 4. Recommendation

### 4.1 First step: bring `own` into the fork, unchanged

Merge `upstream/rfc-ownership` into a fork branch (`own`), resolve the parser and flow conflicts
with contracts, change nothing in its rules. Reasons: it is the upstream author's own design and
build, the fork's goals (ownership.md direction 1) already match it, and writing a second checker
(by library or anew) duplicates 1,850 measured lines.

Tests that show it working:
- upstream's suite as is: `test/typing/own_linear.goose`, the ~114 own test files under
  `test/errors_tc/own_*`, `samples/33_owned_handles.goose`;
- the fork's suite unchanged, contracts included (`--contracts-test` annotations still hold);
- one new acceptance pair: `physics_misuse` rewritten with `own Body`, where each misuse that
  aborts today is a compile error naming the consuming line;
- one cross test: a `trusted fn release` with an `ensures` proved by Z3, and its V2 mutant that
  drops the release rejected by the `own` checker.

### 4.2 Second step: capabilities for `#run`, enforced at the host

Do not wait for type-level capabilities. The comptime program is a separate program whose only
outside world is the host functions the compiler injects. So:
`#insert #run tla_compile(dir("specs/"), "Spec.tla")`, where `dir(...)` is evaluated
by the compiler, recorded as a grant, and passed as an opaque id; the only file host function is
`ct_read(cap, path)`, which checks the id against the grants and the path under the granted
directory, hashes the content into the `#run` cache key, and fails the compile otherwise; the
comptime program may not call `os::read_file` or any `extern` (an effect check over its call
graph, which `ComputeEffects` already walks). Unforgeable by construction, because the check is
in the compiler, not in the type system. Tests: read without a grant, read outside the granted
directory, an `extern` in the comptime program (three compile errors); change a granted file and
see the `#run` rerun, touch an ungranted one and see it cached.

### 4.3 What to measure

With `bench/compile_cost.py` (CPU seconds, one run per comparison, the machine is shared):
- front end on a program without `own`: must be +0 (as the Z3 context was made lazy);
- front end on `samples/33_owned_handles.goose` and the TLA checker after a port of its pools;
- the generated C of every program without `own` byte-identical to `build/gen/baseline`
  (ownership.md §2 claims no codegen change, yet the branch touches `codegen_construct.h` and
  `codegen_builtins.h`, so this is the check that it holds);
- for 4.2, `#run` cache hit rate and the hashing cost per granted file.

Skipped: no build was run (machine overloaded), so merge conflicts are estimated from the diff
stat, not tried. External survey rows marked [memory] were not fetched today. Risk: rfc-ownership
is an RFC branch upstream may still rewrite; merging it ties the fork to its syntax (`own`,
`trusted`, `take`, `replace`), so track it with `scripts/upstream_watch.py`.
