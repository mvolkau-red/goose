# Vx, the language: its contracts, its rule "break each check once", and what Goose can take

2026-11-30. Research note, no code, nothing built. Sources: a shallow clone of
[vx-lang/Vx](https://github.com/vx-lang/Vx) at main on this date (paths below are in that repo),
`gh` reads of issues and PRs, and the paper
[arXiv 2611.32217](https://arxiv.org/abs/2611.32217) (A. Kumar, "Vx: A Programming Language for
Scalable, Maintainable and Secure Systems", v1, 24 Nov 2026), read through its HTML version.
Paper facts were read through a summarizer, so check a section before you quote it.
Correction: [research_vx_dst.md](research_vx_dst.md) section 1 guessed that "Vx" names the fork's V
ladder or TigerBeetle's VOPR. It is this language. That note's simulation ideas (V4, V5) still stand.

## 1. What Vx is

**Goal.** "One language, every chip" (README). Vx is a systems language in Rust (152k lines, paper
§6.6) over MLIR/LLVM 22. It puts hardware topology, memory placement and reachability in the type
system. Version 0.0.6.

**Data model.** Rust-like: structs, enums, monomorphized generics, traits with static dispatch,
closures, moves and borrows with an NLL model and no lifetime syntax (paper §3.5). `Option`/`Result`
are library enums, `?` propagates without conversion, `panic` does not unwind (§3.6). Integer `+ - *`
wrap. Division by zero and `usize` overflow stop the program (§6.3). `Tensor<f32, [4,4],
Memory::GPU_HBM>` carries its memory in its type.

**"Every chip".** A machine is a source file in `fleet/` (16 of them: A100, H100, MI300X, M4, Cortex-M7,
8-GPU nodes). It declares memories (capacity, bandwidth, `within:` nesting, `managed:`), topologies and
transfer edges with speeds. Code runs on a target with `spawn on(Topology::NPU[0]) { .. }`. Data
moves only by an explicit `transfer(x, Memory::B)`, also on unified memory (ROADMAP §1 rule 3). The
checker then enforces the following (README "Four Core Pillars"):
- visibility (E6003: host reads device memory, with the cheapest route and its cost in the message)
- missing route (E6002) and capacity admission against the machine (E6009/E6010, summaries across calls)
- **seam contracts**: Z3 flags a read of a buffer that a relaxed async transfer left unknown (E6004).
  It is opt-in with `--verify-seams`, and only three tests enable it (paper §4.5).
- `docs/custom_transfer_contract.md`: a topology may bring its own transfer lowering. That lowering is
  "code plus a contract". Vx constrains correctness only, never speed.

Backends: CPU in CI. NVIDIA and Apple GPU are tested by hand, ANE is partial. AMD and Cortex-M7 have
machine files only (§4.11, §10).

**Contracts** (`www/book/src/contracts.md`, paper §3.8):

| Feature | Vx |
| --- | --- |
| `requires` / `ensures return` | proved by Z3 per function. `ensures` at each return (E8001), `requires` at each call (E8006) |
| calls | modular: the callee's `ensures` is the only fact about its result. "A signature is the whole contract" (principle P2) |
| loop `invariant` | on entry, at body end and at each `continue`. After the loop it is a fact with `i == b` or `!c`. A `break` where the invariant is false is legal, and an error the lost invariant would prevent names that `break` (PR #2845) |
| pointer clauses | `valid(p,n)`, `initialized(p,n)`, `!overlaps`, `!frees(p)`, also as loop invariants (PR #2921) |
| borrow clauses | `ensures !reaches(return, *key)`, `!keeps(p)`, checked against the body (E4016). `--print-borrow-clauses` prints the provable ones to copy into the signature |
| struct invariants | **partial**: syntax plus "only the module of the type writes its fields" (E8014, E8015). The prover does not check them yet (#2832) |
| `assert(c, msg)` | run-time check, and a fact after it |
| `-> !` | ends a path. `ensures false` does not |
| `Verified<T>` | a type that carries "checked". The paper's gap: any code can build one |
| facts | from `let`, assignments (the old value is renamed), `if`/`match` arms, early exits. Division gives the warning "the prover ignores a condition here" |
| trusted code | `assume` in unsafe code. `vxc --audit` lists each unsafe block, extern, `mlir!` block and each fact trusted without proof. `--no-trusted-code PKG` turns them into E5003 (src/hir/check/audit.rs, paper §6.6) |
| extern contracts | #1902 (open), design agreed in `docs/discussions/contracts_for_extern_and_unsafe_code.md`. Rule X1: with no clause, an `extern` gets the worst case (blocks, keeps each pointer, writes all it reaches, allocates). So a missing clause costs speed, never safety. Also `strict extern`, an unsafe-placement policy, and a guarded build that checks clauses at run time |

**How unproved contracts are reported.** Each unproved condition is a compile error. There is no
run-time fallback (P3: "refuse rather than guess"). An `unknown` at the step limit is also E8001.
Its message is "z3 found neither a proof nor a counterexample. It may have reached its limit of
1000000 steps" (`tests/frontend/fail/formal_verification/a_proof_that_needs_too_many_steps_is_not_accepted.vx`).
The book's advice: state an intermediate fact, do not delete the contract. I found no model values
in the messages, so Vx names the failing `return` or call, not the values that break it.

**Compile-time cost.** `src/hir/prover.rs` writes SMT-LIB text and runs z3 as a child process with
`rlimit` 1,000,000 (`Z3_STEP_LIMIT`), so the answer is the same on fast and slow machines. Modular
checking (P2) lets the frontend check bodies in parallel with `-j` (5.9x on 48 cores, §4.9), and its
output must be identical at 1, 4 and 8 threads (§5.4). There is no query cache yet. The plan in
`docs/discussions/a_solver_written_in_vx_that_replaces_z3.md` is an exact-query cache keyed by a
canonical hash plus the solver version, first in memory (#3334: each function checked twice) then on
disk (#2971). Its rule: "a cache can make an answer come sooner, it must never change an answer". Vx
also plans its own solver (`docs/solver/`: SAT, bit-vectors, bigint).

**The practice the owner remembers.** It is a rule for tests and their assertions, done by hand. It
is not a tool that mutates contracts. `agents/AGENTS.md`, section "Testing":
- Break the code a new test covers, watch it fail, and read **which assertion reported**.
- **Break each assertion separately**, because one break proves only the one assertion it reached.
- A check can go red for an unrelated reason, or bind to an incidental value and test nothing.
  `tests/optimizations/pass/space_access_reaches_the_backend.vx` records three attempts. The first
  one stayed green under a forced-wrong lowering, because its CHECK matched an unrelated stride `2`.
- "A test's comment is a claim about what it asserts": fix the checks or narrow the comment.

`agents/Coding.md` says the same: "A test is not evidence until you have watched it fail". If a
break does not turn the test red, suspect the break first. Paper §5.6, "Tests that can fail":
2,530 programs, about 890 of them must fail with a named diagnostic, and each new test is broken
once by hand. The known gap is #3639: five parser fuzz tests cannot fail, because they discard the
result of `catch_unwind`. For contracts, the same idea shows up as one must-fail fixture per prover
rule (29 files in `tests/frontend/fail/formal_verification/`, named as claims). Examples:
`loop_invariant_that_the_next_pass_breaks.vx`, `callee_postconditions_cannot_prove_wrong_values.vx`,
`facts_that_a_loop_does_not_give.vx`. Vx has **no** vacuity check and no automatic contract mutants.

## 2. Other Vx ideas worth stealing

Language:
- **Signature is the whole contract** (`docs/language_rules_for_a_parallel_compiler.md`). It is a
  checklist each new feature must pass: no body may add a global fact. The one exception is return
  provenance, inferred from syntax before any body is checked. For Goose: modular calls (roadmap R1)
  and a parallel front end come from the same rule.
- **No clause means the worst case** (#1902 X1). This is the right default for Goose `extern` and for
  calls the prover cannot see.
- **Module-owned fields for type invariants** (PR #2845 decisions):
  - Only the declaring file writes the fields, takes `&mut` to a field, moves a field out, or uses
    a struct literal.
  - A whole-value assignment stays legal.
  - `without invariant` marks a module-private helper that gets a broken value.
  - A `final` field needs a proof at the literal only.
  - This is the fork's field-write rule ([research_linear_capability_types.md](research_linear_capability_types.md)),
    with the proof duties spelled out.
- **Capabilities** (`docs/discussions/capability_types.md`, #3750): no forging, no copying, no keeping
  a lent value. Paper §5.6 adds negative tests: each attempt to copy, build or use a right without
  holding it must fail.
- **Errors as values, `-> !`, wrapping arithmetic that the prover models exactly.** Goose already
  has these, apart from `-> !` as a fact.

Tooling:
- **Differential testing everywhere** (§2.5, §5.6). Each comptime block has a run-time twin
  (`tests/comptime_twins/`, 57,950 generated programs). Two code generators run against a Rust
  equivalent, through six generators with a reducer. Deletion tests require that removing each
  `across` leaves the result unchanged.
- **Determinism as a CI gate**: identical MLIR at 1 and 8 threads, and a grep that keeps locks and
  global atomics out of the compiler.
- **`--diagnostics-json`, one page per diagnostic code** (196 codes). `vx-api diff` reports the semver
  bump between two interfaces. Book code blocks run in CI (`vx-doctest: skip` marks proposed syntax).
- LSP (`vx-analyzer`) is partial. It runs no borrow or placement checks (§5.5). Nothing to take.

Process:
- **Design notes with a status line** ("proposed, for review"). Review answers are written back into
  the note as decisions, in their own PR (#2845 closes the open questions of #2840/#2844).
  Implementation goes in small claim-named PRs.
- **Claims carry their evidence**: each feature has `[tested]`, `[partial]`, `[designed]` or
  `[tested by hand]` (paper §8). P4: every number is marked spec, measured or UNVERIFIED.
  `docs/benchmarking_policy.md` requires both absolute numbers, the floor, and the rows where Vx loses.
- **Plain English** (ASD-STE100 in `agents/AGENTS.md`) for errors, commits and test names. Prefer
  `assert`/`panic!` over a silent TODO.

## 3. Side by side: contracts in Vx and in the Goose fork today

| Feature | Vx | Goose fork | Ahead |
| --- | --- | --- | --- |
| requires/ensures | yes, per function | yes, over inlined specializations | - |
| unproved clause | compile error | run-time check (default), error under `--contracts=prove` | **Goose** (choice, and speed is measured) |
| counterexample values | not found in messages | values of parameters and globals that break the clause | **Goose** |
| modular calls | yes (assume `ensures`) | no: inlined or forgotten (roadmap gap 1) | Vx |
| loop invariant | entry, each pass, `continue`, facts after the loop, `break` notes | entry plus one havocked pass | Vx |
| integers | wrap, modelled exactly | bitvectors, wrap modelled | tie |
| array lengths, push/pop/resize | Tensor shapes, constant index (E8003). Run-time bounds off by default (#3791) | lengths modelled. Proofs remove bounds checks (`--z3-bounds`) | **Goose** |
| pointer clauses | valid/initialized/overlaps/frees | n/a (no raw pointers in contracts) | Vx |
| borrow clauses | `!keeps`, `!reaches`, printed by the compiler | ownership branch not merged yet | Vx |
| struct invariants | syntax + field rule, no proof yet | none (field-write rule designed) | Vx (partial) |
| trusted base | `assume`, `--audit`, `--no-trusted-code` | `--contracts=off` only | Vx |
| vacuity (V1) | none | built: "holds for any values" and "check unreachable" | **Goose** |
| mutants (V2) | none (manual break, per assertion) | built: `--contracts-mutate`, kill matrix | **Goose** |
| must-fail fixtures per prover rule | 29, claim-named | `// contract:` annotations at -O1 | Vx, on breadth |
| step limit | 1M steps, child process | 2M steps, in-process C API | Goose (no process start and parse) |
| query cache | planned | planned (VC hash) | tie |
| seam contracts | `--verify-seams`, off by default | n/a | n/a |

## 4. What to adopt, ranked

| # | Adopt | Fit | Size | Measure |
| --- | --- | --- | --- | --- |
| 1 | **The per-assertion rule, in V2.** A mutant counts as killed for a clause only when *that* clause reports. If another clause or a crash kills it, it is a survivor for the expected clause. Write this rule, with the `space_access` trap, into the fork's agent rules and into TRACE-style fixtures. | Exact: the owner's rule is this, and V2 already writes "clause expected to kill it" | small: one column in the kill matrix | clauses with zero own kills; mutants killed by the "wrong" clause |
| 2 | **Modular calls under "signature is the whole contract"**: assert `requires`, assume `ensures`, havoc the effects. With no clause, the worst case. | roadmap R1, and `extern` gets X1 for free | medium | bounds and contract checks kept in tlc; front-end time; later `-j` |
| 3 | **Trusted-base audit**: `--audit` lists `--contracts=off` sites, extern calls, `unsafe`, and every assumed fact. `--no-trusted-code` makes them errors per module. | cheap, and it pairs with the capabilities step | small | trusted items in stdlib and in tlc, tracked per commit |
| 4 | **Must-fail fixture per prover rule**, claim-named, plus a step-limit fixture that fails the same way on any machine. | `test/` already runs annotation fixtures | small | prover rules with no must-fail fixture (from `--stats` per rule) |
| 5 | **Type invariants with module-owned fields** (#2845 rules: `without invariant`, `final`). Prove at each return, `&mut` parameter, call and literal. Give the invariant as facts at reads. | lands on the field-write rule. Do not ship the syntax before the proof | medium | checks removed in Vec-like stdlib code; prover time |
| 6 | **Comptime twins**: each `#run` result is compared with the same code at run time, plus a generator. | Goose comptime runs on TinyCC, so a twin is cheap | medium | generated programs, disagreements, reduced repros |
| 7 | **Print inferred clauses** (like `--print-borrow-clauses`): effects and provable `ensures` per function, to copy into the signature. | roadmap gap 6 says to report inferred frames | small | clauses copied; proofs gained |
| 8 | **Claim tags and number sources** in report_fork.md: `[tested]`/`[partial]`/`[designed]`, measured vs UNVERIFIED. | doc-only | tiny | none |

Do not copy:
- **Unproved means error, always.** Goose's tier 2 (keep a run-time check) keeps contracts usable in
  real code. Keep `--contracts=prove` as the opt-in.
- **Z3 as a child process over SMT-LIB text.** The in-process C API is faster for many small queries.
- **Run-time bounds checks off by default** (#3791 is Vx's own admitted hole).
- **Syntax ahead of proofs** (struct invariants that are not checked, `Verified<T>` that any code can
  build). Each is a claim with no check behind it, which is the opposite of the remembered rule.
- **Topology, placement and seam machinery.** Goose targets CPU threads and SIMD
  ([child_threads.md](child_threads.md), [research_simd_parallel.md](research_simd_parallel.md)), and
  Vx's seam checks are off by default with three tests.
- **Writing an own SMT solver.** Vx plans it. For the fork, it is cost with no measured need.
