# Research: Elixir's set-theoretic type system, Lean verification, and alignment with Goose

Status: research, 2026-12-03. Nothing built or run. Inspected in this tree: `docs/goose_spec.md`
(§3.5, §3.8, §3.11, §6.4, §7.16, §8.1–8.2, §11.2), `docs/fork_changes.md`,
`docs/design/deficiencies.md`, `docs/design/addressed_queues.md`,
`docs/design/research_contracts_roadmap.md`, `docs/design/research_tla_for_goose.md`, and compiler
code in `src/lexer.h`, `src/parser.h`, `src/typecheck_flow.h`, `src/typecheck_calls.h`,
`src/z3prove.h`, `src/propgen.h`. External sources were fetched on this date (§5).

## 1. Executive summary

Elixir spent four years (2022–2026) building a **gradual set-theoretic type system** (Castagna,
Duboc, Valim) that ships in Elixir v1.17–v1.20 without requiring a single user-written type
annotation:

- **v1.17 (Jun 2024):** set-theoretic atoms, open/closed maps, structs, indivisible base types;
  single-function pattern warnings.
- **v1.18 (Dec 2024):** tuples, lists, `dynamic()`, local/remote call checking, pattern and return
  inference (no guards yet).
- **v1.19 (Oct 2025):** anonymous functions, captures, protocol dispatch/implementation checking,
  BDD-backed type representation for performance.
- **v1.20 (Jun 2026):** Milestone 1 complete — full guard analysis (`possibly` vs `surely`
  accepted types), cross-clause negation narrowing, map key domain presence/absence (`not_set()`),
  tuple size tracking, multi-clause intersection inference, and inference across dependencies.
  Passes 12/13 categories on the "If T" type-narrowing benchmark while reporting only disjoint
  "verified bugs" and dead code.

In parallel (Nov–Dec 2026), José Valim introduced **Lynx** (`josevalim/lynx`) and **`lynx_stt`**
(`josevalim/lynx_stt`): a mixed embedding of Erlang/Elixir into Lean 4 (`v4.36.0`) that translates
real Elixir/Erlang functions into Lean functions and BEAM processes into a transition system, then
checks Lean proofs against the real compiler code (`Module.Types.Descr`, >4 MB of Lean proof
scripts across 30+ files). Lynx uncovered real bugs and gaps in Elixir's type descriptor
implementation.

**What this buys — and what Goose should steal vs skip:**

- **Elixir's core problem is not Goose's problem.** Elixir is retrofitting static safety onto a
  dynamically typed, untagged-at-syntax VM language with open maps, heterogeneous tuples, and zero
  type annotations (`dynamic()`, safe-erasure gradual typing, strong vs weak arrows, BDDs over
  arbitrary Boolean combinations of structural types). Goose is already statically typed,
  monomorphized, nominal, layout-driven, and whole-program compiled, with explicit ADTs (`enum`),
  case functions (§8.2), optional narrowing (§3.8), index/bound types (§3.11), and a Z3 contract
  prover (`src/z3prove.h`).
- **Steal (high ROI, low bloat):**
  1. **Cross-clause complement/negation narrowing in `z3prove.h` for `match`**: today `z3prove.h`
     does not model `MatchExpr` at all (it falls into `default: Havoc`), discarding every arm's
     range/constant fact and the negation of earlier arms.
  2. **Exact small-integer exhaustiveness & redundant-`_` checking in `CheckMatch`**: `CheckMatch`
     already merges integer pattern intervals (`src/typecheck_flow.h:1765-1823`), yet blindly
     demands `_` even when `0..=255` covers all of `u8` (and does not flag a dead `_`).
  3. **Z3-backed dead-arm / unreachable-guard diagnostics** (Elixir v1.20's "verified dead code"
     idea, piggybacking on the vacuity machinery Goose already has in `src/z3prove.h`).
  4. **Mailbox protocol checks on `mput`/`mget`** (checking sends against the target `thread_fn`'s
     receive set, plus must-use warning on bounded `mput`/`qput` results).
  5. **Compiler-law property & bounded-exhaustive tests** modeled on `lynx_stt`'s algebraic laws
     (checking `CheckMatch`, BCE, `NarrowCond`, and `z3prove` soundness without importing Lean).
- **Skip:** `dynamic()` / gradual typing, full semantic subtyping / BDD type solver, arbitrary
  unions/intersections/negations in the surface type language, Elixir-style guarded multi-clause
  dispatch on case functions, BEAM-style green processes/untyped mailboxes, and a Lean 4 proof
  backend for the C++ compiler.

---

## 2. Feature-by-feature alignment

| Area | Elixir (v1.17–v1.20 + Lynx) | Goose today | Concrete Goose opportunity |
|---|---|---|---|
| **Multi-clause functions / case functions** | Multiple `def f(pat) when guard` clauses tried top-to-bottom; inferred as an **intersection of arrows** `(T1 -> R1) and (T2 -> R2)`. Guards split accepted inputs into *surely* vs *possibly* accepted so later clauses subtract only what earlier clauses surely capture. | **Case functions** (§8.2): overload set with one variant type (`Shape.Circle`) in one parameter position. Compiles to an O(1) tag jump table; closed-world exhaustiveness; return types must agree. Overloads on distinct nominal types resolve statically (§7.1). | **Keep tag dispatch closed and O(1).** Do not add fall-through guarded clauses to case functions. One small win: allow `requires` on individual case functions to be checked/propagated per variant when `z3prove.h` models `match`/dispatch (and let `pure` / modular `ensures` propagate across case dispatch). |
| **Parameter guards (`when` vs `guard` vs `requires`)** | `when` guards do double duty: runtime clause selection (fall through on false) and static domain refinement (making a function **strong** so `dynamic()` does not leak past the call). Pure BIF subset only. | Two distinct constructs: **`guard`** (`T_GUARD` keyword, §6.4, statement-level, desugared in `src/parser.h:2948` to `if c { rest } else { s }`) for early-exit control flow; **`requires`** (contextual identifier after fn header, `src/parser.h:324`, pure predicate) for caller-blame preconditions lowered to `if Q {} else { abort(...) }` (`contract == 1`). | **Keep `guard` and `requires` distinct** (detailed analysis in §2.1 below). `requires` already costs **0 reserved keywords** and already narrows optionals for free through `CheckIf`. Do not merge them; optionally document this contract-vs-control-flow split clearly in the spec. |
| **Pattern matching & flow-sensitive narrowing** | First-match semantics with set-difference (`A and not B`) across `case` / `cond` / `if` / guards; refines maps (`is_map_key` / `not is_map_key`), tuple sizes (`tuple_size(x) < 3`), atoms, unions, and nested patterns. Passes 12/13 "If T" narrowing benchmarks. | `NarrowCond` (`src/typecheck_flow.h:1038`) narrows optional locals (`T?` → `T&`) across `if`, `while`, `guard`, `assert(r)`, `&&`, `||`, `!`, `== null`, `!= null`, and early-exit `if` (`if !o { return; }`) — including `requires o != null`. `match` on `T?` is intentionally disallowed. **Gap:** `z3prove.h` has no `NK_MatchExpr` handler, so `match` havocs Z3 state and drops all arm predicates and complements. | **Model `MatchExpr` in `src/z3prove.h`** (~80–120 LOC): push each integer arm's range/value disjunction AND the negation of all earlier arms into `st.pc` (exact first-match complement), and merge arm states like `IfValue`. Zero syntax changes; unlocks bounds/contract proofs inside `match`. |
| **Exhaustiveness & redundancy** | Negation types subtract *surely* matched sets from the scrutinee type; an arm whose intersection with the remaining set is empty triggers a redundant-clause / dead-code warning. | ADT `match` and case functions check exact variant coverage and reject duplicate variants (`src/typecheck_flow.h:1601`). Integer `match` merges half-open intervals (`earlier`, `:1765-1823`) and rejects subsumed arms, overlapping literals, and `_` not last — **but always demands `_`** even when an integer domain (e.g. `u8`) is completely covered. | 1) Allow omitting `_` (and warn on unreachable `_`) when `earlier` covers `[min(T), max(T)]` for `u8`/`i8`/`u16`/`i16` (~20 LOC). 2) In `z3prove.h`, warn when an integer `match` arm or `guard`/`if` condition is unsatisfiable under `st.pc` (extends V1 vacuity to dead arms). |
| **Union / intersection / negation types vs Goose types** | First-class set-theoretic `A or B`, `A and B`, `not A`, `none()`, `term()`, `dynamic(T)`, open/closed maps with `not_set()`, BDD canonicalization. Needed because values are dynamically tagged at runtime. | Nominal tagged `enum` (§3.5, fixed or variable mode with explicit layout), zero-overhead nullable ref `T?` (§3.8), and refinement-like **index/bound types** `uN in a` / `uN upto a` (§3.11) whose invariant is carried in the type and checked once at `as`. | **Skip set-theoretic surface types.** Goose's value layout (§1.1, §3.5) requires known tag/size at every binding; untagged unions and open maps conflict with contiguous flat memory and zero-GC stacks. Where refinement is wanted, Goose's index/bound types + Z3 `requires`/`ensures` already give stronger *value* predicates (`x < a.len`, `lo <= hi`) than Elixir's structural type sets. |
| **Concurrency: BEAM processes vs Goose threads/mailboxes** | Millions of preemptive green processes (~2 KB initial heap), share-nothing copy-on-send (refcounted large binaries), untyped `pid` + pattern/guard `receive`, links/monitors/supervision. Even Elixir v1.20 does **not** typecheck mailbox protocols across processes (Lynx verified `Task` inbox hygiene via deep process modeling). | OS-thread `thread_fn` workers compiled as separate programs (§11.2), share-nothing copy-on-send of flat values, typed global queues (`qput`/`qget<T>`), per-worker mailboxes (`mput`/`mget<T>`, `os::mail_fd`), `thread_spawn_contained` + `thread_wait` for abort containment, and `par for` data parallelism. `worker: i64` is untyped, and `mput`/`qput` `bool` refusal is silently droppable. | **Keep OS workers + flat copy-on-send.** Two targeted improvements: 1) Check/warn when `mput(w, v)` sends a type `T` that the target worker's `thread_fn` never `mget<T>`s (or optional typed handle `Worker<Msg>`). 2) Warn on ignored `bool` return from `qput`/`mput` when `qlimit` is used (already noted in `research_linear_capability_types.md` §2.7). |

### 2.1 Deep dive: `guard` vs `requires` — should they share syntax or semantics?

**Verdict: keep them strictly separate. Do not merge `guard` and `requires`, and do not overload
`guard` onto function headers.**

Why they look similar at a glance: both constrain execution on a Boolean condition, both narrow
optionals (`T?` → `T&`), and both add facts to `z3prove.h`'s path condition. In Elixir, `when`
sits on the function header and acts as both a runtime check and a type-refinement source, which
makes it tempting to ask if Goose could drop one of `guard` or `requires`.

Inspecting Goose's actual implementation shows they differ on five orthogonal axes:

| Property | `guard c else { ... }` (`src/parser.h:2948`) | `requires Q` (`src/parser.h:324, 1369, 1437`) |
|---|---|---|
| **Keyword cost** | Reserved keyword (`T_GUARD`, `src/lexer.h:45`). | **Zero reserved keywords** — contextual identifier only between signature and `{`. |
| **Blame & failure** | **Caller is allowed to fail it.** Runs user's `else` (early `return`, `break`, fallback value, or skips rest of block). Never aborts on its own. | **Caller bug.** Aborts with `"requires failed: Q"`; caller is obligated to satisfy `Q` before calling. |
| **Call-site proving & erasure** | Body-local control flow; cannot be hoisted to callers or erased at call sites without changing behavior. | Modular contract: `z3prove.h` proves `Q` at every call site (`siteproven`, `Closed(cur)`) and erases the callee's entry check when all callers prove it. |
| **Purity & property testing** | May call impure functions (I/O, state lookups, `mget`). Runs as normal code in `--contracts-prop`. | **Must be pure** (§7.16). Used by `--contracts-prop` (`src/propgen.h`) as the **input filter** (invalid inputs are discarded, not counted as test failures) and by V1 vacuity / V2 mutation checks. |
| **Flow narrowing (`T?` → `T&`)** | Desugars to `if c { rest } else { s }`; `NarrowCond` narrows `c` inside `rest`. | Lowers to `if Q {} else { abort(...) }`; because `else` is unreachable, `CheckIf` (`src/typecheck_flow.h:1460-1496`) **already narrows optionals** for the whole body for free. |

Conflating them breaks either ergonomics or verification:
- Replacing `requires` with `guard c else { abort(...); }` loses the distinction between a
  defensive runtime abort and a **callee precondition** (so modular call-site proving, `--contracts-prop`
  input filtering, `--contracts-report`, and `comptime.decl_*` clause metadata all break or need a
  special marker anyway).
- Replacing `guard` with `requires` makes normal early returns (`guard ok else { return 0, false; }`)
  impossible.
- Reusing the word `guard` on function headers (`fn f(x: i64) guard x > 0 { ... }`) would save zero
  reserved keywords (`requires` is already contextual, and `ensures`/`invariant` remain) while
  actively misleading readers coming from Elixir or Swift into thinking a failed header `guard`
  falls through to another overload instead of aborting.

**One real synergy to keep:** because `requires` already lowers to an `IfExpr` with an unreachable
`else`, any improvement to `NarrowCond` automatically benefits `guard`, `if`, `assert`, and
`requires` together — shared semantics in the flow checker, distinct intent in the surface syntax.

---

## 3. Lightweight formalization without Lean

### 3.1 What Elixir's Lean effort (`lynx` + `lynx_stt`) actually does — and costs

`josevalim/lynx` (announced Dec 1, 2026) and `josevalim/lynx_stt` (Nov 21, 2026) do something
more pragmatic than a traditional paper-only mechanized soundness proof:

- **Mixed embedding of real code:** Lynx translates actual Erlang/Elixir functions into Lean 4
  functions (shallow embedding) and models BEAM processes/mailboxes as an explicit state-transition
  system with sleep-set reduction (deep embedding). Proofs are checked by Lean's trusted kernel
  (only `propext`, `Classical.choice`, `Quot.sound` allowed; no `sorry`, no `native_decide`;
  recheckable by independent kernels via `LYNX_EXPORT`).
- **What `lynx_stt` proves:** algebraic and soundness laws directly over Elixir's production type
  descriptor module (`Module.Types.Descr`, `descr.exs`), including `subtype?/2` soundness
  (`BasicSubtypeSound.lean`), De Morgan and `term`/`none` laws (`PlainTopLaws.lean`), gradual
  precision monotonicity (`GradualPrecision.lean`), map domain/update/intersection/negation laws
  (`MapUpdateKr.lean`, `MapPutDomain.lean`, `OpenMapSubtype.lean`), tuple difference laws, and
  function arity/application laws. This caught real bugs and edge-case gaps in Elixir's type
  checker.
- **Why Valim chose Lean over SMT:** he tested Dafny/Why3 first and hit SMT solver slowness and
  instability on recursive algebraic data structures (BDDs, sorted map key lists), then bet on
  explicit Lean proofs written and maintained largely by coding agents.
- **The hidden cost:** `lynx_stt` is already **30+ `.lean` files totaling >4 MB** for one Elixir
  module, and Valim explicitly notes the downside of shallow embedding: *every code refactor or
  compiler/Lean upgrade breaks proof scripts tied to the translated AST shape*. For Goose — whose
  compiler is C++ (not a pure functional VM language) and whose design explicitly rejects ghost
  code and proof scripts (`docs/design/research_contracts_roadmap.md` §1) — building a C++-to-Lean
  translator and maintaining megabytes of proof scripts would dwarf the compiler itself.

### 3.2 How Goose can get aligned soundness guarantees without Lean

Goose already owns four pieces that together cover almost all of what Lynx/Lean gives Elixir, with
**zero new theorem-prover infrastructure** and **automatic re-verification on every commit**:

1. **Compiler-law harnesses (steal `lynx_stt`'s *statements*, not its proof assistant).**
   The highest-value part of `lynx_stt` is not Lean tactics — it is writing down crisp algebraic
   laws for the compiler's own decision procedures. Goose's compiler passes have small, pure
   lattices whose laws can be checked directly in C++ tests or via Z3 in milliseconds:
   - **`CheckMatch` interval lattice (`src/typecheck_flow.h:1765-1823`):** bounded-exhaustive test
     over 4-bit signed/unsigned domains (`[-8..7]`, `[0..15]`) verifying that merged `earlier`
     intervals equal exact set union, that a rejected pattern truly has an empty difference, and
     that full-domain coverage iff `complement == ∅`.
   - **Z3 prover soundness oracle (`z3prove.h` vs `--contracts-prop` + differential runs):**
     the fundamental soundness law of `z3prove.h` is: *if Z3 marks a check/overflow/bounds check
     as proved, no concrete execution may abort on it*. Running `--contracts-prop` and fuzz corpora
     (`bench/bce_fuzz.py`) twice — once with `--no-z3` (all checks live) and once with Z3 active —
     automatically catches unsound prover assumptions (signed/unsigned wraparound mistakes,
     missed aliasing, stale length facts across calls).
   - **BCE & `NarrowCond` & `own` state-machine laws:** property tests asserting idempotence,
     commutativity, and monotonicity of `MergeFlow` / `JoinFlow` / `OwnAgree` and verifying that
     every BCE-elided bounds check still holds under `-O0` instrumented runs.
   - **V2 mutation ladder on compiler laws:** run `--contracts-mutate` (and expand V2 to
     statement/branch mutations per `docs/design/deficiencies.md` §Contracts.7) so weak or vacuous
     contract clauses fail CI automatically.

2. **Expand `--contracts-prop` (`src/propgen.h`) to close the gap where Z3 stops.**
   Today `src/propgen.h` skips structs, enums, optionals, and generic instantiations — exactly the
   algebraic types where Z3 currently leaves fields and array elements opaque. Adding structural
   generators for flat structs, enums, and `T?` in `propgen.h` (~120–180 LOC) lets developers
   state the exact kinds of laws Valim lists in the Lynx post (**roundtrip** `decode(encode(x)) == x`,
   **idempotence** `norm(norm(x)) == norm(x)`, **equivalence** `fast(x) == naive(x)`) as plain
   Goose `ensures` or `prop_` tests and stress-test them with seeded edge-case + random generation
   — no Lean, no ghost state, and the exact same contract syntax Z3 already uses where decidable.

3. **Keep the Z3 + TLA+ split for sequential + concurrent verification.**
   Lynx uses a mixed embedding so one tool handles both pure functions (shallow) and BEAM process
   interleavings (deep). Goose already has a cleaner, faster split (`docs/design/research_tla_for_goose.md`
   §0.5, `docs/design/addressed_queues.md` §5):
   - **Z3 (`src/z3prove.h`)** verifies sequential worker handlers (`requires` / `ensures` / loop
     `invariant` / bounds / overflow) automatically on every compile with deterministic `rlimit`.
   - **Goose's native TLA+ checker** verifies concurrent mailbox/queue protocols (`addressed_queues.tla`:
     139 lines of TLA+, 16,277 states, 7 seeded faults killed in ~1 s, vs >20 min in TLC).
   - Together, they achieve IronFleet-style sequential+concurrent assurance without maintaining
     fragile proof scripts.

4. **Be honest about the Lean boundary (where Lean wins and Goose declines to compete).**
   SMT + property testing + bounded model checking will **not** give universal inductive proofs
   over unbounded recursive structures (e.g., proving `json::read(json::write(v)) == v` for *all*
   arbitrarily nested trees, or proving universal soundness of a BDD normalizer). For a systems
   language whose goal is fast compiles, SPARK-Silver check elimination, and zero proof-script
   maintenance, seeded property testing + differential oracles + targeted Z3 contracts is the
   right engineering stopping point. If a single critical self-contained algorithm ever truly needs
   a mechanized inductive proof (e.g., a binary serializer or lock-free protocol), prove that one
   100-line kernel externally in Lean or TLA+ rather than embedding Lean into the compiler.

---

## 4. Ranked shortlist of high-ROI, low-bloat changes for Goose

| Rank | Change | What it borrows from Elixir / Lynx | Est. compiler cost | Keyword impact | Why it pays |
|---|---|---|---|---|---|
| **1** | **Model `MatchExpr` in `src/z3prove.h` with cross-clause complement narrowing** | Elixir v1.20 first-match negation narrowing across clauses (`A and not prev`). | ~80–120 LOC in `src/z3prove.h` | **0** | Closes a real blind spot: today any `match` havocs Z3 state. Integer arms push `lo <= s && s < hi` and the negation of earlier arms into `st.pc`, unlocking bounds/contract/overflow proofs inside `match` and `_`. |
| **2** | **Differential soundness & bounded-exhaustive compiler-law tests (`z3prove` vs `--no-z3` + `--contracts-prop`, `CheckMatch` 4-bit law suite)** | `lynx_stt`'s practice of testing algebraic soundness laws directly on real compiler passes. | ~150–250 LOC in `test/` / `bench/` | **0** | Catches real soundness bugs in `z3prove.h`, `bce.h`, and `typecheck_flow.h` automatically on every commit, with zero Lean dependency and zero proof-script drift. |
| **3** | **Exact integer-domain exhaustiveness + unreachable `_` warning in `CheckMatch` (plus Z3 dead-arm warning under `--contracts-report`)** | Elixir v1.20 verified dead-code / redundant-clause warnings from set difference. | ~20 LOC in `typecheck_flow.h` + ~40 LOC in `z3prove.h` | **0** | `CheckMatch` already computes merged `earlier` intervals; recognizing full coverage of `u8`/`i8` removes boilerplate `_ => unreachable()`, and Z3 unsat checks on `match` arms / `guard`s surface dead code for free. |
| **4** | **Extend `src/propgen.h` (`--contracts-prop`) to flat structs, enums, and `T?`** | Lynx's law catalogue (roundtrip, idempotence, equivalence) on real algebraic data types. | ~120–180 LOC in `src/propgen.h` | **0** | Unlocks seeded property testing on ADT/struct contracts (`dust`, `json`, state handlers) where Z3 leaves fields/elements opaque, using existing `requires`/`ensures` syntax. |
| **5** | **Per-worker `mput`/`mget` protocol lint + must-use warning on bounded `qput`/`mput`** | BEAM/Lynx lesson that untyped `pid`s leak dead messages unless checked against the receiver's expected types. | ~60–100 LOC in `typecheck_calls.h` / `bce.h` | **0** | Today `mput(w, v)` only checks global sends, and `qput(v);` silently drops bounded-queue refusals (`addressed_queues.md`, `research_linear_capability_types.md` §2.7). |

### What to explicitly skip (and why)

| Elixir / Lean feature | Decision | Why skip for Goose |
|---|---|---|
| **`dynamic()` & gradual typing** | **Skip** | Goose is statically typed from line 1; there is no untyped legacy corpus to migrate gradually. |
| **General union / intersection / negation types (`A \| B`, `A & B`, `!A`) & BDD solver** | **Skip** | Contiguous stack/flat memory layout (§1.1, §3.5) requires a concrete nominal tag and size. Adding BDD semantic subtyping adds thousands of lines of solver complexity and compile-time overhead (`bench/compile_cost.py`) for patterns Goose already expresses with `enum`, `T?`, and index types. |
| **Open structural maps / `not_set()` key tracking** | **Skip** | Goose structs are closed, nominal, flat, and layout-exact (including `soa struct`). |
| **Guarded multi-clause dispatch (`fn f(x) when p(x)`)** | **Skip** | Breaks O(1) tag jump tables and closed-world exhaustiveness on case functions (§8.2); conflates clause dispatch with caller-blame `requires`. |
| **Merging `guard` and `requires`** | **Skip** | Different semantics (handled control flow vs caller-blame contract), and `requires` already costs zero reserved keywords (§2.1). |
| **BEAM-style green processes / untyped selective `receive`** | **Skip** | Goose targets native CPU/cache throughput (`O(cores)` OS workers + `par for`), not `O(10^6)` GC'd actors. |
| **Embedding Lean 4 / proof scripts for compiler or user programs** | **Skip** | Shallow-embedded Lean proofs require megabytes of fragile scripts (`lynx_stt` >4 MB for one module) and violate Goose's no-ghost-code, fast-compile design. Use Z3 + `--contracts-prop` + TLA+ + bounded compiler-law tests instead. |

---

## 5. Sources

- Giuseppe Castagna, Guillaume Duboc, José Valim, *"The Design Principles of the Elixir Type System"*, *The Art, Science, and Engineering of Programming*, Vol. 8, Issue 2 (2024): https://programming-journal.org/2024/8/4/ (preprint: https://arxiv.org/abs/2306.06391)
- Giuseppe Castagna, Guillaume Duboc, *"Guard Analysis and Safe Erasure Gradual Typing: a Type System for Elixir"*, LMCS preprint (2025/2026): https://arxiv.org/pdf/2408.14345 and https://www.irif.fr/~gc/papers/elixir-type-system.pdf
- Guillaume Duboc, *"Typing Dynamic Languages with Set-Theoretic Types: The Case of Elixir"*, PhD Thesis, Université Paris Cité (Jan 19, 2026): https://gldubc.github.io/assets/duboc-phd-thesis-typing-elixir.pdf
- Elixir v1.17 release announcement (set-theoretic data types, Jun 12, 2024): https://elixir-lang.org/blog/2024/06/12/elixir-v1-17-0-released/
- Elixir v1.19 release announcement (anonymous functions, protocols, Oct 16, 2025): https://elixir-lang.org/blog/2025/10/16/elixir-v1-19-0-released/
- José Valim, *"Type inference of all constructs and the next 15 months"* (Jan 9, 2026): https://elixir-lang.org/blog/2026/01/09/type-inference-of-all-and-next-15/
- Elixir v1.20 release announcement (*"now a gradually typed language"*, Jun 3, 2026): https://elixir-lang.org/blog/2026/06/03/elixir-v1-20-0-released/
- José Valim, *"Formally verifying Erlang/Elixir programs with embedded Lean proofs"* (Dashbit Blog, Dec 1, 2026): https://dashbit.co/blog/formally-verifying-erlang-elixir-programs-with-lean
- Lynx repository (Erlang/Elixir embedded Lean proofs): https://github.com/josevalim/lynx
- `lynx_stt` repository (Lean 4 soundness proofs for Elixir's `Module.Types.Descr`): https://github.com/josevalim/lynx_stt
