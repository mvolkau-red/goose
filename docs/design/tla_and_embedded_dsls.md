# TLA+ Completeness, Compiler Internalization & Generalized Embedded DSLs

Status: design & roadmap research (2026-12-07). Extends
[research_tla_for_goose.md](research_tla_for_goose.md) and
[research_meta_roc_roadmap.md](research_meta_roc_roadmap.md) with:
1. A concrete gap inventory for full TLA+/TLC coverage in the Goose TLA+ engine;
2. How to internalize TLA+ for compiler, runtime, and user-program verification — and address
   classic TLA+ deficiencies through Goose's speed and Z3 contracts;
3. A **generalized, zero-reserved-keyword embedded DSL mechanism** combining **Jai/Lit-style
   tagged multi-line string literals** (syntax-highlighted by tag) with **Roc-style two-stage
   `from_interpolation` static dispatch** and Goose's `#run`/`#insert` — unifying native inline
   TLA+, Roux-style compile-time-checked SQL queries, HTML, regex, and shaders on one primitive.

---

## 1. TLA+ Engine Completeness: What Works vs. What Is Still Missing

A Goose-hosted TLA+ checker (interpreter + `tla2goose` partial-evaluation compiler, validated
against TLC across 88 configs and 99 seeded faults) already matches TLC's exact generated/distinct
state counts, safety invariants, step properties `□[A]_v`, `INSTANCE ... WITH`, `CHOOSE`,
`ENABLED`, sequences/records/sets/functions, parallel multi-worker BFS, and Tarjan/Streett
liveness for `P ~> Q`, `◇P`, `□P ⇒ ◇□Q` under `WF_`/`SF_` and `◇□[¬A]_v`.

**New unlock from Build Performance Phase B2:** lifting TinyCC's TLS restriction (`gs_tls_state()`)
eliminates the previous blocker where `goose run` refused multi-threaded TLA+ checkers. Both
multi-worker BFS and `goose build --fast` sharded compilation now run directly with sub-second
iteration.

### Remaining gaps for full external `.tla`/`.cfg` compatibility

| Area | Status today | What is missing | Priority & effort |
|---|---|---|---|
| **Core TLA+ syntax & semantics** | Covers 88 real-world `.cfg` models | `LAMBDA` operators; parameterized `LET Op(x) == ...`; pass-by-name primed operator parameters (`v'` inside `Op(v)` where caller passes a variable); `RECURSIVE` higher-order ops | **High** (medium effort — desugar `LET`/pass-by-name at resolution time) |
| **CFG & state-space controls** | `INIT`, `NEXT`, `SPECIFICATION`, `INVARIANT`, `PROPERTY`, `CONSTANTS`, `CHECK_DEADLOCK` | `SYMMETRY` (canonical permutation representative); `VIEW` (state projection); `CONSTRAINT` / `ACTION_CONSTRAINT`; `ALIAS` trace formatting; `POSTCONDITION` | **High** (`CONSTRAINT`/`ACTION_CONSTRAINT` trivial; `SYMMETRY` medium — canonicalize packed states) |
| **Standard modules** | `Naturals`, `Integers`, `Sequences`, `FiniteSets`, `TLC` subset | `Bags`, `Reals` (where finite), `Randomization`, `SequencesExt`, `FiniteSetsExt`, `Graphs`, `TLCExt` (`Trace`, `TLCDefer`, `AssertError`) | **Medium** (pure TLA+ or small runtime hooks) |
| **Temporal logic & liveness** | No-tableau fast path covers `P ~> Q`, `◇P`, `□P ⇒ ◇□Q` with `WF`/`SF` + Streett refinement | General LTL-to-Büchi tableau (`TBGraph`) for arbitrary nested temporal operators (`□◇P ∧ ◇□Q`, until/release, arbitrary boolean combinations); exact `ENABLED` under complex `INSTANCE ... WITH` expression substitutions | **Medium** (needed for full TLC parity; keep fast no-tableau path as default) |
| **State packing & speed ceiling** | Hash-consed tier-1 value ids + `u64` constant-universe set masks (up to ~65x faster than TLC) | Full bit-packed fixed-width state structs inferred from `TypeOK` (closes the remaining 5–10x gap to hand-written C/Goose verifiers); optional disk-backed fingerprint spill above 100M states | **High** (huge leverage — opens interactive & CI-inline checking!) |
| **Trace interoperability** | TLC-compatible stdout trace format | Machine-readable JSON/NDJSON trace input & output for trace validation (CCF/PObserve style) and `goose sim` replay | **High** (small effort, unlocks §2 immediately) |

---

## 2. Internalizing TLA+ for Goose Compiler & Runtime Development

### 2.1 Where TLA+ pays off inside Goose itself (and where it does not)

Following [research_tla_for_goose.md](research_tla_for_goose.md):
- **Do NOT model sequential passes** (typechecker, BCE lattice, optimizer): Z3 contracts,
  `contracts_match_laws.py` differential law testing, and `own_mutants.py` are strictly sharper for
  pure value transformations.
- **DO model and trace-validate concurrent protocols & cross-process state machines:**
  1. **Runtime protocols** (already proven on `docs/design/addressed_queues.tla` before C landed):
     expand to the planned futex/spin-park `par for` pool, `GooseThreads.tla` executable spec for
     `goose sim`, and any future async/io_uring/event-loop scheduler.
  2. **Compiler & build concurrency protocols**: the LSP editor/compile cancellation protocol,
     cross-process package fetch/update locking, and concurrent shard/comptime cache publication
     protocols.
  3. **The TLA+ checker's own parallel BFS termination protocol**: classic dogfooding — model
     work-stealing + idle-worker termination + shard ownership in TLA+ and trace-validate it.

### 2.2 Speed unlocks new verification workflows (fixing classic TLA+ deficiencies)

Classic TLA+ suffers from four practical pain points: (1) **slow JVM/TLC cycles** (minutes),
(2) **untyped specs** (silent domain mismatches caught late at runtime), (3) **spec/code drift**
(hand-maintained `.tla` files diverge from real code immediately), and (4) **finite-instance-only
proofs** (TLC checks `N = 2..3`, never all `N`).

Because Goose's compiled checker runs **50–400x faster than TLC** and shares the same compiler as
**Z3 contracts** and **`goose sim`**, four new capabilities open up:

1. **Interactive / compile-time checking (`#check` / `#run`)**: checking a 100k-state protocol model
   drops from ~15 s in TLC to **25–80 ms** compiled in Goose — fast enough to run inside `goose
   check` or on save in LSP, just like typechecking!
2. **Typed TLA+ ("Goose-TLA")**: when embedded in Goose (§3), state variables can carry Goose types
   (`enum`, `struct`, bounded `u8`/`u32`, `u32 in N`) directly. That eliminates untyped `TypeOK`
   boilerplate, gives `tla2goose` exact bit-widths for automatic bit-packed states, and catches
   typos at compile time.
3. **Hybrid Explicit + Symbolic Verification (TLA+ + Z3 + Spacer)**:
   - Use compiled BFS for **liveness, deadlock, and mutant suites** (milliseconds).
   - Emit each action as a pure Goose function with `requires Inv(s)` / `ensures Inv(result)` so
     **Goose's Z3 prover checks inductiveness** at compile time without enumerating `IndInit` states.
   - Use Z3's bitvector/Spacer engine to **synthesize missing inductive conjuncts** automatically,
     and prove **per-handler refinement** (`ensures next_state == SpecAction(old_state, msg)`),
     leveraging Goose's share-nothing guarantee for free atomicity cuts between runtime calls.
4. **Zero-drift Trace Validation & Model-Based Simulation (`goose sim`)**:
   - **Program -> Spec**: `goose sim` runs the real Goose program under seeded schedules/faults,
     emitting structured `trace_event` logs validated against the compiled TLA+ spec at thousands of
     traces/second.
   - **Spec -> Program**: the checker generates minimal counterexample/coverage traces and replays
     them as deterministic schedules in `goose sim`.

---

## 3. Generalized Embedded DSLs: Tagged Multi-Line Strings + Roc `from_interpolation`

We want **both** worlds on **one shared engine**:
- **External world**: read standard `.tla`/`.cfg` (and `.sql`, `.wgsl`, ...) files directly for full
  interoperability with existing TLA+ tooling and TLC cross-checks.
- **Native embedded world**: write TLA+ specs, compile-time-checked SQL queries (a la
  [Roux](https://github.com/Eldhus/roux/blob/master/docs/queries.md)), HTML templates, or regexes
  **directly inside `.goose` files** — with **editor syntax highlighting**, **typed bindings to
  Goose variables**, **compile-time error reporting at the exact embedded line/column**, and **zero
  new reserved keywords**.

### 3.1 Syntax: Jai / Lit-style Tagged Multi-Line Literals (0 new keywords)

Goose already has raw multi-line strings `""" ... """` (and standard strings `"..."`).
Extending the lexer with **tagged string literals** — an identifier immediately followed (no
whitespace) by `"""` or `"` — adds **zero reserved keywords**:

```goose
// Embedded TLA+ spec — tree-sitter injects the `tla` grammar inside tla"""..."""
#check tla"""
  VARIABLES state, inflight
  Init == state = ${Idle} /\ inflight = 0
  Send == inflight < ${MAX_INFLIGHT} /\ inflight' = inflight + 1 /\ UNCHANGED state
  Inv  == inflight <= ${MAX_INFLIGHT}
"""

// Roux-style compile-time-checked SQL query — tree-sitter injects `sql`
fn dish_by_id(r: Sqlite::Read, id: i64) -> Result<DishRow, DbErr> {
    return sql"""
      -- :one
      SELECT id, name, price_cents, note
      FROM dish
      WHERE id = ${id}
    """;
}

// Compile-time-checked HTML template (Roc's own canonical example!)
fn greeting(name: const u8[:]) -> Html {
    return html"""<p>Hello, ${name}!</p>""";
}
```

Why this syntax works cleanly with Goose's grammar and tooling:
- **Unambiguous in the lexer**: an identifier immediately adjacent to `"` or `"""` (`ident"""..."""`
  or `ident"..."`) never appears in valid Goose today (`ident` followed by `"` is always a syntax
  error).
- **Zero reserved keywords**: `tla`, `sql`, `html`, `re`, `wgsl` are ordinary identifiers resolved by
  normal module/namespace lookup!
- **First-class syntax highlighting in VS Code / Neovim / Helix**: tree-sitter's standard
  `injections.scm` matches `(tagged_string tag: (identifier) @injection.language body: (string_content) @injection.content)` — giving instant, accurate syntax highlighting for TLA+, SQL, HTML, Regex, WGSL, and any user-defined DSL with **one 3-line injection rule**!
- **Lit / Jai ergonomics**: multi-line raw indentation stripping (Goose's existing `"""` rule) keeps
  embedded DSL blocks readable and clean inside indented functions.

### 3.2 Semantics: Roc's Two-Stage `from_interpolation` + Goose `#run` / `#insert`

In [Roc's static dispatch](https://www.roc-lang.org/docs/main/langref/static-dispatch/), an
interpolated literal `"Hello, ${name}!"` desugars into **two stages**:
1. **Stage 1 (Compile-Time)**: receives the literal's static segments `segments: const u8[:][:]`
   (`["Hello, ", "!"]`) — known 100% at compile time — validates/parses them, and returns either a
   compile-time error (`Err(...)`) or a specialized runtime assembler.
2. **Stage 2 (Runtime)**: receives only the interpolated expressions (`name`, `id`, ...) on the
   stack with **zero string concatenation** and **full type safety**.

Goose already has `#run` / `#insert` (Stage 0) and monomorphized generics + `const for` (compile-time
specialization). Combining Roc's two-stage protocol with Goose's comptime gives an even more powerful
**three-level generalization** using ONE protocol:

```goose
// Any namespace or type `Tag` can handle `tag"""..."""` by defining ONE of two hooks:
//
// Level A — Value DSL (Roc `from_interpolation` style, zero codegen):
//   fn Tag::from_interpolation(comptime segments: const u8[:][:], args...) -> T
//   Compile-time validates `segments` via #run / @const_check; runtime receives typed `args`
//   directly on the stack (no heap allocations, no injection possible).
//
// Level B — Codegen / Verifier DSL (Goose `#run` / `#insert` style):
//   #macro fn Tag::from_literal(ctx: LiteralCtx) -> ComptimeResult
//   Receives:
//     - segments: const u8[:][:]  (with exact source file/line/col spans per segment!)
//     - arg_types: TypeRow[:]     (from Stage 1 SoA reflection — e.g. `id: i64`!)
//     - expected_type: TypeRow?   (optional target type, e.g. `DishRow`)
//   Can:
//     1. Emit compile-time errors pinned to the EXACT line/col inside the embedded literal
//     2. Run a verifier at compile time (e.g. `tla2goose` model check or Z3 inductiveness!)
//     3. Generate typed Goose declarations/expressions (`#insert`), e.g. a Roux-style row struct
//        + prepared-statement ID call bound directly to `args`!
```

### 3.3 How One Mechanism Powers Four Domains (Synergy Proof)

| Embedded DSL | Tag | Stage 1 (Compile-Time Check & Codegen) | Stage 2 (Runtime / Output) | External File Compatibility |
|---|---|---|---|---|
| **TLA+ specs & configs** | `tla"""..."""`, `tlacfg"""..."""` | Calls the **exact same `front`/`interp`/`tla2goose` engine** used for `.tla`/`.cfg`; splices Goose `const`s / enums via `${...}`; runs fast compiled BFS or Z3 inductiveness check during `#check`; reports violations with line/col inside the `.goose` file! | Zero runtime cost for `#check tla"""..."""`; or returns a compiled trace-validator / `goose sim` oracle struct for runtime conformance! | 100% shared engine with external `.tla` + `.cfg` files |
| **Roux-style SQLite queries** | `sql"""..."""` | Loads `db/schema.sql` (`STRICT` tables) into in-memory SQLite at `#run` time, prepares the query with named bindings (`:p0`, `:p1`, ... replacing `${expr}`), checks every column type, nullability (`LEFT JOIN`), read-vs-write capability (`Sqlite::Read` vs `Sqlite::Write`), and row-count contract (`:one`, `:many(N)`, `:exec`)! | Zero runtime SQL parsing or string building; emits a static prepared-statement index + stack-bound typed parameters + generated row struct — SQL injection is **structurally impossible**! | Also supports external `.sql` files via `#import_file` + `#insert #run` |
| **Safe HTML / templates** | `html"""..."""` | Rejects `<script>` or malformed tags in static segments at compile time | Streams static byte slices + auto-escaped interpolated values directly into `u8[>..<]` buffer | Works with external `.html` templates too |
| **Regex / WGSL / Shaders** | `re"""..."""`, `wgsl"""..."""` | Compiles DFA / validates shader bindings against Goose vertex/uniform structs at compile time | Emits flat jump table / validated SPIR-V blob baked via `let X = #run` | Shares shader compiler (`src/shader.h`) |

### 3.4 Checking the Design Against Goose's Coherence Gates

1. **Multiplies existing primitives?** YES — reuses `"""` raw strings, `#run`/`#insert` comptime
   caching (unchanged SQL/TLA literals hit the content-addressed comptime cache in ~0 ms!), Stage 1
   SoA `TypeRow` reflection, `linear`/`sealed` capabilities (`Sqlite::Read` / `Sqlite::Write`),
   `tla2goose`, and Z3 contracts.
2. **Near-zero keyword cost?** YES — **0 new reserved keywords** (remains at 45).
3. **Zero-use overhead?** YES — programs without tagged literals pay **0 ms** frontend time and emit
   **byte-identical C**.

---

## 4. Integrated Roadmap (Aligned with Steps 6+ in `feature_coherence.md`)

| Phase | Deliverable | Depends on | Payoff |
|---|---|---|---|
| **T1 (Ready now)** | External TLA+ engine parity & speed: `CONSTRAINT`/`ACTION_CONSTRAINT`, `SYMMETRY`, `LAMBDA`/param-`LET`, JSON trace I/O, bit-packed `TypeOK` states; run multi-threaded checker directly via `goose run` (unlocked by Phase B2!) & `goose build --fast` | Build Perf B2 (done!) | Closes TLC feature gaps; enables trace validation of `addressed_queues` & `par for` |
| **T2 (With Step 6+)** | Tagged string literals (`tag"""..."""` / `tag"..."`) in `src/lexer.h` + `src/parser.h` + tree-sitter `injections.scm`, desugaring to Level-A Roc-style `Tag::from_interpolation(segments, args...)` | None (small self-contained lexer/parser/typecheck slice!) | Immediate syntax highlighting for `tla`/`sql`/`html`/`re` + zero-allocation typed interpolation |
| **T3 (With Stage 1 SoA Reflection)** | Level-B compile-time `#run` literal hooks receiving `LiteralCtx` (source spans + `arg_types` + `expected_type`) + source-mapped diagnostic spans | Stage 1 SoA `TypeRow` tables (`research_meta_roc_roadmap.md`) | Unlocks Roux-style compile-time-checked `sql"""..."""` (SQLite `STRICT` + `Read`/`Write` linear caps) & inline `#check tla"""..."""` |
| **T4 (With `goose sim` & Z3)** | Compiler/runtime TLA+ internalization: `GooseThreads.tla` reference, trace validation in `goose sim`, per-handler Z3 refinement (`ensures next == SpecAction(...)`), and Spacer inductive strengthening | T1 + T3 + `--audit-policy` | Zero-drift spec/code conformance & IronFleet-style verification at contract cost |
