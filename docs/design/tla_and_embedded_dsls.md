# TLA+ Completeness, Compiler Internalization & Generalized Embedded DSLs

Status: design & roadmap research (2026-12-07). Extends
[research_tla_for_goose.md](research_tla_for_goose.md) and
[research_meta_roc_roadmap.md](research_meta_roc_roadmap.md) with:
1. A ground-truth inventory of TLA+/TLC coverage and remaining gaps in the Goose TLA+ engine;
2. How to internalize TLA+ for compiler, runtime, and user-program verification — and address
   classic TLA+ deficiencies through Goose's speed, share-nothing atomicity, and Z3 contracts;
3. A **generalized, zero-reserved-keyword embedded DSL mechanism** (`tag"""..."""` and
   `#tag"""..."""`) combining **Jai/Lit-style tagged multi-line literals** (syntax-highlighted by
   tag) with **Roc-style two-stage `from_interpolation` static dispatch** and Goose's `#run`/`#insert`
   — unifying inline TLA+, Roux-style compile-time-checked SQL queries, HTML, regex, and shaders.

---

## 1. TLA+ Engine Completeness: Supported vs. Missing

The Goose-hosted TLA+ toolchain is the interpreter `tlc` and the partial-evaluating compiler
`tla2goose` (tier 1/2), runnable standalone or via `#insert #run`.

Correction (2026-12-09): the parity figures this section used to give (88/88 real-world cfgs, 593/594
seeded mutants) were measured with a copy of the checker kept in the external repository whose specs
they are, not with `tools/tla` here. The two had diverged. Running `tools/tla` itself on that corpus
gave the table below and the fixes listed in `docs/fork_changes.md` (Fixes and tools, both TLA+
entries).

**The corpus.** 94 cfgs of production-style service models: refinement mappings over instanced
modules, induction checks (a predicate `Init`), `SYMMETRY`, liveness under fairness, up to 1.9M
distinct states, 12.1M transitions and 22 variables. TLC 2026.11 is the oracle. A case counts when
the generated and distinct counts and the verdict are TLC's.

| | interpreter | compiled |
| --- | --- | --- |
| at `aa8fc375` | 82 of 94 (9 refused, 1 over 5 min) | 70 of 94 (refused, or failed at run time) |
| now | **93 of 94** | **93 of 94** |

The 94th is a PlusCal file that needs translating first, which TLC refuses as well.

**Interpreter or compiled.** Times on one 6-core/12-thread laptop. Each goose run was the only job;
the TLC runs were 4 at a time, one worker each.

| model (distinct / generated states) | TLC, 1 worker | interpreter 1 / 8 workers | compiled: build, then 1 / 8 workers |
| --- | ---: | ---: | ---: |
| refinement, 6 instanced modules (1.91M / 12.1M) | 27 min 7 s | 214 s / 73 s | 6.3 s, then 6.2 s / 2.0 s |
| induction check, 1.38M initial states | 5 min 56 s | 83 s / 75 s | 2.6 s, then 6.2 s / 5.7 s |
| (1.08M / 9.0M) | 4 min 26 s | 21.7 s / 6.8 s | 1.7 s, then 5.4 s / 1.6 s |
| `SYMMETRY` (834k / 4.0M) | 5 min 41 s | 15.2 s / 4.9 s | 2.9 s, then 5.2 s / 1.6 s |
| (1.86M / 4.9M) | 52 s | 3.7 s / 1.1 s | 1.7 s, then 1.3 s / 0.5 s |
| the whole corpus, 93 cfgs, 1 worker, one after another | 74 min | 390 s | 292 s of builds + 38 s |

- 77 of the 93 cfgs finish interpreted in under a second (65 under 0.1 s), and a build costs
  1.5-3 s (median 1.6 s, the largest 15 s for a 28k-line program). Below about a million
  transitions the interpreter wins. Above it the compiled checker wins by 3-35x, and an induction
  check is always faster compiled: the interpreter spends 70 of its 83 s enumerating the predicate
  `Init`, which does not run in parallel.
- `goose build --fast` (TinyCC) builds in 0.15-1 s, but its checkers run 6-9x slower than gcc's, and
  slower than the interpreter (39 s against 15 s on the `SYMMETRY` model). Build with gcc (the
  default); `-O0` saves little.
- Workers give 3-4x in both modes (8 workers on 6 cores).
- **Best default: interpret first, compile past a budget.** Interpret; when the run passes a budget
  of 1-5 s, generate, build (cached by the hash of the generated program) and run the compiled
  checker. On the corpus that totals 105-122 s against 390 s interpreted only, 330 s compiled
  only and 78 s for the best choice per cfg made in advance. Unchanged specs with a warm cache cost
  only the compiled runs (38 s). Not built yet: Phase 25 item 4 in
  [followup_plan_phases22_plus.md](followup_plan_phases22_plus.md).

Earlier figures on the 1.91M-state model, from the external copy: TLC 23m16s (1 worker) / 7m29s
(12 workers), 3.5 GB heap; interpreter 4.5-6 min (1 worker) / 83 s (12 workers); compiled tier 2
5.60 s (1 worker) / 2.68 s (8 workers).

**New unlock from Build Performance Phase B2:** lifting TinyCC's TLS restriction (`gs_tls_state()`)
removes the previous blocker where `goose run` refused multi-threaded TLA+ checkers, and
`goose build --fast` cuts compiled per-spec rebuilds from 3–18 s to ~1 s (but see above: the
checker it builds runs 6-9x slower).

### Remaining gaps for full external `.tla` + `.cfg` parity

Status 2026-12-09, from the corpus above:
- PlusCal: a `--algorithm` file has to be translated first (by `pcal.trans`); 1 cfg of 94.
- The interpreter enumerates a predicate `Init` (an induction check) 13x slower than the compiled
  checker, on one thread; with workers, memory grows with the initial states (2.6 GB at 8 workers for
  1.38M of them, compiled; 2.0 GB interpreted).
- Interpret-then-compile (`auto`) is not built (Phase 25 item 4).
- Compiled: `[S -> T]` and record sets that depend on the state; `SYMMETRY` runs at tier 1 only.

The table is the 2026-12-07 inventory. Much of its "Still Missing" column was done in Phase 20 (`\div`,
`^`, `LOCAL`, `Bags`, the `TLC` operators, `CONSTRAINT`/`ACTION_CONSTRAINT`/`VIEW`/`ALIAS`/
`POSTCONDITION`, the persistent sharded BFS): see `docs/fork_changes.md`.

| Area | Already Supported | Still Missing | Priority |
|---|---|---|---|
| **Core TLA+ syntax & semantics** | Unicode + ASCII ops, `EXCEPT` w/ nested paths & `@`, `CASE`, `CHOOSE`, `\E`/`\A` (incl. primed assignment under constant `\A`), set/func maps `[x \in S \|-> e]`, `[S -> T]`, `UNION`, `DOMAIN`, `SUBSET`, `UNCHANGED`, `ENABLED`, 0-arg & parameterized `LET`, `INSTANCE ... WITH`, bullet fences | `LAMBDA` & higher-order operator args; multi-binder functions `[x \in S, y \in T \|-> e]`; tuple destructuring `<<x, y>> \in S` in binders/maps; integer `\div` and `^`; unbounded `CHOOSE`; `LOCAL` defs; unnamed/parameterized `INSTANCE`; pass-by-name `'` / `UNCHANGED` on operator params; capture-avoiding `LET` hygiene; >63 state vars (`u64` masks); distinct `ModelValue` kind (currently collides with strings); exact `ENABLED` under substituted expressions; PlusCal translation | **High** |
| **Standard modules** | `Naturals`, `Integers`, `FiniteSets` (`Cardinality`, `IsFiniteSet`), `Sequences` (`Len`, `Append`, `SubSeq`, `\o`, `Seq`), `TLC` (`ToString`, `Permutations`) | `Sequences`: `Head`, `Tail`, `SelectSeq`; `TLC`: `:>`, `@@`, `Print`, `PrintT`, `Assert`, `SortSeq`, `RandomElement`, `TLCGet`/`TLCSet`; whole modules: `Bags`, `Reals`, `Randomization`, `CommunityModules` (`FoldSet`, `Min`/`Max`) | **Medium** |
| **`.cfg` directives** | `SPECIFICATION`, `INIT`, `NEXT`, `INVARIANT(S)`, `PROPERTY(IES)` (`[][A]_v`, refinement, temporal), `CONSTANT(S)` (`=`, model values, `<-`), `SYMMETRY` (`Permutations` & unions ≤200K), `CHECK_DEADLOCK` | `CONSTRAINT(S)`, `ACTION_CONSTRAINT(S)`, `VIEW`, `ALIAS`, `POSTCONDITION`, `SYMMETRY` + `VIEW` interaction checks | **High** |
| **Temporal logic & liveness** | `P ~> Q`, `◇Q`, `□P => ◇□Q` (under constant `\A`), `WF_v(A)`, `SF_v(A)` (Latvala-Heljanko SCC refinement, avoiding TLC's 2^k PEM blowup), `◇□[~A]_v`; iterative Tarjan SCC + shortest-prefix lasso | General LTL-to-Büchi tableau (`TBGraph`) for arbitrary nested temporal formulas beyond the 3 shapes; >32 fairness / >32 property instances; static `A => Next` check for `ENABLED` shortcut; multi-threaded liveness (currently 1 worker); mmap/disk spill above 100M edges | **Medium** |
| **Engine scaling & trace I/O** | Level-sync parallel BFS, read-only `stab` pre-filter (~85% dup drop), `TypeOK`-inferred `SH_ARR`/`SH_MASK` (≤32), bit-packed states (`--idbits`), Lemire fastrange FP table | **Persistent sharded parallel BFS** over `mput`/`mget` (replaces per-level `thread_spawn` copying `stab` + value table 27x and serial `drain()` saturation); full bit-packed word state + bitmap seen set for small domains; dynamic `idbits` widening instead of `shape_escape` exit-4 rebuild; state-dependent `[S -> T]`/record sets in compiler; **JSON/NDJSON `--trace` validation mode** | **High** |

---

## 2. Internalizing TLA+ for Goose Compiler & Runtime Development

### 2.1 High-ROI Targets Inside Goose (and Where Not to Use TLA+)

Per [research_tla_for_goose.md](research_tla_for_goose.md), **do not model sequential compiler
passes** (typechecker, BCE lattice, optimizer): Z3 contracts, `contracts_match_laws.py`, and
`own_mutants.py` are sharper for pure value transformations.

**DO model and trace-validate concurrent protocols & cross-process state machines:**
1. **Worker-addressed mailboxes + wake fd** (`docs/design/addressed_queues.tla`, already proven
   before C landed): `NoLostWakeup`, `NoLostMessage`, per-sender FIFO, dead-worker refusal, shutdown.
2. **Planned futex / `WaitOnAddress` `par for` pool**: spin-then-park on one atomic word +
   generation counter + first-abort-wins + nested/worker-issued `par for`.
3. **Parallel BFS engine itself** (dogfooding): persistent `mput`/`mget` sharded workers,
   partitioned FP ownership, distributed termination detection, parallel liveness edge shards.
4. **LSP worker/compile threads & `build.goose` DAG pool**: stale-parse cancellation, concurrent
   cache publication, monotonic DAG barrier completion.

### 2.2 Synergy with Z3, `propgen`, and `goose sim` (Solving Classic TLA+ Pain Points)

Goose's **share-nothing `thread_fn` workers make all computation between two runtime calls
(`mput`/`mget`/`qput`/`qget`/`thread_spawn`/`thread_wait`) atomic with respect to every other
worker.** PlusCal labels, P handlers, and IronFleet's reduction proof establish this by hand; Goose
gets it for free.

```text
 ┌────────────────────────────────────────────────────────────┐
 │ TLA+ Spec (external .tla/.cfg OR inline #tla"""...""")     │
 │ • Multi-worker interleavings, deadlocks, WF/SF liveness    │
 └───────────┬──────────────────────────┬─────────────────────┘
             │                          │
   (1) Per-action refinement    (2) Trace validation & MBT
       + inductive invariants       + P-style liveness monitors
             ▼                          ▼
 ┌─────────────────────────┐  ┌───────────────────────────────┐
 │ Z3 Contracts + propgen  │  │ goose sim (DST baton runtime) │
 │ • requires/ensures per  │  │ • Replays counterexample      │
 │   handler fn (all vals) │  │   traces as runnable tests    │
 │ • Proves Inv inductive  │  │ • Validates runtime traces    │
 │   without Nat cutoffs   │  │   against TLA+ Next (seconds) │
 └─────────────────────────┘  └───────────────────────────────┘
```

Four classic TLA+ pain points addressed without breaking standard TLA+:
1. **Slow JVM/TLC cycles -> interactive & cached checking**: compiled Goose runs 100k-state models
   in 25–80 ms; caching `(spec, cfg, imported modules, constants)` under `GOOSE_HOME/comptime`
   returns unchanged checks in **<15 ms**.
2. **Untyped specs -> optional Quint/Apalache-style `\* @type:` comments**: ignored verbatim by
   TLC, while giving `tla2goose` static slot/mask packing (no exit-4 `shape_escape` rebuilds) and
   direct Z3 bitvector emission.
3. **Finite-instance-only proofs -> hybrid BFS + Z3 inductiveness / Spacer**: emit each action as a
   scalar-parameter `pure fn` with `requires Inv(s) ensures Inv(result) && StepProp(s, result)`
   (proven at **0.29 s** on the outbox inductive prototype without enumerating 23K `IndInit` states
   or artificial `0..2` `Nat` cuts), plus per-handler refinement (`ensures next == SpecAction(...)`).
4. **Spec/code drift -> inline bindings + `--trace` validation + `--emit-test`**: inline `#tla`
   binds directly to Goose enums/constants; `--trace` validates `goose sim` `trace_event` logs
   against compiled `Next` (CCF/PObserve style); `--emit-test` turns any counterexample or lasso
   into a self-contained runnable `goose sim` replay test; P-style liveness monitors check hot-state
   timeouts in `goose sim` and fair SCCs in the checker.

---

## 3. Generalized Embedded DSLs: Tagged Multi-Line Literals + Roc `from_interpolation`

We want **one shared mechanism** that preserves 100% compatibility with external `.tla`/`.cfg`/`.sql`
files while letting developers embed TLA+, Roux-style compile-time-checked SQL, safe HTML, regex,
and shaders natively inside `.goose` files — with **editor syntax highlighting**, **exact inner
line/col diagnostics**, and **zero new reserved keywords**.

### 3.1 Syntax: `tag"""..."""` and `#tag"""..."""` (0 New Reserved Keywords)

Goose already has dedented raw multi-line strings `"""..."""` (`LexRawString` in `src/lexer.h`), and
`ident` immediately adjacent to `"""` (no whitespace) is currently a syntax error everywhere.
Respecting Goose's explicit-comptime rule (`research_meta_roc_roadmap.md` §3.3 — no implicit
arbitrary code splicing without `#`), we split cleanly on the existing `#` sigil:

- **Plain `"""..."""`**: unchanged raw string (100% backward compatible).
- **Inside `tag"""..."""` / `#tag"""..."""`**:
  - Reuses `LexRawString` margin-dedent rules (works single-line or multi-line).
  - `${expr}` denotes an interpolation hole (`$${` escapes literal `${`). Using `${...}` instead of
    `{...}` avoids colliding with TLA+ sets (`{x \in S : P}`), JSON, regex quantifiers, and GLSL.
  - Zero holes (`regex"""^[a-z]+$"""`) is just 1 segment and 0 interpolated expressions.

### 3.2 Two-Tier Semantics (Unified by Tag Name, Zero DSL Hardcoding in Compiler)

| Form | Allowed Positions | Desugars To (in `src/parser.h`) | Compile-Time Authority | Best For |
|---|---|---|---|---|
| **`tag"""s0 ${e1} s1"""`** *(Value expression)* | Any expression | 0 holes: `tag::from_quote(s0)`<br>N holes: `tag::from_interpolation([s0, s1], Args { _0: e1, ... })` (synthetic anonymous struct walked via `const for` — handles 1..N heterogeneous typed holes with zero boxing and zero arity boilerplate!) | Pure static dispatch (Roc `from_interpolation` model). When `tag::from_quote` / `tag::check_segments` is marked `@const_check pure fn`, static segments validate at compile time with `comptime.fail` pinned to the exact inner line. **Never splices code or reads files.** | `html`, `regex`, `json`, `dust`, `fmt`, `uri` |
| **`#tag"""s0 ${e1} s1"""`** *(Explicit comptime splice)* | Top-level decl, block stmt, or expr (same as `#insert #run`) | `#insert #run tag::expand(Template { file, line, segs: [s0, s1], holes: ["e1"] });` | Standard Stage 0 `#insert #run` (`--comptime-pure`, `--comptime-strict`, `#import_file`, content-addressed cache, `comptime-generated/`, `//#line`, `comptime.fail`). Can generate nominal row structs, Z3 contracts, or baked tables! | `#tla`, `#sql`, `#wgsl`, compiled `#html` |

### 3.3 Concrete Worked Examples

```goose
// 1. Inline TLA+ sharing the exact `tla2goose` engine & Goose constants/enums:
#import tla;
const MAX_INFLIGHT = 4;
enum Msg { Ping, Pong }

#tla"""
  MODULE MailboxProto
  CONSTANTS MaxInflight = ${MAX_INFLIGHT}, Msg = ${Msg}
  VARIABLES q, asleep
  ...
  NoLostWakeup == [](q # <<>> /\ asleep => <>~asleep)
"""
// Emits check_MailboxProto(), Z3 handler-refinement contracts, and trace_MailboxProto()
// with //#line pointing directly into this .goose file.

// 2. Roux-style compile-time-checked SQL (https://github.com/Eldhus/roux/blob/master/docs/queries.md):
#import sql;
#import_file "db/schema.sql" as schema;

fn dish_by_id(db: SqliteRead&, id: i64) -> DishRow, bool {
    #sql"""
      -- :one
      SELECT id, name, price_cents, note
      FROM dish
      WHERE id = ${id: i64}
    """
}
// Validates STRICT table columns, LEFT JOIN nullability, Read vs Write linear capability,
// and :one / :many(N) / :exec cardinality at compile time; binds params by prepared-stmt ID.

// 3. Roc-style value DSLs (no `#` needed — pure static dispatch + @const_check):
let page: Html = html"""<p>Hello, ${user_name}!</p>""";  // rejects `<script` at compile time; escapes `user_name`
let pat = regex"""^[a-z0-9_-]{3,16}$""";                 // fails compile at exact inner column on bad regex
```

### 3.4 Native Editor Syntax Highlighting (Tree-sitter + VS Code)

Because the tag identifier immediately precedes `"""` in both `tag"""..."""` and `#tag"""..."""`:
- **`tree-sitter/grammar.js`** (~10 lines): adds `tagged_string` (`optional('#')`, `field('tag', $.identifier)`, `token.immediate('"""')`, segments + `${expr}` interpolations).
- **`tree-sitter/queries/injections.scm`** (6 lines — automatically highlights *any* language with a Tree-sitter grammar):
  ```scheme
  ((tagged_string
    tag: (identifier) @injection.language
    (tagged_string_segment) @injection.content)
   (#set! injection.combined))
  ```
  `#set! injection.combined` stitches segments across `${...}` holes so the embedded `sql`,
  `tlaplus` (aliased from `tla`), `html`, `regex`, or `glsl` parser sees one coherent document.
- **`vscode/syntaxes/goose.tmLanguage.json`**: repository rules for `#?(tla|sql|html|regex|glsl)"""`
  embedding their respective TextMate scopes with `${...}` recursively including `$self`.

### 3.5 Resolving SQLite-in-Comptime Cleanly (`src/comptime.h`)

Today `#run` programs cannot call native FFI packages (`src/comptime.h`), which gives a clear two-step
path for Roux-style `#sql`:
- **Step 1 (Pure Goose, 0 compiler C++ changes):** a ~900-line pure-Goose `STRICT`-table SQLite
  DDL/DML typechecker in `stdlib/sql_check.goose` — 100% `--comptime-pure`, deterministic cache,
  <10 ms in TinyCC, covering standard `SELECT`/`JOIN`/`INSERT`/`UPDATE`/`DELETE`/`RETURNING`.
- **Step 2 (Optional exact SQLite oracle, if needed for complex CTEs/subqueries):** one narrow
  read-only host builtin `gs_ct_sqlite_prepare(schema, query)` over an in-memory `:memory:` SQLite
  instance (optional CMake flag, like Z3), keyed deterministically by `(schema_bytes, query_bytes)`.

---

## 4. Phased Build Order (Aligned with `feature_coherence.md` & `research_meta_roc_roadmap.md`)

| Phase | Roadmap Slot | Deliverable | Done Gate |
|---|---|---|---|
| **T1: Tagged Templates + Highlighting** | **M2** (with `@note`, `@const_check`, step budget) | `tag"""..."""` (value dispatch + `@const_check`) & `#tag"""..."""` (`#insert #run`) in `src/lexer.h` + `src/parser.h`; `tree-sitter/` + `injections.scm` + TextMate; `html`/`regex` stdlib tags | 0 new reserved keywords; 0 ms & byte-identical C when unused; `tla`/`sql`/`html`/`regex` highlight natively in VS Code & Helix |
| **T2: Internalize TLA+ + Trace Mode** | **M2 -> M3** | Vendor TLA+ engine under `stdlib/tla` (or `tools/tla`); `--trace` validation mode; `ModelValue` distinct kind + missing `Sequences`/`TLC` basics (`Head`, `Tail`, `:>`, `@@`, `CONSTRAINT`, `VIEW`); leverage Phase B2 TinyCC TLS lift + `--fast` for sub-second `goose run` / `#run` checks | Sub-second in-process `#tla"""..."""` check on small/medium models; `addressed_queues` & `par for` traces validated against `GooseThreads.tla` (3+ C mutants caught) |
| **T3: Persistent Sharded BFS + Z3 Inductive Mode** | **M3 -> M4** | Persistent `mput`/`mget` sharded parallel BFS (eliminates 27x level copies & serial `drain()`); `tla2goose --contracts` scalar-slot Z3 inductive mode + optional `\* @type:` comments + `--emit-test` `goose sim` replay | ≥2x 8-worker scaling with flat per-level RSS; inductive proofs pass at `-O0 --contracts-report` without artificial `Nat` cutoffs |
| **T4: `#check #run` + `#sql`** | **M4** (with Stage 1 SoA reflection & `#check #run`) | Bind `#tla"""..."""` into `#check #run` (spec + handler Z3 refinement with LSP diagnostics); ship `#sql"""..."""` over `#import_file "schema.sql"` (pure-Goose checker first; optional SQLite oracle) | Handler drift or bad SQL column fails `goose check` at exact inner line; cache hit <15 ms; zero runtime SQL parsing |
