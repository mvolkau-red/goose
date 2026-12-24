# Research: Going Far Beyond Spock — Native Goose Specs, Spec↔Code Locality, GPU Exact Model Checking & Unbounded Observable Comptime

**Date**: 2026-12-13  
**Status**: Deep Research & Architectural Blueprint (ties directly into [research_gforkdb_verified_storage_and_jepsen_at_home.md](research_gforkdb_verified_storage_and_jepsen_at_home.md))  
**Baseline**: `gfork` through Phase 30 (`53397031`) — Z3 contracts/BCE/k-induction/Spacer CHC, `sealed struct invariant`, `tools/tla/` (interpreted + Tier-2 compiled BFS 116–814× TLC + PlusCal + `tlc.wasm` + `auto.goose` Spacer pre-check), `stdlib/sim.goose`, `stdlib/gpu.goose` (verified PTX 6.0 / SPIR-V `@gpu::kernel` + Z3 `@monoid` reductions), `stdlib/io_ring.goose`, and `--verdict --format=sarif`.  
**Scope**: Full parity with **Spock** (`spock.leostera.dev` / `leostera/spock`, ignoring Lean 4 / `TypedTLA` mechanization) and then going **decisively beyond Spock** by exploiting `gfork`'s unique advantage: owning the systems language, compiler, Z3 prover, GPU compiler, deterministic simulator, and model checker in **one single binary**.

---

## 1. Spock Forensic Teardown vs `gfork` Embedded TLA+ Today

Spock is an agent-first, statically typed, Rust-syntax formal specification language & verification engine inspired by TLA+. Its headline value proposition is collapsing the distance between formal design, exhaustive checking, symbolic proofs, and real-world execution traces.

| Dimension | Spock (`spock.leostera.dev`) | `gfork` Embedded TLA+ Today (Post-Phase 30) | Gap / Advantage |
| --- | --- | --- | --- |
| **CPU Explicit-State BFS** | Parallel exact CPU BFS | Interpreted `tlc.goose` + compiled Tier-2 `tla2goose.goose` (**116–814×** vs Java TLC) + `tlc.wasm` (WASI) | **`gfork` ahead** on CPU throughput & WASI portability |
| **Exact State Storage** | Exact states stored (0 collision risk) | **64-bit fingerprint `stab` only** (`tools/tla/engine.goose:187-190` — lossy FPSet, even though `sts` already stores packed exact states!) | **Parity gap** (cheap to close) |
| **GPU State Exploration** | NVIDIA & Apple GPU exact BFS | Phase 28 verified `@gpu::kernel` PTX 6.0 / GLSL 450 / SPIR-V (`src/gpu_emit.h`, `stdlib/gpu.goose`) **not yet wired to BFS** | **Parity gap → leapfrog** (Goose can *prove* the GPU BFS kernel race/OOB-free!) |
| **State-Space Reduction** | Symmetry + **Partial Order Reduction (POR)** | `SYMMETRY`, `VIEW`, `CONSTRAINT` — **no POR** | **Parity gap** |
| **Unbounded Proofs (`prove`)** | Z3/SMT inductive proofs + **CTI** (Counterexample to Induction) + **BMC** reachability triage | Phase 29A `tla2goose --chc` + Z3 Spacer (`src/tu_z3.cpp`) — **scalar `bool`/`int` only**, no arrays/functions/sets/records, no CTI extraction, no SMT BMC | **High-leverage parity gap** |
| **Temporal & Behavioral Logic** | `eventually`, `leads_to`, `WF`/`SF`, **CTL** (`possible`/`inevitable`), **deadlines**, **history** (past-time), **probability** | `tools/tla/live.goose`: 3 fixed patterns (`□P ⇒ ◇□Q`, `P ~> Q`, `◇Q`) + `WF`/`SF`, single-threaded, ≤32 props/fairness, no tableau/CTL/deadlines/history/prob; has `@sometimes` | **Parity gap** |
| **Trace Validation (`jsonl`)** | `spock trace` + multi-lang SDKs; step-by-step pinpointing | `tlc.goose --trace` + `goose sim --tla` — requires **every variable on every line**, interpreter-only, no action labels, no partial state backtracking, no mismatch diff | **High-leverage parity gap** |
| **Action/Guard Coverage & Testgen** | `spock generate` (`--json`, `--search`, `--test`) + action coverage | `--emit-test` on counterexamples + `--simulate` + `@sometimes`; **no action/guard hit-count coverage** | **Parity gap** |
| **Agent / CI Machine Output** | Structured `--json` verdicts & traces everywhere | `goose --verdict --format=json\|sarif` exists for compiler, **missing in `tlc`/`tla2goose`/`auto`** | **Parity gap** (trivial to unify) |
| **Spec Authoring & IDE** | Typed Rust-like syntax + `spock lsp` (hover types, diags, fmt, nav) | Untyped `.tla` + PlusCal (`pcal.goose`); `goose lsp`/`format` cover `.goose` only | **Architectural fork in the road (§2)** |
| **Code ↔ Spec Bridge** | External JSONL logs only (two separate languages) | Same binary owns Z3 contracts, `sealed struct invariant`, `goose sim`, `io_ring`, `@gpu::kernel`, AND `tla` | **`gfork`'s unfair superpower (§3)** |

---

## 2. The Core Architectural Choice: Native Goose Specs vs `#check tla"""..."""` Host-Type Bleeding

We are unconstrained by legacy TLA+ orthodoxy — our only north star is **maximum usability, mechanical sympathy, zero drift, and compiler/tool synergy**. Let us evaluate the two candidate designs honestly.

### Option A: `#check tla"""..."""` with Host-Type / Constant Bleeding
In this model, the user defines Goose types (`struct`, `enum`, `const`, `set`, `dictionary`) outside, then writes an embedded TLA+ string literal (`#check tla""" ... """`) that interpolates or imports the outer Goose types/constants and immediately runs `tlc`/`Spacer` on selected or all invariants/properties.

- **Pros**:
  - Zero learning curve for engineers who already think in raw TLA+ ASCII (`/\`, `\/`, `UNCHANGED`, `\E`, `[x \in S |-> ...]`).
  - Copy-paste compatibility with existing `.tla` specs from literature (Lamport, Raft, Paxos, AWS).
- **Fatal Ergonomic & Synergy Taxes**:
  1. **Dual-language tax inside one file**: Two lexers, two parsers, two expression semantics (`=` vs `==`, `/` vs `\div`, 1-indexed TLA+ sequences vs 0-indexed Goose slices, untyped TLA+ sets vs statically typed Goose `struct`/`enum`), two formatters, and two LSP hover/completion engines.
  2. **Type-bleeding impedance mismatch**: Goose has `u8`/`u32`/`u64`/`i64`, fixed arrays `T[N]`, tagged enums `enum Op { A { x: i64 }, B }`, `sealed struct invariant`, and `linear` types. TLA+ is untyped ZF set theory. Bleeding Goose types *into* a TLA+ string requires a lossy marshaling layer (`struct → record`, `enum → [tag |-> ..., val |-> ...]`, `u32` wrap vs unbounded `Int`) — recreating every friction point of FFI inside your own language!
  3. **Dead-end for spec↔implementation locality**: Inside a TLA+ string, you cannot directly call a `pure fn` helper from your real database/protocol code, share the exact `enum Msg` / `struct WalHeader`, or ask Z3 to prove that `fn apply_write(...)` refines the spec's `ApplyWrite` action without maintaining a brittle translation bridge.

### Option B: First-Class Goose-Native Specs (`@spec` / `stdlib/spec.goose`) + `tla2goose --lift` + Optional `#check tla"""..."""` Interop
Write formal specs **in Goose itself**, using a tiny, ultra-clean set of declarative notes & pure expressions (0 new reserved keywords, 100% native `goose format`, `goose lsp`, `tree-sitter`, Z3, GPU, and `goose sim` support), paired with:
1. **`tla2goose --lift Spec.tla > spec.goose`**: A deterministic automatic translator that lifts any existing `.tla` + `.cfg` (including PlusCal!) into clean, idiomatic typed Goose `@spec` code (inferring types from `TypeOK` / `Init` / constants!).
2. **Thin `#check tla"""..."""` escape hatch** (powered by existing `#check #run` + `stdlib/tla_check.goose`, ~80 LOC, no compiler parser bloat): lets anyone keep or inline a verbatim `.tla` snippet when citing literature or cross-checking against external TLC, with optional `tla::bind_const("N", MAX_CONNS)` for simple scalar/string constants.

### Head-to-Head Verdict

| Criterion | Option A (`#check tla"""..."""` + type bleed) | Option B (Goose-Native `@spec` + `--lift` + thin `tla` check) |
| --- | --- | --- |
| **Syntax & readability** | Two languages in one file (`/\`, `:=`, `==`, 1-indexed) | One language: Goose structs, enums, `match`, `forall`/`exists`, `in`, `0..N` |
| **Static typechecking** | Must invent a second typechecker for TLA+ | **Free** — reuses Goose's full typechecker, generics, exhaustiveness, `sealed invariant` |
| **LSP, hover, goto-def, rename, format** | Requires building a second LSP + formatter inside string literals | **100% free** — rename a field in `struct WalHdr` and the spec + code + tests rename together! |
| **Sharing pure logic & data types** | Impossible without brittle marshaling | **Native** — spec and implementation share the *exact same* `enum`, `struct`, `pure fn`, and `const` |
| **Z3 Refinement (`code refines spec`)** | Requires cross-AST translation | **Same AST!** Z3 directly proves `ensures abstract(s') == Spec::apply(abstract(s), op)` |
| **GPU BFS & SIMD compilation** | Needs custom TLA→PTX compiler | **Same compiler!** Spec actions compile through `src/gpu_emit.h` (`@gpu::kernel`) + `--release --lto` |
| **TLA+ literature compatibility** | Direct | Direct via `tla2goose --lift` **plus** `tools/tla/` stays 100% TLC-compatible (93/94+ corpus) |

**Decision**: **Go all-in on Option B (Goose-native typed `@spec` as the primary authoring surface)**, ship **`tla2goose --lift`** for 1-command migration of all existing `.tla` specs (including `docs/design/*.tla`), and keep **`#check #run tla::check(...)`** as a zero-compiler-bloat interop bridge for verbatim `.tla` files!

---

## 2.5 Strict Sigil Discipline: `#` (Comptime & CodeGen) vs `@` (Formal Verification & Proofs) vs `const` (Values & Upstream)

### The Inconsistency Today (Audited Across `src/parser.h`, `stdlib/`, `test/`)
Phase 24 moved comptime control flow onto `#` (`#if`, `#for`, `#assert`, `#requires`), while notes inherited Jai's `@` prefix indiscriminately — creating a muddy mix where `@` is used for **both** comptime/codegen attributes (`@web::get`, `@!web::static_text`, `@gpu::kernel`, `@hot`, `@cold`, `@inline`, `@init_db`, `@json`, `@pk`, `@skip`, `@const_check`) **and** formal verification (`@monoid`, `@associative`, `@commutative`, `@must_use`, `@expect`, `@sometimes`).

### The Cleanest, 100% Grep-Friendly Split Going Forward

| Sigil / Keyword | Single Unambiguous Responsibility | Exact Inventory | Grep Guarantee |
| --- | --- | --- | --- |
| **`#` / `#!`** | **Compile-Time Execution, CodeGen & Build Metadata** (anything that *runs before/during compilation*, *generates code*, *attaches reflection/platform metadata*, or *steers codegen/optimization*) | • Control flow & constraints: `#if`, `#for`, `#assert`, `#requires`<br>• Directives: `#run`, `#insert`, `#check`, `#import`, `#import_file`, `#import_dir`, `#platform`<br>• Compile-time templates/DSL strings: `#html"""..."""`, `#template"""..."""`<br>• **Compile-time & codegen attributes (migrated from `@`!)**: `#web::get(...)`, `#!web::static_text(...)`, `#init_db`, `#gpu::kernel(...)`, `#hot`, `#cold`, `#inline`, `#inline(always)`, `#inline(never)`, `#json(...)`, `#record`, `#reducer`, `#pk`, `#unique`, `#index`, `#skip`, `#const_check`, `#comptime(native)`, `#budget(...)` | `grep '#'` finds **every compile-time metaprogram, codegen directive, and build/reflection attribute** |
| **`@` / `@!`** | **Formal Methods, Specifications, Proofs & Verification — ZERO EXCEPTIONS** (anything that *proves*, *models*, *constrains*, or *verifies correctness* — Z3, TLA+/Spec, DST/VOPR, static usage obligations; **zero** runtime codegen side effects!) | • Algebraic Z3 laws: `@monoid(id)`, `@associative`, `@commutative`<br>• Static & test verification: `@must_use`, `@expect`<br>• Formal specs & refinement: `@spec::model`, `@spec::action`, `@spec::invariant`, `@spec::sometimes`, `@spec::temporal`, `@spec::refines`, `@spec::view`, `@spec::fault`<br>• DST / VOPR probes: `@vopr::check`, `@vopr::sometimes`, `@vopr::fault` | `grep '@'` finds **100% of formal specs, laws, and proof targets — ZERO false positives even inside templates!** |
| **`$`** *(inside strings & templates)* | **String & Template Interpolation + Template Control Flow** | • String interpolation: `"a ${x}"`, `$${` escape<br>• Template control flow (`stdlib/template.goose`, replacing `@for`/`@if`/`@else`/`@{...}`/`${@raw}`): **`$for x in xs { ... }`**, **`$if cond { ... } $else { ... }`**, **`$do { <any Goose stmts> }`**, **`${expr}`** (escaped), **`${=expr}`** (raw unescaped), `$$` literal escape | Unifies templates onto one sigil (`$`); `$100`, `$HOME`, `$(x)` remain untouched literal text! |
| **`const`** | **Immutability & Compile-Time Values** (kept intact for upstream `aardappel/goose` compatibility!) | • `const X = 42`, `const u8[:]`, `<const N: i64>`<br>• (~15-LOC legacy `const if`/`const for` parser alias preserved solely for upstream merge hygiene; all fork code uses `#if`/`#for`) | Unchanged from upstream Goose |

### Grammar & Edge-Case Verification
1. **Zero LL(1) / `tree-sitter` Ambiguity**: At declaration, struct-field, and standalone top-level positions, `#!` is always a standalone comptime attribute, the 11 built-in `#`-keywords (`#if`, `#for`, `#assert`, `#requires`, `#run`, `#insert`, `#check`, `#platform`, `#import`, `#import_file`, `#import_dir`) and `T_TAGSTR` (`#html"""..."""`) take priority, and any other `#ident` / `#ns::expr` / `#.{...}` parses into the **exact same `Note` AST struct** with a 1-bit `NoteKind::Comptime` (`#`) vs `NoteKind::Verify` (`@`) tag!
2. **Compiler-Enforced Separation**: Compiler-recognized codegen/platform notes (`hot`, `cold`, `inline`, `gpu::kernel`, `const_check`, `web::*`, `record`, `reducer`) require `#`/`#!`; compiler-recognized verification notes (`monoid`, `associative`, `commutative`, `must_use`, `expect`, `spec::*`, `vopr::*`) require `@`/`@!`. Because `gfork` has no external versioning yet, we migrate all existing stdlib/test/bench files cleanly in one pass (zero legacy dual-sigil clutter!).
3. **Zero-Conflict `$` Templates (`stdlib/template.goose` + `src/parser.h`)**: `SplitTaggedString` already splits strictly on `${...}` (ignoring `$100`, `$HOME`, `$(x)`). Updating `stdlib/template.goose` to recognize exact `$for `, `$if `, `$else`, `$do { ... }`, and `${=expr}` (since `=` is never a valid unary prefix operator in Goose!) eliminates the last non-verification `@` in the entire language — zero CSS `#fff` conflict, zero jQuery `$(...)` conflict, zero price `$100` conflict!

---

## 3. Collapsing the Locality Gap: Data ↔ Action Spec ↔ Implementation in ONE File

The deepest unsolved usability problem in formal methods (Spock, TLA+, Quint, P, and TigerBeetle alike) is the **Tri-Split Locality Gap**:
1. **Data types** live in `engine.goose` (`struct Page`, `enum TxState`).
2. **Protocol/Action specification** lives in `docs/design/engine.tla` (untyped, separate file, drifts silently).
3. **Action implementation** lives in `wal.goose` / `mvcc.goose` (mutable, performance-tuned, using `io_ring` & raw byte buffers).

In `gfork`, we can collapse all three into **one cohesive, vertically local unit** using mechanisms `gfork` *already has* (Phase 27C typed `@notes`, Phase 29A `sealed struct invariant` + Spacer CHC, Phase 26 Z3 contracts, Phase 30 `io_ring` + `sim`):

```goose
import spec, io_ring;

// 1. SHARED DATA + STATICALLY PROVED INVARIANT (Single Source of Truth)
sealed struct WalState invariant self.flushed_lsn <= self.appended_lsn
                             && self.committed_lsn <= self.flushed_lsn {
    appended_lsn:  u64 = 0,
    flushed_lsn:   u64 = 0,
    committed_lsn: u64 = 0,
    epoch:         u32 = 1,
}

// 2. ABSTRACT PROTOCOL MODEL (Right next to the data — typed, LSP-checked, model-checked!)
@spec::model(name = "WalCrashModel")
struct WalModel {
    wal:      WalState = WalState {},
    disk_lsn: u64 = 0,          // what actually survived fsync on disk
    acked:    u64[8] = [0; 8],  // LSNs acknowledged to clients
    n_acked:  i64 = 0,
}

@spec::invariant
pure fn durability(m: const WalModel&) -> bool =
    forall i in 0..m.n_acked { m.acked[i] <= m.disk_lsn };

@spec::invariant
pure fn monotonic_wal(m: const WalModel&) -> bool =
    m.disk_lsn <= m.wal.appended_lsn;

@spec::sometimes
pure fn crash_recovers_after_torn_write(m: const WalModel&) -> bool =
    m.wal.epoch > 1 && m.disk_lsn > 0 && m.disk_lsn < m.wal.appended_lsn;

@spec::temporal(kind = .LeadsTo, fairness = .Weak)
pure fn appended_eventually_flushes(m: const WalModel&) -> bool, bool =
    m.wal.appended_lsn > m.disk_lsn, m.disk_lsn >= m.wal.appended_lsn;

// Nondeterministic spec actions (`choose` / `any_of` = TLA+ \E; `guard` = enabling condition)
@spec::action
fn act_append(m: WalModel&, tx_id: i64 in 0..MAX_TX) {
    spec::guard(m.wal.appended_lsn < MAX_LSN);
    m.wal.appended_lsn += 1;
}

@spec::action
fn act_fsync_and_ack(m: WalModel&) {
    spec::guard(m.wal.flushed_lsn < m.wal.appended_lsn);
    // Models partial flush OR full flush up to appended_lsn
    let new_disk = spec::choose(m.disk_lsn..=m.wal.appended_lsn);
    m.disk_lsn = new_disk;
    m.wal.flushed_lsn = new_disk;
    m.wal.committed_lsn = new_disk;
    if m.n_acked < 8 { m.acked[m.n_acked] = new_disk; m.n_acked += 1; }
}

@spec::action(fault = true)
fn act_power_loss(m: WalModel&) {
    // Everything above disk_lsn is lost on crash; epoch increments on recovery.
    m.wal.appended_lsn = m.disk_lsn;
    m.wal.flushed_lsn = m.disk_lsn;
    m.wal.committed_lsn = m.disk_lsn;
    m.wal.epoch += 1;
}

// 3. CONCRETE IMPLEMENTATION RIGHT BELOW — BOUND BY REFINEMENT + AUTOMATIC TRACE HOOK!
//    - Z3 statically proves `wal_state_of(eng')` satisfies `act_fsync_and_ack`'s post-relation
//    - `sealed struct WalState invariant` is checked automatically at every mutator exit
//    - Under `goose sim --trace`, `@spec::refines` auto-injects a zero-JSON trace step!
@spec::refines(WalModel::act_fsync_and_ack, view = wal_view)
fn commit_batch(eng: WalEngine&, ring: io_ring::Ring&) -> u64
    requires eng.pending_bytes > 0
    ensures  result == eng.state.committed_lsn && result >= old(eng.state.committed_lsn)
{
    ...
}

// 4. SELECTIVE OR FULL COMPTIME CHECK RIGHT IN THE FILE (Cached by content hash!)
#comptime(native)
#budget(unlimited)
#check #run spec::verify(WalModel, .{
    mode:     .Portfolio,           // Spacer CHC -> Exact CPU/GPU BFS -> Liveness
    select:   .All,                 // or .Only(["durability", "monotonic_wal"])
    exact:    true,                 // 0 hash-collision exact state storage
    gpu:      .Auto,                // offload to GTX/CUDA/Vulkan if state-space > 50k
});
```

### Why This Solves the Locality Problem Completely
1. **Zero Drift by Construction**: `WalState` is the *same* `sealed struct` in the spec, in Z3, in `goose sim`, and in the `-O3 --lto` production binary. Adding a field or tightening its `invariant` immediately updates all 4 layers.
2. **Three Verification Layers Bound to One Action**:
   - **Before implementation** (design time): `#check #run spec::verify(WalModel, ...)` runs Z3 Spacer (unbounded proof) + exact CPU/GPU BFS + liveness + `@sometimes` reachability *before a single line of `io_ring` C/Goose is written*.
   - **During implementation** (compile time): `@spec::refines(Model::act_X, view = ...)` uses Stage 3 `#check #run` instrumentation (`src/comptime.h:1642`, ALREADY BUILT!) to synthesize both a **Z3 refinement obligation** (`view(old) -> view(new)` satisfies `act_X`'s transition predicate) AND a **trace-conformance hook** under `goose sim`!
   - **After implementation** (simulation & production): `goose sim` drives `commit_batch` under torn writes, power loss, and gray failures, feeding `wal_view(eng)` directly in-memory into the compiled `WalModel` checker — zero JSON overhead, zero hand-written trace glue!
3. **Selective Fast Iteration**: During inner-loop coding, `select: .Only(["durability"])` or `goose check --spec=WalModel::durability` verifies one invariant in milliseconds; CI runs `.All` (including unbounded Spacer + GPU exact BFS + liveness + `@sometimes`).

---

## 4. Closing Every Spock Gap — and Going Decisively Beyond

### 4.1 Exact State Storage (`--exact`) at Near-Zero Memory Overhead
In [tools/tla/engine.goose](file:///e:/Dev/goose/tools/tla/engine.goose#L187-L190), `sts` *already* stores every reachable packed state (`row_words` `u32`s per state), while `stab` stores 64-bit fingerprints.
- **Upgrade**: Add `--exact` (default ON for `@spec` models and small/medium TLA+ runs): store `(fp_top32 << 32) | state_idx` (or 32-bit `state_idx + 1` in `stab` with 64-bit hash key) and compare `sts[idx * row_words .. (idx+1) * row_words]` on hash match!
- **Cost**: 0 extra bytes per state in `sts`, 1 cache-line compare only on hash hit (~5–8% wall overhead), **100% mathematical exactness** (zero birthday-paradox collision probability even at $10^{10}$ states).

### 4.2 Unbounded `prove` + CTI + SMT BMC (Beyond Phase 29A Scalar Spacer)
Phase 29A proved scalar `bool`/`int` specs via `tla2goose --chc` + Z3 Spacer. To beat `spock prove` and Apalache:
1. **Rich SMT-LIB2 Theories**: Encode TLA+ / `@spec` functions and maps as `(Array Int Int)` / `(Array Int Bool)`, records/structs as SMT `declare-datatype` or flattened scalar/array tuples, and finite quantifiers via bounded expansion or `forall` with Z3 MBQI / Spacer global generalization (`spacer.global=true`).
2. **Three-Stage `prove` Pipeline**:
   - **Stage P1 — 1-Induction & k-Induction (`k=1..4`)**: Direct SMT check `Init => Inv` and `Inv(s0) /\ ... /\ Inv(s_{k-1}) /\ Next^k => Inv(s_k)`. Instant (<50 ms) when the invariant is already inductive.
   - **Stage P2 — CTI (Counterexample to Induction) + BMC Triage**: If `Inv /\ Next /\ !Inv'` is SAT, extract the concrete state `(s, s')` via `Z3_model`, pretty-print the exact field diff, AND automatically run **Bounded Model Checking (BMC)** (`Init /\ Next^{0..D} /\ state == s`) up to depth `D` (default 16):
     - If BMC finds a path from `Init` to `s`: **CONFIRMED REAL BUG** (prints shortest concrete trace!).
     - If BMC proves `s` unreachable up to depth `D`: **UNREACHABLE CTI** (tells the developer/agent the exact missing strengthening lemma, e.g., *"CTI has `committed_lsn = 5 > flushed_lsn = 2`; strengthen invariant with `committed_lsn <= flushed_lsn`"*!).
   - **Stage P3 — Z3 Spacer CHC Synthesis**: Automatically synthesize the missing inductive strengthening invariant `H(s)` when 1-induction fails!

### 4.3 Temporal, Branching-Time (CTL), Deadlines, History & Probabilistic Checking
Upgrade [tools/tla/live.goose](file:///e:/Dev/goose/tools/tla/live.goose) (which already builds the full CSR state graph `g_off`/`g_dst`!):
- **CTL (`possible` = `EF P`, `inevitable` = `AF P`, `resettable` = `AG EF P`, `EU`, `AU`)**: Runs directly on the CSR graph `g_off`/`g_dst` via O(V+E) backward BFS / worklist fixed-point — ~80 lines of Goose! Zero tableau explosion, supports arbitrarily large graphs!
- **Full LTL Büchi Tableau** (lifting the 3-pattern & 32-property cap in `live.goose`): compile any LTL formula (nested `□`/`◇`, `U` until, `W` weak until) via Gerth–Peled–Vardi–Wolper on-the-fly tableau + Tarjan SCC + Latvala–Heljanko `WF`/`SF` refinement.
- **History (Past-Time) & Step-Bounded Deadlines**:
  - `spec::ever(P)` / `spec::since(P, Q)` / `spec::prev(x)` desugar automatically into 1-bit / 1-slot auxiliary ghost state variables (zero engine complexity, works identically in BFS, GPU, and Spacer CHC!).
  - `spec::within(K, P => Q)` desugars into a bounded countdown counter `0..K` checked as a pure **safety invariant** (fast, parallel, GPU-compatible, zero SCC overhead!).
- **Probabilistic / DTMC Verification (`@spec::action(weight = p)`)**:
  - Sparse power/Gauss-Seidel iteration over the CSR graph `g_off`/`g_dst` (parallelized with `par for` or `@gpu::kernel` SpMV!) computes exact bounded reachability probability $P(\diamond^{\le K} \text{Fail})$ and steady-state availability (e.g., *"probability of quorum loss under 2 simultaneous disk faults within 100 steps < 1e-6"*).

### 4.4 Partial Order Reduction (POR) + Verified GPU-Resident Exact BFS
- **Static Read/Write-Set Ample-Set POR**: `tla2goose` and `@spec` compilation already know the exact state slots each action reads and writes. Two actions with disjoint read/write footprints commute unconditionally; if an action is locally enabled, writes no globally observed invariant variable, and commutes with all other actions, expand ONLY that ample set (with standard cycle-closing proviso C3). Cuts multi-actor interleavings by **10–1,000×** on independent worker/shard protocols!
- **Verified GPU-Resident Exact Frontier BFS (Leapfrogging Spock)**:
  - Why Phase 28 parked *naive* GPU hashing: copying states over PCIe every BFS level kills speedup (SAXPY E2E was 52 ms vs 1.0 ms kernel!).
  - **The Winning Architecture (GPU-Resident Frontier + Packed ≤128-bit States)**:
    1. **Keep the entire seen-set hash table (`GpuBuf<u64>` / `GpuBuf<u128>`, 2–3 GB on a 4 GB GTX 1050 Ti = 150M–300M exact packed states!) and both double-buffered frontier queues (`FrontierA`, `FrontierB`) strictly resident in VRAM** — ZERO per-level PCIe transfers! Host reads back only a 16-byte status struct `(next_frontier_len, violation_flag, violation_idx)` per level!
    2. **Compile `@spec` `Init` / `Next` / `Inv` directly through Phase 28's `#gpu::kernel` PTX 6.0 / SPIR-V emitter**:
       - Each GPU thread pops 1 packed state from `FrontierA`, runs the compiled branchless/unrolled action expander, evaluates all invariants (aborting immediately into `violation_buf` on first hit), hashes exact packed state into the VRAM open-addressed table via `atom.global.cas.b64` (linear probing, exact state key comparison!), and warp-aggregates (`__ballot`/atomic counter in `SharedTile<u32, 256>`) new states into `FrontierB`!
    3. **Out-of-Core / Trillion-State Tiered Spill**: When VRAM fills (>75% load factor), spill frozen seen-table partitions to pinned host RAM / NVMe via `io_ring` (`O_DIRECT` bloom-filter + partitioned disk merge, Stern–Dill / TLC-disk style), enabling **multi-billion to trillion-state** exploration overnight!
    4. **Uniquely Goose**: Because the GPU BFS kernel itself goes through `ParCheck::JudgeGpuKernel` + `VerifyGpuAbortFree` + Z3 bounds, **the model checker's own GPU kernel is statically proven OOB-free and race-free!**

### 4.5 Production Trace Validation v2, Action Coverage & Unified JSON/SARIF
- **Trace Validation v2 (`--trace` in both interpreter AND compiled Tier-2!)**:
  - **Partial observation**: Omit internal/hidden variables from JSONL lines; the checker runs bounded BFS/DFS across hidden-var assignments matching the observed projection.
  - **Action labels & stuttering**: Optional `"_action": "CommitBatch"` narrows `Next` to that single action disjunct (**10–50× faster** trace replay) and reports exact field-level diff vs the closest enabled transition when a divergence occurs (`step 412: CommitBatch guard failed: expected flushed_lsn (41) >= target (42)`).
  - **Zero-JSON In-Memory Mode**: `goose sim --verify-spec` passes packed `ModelState` structs directly in memory — >5M trace steps/sec!
- **Action & Branch Coverage (`--coverage`)**: Every action disjunct and guard branch increments a hit counter during BFS and `goose sim`; reports `DEAD ACTION: act_split_brain (0 firings)` so vacuous specs fail CI immediately.
- **Unified `--format=json|sarif`**: `tlc`, `tla2goose`, `auto.goose`, and `#check #run spec::verify` all emit the same JSON/SARIF envelope as `goose --verdict`, plus `goose lsp` displays live cached spec badges (`✓ proved unbounded (Spacer)`, `✓ 4.2M exact states (GPU 180ms)`, `⚠ CTI @ depth 4`) inline above `@spec::model`.

---

## 5. Lifting Comptime Limits: Explicit, Observable, Unbounded — Not a Toy!

### 5.1 Current Bottlenecks in `gfork` (`src/main.cpp:2242`, `src/comptime.h:425,485`)
Today, `gfork` imposes three artificial ceilings that turn heavy compile-time verification into a toy:
1. **Silent 60-second CPU kill (`comptimelimit = 60` in `src/main.cpp:2242`)**: Any `#check #run` exceeding 60s aborts with `exceeded comptime limit`, with zero progress output while running.
2. **TinyCC `-O0` single-threaded ceiling (`src/comptime.h:425`)**: `#run` / `#check #run` compiles with `-O0` TinyCC and **forbids packages with native parts** (`cuda_rt`, `http_io`, `sqlite`) and **forbids Z3/GPU offload**! You cannot check 1 trillion states inside `-O0` TinyCC!
3. **Opaque black box**: A 10-second or 10-hour check prints nothing until it finishes or dies.

### 5.2 The Principled Architecture: Observable, Tiered, Unbounded Comptime

> **Rule**: *Never silently kill legitimate user work. Detect pathological bugs (infinite recursion, memory runaway, zero-progress stalls), stream clear live progress, cache aggressively by content hash, and let the user explicitly opt into native `-O3` + multi-core + GPU execution for heavy `#check` jobs!*

| Concern | Old Behavior | New Design (Explicit, Trackable, Non-Blocking) |
| --- | --- | --- |
| **Default Time Limit** | Hard kill at 60s (`--comptime-limit 60`) | **CLI builds (`goose build`/`check`/`test`)**: `limit = 0` (**unlimited**) by default! **`goose lsp` interactive background checks**: short non-blocking timeout (`2s`, cache-only for heavy checks, shows *"click/run `goose check` to run 10M-state GPU check"* code lens). Explicit per-directive `#budget(time = ..., mem = ..., states = ...)` or `--comptime-limit=<sec>` always respected. |
| **Live Progress & Tracing** | Silent until exit/crash | Automatic **stderr heartbeat** once any comptime directive exceeds `1.5s` (or immediately under `--comptime-trace`):<br>`[comptime 1/3] start: WalModel::verify (mode=Portfolio, backend=GPU)`<br>`[comptime 1/3] ... 42.1s | 184,200,000 exact states | depth 29 | GPU 96% | RAM 1.4 GiB (Ctrl-C to cancel)`<br>`[comptime 1/3] done:  WalModel::verify OK in 51.3s (cached: sha256:9f3a...)`<br>New runtime builtin `comptime::progress(label, done, total)` lets *any* user `#run`/`#check` report structured progress! |
| **Pathological Bug Detection (Smart, Not Arbitrary Kills)** | Blind wall-clock kill | 1. **Infinite recursion detector**: track call-depth watermark (default `4096`, configurable via `--comptime-stack-depth`) + optional cycle detector on repeated pure calls (`(fn_id, arg_hash)` repeat → immediate diagnostic `infinite comptime recursion detected` with cycle trace!).<br>2. **Memory safety guardrail**: soft warning at 50% host RAM, configurable hard cap `--comptime-mem=<GB>` (default 80% available RAM, `0` = unlimited) so a runaway loop cannot OOM-freeze the OS.<br>3. **Zero-progress watchdog**: if a comptime loop runs `>30s` with **zero** `comptime::progress()` updates and **zero** I/O/state-count advance, print a loud non-fatal warning (`warning: #run at foo.goose:14 has run 30s with no progress — pass --comptime-limit=N to bound or emit comptime::progress()`) — **warn, never kill**! |
| **Heavy `#check` Native + GPU Engine (`#comptime(native)` / `--comptime-opt`)** | Forced `-O0` TinyCC, no native packages, no GPU | Two execution tiers for `#check #run`:<br>- **Tier Fast (default for <100ms lints)**: existing in-process TinyCC JIT (5–20 ms startup).<br>- **Tier Native (`#comptime(native)` or automatic for `spec::verify` / `sim::campaign`)**: compiles the check program once into `$GOOSE_HOME/checkbin/<content_hash>` using `--release --cpu=native` (with full `par for`, `cuda_rt` GPU kernels, `z3`, `io_ring`!), executes it with live stderr progress streaming & `SIGINT` clean shutdown, and caches its verdict + coverage artifact in `$GOOSE_HOME/checkcache/<content_hash>.json`! |
| **Checkpointing & Resumability** | Lost on Ctrl-C | For multi-hour / trillion-state GPU/disk BFS checks, periodic frontier checkpoints under `$GOOSE_HOME/checkckpt/<hash>/` allow `Ctrl-C` and seamless resume on the next build! |

```mermaid
flowchart LR
    Src["Goose File (Data + @spec + Impl + #check)"] --> Parse["Goose Frontend (1 Parser, 1 Typechecker, 1 LSP)"]
    Parse --> Cache{"Content-Hash Verdict Cache?"}
    Cache -->|Hit| Done["0 ms Cached Verdict + LSP Badges"]
    Cache -->|Miss| Tier{"Check Tier"}
    Tier -->|Light Lint / #insert| TCC["In-Process TinyCC JIT (5-20ms)"]
    Tier -->|Heavy #check / spec::verify| Native["Cached Native -O3 + GPU Binary (Unlimited, Progress Stream)"]
    Native --> P0["Tier 0: Z3 1/k-Ind + CTI + BMC + Spacer CHC"]
    P0 -->|Proved Unbounded| Save["Cache Verdict JSON/SARIF"]
    P0 -->|Needs Exploration| P1["Tier 1/2: Exact CPU BFS + POR + Liveness/CTL"]
    P1 -->|Frontier > 50k & GPU present| P2["Tier 3: Verified @gpu::kernel VRAM Exact BFS + Disk Spill"]
    P1 --> Save
    P2 --> Save
```

### 5.3 Blood / Unison Synergy: Content-Addressed Proof & Code Store in `GforkKV` + Distributed Verification
Evaluating the **Blood** programming language (Unison-style BLAKE3-256 content-addressed ASTs in a DB, Koka-style tracked effects, Vale generational refs, Julia multiple dispatch) against `gfork`:
- **Adopt — Semantic Content-Addressed Store (Backed by `GforkKV`!)**: Instead of 6 ad-hoc filesystem caches (`obj/`, `checkcache/`, `z3cache/`, `tla_cache/`, `dev/`, `checkckpt/`), hash every Goose function/struct/`@spec` by **BLAKE3-256 of its normalized, alpha-renamed AST + dependency hashes** and store AST blobs, compiled `.o`/PTX artifacts, Z3 proofs, and BFS verdicts inside a single ACID `GforkKV` database! Renaming a local variable, reformatting, or moving a file causes **0 recompiles and 0 re-proofs**, while keeping normal `.goose` files in git as the human editing surface.
- **Adopt — Compile-Time Effect Queries (`effects<F>()`)**: Expose `src/purity.h`'s already-computed effect bits (`IO`, `Fs`, `Net`, `Thread`, `Ffi`) to `#requires` so `#check`, `goose sim`, and remote distributed workers statically reject un-stubbed side effects without paying runtime algebraic-effect-handler overhead.
- **Unlock Distributed Verification & Compute**: Once `@spec` checkers, VOPR seeds, and pure functions are BLAKE3-addressed inside `GforkKV`, dispatching a 1-trillion-state GPU/CPU BFS partition or 100k-seed VOPR shard to a remote cluster node is literally sending a **32-byte hash + partition range**!
- **Skip (`/ponytails`)**: Runtime algebraic effect handlers (`perform`/`resume` stack switching — `coro fn` + `linear` capabilities + `io_ring` already cover async cleanly), universal generational fat pointers (`gfork`'s value semantics + `slot_pool` handles have zero pointer-size overhead), and dynamic multiple dispatch (static overloaded generics + `::hook` ADL already run at zero cost).

---

## 6. Summary of What Makes `gfork` Uniquely Beyond Spock

| Capability | Spock | `gfork` Target Architecture |
| --- | --- | --- |
| Spec language & real code | Separate DSL + external JSONL | **Same language, same types, same file**, Z3 refinement + zero-JSON trace bridge |
| TLA+ compatibility | Translation table + oracle | **Native full TLC-parity `.tla` + PlusCal engine** AND `tla2goose --lift` → Goose `@spec` |
| GPU checker safety | Hand-written CUDA/Metal | **Compiler-emitted `#gpu::kernel` statically proven race-free & OOB-free by Z3** |
| Comptime scale | Separate CLI invocation | **Unbounded, observable, resumable native+GPU `#check`** right inside builds + instant cache hits |
| Closed-loop DST & Storage | External test runners | **Built-in TigerBeetle-class VOPR + Jepsen/Elle/Porcupine** ([Report 2](research_gforkdb_verified_storage_and_jepsen_at_home.md)) |

See the companion tie-in report **[research_gforkdb_verified_storage_and_jepsen_at_home.md](research_gforkdb_verified_storage_and_jepsen_at_home.md)** for the concrete dogfood implementation plan: building **`GforkDB`** (a metal-speed hybrid OLTP + DuckDB-class columnar/GPU database) from scratch using this exact before/during/after verification pipeline and benchmarking `Conduit+GforkDB` head-to-head against `Conduit+SQLite` and `fourneau-zig`.
