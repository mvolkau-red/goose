# Research Blueprint: Executable Typed State Machines (`#sm::machine`), 95/5 DX Singularity, Non-Java TLA+ Gap Closure & Candidate Phase 42

> [!NOTE]
> **Implementation Feedback (`HEAD d5ec7774`, 2026-12-20)**: Scheduled into Phase 42 (`future_plan_phases37_plus.md`); `Step 42-0` (`c71b7062`) and **Stage 42A (`d5ec7774`)** are **✅ SHIPPED** (`i64` default + `--int32`, `LET RECURSIVE`, `u32` sharded traces, Tier-2 `CommunityModules`/HO-folds/tuple binders, `--lift --lib` records/tuples/tail-zeroed `Seq`, `<=63b` `--lift-gpu`, `PtrHash` frontend, split `tla_graph1`/`tla_inv1`, `tla::emit_skeleton`) — see the live reconciled TLA+ matrix in [docs/gfork_tla_adoption_guide.md §5](../gfork_tla_adoption_guide.md#5-live-tla-capability-matrix-by-tier--head-d5ec7774). **Live follow-ups folded into `42C`/`42D`** (`correction_plan.md` `CP-005..CP-007`): `tla::emit_skeleton` needs `(`-stripping before `\E` + indexed `var[idx]="P"` guard matching; `spec::wire_models()` needs 2-param `Emitter<M>` + `O(P)` param indexing; `goose tla` CLI needs `--gpu`/`--lib`/`--int32` forwarding; `#reducer` is permanently killed. Line drifts: `comptime.h` `EvaluateComptimeNotes` `:1827`, `spec.goose` `@scenario` `:1010-1212`, `checks.goose` `audit_coverage` `:1152-1186`, `gfork_decide.goose` barriers `:115-116, 431-455`.

> **Date**: 2026-12-19 *(Post-Phase-40-Core `6b60861c` · Dual 3-Agent Adversarial Synthesis + Seamless 95/5 DX Singularity Pass + Phase 41A–41D Dedup & Dependency-Cone Scrutiny)*  
> **Status**: **Design Research Report & Candidate Phase 42 Blueprint — Pending User Review** *(Not yet scheduled into `docs/design/future_plan_phases37_plus.md`)*  
> **Core Thesis**: Writing an extended `.tla` second-language compiler or a magic AOP/Naked-Objects framework is a **dead-end trap** (violates Gfork's 4-Sigil Rule, 0-new-keyword rule, Principle #9 upstream conflict firewall, and `101/110`-line `docs/agents.md` cap). Instead, **native Goose already has ~85% of the machinery** to unify **3 seamless app shapes** (`#record`/`#view`/`#query` CRUD & feeds → bare `#sm::machine` pure Deciders → Tier-1 pure `.tla` + opt-in `#` control-plane skeletons), close **all high-ROI non-Java TLA+ gaps** (0-B-overhead `i64` ints, `LET RECURSIVE`, compact `u32` sharded traces, Tier-2 `CommunityModules`/tuple-binders, `--lift` fixed records/tail-zeroed bounded `Seq`, `--lift-gpu <= 63b`), and close **all 4 live DX seams** (`web::p()` in `web_routes.goose`, zero-coupling `VerifiedViewer` `#policy`, 4-Sigil `spec::p()`, auto `<R>_TABLE_ID`) in **Phase 42** — with **0 C++ LOC, 0 new keywords, 0 new `stdlib/` files, +0 lines in `docs/agents.md`, 0.0% Dragrace regression, and 100% readable/ejectable `.goose` output**.

---

## 1. Executive Adjudication: What We KILL vs. What We SHIP

| Proposal Element | Verdict | Rationale (Grounded in Live Code & PL History) |
| :--- | :---: | :--- |
| **Extended `.tla` second-language production compiler** | ❌ **KILL** | Live `tools/tla/tla2goose.goose:4095-5395` (`--lift`) only compiles a small safety-only subset (`LV_BOOL`/`LV_INT`/`u64` bitmasks, hardcoded `spec_temp = false` + `fn main()`) and hard-fails on `PROPERTIES`, `SYMMETRY`, dynamic quantifiers, records, and sequences. A second language breaks `goose lsp`, `goose format`, `tree-sitter/mergiraf.toml`, `goose query`, `goose fix`, LLDB/GDB, Principle #9 (`src/lexer.h`/`parser.h`/`typecheck*.h`), and the `110`-line `docs/agents.md` cap (`101/110`). Keep `tla2goose --lift` strictly as an optional import ramp for legacy `.tla`/Quint specs. |
| **`@spec::*` emitting runtime endpoints / WAL / workers** | ❌ **KILL** | Directly violates Gfork's **4-Sigil Rule** (`docs/agents.md:12-13`): **`@` = formal verification, proofs & specs ONLY (zero runtime codegen side effects)**; **`#` = compile-time codegen, layout, routing, GPU**. Stage 38B explicitly renamed `@bench` → `#bench` to protect this invariant. Runtime shell codegen MUST use `#` (bare `#sm::machine`, inferring `decide`/`evolve` by signature!), while `@spec::*` and `@law::*` remain strictly verification-only (wired via explicit `#insert #run spec::wire_models()` / `spec::p()`). |
| **Opaque AOP weaving / Monolithic God-Plugin / Naked-Objects consumer UI** | ❌ **KILL** | Resurrects AspectJ invisible ordering bugs (retrying outside vs. inside idempotency, running auth before pre-parse `LoadShedder` DoS shielding, logging `#secret` before redaction), Naked-Objects consumer UI annotation rot, and 2 already-pruned traps (`#system` and the 11-cone `kitchen.goose` god-package in `docs/design/future_plan_phases37_plus.md:226-250`). |
| **Native Goose Deterministic Decider + Composable `app::wire` Futamura 2nd-Projection Shells** | ✅ **SHIP** | Pure-Goose `decide` + `evolve` + parametric `const` bounds + separated `FlowHarness` (`env_step`), compiled at Stage 1.5 (`#insert(whole_program, produce\|assemble) #run`) into **6 composable single-cone shells** with zero runtime reflection, zero spec-to-code drift, surgical per-command overrides, and clean `--eject`. |

---

## 2. 2020–2026 Frontier Synthesis: Why Existing Pioneers Still Leave a Drift Seam

| Pioneer (2020–2026) | Breakthrough Proven | Remaining Seam Closed by Gfork |
| :--- | :--- | :--- |
| **Microsoft P at AWS** (S3 `ShardStore`, DynamoDB, `PObserve`) | Communicating state machines catch deep concurrency bugs before deploy; `PObserve` validates prod logs post-hoc. | P specs and prod Rust/Java code remain separate artifacts; drift is detected *after* prod logs rather than prevented by construction. |
| **Quint + Apalache** (Informal Systems) | Strongly-typed executable TLA+ + Z3 symbolic checking + Quint Connect MBT removes untyped set-theory friction. | Still requires hand-writing the production service and maintaining manual MBT state-mapping adapters. |
| **FizzBee** | Python-dialect specs that auto-generate sequence/state diagrams and performance metrics. | Design-time only — does not compile into a crash-safe, zero-overhead production server. |
| **TigerBeetle** (RSM + VOPR) | Production code *itself* can be a physically deterministic, fixed-bound state machine fuzzed by cluster DST. | Bespoke hand-rolled Zig shell for one ledger; every new service must rebuild its own shell. |
| **Restate & DBOS** (2024–2026) | Single-writer Virtual Objects + unified WAL/DB transactional step journal eliminate heavy Temporal clusters. | Replay-based execution lacks compile-time Z3/exact-BFS checking, risks nondeterminism on upgrades, and pays runtime SDK indirection. |
| **Chassaing Decider / Functional Core, Imperative Shell** | Pure `initialState`, `decide(state, cmd) -> events[]`, `evolve(state, event) -> state'` separates business decisions from replay. | Teams still hand-wire auth, WAL/outbox, backpressure, retries, observability, HTTP/SSE, and admin UI — or bury them in reflection frameworks. |
| **IronFleet (Dafny) / Verdi (Coq) / Stateright / UC Berkeley Hydro** | Proved refinement (IronFleet/Verdi), embedded Rust BFS (Stateright), and distributed shell synthesis (Hydro). | 10–50× PhD proof tax (IronFleet/Verdi); no full production auth/storage/DR/BEDD shell synthesis (Stateright/Hydro). |
| **Futamura 2nd Projection (`cogen`), LMS (Rompf), MetaOCaml & Algebraic Effect Shells** | Explicit staging (`Static`/`Dynamic` split) compiles *shell + spec* into `-O3` specialized code (`cogen(Spec) -> ProdBinary`) with 0 interpreter/reflection overhead. | Rarely unified with an embedded Z3 + GPU BFS + IMDP + VOPR stack and zero-boundary storage/network runtime. |

---

## 3. Live Gfork Codebase Audit: What Already Works vs. Exact Friction Today

### 3.1 Live Seams Already Ready (0 C++ Compiler LOC Required)

1. **Native `@spec::model` + `gfork_prism` + `TraceMonitor` + `@scenario` + `@law` + `#doc`**:
   - `stdlib/spec.goose:13-63, 161-534, 791-971`: Typed verification notes (`@spec::model`, `@spec::action(fault, weight)`, `@spec::invariant`, `@spec::sometimes`, `@spec::temporal`, `@spec::refines`, `@spec::scenario`), 0-collision `ExactStateSet<M>`, O(V+E) CTL/LeadsTo (`EF`/`AF`/`AG EF`/`P ~> Q`), weighted `Emitter<M>` (`emit_weighted:98-105`), 0-alloc `TraceMonitor<M>` (`537-599`), Z3 contract injection (`760-768`), and F2 `SimFaultClock`-backed `ChaosDriver` + `BudgetSnapshot` + `#extract`.
   - `packages/gfork_prism/bridge.goose:19-77`: `build_mdp_from_spec` & 1-line `prism_check_spec` already ingest `@spec::model` directly into `MdpGraph` + `prism_reach`.
   - `stdlib/law.goose:25-160` + `stdlib/doc.goose:104-160`: Z3 algebraic laws + symbol-checked `#doc"""..."""` (0 bytes in `--release`).
2. **2-Phase Stage 1.5 Comptime & Reflection Pipeline**:
   - `src/comptime.h:1696-1810` & `src/main.cpp:786-840`: `EvaluateComptimeNotes` runs BEFORE `drain_whole_program()` and re-runs after every emitted splice; Phase 0 (`produce`) drains to fixpoint (depth cap 8) before Phase 1 (`assemble`).
   - `src/comptime.h:238-394` & `stdlib/comptime.goose:45-280`: Stage-1 SoA tables expose `decl_structs`, `decl_fields`, `decl_enums`, `decl_variants`, `decl_fns` (`DECL_PURE`, etc.), `decl_params`, `decl_rets`, `decl_clauses` (including `CLAUSE_INVARIANT = 2` on structs at `src/comptime.h:322-330`!), `decl_notes` / `decl_notes_by`, and evaluated typed `notes<T>(pool)`.
   - `src/comptime.h:394-609` & `stdlib/comptime.goose:121-174`: Stage-2 `#check #run` exposes `decl_call_edges`, transitive Axiom-A3 `decl_effects` (`EF_*`), `decl_fn_locs`, `decl_body_nodes`, `decl_layouts`/`decl_field_layouts`, `emit_line_dir` (`//#line`), `ct_badge_sym`, `ct_add_requires`/`ct_add_ensures`, and `comptime-generated/` / `--dump-comptime` (`src/comptime.h:1274, 1402`).
   - Typecheck-time compile gates: `effects<F>().has(...)` (`src/purity.h:643-736`), transitive `holds_note<T, "secret">` (`src/typecheck_expansion.h:470-511`), `const for` over `fields<T>`, `has_note<T, ...>`, `is_struct<T>`, `is_enum<T>`.
3. **Composable Production Engine Room**:
   - `stdlib/app.goose:11-80` (`app::wire` 2-phase plugin ladder + `BUILD_MODE` `run|test|sim`), `stdlib/gfork_records.goose:776-1625` (`gfork_records::p()` + `#policy` + `#migrate` + `wal_put_record`), `stdlib/gfork_views.goose:186-467` (Z3-proved Abelian DBSP `#view`), `stdlib/gfork_query.goose:188-584` (loop-free `#query` + `egraph` planner), `stdlib/oidc.goose:272-377, 1880-1907` (`VerifiedViewer` + `oidc::p()`), `stdlib/sse.goose:89-99, 414-692` (`#secret`-gated signals + `SharedViewProof` `SharedStream`), `stdlib/html.goose`, `stdlib/web_routes.goose`, `stdlib/web_rt.goose` (`DbrRope` + `LoadShedder`), `packages/gfork_cluster/{flow,gfork_stream,learner,s3_dr,merkle_log,gfork_wire}.goose`.

### 3.2 Exact Live Friction & Splits Found in Current Code (All Fixable in Pure Goose)

1. **Manual `@spec::model` dispatch boilerplate**: Every live spec (`stdlib/specs/{gfork_core,gfork_vsr,merkle_log,linear_flow}_spec.goose`, `packages/gfork_cluster/gfork_stream.goose:592-707`) hand-duplicates `::spec_step`, `::spec_inv`, `::spec_wit`, `::spec_temp`, and string tables even when `@spec::action`/`@spec::invariant`/`@spec::sometimes` notes are already present (`linear_flow_spec.goose:30-264`).
2. **5-layer manual duplication in `examples/live_auction.goose`**: One domain entity is hand-synced across (i) Z3 `sealed struct AuctionLot` (`:58-63`), (ii) `#record LotBoard`/`ProxyBid` (`:65-82, 217-223`), (iii) raw `GforkKV` string keys + manual `#view` calls + manual `kv_idem_claim`/`kv_dlq_push` (`:206-255`), (iv) hand-duplicated DTOs + raw `format()` HTML (`:13-24, 118-135`), and (v) fake `@route` fns (`:38-56`) never wired to `web_rt` — and still has **no `@spec::model`**.
3. **Disconnected storage/view/flow layers**: `gfork_records::emit_records()` (`stdlib/gfork_records.goose:1098-1313`) emits only `_insert`/`_put` (no `_update`/`_delete`, no auto-WAL, no auto-`#view` delta hook); `flow::commit_step` (`packages/gfork_cluster/flow.goose:32-60`) accepts untyped `u8[:]` blobs; `#query` (`stdlib/gfork_query.goose:276-319`) takes manual string `table_ids` (already mismatched in `live_auction.goose:87`: `tables = "LotBoard"`, `table_ids = "1,2"`).
4. **Live Auth ↔ Route ↔ `#policy` signature incompatibility**:
   - `stdlib/platform/web.goose:146-158, 263-327` hardcodes `fn main()` + SQLite `p.db` (no `app::Plugin`!) and requires route handlers to take **1** (`WebRes`) or **3** (`ctx, port, w`) params — **incompatible** with `checks::audit_coverage()` (`stdlib/checks.goose:1135-1149`), which requires every non-`@public` route to accept `oidc::VerifiedViewer`!
   - `web::Route.shared_view` (`stdlib/web_routes.goose:10`) checks only `method == "GET"` (`platform/web.goose:117`), not `<Record>_SHARED_VIEW_SAFE`.
   - `#policy` (`stdlib/gfork_records.goose:888-895, 1360-1376`) hardcodes `(row_owner: i64, viewer_uid: i64, is_admin: bool)` instead of `oidc::VerifiedViewer` (`sub`, `tenant_id: u64`, `roles_mask: u64`, `acr_level: u8` at `stdlib/oidc.goose:272-283`).
5. **Known Stage-1 reflection constraints & 0-C++ workarounds**:
   - `DT_STRUCT` omits `sealed`/`root`/`soa` modifiers (`src/comptime.h:318-321`) and `DeclField`/`DeclParam` omit default expressions (`:266-291`) → *workaround*: infer from notes + instantiate `Model {}` directly for defaults.
   - Stage-2 tables (`DT_EFFECT`, `DT_LAYOUT`, `DT_CALL_EDGE`, `DT_BODY_NODE`) are empty during Stage 1.5 (`src/comptime.h:394`) → *workaround*: emit Stage-2 `#assert effects<F>()...` / `#assert sizeof<T>...` and run checks in `#check #run`.
   - Typed `notes<T>()` accepts flat scalar/string fields (`stdlib/comptime.goose:252-264`) and there is no function-body AST rewriting → *workaround*: Stage-1.5 codegen calls the user's pure `decide`/`evolve` functions directly (zero AST rewriting needed!).

---

## 4. Target Architecture: The 3-Way Split Inside ONE Pure-Goose File

To eliminate **both** spec-to-code drift **and** the finite-BFS vs. production-scale impedance trap, one `.goose` file separates 3 clean layers:

### 4.1 Parametric `const` Domain Bounds
```goose
const IS_TINY_MODEL: bool = BUILD_MODE == "check" || BUILD_MODE == "tla";
const MAX_SLOTS:     i64  = #if IS_TINY_MODEL { 3 } else { 65536 };
const MAX_EV:        i64  = 4;
const MAX_FX:        i64  = 4;
```
Fixed-size value `struct`s (zero nested `root struct`s) pack into 64-bit `gpu_bfs` slots (`94.9M states/s`) at `N = 3`, lower directly to Z3 `QF_BV`/Record theories, and serialize zero-alloc into `GforkKV`/`GforkRecords` at production bounds.

### 4.2 Pure Deterministic Decider (`decide` + `evolve`, Chassaing Pattern — Ships in `--release`)
```goose
// 95/5 DX Singularity: bare `#sm::machine` (0 required args; `#pk` = partition key, durable = "QuorumSync");
// `#record` stacked ONLY if a queryable SoA Table/#view/#query projection is wanted;
// `decide` and `evolve` are inferred by Stage-1 signature — NO `#sm::decide`/`#sm::evolve` ceremony!
#sm::machine
#record
#policy(read = "owner", write = "owner")
sealed struct OrderState
    invariant self.reserved_cents >= 0
           && self.reserved_cents <= self.total_cents
           && (self.phase != .Captured || self.reserved_cents == self.total_cents)
{
    #pk order_id:      i64 = 0,
    owner_tenant:      u64 = 0,
    phase:             OrderPhase = .Open,  // Open | Held | Captured | Refunded | Expired
    total_cents:       i64 = 0,
    reserved_cents:    i64 = 0,
    hold_deadline_ns:  i64 = 0,
    #pii buyer_email:  u8[64] = [0; 64],    // Blocked from .Forever MMR & logs; crypto-shreddable
    #secret pay_token: u8[32] = [0; 32],    // Blocked transitively from JSON/SSE/log/trace_ir
}

enum OrderCmd {
    Hold    { amount_cents: i64, ttl_ms: i64 },
    Capture { payment_ref: i64 },
    Cancel  { reason: u8 },
    OnHoldTimeout,
    CompensateHold,
}

enum OrderEvent {
    Held     { amount_cents: i64, deadline_ns: i64 },
    Captured { payment_ref: i64 },
    Released,
}

// Algebraic effects = pure data interpreted by the Futamura Shell!
enum OrderEffect {
    ScheduleTimer  { after_ms: i64, callback: OrderCmd },
    LedgerTransfer { from_acct: i64, to_acct: i64, cents: i64, pending: bool },
    EmitStream     { topic: const u8[:], event_tag: u8 },
    AuditRecord    { actor_id: i64, action_code: u8 },
    PushView       { public_summary: bool },
}

checkfree pure fn decide(st: const OrderState&, cmd: OrderCmd,
                         viewer: oidc::VerifiedViewer, now: time::MonoNs) -> StepOut
    requires st.total_cents > 0 && now.ns >= 0
    ensures  result.n_ev >= 0 && result.n_ev <= MAX_EV
          && result.n_fx >= 0 && result.n_fx <= MAX_FX
{ /* pure business rules + viewer auth -> Events[] + Effects[] */ }

// Pure replay fold used identically by WAL recovery, WalLearner CQRS, s3_dr PITR, AND BFS!
checkfree pure fn evolve(st: OrderState, ev: OrderEvent) -> OrderState
    ensures result.order_id == st.order_id
{ /* pure deterministic fold — NEVER re-validates clocks or re-fires effects! */ }
```
- **Static Determinism Gate (Axiom A3)**: The generated Stage-2 `#check #run` enforces `#assert effects<decide>().is_pure() && !effects<decide>().has(Abort)` (and same for `evolve`) — proving zero OS clock, RNG, alloc, I/O, or trap leakage.
- **Why splitting `decide` and `evolve` is mandatory**: `evolve` replays persisted events identically across crash recovery, `WalLearner` replicas, `s3_dr` PITR, and BFS without ever re-running expired deadline checks or re-firing external webhooks/transfers.

### 4.3 Separated Nondeterministic Environment (`FlowHarness<S, Cmd, Out>` — Stripped to 0 Bytes in `--release`)
TLA+ mixes system transitions and environment faults inside `Next == ... \/ ...` and `\E`. Compiling that directly into production is unsound (silent determinization hides bugs; mis-tagged fault actions leak into prod binaries). Instead:
- A reusable `@spec::model` harness (`FlowHarness<S, Cmd, Out>`) drives the **exact same `decide` + `evolve`** under nondeterministic client arrival order, duplicate `idem_id` retries, crash-before/after-commit (`SimS3` `AmbiguousPut`), outbox drain crashes, delayed timer races, `WallSec` skew, and stale fence tokens — shared across `spec::verify_exact`, `gpu_bfs`, `gfork_prism` IMDP, and `goose sim` VOPR (`ChaosDriver`).

---

## 5. Futamura 2nd Projection (`sm::cogen`): 6 Composable Shells & Anti-Golden-Cage Rules

Classic enterprise frameworks run a 1st-order interpreter at runtime (`ShellInterpreter(ReflectionMetadata, Req)`). Gfork's `app::wire([...], BUILD_MODE)` runs a **generating extension (`cogen` — Futamura 2nd Projection)** at Stage 1.5:

$$\text{ProdBinary} = \text{Clang}_{-O3}\big(\;\text{sm::cogen}(\text{SoA Reflection Tables of } M)\;\big)$$

### 5.1 Fixed, Explicit, Statically Audited Pipeline Order (Zero AspectJ Ordering Ambiguity)
Every incoming command executes in one explicit, inspectable, `-O3`-inlined pipeline:
1. Pre-parse DoS shield (`ilp::DbrRope` + `ilp::LoadShedder`, `/healthz` & `/readyz` exempt)
2. AuthN (`oidc::VerifiedViewer` from `__Host-sid` BFF `10–30 ns` lookup / JWT)
3. Strict typed decode (`json::decode<Cmd>(strict = true)` or `gfork_wire` frame)
4. Z3-proved `#policy` residual authorization (`<=3` classes)
5. Pure `decide(st, cmd, viewer, now)` → `(Events[], Effects[])`
6. Atomic 1-LSN `flow::commit_step` (`new_state`, `events`, `outbox`, `timers`, `_idem`) + `evolve`
7. Async downstream fan-out (`gfork_stream` effect workers, `WalLearner` CQRS, `sse::SharedStream`, `merkle_log`, `trace_ir`/`metrics`/`log::*_fmt`)

### 5.2 The 6 Composable Single-Cone Shells (1 Dependency Cone per `app::Plugin`!)

| # | Shell (`app::Plugin` Cone) | Generated Specialization (`0` Reflection, `-O3` Inlined) | Compile-Time Guarantee & Hot-Path Physics |
| :-: | :--- | :--- | :--- |
| **1** | **Storage & Durability** (`flow::p()` / `gfork_records::p()`) | `<M>_Store` over `GforkCore` + `GforkKV` (`kv_batch_commit`, per-entity `kv_idem_claim`) + `GforkRecords` (`#record`/`#pk`/`#cold` + Z3 `#migrate`) + `flow::commit_step` committing `(state, events, outbox, timers, _idem)` in **1 LSN**, plus `s3_dr` PITR & `WalLearner` RYW (`X-Gfork-LSN`). | **0 dual-write races**; **0 stale reads** (`min_lsn` RYW); bit-exact `evolve` replay across WAL, Learner, and S3 PITR. |
| **2** | **Auth, Policy & Audit** (`oidc::p()`) | Injects unforgeable 0-B `sealed struct VerifiedViewer`; compiles `#policy` against `VerifiedViewer` (`sub`, `tenant_id`, `roles_mask`, `acr_level`) + Z3 non-interference + `sse::SharedViewProof`; emits `merkle_log` audit entries; enforces `checks::audit_coverage()`; transitively blocks `#secret` (`!holds_note<T, "secret">`) and separates `#pii` (`.Compactable` DEK) from `.Forever` MMR. | **0 B** viewer token; compile-time refutation of cross-tenant SSE/DB leaks; **0 un-audited writes**; **0 secret/PII leaks**. |
| **3** | **Backpressure, Retry & Effects** (`flow::p()`) | Strict **acyclic push DAG** (`Ingress → WAL → Outbox/Stream → Worker/SSE`; feedback re-enters via `_idem`). Guards ingress with `DbrRope` (`~1 ns` `#align(128)`) + `LoadShedder` (`503 + Retry-After`), bounds consumers via `CreditWindow` + `OverflowPolicy` (`SpillToWal`/`CoalesceConflate`/`ShedLoad`), drains effects via `gfork_stream` (`producer_seq`, `MonoNs` leases, monotonic `fence_token`, backoff → DLQ, Saga compensation). | **0 unbounded queues / OOM cliffs**; **0 slow-consumer HoL stalls**; **0 zombie-worker split-brain**; **0 cyclic deadlocks**. |
| **4** | **Observability & Living Docs** (`trace_ir` + auto `doc::verify()`) | Emits `trace_ir` spans (`parent_span_id` + `cause_lsn`), `#align(128)` lock-free `metrics` per `Cmd` variant (`~1 ns/op`), `#cold` lazy `log::*_fmt` (**0 ns when disabled**, `!holds_note<T, "secret">`), and symbol-checked `#doc` Mermaid `stateDiagram-v2` + `@spec::scenario` `sequenceDiagram` (0 B in `--release`; auto-verified inside `spec::p()`/`sm::p()` — no separate `doc::p()` needed!). | **0 ns** disabled-log tax; **0 stale docs/diagrams** (`doc::verify()` fails build on dead symbols). |
| **5** | **Typed Transport** (`web::p()` in `stdlib/web_routes.goose`) | Emits typed `web::Route` constants + O(1) `StrPat` prefix-trie HTTP/1.1+H2 router (`web_rt` over `io_ring` + `tls_crypto`), strict `json::decode<Cmd>`, `Last-Event-ID` `sse::SharedStream` catch-up (`flow::sse_catchup_and_subscribe`), SWAR `ws`, and `gfork_wire` pipelined RPC — with **0 `web -> oidc` import coupling** and **0.0% Dragrace delta** on 1/3-param routes! | **0 OpenAPI/client/server drift**; **0 reflection**; single compiled dispatcher across HTTP/SSE/WS/RPC. |
| **6** | **95/5 UI / BEDD Split** (`web::p()` + plain `#html`) | **Tier A (Opt-Out `/_ops/<m>` Admin/Debug/POC Console)**: `#for` over `fields<S>` & `variants<Cmd>` renders `#html` state inspector (auto-redacting `#secret`), legal next commands (`can_apply`), outbox/DLQ redrive, and `trace_ir` timeline (`0 B` when `ops = false`).<br>**Tier B (Plain Freehand Consumer UX)**: Consumer product pages stay 100% freehand `#web::get(...)` + `#html"""..."""` calling `<M>_exec_<cmd>` / `<R>_by_pk` directly (no `#ui::slot` / `#ui::override` cage, **zero UI widget annotations polluting domain structs!**). | Instant Day-1 ops console; **zero Naked-Objects lock-in**; **0 XSS**, **0 broken route links**, **0 secret leaks to browser**. |

### 5.3 Anti-Golden-Cage Guarantees (How We Kill MDD / 4GL Failure Modes)
1. **Readable, Steppable Generated Goose**: Every `#insert #run` expansion writes plain `.goose` into `comptime-generated/` (`--dump-comptime` + `//#line` via `emit_line_dir`). Debuggers step directly into generated code; `goose query effects` and `--verdict=audit` inspect the expanded code with zero black boxes.
2. **Surgical Per-Command Escape Hatches**: Codegen emits composable helpers (`<M>_exec_<cmd>`, `<M>_route_<cmd>`, `<M>_ops_<cmd>`). Writing a custom `#web::post(...)` handler overrides just that one endpoint (e.g., streaming multipart upload or custom `207 Multi-Status` batch) while reusing `<M>_exec_<cmd>` directly.
3. **100% Clean `--eject`**: Removing a plugin from `app::wire([...])` and copying its `comptime-generated/` file into user source compiles identically with zero hidden runtime magic — strictly honoring `stdlib/app.goose:2-6`'s 3-level progressive ladder.
4. **Fused Monolith ↔ Separated Cluster Without Editing Domain Code**: Changing a single compile-time topology config switches from `--topology=fused` (HTTP + Writer + `#view` + Workers + SSE in 1 static binary over `10–50 ns` `SharedPage`) to `--topology=service|worker|learner` (VSR shards + `gfork_stream` workers + `WalLearner` SSE replicas over `gfork_wire`) with **0 domain-code edits**.

---

## 6. One Source → Five Verified Executables (Zero Spec-to-Code Drift)

```mermaid
flowchart TB
    SRC["ONE Typed Goose Spec (order_escrow.goose) - const Bounds, sealed State, pure decide/evolve, FlowHarness, #policy, #view, @spec"]
    SRC -->|"1. BUILD_MODE=tla / gpu_bfs (tiny const bounds)"| E1["1. Exact BFS Verifier - goose tla / spec::verify_exact / gpu_bfs (94.9M states/s, 0-collision, CTL + LeadsTo + @sometimes)"]
    SRC -->|"2. gfork_prism::prism_check_spec (weighted Emitter)"| E2["2. Quantitative IMDP Reliability - packages/gfork_prism MEC+OVI + Outward Conformal IMDP (RTO, DLQ, SLA bounds)"]
    SRC -->|"3. BUILD_MODE=sim + ChaosDriver"| E3["3. VOPR + CVT-MAP-Elites + DR GameDay - goose sim / gpu_vopr (39.5M seeds/s), elle Strict-1SR, crash-at-every-write"]
    SRC -->|"4. goose check --verdict=full --contracts=prove --spec-lock"| E4["4. Unbounded Z3 Proof Certificate - decide/evolve contracts, #policy non-interference, #migrate, DBSP Abelian, @law, BLAKE3 spec-lock"]
    SRC -->|"5. --release --cpu=native --lto=thin (prod bounds + sm::cogen)"| E5["5. Production Binary (+ Optional WASM Twin) - 6 Fused Shells: GforkKV/S3-DR, OIDC/MMR, DbrRope/Stream, trace_ir/#doc, HTTP/SSE/RPC, BEDD UI"]
```

| Executable | What It Proves / Catches |
| :--- | :--- |
| **1. Exact BFS (`gpu_bfs` / `spec::verify_exact`)** | Exhaustively checks all reachable interleavings (`16.78M` states in `176.8 ms` = `94.9M states/s`), deadlock freedom, `@sometimes` vacuity, and CTL/LeadsTo liveness at tiny `const` bounds. |
| **2. Quantitative IMDP (`gfork_prism`)** | Uses the *exact same* weighted `Emitter<World>` transitions (`packages/gfork_prism/bridge.goose`) to prove outward-rounded tail-RTO, retry-storm, and DLQ-overflow probability bounds. |
| **3. VOPR + `CVT-MAP-Elites` + DR GameDay** | Runs the **full generated 6-shell binary** against `SimBlockDev`, `SimS3` (`AmbiguousPut` / `503 SlowDown`), `SimNet`, `elle` Strict-1SR, `linearize`, and `TraceMonitor<M>` (`39.5M seeds/s` on GPU; `CVT-MAP-Elites` `5×` vs random). |
| **4. Unbounded Z3 (`--verdict=full --spec-lock`)** | Eliminates bounded-model blind spots by proving `sealed` invariants, `decide`/`evolve` contracts, `#policy` non-interference, `#migrate` preservation, DBSP Abelian laws, `@law` properties, and `surviving_traps == 0` over unbounded `i64`/`U128` domains with anti-cheating `hardened_spec_lock_blake3`. |
| **5. Production Binary (+ `<100 KiB` WASM Twin)** | Compiles the exact same `decide`/`evolve` machine code into a single static `-O3` binary (`160k–314k req/s`, `10–30 ns` BFF auth, `~1 ns` `DbrRope`/metrics, single-digit MiB RSS) with `#doc`, `env_step`, and `sim::fault` stripped to `0 B`. |

---

## 7. Hard 80/20 Scope Boundary (Where It Wins 10× vs. Where It MUST Stop)

| Domain / Workload | Use `#sm::machine` + Futamura Shell? | Why |
| :--- | :---: | :--- |
| **Per-aggregate business services / Virtual Objects** (orders, billing, escrow, auctions, bookings, approvals, subscriptions) | ✅ **YES (10× Win)** | Small/bounded aggregate state, rich invariants, idempotency/outbox/timers map 1:1 to `flow::commit_step` + `GforkRecords` + `#policy`. |
| **Durable workers, sagas, event pipelines, delayed jobs & webhooks** | ✅ **YES (10× Win)** | Crash/retry/lease/fence/DLQ/compensation bugs are precisely what `FlowHarness` BFS + VOPR kill before deploy. |
| **Control-plane FSMs** (OIDC BFF, circuit breakers, DR failover, lease managers) & **BEDD app cores + `/_ops/` consoles** | ✅ **YES (10× Win)** | High security/concurrency stakes, low state cardinality, huge Z3 + exact-BFS leverage; eliminates ~80% of boilerplate while keeping consumer `#html` freehand. |
| **10M-row multi-entity tables, pagination, vector/lexical Top-K, streaming uploads, cross-shard atomicity** | ⚠️ **Algebraic Refinement Only** | Never run BFS over a 4 GB `SwissTable` or treat cross-shard ops as magic 2PC (pruned Service Weaver trap). Use `#record` + `#policy` + DBSP `#view` + loop-free `#query` + `GforkSearch` verified via `@spec::refines` / `TraceMonitor`. |
| **Bare-metal engines** (`io_ring`, `web_rt` H1/H2, `GforkCore` WAL, `GforkKV`, `GforkRecords`/`GforkColumns` internals, `GforkVSR`, `GforkLedger` 128 B ABI, `GforkSearch` AVX2, `GforkOpt` Cholesky, `vsimd`, `ct_sort`, `tls_crypto`, `blake3`, codecs) | ❌ **NO — Keep Hand-Tuned** | Depends on `#align(64)`/`#align(128)` cache lines, 8-ahead prefetch, `O_DIRECT` batching, AVX2/YMM, constant-time asm barriers, and `SingleReadCursor`. High-level shell codegen craters performance 5×–50×. Verify with Z3 + `@spec::refines` + `TraceMonitor` + `@verify::shadow` + `@law`. |

---

## 8. Superseded by §14 (DX Singularity + Non-Java TLA+ Closure + Candidate Phase 42 Blueprint)

> *Note*: Initial §§8–9 were refined and tightened after a full 3-agent codebase audit & DX Singularity pass against post-Phase-40 Core (`6b60861c`) and Phase 41A–41D dedup (`docs/design/future_plan_phases37_plus.md:475-515`). See **§14** below for the authoritative, zero-duplication, zero-coupling **Phase 42 (`42A–42D`)** architecture and open review decisions.

---

## 10. Exact TLA+ Support vs. Missing vs. On-Top Matrix (Live Repo Ground Truth)

> **Grounded in**: `docs/gfork_tla_adoption_guide.md`, `tools/tla/{front,interp,engine,live,pcal,tla2goose,tlc,vals,auto,audit_ops}.goose`, `packages/gfork_tla/{core,cli}.goose`, `packages/gfork_prism/{imdp,bridge}.goose`, `stdlib/{spec,tla}.goose`.

### 10.1 What ALREADY Works in Both Tier-1 `tlc` & Tier-2 `tla2goose`
`SPECIFICATION`, `INIT`/`NEXT`, `INVARIANT`, `PROPERTY`, `CONSTANT` (`=`, `<-`, model values), non-CONSTANT `.cfg` operator overrides (`Op <- Target` and `Op <- [Mod] Target` at `tools/tla/front.goose:2609-2647`), `CONSTRAINT`, `ACTION_CONSTRAINT` (`tlc.goose:324-327`, `tla2goose.goose:5640-5653`), `POSTCONDITION` (`tlc.goose:329-332`, `tla2goose.goose:5654-5665`), `VIEW` (`tlc.goose:357-369`, `tla2goose.goose:5576-5589`), `ALIAS` (`tlc.goose:373-386`, `tla2goose.goose:5590-5603`), `CHECK_DEADLOCK` (`front.goose:2743`), disjoint `SYMMETRY` (`|S| <= 8`, `interp.goose:432`), `INSTANCE ... WITH` & parameterized `INSTANCE` (`front.goose:1443-1457,2015-2040`), `LOCAL` scoping (`front.goose:1533-1554`), `TLA_LIBRARY` (`front.goose:2555-2562`), top-level `RECURSIVE` operators (`front.goose:1519-1531`, `tla2goose.goose:470-523`), `ENABLED` (`tlc.goose:33-61`, `tla2goose.goose:2430-2483`), PlusCal P- & C-syntax (`pcal.goose:1-1563`), `Naturals`/`Integers`/`FiniteSets`/`Sequences`/`TLC`/`Bags`, and 16 core `CommunityModules` builtins (`front.goose:2091-2110`).

### 10.2 Standard TLA+ / PlusCal / TLC Features NOT YET Supported (By Tier)

| Feature / Limit | Tier-1 `tlc` (Interpreter) | Tier-2 `tla2goose` (Compiled BFS) | `tla2goose --lift` (Native `@spec`) | `tla2goose --prove` / `--chc` (Z3) | Exact `file:line` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **BigInt / 64-bit TLA+ integers** | ❌ 32-bit signed only (`[-2^31, 2^31-1]`, throws overflow) | ❌ 32-bit signed only | ⚠️ Native `i64` (no BigInt) | ✅ Unbounded SMT `Int` | `interp.goose:885,896`; `gfork_tla_adoption_guide.md:405,433` |
| **`Reals` / `Real` / `Infinity` / `/`** | ❌ `"Reals"` ignored on `EXTENDS`; no `V_REAL` type, no `/` op | ❌ Same | ❌ Same | ❌ No SMT `Real` sort | `front.goose:2542,1395-1406`; `vals.goose:36-41` |
| **`LET RECURSIVE`** | ❌ Top-level `RECURSIVE` only (`LET` rejects `RECURSIVE`) | ❌ Same | ❌ Same | ❌ Same | `front.goose:1139-1170,1519-1531` |
| **Java Module Overrides & full `CommunityModules`** | ❌ Zero JVM (no `@TLAPlusOperator` `.class`); 16 hardcoded ops only | ❌ Exit 4 fallback on all 16 ops + `IsFiniteSet`/`Permutations`/`RandomElement` | ❌ Fail-closed | ❌ Fail-closed | `front.goose:2091-2110`; `tla2goose.goose:1655-1662,1767` |
| **Tuple / unbounded binders, multi-key `EXCEPT`, dynamic quantifiers** | ✅ Works (`CHOOSE x : x \notin S` sentinel up to 1024 tries) | ❌ Exit 4 fallback to Tier-1 on tuple/unbounded binders, multi-binder funcs, state-dependent `[S -> T]`, `\subset`/`\supset`/`\supseteq` | ❌ Hard `fail()` on tuple binders, dynamic quantifier domains, multi-key `EXCEPT`, complex `UNCHANGED` | ❌ Hard `fail()` on tuple binders, multi-binder funcs, multi-key `EXCEPT`, dynamic record `EXCEPT`, non-const `div`/`mod`, unconstrained primed vars | `interp.goose:742-754`; `tla2goose.goose:155,1165,3485-3917,4486-5088` |
| **Data types in `--lift` / `--prove`** | ✅ Full TLA+ value domain | ✅ Full (auto Tier-1 fallback on exit-4 `shape_escape`) | ❌ **5 shapes only** (`LV_BOOL`/`LV_INT`/`LV_ARR_BOOL`/`LV_ARR_INT`/`LV_MASK` `u64` `<=64`); **NO records, sequences, nested funcs, sets > 64** | ⚠️ Flat records/arrays/sets (`Int`/`Bool`); no dynamic funcs/recursion | `tla2goose.goose:4096-4100,4223,4884` |
| **`.cfg` directives (`PROPERTIES`, `SYMMETRY`, `VIEW`, `CONSTRAINTS`, `ACTION_CONSTRAINTS`, `POSTCONDITION`)** | ✅ *(disjoint `SYMMETRY` `\|S\| <= 8` only; unsound w/ temporal, disables `--exact`)* | ✅ *(same caveats)* | ❌ Hard `fail()` if `.cfg` uses ANY of these | ❌ Checks `INVARIANTS` only (hands rest to BFS) | `tla2goose.goose:5201-5204,3933-3935`; `engine.goose:349,1825-1828` |
| **Fairness, Liveness & Proofs** | ❌ `WF`/`SF`/`<>[][~A]_v` only (max 64); no `\EE`/`\AA`/`\cdot`; **single-threaded liveness**; `THEOREM`/`PROOF` skipped | ❌ Same (`workers = 0` when `live_need_graph()`) | ❌ Stubbed `spec_temp = false` + standalone `fn main()` | ❌ Safety invariants only | `live.goose:18,1198`; `engine.goose:1842`; `tla2goose.goose:5357-5394` |
| **Hard engine caps, multi-worker traces & packaging** | ❌ Max 256 vars, `SUBSET <= 20`, `[S->T] <= 1M`, max 64 `@sometimes`; single-threaded for liveness/`--por`/`--coverage`/`wasi`; **sharded multi-worker drops full shortest counterexample** (rerun `--workers 1`); no disk spill; no prebuilt release tarballs | ❌ Same + Tier-2 `--workers auto` still hardcodes `4` (`tla2goose.goose:5904`) | ❌ No `tla2goose --lift-gpu` auto-wiring to `gpu_bfs` yet | — | `vals.goose:588`; `engine.goose:1735-1842`; `gfork_tla_adoption_guide.md:21,28,145,405,431-433` |

> **Doc & Inline-TLA Hygiene Catches**:
> 1. Two completely different "inline TLA" features exist in `stdlib/tla.goose`: `#check #tla"""..."""` (`stdlib/tla.goose:1-346`) is a tiny 5,000-state custom integer DSL (NOT real TLA+!), while real inline TLA+ is `tla::check_inline("Mod", tla_src, cfg_src, ...)` (`stdlib/tla.goose:409-449`, spawning `tlc` via subprocess).
> 2. `docs/gfork_tla_adoption_guide.md` has stale Makefile comments (`:203, 210, 228, 282` still say `cd "$(GFORK_DIR)"` contradicting `:112`, and `:145` contradicts `:428` on `--workers auto`).

### 10.3 What Gfork ALREADY Supports ON TOP of Java TLC / Standard TLA+
1. **Zero-Collision Exact BFS (`--exact`)**: Full structural state equality on hash match (eliminating TLC's 64-bit fingerprint collision risk).
2. **116–814× Compiled Tier-2 `tla2goose` + BLAKE3 CAS `tla-auto`**: Flat-slot owner-sharded BFS (`SH_ATOM`/`SH_MASK`/`SH_ARR`) with `$GOOSE_HOME/cas` caching and automatic exit-4 Tier-1 fallback.
3. **Unbounded Symbolic Z3 Proving (`--prove` / `--chc` + `goose --tla-prove`)**: 4-stage prover (1-inductive + variable-diff CTI, bounded mutual k-induction, Z3 Spacer CHC, BMC).
4. **TLC-Safe `\* @...` Spec Extensions (100% ignored by Java TLC)**: `\* @sometimes` vacuity + `--check-coverage` dead-action gate, `\* @deadline`, `\* @history`, O(V+E) branching-time `\* @ctl`, general GPVW Büchi `\* @ltl`, `\* @weight` / `\* @prob`.
5. **Sound Quantitative Verification**: Two-sided DTMC Interval Iteration (`tools/tla/live.goose:1053-1194`, fail-closed `INCONCLUSIVE` exit `2`) + outward-rounded Conformal IMDPs (`packages/gfork_prism/imdp.goose`, `bridge.goose:8-77`).
6. **Production Trace Validation & History Oracles**: `tlc --trace prod.jsonl`, `goose tla trace --check-history elle|linearize` (all 11 Adya anomalies + Porcupine Wing-Gong), and zero-JSON in-memory `spec::TraceMonitor<M>`.
7. **Zero-Ceremony PR Audit & Shrink Suite**: 14 `goose tla` verbs (`audit`, `shrink`, `check`, `prove`, `mutate`, `eval`, `step`, `blame`, `reach`, `sweep`, `trace`, `diff-tlc`, `graph`, `lift`), `<1 s` Fast Tier + parallel AST mutation (50–300× vs JVM TLC), SARIF 2.1.0, and `3.0 MiB` `tlc.wasm`.
8. **Native Goose `@spec::model` + GPU BFS / GPU VOPR**: `sealed invariant`, `@spec::refines` Z3 hooks, `@law`, 3-tier `@spec::scenario`, `<1 ms` LSP semantic badges, `94.9M states/s` GPU exact BFS (`stdlib/gpu_bfs.goose`), and `39.5M seeds/s` GPU VOPR (`stdlib/gpu_vopr.goose`).

---

## 11. Keeping `@spec::scenario` Separate (E2E, BDD, Use-Cases & Design Cases)

**Verdict: Keep `@spec::scenario` strictly separate from `#sm` / `@spec::model`.** They have orthogonal semantics, scopes, purity rules, and living-doc outputs:

| Artifact | Logical Modality & Scope | Execution Engine & Doc Output | Write It When... | NEVER Write It For... |
| :--- | :--- | :--- | :--- | :--- |
| **`@spec::model` / `#sm`** | **Universal ($\forall$)** over all reachable interleavings of **one** bounded protocol or aggregate; strictly pure (Axiom A3) | Exhaustive BFS / `gpu_bfs` / Z3 / `gfork_prism` IMDP → `stateDiagram-v2` + LSP badges | Concurrency, replication, fencing, locking, auth revocation, aggregate invariants/liveness | Multi-service HTTP journeys, latency/IO SLA budgets, payload formatting |
| **`@spec::scenario`** (`stdlib/spec.goose:786-971`) | **Existential / Choreographed** (`Given → When/Fault → Then`), **cross-aggregate** (HTTP + OIDC + `#record` + `#sm` + WAL + S3-DR) | 3-tier (`Model` / `Sim` w/ `ChaosDriver` / `Live`) via parametric port `fn scen<P>(p: P&, ...)` + `BudgetLimits` (`s3_gets`, `fsyncs`, `alloc_bytes`, `elapsed_ms`) + `#extract` → living Mermaid `sequenceDiagram` & `@scenario_table` (`stdlib/doc.goose:349-419`) | High-value cross-component journeys needing **>= 2** of: (1) multi-tier replay, (2) `ChaosDriver` fault injection, (3) `BudgetLimits` gates, or (4) living Mermaid sequence diagrams | Pure helpers, parser edge cases, single-struct CRUD validation, exhaustive concurrency proofs |
| **Plain `test` / `@expect` / `@law`** | **Fast deterministic unit & algebraic checks** | `goose test` (ms) / Z3 `@law` | 90% of everyday code: parsers, codecs, error codes, boundary inputs, algebraic laws | Multi-actor DR/chaos choreography or living architecture sequence diagrams |

- **Why merging `@scenario` into `#sm` fails**: Fusing cross-aggregate journeys (`Users × Articles × Auth × Notify × S3`) into one `#sm` explodes BFS state space combinatorially and destroys Axiom A3 purity (injecting sockets, `fsync`, and `BudgetSnapshot` into pure transitions).
- **Zero-Overhead 3-Tier Port Pattern**: Because Goose has no storable function-pointer fields (`docs/agents.md:43`), one generic `@spec::scenario` `fn scen<P>(p: P&, ctx: spec::ScenarioCtx&, log: trace_ir::TraceLog&)` dispatches via ADL over `ModelPort` (in-memory pure `#sm` + `#record`, `<1 ms`), `SimPort` (full 6-shell app over `SimBlockDev`/`SimS3`/`SimNet` + `ChaosDriver` + `TraceMonitor`), and `LivePort` (real `web_rt` HTTP + disk `GforkCore`).

---

## 12. `#sm` in Principle & Live Conduit (`bench/fourneau/`) 80/20 DX Walkthrough

### 12.1 What `#sm` IS and IS NOT (First Principles)
- **`#sm::machine` IS**: A **typed, bounded, single-writer Deterministic Decider (Mealy Automaton)** `(State, Cmd, Event, Effect, decide, evolve)` compiled into verified BFS/Z3/IMDP/VOPR models + atomic 1-LSN `flow::commit_step` + `gfork_stream` effect workers + optional HTTP/SSE/`/_ops/` shell.
- **`#sm::machine` IS NOT**: A CRUD framework, ORM, relational query/join/pagination engine, or Naked-Objects UI generator.

### 12.2 Honest Conduit Breakdown (Grounded in Live `bench/fourneau/conduit{,_gfork,_kv}.goose` & `server.goose`)

| Conduit Surface (`bench/fourneau/`) | Right Gfork Primitive | Fit for `#sm::machine`? | Why |
| :--- | :--- | :---: | :--- |
| **Users / Profiles** (`GET/PUT /api/user`, `GET /api/profiles/:u`) | **`#record` + `#policy`** (`#unique`, `#secret pw_hash`) | ❌ **NO** | Row CRUD + unique indexes; wrapping `bio`/`image` edits in `Cmd`/`Event`/`decide`/`evolve` triples LOC for zero safety gain. |
| **Follows, Favorites, Tags, Comments** (`JunctionStore` at `conduit_gfork.goose:101`) | **`#record` + `#policy` + DBSP `#view`** (`GroupCount` for `favoritesCount` & tag counts) | ❌ **NO** | Idempotent M:N bitmaps/child rows + O(1) Z3-proved Abelian counts (`stdlib/gfork_views.goose:37-72`). |
| **Articles List / Global & Personal Feeds** (`GET /api/articles?tag=&author=&favorited=&limit=&offset=`) | **`#record` (`#cold body`, `DescOrderIdx`) + `#query` + custom handler** | ❌ **NO** | **~85–90% of vanilla Conduit is read-side relational projection & pagination**, not an FSM. |
| **Auth / Session / Token Revocation** (`bench/fourneau/conduit_kv.goose`, OIDC BFF, `<1 ms` BCL) | **`#sm::machine`** (`Active → Rotated → Revoked \| FamilyRevoked`) | ✅ **YES** | Security-critical bounded lifecycle with Dolev-Yao replay/revocation invariants & timers — high Z3 + BFS ROI. |
| **Extended Workflows** (if added: Article `Draft → InReview → Published → Archived`, Follower Notify / Email Outbox) | **`#sm::machine` + `flow::commit_step` + `gfork_stream`** | ✅ **YES** | Genuine state transitions, idempotency, leases/fencing, retries, DLQ, and timers. |

### 12.3 How the Missing 20% Plugs In With Natural, Zero-Friction DX
Because Stage-1.5 plugins emit **plain callable Goose functions** (`Article_by_slug`, `AuthSession_exec_revoke`, `ArticleFavCountState_get`) and never trap the app behind a sealed router or reflection serializer, every RealWorld Conduit quirk drops in natively:
1. **Non-standard `Authorization: Token <jwt>` + Argon2id login**: A ~12-line helper parses `Token `, calls `AuthSession_exec_verify(...)`, and returns unforgeable `oidc::VerifiedViewer` (`#secret pw_hash` stays transitively blocked from JSON/SSE/logs).
2. **RealWorld JSON envelopes (`{"article": {...}}`) & HTTP `422` validation errors**: Custom `#web::post("/api/articles")` formats the exact RealWorld JSON directly (`conduit.goose:358-371`) — zero serializer annotations.
3. **Slug generation & collision suffixing**: Plain `unique_slug(tbl, title, rng, out)` probing `Article_by_slug` before insert.
4. **Multi-filter paginated feeds**: Custom ~35-line `#web::get("/api/articles")` queries `ArticleHotRow` + `DescOrderIdx` + `JunctionStore` + O(1) `ArticleFavCountState` — completely bypassing `#sm`.
5. **Surgical command override**: Custom `#web::post("/api/sessions/revoke")` calls generated `AuthSession_exec_revoke(...)` directly — keeping 1-LSN WAL, `#policy`, `merkle_log`, and metrics while owning 100% of HTTP status/headers/body.
6. **Consumer UI (SPA or freehand BEDD `#html`)**: Official React/Vue/Svelte SPA hits `/api/*`, OR plain freehand `#web::get(...)` + `#html"""..."""` renders custom UX calling `<M>_exec_<cmd>` / `<R>_by_pk` directly with zero UI annotations on domain structs, while `/_ops/auth_session` provides an opt-out admin/DLQ/trace inspector.

---

## 13. Embedded TLA+ Comptime Codegen vs. the 2-Tier Refinement Tower

### 13.1 Why "Practical Implementation-Ready TLA+" Destroys Both Worlds
- **Lamport's Superpower**: TLA+ succeeds precisely because it is **untyped, set-theoretic, nondeterministic (`\/`, `\E`, `CHOOSE`), and representation-free** — letting engineers verify a 60-line distributed protocol *before* committing to SwissTables, byte layouts, error schemas, or deterministic tie-breaking.
- **Why turning TLA+ into a production business-logic language fails**: Adding structs, UTF-8 slices, auth tokens, `#secret`, HTTP `422` codes, and deterministic tie-breakers **destroys high-level abstract thinking** while creating a strictly worse second Goose (breaking `goose lsp`, `goose format`, `tree-sitter`, LLDB/GDB, Principle #9, and `docs/agents.md`).
- **Why auto-compiling embedded TLA into general business CRUD/data-plane code fails**: `Next` mixes system transitions with environment faults (auto-determinizing is unsound); finite sets/`u64` bitmasks cannot express `VarArena`/SwissTable/pagination; and debugging mangled generated TLA bodies (`S_foo_0`, `bit_var`) inside string literals wrecks IDE DX.

### 13.2 The Winning Solution: 2-Tier Refinement Tower + Explicit `#` Opt-In Control-Plane Skeleton Projection

Keep **Tier-1 Abstract Specs** (`.tla` or abstract `@spec::model`) 100% pure and representation-free by default (`@` = 0 runtime bytes), and allow **explicit `#` opt-in** to project **control-plane skeletons, legal-phase dispatch tables, and verification oracles** — while **Tier-2 Grounded Goose** owns data-plane business logic, storage, and Futamura shells!

| Generated Artifact (Comptime) | From **Tier-1 Pure Abstract Spec** (`.tla` or abstract `@spec::model` — *preserves Lamport's abstraction*) | From **Tier-2 Grounded Core** (native Goose `#sm::machine` / `#record` / bare-metal) |
| :--- | :---: | :---: |
| **Protocol Phase / State & Action Tag Enums** (`VsrPhase`, `FuseLeaseState`, `MsgTag`) | ✅ **YES (Explicit `#` opt-in)** — locks control-plane vocabulary between spec & impl | Uses Tier-1 enums directly (0 drift) |
| **Fail-Closed Infra / FUSE / Cluster Control-Plane Dispatch Skeleton** (legal `(Phase, MsgTag)` guard matrix, `gfork_wire` switch, epoch/fencing guard stubs) | ✅ **YES (Explicit `#` opt-in)** — emits protocol shell; hand-tuned data-plane handlers plug in behind it | Implements data-plane (`O_DIRECT`, `apply_wal_batch`, `fuse_write_extent`, AVX2) |
| **Zero-JSON `TraceMonitor<Tier1>` + `@spec::refines` Completeness Gate + VOPR Fault Driver** | ✅ **YES (Explicit `#` opt-in)** — fails compile if any Tier-1 system action lacks a `@spec::refines` impl; replays traces & counterexamples in `goose sim` | Proves Tier-2 refines Tier-1 (`@spec::refines(target, view = abs_view)`) |
| **Business Core (`decide`/`evolve`), Storage/WAL/1-LSN, `#view`/`#query`, HTTP/SSE/OIDC/`/_ops/`** | ❌ **NO** — keeps Tier-1 untied to implementation details | ✅ **YES** — native pure Goose + Futamura `app::wire` plugins |

### 13.3 Three Seamless Entry Points Along One Spectrum (Zero Cliff)
1. **Relational CRUD & Feeds (~85% of Conduit)** → `#record` + `#policy` + DBSP `#view` + `#query` + `@spec::scenario` (3-tier E2E/BDD).
2. **Bounded Stateful Services / Workers (`OrderEscrow`, `AuthSession`, `NotifyJob`)** → **Collapsed 1-File `#sm::machine`** (Tier 1 & Tier 2 unified via `const` tiny-vs-prod bounds → 5 verified executables + Futamura shells + `@spec::scenario`).
3. **High-Complexity Distributed / Infra / FUSE / Storage Protocols (`GforkVSR`, `GforkCore`, `s3_dr`)** → **Full 2-Tier Refinement Tower**: Pure Tier-1 `.tla` or abstract `@spec::model` → optional `#` control-plane skeleton & `TraceMonitor` → hand-tuned Tier-2 Goose refined via `@spec::refines` + verified end-to-end by 3-tier `@spec::scenario`.

---

## 14. Seamless 95/5 DX Singularity Pass, Non-Java TLA+ Gap Closure & Candidate Phase 42 Blueprint

> **Grounded in live post-Phase-40 Core (`6b60861c`) & deduped strictly against Phase 41A–41D (`docs/design/future_plan_phases37_plus.md:475-515`)**: **0 C++ compiler LOC**, **0 new keywords**, **0 new `stdlib/` files**, **`+0` lines in `docs/agents.md`** (`101/110`), **0.0% Dragrace regression**, **1-dependency-cone isolation per plugin**, and **0 Java/JVM dependencies**.

### 14.1 Ruthless Concept Compression (6 Redundant Annotations/Plugins Cut!)

| Initial Proposal | Singularity Verdict | Live Grounding & Simplification |
| :--- | :---: | :--- |
| `#sm::machine(name=..., partition_by=..., durable=...)` | **✂️ SHRINK → `#sm::machine`** | Struct name IS `name`; `#pk` field (or 1st field) IS `partition_by`; `durable` defaults to `"QuorumSync"`. **0 required args** for 95%; optional `(durable=..., ops=false, route=...)` for 5%. |
| `#sm::decide`, `#sm::evolve` | **❌ CUT (Inferred!)** | Stage-1 `decl_fns()`/`decl_params()`/`decl_rets()` already sees exact param/return types & `DECL_PURE`; infer `decide(st: const M&, cmd: Cmd, ...)` and `evolve(st: M, ev: Ev) -> M` directly by signature. |
| `#ui::slot`, `#ui::override` | **❌ CUT** | Golden-cage trap. Consumer UI stays plain `#web::get(...)` + freehand `#html"""..."""` calling generated `<M>_exec_<cmd>` / `<R>_by_pk` directly (`bench/fourneau/server.goose` pattern). `/_ops/<m>` is purely opt-out admin/debug. |
| `doc::p()` | **❌ CUT** | Auto-invoke `doc::verify()` inside `spec::p()` / `sm::p()` check hook when `doc` is imported — zero extra plugin to wire. |
| `#query(..., table_ids = "1,2")` | **✂️ AUTO-DERIVE** | Fixes live mismatch in `examples/live_auction.goose:87`: `gfork_records::emit_records()` emits deterministic `const <R>_TABLE_ID: u8` (`1..59`, avoiding `61` stream / `62` 2PC) consumed automatically by `#query(tables = "LotBoard")`. |
| `stdlib/tla.goose:1-346` integer toy DSL | **🧊 FREEZE (Compat Only)** | Only 1 caller in repo (`test/step9_features.goose:76-97`). Freeze as legacy compat (0 new features); route real `---- MODULE` / `tla::check_inline` / `tla::emit_skeleton` cleanly alongside it. |

### 14.2 Live Codebase Surgical Catches (Avoiding 4 Subtle Production/Compiler Traps)

1. **Module Loader Catch (`src/parser.h:1872`, `src/main.cpp:209, 415`)**: Normal `import`/`#import` in `app::wire` does **NOT** search `stdlib/platform/`! Because `stdlib/web_routes.goose:2` already declares `namespace web;`, host shared `emit_router()` + `web::p()` (`import_mod: "web_routes"`) in **`stdlib/web_routes.goose`** and have `stdlib/platform/web.goose` delegate to `web::emit_router()`. Keep 1-param (`linear WebRes`) and 3-param (`ctx, port, w`) routes **byte-for-byte identical** → **guaranteed `0.0%` Dragrace regression** (`bench/fourneau/server.goose`)!
2. **Zero-Coupling Dependency-Cone Isolation (`web_routes` & `gfork_records` NEVER `import oidc`)**:
   - Both `web_routes.goose` (2-param `(r: linear WebRes, v: oidc::VerifiedViewer)` routes) and `gfork_records.goose` (`#policy` overloads) detect `oidc::VerifiedViewer` purely via Stage-1.5 `decl_params()` / `decl_structs()`!
   - Keep existing 3-arg `<Rec>_can_read(row_owner, viewer_uid, is_admin)` untouched (100% compat with `test/phase34c_track2_verify.goose` & `live_auction.goose`). When `oidc::VerifiedViewer` is in scope, also emit `<Rec>_can_read(row_tenant: u64, v: const oidc::VerifiedViewer&, admin_bit: u64 = 1)` AND emit Z3 non-interference proofs over its **scalar projection** `(row_tenant, sub_len, tenant_id, roles_mask, admin_bit)` (NEVER passing 296-byte `u8[128]` structs into Z3!).
3. **Strict 4-Sigil Compliance on `spec::p()` (`stdlib/spec.goose`)**:
   - `@spec::model`/`@spec::action`/`@spec::invariant`/`@spec::sometimes`/`@spec::temporal` stay 100% verification-only (`@` = 0 runtime side effects); verification-only ADL hook synthesis (`::spec_step`/`::spec_inv`/`::spec_wit`/`::spec_temp`) triggers ONLY via explicit `#insert(whole_program, assemble) #run spec::wire_models();` or `spec::p()` (matching `stdlib/law.goose:18, 76-160`).
   - Bind each `@spec::action`/`@spec::invariant` to its model `M` by inspecting **param 0's type in `decl_params()`**, and **skip emitting any ADL hook already hand-written for `M`** (100% compat with `test/phase31c_verify.goose`).
4. **Zero Overlap With Phase 41A–41D (`future_plan_phases37_plus.md:475-515`)**:
   - Phase 41 ALREADY delivers: 1-LSN `SharedPage<u8>` commit freeze (`41A`), WAL-backed `gfork_stream` v2 + `CreditWindow` (`41A`), `web_rt` `GforkCore` CQRS/WS (`41A`), `<Rec>_update`/`_delete` + auto-wired DBSP `#view` v2 + `R_dispatch_views` (`41B`), fused 1-LSN `flow` outbox/Saga (`41B`), live TCP VSR `gfork_node` + `OP_WAL_PUSH` (`41B`), `packages/gfork_crdt/` (`41C`), and 3-Tier DR GameDay (`41D`). **Phase 42 duplicates 0 lines of Phase 41.**

### 14.3 Non-Java TLA+ Physics Findings (Must-Ship vs. Permanent Cuts)

| TLA+ Item | Live Physics & Exact Verdict | Est. Pure-Goose LOC |
| :--- | :--- | ---: |
| **Full 64-bit Checked `i64` Integers** | **✅ MUST-SHIP (0 B RAM overhead!)**: `tools/tla/vals.goose:46` (`struct VH { off: i64, ... }`) & `engine.goose:914` ALREADY store `V_INT` as `i64`! Just replace 3 artificial 32-bit checks (`interp.goose:885,896`, `vals.goose:645,650`, `tla2goose.goose:1030-1031`) with checked `i64` overflow guards (`+`/`-`/`*`/`INT64_MIN/-1`/`rt_pow`) + `front.goose:438` parse-overflow check. | `~45–65` |
| **`LET RECURSIVE`** | **✅ MUST-SHIP**: Accept `RECURSIVE` inside `LET` (`front.goose:1143-1168`) and lambda-lift into a synthetic `Def` in `defs[]` (`front.goose:1951-2006`) prepending free enclosing locals → **0 LOC** in `interp.goose`, **0–15 LOC** in `tla2goose.goose`! | `~65–85` |
| **Multi-Worker Sharded Traces (`search_sharded`)** | **✅ MUST-SHIP (Compact `u32` Parent!)**: `run_level` already has full shortest traces; ONLY `search_sharded` (`engine.goose:1537-1818`) drops them. Pack `(src_wid << 26) \| src_local_idx` into ONE `u32` `sparent` (`+4 B/state`, `stride = 4 + nv`, 64 shards × 67M states/shard = 4.2B states, graceful fallback if `>= 2^26`) + cold-path `ShardMsg kind == 3` parent-lookup RPC (`<0.1 ms`) feeding `trace_and_exit` / `verdict_trace_json` / `--emit-test`! | `~85–110` |
| **Tier-2 `tla2goose` Exit-4 Closures** | **✅ MUST-SHIP**: `--workers auto` → `hardware_threads()` (`tla2goose.goose:5904`, **1 LOC**!), `\subset`/`\supset`/`\supseteq` (`~15 LOC`), hoist 13 `CommunityModules` ops from `interp.goose:582-715` to shared `vals.goose` `rt_*` (`~50 LOC` net, shrinking `interp.goose`!), 3 HO folds `FoldSet`/`FoldLeft`/`FoldRight` (`~65 LOC`), & **tuple binders** (`~110 LOC`, shifting De-Bruijn `sinfo` by `1 + arity` to match `interp.goose:183-190`!). | `~240–270` |
| **`--lift --lib` + Fixed Records/Tuples/Tail-Zeroed `Seq`** | **✅ MUST-SHIP (Sound Fixed-Size Boundary)**: Add `--lib` (omit hardcoded `fn main()`), lift fixed-field records (`LV_REC`), fixed-arity tuples, & bounded-length sequences (`Len(s) <= K` → `{ len: i32, data: T[K] }` **with mandatory tail-zero canonicalization on `data[len..K]`** so `ExactStateSet` `hash_state`/`==` never diverge!), plus `--prove` `\subset`/multi-key `EXCEPT`/finite tuple unrolling. | `~260–320` |
| **`--lift-gpu` (`stdlib/gpu_bfs.goose`, `94.9M states/s`)** | **✅ MUST-SHIP (Strict `<= 63`-Bit Gate)**: Compute exact bit-widths from `TypeOK`/`Init`, pack into `u64` `key = packed + 1 != 0` (**fail closed `exit 4` above 63 payload bits** or on temporal properties), emit `#gpu::kernel(256) fn bfs_step` + `gpu_bfs::run_exact_bfs` driver! | `~180–240` |
| **Tier-1 `tla::emit_skeleton` (`stdlib/tla.goose`)** | **✅ MUST-SHIP (Reflection / TLA-AST Only)**: Emit protocol phase/action `enum`s, fail-closed `(Phase, ActionTag)` guard table, `TraceMonitor<M>` adapter, and Stage-2 `@spec::refines` completeness gate (plus `tla::check_inline` `GOOSE_TLA_DIR` + `gfork_tla_adoption_guide.md` stale Makefile fix). **NEVER regex-parse Goose function bodies!** | `~130–160` |
| **Permanent Cuts (Pruned Tarpits)** | **❌ PERMANENTLY PRUNED**: Java `.class` overrides, BigInt, `Reals`, TLAPS `THEOREM`/`PROOF`; unbounded `Seq`/sets-of-sets/dynamic maps in `--lift`; `>63`-bit VRAM/temporal in `--lift-gpu`; unbounded `CHOOSE`/dynamic `[S->T]`/action-gen `ENABLED` in Tier-2 `tla2goose` (keep Tier-1 fallback); hierarchical UML statecharts or IO callbacks in `#sm::machine`. | **`0`** |

### 14.4 Candidate Phase 42 Stage Plan (`42A–42D`, `~1,540–1,980` Core / `~1,500–2,040` Net Pure Goose, `0` C++, `0` New Keywords, `0` New `stdlib/` Files, `+0` `docs/agents.md`)

1. **Stage 42A — Non-Java TLA+ Gap Closure, `--lift-gpu` & Tier-1 `tla::emit_skeleton` (`~750–950` pure Goose in `tools/tla/` & `stdlib/tla.goose`, `0` C++)**:
   - Checked `i64` TLA+ ints (`0 B` RAM overhead), `LET RECURSIVE` lambda-lifting, `search_sharded` compact `u32` `(wid<<26)|idx` shortest-trace reconstruction, Tier-2 `tla2goose` `--workers auto` + `\subset`/`\supset` + 13 shared `CommunityModules` `rt_*` + 3 `Fold*` + tuple binders (`1 + arity` De-Bruijn shift), `--lift --lib` + fixed records/tuples/tail-zeroed bounded `Seq` + `--prove` closures, strict `<= 63`-bit `--lift-gpu` targeting `gpu_bfs`, reflection-only `tla::emit_skeleton` + `@spec::refines` completeness gate, and `docs/gfork_tla_adoption_guide.md` stale-note cleanup.
2. **Stage 42B — The 4 Live DX Seams & Zero-Config `app::wire` Singularity (`~340–430` pure Goose in `stdlib/{spec,web_routes,platform/web,gfork_records,gfork_query,oidc,app}.goose`, `0` C++, `0` new `stdlib/` files)**:
   - **Seam 1**: 4-Sigil-compliant `spec::p()` / `#insert(whole_program, assemble) #run spec::wire_models()` binding `@spec::action`/`@spec::invariant`/`@spec::sometimes`/`@spec::temporal` via param-0 type (skipping hand-written hooks; deletes manual dispatch tail in `linear_flow_spec.goose:201-264`!).
   - **Seam 2**: Composable `web::p()` in `stdlib/web_routes.goose` (delegated from `platform/web.goose`, byte-identical on 1/3-param routes = **0.0% Dragrace delta**!), zero-coupling 2-param `(r: linear WebRes, v: oidc::VerifiedViewer)` injection via `oidc_extract_viewer`, fixed `DbrRope` → `oidc` → handler → `X-Gfork-LSN`/41B `wait_for_lsn` pipeline, `<Record>_SHARED_VIEW_SAFE` enforcement on `web::Route.shared_view`, resolving the `checks::audit_coverage()` collision!
   - **Seam 3**: Zero-coupling `VerifiedViewer` `#policy` overloads in `gfork_records.goose` (keeping legacy 3-arg fns untouched; Z3 non-interference proved over scalar projection!) + auto-consume `const <R>_TABLE_ID: u8` (emitted once in Phase 41B!) inside `#query(tables = "...")`.
   - **Seam 4**: Defaulted `tla_call` + `APP_TOPOLOGY` (`fused|service|worker|learner`) in `stdlib/app.goose` (`~10` LOC).
3. **Stage 42C — Composable `#sm::machine` Futamura Decider Shells (`packages/gfork_sm/{core,verify,web_shell}.goose` + `packages/gfork_cluster/flow.goose`, `~450–600` pure Goose, `0` C++, `0` new `stdlib/` files)**:
   - **Cone 1 (`packages/gfork_sm/{core,verify}.goose`, zero web/storage deps)**: Bare `#sm::machine` (0 required args; infers `decide`/`evolve` by signature), Stage-2 Axiom A3 purity/no-abort/secret-redaction gate, reusable `FlowHarness<S, Cmd, Out>` (`0 B` in `--release`) driving Exact/GPU BFS, `gfork_prism` IMDP, and `goose sim` VOPR, plus complete `tla::emit_skeleton` export.
   - **Cone 2 (`flow::p()` in `packages/gfork_cluster/flow.goose`)**: Typed 1-LSN `flow::commit_step_typed<S, Ev, Fx>` layered cleanly atop Phase 41A/41B's WAL-backed `gfork_stream` v2 & zero-copy Saga + `APP_TOPOLOGY` switch (`fused` `SharedPage` vs. `service|worker|learner` `gfork_wire`).
   - **Cone 3 (`packages/gfork_sm/web_shell.goose`, active only when `web::p()` is wired)**: Plain callable `<M>_exec_<cmd>`, `<M>_route_<cmd>`, surgical user-route override priority, `Last-Event-ID` `sse::SharedStream`, `#doc` Mermaid `stateDiagram-v2`, and opt-out `/_ops/<m>` `#html` inspector (`0 B` when `ops = false`).
4. **Stage 42D — Dual Flagship DX Dogfoods, `--eject` Proof & Phase-42-Close Gate (`~250–350` net-negative Goose)**:
   - **Shape 2 Flagship**: Collapse `examples/live_auction.goose` (`375` LOC across 5 layers, `0` `@spec::model`) → **`~145` LOC** (`-61%`) single `#sm::machine` passing all 5 executables + `/_ops/auction` + freehand `#html` + CI `--dump-comptime`/`--eject` round-trip!
   - **Shape 1 + 2 Hybrid Flagship**: `bench/fourneau/conduit_dx.goose` (`~300` LOC vs `849` LOC `conduit_gfork.goose`, `-65%`: `#record`/`#policy`/`#view`/`#query` 85% + `AuthSession` `#sm::machine` 15% + freehand 20% JSON/feeds) benchmarked head-to-head vs `server.goose` proving **`<= 2%` delta / `0.0%` Dragrace regression**!
   - **Shape 3 Proof**: Wire `tla::emit_skeleton` onto live `GforkVSR`/`gfork_stream` with `@spec::refines` completeness gate green.
   - **Phase-42-Close Gate**: Full Win11+WSL2 re-benchmark, `0 B` `--release` strip verification, `docs/benchmarks.md` + `docs/gfork_verification_and_formal.md` + `docs/gfork_comptime.md` + PR #1 sync, `docs/agents.md <= 101/110` (`+0` lines!).

### 14.5 Open Review Decisions Before Folding Into `docs/design/future_plan_phases37_plus.md`
1. **Approve Phase 42 (`42A–42D`) scheduling right after Phase 41 (`41A–41D`)** in `docs/design/future_plan_phases37_plus.md`?
2. **Confirm Stage 42A TLA+ scope**: Ship all 7 high-ROI non-Java TLA+ closures (`i64`, `LET RECURSIVE`, `u32` sharded traces, Tier-2 `CommunityModules`/tuple-binders/`--workers auto`, `--lift` records/tail-zeroed `Seq`, `<= 63`-bit `--lift-gpu`, `tla::emit_skeleton`) while keeping BigInt/`Reals`/TLAPS/Java `.class` permanently pruned?
3. **Confirm Cone Split**: Keep `web::p()` in `stdlib/web_routes.goose` + `spec::p()` in `stdlib/spec.goose` + `flow::p()` in `packages/gfork_cluster/flow.goose` + `#sm::machine` in `packages/gfork_sm/` (strictly 1 dependency cone per plugin, 0 new `stdlib/` files)?
