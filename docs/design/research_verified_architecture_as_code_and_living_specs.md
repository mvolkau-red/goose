# Research Blueprint: Verified Architecture-as-Code, Use-Case-First `@scenario`s, Choreographies & Living `#doc`

> [!NOTE]
> **Implementation Feedback (`HEAD d5ec7774`, 2026-12-20)**: Phase 38 (`3f4f55c4`) shipped `--verdict[=audit|claims|full]`, `@law`, 3-tier `@spec::scenario`, `checks::vocab`, `#doc`, and `tools/doc_serve.goose`. **Empirical corrections**: `src/comptime_reflect.h` does not exist (reflection lives in `src/comptime.h`); `DT_FIELD_ACCESS` / `decl_field_access` was deferred in Phase 38 and is now scheduled zero-cost on Step 42-0's lazy `dt_built_mask` in **`Step 43-0`**; `goose query` ships `cache|validity|effects|unslop` (`query topology|storage-hints|vocab` remain unbuilt/deferred).

> **Date**: 2026-12-14 *(Re-Balanced 2026-12-15 after 6-Agent Adversarial & Frontier Audit)*  
> **Status**: Pruned Research Blueprint (**Phase 38** in **[Future Roadmap: Phases 37–38+](future_plan_phases37_plus.md)**; **Core Hardening & 3-Level `app::wire` Ladder promoted to Stage 34C**; Cloud IaC exporters, bespoke `#system` DSL, `#choreo` syntax, `goose preview` IDE, and autonomous `egraph` engine switching **cleanly pruned/rejected**!)  
> **Cross-Referenced Against**: [Future Roadmap: Phases 37–38+](future_plan_phases37_plus.md) · [Principled Auth & Zero-Trust](research_principled_auth_oauth21_oidc_and_zero_trust.md) · [Comptime Capabilities](../gfork_comptime.md) · [Verification & Formal Methods](../gfork_verification_and_formal.md) · [Pattern Matching](../gfork_pattern_matching.md) · [GforkCore & Verified Storage](research_gforkdb_verified_storage_and_jepsen_at_home.md) · [Reactive CQRS & WAL Streams](research_reactive_db_cqrs_and_wal_streams.md) · [Phases 31–36 Roadmap](followup_plan_phases31_plus.md)

---

## 1. Thesis: Unifying Intent, Architecture, Proofs, Infra-Glue & Living Docs Without Artificial Boundaries

Modern software forces engineers to maintain **seven disconnected descriptions of the same system** that inevitably drift apart:
1. **Product requirements & BDD acceptance scenarios** (Jira / Markdown / brittle Cucumber regexes),
2. **Architecture & C4 diagrams** (Miro / Mermaid docs that rot within weeks),
3. **Formal concurrency / safety specs** (separate TLA+ / Quint / Alloy files),
4. **Infrastructure & deployment topology** (Terraform HCL / Pulumi / Helm YAML / Docker Compose),
5. **Configuration & secrets schema** (env vars / TOML / YAML / JSON),
6. **Wiring & observability glue** (routers, auth middleware, DB migrations, pub/sub topics, OTel spans), and
7. **Actual business handlers & data engines**.

Because `gfork` owns the **entire vertical stack** — parser, strict 4-sigil comptime (`#`/`@`/`$`/`const`), Stage-1 `#insert #run`, Stage-2 `#check #run` (20 SoA reflection tables), Stage-3 `ct_wrap_fn` instrumentation, Z3/Spacer/CTI + GPU Exact BFS (`94.9 Mstates/s`), VOPR (`SimBlockDev`), `effects<F>()`, Acadia-style `#policy`, `GforkCore`/`GforkRecords`/`GforkKV`, `stdlib/http`/`stdlib/sse`, and `GforkKV` content-addressed AST/proof storage — we can collapse all seven layers into **one typed, text-first, git-native Goose source of truth**:

- **Use-case & architecture first**: Declare services, gateways, load balancers, auth, DBs, topics, logs, routes, and event-modeling `@scenario`s natively in Goose.
- **Verify before writing handlers**: Evaluate the declared topology + `@scenario`s on the state-space / Z3 / GPU-BFS / VOPR level *first*, and preview them live (`goose preview`) with `@spec`-backed mock stubs.
- **Zero-cost expansion (`Spec → Impl`)**: Expand the exact same declarations at compile time into zero-overhead native infra-glue (using Gfork-native defaults when unspecified, or emitting OpenTofu/Podman/K8s manifests for external targets).
- **Bidirectional enforcement (`Impl → Spec`)**: Statically block undeclared side-effects via `effects<F>()` + 0-byte `sealed` capabilities, auto-instrument every edge via Stage-3 `ct_wrap_fn`, validate live/VOPR traces back against `@spec`, and render live interactive architecture + trace + proof overlays inside living `#doc`s.

---

## 2. Widened Prior-Art Audit: What Worked vs. What Died (And Why)

A broad survey across **16 landmark systems** reveals a sharp boundary between the **90% that succeeds** and the **10% graveyard**:

| Paradigm | Landmark Systems Audited | What Actually Worked (Adopt) | What Failed / Hit a Wall (Refuse) |
| --- | --- | --- | --- |
| **Infrastructure from Code (IfC)** | **Encore**, **Winglang**, **Pulumi**, **Service Weaver**, **Golem Cloud**, **System Initiative** | Topology derived from typed application code eliminates YAML/HCL drift (**Encore**); real language modularity + unit tests for infra (**Pulumi**); live interactive digital-twin feedback (**System Initiative**); stateful durable execution (**Golem**). | Rebuilding 10,000 AWS/Terraform resource providers in-house leaks endlessly (**Winglang**); hiding network failures behind transparent local RPC (**Service Weaver**, now maintenance mode); forcing a bespoke cloud-only language. |
| **Formal Specs & Bidirectional Traces** | **TLA+**, **Quint** (`quint-connect`), **Stateright**, **P-lang**, **Alloy**, **FizzBee**, **IVy** | One model that both BFS-checks and runs (**Stateright**); checking real runtime traces *back* against formal specs (**Quint**); automatic sequence/block diagram counterexamples (**FizzBee**, **Alloy**); interactive visual CTIs (**IVy**). | Treating formal specs as isolated math files never checked against production code; opaque text-only counterexample dumps humans can't read. |
| **Choreographic Programming & Session Types** | **HasChor**, **Jolie**, **Pirouette**, **Multiparty Session Types (MPST)** | Writing a **single global multi-service interaction** and using **Endpoint Projection (EPP)** to compile it into **deadlock-free** local endpoints — send/recv mismatches become structurally impossible! | Requiring an exotic standalone academic language (**HasChor** proved choreographies work as a clean embedded library/macro inside a host language!). |
| **Model-Driven Architecture & BDD** | **OMG MDA / UML**, **Event Modeling** (Dymitruk), **Cucumber / Gherkin** | **Event Modeling** slices (`Given` prior state/events → `When` command → `Then` events + read model) align product intent directly to architecture boundaries. | **MDA visual round-trip codegen** (generating mutable source files and syncing edits back to UML diagrams) ALWAYS breaks; **English regex Gherkin** rots on every refactor. |
| **Config Contracts & Capabilities** | **CUE**, **Apple Pkl**, **Nickel**, **Pony / E-lang / WASI WIT** | Type-safe configuration lattices with declarative validation contracts (**CUE**, **Pkl**, **Nickel**); object-capability scoping so components only touch explicitly granted resources (**WIT**, **Pony**). | Splitting config into a separate untyped markup language (YAML/Helm) disconnected from app types & invariants. |
| **Literate Programming & Moldable Dev** | **Knuth WEB**, **Unison** (`{{ ... }}` docs), **Glamorous Toolkit**, **Darklang** | First-class compiler-checked doc values referencing live symbols (**Unison**); domain-specific live visual inspectors (**Glamorous Toolkit**); live request-trace overlay on code/topology (**Darklang**). | Closed-box non-text IDEs or hiding code outside git (**Darklang**, early **Unison** friction); heavyweight proprietary CASE workbenches. |

---

## 3. Native Goose Design Sketch (Strict 4-Sigil Discipline, 0 New Keywords)

Every construct stays strictly inside Gfork's existing 4 sigils (`#` comptime/codegen, `@` formal verification/scenarios, `$` template interpolation, `const` immutability):

```goose
// 1. UNISON-STYLE LIVING LITERATE DOC (0 bytes in --release; compile error on dead refs!)
#doc"""
# Checkout Architecture
Reserves inventory atomically with zero double-spend (${@badge(CheckoutArch)}).
${@diagram(CheckoutArch)}
${@scenario_table(CheckoutArch)}
"""

// 2. CONFIG AS CODE (Pkl/CUE Lattice Merging + Z3-Verified `sealed struct invariant`)
#config
sealed struct CheckoutCfg
    invariant self.port >= 1024 && self.port <= 65535
    invariant self.max_lag_ms > 0 && self.max_lag_ms <= 60000
{
    port:       i64 = 8080,
    rate_limit: i64 = 1000,
    max_lag_ms: i64 = 5000,
    profile:    DeployProfile = .GforkNative, // Default: GforkRecords + GforkCore WAL + io_ring!
}

// 3. TYPED ARCHITECTURE TOPOLOGY (Default Gfork Mapping + Swappable External Exporters)
#system(cfg = CheckoutCfg)
struct CheckoutArch {
    gw:      Gateway<bind = cfg.port, tls = .Auto, rate_limit = cfg.rate_limit>,
    auth:    Auth<scheme = .JwtBearer, viewer = Viewer>,
    orders:  Database<schema = OrdersDB, durability = .QuorumSync>, // Default -> GforkRecords
    cache:   KeyValue<durability = .Volatile>,                      // Default -> GforkKV
    events:  Topic<OrderEvent, retention = .Days(7)>,               // Default -> GforkCore WAL cursor
    obs:     Telemetry<sink = .LocalDash>,                          // Default -> TraceIR + gfork_dash

    // Declared capability edges: compile-time enforced both forward (wiring) and backward (effects)!
    #route(gw, "POST /orders", auth = .User, writes = [orders], emits = [events])
    fn create_order(v: Viewer, req: CreateOrderReq) -> Result<OrderId, ApiErr>;

    #subscribe(events, group = "fulfillment", max_lag_ms = cfg.max_lag_ms, writes = [orders])
    fn on_order_created(ev: OrderEvent);
}

// 4. OPTIONAL CHOREOGRAPHY FOR MULTI-SERVICE FLOWS (Deadlock-Free Endpoint Projection!)
#choreo(CheckoutArch)
fn checkout_flow(req: CreateOrderReq@gw) -> Receipt@gw {
    let user  = auth.verify(req.token@gw) ~> auth;
    let res   = orders.reserve(user, req.sku, req.qty) ~> orders;
    let _     = events.publish(OrderEvent.Reserved(res)) ~> events;
    return Receipt.from(res) ~> gw;
}

// 5. USE-CASE-FIRST EXECUTABLE BDD SCENARIO (Runs in @spec/BFS -> VOPR Chaos -> Live Binary!)
@scenario(CheckoutArch, "Concurrent checkouts never oversell stock")
fn no_oversell(s: Scenario<CheckoutArch>&) {
    s.given(orders.seed(Item { sku: "SKU-1", stock: 2 }));
    s.when_concurrent([
        gw.post("/orders", as = Viewer.User(1), .{ sku: "SKU-1", qty: 2 }),
        gw.post("/orders", as = Viewer.User(2), .{ sku: "SKU-1", qty: 2 }),
    ]);
    s.then(s.succeeded_count() == 1);
    s.then(orders.query(item_stock, "SKU-1") == 0);
    s.then(events.emitted_count(OrderEvent.Reserved) == 1);
}

// 6. ACTUAL HANDLER (Auto-wired, auto-instrumented via Stage-3 ct_wrap_fn, capability-scoped!)
@spec::refines(CheckoutArch::create_order)
fn create_order(ctx: CheckoutArch::CreateOrderCtx&, v: Viewer, req: CreateOrderReq)
    -> Result<OrderId, ApiErr>
{
    // ctx ONLY exposes `orders` & `events` (0-byte sealed caps); touching `cache` or raw `os::Fs`
    // is a compile error via Stage-2 effects<F>()!
    let id = ctx.orders.exec(reserve_stock, v, req.sku, req.qty)?;
    ctx.events.emit(OrderEvent.Reserved { id, sku = req.sku, qty = req.qty });
    return Ok(id);
}
```

### The Default Native Mapping Table (`DeployProfile`)

| Declared Logical Component | `.GforkNative` Default (1 Binary, 0 External Ops!) | `.Podman` / `.OpenTofu` / `.K8s` Exporter Target |
| --- | --- | --- |
| `Gateway` / `LoadBalancer` | `stdlib/http.goose` + `io_ring` + Stage 32D O(1) `StrPat` router + `resilience` GCRA rate limiter, `503` load shedder, P2C+EWMA upstream LB & `/healthz`/`/readyz`/`SIGTERM` drain | Envoy / Caddy / Nginx / AWS ALB manifest + health-check routes *(HTTP/3 QUIC & BGP/Anycast kept external)* |
| `Auth` | Phase 37 `#auth::mount` (`OAuth21Bff` / `Fapi20` / `KeycloakOrg`) + Acadia `#policy` (Z3 isolation) + `GforkKV` sessions | OIDC / Envoy `ext_authz` + same compiled `#policy` inside services |
| `Database<schema = S>` | `GforkRecords` over `GforkCore` (VSR HA + BLAKE3 PITR DR + `_idem/` idempotency) | Multi-node `GforkRecords` cluster OR Postgres/SQLite adapter (explicit opt-in) |
| `KeyValue` / `Cache` | `GforkKV` (3-zone Hybrid Log, `QuorumSync` or `Volatile` + `SingleFlight`/`RollingSet`) | Clustered `GforkKV` or Valkey/Redis via RESP3 adapter |
| `Topic<T>` / `Queue<T>` / `Schedule` | `GforkCore` WAL Watch + durable `_cursors/<group>` (`max_lag_ms`, 0 dual-write bugs) + `_dlq/<group>` poison-pill replay + `_sched/` delayed/cron jobs | Multi-node `GforkCore` WAL Learners OR NATS JetStream / Kafka topic manifest |
| `Telemetry` / `Logs` | `stdlib/trace_ir.goose` (W3C `traceparent`) + Stage-3 `ct_wrap_fn` spans + secret-safe JSONL `stdlib/log.goose` (`!holds_note<T, "secret">`) + `CachePadded` `stdlib/metrics.goose` (`/metrics`) + `gfork_dash.goose` | OpenTelemetry OTLP/JSONL exporter + Prometheus scrape endpoint |

---

## 4. Pass 1 — Deep Cross-Pointing Against Existing Gfork Features (Synergy Stack)

Rather than inventing an independent framework, almost every pillar of this blueprint **stacks directly onto existing Gfork compiler & stdlib mechanisms**:

| Blueprint Pillar | Existing Gfork Feature It Stacks Onto | Exact Synergy (Why Total Cost Stays Tiny) |
| --- | --- | --- |
| **Declarative `#system` / `#route` / `#subscribe` / `#config`** | **Stage-0 typed `#note` / `#!note`** + **20 SoA reflection tables** (`docs/gfork_comptime.md` §6, §8) | Zero new C++ parser grammar; every topology node is an evaluated typed Goose struct readable via `comptime::notes<T>`. |
| **Zero-Overhead Infra-Glue Expansion (`Spec → Impl`)** | **Stage-1 `#insert #run`** + **Stage 32D O(1) `StrPat` trie `match`** + **`#platform web`** | Generates inline static dispatch, `GforkRecords` bindings, and `_cursors/*` wiring at compile time with **0 runtime DI containers** and **0 generated `.goose` files to commit**. |
| **Architectural Drift Prevention (`Impl → Spec`)** | **Stage-2 `#check #run`** (`decl_call_edges`, `decl_effects`) + **`effects<F>()`** (Phase 36B) + **0-byte `sealed` capabilities** | Statically proves no handler or transitive callee touches an undeclared DB, topic, file, or network socket; enforces `#policy` non-interference via Z3. |
| **Auto-Instrumentation & Bidirectional Trace Validation** | **Stage-3 `ct_wrap_fn` / `trace_noted`** (`gfork_comptime.md` §5) + **`spec::TraceMonitor<M>`** (`gfork_verification_and_formal.md` §3) | Automatically wraps every `#route` / `#subscribe` / `#choreo` boundary with spans, latency histograms, and live `@spec` trace conformance with **0 manual boilerplate**. |
| **Pre-Implementation Verification & Chaos Testing** | **`@spec::model`** + **`--tla-prove` (CTI + Spacer CHC)** + **GPU Exact BFS (`94.9 Mstates/s`)** + **`goose sim` / VOPR (`SimBlockDev`)** + **`stdlib/elle.goose`** | `@scenario` runs at **3 tiers** (1: `@spec` BFS/Z3 before handlers exist; 2: VOPR fault injection along topology edges; 3: real compiled binary + trace validation). |
| **Live Editor Feedback & Living `#doc` Badges** | **`ct_badge_sym` (`goose lsp` `<1 ms` inlay badges)** + **`#html`/`#template` (`$for`/`${x}`)** + **Phase 36A `GforkKV` AST/Proof Store** | Architecture proof status, scenario pass/fail, and effect-check verdicts appear inline in the IDE and live inside `goose doc --serve` / `goose preview` (Datastar fat-morph SSE). |

---

## 5. Pass 2 — Missing Generalized Primitives & Bidirectional Core Bleed-Down

Cross-checking the blueprint against `docs/gfork_comptime.md` and `docs/gfork_verification_and_formal.md` uncovered **six small, general-purpose core primitives** that are either missing or only half-generalized today — and **bleeding each one down into core Gfork multiplies wins across the ENTIRE ecosystem** (CLI tools, storage engines, GPU pipelines, compilers, and web servers):

| # | Missing Generalized Primitive | Size & Layer | Why the Blueprint Needs It | How Bleeding It Into Core Generalizes Wins EVERYWHERE Else |
| --- | --- | --- | --- | --- |
| **M1** | **Stage-1.5 Whole-Program `#insert(whole_program) #run`** *(Critical Compiler Gap!)* | ~80 LOC C++ (`src/main.cpp` comptime driver) | `docs/gfork_comptime.md §8` notes Stage-1 `#insert #run` only sees decls parsed *so far*. Multi-file `#system` (`arch.goose` + `orders.goose` + `auth.goose`) needs post-parse, pre-TC whole-program visibility to emit wiring glue! | **Unlocks multi-file discovery everywhere**: `#platform web` routes split across files, multi-file `#record`/`#migrate` registries, multi-file `@scenario`/`test` discovery, and multi-file CLI subcommand registration — with zero import-order fragility! |
| **M2** | **Fine-Grained Resource Capabilities & Effect Scoping (`effects<F>()` + `sealed` Cap Tokens)** | ~150 LOC (`src/purity.h` + stdlib helper) | Enforces `#route(..., writes = [orders], emits = [events])` so handlers cannot secretly mutate other tables or open raw sockets. | **Generalizes everywhere**: Statically forbids `OsTime`/`OsIo` inside deterministic `goose sim`/VOPR code; forbids blocking `Fs` inside `io_ring` HTTP handlers; documents exact I/O perimeter of CLI tools (`ggrep`/`gawk`) and GPU host code! |
| **M3** | **Unified Structured Trace & Counterexample IR (`stdlib/trace_ir.goose` + Mermaid/Sequence/Block Emitter)** | ~250 LOC pure Goose | Turns `@spec` BFS traces, IVy CTIs, `@scenario` runs, VOPR shrunk seeds, and live Stage-3 `ct_wrap_fn` OTel spans into one uniform visual timeline & sequence diagram (FizzBee/Alloy/Darklang UX). | **Upgrades all verification & observability in Gfork**: Visual sequence diagrams for **Phase 31B/C TLA+/`@spec` counterexamples**, **Phase 33 VOPR/Porcupine/Elle Adya cycles**, **Phase 34B `gfork_dash.goose`**, AND **`--comptime-trace` flamegraphs**! |
| **M4** | **Type-Safe Config Contracts & Lattice Merging (`stdlib/config.goose` + `#config`)** | ~180 LOC pure Goose over `sealed struct invariant` | Makes configuration language == implementation language (`BaseCfg.override(ProdCfg)`), Z3-checked at compile time and exportable to JSON/env/OpenTofu. | **Replaces ad-hoc config parsing across the whole repo**: `GforkCore`/`GforkKV` cluster configs, Fourneau server configs, `build.goose` profiles, VOPR fault profiles, and user apps — zero YAML/TOML drift! |
| **M5** | **Embedded Choreographic Projection (`stdlib/choreo.goose` — HasChor Pattern)** | ~250–350 LOC pure Goose Stage-1 `#insert #run` | Projects one global multi-service protocol into deadlock-free local service endpoints + `@spec` model + VOPR network harness. | **Eliminates distributed/concurrent protocol deadlocks across core Gfork**: Directly expresses **VSR-lite view-change protocols**, **cross-shard 2PC (`gfork_2pc.tla`)**, **HTTP/2 frame handshakes**, **CPU↔GPU DMA pipelines**, and **`addressed_queues` actor flows**! |
| **M6** | **Moldable Inspector Trait (`Inspect` → `#html`) & First-Class `#doc"""..."""` (`stdlib/doc.goose`)** | ~300 LOC pure Goose (reusing `#template` lexer + Phase 36A `GforkKV`) | Powers Unison-style symbol-checked literate docs and Glamorous-Toolkit-style live visual inspection in `goose preview` / `goose doc --serve`. | **Turns Goose into a white-box moldable systems language**: Any core DS (`GforkHybridLog`, `SwissTable`, `MerkleMMR`, `GpuColCache`, `Ast`) adds a 10-line `inspect_view` and immediately gets rich interactive visualization in `goose dev`, `gfork_dash`, and docs — while staying 100% plain text in git! |

> **Pass-2 Simplify/Amplify Disposition (Promoted vs. Deferred)**:
> - **Promoted into Stages 34A1–36B (Net Simplification — Replaces Ad-Hoc Code!)**:
>   - **M1 (`#insert(whole_program) #run`, ~80 LOC C++) → Stage 34A1**: eliminates single-file ordering workarounds across multi-file `#record`/`#policy`/`#migrate`, `#platform web`, and `#query`/`#view`.
>   - **M3 (`stdlib/trace_ir.goose` + lightweight `inspect_html` hook, ~220 LOC Goose) → Stage 34A1**: replaces 4 separate ad-hoc debug printers (Porcupine/Elle/VOPR/TLA+/`gfork_dash`) with 1 shared JSONL + Mermaid sequence/block IR (**negative net LOC!**).
>   - **M4 (`stdlib/config.goose` + `#config`, ~150 LOC Goose, 0 C++) → Stage 34A1**: replaces ad-hoc flag/env parsers across `GforkCore`, VSR nodes, `GforkKV`, Conduit, and VOPR profiles (**negative net LOC!**).
>   - **M2 (`checks::forbid_os_io_in_sim()` in Stage 34A1 + `OsTime`/`Blocking` bits in Stage 36B `effects<F>()`)**: zero duplicate pass; immediately hardens VOPR determinism and unifies cleanly with Stage 36B.
> - **Explicitly Kept Deferred to Phase 37 (Avoiding Premature Complexification)**:
>   - **M5 (`stdlib/choreo.goose`)**: VSR/2PC crash-recovery state machines are simpler as Stage 32D `match state, msg` 1:1 with `@spec`; choreographies shine on multi-service workflows/sagas in Phase 37.
>   - **Full M6 (Unison `#doc"""..."""` + `goose preview`) & `#system` / `@scenario`**: naturally build atop Phase 36A's `GforkKV` AST/proof store + Phase 36B's `effects<F>()`.

---

## 6. Pass 3 — Adversarial Audit: Gaps, Performance Hazards & Hard Guardrails

| # | Hazard / Failure Mode | Why It Breaks Other Systems | Hard Guardrail in This Blueprint |
| --- | --- | --- | --- |
| **H1** | **Architecture State-Space Explosion** | Putting concrete HTTP payloads, 64-bit IDs, or real strings into a system-level `@spec` blows up BFS instantly. | `#system` auto-abstracts components into **small finite-domain protocol slices** (2–3 actors, 2 keys, abstract `Ok \| Err \| Crash \| Timeout`) for `--exact` / GPU BFS + **Z3 Spacer CHC** for unbounded conservation invariants; concrete payloads run in VOPR (`goose sim`). |
| **H2** | **Runtime Instrumentation / DI Tax** | Framework DI containers and always-on tracing add microseconds per request and hurt dragrace numbers. | **0 ns release overhead**: `#system` expands to direct static calls + Stage 32D `StrPat` trie; 0-byte `sealed` caps compile away completely; Stage-3 `ct_wrap_fn` telemetry is gated by `<const TRACE: bool>` / sampled lock-free ring (`<15 ns` when on, **0 ns** when off); `#doc"""..."""` emits **0 bytes** in `--release`. |
| **H3** | **Leaky Cloud Abstraction / Lock-In (Winglang / Darklang Trap)** | Trying to abstract every AWS/GCP/K8s knob traps users when production hits an edge case. | **Never rebuild Terraform/Pulumi core.** `.GforkNative` is the batteries-included single-binary default; external targets (`.OpenTofu`, `.Podman`, `.K8s`) are thin, auditable **exporters** (~200 LOC each) with explicit raw escape-hatch overrides. Plain `.goose` files in git remain the sole source of truth. |
| **H4** | **Hidden Network RPC Illusion (Service Weaver Trap)** | Making cross-network calls look like ordinary local function calls hides partial failures, timeouts, and duplicate deliveries. | Cross-boundary edges stay **explicit in syntax and types** (`#route`, `#subscribe`, `#choreo` `~>` transfer) so timeouts, retries, and partitions remain first-class in `@spec`, VOPR, and `Result<T, E>` error handling. |
| **H5** | **Cross-Boundary Trace Context Loss** | Stage-3 `ct_wrap_fn` wraps individual functions, but distributed traces break unless trace/span IDs propagate across async/WAL/HTTP boundaries. | `stdlib/trace_ir.goose` carries a lightweight `TraceCtx { trace_id: u128, span_id: u64 }` threaded automatically by `#system`-generated `Ctx` structs, **W3C `traceparent`** HTTP headers (direct Envoy/Keycloak/Tempo interop), and WAL frame headers. |
| **H6** | **Preview-to-Prod Mock Leakage** | `goose preview` auto-stubs unimplemented handlers from `@spec`; shipping a stub to production would be catastrophic. | **Fail-closed release gate**: `--release` (and `goose check --verdict`) **hard-fails compilation** if any `#system` handler is still backed by a `@spec` stub! |

---

## 6.5 Pass 4 — Outside-In Authoring, Comptime Synthesis & Active Patterns (Adopted vs. Rejected Alternatives)

Widening the audit across **F# Type Providers**, **Wadler's Views (1987) / F# Active Patterns**, **David Harel's Behavioral Programming (Live Sequence Charts)**, and **Hazel / Idris Type-Driven Development vs. Implicit Example Inference** draws a sharp engineering boundary between what genuinely simplifies Day-0 authoring and what creates hidden technical debt:

| Alternative Evaluated | Lineage | Disposition | Rationale (Why Adopted or Cleanly Rejected) |
| --- | --- | --- | --- |
| **1. Implicit Type/Schema Inference From Example Scenarios** (conjuring `struct Item` invisibly from `.{ price = 12.0 }`) | F# Type Providers, PBE, Low-Code | **REJECTED ❌** | **Epistemological & invisible-type trap**: guesses `f64` instead of fixed-point `Cents`, silently over-fits sample fields, breaks `sealed invariant` / `#policy` / `#migrate` / LSP Rename, and creates fragile cross-file field-merging ambiguity. |
| **2. Zero-CLI Comptime Synthesis From a ~10-Line Explicit Domain Vocabulary** (`struct`/`enum` terms → `#insert(whole_program)` auto-synthesizes in-memory state, `@spec` stubs & live preview!) | Idris TDD + Stage-1.5 `#insert(whole_program)` | **ADOPTED ✅** | Preserves **prescriptive domain intent** (only ~10 lines of `struct`/`enum`, zero `Gateway`/DB/handlers yet!) while delivering **100% seamless zero-CLI prototyping** via comptime-generated `@spec` stubs (`--release` hard-fails on stubs). Optional 1-click LSP/`goose fix` materializes real editable handler code when ready. |
| **3. Semantic Active-Pattern Views (`#extract`) Decoupling Scenarios From Transport/Storage** | Wadler Views (1987) + F# Active Patterns + Stage 32D `#extract` | **ADOPTED ✅** | **Key simplification**: Domain `#extract` patterns (`OrderReserved(sku, qty)`) decouple `@scenario` & domain rules from physical representation — matching identically across Day-0 `@spec` traces, Day-1 VOPR `trace_ir`, and Day-2 live HTTP/`GforkCore` WAL `#bits` frames at **0 runtime overhead** (inlined by Stage 32D). *(Explicitly scoped to unidirectional matching/views, NOT constructing schemas or hiding hidden DB/regex costs.)* |
| **4. Behavioral Programming (`request / wait / block`) as Production Runtime** | David Harel BP / LSCs | **REJECTED as runtime ❌; ADOPT 3 modalities ✅** | Central synchronization executive destroys multi-core throughput and causes "surprise blocking" debugging nightmares. **Adopt** only LSC's crisp 3-modality verification split using existing `@` constructs: `@scenario` (*must*), `@sometimes` (*reachable*), `@spec::invariant` (*forbidden*). |
| **5. Classic Cucumber `.feature` Files + Runtime Regex Step Glue** | BDD / Cucumber | **REJECTED as core ❌** *(10% optional `#gherkin"""..."""` macro only)* | Permanent 2-layer step-definition swamp (2× tokens & regex hallucinations for agents; silent runtime breaks on refactor). Flip direction: user-space `tools/doc_serve.goose` auto-renders typed `@scenario` into readable Given/When/Then prose + sequence diagrams! |
| **6. Live Typed Holes / Interactive Handler Materialization** | Hazel / Idris / `goose fix` | **ADOPTED ✅** | Lets humans & agents write wishful typed calls or promote comptime stubs into concrete editable handlers via `goose fix`, leaving zero invisible magic behind. |

---

## 6.6 Pass 5 — First-Class `#vocab`, Anti-Vacuity `--spec-audit` (Mutation + Z3 MUS), `@law` & `egraph`-Backed Storage Capability Emergence

Cross-checking against Gfork's real verification engines (`--contracts-mutate`, `domain_mutant`, `@sometimes`, `--check-coverage`, Z3, Porcupine, Elle, VOPR, and **`stdlib/egraph.goose`** — which ALREADY implements flat-arena equality saturation with `OP_FILTER` & `extract_best`!) plus the literature (**Beer et al. 1997** & **Kupferman–Vardi 1999/2003** vacuity detection, **Cozy** PLDI 2016/2018, **Fiat** POPL 2015, **Data Calculator** SIGMOD 2018) completes the closed loop:

1. **First-Class Controlled Domain Vocabulary (`#vocab(name = "Checkout", strict = true)`)**:
   - Compiler-enforced bounded context: `effects<F>()` guarantees `#vocab` is 100% pure (zero IO/HTTP/DB); `strict = true` blocks raw primitive (`i64`/`u8[]`) leaks across boundaries where a `#vocab` term (`Sku`, `Cents`, `Actor`) exists; `goose query vocab Checkout` hands AI agents the entire ubiquitous dictionary in ~40 tokens; `checks::api_diff` + `#migrate(V1 -> V2)` govern controlled evolution.
2. **First-Class Anti-Vacuity & Mutation Gate (`--spec-audit` / `@must_kill`)**:
   - Unifies Gfork's 4 existing falsifiability tools (`--contracts-mutate`, Stage-3 `domain_mutant`, `@sometimes`, `--check-coverage`) plus **Z3 Minimal Unsatisfiable Core (`Z3_solver_get_unsat_core`)**:
     - *Reachability (Beer et al.)*: Every `requires P`, `P ==> Q` antecedent, and `@spec` guard must have a reachable `@sometimes` witness.
     - *Mutation Kill (Kupferman–Vardi)*: Perturbing a guard/operator/action must kill at least one law/invariant/scenario (cached per function by Phase 36A BLAKE3 hash!).
     - *Z3 MUS Simplification*: Flags clauses outside the unsat core as **`ℹ SIMPLIFIABLE / IMPLIED CLAUSE`** (advisory suggestion — **never** silently auto-deleted so intentional regression guards survive!).
3. **Unified `@law` Dispatcher (~80 LOC: Z3 First → `--contracts-prop` Fallback)**:
   - Routes decidable multi-function laws (idempotency, conservation, round-trip `decode(encode(x)) == x`, command commutativity) to Z3 first, automatically falling back to `--contracts-prop` + 96-step shrinking for non-linear/string laws — generalizing across `#vocab`, `zstd`/`json`/`#bits` codecs, storage compaction, and auth tokens!
4. **Explicit `#map` (with `abs(concrete) -> SpecState`) + Transparent `egraph`-Backed Storage Capability Emergence**:
   - Rather than wishful arbitrary synthesis from scratch (**REJECTED ❌** — cannot invent bare-metal `io_ring`/3-way `crc32q`/`#align(128)`/`pshufb` mechanical sympathy), extend **`stdlib/egraph.goose`** (~80 LOC: `OP_JOIN`/`OP_PROJECT`/`OP_AGG`/`OP_INDEX_PROBE`/`OP_ZONE_SKIP` + parameterized `CostModel`) + a **~50-LOC Stage-2 `decl_field_access` reflection table** to deterministically compose Gfork's verified storage/auth/reactive blocks from observed `#query`/`#policy` usage + declared SLAs:
     - Point KV → `GforkKV`; range scan → `ordered = true` ART; relational joins + `#policy` → `GforkRecords` + Cozy-style auto-derived `#index` + **automatic Hot/Cold `soa` column split** (via `decl_field_access` seeing which fields hot list queries read!); viewer-independent `db.subscribe` → Shared-Zstd SSE; `@monoid` live/large → DBSP `#view` or `GforkColumns` + `GpuColCache`; `audit = .TamperEvident` → `merkle_log.goose`; `history = .Days(7)` → unpinned Cold `snap_as_of`.
   - **Hard Guardrail (No Silent Prod Flips — REJECTED ❌)**: Emerged physical plans are **diff-locked** into `#config` / `goose query storage-plan` (so any physical engine/index change is an explicit reviewed diff triggering `#migrate`) and empirically validated against silicon via Stage 34B's **`stdlib/prof.goose` PMU counters (`cycles/byte`, `IPC`, `LLC misses`)**!

### Additional Core Generalizations & Bleeds Uncovered in Pass 5

| New Core Generalization | Layer & Est. LOC | Where It Lands | Why It Generalizes Far Beyond Phase 38 |
| --- | --- | --- | --- |
| **G1 — Relational Ops & Custom `CostModel` in `stdlib/egraph.goose`** | Pure Goose (~80 LOC) | **Stage 35B** *(replaces bespoke `#query`/`#policy` optimizer — negative net LOC!)* | Powers Stage 35B `#query`/`#policy` filter-fusion & index pushdown, `GforkColumns` CPU-vs-GPU cost selection, AND Phase 38A Storage Capability Emergence! |
| **G2 — Stage-2 `decl_field_access` Reflection Table (`fn_id, struct_id, field_idx, rw_mask`)** | `src/comptime_reflect.h` (~50 LOC C++) | **Stage 38B** *(21st SoA table)* | Unifies `#query` static read-sets, auto Hot/Cold `soa` column splitting, Cozy auto-indexing, `#vocab` boundary checks, AND repo-wide `checks::unused_fields()`! |
| **G3 — Z3 Unsat-Core Extraction (`Z3_solver_get_unsat_core`)** | `src/z3prove.h` (~45 LOC C++, 0 ms when off) | **Stage 38A** | Powers BOTH fault-recovery `--spec-audit` AND proof-carrying `--verdict --claims` across the entire language! |
| **G4 — Unified `@law` Dispatcher (Z3 → `--contracts-prop`)** | Pure Goose (~80 LOC) | **Stage 38A** | Proves/tests algebraic laws on `#vocab`, `zstd`/`json`/`base64`/`#bits` codecs, storage compaction, and auth tokens with zero boilerplate! |

---

## 7. Pass 6–7 — Post-Audit Pruning & Distributed-Chaos Sharpening (Convergent Phase 38: ~365 LOC C++ + ~1,030–1,100 LOC Pure Goose)

A 6-agent adversarial & frontier-physicist audit revealed that **almost all metaprogram DX pain was situative (6 small compiler seams fixed in Stage 34C → `<0.2 ms` warm / `~3–6 ms` cold comptime, `<45 ms` hot reload, `//#line` errors, LSP stale-last-good, 3-Level `app::wire` ladder)**, while **5 Phase 38 ideas were fundamental local-minimum traps** and are cleanly pruned. A subsequent distributed-systems stress test (Litestream+ S3 DR, `gfork_stream` competing-consumer leases, mid-2PC shard splits, WAL Learner RYW, & Dolev-Yao/S3-rollback attackers) sharpened Phase 38 by adding **fault-recovery `--spec-audit`**, **`ChaosDriver`**, **`BudgetSnapshot`**, and **causal `trace_ir` (`parent_span_id`, `cause_lsn` landed in 37A)** plus **Stage 38A `--verdict --claims`** (sharing the single `Z3_solver_get_unsat_core`!):

| Pruned / Refactored Item | Verdict | Replacement |
| --- | --- | --- |
| **Cloud IaC Exporters (`.OpenTofu`/`.K8s`/AWS IAM/Keycloak JSON)** | **PRUNED ❌** | Read-only `goose query topology --format=json` consumed by real OpenTofu/Helm/Podman. |
| **Bespoke `#system` Generic-Struct DSL** | **SUBSUMED ❌** | Stage 34C **3-Level `app::wire` Ladder** (`#platform` sugar → explicit `app::wire([...], BUILD_MODE)` → manual `fn main()`) + `effects<F>()` + `sealed` caps. |
| **Custom `#choreo` Syntax (`T@loc`, `~>`)** | **PRUNED ❌** | Violated 4-sigil `@` rule; Stage 32D `match state, msg` + `@spec` + VOPR is cleaner under crashes/timeouts. |
| **Bespoke Darklang Web IDE (`goose preview`)** | **PRUNED ❌** | Keep `goose lsp` `<1 ms` badges in standard editors + user-space `tools/doc_serve.goose` + `gfork_dash.goose`. |
| **Autonomous `egraph` Physical Engine Selection** | **DOWNGRADED ❌** | Keep `egraph.goose` strictly on Stage 35B `#query`/`#policy` optimization + read-only `goose query storage-hints` advisor (`decl_field_access`). |

### Lean Phase 38 Delivery Table (Synced With [future_plan_phases37_plus.md](future_plan_phases37_plus.md))

| Stage | Deliverables | Est. LOC | Primary Payoff |
| --- | --- | --- | --- |
| **Stages 34A1–37A (Promoted ✅)** | Stage 34A1 (`#insert(whole_program)`, `trace_ir`, `config`), **Stage 34C Core Hardening** (8 soundness/DX fixes, `<5 ms` comptime, `<45 ms` dev, `BUILD_MODE`, 3-Level `app::wire`), **35B** `egraph.goose` relational/cost ops, **36B** transitive `effects<F>()` (Axiom A3), **37A** `SimS3` + causal `trace_ir` (`parent_span_id`/`cause_lsn`). | ~450 C++ + ~625 Goose | Rock-solid 5-Axiom Core + Jai-class comptime + deterministic S3/disk/net VOPR foundation. |
| **38A — Fault-Recovery `--spec-audit`, Proof-Carrying `--verdict --claims` & Unified `@law`** | Single `Z3_solver_get_unsat_core` (~45 C++) powering BOTH fault-recovery `--spec-audit` (mutation + `@sometimes` post-fault recovery reachability + `--check-coverage`) AND `--verdict --claims` (~270 C++ BCE dual-Farkas + ~180 Goose `tools/verify_claims.goose`) + `@law` dispatcher (Z3 → `--contracts-prop` 96-step shrinker). | ~315 C++ + ~450 Goose | Rejects vacuous specs/dead recovery paths, proves BCE/Z3 sound independently, and unifies algebraic/domain laws. |
| **38B — `decl_field_access`, Sharpened 3-Tier `@scenario` (`ChaosDriver` + `BudgetSnapshot` + `#extract`) & Advisors** | `decl_field_access` (21st SoA table, ~50 C++), 3-tier `@scenario` over single `Model` protocol (`@spec`+`abs()` → VOPR/`SimS3`/Porcupine/Elle → live `TraceMonitor`) with `ChaosDriver` fault/clock verbs & `BudgetSnapshot` RTO/RTT assertions, lightweight `#vocab` check (~30 LOC), read-only `topology`/`storage-hints` queries. | ~50 C++ + ~470 Goose | Unifies requirements, formal proofs, real distributed chaos/SLA testing, and agent dictionaries with zero model duplication. |
| **38C — Living `#doc"""..."""`, `tools/doc_serve.goose` & Enriched Evidence Bundles** | Symbol-checked `#doc"""..."""` (0 bytes in `--release`, Given/When/Then `@scenario` renderer + Mermaid diagrams) served by `tools/doc_serve.goose` + enriched Compliance Evidence Bundles. | ~150 Goose (**0 C++**) | Zero-rot compiler-checked documentation & auditor-verifiable proof bundles over plain `.goose` files in git. |

---

## 8. Decision Verdict

- **Win/Cost Ratio**: **Maximized** by fixing the **situative core seams first in Stage 34C**, pruning the 5 fundamental local-minimum traps, sharing ONE `Z3_solver_get_unsat_core` across `--spec-audit` and `--verdict --claims`, and sharpening `@scenario` with `ChaosDriver` + `BudgetSnapshot` + `SimS3` — converging Phase 38 to **~365 LOC C++ + ~1,030–1,100 LOC pure Goose** over the **5-Axiom Core**, tracked in [future_plan_phases37_plus.md](future_plan_phases37_plus.md).
