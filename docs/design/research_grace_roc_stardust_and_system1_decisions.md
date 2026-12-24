# Research: Fall-from-Grace, Roc Typed JSON, Stardust DUST & System-1 Decision Models (Jev / Clef) — Pit-of-Success DX, Gap-Finding Path & Phase 37–40+ Synergies

> [!NOTE]
> **Implementation Feedback (`HEAD d5ec7774`, 2026-12-20)**: Strict `json::decode<T>`/`encode<T>` shipped in 37A (`907b3001`) and `packages/gfork_decide/` shipped in Stage `40D` (`85cb3d1e`, 1,500 LOC). **Actual shipped API vs. early sketch**: uses `init_from_env(dec)` reading `GFORK_DECIDE_URL` (`gfork_decide.goose:242`, not `CLEF_URL`/`JEV_URL`), fixed `SCHEMA_{NOUL,CHOICE,SCORE}_PRE` + custom open-addressed hot cache (not `json_schema_of<T>`/`ApprovedPiiEndpoint`/`GforkKV`). Live counts: `stdlib/` 97 files, `docs/agents.md` 101/110. POD `ParsedFlat` hot-cache speedup (`2.5–3×`), calibrated `B1` threshold (`1.815`), & `decide_tier0` are folded into Phase `43A`/`43B`.

> **Date**: 2026-12-16 *(3-Agent Adversarial Synthesis: Frontier Explorer, Pragmatic Tinkerer, Architecture & Safety Challenger + Judge Adjudication)*  
> **Guardrails**: **5-Axiom Core** · **0 new reserved keywords** · **`docs/agents.md` ≤ 110 lines** *(live: 95/110)* · **Pristine `stdlib/`** *(live: 84 files, net-negative LOC)* · **0% hot-path tax when unused** · **Conflict-free upstream `aardappel/goose` merges**  
> **Companion Blueprints**: [Phases 37–40+ Future Roadmap](future_plan_phases37_plus.md) · [Frontier ML, Probabilistic, RLVR & Phase 40 Map](research_frontier_ml_probabilistic_rlvr_and_llm_outer_loop.md) · [Hermetic `#synth`, SLMs, Futamura & Eshkol Synergies](research_hermetic_synth_slms_non_llm_and_eshkol_synergies.md) · [Type-System, `soa` Aliasing & Trap-Closure](research_type_system_axes_views_linear_regions.md)

---

## 1. Executive Synthesis & Ground-Truth Findings

Auditing **Fall-from-Grace** (`Gabriella439/grace`, `trygrace.dev`), **Roc** (`Json.parse` / `Decode.fromBytes`), **Stardust** (`stardustdb.com` / DUST), and late-2026 **System-1 Decision Models** (**Jev** by TypeSafe AI [Sep 2026] & **Clef / Clef-Flash / Clef 2** by Cloudflare [Oct 2026, Apache 2.0 Qwen backbone, Jev API-compatible]) against the live Gfork codebase yields three decisive conclusions:

1. **~70% of the static substrate is already live in Gfork**: `stdlib/dust.goose` (701 LOC, SWAR DUST + lossless JSON↔DUST), `stdlib/derive.goose` (136 LOC), `stdlib/json.goose` (`scan_structural_simd` `:302`, `skip_container_simd` `:376`), `const for <N, A, Ty> in fields<T>` & `variants<E>` (`src/typecheck_expansion.h:652-679`), `holds_note<T, "secret"|"pii">`, `effects<F>()` (`src/purity.h`), `BLAKE3 CAS` (`src/cas.h`), and `gfork_core::snap_as_of` (`:1668`) + `trace_ir` already exist.
2. **The category-creating moat is NOT row polymorphism or compile-time `import prompt`**—it is **Typed Probabilistic Decision Schemas (`Decision<T>`) over non-autoregressive System-1 models (`noul`/`choice`/`score`, ~38–39 ms prefill-only, 0 text tokens)** fused directly into Gfork's **Phase 40A (`CRC`/`DtACI`/`BwK`) + Phase 40C (`packages/gfork_prism/` Conformal IMDPs)**, cached at `~150 ns` in `GforkKV` and VOPR-fuzzed across 100k adversarial seeds in `~5 ms`.
3. **Two live security/correctness defects & 4 boilerplate sharp edges** exist right now in `stdlib/json.goose` + `stdlib/derive.goose` (missing `#requires !holds_note<T, "secret">` on JSON encode; silent missing-field / unknown-key skipping on decode; missing `u8[]&`, full `u64`, escaped keys, and 2-line per-type opt-in boilerplate). Fixing them in **Phase 37A** is **net-negative LOC** across the repo and establishes the **Pit-of-Success** default DX for Phases 37–40.

---

## 2. Comparative Architecture Matrix & Judge Rulings

| External Anchor | Core Mechanism | Live Gfork Seam (`file:line`) | Judge Ruling |
| :--- | :--- | :--- | :--- |
| **Fall-from-Grace** (`Gabriella439/grace`) | Dunfield–Krishnaswami bidirectional row-polymorphic type→JSON-Schema inference; `import prompt{ ... }` code synthesis; interleaved eval; `Key` type | `holds_note<T, "secret">` (`typecheck_expansion.h:470`), `effects<F>()` (`purity.h`), Stage 37A `SecretBytes`, Stage 38B `decl_field_access`, Stage 40B `gfork_evolve` | **REJECT** C++ row polymorphism, `prompt` keyword, & compile-time `import prompt` (RCE/non-determinism). **ADOPT** pure-Goose `decide::json_schema_of<T>()` + `///`-scoped `doc_of` + 38B `decl_field_access` unread-field advisor/opt-in pruning + offline `--spec-lock`ed `synth` ($N=1$ in 40B `gfork_evolve`). |
| **Roc** (`roc-lang`) | Structural records/tag unions + compiler-specialized `Json.parse` / `Decode.fromBytes` returning `Result T Err` | `stdlib/derive.goose:40-136`, `stdlib/json.goose:1156-1277` (already monomorphized via `fields<T>`/`variants<E>`!) | **REJECT** structural records/tag unions in C++ (breaks nominal C-ABI, SoA, BCE, Z3, `--claims`). **ADOPT** zero-boilerplate `const if is_struct<T>/is_enum<T>` dispatch + **strict-by-default** `json::decode<T>` in **Phase 37A** (**0 C++ LOC, net-negative repo LOC**). |
| **Stardust** (`stardustdb.com` / DUST) | Homoiconic JSON/RON AST ("code is data"); queries & mutations reified as time-travelable data | `stdlib/dust.goose:1-701` (already live!), `stdlib/gfork_query.goose:342`, `gfork_core::snap_as_of` (`:1668`), `stdlib/trace_ir.goose` | **REJECT** runtime JSON/DUST AST code interpreter (destroys `-O3`/SIMD/BCE/Z3/`#policy`). **ADOPT** read-only `.rodata` DUST/JSON `QueryPlan` & Decision DAG reification into `trace_ir` + `gfork_dash` `snap_as_of` replay (**Phase 38B**, 0 ns hot-path cost). |
| **System-1 Models** (**Jev** Sep 2026 / **Clef & Clef-Flash** Oct 2026 Apache 2.0) | Prefill-only parallel evaluation (~38–39 ms, 0 output tokens, multimodal in Clef) with RLCD calibrated `noul` / `choice` / `score` probabilities | 37A `http_client` + `CancelCtx` + `CircuitBreaker` + `SecretBytes`; 34B `GforkKV` + `SingleFlight`; 39C/40A `DtACI`/`CRC`/`BwK`; 40C `gfork_prism` Conformal IMDPs | **ADOPT** in demand-gated **Phase 40 opt-in `packages/gfork_decide/`** (**0 C++ LOC, 0 `stdlib/` files**) behind a vendor-neutral `<B>` `DecisionBackend`, adversarial `SimDecisionModel` VOPR, and **5 Hardened Safety Contracts**. |

### 2.1 Original Fall-from-Grace Ideas — Settled Phase 37–40+ Placement & Cross-Phase Synergies

| # | Original Grace Idea | Gfork Transformation (Hardened Architecture) | Exact Plan Placement | Cross-Phase Ties & Synergies |
| :-: | :--- | :--- | :--- | :--- |
| **1** | **`Key` type** (preventing API keys/secrets from leaking into outputs or logs) | **Superseded & generalized** into `sealed linear SecretBytes` (`@secret`) + transitive `holds_note<T, "secret"\|"pii">` + 3-tier constant-time (`ct_cswap` / `ct_sort` / `goose asm --ct` / `dudect`). | **Stage 37A** (`stdlib/secret.goose`, `json::encode<T>` secret-block) + **Stage 37B** (GDPR `.Forever` `merkle_log` + Pattern #7) | Blocks secret/PII leaks across `json`, `log`, `trace_ir`, `merkle_log`, **Stage 37B Pattern #7 (`Automind`/`Universalis` Agent Plan Sandbox)**, and **Stage 40A-2 `gfork_decide`** (0 C++ `Key` primitive needed). |
| **2** | **Type-Driven JSON & Schema Inference** (types automatically drive JSON parsing + JSON Schema for LLMs) | **Nominal, zero-boilerplate, strict-by-default** `json::decode<T>`/`encode<T>` (`const for fields<T>`/`variants<E>` + len/byte1 jump table + `skip_container_simd`, 2–4× faster) + pure-Goose `decide::json_schema_of<T>()` & `.rodata` pre-baked `SCHEMA_PREFIX` (`<200 ns`). *(Rejected C++ bidirectional row polymorphism to protect C-ABI, `soa`, GPU, BCE, & Z3.)* | **Stage 37A** (`stdlib/json.goose` + `derive.goose`) → **Stage 38B** (`///` `doc_of` + `SVariant.notes` `#json`, CAS-hashed) → **Stage 40A-2** (`packages/gfork_decide/`) | One CAS-sound metadata convention (`///` + `#json`) drives **5 consumers**: `json::decode<T>`, `cli.goose --help`, **Stage 38C `#doc`**, **Stage 40A-2 Jev/Clef `noul`/`choice`/`score`**, and **Stage 38A `SStruct::invariants`** auto min/max bounds. |
| **3** | **Row-Polymorphic Unused-Field Awareness** (tracking which record fields are actually read) | Replaced HM row polymorphism with **Stage 38B `decl_field_access`** (21st flat SoA reflection table, ~50 C++ LOC) exposed as a compile-time advisor (`goose query decide-hints`) or explicit opt-in `prune_unused = true` (never silently mutating wire schemas or calibration). | **Stage 38B** (`src/comptime_reflect.h`) → **Stage 40A-2** (`packages/gfork_decide/`) | One 50-LOC table simultaneously powers `#query` read-sets, Hot/Cold `soa` split hints, Cozy `#index` hints, repo-wide `checks::unused_fields()`, and `Decision<T>` prompt pruning. |
| **4** | **First-Class `prompt{ ... }` as Typed Value Evaluation** (calling an LLM inline for a typed value) | **Split into two disciplined layers**: Runtime prefill-only **System-1 `Decision<T>`** (`noul`/`choice`/`score`, 0 text tokens) fronted by **Futamura Tier-0 `.rodata` residual classifiers (`14 ns`, 81.75% auto-resolved in E3)** + `GforkKV` cache (`150 ns`) + `CRC`/`BwK` escalation + 5 safety contracts + `SimDecisionModel` VOPR. Strictly Layer-2 Statistical — never gates Z3 / `#policy` / auth / ledger invariants. | **Stage 40A-1** (`gfork_opt` `bandit`/`cascade` `CRC`) → **Stage 40A-2** (`packages/gfork_decide/`) → **Stage 40C** (`packages/gfork_prism/` Conformal IMDPs) | Connects straight into **Stage 39C/40A `CRC`/`DtACI`**, **Stage 37A `http_client`/`CircuitBreaker`/`SecretBytes`**, and **Stage 40C `gfork_prism`** proving quantitative tail risk ($P(\text{bad System-1 action}) \le 10^{-6}$) over empirical confusion intervals. |
| **5** | **`import prompt{ ... }` Code Synthesis** (prompting an LLM to synthesize typed code) | **Reincarnated safely as 0-C++ Hermetic Offline `synth`** (never running HTTP/LLM calls inside `goose build`/`check`/`#run`!). Strict priority ladder: **Stage-0 pure symbolic** (`Z3`+`egraph` CSR, `<10 ms`, 0% hallucination) → **Futamura 2nd-Projection** (1 frontier call writes a deterministic `#insert #run` cogen, `24.28 GB/s` in E2) → **Flat (`depth = 1`, leaf-only, `Spec/Impl < 0.3×`) `gfork.synth.lock`** (`#import_file` + `#insert #run synth::splice` + `//#line` + `--eject`, 0 C++ LOC, E5 proven). | **Stage 38A** (`--spec-lock` + F5 + `--verdict --claims` `ADR-0061` replay) → **Stage 40B** (`packages/gfork_evolve/`) | Model-agnostic OpenAI-compat seam (`llama-server` 3B/4B, CPU `BitNet 2B4T`, Diffusion FIM, or *Minions*), amplified by **Stage 36B `goose fix`/`explain`/`query`** + **Stage 34B `@verify::shadow`** + **Stage 39C `GforkOpt` MF-MOBO** (deterministic metrics only) + **Stage 37B Pattern #7 (`Automind`/`Universalis` Plan Sandbox)**. |
| **6** | **Interleaved HTTP / GitHub / Effectful Evaluation** (remote fetches mixed into typechecking/eval) | **Permanently rejected** inside the compiler; replaced by **Axiom A3 `effects<F>()`** (`EF_NET \| EF_BLOCKING` quarantine) + **Stage 37A `http_client`/`SafeExternalUrl`/`CancelCtx`/`CircuitBreaker`** + **Stage 37B Pattern #7 (`Automind`/`Universalis` Lethal-Trifecta Sandbox)**. | **Stage 36B** (live) + **Stage 37A/B** | Guarantees zero-trust effect boundaries, deterministic `goose sim` VOPR replay, and compile-time blocking of SSRF, exfiltration, and hot-loop blocking. |
| **7** | **Inspectable / Live Playgrounds (`trygrace.dev`)** | Replaced cloud/runtime AST interpreter with **Stage 38B read-only `.rodata` DUST/JSON `QueryPlan`** (in `trace_ir` + `gfork_dash` `snap_as_of`) + **Stage 38C `#doc` + `tools/doc_serve.goose` embedding `<350 KiB` `tlc.wasm`** + **`<120 KiB` `verify_claims.wasm`**. | **Stage 38B–38C** | Zero-backend in-browser formal verification and time-travel plan inspection with **0 ns `--release` hot-path tax**. |

---

## 3. Pit-of-Success Default DX (Zero Config, Sensible Defaults, Safe by Construction)

The default path MUST be the safest, shortest, most refactor-friendly path—advanced knobs stay opt-in, never required:

### 3.1 ONE-Way Strict Typed JSON & DUST (Phase 37A — `stdlib/json.goose` + `stdlib/derive.goose`, 2–4× Faster!)
- **ONE canonical API (deleting 5 overlapping paths without breaking `dust::read`!)**: `json::encode<T>(out, val)` & `json::decode<T>(bytes, out, strict = true, skip_unknown = false)` work on **any** `struct` or `enum` immediately via `const if is_struct<T> / is_enum<T>` dispatch + `derive::read_struct_strict` (keeping `derive::read_struct` / `dust::read` / `json::read` 100% backward-compatible with `test/stdlib/stdlib_dust.goose:335`, avoiding catch-all `::read_value<F, T>` overload collisions, and supporting growable `E[>..]` structs without `default<E>()`'s fixed-size trap!).
- **Three live perf-on-the-floor wins recovered simultaneously**:
  1. Compile-time **`key.len` + first-byte jump dispatch** replacing O($F$) linear string compares in `read_struct` (**2–4× faster decode**!),
  2. **Compile-time literal `,"field":` key emission** inside `json::encode<T>` (eliminating runtime `format_key` escape-scanning & deleting duplicate `json::write_obj` — **1.5–2× faster encode**!),
  3. Wiring `skip_unknown = true` directly to 4+ GB/s AVX2+`clmul64` `skip_container_simd` (`json.goose:376`) instead of scalar `json::skip`!
- **Strict-by-default decoding (fail-closed)**:
  - Fields *without* a Goose default (`!has_default<A>`) are **automatically required** (tracked via compile-time bitmask—missing field returns `false` + 32-deep JSON path diagnostic, never silently zero-initialized!).
  - Fields *with* a Goose default (`field: i64 = 10`) are **automatically optional** and fall back to their declared default.
  - **Unknown keys are rejected by default** (hardening OIDC/JWKS, S3, and AI responses against drift/spoofing); callers opt *out* explicitly with `skip_unknown = true`.
- **Secret-safe by default**: `json::encode<T>` / `write<T>` statically fails to compile if `holds_note<T, "secret">` is true—making accidental `SecretBytes` serialization impossible with zero runtime checks.

### 3.2 Write-Once Refactorable Reflection (Phase 38A–B — ~55 C++ LOC, 0 New Keywords, BLAKE3 CAS-Sound)
- **ONE metadata convention**: Explicit **`///` doc comments** (`doc_of<A|T|V>`, keeping ordinary `//` developer comments strictly private & 0-recompile invariant!) for all human/model descriptions (0 `#desc`/`#rubric` proliferation!) and `#json("wire_name")` for the 5% wire-rename refactor case on fields & `SVariant::notes` — both wired into `src/ast_hash.h` so Stage 36A BLAKE3 CAS stays 100% sound with 0 stale cache hits — driving 4 consumers from one source of truth:
  1. `json::decode<T>` / `json::encode<T>` (wire renames) & `decide::json_schema_of<T>()` (Draft 2020-12 `"description"` in `packages/gfork_decide/`),
  2. `stdlib/cli.goose` (automatic `--help` flag descriptions),
  3. Phase 38C `#doc` (living documentation),
  4. Phase 40A-2 `decide::schema_of<T>()` (Jev/Clef `noul`/`choice`/`score` question & option rubrics).
- **Refactoring synergy**: Renaming an internal field/variant via `goose lsp` propagates cleanly everywhere, OR pinning `#json("old_wire")` on a field or enum variant lets you refactor internal Goose identifiers freely with 100% wire compatibility.

### 3.3 Zero-Config System-1 Decisions (Phase 40A-2 — Opt-In `packages/gfork_decide/`, Share-Nothing Handle)
- **One-line handle + Pit-of-Success API (zero hidden process globals!)**:
  ```goose
  // Explicit share-nothing client (auto-reads CLEF_URL/JEV_URL, or `decide::from_sim(sim)` in goose sim!)
  let dec = decide::from_env();
  defer decide::close(dec);
  // Uses `///` doc comments as rubrics; maps bool->noul, unit enum->choice, Score<1,5>->score.
  let res = decide::eval<TriageDecision>(dec, ticket_ctx, fallback = TriageDecision::default_safe());
  ```
- **Sensible defaults baked in automatically (0 config files needed, 0 hidden global mutexes)**:
  - **Pre-Baked `.rodata` Request Templates (<200 ns request assembly!)**: Bake the static JSON schema prefix/suffix directly into `.rodata` at `#run` (`out.append(SCHEMA_PREFIX); json::encode(out, state); out.append(SCHEMA_SUFFIX)` — zero per-call schema serialization & 100% KV-prefix cache friendly on Clef/Jev servers!), with Stage 38B `decl_field_access` unread-field checks exposed as a compile-time advisor `goose query decide-hints` or explicit opt-in `prune_unused = true`—never silently mutating wire schemas or shifting calibration when a caller adds/removes a log line!
  - **Privacy**: Compile error if `holds_note<Ctx, "secret">`; default-deny `holds_note<Ctx, "pii">` unless passing an explicit `sealed struct ApprovedPiiEndpoint` capability.
  - **Effects**: Carries `EF_NET | EF_BLOCKING` automatically—`checks::forbid_blocking_in_handlers` and `forbid_os_io_in_sim` catch misuse at compile time.
  - **Cache + Resilience + Calibration**: Each worker-local `DecisionClient<B>` owns its `GforkKV` AVX2-BLAKE3 decision cache (`~150 ns` hit) + `SingleFlight` coalescing, default `CancelCtx` `MonoNs` deadline (`250 ms`), `@spec CircuitBreaker`, `SafeExternalUrl`, finite `[0,1]`/simplex validation, and Stage 40A-1 `CRC` abstention ($\alpha = 0.05$) falling back cleanly to `fallback` (or escalating to System-2 via `decide::cascade<T>`).

---

## 4. Pre-Materialization Synergy & Gap-Finding Path (Bloat-Minimization & Net-Negative-LOC Ledger)

### 4.1 Exact Live Codebase Gaps (`G-R1`–`G-R5`) & Cross-Phase Reuse
| Gap | Live Codebase Seam (`file:line`) | Minimal Fix | Phase | Cross-Phase Reuse & Bloat Deleted |
| :--- | :--- | :--- | :--- | :--- |
| **G-R1** | `stdlib/json.goose:1011, 1203, 1217, 1225-1228` & `stdlib/derive.goose:10-53, 90` | Zero-boilerplate `const if is_struct/is_enum` dispatch inside `json::decode<T>`/`encode<T>` (keeping `derive::read_struct`/`dust::read`/`json::read` backward-compatible with `stdlib_dust.goose:335`, avoiding catch-all `::read_value<F, T>` overload collisions, & supporting growable `E[>..]` structs without `default<E>()`); `#requires !holds_note<T, "secret">`; strict required-field bitmask (`!has_default<A>`) + unknown-key rejection (`read_struct_strict`, optional `skip_unknown = true` via `skip_container_simd`); `u8[]&` + full-range `u64` + escaped keys + 32-deep path stack (`~120–160 Goose LOC`, **0 C++**). | **37A** | **Net-negative LOC**: deletes ~50 LOC duplicate `read_json_field` (`stdlib/config.goose:103-153`), ~150 LOC manual parsers & brace scanner (`packages/gfork_tla/{audit,core,shrink}.goose`), manual `conduit.goose:199-220`, and prevents ~200–300 LOC of manual JSON parsing in 37A/B `s3.goose` & `oidc.goose`! |
| **G-R2** | `src/lexer.h:479`, `src/ast.h:586, 2182, 2216, 2227`, `src/typecheck_expansion.h:419-450` & `src/ast_hash.h:838-890` | Expose explicit **`///` doc comments** (leaving `//` private so internal comments never leak!) as compile-time `StrLit` via `Q_DOC_OF` (`doc_of<A\|T\|V>`) and hash `Q_DOC_OF`'s resolved `StrLit` in `src/ast_hash.h` (keeping Stage 36A BLAKE3 CAS sound & `//` comments 0-recompile invariant; **~30 C++ LOC**, 0 new keywords). | **38A/B** | Eliminates duplicate `#desc("...")` annotations across `cli.goose`, `decide::json_schema_of<T>`, `#doc` (38C), and `decide::schema_of<T>` (40A-2). |
| **G-R3** | `src/ast.h:2213-2219`, `src/typecheck_expansion.h:410-415`, `src/comptime.h:361-365` & `src/ast_hash.h:876+` | Add `vector<Note> notes;` to `SVariant`, parse leading `#notes` on enum variants, add `TY_VARIANT` branch in `find_notes`, emit variant notes in `DT_NOTE`, and hash `v.notes` in `AstSemanticHasher::HashEnum` (**~25 C++ LOC**, 0 new keywords). | **38A/B** | Enables CAS-sound `#json("wire_name")` on enum variants inside `const for <N, V> in variants<E>` (1 metadata note for wire renames; `///` handles rubrics — critical for OIDC/JSON enums & Clef `choice` refactoring safety). |
| **G-R4** | `stdlib/gfork_query.goose:342-357` (`PLAN_OP: u8`) | Emit `.rodata` DUST/JSON `QueryPlan` alongside `QueryReadSet` and log `plan_hash` in `trace_ir` + `gfork_dash` `snap_as_of` (**~70–100 Goose LOC**, 0 C++). | **38B** | Unifies compile-time `EXPLAIN` plan-regression CI diffs, `gfork_dash` time-travel replay, 38B `storage-hints`, and 38C `#doc` diagrams. |
| **G-R5** | `src/ast.h:2199` vs `src/comptime.h:352-356` *(already budgeted in 38A `--spec-lock`)* & `decl_field_access` *(already budgeted in 38B)* | Reuse `SStruct::invariants` in `DT_CLAUSE` for auto schema min/max bounds; reuse 38B `decl_field_access` for Grace-style **advisory (`goose query decide-hints`) / explicit opt-in (`prune_unused = true`)** unread-field pruning in `Decision<T>` (**0 extra C++ LOC**). | **38A/B → 40** | Zero duplicate compiler plumbing: unlocks Grace's unused-field insights without HM row polymorphism or silent calibration-shifting schema mutation! |

### 4.2 Bloat-Minimization & Full Budget Reuse Map (0 Duplicate Systems)
- **Zero new `stdlib/` files**: All 37A hardening lives inside existing `stdlib/json.goose` + `stdlib/derive.goose` (while deleting duplicate parsers across `config.goose`, `conduit.goose`, and `packages/gfork_tla/`).
- **100% opt-in isolation for AI orchestration**: `packages/gfork_decide/` (~450–650 Goose LOC, **0 C++ LOC**, **0 `docs/agents.md` lines**) rides entirely on already-built/planned pillars:
  - `BLAKE3` (`stdlib/blake3.goose`) → schema + canonical input cache keys;
  - `effects<F>()` (`src/purity.h`) → `Net|Blocking` quarantine & pure schema emission;
  - `SecretBytes` + `holds_note<T, "secret"|"pii">` (34A/37A) → replaces Grace's `Key` type;
  - `http_client` + `CancelCtx` + `CircuitBreaker` + `SafeExternalUrl` + UDS/SHM `PageBuf` (37A) → zero-copy remote/local Clef/Jev transport;
  - `GforkKV` + `SingleFlight` (34B) → `~150 ns` content-addressed decision cache;
  - `CRC` (`cascade.goose`) + `BwK` (`bandit.goose`) + `DtACI` (39C/40A) → 3-tier verified cascade (Tier-0 `<1 µs` rules → Tier-1 `~38 ms` Clef/Jev → Tier-2 System-2 LLM);
  - `gfork_evolve` (40B) → offline `synth` ($N=1$) with `--spec-lock` + `synth.lock.json`;
  - `gfork_prism` (40C) → Conformal IMDP end-to-end quantitative tail-risk proofs ($P(\text{bad outcome}) \le 10^{-6}$).

---

## 5. The 5 Hardened Safety Contracts & Permanent Kill List

### Mandatory Safety Contracts (Baked Into `packages/gfork_decide/` by Construction)
1. **Compile-time privacy**: `#requires !holds_note<StateT, "secret">` (hard error) + default-deny `#requires !holds_note<StateT, "pii">` unless explicit `ApprovedPiiEndpoint` witness.
2. **Effect quarantine**: `EF_NET | EF_BLOCKING` statically blocks inline hot-loop or `goose sim` calls.
3. **Fail-closed strict decode**: `json::read_strict<T>` + finite `[0,1]` / simplex sum validation.
4. **2-Layer Epistemic + Resilience envelope**: System-1 probabilities stay strictly **Layer-2 Statistical** (never minting `VerifiedViewer`, satisfying `#policy`, or signing financial mutations), wrapped in `DtACI`/`CRC` abstention + mandatory compile-time `fallback` + `CancelCtx` + `@spec CircuitBreaker` + `SafeExternalUrl`.
5. **Vendor-neutral VOPR**: Generic `<B>` `DecisionBackend` (Jev / Cloudflare Clef & Clef-2 / self-hosted vLLM-Clef) + deterministic **`SimDecisionModel`** injecting timeouts, 429/500 storms, **+0.35 calibration drift**, and **prompt-injection label flips** across 100k `goose sim` seeds.

### Permanent Kill List (Explicitly Pruned)
- ❌ **C++ bidirectional row polymorphism & Roc structural records/tag unions** (`src/*.h`).
- ❌ **Compile-time `import prompt{ ... }` & interleaved HTTP/GitHub/LLM eval** inside `goose build`/`check`/`#run`.
- ❌ **Built-in compiler `Key` type** (superseded by Stage 37A `SecretBytes`).
- ❌ **Runtime JSON/DUST AST ("code-is-data") query/mutation interpreter**.
- ❌ **Vendor-specific Jev/Clef SDKs in `stdlib/` or compiler**.
- ❌ **Raw System-1 probabilities gating Z3 / `#policy` / auth / ledger invariants**.
