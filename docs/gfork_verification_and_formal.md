# Gfork Verification & Formal Methods Reference

> **Status**: Authoritative reference through **Phase 31D** (linear/sealed invariant types, Z3 SMT + k-induction + Spacer CHC, `--verdict` `surviving_traps` + SARIF, `--audit --format=json`, `--profile checked`, native Goose `@spec` + live LSP badges, `tla2goose --lift`, embedded TLA+/PlusCal suite, and verified `#gpu::kernel` + **94.9 Mstates/s** GPU-resident Exact Frontier BFS).
> **Standing Maintenance Rule**: Whenever a phase adds, modifies, or prunes any verification type, `@` annotation, static proof pass, simulation API, or TLA+ tool capability, this document **must** be updated in the same commit.
> **Companion Guides**: [Agent Guide](agents.md) · [llms.txt](llms.txt) · [CLI Flags & Env Reference](gfork_cli_flags.md) · [Comptime Capabilities](gfork_comptime.md) · [Mk-Lang Synergy & Pruning Audit](design/research_mk_lang_synergies.md) · [Phases 31+ Roadmap](design/followup_plan_phases31_plus.md)

---

## 1. The 90/10 Verification Ladder

Gfork layers formal methods from **0 ms compile-time type guarantees** up to **unbounded SMT proofs** and **exhaustive TLA+ model checking** so teams pay only for the assurance tier they need:

| Tier | Tools Used | Typical Latency | What It Proves / Catches |
| --- | --- | --- | --- |
| **Tier 0 — Always-On Type Safety (90% Default)** | `linear`, `sealed struct` (0-byte witness), `sealed struct ... invariant P`, `checkfree`, `pure fn`, BCE + Z3 contract elision, `goose lsp` `<1 ms` badges | **0–50 ms** | Zero resource/buffer/socket leaks, zero forged capabilities, invariant preservation across all mutations, bounds-check elision. |
| **Tier 1 — Fast CI Gate (90% CI)** | `goose test`, `goose check --verdict --format=sarif --audit-policy ...`, `goose sim --seed 1 --verify-tla ...`, `test/tla_ci.goose` | **1–10 s** | Contract soundness, `@monoid`/algebraic laws, GPU abortfree+race-free, TCB/FFI boundary policy, deterministic simulation + TLA+ trace conformance. |
| **Tier 2 — Deep Formal & Chaos Sign-Off (10% Specialized)** | `--contracts=prove`, `--z3-bounds=hot`, `--contracts-mutate`, `--contracts-prop --repeat 100`, `--tla-prove` (4-stage Z3), `tlc`/`tla2goose --exact --por --check-coverage` | **Seconds to overnight** | Unbounded safety proofs (k-induction + Spacer CHC), zero-collision exact BFS, vacuity/mutation coverage, deep property shrinking & multi-seed chaos runs. |

---

## 2. Verification Types & Language Constructs

All verification constructs reuse Goose's core type system with **0 new reserved keywords** (contextual `invariant`, `linear`, `sealed`, `trusted`, `checkfree`, `pure`, `requires`, `ensures`, `old`, `as!`):

| Construct | Syntax & Semantics | Wins | Cost |
| --- | --- | --- | --- |
| **`linear` types** | `linear struct RxLease { ... }`, `linear type WebRes = web_rt::Ctx&`, `linear File`/`Mmap`/`Child`/`sqlite::Tx`/`GpuBuf<T>`/`PendingUpload<T>`. Must be consumed exactly once along every control-flow path (including early returns & `?`). | Statically prevents resource leaks, double-closes, un-responded HTTP requests (`ResponsePort`), and mismatched DMA directions (`PendingUpload` vs `PendingDownload`) at **0 runtime bytes**. | Requires explicit disposal/consumption paths; cannot be silently dropped or cloned without an explicit API. |
| **`sealed struct` (0-byte witnesses)** | `sealed struct SafeHtmlWitness {}` (`#assert sizeof == 0`). Cannot be constructed via struct literals, `default<T>()`, `resize()`, or omitted fields outside its defining module. | Unforgeable compile-time proofs (`ValidUtf8Witness`, `SafeHtmlWitness`, `Synced`, `CoalescedLayout`, `ResponsePort`, `RxLease`) with **0 bytes** RAM/register overhead. | Must thread the witness value through function signatures (optimized away completely in C codegen). |
| **`sealed struct ... invariant P`** | `sealed struct TileView<T> invariant self.width <= self.stride { ... }`. 2-pass `sealed_precheck` + `broken_sealed` proves `P` on construction and after every mutating method (covering `-O1` inlined mutators, `defer`, `coro`, `StructUpdate`, recursive producers). | Type-level data invariants proved once at definition & mutation boundaries, then assumed everywhere `TileView<T>` is read (eliminates redundant defensive checks). | Mutators must re-establish `P` before returning or calling functions that observe `self`; non-linear invariants may fall back to runtime check unless proved. |
| **`trusted fn`** | Marks functions performing low-level/FFI/unsafe operations; explicitly tracked by `--audit`, `--audit-policy`, `--verdict`, and `decl_effects()`. | Quarantines unsafe islands so reviewers and CI policies can lock down the exact Trusted Computing Base (TCB). | Requires explicit allowlist entries when `--audit-policy` is enforced. |
| **`checkfree`** | Function qualifier guaranteeing no dynamic bounds/tag/overflow traps survive codegen (also accelerates LSP BCE by 3.5×). | Hard compile-time guarantee for ultra-hot kernels and real-time loops. | Compile error if BCE/Z3 cannot discharge every check in the function. |
| **`pure fn`** | No observable I/O, global mutation, or clock access; checked by `purity.h` and exposed in `decl_effects()`. | Required for Z3 law/contract reasoning, `@expect pure fn` caching, `--comptime-pure`, and GPU scalar helpers. | Cannot call impure logging or FFI helpers directly. |
| **`as!` (explicit narrowing escape)** | Explicit narrowing/unchecked cast counted in `--verdict` escape totals. | Makes every lossy cast auditable and grep-able rather than silent C truncation. | Adds visible noise when legitimately narrowing bitmasks (intentional friction). |

---

## 3. Contracts & `@`-Verification Annotations

Per Phase 31A, **`@` is reserved exclusively for verification, contracts, and formal properties**:

| Syntax | Semantics | Wins | Cost |
| --- | --- | --- | --- |
| **`requires` / `ensures` / `old(...)`** | Pre/postconditions on Goose functions (`fn f(x: i64) -> i64 requires x > 0 ensures result >= x`). Checked by Z3 SMT; proved checks are **elided to 0 runtime instructions**, unproved checks stay as runtime guards (or fail under `--contracts=prove`). | Executable documentation that simultaneously proves bugs impossible AND deletes redundant bounds/runtime checks. | Non-linear arithmetic or opaque loops may remain unproved (visible via `--contracts-report` and LSP `⚠ kept` badges). |
| **`extern fn` contracts** | `extern fn find_byte(...) ensures result >= -1 && result < len`. Consumed soundly by both Z3 (`ModularCall` with `all_req_ok` gating) and BCE (`ApplyExternEnsures`). | Lets Z3 & BCE reason *across* C/SIMD FFI boundaries (wired across `popcount`, `clz`, `ctz`, `find_byte`, `find_any`, `nibble_find16_raw`, `html::escape_scan`, `http::find_crlf`). | Trust boundary: `extern fn` postconditions are assumed about the C implementation (audited via `--audit`). |
| **`@monoid(id)` / `@associative` / `@commutative`** | Algebraic law annotations proved by Z3 SMT (`ast.proved_monoids[sp]`). | Automatically unlocks **coalesced grid-stride + sequential SMEM tree GPU reductions** (`83.2 GB/s`, **4.45×** vs naive) when Z3 proves commutativity, and order-preserving parallel tree reductions when only associative! | Requires pure binary operator within Z3's bitvector/int theory. |
| **`@must_use`** | Flags return values that must not be silently discarded (e.g., `sh"..."` `Cmd`, `Result`, error codes). Enforced by typecheck and `checks::must_use()`. | Eliminates silent ignored errors and dropped commands at 0 runtime cost. | Callers must explicitly discard with `_ = expr`. |
| **`@expect` / top-level `expect`** | Inline assertions and `@expect pure fn` self-tests executed in a batched, content-cached JIT pass (`--expects`, `goose test`, `goose sim`). | Zero-boilerplate co-located unit tests that cost ~0 ms when unchanged. | Evaluated at compile/test time; impure setup needs `goose test` entrypoints. |
| **`@sometimes`** | Reachability / anti-vacuity property in `stdlib/sim.goose` and TLA+ specs (`docs/design/{io_ring,gpu_stream}.tla`): fails if the interesting state *never* occurred. | Catches broken generators, impossible branches, and vacuous "everything passed because nothing ran" test suites. | Requires simulation or BFS to actually reach the marked scenario. |
| **`@spec::model` / `action` / `invariant` / `sometimes` / `temporal` / `refines`** *(Stage 31C, `stdlib/spec.goose`)* | Co-located native Goose formal models sharing host `sealed struct invariant` types, 0-collision structural BFS (`spec::verify_exact<M>` via ADL `::spec_step`/`::spec_inv`/`::spec_wit`/`::spec_temp`), O(V+E) CTL (`EF`/`AF`/`AG EF`) & LeadsTo (`P ~> Q`), zero-alloc in-memory `spec::TraceMonitor<M>`, Stage 2/3 `#check #run spec::check_annotations` (Z3 `REQUIRES`/`ENSURES` + optional `ct_wrap_fn` hooks), and live `goose lsp` inlay badges (`ct_badge_sym`). | Single-language locality (zero TLA+/JSON schema duplication), **12.3× faster** than `tlc --exact` on 716k-state `io_ring.tla` (`965 ms`), live IDE proof badges. | Bounded finite-state models unless paired with Z3 `requires`/`ensures` or `--tla-prove`. |
| **`@history` / `@deadline` / `@weight` / `@prob`** *(Phase 31B specs)* | Extended TLA+ temporal/probabilistic spec annotations: ghost history traces (`@history`), bounded response deadlines (`@deadline`), and DTMC transition weights/probabilities (`@weight`/`@prob`). | Expresses real-world SLAs, retry deadlines, and probabilistic reliability bounds directly in TLA+ without external PRISM/Alloy toolchains. | Increases state space when `@history` records unbounded auxiliary variables (keep ghost summaries finite). |

---

## 4. Static Proof Engines, Audit & Whole-Program Checks

| Pass / Engine | Implementation | Capabilities | Wins | Cost |
| --- | --- | --- | --- | --- |
| **BCE + Z3→BCE Closure** | `src/bce.h`, `src/z3prove.h` | Interval/dominator bounds-check elimination extended with Z3 proofs for `SliceExpr::nobc`, `B_POP`/`B_POP_N` (regular + SoA), field-rooted `s.arr[i]`/`s.arr.len`, trap-free `B_ASSERT`, flat-ref/slice `MayAlias` disjointness, and `--bce-hot` / `--z3-bounds=hot`. | Removes bounds checks from hot codecs, HTTP parsers, and SoA loops while staying 100% memory-safe. | `--z3-bounds` (all sites) is slow on huge files; use `--z3-bounds=hot` (90/10 default for hot loops). |
| **Z3 Bounded k-Induction & Spacer CHC** | `src/z3prove.h`, `src/tu_z3.cpp` | Bounded mutual k-induction (`k=2..4`) + isolated `Z3_context` Spacer CHC (`spacer.global=true`) loop invariant synthesis with intermediate-subexpression overflow proofs and `DryGuard` RAII. | Proves loop postconditions & invariants automatically without forcing users to write manual loop invariants. | Bounded by Z3 `rlimit`; non-linear loops gracefully fall back to runtime checks. |
| **Contract Mutation Testing (`--contracts-mutate`)** | `src/z3prove.h` | Flips operators in contracted functions and verifies whether `ensures`/invariants kill each mutant. | Proves specifications are tight and non-vacuous. | Expensive (multiplies Z3 queries); use on critical modules / nightly CI. |
| **`--verdict` (`text\|json\|sarif`)** | `src/z3prove.h`, `src/main.cpp` | Aggregates contracts, algebraic laws, BCE elisions, **deduplicated `surviving_traps`** (`bounds`, `div`, `overflow`, `assert`, `abort`), GPU `abortfree` proofs, and `extern`/`trusted`/`as!` escapes into one pass/fail report (valid SARIF 2.1.0). | Machine-auditable verification certificate + exact remaining runtime trap inventory (`goose/trap/*` SARIF notes) ready for GitHub Security / PR gates. | Runs full proof pipeline (~1–5 s on medium apps). |
| **`--audit` (`--format=json`) & `--audit-policy`** | `src/audit.h` | Walks reachable call graph for `extern fn` (symbol + `dylib`) and `trusted fn`, grouped by `stdlib`/`package`/`program`; `--format=json` includes `native_packages` (`c_sources`, `cmake_target`, content `c_hash`); enforces `allow`/`deny` policy rules. | Zero-setup FFI, unsafe, and native C supply-chain perimeter audit in CI (machine-readable JSON in 0 extra flags). | Negligible AST reachability walk (~1 ms). |
| **LSP `<1 ms` Proof & `@spec` Inlay Badges** | `src/lsp_features.h`, `src/ast.h` | Content-hashed cache (`$GOOSE_HOME/build/z3cache/verdicts/<hash>.txt`) of Z3 contract/monoid verdicts AND `@spec`/`#check` badges (`Ast::SaveSpecBadges()`) displayed live via `textDocument/inlayHint`. | Immediate formal feedback right inside the editor with zero typing lag. | Cache warms on first check of a changed function. |
| **Whole-Program `stdlib/checks.goose`** | `#check #run` (Stage 2/3) | Reusable static invariants: `must_use()`, `forbid_effects()`, `forbid_blocking_in_handlers()`, `max_coro_frame(bytes)`, `assert_layout(name, max_size, align)`, `api_diff(baseline)`, `must_use_queues()`, `mailbox_types()`, plus Stage-3 `trace_noted`, `fn_coverage`, `domain_mutant`. | Enforces architecture rules (e.g., "no blocking I/O in HTTP handlers", "coro frames ≤ 4 KiB") in pure Goose. | Runs post-typecheck as a `#check #run` pass (fast & cached; accelerate huge repos with `#comptime(native)`). |

---

## 5. Property Testing, Shrinking & Deterministic Simulation (`goose sim`)

| Tool / Module | Capabilities | Wins | Cost |
| --- | --- | --- | --- |
| **`--contracts-prop` + 96-step Shrinker** | Generates typed inputs satisfying `requires`, checks `ensures`/`invariant` at `-O0`, and shrinks any failure via 96-step binary/delta search with exact `--replay <seed>`. | Finds minimal counterexamples in seconds for complex functions beyond Z3's decidable fragment. | Cannot prove total absence of bugs; relies on generator distribution. |
| **`goose sim` + `stdlib/sim.goose`** | Deterministic PRNG (`init_seed`, `next_u64`, `next_range`), virtual event queue (`schedule`, `next_event`), fault injection (`inject_fault`), liveness/anti-vacuity probes (`check`, `verify_fired`, `sometimes`, `verify_sometimes`), deadline monitors (`monitor_expect`, `monitor_satisfy`, `verify_monitors`), and JSONL state tracing (`trace_record`, `trace_flush`). | TigerBeetle/FoundationDB-style deterministic simulation testing (DST) built straight into the language & CLI; 100% seed-reproducible. | Currently explores single seeds sequentially (Phase 33C adds systematic `--explore-schedules` + choice-vector replay). |
| **`web::entry_sim`** | Closed-loop in-memory HTTP simulation harness driving compiled `__web_dispatch` with `:memory:` SQLite, `sim::verify_fired`/`verify_sometimes`, and JSONL `--trace`. | Verifies all 15 Conduit/Fourneau routes deterministically without sockets, ports, or OS nondeterminism. | Tests application/router/DB logic rather than kernel TCP stack (complemented by live `io_ring.tla` + dragrace load tests). |

---

## 6. Embedded TLA+ & PlusCal Suite (Phase 31B Complete)

Gfork ships a zero-JVM, pure-Goose TLA+ toolchain (`tools/tla/`) achieving **93/94 exact external TLC parity** (with the 94th PlusCal spec handled by `pcal.goose`) at **11× (interp) to 116–814× (Tier-2 compiled)** the speed of Java TLC:

| Component | Capabilities | Wins | Cost |
| --- | --- | --- | --- |
| **`tools/tla/tlc.goose`** | Pure-Goose TLA+ interpreter: 256 state vars (`VMask`), `SYMMETRY`/`VIEW`/`CONSTRAINT`/`ALIAS`, `Bags`, `INSTANCE`, higher-order ops, `--exact` zero-collision BFS, `--por` ample-set POR, `--coverage`/`--check-coverage`, CTL, GPVW Büchi LTL, `@history`, `@deadline`, DTMC `@weight`/`@prob`, `--trace` v2, `--simulate`, `--emit-test`, `--format=text\|json\|sarif`. | Zero compile step; instant feedback on small/medium specs; **11.4× faster** than Java TLC. | ~10–35× slower than compiled Tier-2 on >500k-state models. |
| **`tools/tla/tla2goose.goose`** | Compiles TLA+ specs into Tier-2 flat-slot Goose/C parallel binaries (`SH_ATOM`/`SH_MASK`/`SH_ARR`, `pack64_fast`, owner-sharded lock-free BFS, flat worker RSS), plus `--prove`, `--chc`, `--contracts`, and **`--lift`** (automatic `.tla`+`.cfg`+PlusCal → typed native Goose `@spec` with `LiftEnv`, `l_assigned` tracking, bounds-checked `u64` bitmasks, and fail-closed `.cfg` guards). Supports `--exact`, `--por`, `--coverage`/`--check-coverage`, compiled `--trace` v2, JSON/SARIF. | **116–814× faster** than Java TLC; `--lift` on 716k-state `io_ring.tla` runs in **965 ms (`12.3×` vs `tlc --exact`, bit-exact)**; flat multi-worker RSS (`+6.3 MiB` for +7 workers). | Cold C compile takes ~2–6 s; `--lift` fails closed on `.cfg` `PROPERTIES`/`SYMMETRY`/`VIEW`/`POSTCONDITION` (use Tier-2 `tla2goose` or `tlc`). |
| **Thin `#check #run tla::check_file` / `check_inline`** *(Stage 31C, `stdlib/tla.goose`)* | Invokes `tlc --exact --format=json` (or `GOOSE_TLC_BIN`) from `#check #run` with `tla::bind_const(...)` overrides and optional LSP badge emission. | Keeps verbatim `.tla` interop co-located with Goose code without re-parsing TLA+ inside the compiler. | Spawns `tlc` subprocess on cache miss. |
| **Native C++/Z3 `--tla-prove`** | 4-stage unbounded prover inside `goose`: P1 inductive + CTI (Counterexample-To-Induction), P2 bounded k-induction (`--k`), P3 Z3 Spacer CHC (`--rlimit`), P4 BMC (`--bmc`) with Z3 **Arrays, Sets, and Records** + unified JSON/SARIF. | Proves safety of **unbounded** or billion-state specs in milliseconds without enumerating states. | Cannot decide arbitrary temporal liveness or highly non-linear specs (seamlessly hands off to BFS in `auto.goose`). |
| **`tools/tla/auto.goose`** | Unified 90/10 adaptive runner: P0 `--tla-prove` → P1 `tlc` interpreter (budgeted) → P2 Tier-2 compiled parallel BFS (skipping already-proved invariants via `--skip-inv`). | Best of all worlds in one command (`36–42×` faster than Java TLC across entire 94-cfg corpus). | Slight fallback overhead when a spec crosses tier thresholds. |
| **`tools/tla/pcal.goose` & `tlc.wasm`** | Pure-Goose PlusCal translator (P-syntax & C-syntax) and `wasm32-wasi` 3.0 MiB `tlc.wasm` (runs in Node.js WASI / browsers in ~20 ms). | Covers PlusCal algorithms natively and enables zero-install browser/WASI spec checking. | `tlc.wasm` runs single-threaded (`TARGET_OS == "wasi"`). |

### Dogfooded System Specs (`docs/design/*.tla`, All Verified in `test/tla_ci.goose` 19/19 PASS)
1. `io_ring.tla` — Linux `io_uring` + Windows IOCP proactor + linear `RxLease` (**716,086 distinct states**, depth 34, 5 invariants + 4 `@sometimes`).
2. `gpu_stream.tla` — Zero-SDK CUDA host stream, DMA direction-split tokens & sync witnesses (**20,215 distinct states**, depth 28, 6 invariants + 3 `@sometimes`).
3. `fourneau_conn.tla` — HTTP/1.1 + H2 connection state machine & worker wakeup (**163,965 distinct states**, 102 ms on 8w).
4. `http2_conn.tla` — HTTP/2 frame & stream lifecycle.
5. `sqlite_wal_actor.tla` — SQLite WAL concurrency & transaction recovery.
6. `par_pool.tla` — Parallel work-stealing thread pool (`par for`).
7. `tla_bfs_sharded.tla` — Owner-sharded parallel BFS checker verifying *itself*.
8. `cache_and_lsp.tla` — Compiler cache & LSP incremental invalidation protocol.
9. `addressed_queues.tla` — Bounded addressed actor mailboxes & backpressure.

---

## 7. Verified GPU Compute (`#gpu::kernel`, Phase 28)

| Layer | Proof / Verification Mechanism | Wins | Cost |
| --- | --- | --- | --- |
| **Host DMA & Lifetime** | Linear `DeviceContext`, `GpuBuf<T>`, direction-split `PendingUpload<T>` / `PendingDownload<T>`, 0-byte `sealed` `Synced` & `CoalescedLayout`, sealed `TileView<T> invariant self.width <= self.stride`, modeled by `docs/design/gpu_stream.tla`. | Compile-time elimination of use-after-free, un-synced host reads, and inverted DMA transfers; **0 CUDA SDK required** (`dlopen`/`LoadLibraryA`). | Linear handles require explicit submit/await/free plumbing. |
| **Kernel Soundness** | `ParCheck::JudgeGpuKernel` + `VerifyGpuAbortFree` + Z3 bounds (fixed arrays, SoA `p[i].field` & `p.col[i]`) + uniform `workgroup_barrier()` (`var_exit_loops`, `LoopSmem` RAW/WAR/0-iter bypass). | Statically proves **0 unproven bounds**, **0 div-by-zero**, **0 data races**, and **0 divergent barriers** before emitting PTX 6.0 / GLSL 450 / SPIR-V; reported in `--verdict --format=sarif`. | Rejects kernels whose index arithmetic Z3/ParCheck cannot prove race-free/in-bounds (15 diagnostic compile-fail tests in `gpu_twins_verify.goose`). |
| **Z3-Proved GPU Reductions** | `@monoid(id)` associativity + identity + commutativity proof (`ast.proved_monoids[sp]`). | Automatically selects **83.2 GB/s** coalesced grid-stride SMEM reduction (commutative) vs order-preserving contiguous-chunk tree (non-commutative). | Requires pure `@monoid(id)` combiner function. |
| **Verified GPU-Resident Exact Frontier BFS** *(Stage 31C, `stdlib/gpu_bfs.goose`, `src/gpu_emit.h`, `src/par.h`, `packages/cuda_rt/`)* | Full 64-bit integer PTX 6.0 + Z3/BCE-proved abortfree & `ParCheck`-proved race-free (`IK_ATOMIC_SLOT` single clean counter + taint/alias/u32-range guards) global atomics (`atomic_load_u64`/`cas_u64`/`cas_u32`/`add_u32`/`or_u32`); 0 per-level PCIe state copies (16 B `meta` readback only) + exact frontier-overflow-safe out-of-core disk spill. | **16.78M exact states (0 collisions) in `176.8 ms` kernel (`94.90 Mstates/s` = `50.5×` vs CPU Win) / `179.6 ms` (`93.42 Mstates/s` = `61.9×` WSL2)** on GTX 1050 Ti (`82.84 / 70.79 Mstates/s` E2E = `44.1–46.9×`). | 64-bit atomic kernels target PTX 6.0 / CUDA (`GlslEmitter` rejects 64-bit locals cleanly). |
