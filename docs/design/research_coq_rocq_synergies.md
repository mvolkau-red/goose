# Research & Design Note: Coq / Rocq Prover — Trio-Audited Soundness Closures, Small-Kernel Certificates & Anti-Tarpit Cut

> **Date**: 2026-12-21 *(Trio-Audited: **Frontier Explorer** + **Metal Tinkerer** + **Pragmatic Scrutinizer** against live `HEAD`; active Stage `43D` untouched!)*  
> **Subject**: **Coq / Rocq Prover** (`rocq-prover.org`) — de Bruijn Small-Kernel Proof Checking (`coqchk`), `Prop` Erasure, Proof by Reflection (`vm_compute`/`native_compute`), CompCert Translation Validation, Fiat-Crypto Verified Synthesis, `Print Assumptions` Axiom Auditing, Iris Separation Logic / PCMs, Verdi Refinement, and QuickChick Property Shrinking/Mutation.  
> **Related Repo Notes**: [`future_plan_phases37_plus.md`](future_plan_phases37_plus.md) · [`future_plan_phases46_plus.md`](future_plan_phases46_plus.md) · [`correction_plan.md`](correction_plan.md) · [`research_fstar_lowstar_everparse_synergies.md`](research_fstar_lowstar_everparse_synergies.md) · [`research_bend2_interaction_nets_laws.md`](research_bend2_interaction_nets_laws.md) · [`research_pony_language_synergies.md`](research_pony_language_synergies.md) · [`research_agda_and_peer_pl_synergies.md`](research_agda_and_peer_pl_synergies.md)  
> **Governing Guardrails**: `0` new reserved keywords · `0` dependent-type / proof-term / tactic syntax · `+0` net lines in [`docs/agents.md`](../agents.md) (`<= 110`) · `0.0%` Dragrace / `--release` hot-path tax · Principle #9 upstream merge-conflict firewall.

---

## 1. Executive Summary & Trio Judicial Scorecard

**Core Finding:** Gfork **already ships or schedules ~85% of Coq/Rocq's real-world systems payoff** — small-kernel dual-Farkas BCE verification (`src/bce_claims.h` + `tools/verify_claims.goose`), finite-domain `#check #run` reflection (`ct_sort` 65,536-input Zero-One proof + `44B` `f16->f32`), `sealed struct` witnesses, `@law::*`, `@z3::opaque`/`@z3::fuel(N)`, `@spec::refines`, 32-mutant + shrinking + `FalsifyCampaign`, `44D` proof-carrying `goose tune`, and `48A` `.note.gfork.cert`.

Importing Coq's *dependent type theory*, *Ltac tactics*, *Iris step-indexed logic*, or *CompCert compiler rewrite* would be an **8k–60k LOC tarpit** violating Gfork's zero-keyword, `<15 ms` CAS, and Principle #9 upstream-firewall budgets.

**However**, auditing live Gfork through Coq's four sharpest engineering lenses — **(1) `Prop` Erasure, (2) de Bruijn Small-Kernel Certificate Checking, (3) `Print Assumptions` Axiom/TCB Hygiene, and (4) CompCert Translation Validation** — exposed **5 concrete live `C0` soundness/TCB/data-race bugs** plus **4 tiny, 10×-ROI checkable-certificate & reflection cuts** (`0` new keywords, `+0` lines in `docs/agents.md`, `0.0%` `--release` tax):

### Trio Judicial Scorecard (Zero Touch on Active `43D`)

| ID | Coq Lens & Finding | Verified `file:line` | Judicial Ruling & Exact Target Slot | Est. LOC |
| :--- | :--- | :--- | :--- | ---: |
| **`CP-140`** | **Proof-by-Reflection Kit + Verdi `@spec::refines` Obligation + `smoothe` Bug** | `stdlib/law.goose:152`, `stdlib/spec.goose:746-750`, `packages/gfork_evolve/smoothe.goose:7` | **PULL INTO `43E` (`43E-0`, `0` C++):** Add reusable `law::check_all_u8`/`check_all_u16`/`check_all_u8_pair` returning `(bool, i64)` (reused by `43E` narrow `BitPackedSoA`, `44A` `T-MAC` LUTs, `44B` `f16->f32`, `#sm::machine` `TRANS`); auto-emit `@spec::refines` commuting-diagram Z3 check `view(impl(c)) == abs(view(c))`; fix `smoothe.goose:7` `NUM_EGRAPH_OPS = 21 -> 23`. | `~80` Goose (`0` C++) |
| **`CP-023`** | **C0: `Prop` Erasure Lie + Live C11 Data Race (UB) on `ZeroField` Witnesses** | `src/codegen_types.h:362-373,694-696`, `src/codegen_construct.h:1275,1292`, `stdlib/sse.goose:567,625`, `stdlib/cap.goose:13-79` | **FIX IN `Step 44-0`:** Erase `ZeroField(t)` params, return channels, locals, `GS_MEMZERO`, and shared mutable global `gs_zv_*` writes for non-`extern`/`export` functions (fixes real multi-thread C11 data race UB + Win64 register spill on `sse::shared_broadcast` + lets `cap.goose` drop its 8 B runtime `token`/`assert`!). | `~170` C++ + `~-20` Goose |
| **`CP-024`** | **C0: `pure extern` `EF_EXTERN` Erasure, `recursive fn` `ensures false`, `Print Assumptions` & `law.goose` Bloat** | `src/purity.h:186-189`, `src/query.h:450-547`, `src/z3prove.h:27,801,6093,6240`, `stdlib/law.goose:177-327` | **FIX IN `Step 44-0`:** (a) Preserve `EF_EXTERN` on non-intrinsic `pure extern fn` + add `goose query effects --assumptions <Fn>` (Coq `Print Assumptions`); (b) run 1 `SAT(ensures)` sanity check on `recursive fn` (`selfcalls > 0`) + emit `partial_recursive_fns` in `spec_audit`; (c) fix `TryBvToModInt` fake all-`pc` unsat core & skip uncached `Z3_solver_to_string`; (d) strip `@verify_only`/`law_z3_*` before C codegen + flag unemitted `@law::*` in `--verdict`. | `~145` Gfork-only C++ |
| **`CP-025`** | **C0: 4 Live `evidence_bundle` / `verify_claims` TCB Bypasses + `bce_claims` `prev_edge[]`** | `tools/evidence_bundle.goose:290,350,441`, `tools/verify_claims.goose:93-206`, `src/bce_claims.h:16-264` | **FIX IN `Step 44-0`:** (a) Bind `hardened_spec_lock_blake3` (was reading weak legacy `spec_lock_blake3`!); (b) cryptographically verify `merkle_sig_hex` Ed25519 (was hex-regex only!); (c) invoke `verify_claims.goose` inside `evidence_bundle.goose`; (d) enforce `bce_claims.len == bounds.*_elided` and close `"cond_proved"` 0-edge gap (`T_OROR`/`T_NEQ`/`BoolLit`); (e) record `prev_edge[]` + fact-kind provenance tag directly in `DistsFrom` (`2–3×` faster `--verdict=claims` + kills anonymous-edge forgery!). | `~150` Goose + `~55` C++ |
| **`CP-141`** | **Opt-In `--dump-smt=<dir>` Multi-Solver / `SMTCoq` Bridge** | `src/z3prove.h:6103-6108`, `tools/verify_claims.goose:208-252` | **HOOK IN `Step 44-0` (`~25` Gfork-only C++) + WIRE IN `48A` (`~35` Goose):** `Z3_solver_to_string` ALREADY runs at `:6103` and discards the string! Dumping `<smt_hash>.smt2` on demand gives independent `Bitwuzla`/`cvc5` recheck AND a zero-maintenance bridge to Rocq (`SMTCoq`) / Lean (`lean-smt`) (`0 ns` when off). | `~25` C++ (`44-0`) + `~35` Goose (`48A`) |
| **`CP-142a`** | **1-Pass `gfork_prism` OVI Tarski Certificate Checker** | `packages/gfork_prism/solver.goose:294-305,381` | **FOLD INTO `44B` (beside `CP-134`, `0` C++):** Export `(lo[], hi[])` from `solve_reach_core_impl` and verify 1 outward-rounded Bellman sweep (`lo <= T_down(lo)`, `T_up(hi) <= hi`) in 40 LOC — evicting the entire iterative OVI solver & MEC collapse from the TCB! | `~40` Goose (`0` C++) |
| **`CP-142b`** | **CompCert-Style Translation Validation for `egraph.goose` + Worklist `rebuild()`** | `stdlib/egraph.goose:104-229,359-592` | **FOLD INTO `45A` (`0` C++, `0.0%` tax when off):** Per-rule `@law::equiv` Z3 / `#check #run` soundness gate + opt-in Nieuwenhuis–Oliveras `ProofForest` (`const PROVE: bool = false`, ~20 B/class when on, `0` B/`0` ns when off) + 60-LOC `explain()` checker + dirty-worklist `rebuild()` (kills `O(N·rounds)` full `hashcons` clear!). Makes `44B` ML op fusion & `45A` parallel e-graph fail-closed immune to silent miscompilation! | `~200` Goose (`0` C++) |
| **`48A` Tie-In** | **Single-Shot Build-to-Cert Binding (`goose build --verdict=full`)** | `tools/evidence_bundle.goose:425-446,520-533`, `src/build.h` | **FOLD INTO `48A`:** Chain `verify_claims` (`claims.bce` + `claims.egraph` + `claims.prism_ovi` + optional `--recheck-smt`) + `hardened_spec_lock_blake3` + emitted `.text` hash into `.note.gfork.cert` in one invocation, eliminating check-vs-build TOCTOU. | Covered in `48A` |
| **K1–K7** | Dependent types, CompCert compiler rewrite, `--emit-rocq`, Alethe/LFSC checker, Iris step-indexed logic, `optimize.h` TV, Ltac | — | **PERMANENTLY KILLED** (see §5). | `0` |

---

## 2. Duplication Audit: What Coq/Rocq Ideas Gfork Already Ships

| Coq / Rocq Mechanism | Already Live / Scheduled in Gfork (`file:line`) |
| :--- | :--- |
| **de Bruijn Small-Kernel Checker (`coqchk`)** | `src/bce_claims.h:16-264` + `tools/verify_claims.goose:19-347` (128-bit `I128` dual-Farkas replay; hardened further by `CP-025`). |
| **Proof by Reflection (`vm_compute`)** | `#check #run` + `stdlib/ct_sort.goose:117-160` (65,536-input Zero-One proof in `<50 µs`) + `44B` `f16->f32` (`CP-204`, generalized by `CP-140`). |
| **Refinement Subtypes (`{x \| P x}`)** | `sealed struct ... invariant P` (`src/z3prove.h:1629-1988`) + zero-`trusted` slice-bound witnesses (`http.goose:1462-1488`, `gfork_columns.goose:638-666`). |
| **MathComp Algebraic Laws** | `stdlib/law.goose:34-51,108-415` (`@law::{idempotent,roundtrip,non_malleable,equiv,conservation,commutative,associative,inflationary,delta_sound,order_preserving}` + `@monoid`/`@associative`/`@commutative`). |
| **`Opaque` / `Transparent` / Fuel** | `@z3::opaque` & `@z3::fuel(N)` (`src/z3prove.h:213-230,430-447`) + `HashFnSpecModular`. |
| **Compiler Self-Verification & Refinement** | 4 compiler `@spec` models (`stdlib/specs/{bce_domain,comptime_ratchet,lifetime_cycle,linear_flow}_spec.goose`) + 9-Oracle `test/compiler_laws_fuzz.goose:350-585` + `@verify::shadow` + `@spec::refines` (`stdlib/spec.goose:697-775`, completed by `CP-140`). |
| **QuickChick (Shrinking + Mutation + Fuzz)** | `packages/gfork_tla/audit.goose` (32-mutant suite), `--contracts-mutate` (`src/z3prove.h:6582-6607`), `sim::shrink_ops` (`stdlib/sim.goose:452-491`), `law::shrink_i64`, & `packages/gfork_opt/falsify.goose` (`CVT-MAP-Elites` → `44A` `FalsifyCampaign`). |
| **Foundational PCC** | `44D` `tools/tune.goose` (untrusted oracle gated by `--verdict=full` + `--verify-gates`) & `48A` `.note.gfork.cert`. |

---

## 3. Deep Technical Breakdown of the Live `C0` Closures (`CP-023..025`, `CP-140`)

```mermaid
flowchart LR
    subgraph C0["Step 44-0 Soundness & Erasure Closures (CP-023, CP-024, CP-025, CP-141)"]
        PROP["CP-023: True ZeroField Prop Erasure (0B / 0 regs / kill racy gs_zv_* global)"]
        PURE["CP-024: Keep EF_EXTERN on pure extern + query --assumptions + SAT(ensures) on recursive fn + strip law_z3_*"]
        TCB["CP-025: evidence_bundle binds hardened_spec_lock + verifies Ed25519 + runs verify_claims + count==elided + DistsFrom prev_edge[]"]
        SMT["CP-141: Optional --dump-smt=<dir> (25L at z3prove.h:6103 -> Bitwuzla/cvc5/SMTCoq)"]
    end

    subgraph Certs["Zero-C++ Certificate & Reflection Cuts (43E, 44B, 45A, 48A)"]
        REF["43E CP-140: law::check_all_u8/u16 + @spec::refines commuting diagram + smoothe ops=23"]
        OVI["44B CP-142a: 40L 1-Pass Tarski OVI Checker (evicts gfork_prism solver/MEC from TCB)"]
        EG["45A CP-142b: Opt-In egraph ProofForest (PROVE=false -> 0% tax) + 60L explain() + worklist rebuild()"]
        CERT["48A: Single-Shot goose build --verdict=full -> .note.gfork.cert + optional --recheck-smt"]
    end

    REF --> C0 --> OVI --> EG --> CERT
```

### 3.1 `CP-023` — Fixing the `ZeroField` Erasure Lie & C11 Data Race (`src/codegen_*.h`)
- **Measured Bare-Metal Reality:**
  - `sealed struct Synced {}` has `sizeof<Synced> == 0` in Goose (`src/type_queries.h:284-294`), yet emits `struct Synced_g { uint8_t gs_empty; };` (`sizeof == 1`) in C (`src/codegen_types.h:694-696`), causing `Synced[100]` to be `0 B` in Goose vs `100 B` in C.
  - Passing `proof: SharedViewProof` to `sse::shared_broadcast` (`stdlib/sse.goose:567,625`) burns `%rdx` on Win64 (which has only 4 integer arg registers), **spilling `lsn` to the stack**!
  - `FieldC` (`src/codegen_types.h:362-373`) redirects every `ZeroField` member access to a single **mutable static global** `gs_zv_<T>`, and `StructLitAt` (`src/codegen_construct.h:1275,1292`) emits writes to `gs_zv_<T>` — a **real C11 data race** across `par for` / worker threads!
- **Exact Fix (~170 C++ LOC):** Erase `ZeroField(t)` for non-`extern`/non-`export` functions across `SigParams` (`codegen_frames.h:702,776`), `EmitArg` (`codegen_calls.h:176`), `CollectSpecs` (`codegen_frames.h:338`), `EmitSpecCall` (`codegen_calls.h:789`), `FixedLocal` (`codegen_values.h:522`), and `StructLitAt` (`codegen_construct.h:1275,1299`): evaluate arguments for side effects only, omit C param/return/local slots, emit no `GS_MEMZERO` and no `gs_zv_*` writes, and align `TypeByteSize` vs `FixedSize` for ZST arrays. Then drop `stdlib/cap.goose:13-188`'s redundant 8 B runtime `token` & 10 `CAP_TOKEN` asserts *(also completing ~95% of **Idris 2 QTT `0`/`1`/`ω`** alongside `linear`; see [`research_agda_and_peer_pl_synergies.md`](research_agda_and_peer_pl_synergies.md) §2!)*.

### 3.2 `CP-024` — `Print Assumptions`, `pure extern` & Recursive `ensures false` (`src/{purity,query,z3prove}.h`, `stdlib/law.goose`)
1. **`src/purity.h:186-189` (`ClassifyExternEffects`):** Only return `EF_NONE` for compiler intrinsics (`IsSimSafePureIntrinsic`); preserve `EF_EXTERN` on user/package `pure extern fn` so `effects<F>().has(Extern)` and `--require noextern` cannot be bypassed.
2. **`goose query effects --assumptions <Fn>` (`src/query.h:450-547`):** Prints Coq `Print Assumptions`-style transitive TCB slice `{extern, trusted, as!, @z3::opaque, partial_recursive}` for `<Fn>` (0 new CLI verbs).
3. **Recursive `ensures false` Closure (`src/z3prove.h:27-29,801-813`):** For any `recursive fn` with `k.selfcalls > 0`, run one `SAT(ensures)` sanity check (immediately rejecting contradictory postconditions like `result == 0 && result == 1`!) and list `partial_recursive_fns` in `VerdictManifest` `spec_audit` (`:7161-7166`). *(Composes directly with Verus/Dafny opt-in `@z3::decreases(x | hi - lo)` [`CP-143`, `Step 44-0`] to graduate annotated recursive functions to total-correctness proofs, and with `CP-026` fixing global `ufs` poisoning & `TryBvToModInt` `Z3_mk_context` churn!)*
4. **`z3prove.h` Bug & Perf Fixes (`:6093-6107`, `:6240-6277`):** Extract real unsat cores in `TryBvToModInt` (instead of dumping all `pc` indices into `core_out`), and skip `Z3_solver_to_string` + BLAKE3 hashing when `cache_dir` is empty and neither `--verdict=claims` nor `--dump-smt` is requested.
5. **`stdlib/law.goose:177-327` Cleanup:** Emit `@verify_only` linkage (stripped after `z3prove` before C codegen, removing dead `export fn law_z3_*` C-ABI symbols from `--release` binaries!) and fail closed in `--verdict` if `@law::*` notes exist without emitted proof obligations.

### 3.3 `CP-025` — Closing All 4 `evidence_bundle` / `verify_claims` TCB Holes + 2–3× Faster `bce_claims`
1. **`tools/evidence_bundle.goose:350-356`:** Bind **`hardened_spec_lock_blake3`** (v5 anti-cheating digest covering param/ret types, helper bodies, `trusted`/`extern`, `@law`, `@constant_time`, packages) instead of weak v1 `spec_lock_blake3`.
2. **`tools/evidence_bundle.goose:290-316`:** Cryptographically verify the Ed25519 signature (`merkle_sig_hex`) over the Merkle checkpoint against `merkle_pub_hex` and bind the leaf to `verdict_manifest_blake3`.
3. **`tools/evidence_bundle.goose:441-458` + `tools/verify_claims.goose:93-206`:** Invoke `verify_claims.goose` directly inside `evidence_bundle.goose`; require `st.bce_claims == bounds.{index,slice,pop,assert}_elided`; extend `CollectCondQueries` (`src/bce_claims.h:193-238`) to cover `T_OROR`/`T_NEQ`/`!(a&&b)`/`!(a||b)`/`!!x`/`BoolLit` so `"cond_proved"` 0-edge fallback is eliminated.
4. **2–3× Faster + Provenance-Tagged BCE Extraction (`src/bce.h`, `src/bce_claims.h:16-191`):** Record `prev_edge[]` and a compact fact-kind provenance tag (CFG branch, `IntRange`, `LENMAX`, `IndexBoundOf`, `lelen`) directly inside `DistsFrom` when `claims != nullptr` (`0 ns` when off), cutting extraction from 2–3× redundant `O(V·E)` Bellman-Ford sweeps to `O(path_len)` and closing anonymous-edge forgery.

---

## 4. Zero-C++ Small-Kernel Certificates & Reflection (`CP-140`, `CP-141`, `CP-142`)

1. **Reusable Reflection Kit (`43E` `CP-140`, `~45` Goose in `stdlib/law.goose`):**
   - `law::check_all_u8<F>`, `law::check_all_u16<F>`, `law::check_all_u8_pair<F>` returning `(ok: bool, first_ce: i64)` for `<2 ms` 100%-domain `#check #run` proofs (zero Z3 rlimit, zero solver TCB!) across `43E` narrow `BitPackedSoA`, `44A` `T-MAC` 4-bit LUTs, `44B` 65,536-input `f16->f32`, `#sm::machine` `TRANS`, and SIMD byte-class LUTs.
2. **Verdi Commuting-Diagram `@spec::refines` (`43E` `CP-140`, `~35` Goose in `stdlib/spec.goose:746-750`):**
   - When `view` is a pure scalar/POD projection, auto-emit the forward-simulation Z3 check `view(impl_step(c)) == abs_step(view(c))`.
3. **1-Pass `gfork_prism` OVI Tarski Checker (`44B` `CP-142a`, `~40` Goose in `packages/gfork_prism/solver.goose`):**
   - Optionally emit `(lo[], hi[])` from `solve_reach_core_impl` (`:294-305,381`) and replay ONE outward-rounded Bellman sweep (`lo[s] <= T_down(lo)[s]`, `T_up(hi)[s] <= hi[s]`, `S1 -> 1.0`, `S0 -> 0.0`). By Knaster–Tarski monotonicity, this 40-LOC checker proves soundness and evicts the entire iterative solver + MEC quotient collapse from the TCB.
4. **CompCert-Style Translation Validation for `egraph.goose` (`45A` `CP-142b`, `~200` Goose, `0.0%` tax when off):**
   - Per-rule `@law::equiv` Z3 `QF_BV` / `#check #run` soundness gate for `egraph.goose:380-548` + `44B` ML op fusion;
   - Opt-in Nieuwenhuis–Oliveras `ProofForest` (`const PROVE: bool = false`, ~20 B/class when on, `0` B/`0` ns when off) + 60-LOC `explain()` checker (making `44B` ML fusion, `EggMind`, `SmoothE`, and `45A` parallel e-graph fail-closed immune to silent miscompilation!);
   - Dirty-worklist `rebuild()` replacing `egraph.goose:203-229`'s `O(N·rounds)` full `hashcons` clear!
5. **Opt-In `--dump-smt=<dir>` (`Step 44-0` `CP-141`, `~25` C++ + `48A` `~35` Goose):**
   - Dumps the already-materialized `Z3_solver_to_string` (`src/z3prove.h:6103`) to `<smt_hash>.smt2`, enabling independent `Bitwuzla`/`cvc5` multi-solver recheck inside `tools/verify_claims.goose --recheck-smt`, a demand-gated **Lean 4 `--bv-decide` Bitwuzla/CaDiCaL+LRAT fallback** on Z3 `rlimit` (`code == 2` at `:6193`, see [`research_agda_and_peer_pl_synergies.md`](research_agda_and_peer_pl_synergies.md)), AND a zero-maintenance audit bridge to Rocq (`SMTCoq`) / Lean (`lean-smt`).

---

## 5. Explicitly KILLED Coq / Rocq Tarpits & Parking Lot

| # | Rejected Coq / Rocq Feature | Disposition | Concrete Reason |
| :---: | :--- | :--- | :--- |
| **K1** | **Dependent Types (`Pi`/`Sigma`/universes/proof terms in Goose)** | **PERMANENTLY KILLED** | `+8k–15k` C++ across the 21.7k-LOC hottest Principle #9 upstream conflict zone (`typecheck*.h`, `codegen_types.h`); blows `0`-keyword & `docs/agents.md <= 110` budgets. |
| **K2** | **CompCert / Coq Compiler Rewrite** | **PERMANENTLY KILLED** | `+25k–60k` Coq LOC; permanently forks upstream `aardappel/goose` and duplicates `bce_claims.h` + 4 `@spec` models + 9-Oracle fuzzer. |
| **K3** | **`--emit-rocq` (`.v` / OCaml Exporter)** | **PERMANENTLY KILLED** | `+5k–8k` LOC unverified translation TCB + external OPAM/`coqc` dep; strictly dominated by `25`-LOC `--dump-smt` (`SMTCoq` / `Bitwuzla` / `cvc5`). |
| **K4** | **Full Alethe / LFSC Z3 Proof-Term Checker in Goose** | **PERMANENTLY KILLED** | `+12k–25k` Goose LOC + `2–10×` slower Z3 solving (`proof=true` disables key BV tactics); strictly dominated by `--dump-smt` multi-solver replay (~60 LOC). |
| **K5** | **Iris Higher-Order Step-Indexed Separation Logic** | **PERMANENTLY KILLED** | `+10k–20k` LOC solving mutable shared-pointer/GC problems Goose explicitly eliminated. *(Tiny pure-Goose `linear Auth<T>`/`Frag<T>` & fractional `linear Share<T>` PCMs parked strictly in `48C` demand-gated niche alongside `linear PrivacyBudget`.)* |
| **K6** | **Full CompCert Translation Validation of `src/optimize.h`** | **PERMANENTLY KILLED** | `+4k–8k` C++ LOC, high Z3 `unknown` rate; 9-Oracle fuzzer + `--opt-limit` + `bce_claims.h` already cover 95% at `0%` build tax. |
| **K7** | **Ltac / Ltac2 Interactive Tactic Scripting** | **PERMANENTLY KILLED** | `+5k–12k` C++ LOC; destroys `<15 ms` automated CAS + `0`-keyword + `docs/agents.md <= 110`. |
| **P-FC** | **Fiat-Crypto Multi-Limb Comptime Field Synthesis (`Poly1305`/ECC)** | **PARKING LOT** | Only pull if adding new pure-Goose elliptic-curve primitives (Curve25519/Secp256k1); `43E` `BitPackedSoA` + `CP-140` already harvest the reflection half today. |
