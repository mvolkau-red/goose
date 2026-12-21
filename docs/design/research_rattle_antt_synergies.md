# Anthropic Rattle (`anthropics/rattle`), AnTT & `x86-model` — Macro/Micro Audit & Gfork Synergies

> [!NOTE]
> **Implementation Feedback (`HEAD d5ec7774`, 2026-12-20)**: All 6 gaps (`G1–G6`) **✅ SHIPPED in `Step 42-0` (`c71b7062`)**. **Empirical corrections** (`correction_plan.md` `CP-008`, `CP-012`): (1) `test/phase36b_track1_verify.goose:44` `csr_slice_mono` still needs `trusted` due to `#mono`; post-Z3 `checkfree` without `trusted` is verified in `test/step42_0_verify.goose:29` (`csr_slice_verified`); (2) structured `failures[]` JSON emits inside `--verdict[=...] --format=json` (`z3prove.h:6920,7017-7035`), not plain `goose check --format=json`; (3) `tools/verify_claims.goose --spec-diff` used `git diff -U0` (not `git archive`) and is upgraded in `42C` to diff `--verdict --format=json` `hardened_spec_lock_blake3` + `#pii`/`@scenario` to catch multi-line contract weakening; (4) `goose asm --verify-gates` scans 14 `GS_NORETURN` trap symbols (`main.cpp:2482-2486`), and `#secret` CT enforcement (`eff_ct="strict"`), `z3fn8` `checkfree` CAS (`z3prove.h:1947`), CEGIS blame narrowing (`:412`), & `test_fn1` `B_PRINT` replay are folded into **`Step 43-0`**.

> **Date**: 2026-12-20 *(Live-Verified Against `HEAD 3aaced5c` — Post-Stage 41A)*  
> **Scope**: Deep technical audit of Anthropic's **Rattle** research preview (`rattle/`, `antt/`, `x86-model/`, `AGENTS.md`/`SKILL.md`, released Dec 2026 under Apache 2.0) and its 48-hour Hacker News / security post-mortem, to extract every high-leverage **macro** and **micro** verification, caching, zero-trap API, agent-feedback, and TCB-transparency synergy that fits Gfork's **5-Axiom Verification Core**, **95/5 zero-config DX**, **0-keyword budget**, and **Principle #9 Upstream Merge-Conflict Firewall** — while permanently killing cubical/dependent-type and verified-ISA tarpits.  
> **Guardrails**: **0 new reserved keywords** · **0 lines in hot upstream `src/typecheck*.h` / `lexer.h` / `codegen*.h` (Principle #9)** · **`docs/agents.md` ≤ 110 lines** *(live: `101/110`)* · **0% `--release` hot-path tax** · **0 disruption to Phase 41's `0`-C++-LOC freeze** *(all C++ steals deferred cleanly to post-Phase 41/42 or dedicated micro-tracks)*.

---

## 1. Executive Verdict & Architectural Positioning

### 1.1 What Anthropic's Rattle Actually Ships
Rattle (`anthropics/rattle`) is an unmaintained research preview built around a single thesis: *when AI agents write most code, human line-by-line review and unit tests stop scaling, so the compiler must refuse to emit binaries unless formal proofs hold down to raw machine bytes, shifting humans to audit concise contracts instead of implementations.*

Its 4 components:
1. **`rattle/`**: Rust-like systems language (structs, enums, generics, traits, closures, async, Polonius-style borrow checker) + function-level `requires`/`ensures` contracts lifted into **MIR** proof obligations + self-hosted verified `-O3` backend targeting **x86-64 Linux ELF** (`10×` Rust debug speed / `<100 ms` incremental build targets).
2. **`antt/` (AnTT)**: Custom **predicative Cartesian cubical type theory** proof assistant built for AI-authored proofs at scale — **opaque-by-default**, deterministic (non-heuristic) implicit/instance solvers, interactive holes, and declaration-level parallel proof caching.
3. **`x86-model/`**: Executable formal operational model of **`x86-64-v3` + Linux 6.18 subset** (expressed in Lean and AnTT, capable of booting 4-core Linux and running GCC, Python, Nginx, and Doom) grounding backend semantic-preservation / translation-validation proofs.
4. **Native Agent Skills (`AGENTS.md` / `SKILL.md`)**: Bundled instructions so AI agents write systems code and companion AnTT proofs in one loop.

### 1.2 The 48-Hour Post-Mortem (What Rattle Empirically Proved)
Within 48 hours of public release (Dec 17–19, 2026), independent reviewers uncovered **3 "verified parser" bugs** (e.g., rejecting valid `#[allow(...)]` attributes in match arms and `spec` keyword collisions) alongside TCB audit gaps (unpublished slow-kernel Lean proofs, 0 external independent checkers, unverified frontend parser/elaborator + `x86-model` trust boundary):
- **The proofs held mathematically** — the implementation matched its specification 100%, *but the specification itself was wrong*.
- Community auditors immediately flagged **"vibe-coded proofs" / silent spec drift**: an AI agent authoring both code and contracts can subtly weaken a `requires`/`ensures` clause to satisfy the checker while violating human intent.

### 1.3 Core Architectural Finding
- **Rattle verifies *Code ⊨ Spec* deeper** (down to MIR and x86-64 bytes, with opaque-by-default parallel proof caching and caller-discharged zero-bounds-check APIs).
- **Gfork verifies *Spec ⊨ Reality* far wider** — and **already ships the exact antidote to Rattle's 48-hour failure mode**: hardened `--spec-lock=<hex>` (binding pre-opt contracts, transitive helper bodies, and escape counts), `--contracts-mutate`, `@sometimes` anti-vacuity, `goose query unslop --level=deep` (Z3 UNSAT/SAT surviving-mutant dichotomy), `goose tla audit --deep` (AST mutation & vacuity), `goose sim` VOPR + `elle`/`linearize`, `gpu_vopr` (`39.5M` seeds/s), and Layer-1 Red-Team Mutant Gates (`0` survivors).
- **Bottom Line**: Gfork should **never** build a custom cubical proof assistant (`antt`) or an x86-64-Linux-only verified backend (`x86-model`). Instead, stealing **6 crisp, de-duped macro/micro techniques** from Rattle/AnTT closes **6 live-verified gaps on `HEAD 3aaced5c`** — folded directly into **`Step 42-0`** (the single pre-42A Gfork-only C++ velocity/verification sprint, avoiding track sprawl) for **`~240–305` incremental Gfork-only C++ LOC + `~150` pure Goose LOC** (**0 new keywords**, **0 new CLI-mode flag bloat**, **0 hot-upstream edits**, **0 `docs/agents.md` lines**, **0% `--release` tax**):

| Tier | Steal / Closure | Live Seam (`100%` Firewall-Safe) | Est. LOC | Primary Impact |
| :--- | :--- | :--- | ---: | :--- |
| **T1 #1** | Modular signature-only `z3fn8` CAS (`HashFnSpecModular`; `--contracts=modular` flag **PRUNED** to preserve 95/5 flag budget!) | `src/ast_hash.h`, `src/z3prove.h` | ~50 C++ | Fixes live bug where editing an `@z3::opaque` callee body busts every caller's `z3fn` proof cache (`z3prove.h:1809-1827` already hashes `opaque_proved` & `effects`!). |
| **T1 #2** | Unified `z3fn8` cached `--verdict=full` + `sealed` claim replay *(merged w/ `Step 42-0`; shared-AST threaded `ContractProver` **PRUNED** — `Verdict()` mutates `Ast` in place at `z3prove.h:5731`!)* | `src/z3prove.h` | *(Unified in `Step 42-0`)* | Unlocks `5–20×` warm `z3fn8` reuse for `--verdict=full` & `sealed invariant` with **0 data races**. |
| **T1 #3** | Post-Z3 `checkfree` discharge (`main.cpp:4955`) + caller-discharged `requires` on `checkfree` callees | `src/bce.h`, `src/z3prove.h`, `src/main.cpp` (+3L) | ~75–100 C++ | Unlocks Z3-backed `checkfree` (removes `trusted` on `csr_slice_mono`!) + Rattle's zero-bounds-check `Vec::at` / `SingleReadSpan<const H>` with **0 new keywords**. |
| **T1 #4** | Agent-first structured scalar counterexample bindings & deterministic `repair_hint` JSON | `src/z3prove.h` | ~70–95 C++ | Replaces raw SMT-LIB `Z3_model_to_string` with scalar `env` bindings + `reason_code`/`callee_qname` (powers both agents & Phase 43A offline CEGIS!). |
| **T2 #5** | Contract & TCB-only PR diff (`tools/verify_claims.goose --spec-diff <ref>`) + named TCB symbol arrays in `--verdict` | `src/z3prove.h`, `tools/verify_claims.goose` | ~20 C++ + ~100 Goose | Adds missing `assumed_extern_fns[]`/`trusted_fns[]`/`comptime_tcb_fns[]` (no duplicate counts!) + automates Layer-1 Red-Team anti-weakening review in ≤40 lines. |
| **T2 #6** | Post-codegen `goose asm --verify-gates` (all 13 real `gs_*` traps + `GS_KEEP_VERIFIED_SYMS`) | `src/main.cpp` (`RunAsm`), `tools/evidence_bundle.goose` | ~60 C++ + ~50 Goose | Fixes live `goose asm` trap list (`gs_divfail`/`gs_ovf`/`gs_asfail_*`/`gs_panic`) + defeats `-O3` inlining blind spot for `checkfree` & `#secret` fns; binds into DICE\* CDI. |

---

## 2. Live-Code Ground Truth (`HEAD 3aaced5c`): 6 Real Gaps Exposed

Auditing `src/z3prove.h`, `src/ast_hash.h`, `src/bce.h`, and `src/main.cpp` against Rattle/AnTT immediately surfaced 6 concrete gaps:

| # | Live File & Line (`HEAD 3aaced5c`) | Verified Live Defect / Gap | Why Rattle / AnTT Exposes It |
| :--- | :--- | :--- | :--- |
| **G1** | `src/z3prove.h:1773`, `src/ast_hash.h:1098-1155` | `try_z3fn_cache` hashes callers via `fn_hasher->HashFnSpec(sp)` — a GPU PTX/GLSL hasher (`Tag(h, "GPU_SPEC")`) that **transitively pushes EVERY reachable callee into `work` (`ast_hash.h:1146`) and hashes its full body (`:1141`)**, **even when the callee is marked `@z3::opaque`**! It also hashes local parameter names verbatim (`:1123`). Editing the body of an `@z3::opaque` helper (without touching its contract or effects) still busts the `z3fn1` cache of every transitive caller! | AnTT's `opaque-by-default` declaration-level cache hashes callers strictly against callee **interface/contract signatures**, giving O(1) cache stability across body edits. |
| **G2** | `src/z3prove.h:1750-1752, 1984-2010` | `try_z3fn_cache` immediately returns `false` whenever `report \|\| collect_claims \|\| spec_audit` (`:1751`) — so `goose check --verdict` and `--verdict=full` (`collect_claims = true`) get **0% `z3fn1` per-function cache reuse** and verify every function **strictly sequentially** on 1 core! | AnTT runs declaration-level parallel proof checking with full cache reuse so CI/agent verification stays sub-second across large multi-module codebases. |
| **G3** | `src/bce.h:146-265`, `src/z3prove.h:786, 1202` | `checkfree` proves no runtime bounds checks survive *inside* a `checkfree` function, and `requires` checks preconditions where provable (falling back silently to a runtime guard when unproved unless `--contracts=prove` fails globally). There is no opt-in **caller-discharged obligation** where a library helper (`slice_at`, `csr::get`) forces *callers* to prove `idx < len` statically while guaranteeing `Index::nobc` inside the callee. | Rattle's signature `Vec::at` removes runtime bounds checks inside `stdlib` by moving the proof obligation onto callers' contracts at compile time. |
| **G4** | `src/z3prove.h:1056, 1506, 5691-5725` | `Z3_solver_get_model` (`:5692`) extracts raw SMT-LIB text (`Z3_model_to_string`), and `r == 1 / 2 / 3` only emit coarse strings (`"kept (not proved)"`, `"kept (unknown: rlimit)"`, `"kept (not modeled)"`). `--verdict --format=json` does not emit structured `{ failed_clause, source_bindings, reason_code, suggested_fix }` JSON for autonomous agent repair loops. | AnTT's deterministic solver + interactive hole diagnostics are engineered specifically so LLMs converge on proof repairs in 1–2 turns instead of guessing. |
| **G5** | `src/z3prove.h:6451-6492` | `--verdict` computes `hardened_spec_lock_blake3` (catching *whether* any spec changed) and counts `extern`/`trusted`/`as!`, but has **no `--spec-diff <base-ref>` human-review view** showing *what* changed in contracts/invariants/escapes, and does not partition its JSON into explicit **TCB trust layers** (`proved` vs `shadow_tested` vs `assumed_extern` vs `unverified_codegen`). | Rattle's human review workflow (*"audit contracts, not implementations"*) + explicit Threat Model documentation; combined with Gfork's `--spec-lock`, it directly defeats Rattle's "vibe-coded spec weakening" failure mode. |
| **G6** | `src/main.cpp:2477-2612` (`goose asm --ct`) | `goose asm --ct=strict\|loop` already disassembles native binaries to verify constant-time assembly, **but** it is a manual single-function CLI (`goose asm --ct=strict file.goose Fn`). Neither `checkfree` functions nor `#secret` functions are automatically binary-checked after Clang/GCC `-O3` optimization inside `--verdict=full` / `evidence_bundle.goose`. | Rattle's `x86-model` highlights the real C-optimizer lowering gap (e.g., LLVM re-introducing a branch or failing to eliminate a trap). Automated post-codegen asm verification closes the highest-risk 95% of this gap at 1% of the cost. |

---

## 3. Macro-Level Synergies (Strategic Architecture)

### 3.1 The Two-Way Verification Loop: Closing Both Halves of Agentic Trust
Software written by AI agents fails in **two distinct directions**:
1. **Spec → Binary gap** (*"Does the compiled binary obey the spec?"*): Rattle attacks this aggressively via dependent contracts + MIR verification + verified x86-64 codegen.
2. **Intent → Spec gap** (*"Does the spec actually mean what we want, and did the agent weaken it?"*): Rattle's 48-hour parser bugs proved that pure mathematical verification is completely blind to flawed or weakened specs!

**Gfork's Macro Advantage**: Gfork ALREADY closes the Intent ↔ Spec gap via:
- `hardened_spec_lock_blake3` (`--spec-lock=<hex>`) + `--contracts-mutate` + `admitted_by_assert == 0`,
- `@sometimes` anti-vacuity + `goose tla audit --deep` + Layer-1 Red-Team Mutant Gates (`0` survivors),
- `goose query unslop --level=deep` (Z3 UNSAT/SAT surviving-mutant dichotomy turning every spec gap into a concrete counterexample witness $x^*$),
- `goose sim` deterministic VOPR + `storage_sim` crash-at-every-write-boundary + `elle`/`linearize` + `gpu_vopr`.

Adding Rattle's **modular signature-only caching**, **caller-discharged zero-trap APIs**, **structured agent proof-repair hints**, **contract-only PR diffs**, and **post-codegen asm verification** closes the Spec → Binary side cleanly without sacrificing Gfork's multi-target portability (Win11 + Linux/WSL2 + CUDA PTX + WASI) or `<4 ms` comptime DX.

### 3.2 Opaque-by-Default Modularity Without Dependent Types
In large AI-authored codebases, whole-program inlining into SMT solvers hits an exponential wall. AnTT's key macro insight is **opacity by default**: a caller's proof depends *only* on a callee's contract signature, never its body.
- Gfork already built the exact semantic primitive in `Track 39B-F*` (`@z3::opaque` + `opaque_proved` Pass 1 at `src/z3prove.h:1984-2005` + `ModularCall` at `:786`).
- Making **contracted callees opaque by default** under `--contracts=modular` (and fixing `HashFnSpecModular` so opaque callee body edits **never** bust caller CAS keys) achieves AnTT's O(1) modular proof scaling purely on top of existing `requires`/`ensures` + `QF_BV` Z3!

### 3.3 Shifting Human Review Economics (Safely!)
Anthropic's strongest workflow thesis — *"humans stop reading 5,000-line AI implementations and audit 40-line contracts instead"* — is only safe when **two conditions hold simultaneously**:
1. **Machine-enforced contract coverage** (`--verdict=full`, `admitted_by_assert == 0`, `surviving_traps == 0` in critical modules, post-codegen CT/checkfree asm check), AND
2. **Anti-weakening diff visibility** (`--spec-diff <base-ref>` + `--spec-lock` + `--contracts-mutate` + Layer-1 Mutant Gate).

Together, these give humans a single ≤40-line contract/TCB diff per PR where any weakened `ensures`, added `extern`/`trusted`, or new `as!` narrowing cast jumps out immediately.

---

## 4. Tier-1 & Tier-2 Micro-Level Steals (Detailed Design)

All C++ steals live strictly in **100% Gfork-only compiler files** (`src/ast_hash.h`, `src/z3prove.h`, `src/tu_z3.cpp`, `src/bce.h`) plus thin CLI dispatch in `src/main.cpp` (**0 lines in `src/typecheck*.h`, `src/lexer.h`, `src/parser.h`, or `src/codegen*.h`**).

### Tier 1 — Modular Proof Caching, Parallel Z3, Caller-Discharged Zero-Trap APIs & Agent Diagnostics (`~335–445` Gfork-Only C++ LOC)

#### T1 #1 — Signature-Only `z3fn8` CAS (`HashFnSpecModular`) (`~50` C++ in `src/ast_hash.h`, `src/z3prove.h`)
- **Problem**: `src/z3prove.h:1773` calls `fn_hasher->HashFnSpec(sp)` (`src/ast_hash.h:1098`), which traverses and hashes the full body of every reachable callee (`ast_hash.h:1146`), even `@z3::opaque` callees — defeating modular caching whenever a helper body is edited!
- **Design (Live-Audited)**:
  1. Add `HashFnSpecModular(const FnSpec *root)` in `src/ast_hash.h` (~45 LOC, reusing `HashNode`/`HashType`/`HashNotes`!):
     - Hash `root` with alpha-renamed parameter positions (not verbatim `pm.name` — so renaming a local/param never busts `z3fn`!).
     - When walking `Call` children of `root`: if `c->spec` is `@z3::opaque`, hash **ONLY** `c->spec`'s contract signature (`argtypes`, `rets`, `notes`, `requires_`, `olds`, `ensures_`) and **do NOT push `c->spec->body` onto `work`**! (`src/z3prove.h:1809-1827` ALREADY hashes `opaque_proved.count(csp)`, `IsZ3Opaque(csp)`, `Z3FuelOf(csp)`, and `bce->effects[csp]`, guaranteeing 100% soundness if Pass 1 fails on an opaque callee!)
     - Bump `try_z3fn_cache` key prefix from `"z3fn7\n"` (`z3prove.h:1768`) to `"z3fn8\n"`.
  2. **Pruned Flag Bloat**: Keep explicit `@z3::opaque` (`Track 39B-F*`) instead of adding a global `--contracts=modular` CLI flag (which fights Track 40A-Unslop-2's `−11 flags` 95/5 discipline and breaks callers relying on Z3 seeing tiny 3-line pure helper bodies); pair with **T1 #4**'s `RLIMIT_SPLIT_OR_OPAQUE` hint to name exact heavy callees to mark `@z3::opaque`.
- **Verification**: Edit the body of an `@z3::opaque` helper (keeping its `requires`/`ensures` & Pass-1 status identical) → confirm `goose query cache` / `z3fn8` reports **100% cache hit** on all callers!

#### T1 #2 — Unified `z3fn8` Cached `--verdict=full` & `sealed` Claim Replay *(Merged into `Step 42-0`; Shared-AST Threading Pruned!)*
- **Problem**: `src/z3prove.h:1751` disables `try_z3fn_cache` whenever `uses_sealed || report || collect_claims || spec_audit` (so `--verdict` / `--verdict=full` and `sealed invariant` engines get 0% `z3fn` reuse).
- **Concurrency Reality Catch**: `ContractProver` mutates the shared `Ast` **in place** during `Verdict()` (`src/z3prove.h:5731-5733`: `ast.New<BoolLit>`, `ife->cond = t`, `nobc`/`nochk`, `vc_cache`, `badges`). Multi-threading `run_spec(sp)` over shared `Ast` is a high-risk ~400-LOC data-race minefield — **pruned**!
- **Design (Unified with `Step 42-0`)**:
  - Extend the `z3fn8` cached payload (`z3prove.h:1980`) with `sealed_inv_hash` + `verdict_mode` + compact per-function `(vitems, z3_claims, mutants)` replay so `try_z3fn_cache` stays **enabled under `collect_claims`, `spec_audit`, and `uses_sealed`** (preserving exact bit-identical `--verdict=full` JSON with **0 data races**!).
  - Cold multi-file scaling stays safely process-level (`--split N` / per-file `goose test` workers).
- **Win**: Warm `--verdict=full` drops to `<50 ms` (`5–20×` faster) on single-function edits; combined with `Step 42-0` BCE→Z3 `ife->nobc` skip + empty-`pc` `Vacuous`/`core.minimize` short-circuit, cold Z3 drops `1.5–2×` with **0 nondeterminism**.

#### T1 #3 — Post-Z3 `checkfree` Discharge & Caller-Discharged Zero-Trap APIs (`~75–100` C++ in `src/bce.h`, `src/z3prove.h`, +3L `src/main.cpp`)
- **Problem (Deeper Live Gap Caught!)**: `src/main.cpp:4919-4954` runs `RunBcePass` (reporting `checkfreefails` immediately!) **BEFORE** `Z3VerifyContracts` (`:4954`), and `z3prove.h` never feeds Z3-proved `Index::nobc`/`SliceExpr::nobc` back into `checkfree` — forcing `test/phase36b_track1_verify.goose:44` (`csr_slice_mono`) to use **`trusted checkfree`**! Furthermore, a `checkfree` helper declaring `requires P` does not force callers to discharge `P` statically in normal `goose build`.
- **Design (0 New Keywords!)**:
  1. **Defer `bce.checkfreefails` reporting until after `Z3VerifyContracts` (`src/main.cpp:4955`)**: filter out any site where Z3 subsequently proved `Index::nobc` / `SliceExpr::nobc` / `Call::nobc`!
  2. **Caller-Discharged `requires` on `checkfree` Callees**: When a `checkfree` function explicitly declares `requires P`, treat `P` as a **mandatory caller-discharged obligation** at every call site (even without global `--contracts=prove`; `0` non-`trusted` stdlib breakages verified on disk; fail cleanly if `P` touches unmodeled floats `SortOf(TY_FLT) == nullptr`):
     - Inside the `checkfree` callee body, `assume_entry_req` holds unconditionally so BCE/Z3 elides internal bounds checks (**0 runtime bounds checks**!).
     - At every call site `f(args...)`, BCE + Z3 must statically discharge `P(args...)`; if unproved, emit a compile error pointing directly at the **caller site** with the missing precondition!
  3. Dogfood immediately on `csr_slice_mono` (dropping `trusted`!), `binary::SingleReadSpan<const H>` (Phase 43B/44A), and `gfork_core::page_u64_at`.

#### T1 #4 — Agent-First Structured Proof-Hole & Counterexample Diagnostics (`~70–95` C++ in `src/z3prove.h`)
- **Problem**: When Z3 fails (`r == 1` refuted or `r == 2` unknown/rlimit), agents currently receive either a coarse English label or raw SMT-LIB `(define-fun ...)` text (`src/z3prove.h:5694`), causing multi-turn guesswork (and forcing brittle string scraping in Phase 43A CEGIS!).
- **Design**:
  1. When `r == 1` (`SAT` counterexample), map scalar `Int`/`Bool` `Z3_model` constants back to **original Goose source parameter/local names** via the prover's existing `env` symbol table (`{"x": 0, "n": -1}`, filtering out internal SSA temporaries!).
  2. Emit a structured `failures[]` array in `--verdict --format=json` and `goose check --format=json` with deterministic `reason_code` + `callee_qname`:
     - `MISSING_REQUIRES`: counterexample violates an entry domain assumption (e.g., negative index, `n == 0`, overflow).
     - `OPAQUE_CALLEE_MISSING_ENSURES`: failed check depends on an uninterpreted/opaque callee return → names exact `callee_qname`.
     - `RLIMIT_SPLIT_OR_OPAQUE`: `r == 2` (`rlimit` exhausted) → names top heavy callee(s) to mark `@z3::opaque` or split via intermediate `assert`.
     - `UNMODELED_FLOAT_OR_NONLINEAR`: `r == 3` → names exact unmodeled construct (float `TY_FLT`, non-linear `a * b`, heap alias) suggesting `@verify::shadow` or bounded integer domain.
- **Win**: Powers both autonomous AI agent 1-turn proof repair AND **Phase 43A's offline Z3 CEGIS & `@z3::opaque` ranker**!

---

### Tier 2 — Contract-Only PR Diff, Named TCB Symbols & Post-Codegen ASM Gate (`~80` C++ + `~150` Pure Goose)

#### T2 #5 — Contract & TCB-Only PR Diff (`tools/verify_claims.goose --spec-diff <base-ref>`) + Named TCB Symbol Lists (`~20` C++ in `src/z3prove.h` + `~100` Pure Goose in `tools/verify_claims.goose`)
- **Mechanism (De-duped Against Live `z3prove.h:6450-6498`)**:
  1. **Named TCB Symbol Arrays in `--verdict --format=json` (`src/z3prove.h:6470`, ~20 LOC)**: `--verdict` *already* emits `contracts`, `laws`, `gpu_kernels`, `shadow_tested[]`, `escapes` counts, `buckets`, and `spec_audit` — do NOT duplicate them! Add ONLY the missing symbol-name lists: `"assumed_extern_fns":[...]`, `"trusted_fns":[...]`, and `"comptime_tcb_fns":[...]` so auditors see *which* exact functions sit in the TCB!
  2. **`--spec-diff <base-ref>` (pure Goose in `tools/verify_claims.goose`, `0` C++!)**: Uses `git archive` (mirroring `goose tla audit --base`) to extract and diff **only** the specification & TCB surface between `<base-ref>` and `HEAD`: `requires`/`ensures`/`old(...)`, `sealed struct ... invariant`, `#policy`/`#migrate`/`#view`, `@law::*`/`@spec::*`/`@sometimes`/`@verify::shadow`, `extern fn`, `trusted fn`, and `as!` escape counts. Emits a ≤40-line Markdown/JSON receipt flagging any weakened/deleted contract or increased escape count as `SPEC_SURFACE_CHANGED`!
- **Win**: Directly automates **Principle #7 Layer-1 Red-Team Mutant Gate**'s #1 check while realizing *"humans audit 40-line contracts, not 5,000-line bodies"*!

#### T2 #6 — Post-Codegen Binary/ASM Trap & CT Verifier (1% Cost of `x86-model`, `~60` C++ in `src/main.cpp` + `~50` Pure Goose in `tools/evidence_bundle.goose`)
- **Live-Code Catches Fixed (`src/main.cpp:2641,2684-2686` & `src/runtime/runtime.h:305-336`)**:
  1. **Exact 13 Real Runtime Trap Symbols**: `goose asm` (`main.cpp:2684-2685`) currently checks only 4 names (`gs_idxfail`, `gs_abort`, `gs_slicefail`, `gs_contractfail`), missing division/overflow/narrowing/panic traps! Scan ALL real symbols from `src/runtime/runtime.h:305-336`: **`gs_panic`, `gs_abort`, `gs_abort_loc`, `gs_abort_msg`, `gs_idxfail`, `gs_idxfail_at`, `gs_divfail`, `gs_divovf`, `gs_ovf`, `gs_ovf_neg`, `gs_asfail_i`, `gs_asfail_u`, `gs_asfail_f`**, plus `gs_slicefail`, `gs_contractfail`, and `ud2`/`brk` trap insns!
  2. **Closing the `--release` Inlining Blind Spot**: Clang/GCC `-O3` inlines small `static` `checkfree`/`#secret` helpers so `objdump` reports "symbol not found" (`main.cpp:2641`). When running **`goose asm --verify-gates <file.goose>`** (Clang/GCC), pass a temporary compile define **`-DGS_KEEP_VERIFIED_SYMS=1`** emitting `__attribute__((noinline, used))` ONLY on `checkfree` and `#secret`/`@constant_time` functions during the verification build (`0%` effect on normal `--release` binaries!), then verify **0 trap calls** in every `checkfree` fn and **`--ct=strict`** (0 secret branches/loads/`div`) in every `#secret`/`@constant_time` fn!
  3. Wire `--asm-verify` optionally into `tools/evidence_bundle.goose` so the DICE\* CDI attestation chain cryptographically binds **post-codegen native assembly verification** alongside `--verdict=full` and `artifact_blake3`!

---

## 5. Zero-LOC Rattle Ideas Gfork Already Ships Today

Before building anything, credit where Gfork is **already ahead of or at parity with** Rattle on `HEAD 3aaced5c`:

1. **Native Agent Guide & Skills (`AGENTS.md` / `SKILL.md`)**: Gfork already ships token-budgeted [`docs/agents.md`](file:///e:/Dev/goose/docs/agents.md) (`101/110` lines), [`docs/llms.txt`](file:///e:/Dev/goose/docs/llms.txt), [`.agents/skills/gfork/SKILL.md`](file:///e:/Dev/goose/.agents/skills/gfork/SKILL.md), and [`.agents/skills/ponytails/SKILL.md`](file:///e:/Dev/goose/.agents/skills/ponytails/SKILL.md) — plus `goose explain <CODE>` and `goose fix`!
2. **Sub-Second Edit-Run Loop**: `goose build --fast` (TinyCC shards), `goose dev`, and unified BLAKE3-256 semantic CAS (`src/cas.h`) already give sub-second incremental feedback across Windows AND Linux.
3. **Bounds-Check-Free Proved Kernels**: `checkfree`, `requires`/`ensures`/`old`, `sealed struct ... invariant`, BCE Farkas, and Z3 `QF_BV` contract elision (`SliceExpr::nobc`, `AsCast::nochk`) are already live in production (`0` runtime bounds checks in hot kernels).
4. **Anti-Vacuity & Anti-Spec-Drift Defense**: `--spec-lock=<hex>`, `--contracts-mutate`, `admitted_by_assert == 0`, `@sometimes`, `goose query unslop --level=deep`, `goose tla audit --deep`, and mandatory Layer-1 Red-Team Mutant Gates (`0` survivors) already close the exact spec-bug failure mode exposed on Rattle within 48 hours of launch.
5. **Distributed & Hardware-Failure Verification**: Rattle has **no** deterministic simulation testing (`goose sim`), **no** storage fault injection (`storage_sim`), **no** linearizability/Adya DSG checkers (`linearize`, `elle`), **no** TLA+ / `@spec` / `gfork_prism` IMDP model checking, and **no** GPU multi-seed VOPR (`39.5M` seeds/s).

---

## 6. Explicit Rejections & Tarpit Audit (Permanently Killed under `/ponytails`)

| Rejected Rattle / AnTT Feature | Why Gfork Kills It Permanently |
| :--- | :--- |
| **Custom Cubical Type Theory Proof Assistant (`antt/`) & Dependent Types** | Massive 50k–100k+ LOC complexity cliff; violates Gfork's `0`-keyword grammar, 95/5 zero-config DX, and `<4 ms` comptime; drastically narrows which LLMs and humans can author code without proof-script thrashing. Z3 `QF_BV` + `@law` + `@spec` + TLA+ + `gfork_prism` already cover 98% of real systems/DB/distributed invariants. |
| **Formal `x86-model/` + Self-Hosted Verified `-O3` Backend** | Locks the entire language to a single ISA + OS (`x86-64 Linux` only — sacrificing Win11, ARM64, CUDA PTX, and WASI!), costs 100k+ LOC, and still leaves the frontend and physical silicon in the TCB. Gfork gets multi-target peak `-O3` performance via Clang/GCC/NVCC + 6-oracle differential fuzzing (`test/compiler_laws_fuzz.goose`) + **T2 #6** post-codegen asm verification. |
| **Rust / Polonius Lifetime & Borrow-Checker Syntax** | Gfork's value semantics + `root struct` + `linear` types + 0-byte `sealed` witnesses already prevent memory leaks, UAF, and double-closes with **zero** lifetime annotation clutter (`docs/agents.md` §2). |
| **Replacing Unit Tests & DST/VOPR with Formal Proofs** | Refuted empirically in <48 hours by Rattle's own 3 verified-parser spec bugs. Proofs verify *Code ⊨ Spec*; mutation testing, `@sometimes`, `@verify::shadow`, and deterministic chaos VOPR verify *Spec ⊨ Reality*. Both are mandatory. |
| **Unpublished / Closed Slow-Kernel TCB** | Violates Gfork's open, reproducible verification ethos (`--verdict=full`, `DICE*` CDI in `evidence_bundle.goose`, independent external cross-checks like `tlc` vs Java TLC `93/94` parity and `clang` vs `gcc`). |

---

## 7. Ship / Experiment / Kill Adjudication & Unified Placement (Folded into `Step 42-0`)

| Proposal | Verdict | Est. Incremental Cost | Placement |
| :--- | :---: | :--- | :--- |
| **T1 #1: `HashFnSpecModular` (Fix `@z3::opaque` caller CAS bust + alpha param hash)** | ✅ **SHIP** | `~50` Gfork-only C++ | Folded directly into **`Step 42-0`** (`0` hot-upstream edits, `0` new flags!) |
| **T1 #2: Unified `z3fn8` cached `--verdict=full` + `sealed` claim replay** | ✅ **SHIP** | *(Unified in `Step 42-0`)* | Folded into **`Step 42-0`** (0 duplication, 0 shared-AST data races!) |
| **T1 #3: Post-Z3 `checkfree` discharge (`main.cpp:4955`) + caller-discharged `requires` on `checkfree` callees** | ✅ **SHIP** | `~75–100` Gfork-only C++ | Folded into **`Step 42-0`** (drops `trusted` on `csr_slice_mono` & backs `SingleReadSpan<const H>`!) |
| **T1 #4: Structured scalar Z3 counterexample bindings & deterministic `repair_hint` JSON** | ✅ **SHIP** | `~70–95` Gfork-only C++ | Folded into **`Step 42-0`** (supercharges agents & Phase 43A offline CEGIS!) |
| **T2 #5: Named TCB symbol arrays in `--verdict` + pure-Goose `--spec-diff <base-ref>`** | ✅ **SHIP** | `~20` C++ + `~100` Goose | Folded into **`Step 42-0`** (`tools/verify_claims.goose`, automates Layer-1 Red-Team anti-weakening!) |
| **T2 #6: Post-codegen `goose asm --verify-gates` (all 13 real `gs_*` traps + `GS_KEEP_VERIFIED_SYMS`)** | ✅ **SHIP** | `~60` C++ + `~50` Goose | Folded into **`Step 42-0`** + `tools/evidence_bundle.goose --asm-verify` |
| **Dual-compiler (`clang` vs `gcc`) equivalence spot-check in `evidence_bundle.goose`** | 🧪 **EXPERIMENT** | `~40` pure Goose | Optional `--cross-cc` flag in `tools/evidence_bundle.goose` for release crypto/storage binaries |
| **`--contracts=modular` flag & shared-AST multi-threaded `ContractProver`** | ❌ **PRUNED** | — | Preserves 95/5 flag budget & avoids mutating shared `Ast` (`z3prove.h:5731`) across threads |
| **Custom Cubical proof assistant (`antt`), dependent types, `x86-model`, verified `-O3` backend, Polonius lifetimes, dropping DST/VOPR** | ❌ **KILL PERMANENTLY** | — | Never ship (complexity cliff, single-ISA lock-in, 48h spec-bug lesson) |
