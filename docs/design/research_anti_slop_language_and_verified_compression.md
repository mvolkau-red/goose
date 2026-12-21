# Research: The World's First Proof-Carrying Anti-Slop Language (`Gfork`) — Source-Reflecting Verification, Semantic Compression & Anti-Cheating Bounds

> [!NOTE]
> **Implementation Feedback (`HEAD d5ec7774`, 2026-12-20)**: `Track 40-Unslop` (`9e8576b7`), `Track 40A-Unslop-2` (`7548c3ad`), `Track 40B-Structural` (`89ffd7c1`), and Stage `40C` `packages/gfork_evolve/` (`3daff93b`) are **✅ SHIPPED** (`src/unslop.h` 1,757 LOC; `src/unslop_structural.h` 1,700 LOC). **Empirical corrections**: `--spec-audit` (`main.cpp:3976`) and `--apply-proven` (`:4073,4990`) remain as compat aliases rather than hard-removed; `goose fix` (`main.cpp:5029-5045`) validates via `goose check` (with optional `--spec-lock=`) without auto-running `goose format`; `ComputeUnslopCasKey` (`unslop.h:928-953`) currently hashes full source text and upgrades to comment-stripped/per-fn `pre_opt_fn_hashes[sf]` CAS in **`Step 43-0`**. Line drifts: `ApplyProvenFixes` `main.cpp:2144`, `RunCodemod` `comptime.h:3851`, `SnapshotPreOptFnHashes` `ast_hash.h:1534`, `BCE::ProvenCond` `bce.h:3525`.

> **Date**: 2026-12-18 *(3-Agent Adversarial Synthesis: Frontier PL/Superoptimization Explorer + Gfork Live-Code Anti-Slop Architect + Anti-Cheating / Anti-Golfing Scrutinizer → Independent Judge Adjudication)*  
> **Triggering Thesis**: Invert both satirical compile-time LLM slop (`shorwood/slopc`) and traditional LLVM source-artifact dishonesty — turning Gfork's existing **5-Axiom Core** (`AstSemanticHasher`, `Z3Prove`, `BCE` Farkas, `effects<F>()`, `linear`/`sealed invariant`, `@law`, `@scenario`, 270× CSR `stdlib/egraph.goose`, `goose fix --codemod`) into a **proof-carrying anti-slop fixpoint** (*internal `/ponytails` with exact compiler proofs*), while ruthlessly testing anti-cheating, anti-golfing, and micro-LLM-in-compiler tradeoffs.  
> **Guardrails**: **0 new reserved keywords** · **0 lines in hot upstream `src/typecheck*.h` / `lexer.h` / `codegen*.h` (Principle #9)** · **`docs/agents.md` ≤ 110 lines** *(live: 101/110)* · **0% `--release` hot-path tax** · **0 neural weights in compiler TCB**.

---

## 1. Executive Verdict: Inverting `slopc` AND LLVM

- **`shorwood/slopc`** (Rust `#[slop]` macro) represents generative slop at its extreme: hiding unverified LLM hallucinations behind `todo!()` inside `target/slop-cache/`, breaking code review, auditability, and source-vs-binary truth.
- **Traditional compilers (LLVM/GCC)** commit *reverse source-artifact dishonesty*: they silently erase dead branches, tautological guards, unused parameters, and wrapper bloat *after* lowering to MIR/IR — producing fast binaries while leaving the saved `.goose` source permanently bloated for every future human, AI agent, and static tool.
- **Gfork's Unique Moat**: Gfork already computes **~80% of the exact mathematical proofs needed to detect and safely compress slop** inside its closed-world compiler (`AstSemanticHasher`, `Z3Prove`, `BCE` Farkas, `Optimizer`, `Purity`, `ComptimeDeclTables`, CSR `egraph.goose`, and `goose fix --codemod` / `--apply-proven`). Reflecting those proofs **back into explicit, diff-reviewable `.goose` source patches** — under a hardened `--spec-lock` and Anti-Golfing Gate — makes Gfork the first **Proof-Carrying Anti-Slop Language**.

---

## 2. Formal Structural Taxonomy of Code Slop (8 Orthogonal Taxa)

Given a program $P$, its specification/contracts/scenarios $\Phi$ over observable boundary $B$, and a dual **Human-Comprehension + Machine-Sympathy Cost Model** $C(P) = \alpha C_{\text{read}}(P) + \beta C_{\text{exec}}(P)$, structural slop is excess interior entropy:

$$\text{Slop}(P \mid \Phi) \;=\; C(P) - \min_{P' \models \Phi} C(P')$$

**Trust-Boundary Axiom** *(matching `.agents/skills/ponytails/SKILL.md:46` — "Never cut")*: Code at explicit `@boundary` / `extern` / crypto / auth / consensus / durability / `SingleReadCursor` perimeters is part of $\Phi$, never slop. Everything *interior* decomposes into **8 taxa**:

| ID | Slop Taxon | Formal Signature | Exact / Semi-Decidable Detector |
| :--- | :--- | :--- | :--- |
| **S1** | **Negative-MDL Abstractions** | Private helper with `uses == 1 && stmts < 8` (Carmack rule) or parameter constant across all closed-world call sites. | **Exact** (`Optimizer::ReachTree` + `Scan` + constant-param lattice). |
| **S2** | **Semantic Clones Modulo Theory** | Distinct AST subtrees/fns with $e_1 \equiv_{\mathcal{T}} e_2$ modulo $\alpha$-renaming, comments, and Z3-proved `@law`s. | **Exact / Bounded** (`src/ast_hash.h` `pre_opt_fn_hashes` + `HashNode` + `egraph.goose` `E-Stitch`). |
| **S3** | **Proof-Shadowed / Entailed Checks** | Interior guard $g$ where static context $\Gamma \models g$ (already implied by `sealed invariant`, `requires`, `linear`, or dominating branch). | **Sound** (`Z3Prove::IfValue` + `BCE::ProvenCond` + Farkas `"neg_cycle"`). |
| **S4** | **Phantom & Dead-Effect Structure** | Unreachable branches ($\Gamma \models \neg c$), unconstructible error variants, unused locals/params/fields/imports, unwritten `var`, dead private fns. | **Exact** (`Optimizer::Reach`/`Analyze` + Gfork-only `src/slop_audit.h` + Z3 feasibility). |
| **S5** | **State & Representation Entropy** | Structs with $\ge 3$ unconstrained `bool` flags ($2^k$ states when $m \ll 2^k$ are valid), cache-straddling field layouts, redundant derived mutable fields. | **Exact** (Stage-1 `decl_field_layouts` + `decl_fields` + Z3 reachable-state check). |
| **S6** | **Vacuous / Zero-Leverage Tests & Specs** | Tests whose removal leaves the killed-mutant set unchanged; vacuous/folded-false contracts; silent `assert` admits. | **Decidable** (`--contracts-mutate`, `Vacuous()`, `admitted_by_assert`, mutant-kill hitting set). |
| **S7** | **Text-Shape Local Optima** | Verbose imperative/branching shapes equivalent to a strictly cleaner & faster canonical algorithm/representation. | **Bounded Search** (Source-level EqSat + Stage 40C `gfork_evolve` `CVT-MAP-Elites` `(MDL, PMU)`). |
| **S8** | **Ceremony & Semantic/Taste Slop** | Parasitic comments restating syntax (`// increment i`), generic noun-slop (`Manager`/`Helper`), tangled multi-responsibility boundaries. | **Deterministic grammar** (eliminate ceremony) + **optional advisory System-1 scorer** (outside TCB). |

---

## 3. Two Hard Mathematical Laws (Preventing False Deletion & Code Golf)

### 3.1 Law 1 — Class-A vs. Class-B Bright Line & The Surviving-Mutant Dichotomy
**Empirical Warning (`arXiv:2604.17717`, Bilal et al.)**: Ground-truth evaluation of state-of-the-art dynamic/test-driven code debloaters (*Chisel, Razor, Blade*) proved they **falsely remove up to 94% of genuinely needed code** (trust-boundary validation, OOM/corrupt-input recovery, security checks) because test suites and `@scenario`s are *always* strictly incomplete ($\mathcal{D}_{\text{scenario}} \subsetneq \mathcal{D}_{\text{prod}}$).

| Class | Mathematical Criterion | Permitted Automation | Hard Safety Boundary |
| :--- | :--- | :--- | :--- |
| **Class A: Lossless Equivalence-Preserving Compression** | $\forall x \in \mathcal{D}_{\text{type}}.\; \llbracket P'(x) \rrbracket = \llbracket P(x) \rrbracket$ (identical values, traps, `effects<F>()`, CT trace, ABI) | **Safe via explicit `goose fix file.goose`** (NEVER silent during `goose build`!) when proved by Z3/BCE/`egraph`/reachability. | Zero behavior change on *any* input. |
| **Class B: Lossy Spec-Covering Minimization** | $\forall x \in \mathcal{D}_{\text{spec}}.\; \llbracket P'(x) \rrbracket = \llbracket P(x) \rrbracket$ where $\mathcal{D}_{\text{spec}} \subsetneq \mathcal{D}_{\text{type}}$ | **NEVER in `goose build` or `goose fix`.** Strictly opt-in in Stage 40C `packages/gfork_evolve` under `--allow-lossy` + hardened `--spec-lock` + `@verify::shadow` + `@law` fuzzing + human diff review. | **Hard-banned** on `@boundary`, crypto (`tls_crypto`, `blake3`, `ct_sort`, `secret`), auth (`oidc`), consensus (`gfork_vsr`), durability (`gfork_core`, `s3_dr`), and `SingleReadCursor`. |

**The Surviving-Mutant Dichotomy (Inverting `arXiv:2604.17717`)**:
When mutating or deleting code $m(P)$ still passes all contracts, `@law`s, `@scenario`s, and `@expect`s, **never auto-delete**. Run the Z3 Equivalence Query $\exists x \in \text{Dom}(\text{requires}, \text{invariant}).\ \llbracket P \rrbracket(x) \neq_{\text{obs}} \llbracket m(P) \rrbracket(x)$:
- **UNSAT** $\implies$ **Proved Equivalent Mutant = True Semantic Slop** → safe Class-A deletion with proof certificate.
- **SAT with concrete witness $x^*$** $\implies$ **Spec Gap!** Present $(x^*, P(x^*), m(P)(x^*))$ so the developer/agent either: *(a)* strengthens `@expect`/`ensures`/`@scenario` from $x^*$, *(b)* tightens `requires`/`sealed invariant` to exclude impossible $x^*$, or *(c)* explicitly confirms a dead requirement.
- **Dual Pass on Tests (Killing S6)**: Any `@expect` / test with zero marginal mutant-kill power (and zero unique `@sometimes` coverage) is flagged as **Test Slop**.

### 3.2 Law 2 — The 4-Invariant Anti-Golfing Lexicographic Gate
Optimizing raw LOC, token count, or AST node count triggers Goodhart's Law — producing unreadable bit-packed code golf and boolean-flag god-functions (violating `/ponytails:38, 51, 52, 60`). Any anti-slop judge must enforce **4 hard invariants first**:
1. **Zero Verification / Security Regression**: `--verdict=full` PASS, hardened `spec_lock_blake3` unchanged, `0` deleted `@boundary` checks or `#secret`/`#pii` notes, `0` new `EF_ABORT`/`trusted`/`extern`/`as!`.
2. **Readability & Complexity Ceiling**: Rejects any rewrite increasing max expression AST depth (cap `<= 6`), control-flow nesting depth (cap `<= 4`), cyclomatic complexity ($\Delta CC \le 0$), struct `bool`-field count, boolean mode-switching parameters, or unexplained magic literals (preserving named `const` symbols as opaque atoms).
3. **No Complexity Laundering**: Measures **User Source + Expanded `#insert #run` Comptime AST + Local Helpers + `comptime_tcb` jointly** so complexity cannot be hidden in macros.
4. **Carmack–Muratori Abstraction Band (`/ponytails:51`)**: Inline private non-boundary helpers with `uses == 1 && stmts < 8`; extract shared `E-Stitch` abstractions *only* when `uses >= 2 && stmts >= 8` under a navigation- and arity-penalized MDL objective:
   $$\Delta_{\text{MDL}}(H) = \sum_{s \in M(H)} C_{\text{read}}(s) - \Big(C_{\text{read}}(H) + \sum_{s \in M(H)} C_{\text{call}}(H, \vec{a}_s) + \lambda_{\text{nav}} |M(H)|_{\text{files}} + \lambda_{\text{arity}} \max(0, \text{arity}(H) - 3)^2\Big)$$

---

## 4. The 4-Layer Gfork Anti-Slop Stack (Live Compiler Seams)

| Layer | Mechanism & Exact Live Gfork Seams (`file:line`) | Est. Cost (Principle #9 Safe) |
| :--- | :--- | :--- |
| **Layer 0: Zero-Cost Compiler Slop Auditor** (`--unslop`, `goose query unslop`, `checks::anti_slop`) | **Reuses already-computed compiler facts**:<br>• `Ast::SnapshotPreOptFnHashes()` (`src/ast_hash.h:1328-1335`) + `HashNode` (`:395-870`) → exact O(N) semantic-duplicate fns, structs, enums, and blocks (`>= 12` nodes) across renames/comments;<br>• `Z3Prove::IfValue` (`src/z3prove.h:4455`) + `BCE::ProvenCond` (`src/bce.h:3468`) + `ExtractBceSubProof` (`src/bce_claims.h:16-191`) → provably redundant `if` guards & dead branches with machine-checkable Farkas/unsat-core receipts;<br>• `Optimizer::{Reach,ReachTree,Scan,Analyze}` (`src/optimize.h:245-574`) → dead private fns, 1-caller Carmack micro-wrappers, unwritten `var`, post-`return` dead code;<br>• 100% Gfork-only `src/unslop.h` (shipped `9e8576b7`, `1,180` LOC in `src/tu_comptime.cpp`; `0L` in `src/typecheck*.h`!) → `U1–U5` pre-opt zero-FP audit;<br>• Pure-Goose `checks::anti_slop()` (`stdlib/checks.goose`, Tier-2 `Track 40B-Structural` / `Dir 1`) over `decl_field_layouts`/`decl_effects` → bool-flag struct bags (`>= 3` bools), cache-straddling layouts, unannotated `pure fn`, and capability/effect creep (`EF_ALLOC`/`EF_BLOCKING`/`EF_NET`). | Shipped `src/unslop.h` (`9e8576b7`, `0` keywords, `0L` in `typecheck*.h`, `0` `agents.md` lines, `0%` `--release` tax) |
| **Layer 1: Proof-Carrying Source Compression** (Zero-arg `goose fix file.goose` / `--codemod`) | Reuses live `goose fix --codemod` (`src/comptime.h:3698-3847`, `ct_edit_bytes`/`ct_edit_lines` + auto-`goose format`) & `ApplyProvenFixes` (`src/main.cpp:2062-2134`) so **bare `goose fix file.goose`** defaults to applying ALL `proven_lossless` edits (compiler diagnostics + `U1–U5`/`U2-Discard`, auto-formatted with atomic `--verdict=full --spec-lock` rollback — killing separate `--apply-proven` & `--deslop` flags!), plus **~80-LOC pure-Goose `E-Stitch` anti-unification** over live 270× CSR `stdlib/egraph.goose:270-554` modulo Z3-proved `@law`s in Stage 40C! | `~15–40` C++ glue + `~330–400` pure Goose |
| **Layer 2: Spec/Scenario Shape-Breaking Search** (Stage 40C `packages/gfork_evolve/`) | Composes `@scenario` + `requires`/`ensures` + `@law` + `@verify::shadow` + hardened `--spec-lock` + `CVT-MAP-Elites` + `GforkOpt` `qLogNParEGO` over **(Anti-Golfing Readability MDL, PMU Cycles)** Pareto front + `SmoothE` e-graph cost adjoint + Layer-1 Red-Team Mutant Gate (`0` survivors), materializing winners back to plain formatted `.goose` via `goose synth --eject` / git diff! | `~100–140` Goose inside Stage 40C (`0` C++) |
| **Layer 3: Untrusted Micro-Model *Beside* the Compiler** (`bench/ml_pilots/slop_scorer/`) | Strictly advisory, outside TCB (see §6). | `0` C++ (`~80–120` Goose Tier-0 `.rodata` + external `GOOSE_SYNTH_URL`) |

---

## 5. Five Live Anti-Cheating Soundness Loopholes (✅ SHIPPED in `Track 39B-AC`, Commit `f9eecadd`)

Auditing live `src/z3prove.h` & `src/purity.h` exposed 5 concrete agent cheat vectors that would undermine any anti-slop or evolver loop — closed in **`Track 39B-AC` (`f9eecadd`, `8/8` mutants killed, 0 hot-upstream edits)**:

1. **`assert(false)` Branch-Pruning Bypass (`src/z3prove.h:3713`)**: Literal `assert(false)` returned `false` *before* recording `unproved_assert_pc_ids`, allowing `if hard_case { assert(false); }` to prune the hard branch and pass `--verdict=audit|full` with `admitted_by_assert == 0`. → **Fix**: Record reachable literal `assert(false)` as `admitted_by_assert` before pruning.
2. **`spec_lock_blake3` Coverage Gaps + Native `--spec-lock=<hex>` CLI Gate (`src/z3prove.h:5928-5959`, `src/main.cpp`)**: Missed parameter/return types, `sealed`/`linear`, program-local `packages/` (`bucket_of == 1`), `@verify::shadow`, `@law::*`, `@scenario`, `@constant_time`, `#secret`/`#pii`, and `@expect`/`#check #run` inventory, with no native `--spec-lock=<hex>` CLI gate. → **Fix**: Add native `--spec-lock=<hex>` flag and hash all of the above.
3. **Contract Helper-Body Hollowing (`src/z3prove.h:5935-5936`)**: Hashed `"ens:valid(r)"` without hashing `valid()`'s body, permitting `pure fn valid(x) { return true; }` hollowing. → **Fix**: Include `AstSemanticHasher` digest of the transitive pure-helper callee closure inside `spec_lock_blake3`.
4. **`B_EXIT` / `B_ABORT` Escape (`src/purity.h:319, 396`, `src/z3prove.h:3711, 5975`)**: `B_EXIT` set `EF_IMPURE` instead of `EF_ABORT` (bypassing `!effects<f>().has(Abort)`), and reachable `B_ABORT`/`B_EXIT` in contracted functions was not gated in `pass`. → **Fix**: Add `EF_ABORT` to `B_EXIT` and fail `--verdict=full` on reachable unproved `B_ABORT`/`B_EXIT` in contracted functions.
5. **`trusted` / `narrowing` Escape Delta (`src/z3prove.h:5975-5978, 6025`)**: Logged in JSON without fail-closed delta checking. → **Fix**: Include `program_trusted` and `program_narrowing` in `--spec-lock` baseline (or `--no-new-escapes`).

---

## 6. Micro-Model Inside vs. Beside the Compiler ("Propose–Prove–Compress")

### Why Embedding an LLM Inside `goose.exe` Is Permanently Killed
- **Binary bloat (`7×–140×`)**: Live `goose.exe` is `14.31 MB` (Goose + Z3 + TinyCC + `cute_spirv`); a `135M`–`3B` Q4 model adds `100 MB–2 GB`.
- **Compile slowdown (`100×–10,000×`)**: Warm CAS `<0.2 ms` / `goose fix` `23.9 ms` vs. `2–15 s`/fn for a 150-token rewrite on GTX 1050 Ti / CPU.
- **Determinism, CAS & Security Destruction**: Breaks bit-deterministic BLAKE3 CAS, `--comptime-pure`, and `DICE*` measured-boot CDI; hits a 4-month weight obsolescence cliff; turns untrusted `.goose` comments into compile-time prompt-injection RCE; and `e:\Dev\goose` (`~2.2M` tokens) is `10,000×` too small to pretrain a codegen LLM on 4 GB VRAM.

### Where an Out-of-Band Micro-Model *Beside* the Compiler Is a Smart Experiment (`bench/ml_pilots/slop_scorer/`)
Deterministic Layers 0–1 eliminate ~85% of structural slop with `0%` hallucination. The **only** remaining gap is **human semantic taste** (generic naming like `Manager`/`handle_data`, premature abstraction boundaries, tangled responsibilities, *"what" vs. "why"* comments, and naming `E-Stitch` extracted helpers):
1. **Tier-0 (`<20 KiB` pure-Goose `.rodata` linear/tree classifier, `~14 ns/fn`, `0` GPU)**: Scores deterministic compiler features (`ast_nodes`, `param_count`, `max_nesting`, `bool_params`, `effect_bits`, `ident_entropy`, `comment_ratio`, `caller_count`, `slop_audit` counts), auto-resolving 75–85% of functions under Conformal Risk Control (`CRC`, $\alpha = 0.05$).
2. **Tier-1 (Optional External Edge Encoder via `GOOSE_SYNTH_URL`)**: Closed-output System-1 encoder (`SetFit` 33M–110M `2–8 ms`, `DeBERTa-v3-small` 44M, or `ModernBERT-base` 149M `10–30 ms`, `<0.8 GB` VRAM) outputting a fixed rubric `{ naming_slop, abstraction_bloat, tangled_responsibility, comment_noise }` (`0%` syntax hallucination!) — trained in minutes on **1,000–3,000 `(before_ponytails, after_ponytails)` git diffs from this very repo**! Strictly advisory (never gates `--verdict=full`, Z3, `#policy`, or auto-deletes code).
3. **Out-of-Band Refactor Proposer (`goose deslop --propose`)**: Calls external `llama-server` / cloud *Minions* via `GOOSE_SYNTH_URL` strictly offline, gated by hardened `--spec-lock` + `--verdict=full` + `@verify::shadow` + Anti-Golfing Gate + human diff approval.
4. **Kill-Gate**: Run a 2-hour `$0` pilot in `bench/ml_pilots/slop_scorer/` on 500 historical Gfork commits. If Tier-1 does not beat Tier-0 + deterministic `slop_audit` by $\ge +15\%$ F1 at $<5\%$ FPR → **kill Tier-1 and keep 100% pure-Goose deterministic + Tier-0!**

---

## 7. Ship / Experiment / Kill Adjudication Summary

| Proposal | Verdict | Placement |
| :--- | :---: | :--- |
| **5 Live Anti-Cheating Closures (`assert(false)`, hardened `--spec-lock`, helper-body hashing, `B_EXIT` `EF_ABORT`, escape-delta)** | ✅ **SHIPPED (`f9eecadd`)** | **`Track 39B-AC`** (`src/z3prove.h`, `src/purity.h`, `src/main.cpp`) |
| **Tier-1 Read-Only `--unslop` + `goose query unslop` (`U1–U5` 5 Zero-FP Rules + Hardcoded Shields + 7-File 0-FP Gate)** | ✅ **SHIPPED (`9e8576b7`)** | **`Track 40-Unslop` (Phase 40 Step 0)** (`src/unslop.h` `1,180` LOC in `tu_comptime.cpp` + `comptime_iface.h` + `main.cpp`, 21/21 = 100.0% precision, 0 FP) |
| **95/5 Verb-Default Collapse (−11 Flags Killed!) + `U2-Discard` + `todo<T>` + `goose sim` Auto `-O1`/BCE + Zero-Arg `goose fix`** | ✅ **SHIP POST-40A** | **`Track 40A-Unslop-2` (Post-40A / Pre-40B)** (`~120–140` Gfork-only C++ + `~10` Goose: `goose dev` = POC, `goose check` = daily + Tier-1 advisory, `--verdict=full` = Deliver gate, `--release` = reject reachable `todo<T>`/`dbg`, zero-arg `goose fix` = apply all `proven_lossless`, `0` hot-upstream logic edits, `0` new keywords) |
| **Tier-2 Cross-Boundary Structural & Advisory Audit (`query unslop --level=proven\|advisory\|structural\|deep`: `U6`–`U10`, `checks::anti_slop()`, `Dir 1` & `Dir 3`, Data-Gated Post-40B)** | ✅ **SHIP DATA-GATED POST-40B** | **`Track 40B-Structural` (Pre-40C)** (`src/unslop_structural.h`, `~380–490` Gfork-only C++ + `~90` Goose `checks::anti_slop()`, strictly advisory + PMU/SAVI verified) |
| **Layer 2 + 3-Tier Self-Compiling Pattern Engine (`Tier A` 30–80 Z3 `.rodata` + `Tier B` `<0.25 ms` Multi-Tenant `GforkSearch` Structural RAG [`tenant=1..5`] + `Tier C` RVSDG/`Statewalk DP` + `E-Stitch` LGG + Futamura Auto-Graduation) + `bench/unslop_factory/`** | ✅ **FUSE INTO 40C** | Stage 40C `packages/gfork_evolve/` (`evolve::optimize(file, fn)` 1-line entrypoint) + `tools/slop_corpus.goose` + `bench/unslop_factory/` (`0` C++ LOC, 100% pure Goose) |
| **Layer 3 & Path-B Neural Pilots (`B1` Tier-0 `.rodata` `14 ns`, `B2a` `SetFit`/`ModernBERT` `<1.2 GB`, `B2b` `EggMind` `egraph` schedule net `<256 KiB` `.rodata`)** | 🧪 **EXPERIMENT** | Isolated `bench/ml_pilots/` (`0` `src/` LOC; strict held-out Phases 37–39 real-diff eval & hard kill-switches) |
| **Drop external `clang`/`gcc -O3` (QBE/TPDE/Cranelift) · Roc/Hazel `TY_ERROR` poison execution · `FnSpec` return-slot cloning / `_` dropping `linear` · Blind auto-loop-fusion · Bulk-import 1k–5k LLVM `InstCombine` rules / raw-text RAG · Embedded generative LoRA (`B3`) in `goose.exe` · Auto-deleting uncovered `@scenario` code · Raw-LOC code golf · Silent `goose build` source mutation** | ❌ **KILL PERMANENTLY** | Never ship (2×–18× SIMD/regalloc regressions, 10k–20k C++ UB tarpit, LLVM `undef`/`poison` unsoundness, `arXiv:2604.17717` 94% false-deletion trap, Goodhart golf, CAS/security destruction) |

---

## 8. Point-3 Implementation & Closed-Loop Dogfood Spec (`Track 40-Unslop`, ✅ SHIPPED `9e8576b7`)

Synthesized from a dedicated 3-agent trio (`UX/Dogfood Scientist`, `Live-Code Architect`, and `False-Positive & Agent-Workflow Scrutinizer`) auditing live flagship files (`gfork_ledger`, `gfork_search`, `blake3`, `secret`, `ct_sort`, `gpu_hybrid`, `gfork_core`, `storage_sim`, `spec`).

### 8.1 Tier-1 Zero-FP Scope (`~265–305` Gfork-Only C++, `0` Hot-Upstream Logic Edits)
- **2-Phase `UnslopPreOptScan` Architecture**: Because `Optimizer` mutates `b->stmts` in place (`prune_dead`, `src/optimize.h:267`) and marks inlined callees `sp->live = false` (`:678`), run read-only `UnslopPreOptScan(ast, *purity, ctx)` right at `src/main.cpp:4638` (beside `ast.SnapshotPreOptFnHashes(true)`, **before** `RunOptimizer`). Place `src/unslop.h` (`~220–260` LOC) inside `src/tu_comptime.cpp` right beside `src/query.h` (`RunQueryUnslop`, `~35` LOC) + `~10L` dispatch in `src/main.cpp` (**0 lines** in `typecheck*.h`/`bce.h`/`z3prove.h`/`optimize.h`/`lexer.h`, **~3.3 s** rebuilds, **0 new keywords**, **0 `docs/agents.md` lines**, **0% `--release` tax**).
- **Mandatory Monomorphization Intersection Rule**: For generic/const-generic fns, `U1`/`U2` MUST hold across **all live `FnSpec`s** sharing `(fileidx, line, col)` before emitting `proven_lossless`; skip `stdlib/` and `ast.runsites` generated spans by default.
- **The 5 Strictly `proven_lossless` Rules**:
  1. **`U1` Unwritten `var` → `let`**: Non-param, non-global `VarDef` with `isvar && writes == 0 && addrof == 0` across all live specs.
  2. **`U2` Unused Local Variables**: Non-param, non-global, non-`_`, non-`linear` local with `reads == 0 && writes == 0 && addrof == 0` (exempt `#if`/`const if` dead arms).
  3. **`U3` Unreachable Post-Terminator Stmts**: Syntactic statements/tail immediately following `return`/`break`/`continue`/`abort`/`exit` in the same block (captured pre-`prune_dead`).
  4. **`U4` Unused `import` Modules**: Non-`#import`, non-platform imports contributing `0` resolved symbol, ADL `::`, or re-export references in that file.
  5. **`U5` Exact Intra-File Semantic Duplicate Fns**: Groups `ast.pre_opt_fn_hashes[sf]` (`>= 12` AST nodes, **same file only** to preserve 1-dependency-cone isolation!), hard-exempting `requires`/`ensures`, `@z3::*`, `#cold`, `@constant_time`, `simd fn`, `#gpu_kernel`/`#gpu::kernel`, `@spec::*`, `@law::*`, `@expect`, `export`, `extern`, `test/`.

### 8.2 Live-Verified False-Positive Shield Catalog (Hardcoded, Zero `// unslop-ignore` Spam!)
Auditing live flagship code caught 45+ concrete traps that naive rules would misfire on — **all permanently shielded**:
- **CT Barriers & Defense-in-Depth**: `stdlib/ct_sort.goose:278` (`ct_select(false, ...)` scratch wipe), `stdlib/secret.goose:79-132`, `stdlib/gpu_hybrid.goose:361-362` (`prev - prev == 0.0` NaN idiom), `packages/gfork_search/gfork_search.goose:1701,1751,1764` (`doc_tenant` re-check), `slice.len < 0` guards.
- **ABI / `#align` / `sizeof` Structs**: `packages/gfork_ledger/gfork_ledger.goose:53-88` (`Account.reserved`), `gfork_search.goose:53-57,197-212`, `gpu_hybrid.goose:262-264`, `stdlib/time.goose:299-301` (`SystemClock._tag`).
- **Z3 Modularity, GPU Kernels & `simd fn`**: `test/track39b_z3_proofs.goose:58-72` (`@z3::opaque`/`#cold`), `gfork_ledger.goose:170-251` (symmetric named Z3 theorems with identical AST hashes), `gfork_search.goose:562-586` & `gpu_hybrid.goose:16-126` (`#gpu::kernel` 0-direct-call refs), `stdlib/blake3.goose:159-426`.
- **Orthogonal Bool Configs & Monomorphized Seams**: `stdlib/spec.goose:76-83` (`VerifyOpts`), `stdlib/storage_sim.goose:1316-1319` (`SimS3`), `stdlib/time.goose:311-312` (`Clock`), `stdlib/gfork_core.goose:898-930` (`BlockIo<D>`).
- **Automated 7-File 0-FP Gate**: `Track 40-Unslop` MUST pass with **`0` false positives** across `gfork_ledger`, `gfork_search`, `gfork_opt`, `blake3`, `secret`, `ct_sort`, and `gpu_hybrid`!

### 8.3 Compact CLI & Agent Protocol (`gfork.unslop.v1`, ~55–75 Tokens/Finding)
- **`goose check --unslop [--format=text|json|sarif] [--fail-on-proven] <file.goose>`**: Default exit `0` (read-only advisory); `--fail-on-proven` exits `1` for Layer-1 Red-Team Gate.
- **`goose query unslop <file.goose> [--fn=<pat>] [--budget=15] [--diff-base=<git_ref>] [--format=text|json|sarif]`**: Capped by default (`--budget=15`, max 10/file) to prevent LLM thrashing; deterministic `fix_id = "us_" + blake3(rule|file|line|col|fn_hash)[0..8]`; sorted by `(tier, impact, file, line)`; emits `{ fix_id, rule, taxon, tier, proof_kind, file, line, fn, msg, suggestion, edit_hint }`.

### 8.4 Closed-Loop Dogfooding & 4 Data-Driven Post-Dogfood Directions
1. **Immediate Agent Loop (`.agents/skills/gfork/SKILL.md` Step 4)**: Run **once** at Round 0 (never inside an iterative thrash loop!) before Round-1 `/ponytails` auditors + enforce `goose check --unslop --fail-on-proven` in the Layer-1 Red-Team Gate across Stages `40A–40D`.
2. **Day-1 Scientific Baseline (`bench/unslop_eval/`)**: Sweep all `113+` live `.goose` files + backtest against real historical `/ponytails` commits **`72b1c647^ -> 72b1c647`** (`-1,266 net LOC` across 74 files) & **`cc920bd6^ -> cc920bd6`** (`104` files); measure Stage 40A–40C Step 4 wall-s & accept-rate via `scripts/profile_agent_tools.py` (**hard kill-switch**: delete any rule `< 90%` accept rate or causing `>= 1` Z3/CT/ABI regression).
3. **4 Sequenced Tier-2 Directions (Strictly Triggered by Live Telemetry)**:
   - **Dir 1 (`--advisory` + Guarded `U6`)**: BCE/Z3 redundant branches (under §8.2 CT/GPU/NaN/`slice.len < 0`/`@boundary` shields), 1-caller Carmack wrappers, Z3-proved unreachable-state bool bags, seam-aware unused params/fields → promote only rules `>= 90%` accept rate & `0` FP on the 7 flagship files.
   - **Dir 2 (Zero-Arg `goose fix file.goose` Auto-Apply — Folded into `Track 40A-Unslop-2`)**: Wire `proven_lossless` `edit_hint`s into existing `ApplyProvenFixes` (`src/main.cpp:2061`) + `--codemod` as the bare `goose fix` default with atomic `--verdict=full --spec-lock` rollback (`>= 99.5%` precision, `0` regressions — killing `--apply-proven` & `--deslop`!).
   - **Dir 3 (UNSAT/SAT Surviving-Mutant Dichotomy `--with-mutants`)**: Pair Layer-1 Red-Team mutants with bounded Z3 equivalence (`UNSAT` = dead slop; `SAT(x*)` = spec-gap witness) → kill Z3 pass if `UNKNOWN > 50%` or `< 60%` of `SAT` witnesses yield real `@expect`/`ensures` upgrades.
   - **Dir 4 (`E-Stitch` over `egraph.goose` + 2h `bench/ml_pilots/slop_scorer/`)**: Stage 40C `E-Stitch` modulo Z3 `@law`s (kill unless `>= +20%` accepted compressions over `U5`); isolated 2h Tier-0 `.rodata` (`14 ns`) vs. external `SetFit`/`ModernBERT` trained on `git log` before/after `/ponytails` diffs (temporal split: train Phases 1–36, test 37–39; kill Tier-1 unless `>= +15%` F1 at `< 5%` FPR!).

---

## 9. Pillar 1 — Explicit Discard (`_ = foo()`, `let v, _ = foo()`) & Dead-Return-Slot Analysis (`U2-Discard`, `U7`)

Synthesized from a dedicated 3-agent trio (`Wild Frontier PL Explorer`, `Gfork Live-Code Re-Composition Architect`, and `Perf-Physics & Two-Regime Scrutinizer`) after `Track 40-Unslop` landed in `9e8576b7`.

### 9.1 Already Live Today (`0` New LOC)
- Bare **`_ = expr;`** ALREADY parses and lowers to `let _ = expr;` (`src/parser.h:5348-5357`), satisfies `CheckStmtExpr`'s failure-result warning (`src/typecheck_flow.h:3912-3923`), sets `@must_use` `discarded = 0` (`src/comptime.h:513`), **still hard-rejects dropping `linear` handles** (`TrackLinear` at `src/typecheck_flow.h:3989`), and already produces **`0` false positives** in live `src/unslop.h`.
- Multi-return partial discard **`let v, _ = fast_fn()`** works natively, and Clang/GCC `-O3` `SROA`/`DSE`/`DAE` already eliminates ~95% of unused fixed-size out-params with `0` Goose compiler C++.

### 9.2 Three Surgical Upgrades (vs. Two Killed Tarpits)
| Mechanism | Verdict | Cost & Exact Payoff |
| :--- | :---: | :--- |
| **`U2-Discard`: Flag `_ = pure_fn(...)`** | ✅ **SHIP (`Track 40A-Unslop-2`)** | `~15` C++ in `src/unslop.h`: discarding a pure call (`Purity::effmask == 0`, trap-free) has zero observable effect — catches leftover Zig-style `_ = x;` hacks while keeping `_ = fast_mutator()` 100% legal! |
| **Advisory `_ = fallible_fn(...)` (non-test)** | 📋 **ADVISORY (`Track 40A-Unslop-2`)** | `~15` C++ in `src/unslop.h`: flags LLMs reflexively silencing fallible returns (`-> T, Err` / `bool`) outside `test/`. |
| **`U7`: Closed-World Dead-Return-Slot Audit** | ✅ **SHIP (`Track 40B-Structural`)** | `~45–55` C++ in `src/unslop_structural.h`: when **100%** of closed-world callers of a private multi-return fn discard slot $k$, propose deleting slot $k$ from source. **Huge Gfork multiplier**: `src/optimize.h:550, 572` sets `info.noinline = true` whenever `rets.size() > 1`, so dropping a dead 2nd return slot flips `multiret -> false`, immediately unlocking **Goose AST inlining, `BCE`, and `LoopShaper`**, plus eliminating scratch stack allocation (`VarDecl::CgStmt`)! |
| **Compiler `FnSpec` Return-Slot-Mask Cloning** / **Dropping `linear` via `_`** | ❌ **KILL** | $2^R$ specialization explosion + hot-upstream `typecheck_calls.h` churn for a 5% `#noinline` edge case; allowing `_` on `linear` breaks `SecretBytes` wipe & `SingleReadCursor` TOCTOU! |

---

## 10. Pillar 2 — Zero-Flag Two-Regime Development (`goose dev` = POC vs. `--verdict=full` / `--release` = Deliver; −11 Flags Killed!)

### 10.1 Why Roc/Hazel Execution Past Type Errors (`TY_ERROR`) Is Killed in Goose (❌ KILL)
Roc and Hazel are pure GC'd functional languages with uniform boxed values. In Goose (unboxed C11/AVX2 + static Tarjan `BoundStacks()` watermarks + `classroots` provenance + `linear` consumption + `[[noreturn]] Error()` across `126` hot-upstream conflict sites in `src/typecheck*.h`), an ill-typed node lacks a valid `FixedSize` or stack class — causing C11 UB / watermark corruption *before* execution even reaches the broken branch (`10k–20k` C++ LOC tarpit).

### 10.2 The 95/5 Zero-Config Verb-Default Collapse (`Track 40A-Unslop-2`, `~10` Goose + `~120–140` Gfork-Only C++, `0L` in `typecheck*.h`)
Instead of shipping 10+ new orthogonal flags (`--regime=poc|deliver`, `--no-todo`, `--fail-on-proven` on `check`, `--deslop`, `--advisory`, `--structural`, `--with-mutants`, `--no-new-escapes`, `--fast -O1`), collapse POC vs. Deliver directly into **Gfork's 5 everyday verbs** (`docs/agents.md` stays `<= 101/110` lines with **0 new flags memorized** on the 95% path!):

| Everyday Verb (95% Zero-Config) | Out-of-the-Box Behavior | Flags Killed / Demoted to 5% |
| :--- | :--- | :--- |
| **`goose dev file.goose`** | **IS the POC regime**: TinyCC `--fast` shards, Gradual-C0 `--contracts=check` (`0 ms` Z3), permits `@todo`-tagged `todo<T>(msg)` (`~10` Goose over `abort`, valid `TypeExpr*`/`BoundStacks()`/`linear`) & optional Roc `EF_DEBUG` `dbg(x)` in `pure fn`, emits non-blocking `U1–U5`/`U2-Discard` advisory (`exit 0`). | **Kill `--regime=poc`** (if needed on `check`, `--contracts=check` already exists!) |
| **`goose sim file.goose`** | Default-ON `--check-coverage` **PLUS** auto-enable Goose's light `-O1` + hot-loop BCE before `libtcc` (`src/main.cpp:4087, 4348-4349`) → **`1.5×–4×` faster VOPR out-of-the-box**! | **Demote `--fast -O1`** to 5% explicit `-O1` override |
| **`goose check file.goose`** | Daily check: typecheck + purity + Z3 + BCE + inline zero-FP Tier-1 `unslop` advisory (`U1–U5` + `U2-Discard`, `exit 0`). | Users don't memorize `--unslop` daily |
| **`goose check --verdict=full`** | **IS the Deliver / CI gate**: Z3 + `@law` + BCE Farkas claims + `--audit` + mutation + **`unslop` fail-on-proven** + **`ScanTodoAborts` hard-fail on reachable `todo<T>` / `dbg()` (`EF_DEBUG`)** (never breaking defensive `abort()`!) + hardened `spec_lock_blake3`. | **Kill `--regime=deliver`, `--no-todo`, `--fail-on-proven` (on `check`), `--no-new-escapes`, & stale `--spec-audit` (`main.cpp:3558`)** |
| **`goose build --release`** | **Fail-closed on reachable `todo<T>` & `dbg()` (`EF_DEBUG`) by default** (`--allow-todo` 5% opt-out only). | Impossible to ship `todo!()` or debug prints in release |
| **`goose fix file.goose`** | **Zero-arg default applies ALL `proven_lossless` fixes** (compiler diagnostics + `unslop` `U1–U5`/`U2-Discard`) + `goose format` + atomic `--verdict=full --spec-lock` rollback (`--check` dry-run & `--codemod` for 5%). | **Kill `--apply-proven` (now default!) & `--deslop`!** Remove phantom `--apply-compiles` (`docs/gfork_cli_flags.md:44`) |
| **`goose query unslop <file>`** | Default = Tier-1 `proven` (`--budget=15`); ONE enum flag **`--level=proven\|advisory\|structural\|deep`** unifies Tier-1, `Dir 1` (`U6`/wrappers/bool-bags), `U7–U10`, and `Dir 3` (`--with-mutants`). | **Kill top-level `--advisory`, `--structural`, `--with-mutants`**; sync `unslop` into `goose --help` & `goose query --help` |

---

## 11. Pillar 3 — Cross-Boundary Structural Re-Composition (`U8–U10` + RVSDG/`Statewalk DP` + x86-64 Physics)

Gfork holds a decisive structural advantage over C/C++/Rust for verified code re-composition because the compiler ALREADY computes static alias-free reference-root classes (`FnSpec::classroots`, `src/typecheck_calls.h:3704-3805`), exact transitive `Purity::effmask` (`effects<F>()`), `BCE::SeedEntryFacts`/`ProvenCond`, and ships a live 270× CSR `stdlib/egraph.goose`.

### 11.1 Three Structural Re-Composition Auditors (`Track 40B-Structural`, `src/unslop_structural.h`, `~380–490` Gfork-Only C++, Opt-In `--structural`)
1. **`U8: fusible_loops` (Interleaved & 1-Level Cross-Function Loop Fusion + Statement Motion, `~170–220` C++)**:
   - Proves legality via `FnSpec::classroots` (disjoint roots `c1 != c2` are provably alias-free) + `Purity::effmask` + `BCE` trip-count equality + **1-level virtual inlining** (projecting single-loop helper callees through `Call::ArgNodes() -> classroots` without mutating the AST!) to verify Bernstein independence for hoisting interleaved `c = d` and fusing `L1` + `L2`.
   - **Hard Soundness Guards**: Both loops MUST be trap-free (`checkfree` / `!EF_ABORT`, preventing reordered overflow/div traps), effect-free, identical trip counts, and pointwise-only (`R[i]`, never `R[i+1]` or reading `L1`'s finalized scalar reduction).
   - **x86-64 Hardware Physics Law (NEVER Blindly Auto-Fuse!)**: On Coffee Lake AVX2 and Goose's live **`StraightCode` gate** (`src/codegen_stmts.h:129-147`), fusing a clean SIMD loop (`a += x * 2`, `straight == true`) with a loop containing a `Call`, `break`, branch, or scalar `idiv` (`b += x / d`) **flips `StraightCode` to `false` for BOTH loops (`2×–8×` slower!)** — and fusion can spill `>16` YMM registers, exhaust Coffee Lake's 8-way L1D stream prefetcher, overflow the 1,536-µop DSB, or blow Z3's $O(K_1 \times K_2)$ `rlimit`. Therefore `U8` emits **machine-verified fusible candidates (`advisory_structural`)**; fusion is accepted **ONLY when proven faster on real silicon by `goose bench --deterministic --pmu --mca` + `SAVI`** AND passing `--verdict=full` (`<70%` `rlimit`) + Law-2 Anti-Golfing!
2. **`U9: redundant_cross_call_check` (Cross-Boundary Check Lifting / Contract Push-Up, `~85–115` C++)**:
   - Traces dominating caller conditions & `BCE::SeedEntryFacts` (`src/bce.h:2542`) across private call edges to catch double/triple checks (`A` checks `P`, calls `B` which re-checks `P`).
   - **Anti-Bloat & Security Rule**: Suggest lifting `if !P { return err; }` into `requires P` on callee `K` **ONLY when 100% of closed-world callers ALREADY dominate `P`** (or sit behind one `@boundary` validator) — **NEVER** on `export`/`@boundary` fns or multi-caller fns where lifting duplicates `P` at $N$ call sites. Loop-invariant checks remain in `src/bce.h` W3 hoisting.
3. **`U10: partial_use_conversion` (Struct Projection Pushdown & Single-Consumer Temp-Array Deforestation, `~80–100` C++)**:
   - **Struct Projection Pushdown**: Non-escaping `let tmp = convert(x)` (`TY_STRUCT` with $N \ge 4$ fields, non-trivial/allocating callee) where `< 50%` of fields are read across all live `FnSpec`s.
   - **Single-Consumer Array Deforestation**: Local `tmp: T[>..]` populated by one loop/call and read **once** by a single read-only loop (synergizes directly with `U8` to eliminate both the 2nd loop AND `EF_ALLOC`).
   - **Trust-Boundary Shield**: **STRICTLY EXEMPT** `@boundary`, `sealed invariant` structs (construction IS validation!), `SingleReadCursor` (copy-once TOCTOU barrier!), `#secret`/`#pii`, and `#align`/`extern` ABI structs.

### 11.2 Deep Frontier Horizon in Stage 40C (`packages/gfork_evolve/`, `0` C++)
Pair `goose query unslop --structural --format=json` (`U7–U10` seeds) with **RVSDG + `eggcc` + `Statewalk DP`** (*OOPSLA 2026*, ~520× faster than ILP for effect-safe e-graph extraction) over live 270× CSR `stdlib/egraph.goose`, governed by **4 Provenance-Anchored Re-Composition Invariants**: *(1)* preserve source identifiers, *(2)* keep named `const` symbols opaque, *(3)* respect Carmack–Muratori modular boundaries (never emit 300-LOC decompiler soup), and *(4)* pass Z3 equivalence + `--spec-lock` + `goose bench --deterministic --pmu --mca` + `SAVI` + human diff review.

---

## 12. Three Synergy Vectors — Macro-vs-Micro Backend (`--fast -O1`), Synthetic Slop Factory & 2-Way Distillation, and 3-Tier `GforkSearch` Pattern-RAG Flywheel

Synthesized from a dedicated 3-agent trio (`Synthetic Slop ML / Ruler / GforkSearch-RAG Explorer`, `Gfork Backend / LLVM-Drop & Live-Synergy Architect`, and `Backend / Synthetic-ML / Pattern-RAG Reality Scrutinizer`).

### 12.1 Vector 2 — Macro Anti-Slop vs. "Dropping LLVM" (`--fast -O1` Live Win)
- **Live Ground Truth**: `goose.exe` (`14.31 MB`: Goose + Z3 + vendored `libtcc` + `cute_spirv`) **ALREADY carries `0` bytes of `libLLVM`**. Embedded `libtcc` already delivers `37.5 ms` `goose dev`, `45.3 ms` WSL2 / `77.1 ms` Win 96k-LOC 1-fn hot reload, and `633 ms` 96k-LOC `--fast` (`152k LOC/s`); Stage 38B `mono_obj1` CAS delivers `995.5 ms` warm `--release` (`12.6×` speedup) and `--profile checked` (`23×` faster than `--debug`). External `clang`/`gcc` is only invoked for `-O2`/`--release`/cross-targets.
- **Why Dropping External `clang`/`gcc -O3` for `--release` Is Permanently Killed (❌ KILL)**: Replacing the 5 hard `-O3` codegen pillars — *(1)* SSA/graph-coloring regalloc (16 GPR / 16 YMM cliff slashing `GforkSearch` `16.81 ns/vec`, `GforkLedger` `11.82M` peak, `GforkOpt` `0.949 ms`, `GforkKV` `IPC 3.25–3.72`, `blake3` `1,107 MB/s` by `2×–4×` on 2–4 spills!), *(2)* DAG ISel & microarch idioms (`lea`/`bmi2`/`cmov`/`vfmadd`/`pshufb`/`pclmulqdq`), *(3)* loop/SLP auto-vectorization + SCEV + OoO scheduling, *(4)* ThinLTO + PGO + cross-TU inlining, and *(5)* Win64 SEH / SysV / `aarch64` / `wasm32/64` ABI maintenance — takes `60k–500k` LOC. **QBE** (~14k C99) has `0` SIMD/AVX2, `0` Win64 ABI, `0` WASM (`4×–18×` SIMD regression); **TPDE** (2025) requires **LLVM IR input** (re-introducing `libLLVM`!); **Cranelift** adds `+150k` Rust LOC + Cargo (`+30–50 MiB`) and still trails `-O3` by `20–50%` on AVX2/LTO.
- **The Real Live Dev/Sim Win (`Track 40A-Unslop-2`, `~15` C++ LOC — ✅ SHIP)**: Live `src/main.cpp:4348-4349` + `src/optimize.h:648-652` currently force `optlevel = 0`, `nobce = true`, and early-return out of Goose's own mid-end under `--fast` / `goose dev` / `goose sim` — skipping inlining, const-fold/prop, `BaseCaseInliner`, `TailRecursion`, `Reassociator`, `LoopShaper`, and hot-loop BCE before `libtcc`. Keeping the **dual backend** (`libtcc` for instant dev/JIT/sim + external `clang`/`gcc -O3 --cpu=native --lto=thin` for release) while exposing an opt-in **`--fast -O1` + hot-loop BCE** knob (`~15` C++ LOC) + macro anti-slop (`U1–U5`, `U7–U10`, `egraph`) speeds up `libtcc` dev/sim execution **`1.5×–4×`** with **`0` LLVM** and feeds cleaner, trap-free C11 to `clang -O3`!

### 12.2 Vector 1 — Inverse-Refactoring Synthetic Slop Factory & 2-Way Distillation (`bench/unslop_factory/`, ~350–450 Pure Goose, `0` C++)
- **Factory Architecture (`Clean -> Slop`)**: Start from verified clean `stdlib/` + `packages/` (`~98.8k` LOC, masked by §8.2 CT/ABI/NaN shields) → inject:
  - **Channel A (10 Deterministic AST Slop-Injectors)**: unwritten `var`, dead stmts, 1-caller wrappers, α-clones, duplicate guards, split loops + temp arrays, 1-field struct copies, bool-bags, reversed `egraph` rules, comment/naming ceremony (`50k` pairs in `<3 min`, `$0`).
  - **Channel A-Neg (20% Hard-Negative Shields)**: Explicitly label §8.2 CT/ABI/NaN/defense-in-depth barriers (`ct_sort:278`, `secret.goose`, `gpu_hybrid:361`, `gfork_search:1701`, `gfork_ledger:53-88`, `spec::VerifyOpts`) as **do-not-touch**.
  - **Channel B (Multi-Tier LLM + Real Git History)**: Cheap/multi-tier LLM "enterprise/defensive" crud + 3-agent telephone-game edits + **real historical `/ponytails` diffs** (`72b1c647` [`-1,266 LOC`/74 files] & `cc920bd6` [104 files]).
- **Fail-Closed 4-Stage Oracle**: `Track 39B-AC` `--spec-lock` + `--verdict=full` (`admitted_by_assert == 0`) → Z3 `QF_BV` (`CLASS_A_Z3_PROVED` w/ `z3_cert_blake3`) vs `@verify::shadow` (`CLASS_A_SHADOW_VERIFIED`, never promoted to Tier A!) → Law-2 4-Invariant Anti-Golfing Gate → `goose bench --deterministic --pmu` + `SAVI`.
- **Sim2Real Holdout Guardrail**: Because real `/ponytails` wins are cross-file/architectural (deleting micro-files, unifying harnesses, stripping FFI wrappers), synthetic mutators suffer a mutator-fingerprint Sim2Real gap. **Hard Rule**: NEVER judge ML models on synthetic val pairs — train on synthetic + Phases 1–36 diffs, **evaluate strictly on held-out real Phases 37–39 `/ponytails` commits**!
- **2-Way Distillation Verdict**:
  - **Path A — Symbolic Distillation (✅ HIGHEST ROI, SHIP in 40C)**: Offline Frontier LLM + **`Ruler`/`Enumo`** + `E-Stitch` LGG → **Alive2-style Z3 `QF_BV` proof under exact Goose checked-overflow/NaN/CT semantics** → Futamura 2nd-Projection (`#insert #run`) into **`.rodata` rules (`<1 ms`, `0` GPU, `0%` hallucination forever!)**.
  - **Path B — Isolated Neural Pilots (🧪 EXPERIMENT in `bench/ml_pilots/`, `0` `src/` LOC)**:
    - `B1`: Tier-0 `.rodata` linear/tree (`<20 KiB`, `~14 ns`, `CRC`);
    - `B2a`: Closed-output System-1 ranker (`SetFit`/`ModernBERT`, `<1.2 GB` VRAM on 1050 Ti — **kill unless `>= +15%` F1 over `B1` at `<5%` FPR on held-out Phases 37–39 real diffs!**);
    - `B2b`: `EggMind` tiny `egraph` `BackoffScheduler` rule-order predictor (`TRM-7M`/MLP `<256 KiB` `.rodata` — **`0%` soundness risk** because Z3/e-graph remains ground truth!);
    - `B3`: Local generative rewrite LoRA (`SmolLM2-360M`/`Qwen-1.5B` `GSPO`) → **KILL/DEFER** unless Tier-A + Tier-B RAG + zero-training 3B–4B / *Minions* falls `<70%` `pass@4` on `S7` refactors (never embed weights in `goose.exe`!).

### 12.3 Vector 3 — 3-Tier Self-Compiling Pattern Corpus Dogfooding `GforkSearch` (`<0.25 ms` Offline, 100% Pure Goose in Stage 40C)
- **Killed Anti-Patterns (❌ KILL)**: Bulk-importing 1,000–5,000 LLVM `InstCombine` rules (**unsound** under Goose checked-overflow traps, NaN `prev - prev == 0.0`, `checkfree`, and `ct_select` because `InstCombine` assumes `undef`/`poison`/`nsw`/`fast-math`, plus exponential AC e-graph blowup) AND raw-text code RAG (blind to α-renaming/CFG structure + `10–30 ms` neural embedder latency).
- **✅ SHIP: 3-Tier Pure-Goose Flywheel (`packages/gfork_evolve/` + `tools/slop_corpus.goose`, `0` C++ Bloat)**:
  1. **Tier A (`<1 ms`, 30–80 Curated Z3-Proved `.rodata` Rules over 270× CSR `stdlib/egraph.goose`)**: Mined offline from `InstCombine`/`Souper`/`Ruler`/`Clippy`/Gfork `/ponytails`, **strictly Z3 `QF_BV` proved under Goose semantics** (`z3_cert_blake3` + §8.2 `shield_mask` + `Ruler` 3-step subsumption pruning + `<= 1 ms` / `2,048` e-node cap).
  2. **Tier B (`~0.10–0.16 ms` `<0.25 ms`, Zero-Neural Structural Pattern-RAG Dogfooding Live `packages/gfork_search/`)**:
     - Multi-tenant isolation via `GforkSearch`'s Z3-proved `tenant_id`: `tenant=1` (Class-A proved slop), `tenant=2` (opt-in Class-B slop), `tenant=3` (Z3 lemma/`@z3::opaque` proof repair idioms), `tenant=4` (`Dir 3` surviving-mutant → `@expect`/`ensures` pairs), `tenant=5` (`gfork_tla`/`gfork_prism` shrunk counterexample motifs), PLUS `MorselMask` §8.2 shield & 7-class `prof::triage_bottleneck` pre-filtering (`<2%` selectivity auto-bypasses IVF for 100% exact recall!).
     - **Structural Lexical (`search_bmw_u16`, `14.47 µs` = `34.5×` SQLite FTS5)**: CFG/AST motif tokens + effect/type-shape tokens + **`AstSemanticHasher` depth-2/3 `HashNode` n-grams** (100% invariant to α-renaming & comments).
     - **Zero-Neural Fast Dense (`search_dense`, `~45–90 µs`)**: Deterministic sparse random projection + `GforkSearch`'s own 3-round orthogonal **FWHT** into **$D = 256$ `32 B/vec` 1-bit RaBitQ** + IEEE-754 `totalOrder` `rrf_fuse` → Top-3 verified exemplars (`~500 tokens`).
  3. **Tier C (`Propose → Prove → PMU → Auto-Graduate Back to Tier A`)**: Feeds Top-3 Tier-B exemplars + `goose query unslop --level=structural` JSON into external `GOOSE_SYNTH_URL` / Stage 40C `gfork_evolve` (`CVT-MAP-Elites` + `Sep-CMA-ES` + `SAVI` + `prof::Bench`) → fail-closed `Track 39B-AC` `--spec-lock` + `--verdict=full` + `@verify::shadow` + Anti-Golfing Gate → immediate `<50 µs` CoW upsert into Tier B → when a cluster hits **`verified_uses >= 3`**, `E-Stitch` LGG + Alive2 Z3 `QF_BV` proof + 7-file 0-FP gate **Futamura-compiles it permanently into Tier-A `.rodata`**!

---

## 13. Concrete Live Storage & Search Engine Targets + 7 Cross-Engine Unlimiting Synergies

Direct line-numbered audit across Gfork's flagship engines proving where Phase 40's anti-slop passes, adaptive controllers, `gfork_prism`, and `gfork_evolve` extract real wall-clock, RSS, and LOC wins (and where hardware/security shields MUST hold):

| Engine | Concrete Live `U7–U10` & `gfork_evolve` Targets (`file:line`) | Hard Safety / Physics Shields (DO NOT VIOLATE) |
| :--- | :--- | :--- |
| **`GforkRecords`** (`stdlib/gfork_records.goose`) | `filter_score_soa` (`:537-546`: dead `resize(n, -3.4e38)` overwrite + deforestable `scores`/`top_idx`); `junc_grow` (`:584-598`: 2 fusible SoA passes); `adt_varlen`/`:99` & `str_idx_put`/`:273` (`U9` `arena_view` re-check); `filter_score_soa_inner` (`:485-517`: 16 BCE checks/iter + scalar 8-lane `tmask`/`pmask` → SIMD `blendv_f32x8`); `wal_put_record` (`:793-795`: heap `u8[>..]` for 1-byte prefix). | `StrSlot` `sealed tag: u8` 16B SIMD probes; ordered `cmplt_f32x8` NaN sanitizer (`:507-508`); `#policy` guards (`:1332-1367`); WAL chunk-before-manifest commit ordering. |
| **`GforkColumns`** (`stdlib/gfork_columns.goose`) | `par_probe_rows_i64` (`:1592`: copies full 10-field `ChunkMeta`+`ZoneMap` per row for 3 fields!); `encode_rle_hybrid` (`:485-488`: heap `padded: u32[>..]` inside `while i < n` → stack `u32[512]`); `encode_for_u32`/`:405-430` & `decode_for_u32`/`:432-456` (fusible delta/vbase pass); `decode_*`→`bitunpack_u32` (`U9` 6 redundant guards); `gt_f32_mask8` (`:1412-1422`: scalar 8-if chain inside `simd fn` → `movemask_f32x8`); `par_filter_sum_f64` (`U7` `COUNT`/`SUM`-only slot drop). | `#align(128) GroupTile64` (`:1407`); `totalOrder` NaN/`-0.0` zone maps (`:37-48`); zero-`PEXT` AMD Zen shield (`bitunpack_u32:352-359`); post-filter `sel_mask_valid`. |
| **`GforkKV` + `GforkCore` + `GforkLedger`** | `kv_put`/`del`/`get` (`:661-685, :896-899`), `kv_batch_commit` (`:739-833`: 4 loops), `gfork_core::commit_batch` (`:1234-1348`), & `GforkLedger::create_transfers_batch` (`:868-873`) all **hash keys 3–4× & probe 2×**; `applied_lsns: u64[>..]` (`= first_lsn + oi`, 100% deforestable); `kv_merkle_digest` heap `u8[>..]` → stack `blake3::Hasher`; `KvEntry` & 128B `Account` (`:711-740`) value copies; `GforkLedger` `acct_lookup`/`xfr_lookup` 6 hot sites discarding `ht_slot` (`U7`); `arena_index_put` 80B `KvRec` discarded at 4 sites (`U7`). | `#align(128) ShardHeader` & `#align(64)` 128B `Account`/`Transfer`; `secure_zero` DEK scrubbing + `arena_gen` guard (never DSE!); branchless `cmov` binary search; WAL/superblock/cold fsync crash ordering; `SingleReadCursor` linear TOCTOU. |
| **`GforkSearch`** (`packages/gfork_search/gfork_search.goose`) | `pack_fastscan32_block` (`:429-442`: `view2d_idx` 4 `assert`s per byte inside `n_vecs*cbytes` → `U9`+BCE); `fastscan32_1bit_l2` (`:532-544`: 6 BCE checks/2B step + scalar post-score `:551-557`); `fwht_block` (`:229-246`: 100% scalar butterfly + 3× `inv_sqrt` scale); `encode_rabitq1` (`:333-350`: 2 scans of `rot_scratch`); `search_hybrid` (`:1886`: discards both `search_bmw_u16` counters); static `nprobe`/`rescore_m`/`<2%` bypass/BMW-only → `40B` `BwK`+`CRC` adaptive routing! | Defense-in-depth `doc_tenant == tenant_id` (`:1701, 1751, 1764`, Z3 Proof 5 — **`U9` NEVER lifts!**); Z3-proved `<=4` nibble `u8x32` / `<=256B` `i16x16` FastScan overflow caps; BMW/BMP strict `<`; `!(x >= 0.0)` NaN guard (`:222-226`); `AtomicSnap<DirSnap>` CoW & S3 zeroing. |

### Seven Cross-Engine Unlimiting Synergies
1. **Unified `egraph` + `SmoothE` Over Physical Query Plans**: Calibrate live `stdlib/egraph.goose` `CostModel` (`scan`/`filter`/`join`/`zone_skip`/`agg`/`gpu_cost_model`) jointly via `gpu_hybrid::HybridState` (`F4`) + `prof::ProfileRecord` (`F1`) + `SmoothE` (`∂V_T/∂cost`).
2. **Universal `OptHandle` + `CRC`/`DtACI` + `gfork_prism` IMDPs Across All 4 Storage/Search Engines**: Certify tail RTO (`GforkKV`/`s3_dr`/`GforkLedger`) and recall risk (`GforkSearch`) beyond VOPR sampling reach.
3. **7-Class `prof::triage_bottleneck` Steering Tier-B `GforkSearch` Pattern-RAG + `gfork_evolve`**: Filter Tier-B exemplars by measured bottleneck (`BRANCH`/`LLC_LAT`/`ALLOC`/`MEM_BW`/`COMPUTE`) via `MorselMask` + `SAVI` 3–5 iter early-kill.
4. **Shared `interval.goose` + Shared 4-Bit AVX2 `T-MAC`/FastScan Kernel**: Unify `nextafter` outward-rounded intervals (`gfork_prism` + `gfork_opt` Krawczyk + future TRM IBP); reuse `GforkSearch`'s 4-bit AVX2 `pshufb`+`i16x16` FastScan for 4× bandwidth-relieved quantized scoring in `GforkRecords`/`GforkColumns`.
5. **`GforkSearch` & `GforkColumns` as `SharedPage<u8>` `WalLearner` Subscribers**: Single-LSN causal RYW across OLTP (`GforkKV`/`GforkLedger`) + OLAP (`GforkColumns`) + Vector/BM25 (`GforkSearch`) with 0 external CDC & `<1 ms` OIDC logout revocation.
6. **Bidirectional `gfork_prism` Adversary $\sigma^*$ ↔ `GforkOpt` `CVT-MAP-Elites`**: Seed VOPR/GPU-VOPR falsification with worst-case `Pmax(Bad)` adversary schedules, and feed discovered empirical fault rates back into Conformal IMDPs.
7. **Multi-Tenant `GforkSearch` Structural Memory (`tenant=1..5`)**: One `<0.25 ms` engine indexes Class-A/B slop, Z3 proof repairs, surviving-mutant → `@expect` pairs, and shrunk TLA+/PRISM counterexample motifs.
