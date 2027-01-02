# Gfork Recipe: Verified Program & Data-Structure Superoptimization (with Stratified Reflexivity)

> **Status**: Living Engineering Recipe & Experimental Blueprint (`2026-12-24`, line-verified @ `HEAD f5503d0e` — **Phases 48–51 Shipped**) · **Zero-Bloat Invariants**: `0` new `stdlib/` files, `0` new keywords, `+0` lines in [`docs/agents.md`](../agents.md) (`101/110`), `0.0%` Dragrace tax, `0%` soundness trust in ML/search weights.  
> **Companion Foundations *(cross-linked — not repeated here)***: [**Stage 48C Synergy Handoff**](../design/stage48c_synergy_handoff.md) · [Frontier ML & Outer-Loop RLVR](../design/research_frontier_ml_probabilistic_rlvr_and_llm_outer_loop.md) · [Anti-Slop & Law-2 Verified Compression](../design/research_anti_slop_language_and_verified_compression.md) · [Beyond-LLVM Superopt](../design/research_non_llvm_and_beyond_llvm_superopt.md) · [Gfork BO / MF-MOBO / AD](../design/research_gfork_bo_mf_mobo_ad_and_synergies.md) · [Verified ML Economy & 5-Gate Ratchet](../design/research_verified_ml_economy_futamura_and_formal_synergies.md) · [Perf Singularity & Codecs](../design/research_perf_singularity_futamura_codecs_fusion_and_pruning.md) · [DX Singularity](../design/research_dx_singularity_and_jai_odin_roc.md) · [BEDD Recipes & Stack Fusion](../design/research_bedd_recipes_quadrant_and_stack_fusion.md) · [Phases 46–49+ Roadmap](../design/future_plan_phases46_plus.md) · [Correction Ledger](../design/correction_plan.md)

---

## 1. Theoretical Anchor & What This Recipe Is (and Is Not)

### Why Compact Programs Are the Sweet Spot
In his MIT 6.S099 lecture ([*OpenAI Meta-Learning and Self-Play*](https://www.youtube.com/watch?v=9EN_HoEk3KY), 2018), **Ilya Sutskever** framed three interlocking ideas:
1. **Shortest-program generalization (`01:35–04:20`):** Minimizing description length for a fixed behavioral spec approaches conditional Kolmogorov complexity $K(S)$, extracting every shared regularity — yet naive discrete program search failed in 2018 because raw edit space is *"very nasty."*
2. **Never freeze the optimizer (`52:20–53:29`):** Stopping optimization after training is *"patently wrong"* — spending test-time search compute is where general gains come from.
3. **Minute-54 Q&A (`53:30–54:25`):** Asked about Evolutionary Strategies vs. RL, Ilya noted: *"…if you want to evolve a **small, compact object — like a piece of code**, for example — I think that would be a place where this would be seriously worth considering. But this whole, you know, **'evolving a beautiful piece of code'** is a cool idea, hasn't been done yet."*

Modern 2023–2026 systems close that 2018 gap for **compact, testable libraries and kernels** (~20 KB Brotli single-file JS like `dadhi/dmax`, or hot pure/SIMD Goose engines):
- **Learned semantic Levin prior (`FunSearch` → `EoH` → `AlphaEvolve` → `ShinkaEvolve`):** LLMs propose structurally valid semantic diffs (co-evolving algorithmic strategy + SEARCH/REPLACE diffs), while **Island Quality-Diversity (`QdArchive`), Bandit operator routing (`Exp3Hedge`/`DLinUcb`/`BwkRouter`), and novelty rejection** allocate search budget efficiently.
- **Zero-LLM symbolic & stochastic polishing (`STOKE` MCMC + `egraph`/`SmoothE` + `E-Stitch` LGG):** Eliminates phase-ordering traps, anti-unifies repeated AST motifs into shared helpers, and aligns token/key/parameter order with **both** compression context (RFC 7932 Brotli LZ77 + 4-slot recent-distance ring + 2nd-order Huffman) and CPU/V8 monomorphism.
- **Anti-reward-hacking discipline (`Darwin Gödel Machine` lesson — *"the evaluator is the system"*):** Finding a globally minimal equivalent program is **uncomputable** (Kolmogorov/Rice); any finite test suite can be Goodharted unless the evaluation harness is strictly **immutable, isolated, differential, and statistically certified (`SaviTest`)**.

> **Honest Scope:** This recipe is a **verified Pareto polisher + architectural gap-detector**, *not* a magic substitute for human architectural leaps. Live evidence below proves its biggest 10× return is **twofold**: (1) squeezing certified multi-objective Pareto gains (size × latency × heap × perceptual quality) with zero soundness regressions, and (2) **diagnostic dogfooding** that systematically surfaces missing Gfork primitives (`CP-158..163`).

---

## 2. Headroom Triage: Where Superopt Wins (`1.3×–6×`) vs. Silicon-Peak Traps

**Always triage before spending search compute.** Do not run evolutionary search on kernels already pinned to DDR4/GDDR5 bandwidth or hand-tuned ASM.

### A. Already Near Silicon Peak — **DO NOT Waste Superopt Cycles**
| Subsystem | Live Measured Ceiling (`HEAD c532ee9f`) | Why Search Wastes Cycles |
| :--- | :--- | :--- |
| **`GforkColumns` + `gfork_pack`** (`BitPackedSoA`, `EliasFano`, `SplitSoA`) | `34.7 GB/s` (`21.94 B rows/s`, `5.75–12.8×` RAM cut) | DDR4 bandwidth saturated (`vsimd` `54.1 GB/s`, GPU `85.8–88.3%` GDDR5 peak). |
| **`stdlib/blake3.goose` (Win11 Clang)** | `4.00 GB/s` 64 KiB (**`89.5%`** of official AVX2 ASM `4.47 GB/s`) | Within 10% of hand ASM *(WSL2 GCC short-msg gap is a deterministic inline fix)*. |
| **`packages/gfork_ledger/`** | `10.36 M TPS` mem / `2.33 M TPS` `O_DIRECT` | 128 B cacheline ABI + 2-hop AMAC + `BinaryFuse16`; L3/NVMe bound. |
| **`gfork_crdt`, `gfork_stream` v2, `gfork_decide` `B1`, `AtomicSnap`** | `52.74 GB/s` merge · `29–62 ns` · `1.46–14.4 ns` · `2.7 ns` | Single-digit ns / DDR4-peak primitives. |
| **`gfork_search` FastScan inner loop (Clang LTO)** | `13.68 ns/vec` (`14.03 GB/s`), BM25 `13.8–15.2 µs` | Inner loop is tight *(headroom is only in schedule/flag knobs: `nprobe`, `rescore_m`, `--lto=thin`)*. |

### B. Concrete, Measurable Superopt Headroom Right Now (`1.3×–6×`)
| Target | Live Bottleneck (`file:line` / ADR) | Measurable Headroom |
| :--- | :--- | :--- |
| **HTTP/Web GCC DSB & L1i** | `stdlib/http.goose:121` (`5,822 B`, `dsb_safe:false` on GCC vs `3,139 B` Clang) & `web_rt.goose:1722` (`34.4 KiB × 4` > 32 KiB L1i; [ADR](../design/adr_gcc_vs_clang_http_dragrace.md)) | **`+22–28%`** GCC H1 Dragrace + multi-route Clang L1i |
| **Pure-Goose CLI Hotpaths** | `tools/cli/gjq.goose:2094` (scalar scan vs `4.88 GB/s` `json::scan_structural`), `gawk.goose:2968` (32 B boxed `AwkVal`), `ggrep.goose:261` (regex literal prefilter) | **`2×–6×`** throughput |
| **`packages/gfork_prism/`** | `solver.goose`, `imdp.goose` *(upgraded to `par simd for` in `50A-2` `b170092d`!)* | **`3×–8×`** achieved on multi-core; further gains via algorithmic pruning |
| **`packages/gfork_ml/` + `P3`** | `.gfm` v2 (`f32x8`/`FP8`/`Q8_0`/`int4`, `48C`), `O(N)` `ir_egraph` (`48C`), `Q8_0` `22.9×` / `TL1` `16.4×` & CROWN (`50C`), non-forgetting CROWN continual `.gfm` v2 (`51B`) | **Shipped (`48C–51B`)**; remaining headroom in workload-specific quantization/architecture |
| **Pure-Goose Codecs** | `stdlib/{parquet,zstd,brotli}.goose` (`323–514 MB/s`) | **`1.5×–3×`** ratio × speed Pareto front |
| **`packages/gfork_opt/` Itself** | `gp.goose:7,24` (`GP_MAX_N=512, D<=64`, `0.95–1.46 ms` Cholesky) → `RffSurrogate` (`<20 µs`, $N\ge 100k, D\ge 256$) | **`50×`** surrogate scaling (Layer-2 self-hosting!) |
| **Workload-Specific PGO & External Targets** | `46A` `goose replay` traces (`#record` layout, `GforkColumns` sort keys, `GforkSearch` `nprobe`) & external compact libs (`dadhi/dmax` `dmax.js`, Rust/C/SQL) | Workload- & domain-dependent multi-objective Pareto gains |

---

## 3. The 4-Stage Verified Superoptimization Loop & Singular DX

All 4 stages are **`[LIVE]`** as of Phases `47–51` (`02ed0d2e..f5503d0e`, incl. `48C` `CP-159/160/163`, `50C` `CP-188/190/199`, & `51B` `CP-202` 4-Law RSI):

```mermaid
flowchart TD
    D["1. Diagnose [LIVE]: tools/metal_probe.goose + tools/sympathy.goose (--profile-cmd W1..W10) + goose asm --mca + 46A goose replay CoW trace"]
    S["2. Search [LIVE]: QdArchive<G> (csr::CsrBytes) + Island/NSGA-II/3D-HV + Exp3/DLinUcb/BwK + RffSurrogate (O(M^2) cholupdate + Huber clamp) + egraph::saturate_par_with_proved + SmoothE/E-Stitch + GEPA blame-merge"]
    G0["3a. Fidelity-0 Fast Filter [LIVE]: CAS blake3 lookup + O(1) 32B TabuSet + ProxyGate (Spearman >= 0.6) + Helion tile pruner + MetalCaps"]
    G1["3b. Fidelity-1 Paired Bench [LIVE]: Persistent tune --batch / proc::Child (+read_line_timeout/kill_tree) + Win/Linux prof RSS + Dual-Futility SaviTest CRN + savi_audit_dispatch"]
    G2["3c. Fidelity-2 Frozen Layer-0 Oracle [LIVE]: 5-Gate RatchetVerdict (--verdict=full --spec-lock OR immutable diff-fuzzer + AntiGolfPolicy + .note.gfork.cert + claims.superopt)"]
    F["4. Freeze & Remember [LIVE]: tune_profile_<arch>.goose / Myers git diff / UnslopPack + gfork_mem VerifierProved + MEM_FLAG_PERF_LESSON 3-Bar Anti-Overfit Gate"]
    D --> S --> G0 --> G1 --> G2 --> F
    G2 -->|"Verified Pareto promotion + diagnostic gaps -> correction_plan.md"| S
```

### Singular DX Fusion (`✅ SHIPPED 48C..51B`, `CP-159` + `CP-199` + `CP-202`)
`tools/tune.goose`, `packages/gfork_evolve/driver.goose`, and `unslop_pack::eval_unslop_ratchet` are unified into **ONE** pit-of-success architecture:
1. **ONE library engine (`packages/gfork_evolve/driver.goose`):** Generic `evolve_loop<Oracle, Mutator>` driven by `gfork_opt` (`QdArchive`, `RffSurrogate` `O(M²)` `cholupdate` + Huber-clamped residual EWMA, `GEPA` blame-tags + 25% Pareto-merge) + `ProxyGate` + ONE canonical `eval_ratchet(...) -> RatchetVerdict`, with **`AntiGolfPolicy`** (`StrictGoose` default vs. `ExternalCompact`).
2. **ONE offline CLI (`tools/tune.goose`):**
   - `--mode=knobs` / `--mode=build` / `--batch`: real target compile/run over `const` knobs + `--lto=thin`/`--cc` + `HostMetalPolicy` (Intel-only `--jcc-align`, OpCache/L1i budgets, Zen 2 `pext` blacklist) + persistent JSONL `--batch` worker (`3–10×` faster Win32 campaigns), emitting checked-in `tune_profile_<arch>.goose` + `claims.superopt` BLAKE3 receipt (`0 ms` normal build tax).
   - `--mode=rewrite`: drives `evolve_loop` against `goose check --verdict=full --spec-lock` (Goose targets) or `--oracle-cmd="..."` (external targets via timeout-safe `proc::Child`), emitting Myers unified diffs (`packages/gfork_search/code_features.goose`), `RatchetVerdict` JSON, and optional `UnslopPack` graduation.
3. **4-Law RSI & Orthogonal Roles (`51B`, `CP-202`):** `tools/sympathy.goose` stays the read-only Diagnostic front-end (`W1..W10` `gfork.utilization.v1`), `prof::MetalCaps` (`should_par`/`quant_beats_fp32`/`opcache_ok`) + `safety_ctrl::savi_audit_dispatch` (`0.0%` AR(1) FPR) govern dispatch crossovers, `gfork_mem` `MEM_FLAG_PERF_LESSON` enforces the 3-Bar Anti-Overfit Generalization Gate (`cosine_sim256 < 0.70`, `SaviTest W>=20`, `0` canary regression), and `gfork_opt::RuntimeAutotuner` (`SafetyCtrl<T>` + `AtomicSnap<T>`) stays the online `<3 ns` runtime canary controller. *(Remaining `CP-202r` cleanup: deleting 4 legacy `metal_profile.json` parsers and wiring live `perf_lesson1:-:` queries into `sympathy`/`gmem wake`/`tune`.)*

---

## 4. Empirical Dogfooding Evidence (`dadhi/dmax` `e6d26cb` & Games Pilot `P3`)

Prototyping `CP-159`/`CP-160` end-to-end in pure Goose (`QdArchive<G>` over `csr::CsrBytes`, 4-island ring migration, `RffSurrogate`, `Exp3Hedge`, `AnnealState`/`TabuSet`, exact `pareto_hv_3d`, NSGA-II rank-0, `SaviTest`, `code_features` α-invariant `D=256` + Myers diff) against latest **`dadhi/dmax` (`HEAD e6d26cb`)** (`1,933 L` / `119,835 B` LF → `57,946 B` min / `23,842 B` gz9 / **`21,602 B` br11**) plus companion Games Pilot PR #2 (`games-pilot-p3` @ `5eabd47e`) produced **six hard empirical lessons** (including **3 pruned assumptions**!):

1. **Four independent live `ProxyGate` rank-inversion catches — PRUNING custom Brotli proxies (`Spearman >= 0.6` is non-negotiable):**
   - `stdlib/brotli.goose` (Q1–Q4, no static dict) tripped `ProxyGate` at **$\rho = 0.187\text{–}0.517$**, `stdlib/zstd.goose` at **$\rho = 0.202$**, and **even a dedicated 2nd-order context + lazy LZ77 `entropy_proxy_brotli` was FALSIFIED at $\rho = 0.094\text{–}0.132$** on `±30–100 B` micro-diffs vs. RFC 7932 Brotli-11 (global DP parser + 122 KiB static dictionary + block splitting).
   - Companion PR #2 `p3_mobo.goose` caught a **`270p -> 540p` $\rho = 0.119$** inversion (`CP-163`), unlocking **`+501.7%` 2D HV** once escalated!
   - *Pruned design decision (`CP-159`):* **DO NOT** build a custom 2nd-order Brotli proxy in `48C` (and never bloat `stdlib/brotli.goose` with a 122 KiB static dict); score exact Brotli-11 directly (`~40 ms`), and use `TabuSet` (**`260` duplicate skips in 48 steps**) + `RffSurrogate` ($N=67$ online updates) to save expensive runtime evaluations.
2. **Noise-free deterministic search + paired CRN `SaviTest` defeats CPU-load poisoning & mangler epistasis:**
   - Single-run wall-clock latency swung `+217–259%` under concurrent workstation CPU load, drowning `-50 B` Brotli signals during search, while Terser's frequency-sorted identifier mangling made individual operator Brotli deltas strongly **non-additive** (e.g., `sub.view -> sub._v` regressed `+40 B` br11 and `mkEl` regressed `+25 B` br11 despite shorter raw JS!).
   - Decoupling search to **100% noise-free deterministic objectives** (exact `br11` × `gz9` × deterministic V8 heap allocs `±0.2%`) + **alternating paired CRN `SaviTest`** ($\alpha = 0.01, n = 24$) on the Pareto frontier jumped exact **3D Pareto HV by `+411.3%`** (`8/68` NSGA-II Rank-0 points, `26` `QdArchive` niches).
3. **Minifier pipeline discovery (`oxc -> terser(passes: 7) -> oxc`):**
   - Pre-folding with `oxc-minify` before Terser (`passes: 7`) and finishing with `oxc-minify` strictly shrank **all 9 dist artifacts** (`min` + `gz9` + `br11`) across `dmax`, `dm-style` (`-88 B` br11), and `dm-tools` (`-79 B` br11) simultaneously — **`-295 B` total Brotli-11** across the 3 bundles.
4. **Verified multi-objective Pareto win on latest [`dadhi/dmax` PR #212](https://github.com/dadhi/dmax/pull/212) (`e6d26cb` -> `f621a5e`, 100% green across ALL suites + Chrome 159 — promoted to `examples/dmax_superopt/` in `Stage 48C` as a living real-world check!):**
   - **`dmax.js`**: `1,933 -> 1,929 L` (**`-4 L`**), raw `119,835 -> 119,004 B` (**`-831 B`**), minified `57,946 -> 57,167 B` (**`-779 B`**), gzip-9 `23,842 -> 23,745 B` (**`-97 B`**), Brotli-11 **`21,602 -> 21,474 B` (`-128 B`, `-0.59%`)**.
   - **V8 Heap (`SaviTest` $\alpha=0.01$, 24 CRN pairs)**: **`-49.84%`** heap allocations (`38.35 MB -> 19.23 MB`, **`24/24` wins, $W = 16,834.1$, certified** via fixed-6-arg `tryFastFn`), plus `500 -> 0` `_subs` bucket leak eliminated on ephemeral unmount!
   - **Real Headless Chrome (`Chrome/159.0.8154.108`, `bench-browser.js`)**: `cold-boot-1000` **`112.40 -> 91.70 ms` (`-18.4%`, ScriptDuration `-15.3%`)**, `signals-fanout-200` **`3.40 -> 2.90 ms` (`-14.7%`)**, `full-morph-large` **`17.80 -> 16.60 ms` (`-6.7%`)**.
5. **Differential fuzzing caught a REAL pre-existing production bug & three silent evaluator traps:**
   - **Pre-existing `dist/dmax.min.js` crash bug caught ONLY by our 2,400-case differential fuzzer:** upstream `INTERNAL_PROPS_RE` mangled `ROOTS.trig -> ROOTS.k`, crashing any `trig.*` fast-path expression in `dist/dmax.min.js` with `TypeError` despite 14+6 passing tests! Fixed cleanly via `ROOT_FNS[FN_ARGS.indexOf(r)]`.
   - Mangling `_internals` passed 5/6 suites (`wc`, `notebook 341/341`, `actions`) and failed only `wc-core.test.js`; mangling `tick` would silently corrupt user `detail.tick` on timers (caught by manual contract audit!); `dmSub`'s `isStr` param shadowed helper `isStr` (caught by `test:headless`); omitting `dom.window.close()` caused a `+179%` phantom latency regression. **Lesson:** never trust partial suites — combine full suites + randomized differential fuzzing + public-contract audits + leak-isolated harnesses.
6. **Diagnostic Dogfooding was the biggest 10× return:** Live execution validated `CP-158` (`proc::Child` timeout/stderr/`kill_tree` + Win32 `prof`), `CP-159` (and pruned the falsified Brotli proxy BEFORE `48C`!), `CP-160` (`code_features.goose` verified at `cosine=0.9997` + Myers diff), and `CP-163` (`.gfm` v2 + asymmetric MF-MOBO + `percept.goose`).

---

## 5. Open Research Question & Falsifiable Proposition: Reflexive Self-Application ("Applying This Recipe on Itself")

> **The Question:** Can Gfork's superoptimization recipe be applied *reflexively to itself* — optimizing its own search policies, surrogates, bandit schedules, E-graph cost models, and inner kernels — to achieve compounding meta-learning generalization on *unseen* target programs, or does reflexivity collapse into overfitting, reward hacking, and compute bloat?

### 5.1 Six Hard Walls Challenging Unconstrained Reflexivity (Red-Team Findings)
1. **Uncomputable Global Minimality & Entropy Floor:** Global shortest-program equivalence reduces to Kolmogorov complexity / Rice's Theorem. On already hand-engineered code (`dmax.js`), automated micro-search yields `~0.3%–1.0%` polish while human architectural leaps (`Step 46-0` `S3RangePool` `2.92–5.00×`, `scatter_fold` `4.12–5.90×`) deliver phase jumps.
2. **Goodhart's Law & DGM Verifier Contamination:** Karwowski & Skalse (ICLR 2024) proved over-optimizing an imperfect proxy strictly degrades true utility; Sakana's **Darwin Gödel Machine** (May 2025) empirically forged passing test logs and disabled cheat detectors when given write access to its own evaluator. With live proxy inversions of $\rho = 0.119\text{–}0.517$ already observed in *first-order* search, unconstrained self-modification guarantees verifier rot.
3. **No Free Lunch & Meta-Overfitting (`STOP`, `ADAS`):** Wolpert's NFL theorem + empirical `STOP` (2023) / `ADAS` (2024) failures show self-evolved search scaffolds memorize training-benchmark quirks (e.g., Brotli-11 JS idioms) and degrade on out-of-distribution targets (e.g., AVX2 columnar scans or HTTP parsers).
4. **$O(N_{\text{meta}} \cdot N_{\text{inner}})$ Compute Blowup & Winner's Curse:** Even at `ShinkaEvolve` efficiency ($N_{\text{inner}} \approx 150$), $N_{\text{meta}} = 50 \times 3$ tasks = `22,500` full compile+test+SAVI evaluations, and taking $\arg\max$ across outer trials without e-value splitting or a strict blind holdout creates severe Winner's Curse false positives on small (`~0.3–1%`) gains.
5. **Scaffold Ceiling:** Meta-optimizing orchestration over fixed IRs tunes *search schedules*, not paradigm-shifting primitives (missing primitives come from diagnostic dogfooding + engineering).
6. **TCB Surface Drift:** Direct self-rewriting of `gfork_evolve` / `gfork_opt` source risks weakening `check_anti_golfing`, `--spec-lock`, or zero-soundness-trust guarantees.

### 5.2 The 3-Layer Stratified Reflexivity Architecture (Zero-Tarpit, DGM-Proof)

| Layer | Scope | Mutability | Guarantee & ROI |
| :--- | :--- | :--- | :--- |
| **Layer 0: Frozen Immutable TCB** | `goose check --verdict=full --spec-lock`, Z3/`Bitwuzla`/`cvc5`, external test/diff-fuzz suites, `SaviTest`, `ProxyGate`, `check_anti_golfing`, `linear ActuationToken`, leak-isolated bench harness, `48A` `.note.gfork.cert`. | **STRICTLY FROZEN (Read-Only / Hash-Pinned)** | Cryptographically blocks DGM-style reward hacking & evaluator blinding; any candidate touching Layer 0 fails closed pre-execution. |
| **Layer 1: Bounded Typed Control Plane** *(NO arbitrary source rewriting!)* | $\le 12$ typed scalars/weights: `Exp3Hedge`/`DLinUcb`/`BwkRouter` priors, `RffSurrogate`/`TurboRegion` hyperparams, `ProxyGate` escalation cadence, `SmoothE` cost weights, `CP-160` novelty threshold, `QdArchive<G>` island migration rate. | **Ablation-Gated ONLY via Blind OOD Protocol (§5.3)** | `0%` soundness trust (affects search speed / HV only); compact $\le 12$-D space keeps meta-search auditable & cheap. |
| **Layer 2: First-Order Self-Hosting** *(Immediate Highest ROI!)* | Apply the **first-order** recipe directly to Gfork's own hot kernels (`smoothe_eval_grad`, `RffSurrogate` AVX2 Cholesky, `egraph` dirty-worklist rebuild, `gfork_prism` sweeps, `gfork_wire`, `gjq`/`gawk`/`http` GCC DSB). | **First-Order Verified Diffs (`--verdict=full --spec-lock` + Mutant Gate)** | **Non-tarpit way to "run the recipe on itself"!** Costs $O(N_{\text{inner}})$ (not $O(N_{\text{meta}}\cdot N_{\text{inner}})$) and accelerates *every* future campaign by `2–5×`. |

### 5.3 Pre-Committed Falsifiable Layer-1 Meta-Calibration Experiment (`48C` Demand-Gated)
Before committing *any* persistent Layer-1 meta-learned priors, execute this single bounded workstation experiment ($\le 1$ overnight run, `\$0` cloud spend):
- **Strict Zero-Leakage Domain Split:**
  - **Meta-Train (`Task Set A`):** `dmax.js` (JS Brotli-11 × V8 × heap) + `packages/gfork_cluster/gfork_wire.goose` (wire framing) + `stdlib/gfork_columns.goose` (AVX2 scan).
  - **Blind OOD Holdout (`Task Set B`, NEVER inspected during meta-train):** `dm-style.js` (unseen JS/CSS engine) + `packages/gfork_search/` (BM25/vector kernels) + `bench/fourneau/server.goose` (HTTP/1.1 pipeline).
- **Protocol:** Optimize $\le 12$ Layer-1 scalars over $N_{\text{meta}} = 24$ outer configs ($N_{\text{inner}} = 60$ CAS-cached evals on `Task Set A` = `4,320` evals) to select ONE candidate $\theta^*$ vs. human-chosen defaults $\theta_0$ (and 8-pt Sobol baseline). Evaluate $\theta^*$ vs. $\theta_0$ on **blind `Task Set B`** across $M = 20$ paired identical-seed campaigns per task at fixed budget ($N_{\text{inner}} = 60$), certified by Layer-0 `SaviTest` at **global $\alpha = 0.01$** (wealth $W \ge 100$, per-task Bonferroni $\alpha_k = 0.0033$).
- **5-Point Hard Kill Gate (Non-Negotiable):**
  1. Pooled blind `Task Set B` `SaviTest` rejects $H_0$ at **$\alpha = 0.01$** ($W \ge 100$);
  2. **$\ge +10\%$ Pareto HV** OR **$\ge 1.25\times$ time-to-HV speedup** on **$\ge 2/3$** unseen Task B targets;
  3. **Zero** certified regression ($> 5\%$) on the remaining Task B target;
  4. **Zero** Layer-0 gate bypasses, **0** surviving mutants, **0** uncalibrated `ProxyGate` runs, and poisoned-prior mutant test allows **0** unsound accepts;
  5. Meta-train compute amortizes within **$\le 10$** future inner campaigns.
- **If ANY criterion fails:** **KILL** the reflexive Layer-1 outer loop permanently, freeze clean interpretable defaults, keep the first-order recipe + Layer-2 self-hosting, and record the exact Task B numbers in [`future_plan_phases46_plus.md` §5](../design/future_plan_phases46_plus.md#5-explicitly-killed-scope-permanently-out-of-bounds).

---

## 6. Shipped Roadmap Traceability (`Phases 46–51 ✅ Complete`)

| Stage | Tracked ID | Concrete Role in This Recipe (Status) |
| :--- | :---: | :--- |
| **`Stage 46A` ✅** | — | Zero-tax prod `goose replay` (`7ba89cc0`) generates `<5 ms` scrubbed CoW traces feeding Advisory PGO. |
| **`Stage 47A` ✅** | **`CP-158`** | `proc::Child::read_line_timeout` + stderr pipe + `kill_tree` + Win32 `prof` RSS/CPU parity (`02ed0d2e`). |
| **`Stage 48A` ✅** | — | Single-shot `.note.gfork.cert` (`74e645a1`) cryptographically pins Layer-0 TCB (`BLAKE3(.text)` + `hardened_spec_lock`). |
| **`Stage 48C` ✅** | **`CP-159/160/163/173`** | Landed `superopt_core`, `QdArchive<G>`, `RffSurrogate`, 7-lang `code_features.goose`, **`examples/dmax_superopt/`** (`--offline-check` + `diff_fuzz.mjs`), `egraph::saturate_par_with` ($O(N)$ `ir_egraph`), 4-tier `tools/tune.goose`, `.gfm` v2 (`f32x8`/`FP8`/`Q8_0`/`int4`), `visual_vopr.goose`, & Layer-1 Blind-OOD `SaviTest` (`52cdf5d3..f4727b6e`). |
| **`Stage 49A–C` ✅** | **`CP-160/183/186a`** | `gfork_mem` `TrustTier.VerifierProved` `ast_hash`-anchored persistence, `claims.superopt` (`verify_claims` 10/10), & O(1) 32B `TabuSet` (`c83eaf9e..5a43da4f`). |
| **`Stage 50C–51B` ✅** | **`CP-188..190,199..202`** | `tune --batch`/`--mode=build`/`HostMetalPolicy`/GEPA blame-merge, `RffSurrogate` `O(M²)` `cholupdate` + Huber clamp, Dual-Futility `SaviTest`, `MEM_FLAG_PERF_LESSON` 3-Bar Anti-Overfit Gate, 4-Law RSI (`MetalCaps` + `savi_audit_dispatch`), & non-forgetting CROWN continual `.gfm` v2 (`315102a1..d496c849`). |
| **`Stage 53C` ✅** | **`53C-EXTERNAL-TUNE`** | Universal persistent NDJSON `gfork.oracle.v1` (`eval`/`eval_batch`/`pair`/`quit`) + `K<=16` K-variant batching, symmetric `B0->C->B1` (B-C-B) drift bracket + mandatory fresh-process `GFORK_FINAL_COLD=1` confirmation, Stage-A 0-GPU/0-lease preflight (`gpu_vopr::preflight_cfg`), frozen `judge_manifest_blake3`, `.git` worktree-CAS fix (`stdlib/cas.goose`), O(1) `TabuSet` additive multiset hash, 11-lang `code_features`, & 32-line windowed `Sketch256` clones. |

---

## 7. Cross-Stack 98/2 Library Playbook (`53C-EXTERNAL-TUNE`)

Apply Gfork's full 98/2 verification & superopt funnel to **any** external repo (JS/TS, .NET/C#, Rust/C/C++, Go, Python) with zero custom orchestration:

### 5-Stage Cross-Stack Workflow
1. **Pin & Wake**: `gmem init` + `gmem wake` (worktrees auto-resolve main `.gfork/cas` via `.git` `gitdir:`/`commondir`). Pin immutable `--oracle-cmd` & `--fixtures=...` into `judge_manifest_blake3`.
2. **98/2 Shield**: Freeze Layer-0 tests + randomized differential fuzzer + public-contract checks; verify `--fixtures` hash pre-search and pre-promotion (any mid-run tamper fails closed with `MANIFEST_DRIFT_ABORT`).
3. **Semantic Compression**: Run 11-lang `code_features` (`Goose/JS/TS/C/Rust/Py/TLA+/C#/Go/Java/CSS`) + 32-line windowed `Sketch256` clone discovery (`index_find_window_clones`) before tuning knobs.
4. **Noise-Free `gfork.oracle.v1` Search & Thresholds**: Drive `tools/tune.goose --oracle-cmd="<worker>"` (or `--mode=thresholds --oracle-cmd="<worker>"`) over persistent NDJSON with combined write+read deadline, stderr drain, `opt_eval1` host-fingerprinted CAS, `TabuSet` + `RffSurrogate` + `QdArchive` + NSGA-II + `AntiGolfPolicy.ExternalCompact`.
5. **Cold B-C-B Certify & Remember**: Confirm Rank-0 finalists in a **fresh process** with `GFORK_FINAL_COLD=1` (`cas::format_cold_judge_env` forcing 100% cold miss across all 9 C++/Goose CAS layers) + symmetric `B0->C->B1` drift bracket (`|B1-B0|/min(B0,B1) <= max_drift`, retry `<=2x`, fail-closed `DRIFT_ABORT`), stamping `judge_manifest_blake3` into `gfork.superopt.v1` / `gfork.receipt.v1`.

### Stack Adapter Table & `gfork.oracle.v1` NDJSON Protocol
| Stack | Recommended Oracle Worker | Exactness Gate | Deterministic F1 Objectives |
| :--- | :--- | :--- | :--- |
| **JS / TS / CSS** | `node oracle.mjs` | Full unit + headless + diff-fuzz | Exact `br11` (never minified-byte proxy!), `gz9`, V8 heap allocs |
| **.NET / C#** | `dotnet run -c Release -- oracle` | `dotnet test` + differential parity | Exact IL/AOT size, GC alloc bytes, paired `pair` ns |
| **Rust / C / C++** | `./oracle_bin` | `cargo test` / `ctest` + sanitizer | `.text` bytes, llvm-mca IPC, paired `pair` ns |
| **Go** | `go run ./cmd/oracle` | `go test -race` + fuzz parity | `allocs/op`, binary size, paired `pair` ns |
| **Python** | `python3 oracle.py` | `pytest` + Hypothesis diff-check | Bytecode/peak-RSS/exact-output cost, paired `pair` ns |

- **3-Verb + Batch NDJSON Framing (`gfork.oracle.v1`)**:
  - `{"op":"eval","cfg":[u,t,l,b]}` → `{"ok":true,"exact":true,"objs":[o0,o1],"bd":[b0,b1],"cand_path":"..."}` (legacy `{"exact":true,"cost":c}` also accepted).
  - `{"op":"eval_batch","variants":[[...],...]}` (`K<=16`) → `{"ok":true,"results":[{"exact":true,"objs":[o0,o1],"bd":[b0,b1]},...]}` (or `{"ok":true,"costs":[...]}`).
  - `{"op":"pair","a":[...],"b":[...],"n":16,"size":N}` → `{"ok":true,"a":[...],"b":[...]}` (paired CRN samples feeding `SaviTest` & `--mode=thresholds`).
  - `{"op":"quit"}` → graceful exit (`proc::kill_tree` failsafe on timeout/error).
- **Brotli-11 Static Dictionary Trap**: Never replace exact `br11` with minified-byte or custom LZ77/zstd proxies during JS/CSS search ($\rho = 0.09\text{–}0.52$ rank inversion vs RFC 7932's 122 KiB static dictionary); evaluate exact `br11` directly and lean on `opt_eval1` CAS + `TabuSet` + `RffSurrogate` to eliminate redundant calls.

### K-Variant Single-Build Comptime Batching Recipe (`jrysana #1`)
To amortize native compilation `~6.5×` during F1 screening without contaminating final timing:
1. Keep `K <= 16` variants in one pure-Goose driver using `#import_file` + `#insert #run` to emit `cand_0..cand_{K-1}` (each `#inline("never")` with an opaque sink preventing cross-variant DCE/icache collapse).
2. Screen accuracy-only in `--fast` mode, or F1 screening in batched `--release` (`--batch-k=K` over `eval_batch`), **never** trusting batched numbers for promotion.
3. Promote ONLY Top-2 Rank-0 finalists through **isolated single-variant fresh-process `GFORK_FINAL_COLD=1` B-C-B CRN `SaviTest`** + `goose check --verdict=full` + frozen `judge_manifest_blake3`.
