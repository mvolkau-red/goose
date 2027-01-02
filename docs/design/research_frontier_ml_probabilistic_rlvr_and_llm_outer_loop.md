# Frontier Systems & AI Research Map (2025–2026): Fundamental ML, Probabilistic, Verification & LLM "Outer-Loop" Primitives

> **Date**: 2026-12-15  
> **Context**: Strategic exploration & 3-agent adversarial audit (**Frontier Explorer** + **Current-State & Synergy Evaluator** + **Scrutinizer / Challenger** → **Judge**) grounded in **Gfork** (`HEAD 1e2e6793`, a statically compiled, memory-safe systems language built on Goose with built-in Z3 SMT contracts, native TLA+ & deterministic simulation / GPU-VOPR, portable SIMD & zero-SDK CUDA/Vulkan GPU kernels, zero-copy embedded storage, and `--static-lib` C-ABI exports).  
> **Thesis**: As neural generation becomes cheap and abundant, the engineering moat in the 2025–2026 AI economy has shifted to the **outer loop** — *constraining, verifying, calibrating, steering, searching, and auditing stochastic systems at machine speed*.  
> **Scope Discipline**: Every primitive below was audited against live Gfork code (`HEAD 1e2e6793`) and explicitly classified into **(A) 4 surgical in-place defect fixes** in Phases 36B / 38A / 39C (~30 C++ + ~250–310 Goose LOC), **(B) demand-gated Phase 40 opt-in packages** (`40A`–`40C`, 0 C++ LOC, 0 `stdlib/` engine bloat, 0 `docs/agents.md` lines), **(C) trigger-gated beyond 40C** (not scheduled), or **(D) permanently rejected** where external tools or Arrow/Parquet bridges already win.

---

## 1. The Macro Inversion: Why Classical CS & Statistics Are Exploding Back

For the last decade, ML infrastructure revolved around one bottleneck: **large-scale tensor training** (PyTorch/JAX, cuDNN, FlashAttention, NCCL). In 2025–2026, test-time scaling (`o1`/`o3`, `DeepSeek-R1`), agentic workflows, and safety-critical AI deployment flipped the bottleneck:

1. **Generating plausible outputs is now cheap; guaranteeing correctness, safety, latency, and cost is expensive.**
2. **Python's dispatch overhead (~10–500 ms) and multi-GB runtime are acceptable for offline training, but fatal inside sub-millisecond outer loops** (token-level constrained decoding, particle steering, live canary risk control, high-frequency RLVR verification, and online systems autotuning).
3. As a result, a remarkable wave of **"old" classical primitives (1930s–2010s)** — automata, particle filters, martingales, conformal prediction, SMT/model checking, e-graphs, MAP-Elites, and deterministic simulation — is being rediscovered as the backbone of **Guaranteed Inference** and **Vericoding**.

### The "Old Things Rediscovered" Map

| Classical Idea (Origin) | 2025–2026 Frontier Revival | Practical Applications | Natural Synergy With a Verified Systems Language | Gfork Plan Status (Applied / Deferred / Rejected) |
| :--- | :--- | :--- | :--- | :--- |
| **Automata, Earley Parsers & Type Inhabitation** *(1960s–70s)* | **Grammar- & Type-Constrained Decoding** (`XGrammar`, `LLGuidance`, *PLDI 2025* Type-Constrained Code Gen, *COLM 2025* Tree-of-Parsers, *ICML 2025* Fast GCD) | Zero-syntax-error tool calls, DSL/SQL synthesis, cutting LLM compile errors >50% | SIMD byte/NFA/DFA bitsets + incremental parser/typechecker | **❌ Rejected** (full 256k-BPE Earley/GPU-DMA clone — use `XGrammar`/`LLGuidance`); **⏸ Trigger-Gated (>40C)** tiny anchored regex-subset masker |
| **Sequential Monte Carlo / Particle Filtering** *(1993)* & **Kalman Filters** *(1960/1997)* | **Probabilistic LLM Steering** (`GenLM`, `LLaMPPL`, MIT ProbComp, *ICLR/ICML 2025–26*) & **Square-Root UKF** | Globally constrained code/plan synthesis; robotics & live latency/drift filtering | Shared `f64` Cholesky (`K2`) for `SR-UKF`; KV-cache prefix sharing lives in inference engine | **❌ Rejected** (`libgfork_smc.a` LLM resampler — KV-cache-bound in vLLM/SGLang); **✅ Applied — Stage 40A** (`srukf.goose` inside `packages/gfork_opt/`) |
| **SMT, Model Checking & Mutation Testing** *(1970s–2000s)* | **RLVR ("Vericoding") & Anti-Reward-Hacking** (`DeepSeek-R1`, `DafnyPro`, `Verus`/`tlaverus-train`, `Vero`/`Lean 4`) — fighting LLM *specification hacking* | Ground-truth training & test-time scaling rewards for coding/systems agents | Sub-10 ms compile + Z3 + native TLA+ + mutation anti-vacuity audit + GPU fault simulation | **✅ Applied — Stage 38A** (F2 anti-spec-hacking `--spec-lock` + `unbroken` gate + `SStruct::invariants`); **❌ Rejected** external Goose RLVR training corpus |
| **Evolutionary Search, MAP-Elites & MCTS** *(1975–2015)* | **AlphaEvolve** (DeepMind 2025), **MCTS-Judge**, **Forest-of-Thought** — LLM proposer + fast programmatic/formal evaluator + diverse elite archive | Automated kernel/algorithm discovery, query-plan & compiler-pass evolution, multi-bug VOPR falsification | E-graphs + hardware PMU counters + `@verify::shadow` oracle + BLAKE3 cache | **✅ Applied — Stage 39C** (`CVT-MAP-Elites` in `falsify.goose`, F4) + **Stage 40B** (`packages/gfork_evolve/` local verified kernel/rewrite evolver) |
| **Ville's Martingales (1939) & Conformal Prediction (1999)** | **Anytime-Valid E-Values (`SAVI`)** & **Conformal Risk Control (`CRC` / `DtACI` / `PID` / Front-Loaded RCP, *ICML 2025–26*)** | Continuous-peeking A/B & canary rollouts without p-hacking; provable LLM cascade/abstention error bounds | Distribution-free finite-sample guarantees (`K1`) wrapping noisy system/neural loops | **✅ Applied — Stage 39C** (F3 `SAVI` + `DtACI`/`PID`/`CRC` in `gfork_opt`) + **Stage 40A** (`cascade.goose`); **❌ Rejected** standalone `stdlib/` silo & overriding 37A fixed-batch `dudect` |
| **Gaussian Processes, Multi-Armed Bandits & Zeroth-Order** *(1933–2023)* | **Log-Space `MF-MOBO`** (`qLogNEHVI`/`MORBO`/Matheron), **Contextual `BwK` Bandits** (`D-LinUCB`/`EXP3`), **CRN-`SPSA`** | Sub-ms Pareto autotuning, `<1 µs` budgeted routing, high-$D$ black-box simulator calibration | AVX2 `f64x4` Cholesky (`K2`) + `f32` GPU Matheron sweeps + deterministic `goose sim` CRN | **✅ Applied — Stage 39C** (`packages/gfork_opt/` MF-MOBO) + **Stage 40A** (`bandit.goose` + `CRN-SPSA`); **❌ Rejected** bandits inside 36C `gpu_hybrid` |
| **Deterministic Simulation & Replay** *(1980s–2010s)* | **Deterministic AI & Agent Sandboxes** + **Multi-Agent Differentiable Simulators (`MADS`)** | Auditable/reproducible agent execution, VOPR bug hunting, macro-micro behavioral calibration | Seeded deterministic clocks/I/O/faults + `gpu_vopr` (`39.5M` seeds/s) + `elle`/`linearize` | **✅ Applied — Shipped + Stage 39C** (`gpu_vopr::run_seeds_scored` + `sim` per-site ppm, F4); **❌ Rejected** RK4/symplectic continuous physics `MADS` |
| **Probabilistic Model Checking** *(`PRISM`, 2000s)* | **Quantitative Verification of Stochastic & Learning-Enabled Systems** (Sound `OVI`/II + Conformal IMDPs) | Proving $P(\text{recovery} \le 10\text{ ticks}) \ge 0.9999$ for randomized protocols & retry loops | CPU explicit CSR graphs + Tarjan SCC in `tools/tla/live.goose` & `stdlib/spec.goose` | **✅ Applied — Stage 36B** (F1 DTMC Interval Iteration) + **Stage 40C** (`packages/gfork_prism/` CPU CSR MDP `OVI`/IMDP); **❌ Rejected** VRAM MDP on bitset-only `gpu_bfs.goose` |
| **Content-Addressed Incremental Compute** *(Memoization, Adapton, Salsa, Unison)* | **Deterministic Agent Graph Caching & Replay** (*Graph Engineering / System Intelligence*) | Deduplicating multi-agent tool/verifier/eval subgraphs across runs & CI commits | Atomic BLAKE3 CAS + embedded `GforkKV` + durable `GforkStream` | **✅ Applied — Stage 36A** (atomic BLAKE3 CAS) + **Stage 37A** (`GforkStream`) + **Stage 39C/40B** (BLAKE3 trial & evolution memoization) |

---

## 2. Deep Dive: Fundamental ML, Probabilistic, Verification & Differentiable Primitives

Below is a structured evaluation of nine concrete primitive families—separating **high-leverage, low-complexity vertical moats** from **scope traps better left to Python/PyTorch via clean data/ABI bridges**.

### 2.1 Multi-Objective, Multi-Fidelity Bayesian Optimization (`MF-MOBO`) & Gaussian Processes
- **Why it hits the sweet spot**: Unlike deep learning, GP-based BO operates on $N \approx 20\text{--}2{,}000$ trials and $D \approx 2\text{--}50$ parameters—small enough for sub-millisecond compiled CPU AVX2 `f64` Cholesky (`potrf` + $O(qN^2)$ Schur updates + rank-1 downdates), paired with `f32` GPU Matheron pathwise conditioning & 100k–1M Gray-code Sobol QMC candidate sweeps.
- **2024–2026 SOTA that actually matters**:
  - Always work in **log-space**: `qLogEI` / `qLogNEI` (Ament et al., NeurIPS 2023) with 3-branch `erfcx` asymptotic tails and `log_ndtr` constraints (eliminates vanishing gradients in raw EI).
  - **Full Pareto Surface Discovery**: Exact Lacour hypervolume box decomposition **`qLogNEHVI`** for $M \le 4$ targets, automatically switching to **`qLogNParEGO` / Augmented Chebyshev scalarization** for $M \ge 5$ (avoiding exponential box blowup), backed by an append-monotone **`ParetoView<M>`** for live trade-off inspection and post-hoc operating-point selection.
  - **Trust Regions & Mixed Spaces**: `TuRBO` / `MORBO` (capping exact local GP windows at $N_{\text{local}} \le 512$), `CASMOPOLITAN` continuous + categorical/Hamming kernels, `Sobol + ASHA` warm-up, and `CMA-ES` fallback for high-$D$ cheap evaluations.
  - **Multi-Fidelity Guardrail**: Discrete AR(1)/ICM and continuous Exponential-Decay kernels + learned log-cost GPs + cross-commit RGPE warm-starting — **strictly gated by live Spearman rank correlation $\hat{\rho} \ge 0.6$** so lying low-fidelity proxies (e.g. L1-resident microbenchmarks vs. DRAM-bound production) are automatically demoted within $\le 10$ paired samples.
  - **Differentiation Reality Check**: GP marginal log-likelihood has a 6-line closed-form analytic gradient (20–40× faster than reverse-mode AD through Cholesky). For custom kernels/acquisitions, a **0-C++ 3-layer pure-language AD stack** (analytic matrix adjoints + sentinel-guarded forward `Dual64`/`Dual4` + comptime symbolic expression-DAG AD with e-graph CSE & flat-arena Wengert tape) avoids 3k–5k LOC of invasive compiler AD while staying 100% differential-checked against finite differences.
- **Unique Systems/Verification Synergy**:
  - **Strict 2-Layer Safety**: Layer 1 uses compiler/SMT/state-machine verification for hard symbolic invariants (parameter bounds, memory-budget inequalities, `linear` actuation caps, dwell-time hysteresis, `<1 µs` atomic rollback). Layer 2 uses **zero-extra-Cholesky GP Leave-One-Out Conformal Calibration (`LOCBO`/`ACI`)** and **Conformal `CVaR`** (honestly labeled *statistical*, never SMT-proved!).
  - **Adversarial VOPR Falsification**: Driving a GPU fault simulator (`39.5M` seeds/s) + crash-consistency simulator with MF-MOBO to minimize quantitative temporal-logic safety headroom $\rho(\tau)$—finding rare distributed bugs **10–100× faster** than uniform random testing.

### 2.2 Anytime-Valid Statistics (`E-Values` / `SAVI`) & Conformal Risk Control (`CRC`)
- **The Problem**: Standard fixed-horizon p-values / Welch $t$-tests break whenever an automated system *continuously peeks* at live canary metrics, online optimizer trials, or LLM eval dashboards—leading to silent false positives and production oscillation.
- **The Primitive (~150–250 LOC pure code)**:
  - **Betting Martingales / E-Values** (Ville's inequality, Grünwald/Ramdas 2024–2026): Allows optional stopping and continuous monitoring at *every single observation* while preserving exact Type-I error $\le \alpha$.
  - **Conformal Risk Control (CRC) & Front-Loaded Robust CP (*ICML 2025–26*)**: Generalizes conformal prediction from binary coverage to *any bounded monotonic loss* (false-negative rate, hallucination rate, SLA p99 breach rate, abstention rate) with distribution-free finite-sample guarantees.
- **Practical Applications**:
  - **LLM Model/Tool Cascades**: Route queries to a fast/cheap model and abstain/escalate to a frontier model with a mathematically bounded error rate $\le \alpha$.
  - **Safe Online Rollouts & Constant-Time Testing**: Early-stop canary experiments and silicon side-channel tests (`dudect`) the instant statistical evidence crosses $e_t \ge 1/\alpha$, with zero p-hacking.

### 2.3 RLVR ("Vericoding") & AlphaEvolve-Class Verified Evolution
- **The 2025–2026 Bottleneck**: Reinforcement Learning with Verifiable Rewards (**RLVR**) and evolutionary coding agents (**AlphaEvolve**, DeepMind 2025; **DafnyPro**, 2026; **Verus/`tlaverus-train`**) live or die by two factors:
  1. **Evaluator throughput & latency** (compile + verify + benchmark in milliseconds vs. multi-second Rust/Lean/JVM pipelines).
  2. **Anti-reward-hacking defenses** (LLMs under RLVR ruthlessly exploit weak specs, vacuous preconditions, and deleted assertions!).
- **The Primitive (~350–500 LOC pure code over existing compiler/verification infrastructure)**:
  - **`MAP-Elites` (Quality-Diversity) + `MCTS-UCT` Archive** keyed by content-addressed BLAKE3 hashes.
  - **Multi-Layer Anti-Hacking Evaluator**: Diff-locked specs + SMT proof + **anti-vacuity mutation audit** (`--spec-audit`, verifying every fault/precondition is reachable and mutants actually fail) + **proof-carrying certificates** + differential correctness oracle (`@verify::shadow`) + hardware PMU telemetry (`IPC`, `LLC-misses`, `branch-misses`).
- **Practical Applications**:
  - Evolving SIMD/GPU microkernels, compression heuristics, `egraph` rewrite cost models, and verified data structures with hard correctness guarantees.
  - Serving as a **50–300× faster RLVR training/eval environment** for coding LLMs than heavyweight toolchains.

### 2.4 Sequential Monte Carlo (`SMC`) Steering & State-Space Filtering (`EKF`/`UKF`)
- **The Revival**: Under `GenLM` / `LLaMPPL` (MIT ProbComp, 2025–2026), constrained LLM generation is reframed as **posterior inference via particle filtering**—running $K$ weighted token trajectories, reweighting with symbolic/semantic potentials, and resampling (`systematic`/`stratified` based on Effective Sample Size $\text{ESS}$) so global constraints never trap decoding in local dead ends.
- **The Primitive (~350–550 LOC pure code sharing dense `f64` Cholesky)**:
  - Generic log-space SMC engine (`particles`, `log_weights`, `ess`, `resample_systematic`, `rejuvenate`, `potential` hooks) + **Extended/Unscented Kalman Filter (`EKF`/`UKF`)** built on the same `View2D<f64>` Cholesky + Schur primitives.
- **Dual-Use Payoff**:
  - **AI Outer Loop**: Embeddable `~300 KiB` C-ABI library (`libgfork_smc.a`) orchestrating sub-millisecond particle resampling and symbolic potential checks alongside `vLLM` / `llama.cpp` / `SGLang`.
  - **Classical Systems / Edge**: Live latency/drift state estimation, anomaly detection, robotics/control telemetry filtering with zero GC pauses.

### 2.5 Contextual Bandits & Budgeted Online Decision Policies
- **The Primitive (~250–350 LOC pure code sharing Schur updates)**:
  - `LinUCB`, Bayesian linear/logistic **Thompson Sampling** (via $O(d^2)$ Sherman–Morrison / Schur rank-1 updates), and adversarial **`EXP3` / `Hedge`** + budgeted knapsack variants.
- **Practical Applications**:
  - **100 ns–10 µs embedded routing**: Per-request LLM model/tool/depth selection under joint latency + dollar budgets; adaptive cache admission/prefetching; hybrid CPU-vs-GPU query routing.

### 2.6 Probabilistic Model Checking (`PRISM`-Lite) Over Explicit State Graphs
- **The Gap in Standard Formal Methods**: Classic TLA+ / `@spec` checks *possibilistic* properties ($\forall$ / $\exists$ paths). Randomized distributed protocols (randomized backoff, gossip, leader election jitter) and stochastic AI agent retry workflows require **quantitative probability bounds**: *"Under 5% packet loss, is $P(\text{quorum commit within 20 ticks}) \ge 0.999$?"*
- **Critical Soundness Reality (Haddad & Monmege 2018; Baier et al. CAV 2017; Hartmanns & Kaminski CAV 2020)**:
  - Naive single-sided Value Iteration stopping on $\|v^{(k)} - v^{(k-1)}\|_\infty < \varepsilon$ is **mathematically unsound** on slow-mixing or cyclic chains (it can terminate arbitrarily far below the true probability and falsely pass `P <= bound`!).
  - **For DTMCs** (already live in Gfork's CPU `tools/tla/live.goose:1045-1115`), sound **Interval Iteration** (`lo` from `0`, `hi` from `1` on `can_reach`, stopping only when `max(hi - lo) < eps`) fixes this cleanly in **~35–45 LOC**.
  - **For general MDPs** (nondeterminism + probability), sound upper bounds require **Maximal End Component (MEC) collapsing** via Tarjan SCC + **Interval Iteration / Optimistic Value Iteration (`OVI`)** (~1,200–2,000 LOC for full generality). Also note a live codebase fact: `stdlib/gpu_bfs.goose:146-160, 215-219` stores ONLY reachability hash sets (`d_seen`) + frontiers (`d_fa`, `d_fb`)—zero VRAM CSR edges—so GPU MDP checking would require a separate matrix-free transition pass rather than reusing `gpu_bfs` directly.

### 2.7 Sub-Millisecond Constrained Decoding / Prefix-Automaton Masking
- **The 2025–2026 Frontier**: `XGrammar`, `LLGuidance`, *ICML 2025* Fast GCD, *PLDI 2025* Type-Constrained Code Generation, and *COLM 2025* Tree-of-Parsers show that fast token-mask computation (mapping grammar/type states to valid subsets of a 128k–256k token vocabulary) dramatically improves small- and large-model reliability.
- **The Primitive (~600–900 LOC pure code)**:
  - Compiled byte-level DFA/PDA prefix-automaton engine emitting SIMD-packed `u64` vocabulary bitmasks in **`<20–50 µs/token`**, exported as a standalone zero-dependency C-ABI library (`~200 KiB`).

### 2.8 Zeroth-Order Optimization (`SPSA`/`ES`) & Differentiable Simulation (`MADS`)
- **The Primitive (~250–450 LOC pure code)**:
  - 2-evaluation **`SPSA`** (Simultaneous Perturbation Stochastic Approximation) and **`CMA-ES`** for calibrating non-differentiable black-box/multi-agent simulators with hundreds of parameters, plus RK4/symplectic integrators with adjoint sensitivity over `Dual64`/`ExprGraph`.

### 2.9 Histogram GBDT & Conformal Quantile Regression (`CQR`) Over Columnar Storage
- **The Primitive (~900–1,400 LOC pure code)**:
  - `u8`/`u16` histogram-binned gradient boosted trees running directly over zero-ETL columnar morsels (`2,048`-row SIMD/GPU chunks + Parquet/Arrow), paired with **Conformal Quantile Regression** for tabular prediction intervals and as a scalable surrogate fallback when BO exceeds $N > 2{,}000$ mixed-discrete observations.

---

## 3. Master Scorecard: Unlocked WOW, Cost, Complexity & Exact Gfork Plan Translation

> Legend: **✅ Applied** = explicitly scheduled in `followup_plan_phases31_plus.md` or `future_plan_phases37_plus.md` | **⏸ Trigger-Gated** = documented boundary, NOT scheduled unless concrete demand triggers | **❌ Rejected** = explicitly added to `Explicitly Pruned Fundamental Traps` (integrate externally instead).

| # | Primitive / Capability | Unlocked WOW | Est. Pure Code | C++ / Compiler Cost | Key Risk / Pitfall | How It Applies (or Was Rejected) in the Gfork Plan |
| :--- | :--- | :--- | ---: | ---: | :--- | :--- |
| **1** | **Sound DTMC Interval Iteration** *(Live Fix F1)* | Eliminates silent false-PASS on slow-mixing Markov chains (`tools/tla/live.goose:1080-1106`) | ~35–45 LOC | **0** | Unbounded VI stopping on `diff < 1e-10` under-converges | **✅ Applied — Stage 36B** (`packages/gfork_tla/`): replaces single-sided Gauss-Seidel with `lo`/`hi` Interval Iteration + fail-closed `INCONCLUSIVE`. |
| **2** | **Anti-Spec-Hacking Closure (`--spec-lock` + `unbroken` + `SStruct::invariants`)** *(Live Fix F2)* | Stops AI coding agents from silently deleting/weakening specs, adding `abort()`/`trusted` escapes, or writing tautological `ensures` | ~45–55 LOC | **~30 C++** | `z3prove.h:4077` ignores `unbroken`; `comptime.h:351` omits struct invariants | **✅ Applied — Stage 38A** (`--spec-audit`): gates `unbroken == 0` & escape deltas in `z3prove.h`, emits `SStruct::invariants` in `DT_CLAUSE`, adds `checks::spec_diff` / `--spec-lock`. |
| **3** | **`MF-MOBO` + Pareto Surface + 0-C++ AD + Hybrid `f32` GPU (`GforkOpt`)** | `<0.5–3 ms` BO (100–1000× vs BoTorch), full `ParetoView<M>`, `~300 KiB` `libgfork_opt.a` C-ABI | ~1,400–1,800 LOC | **0** *(0–28 C math opt.)* | Cholesky ill-conditioning, lying LF proxies, live oscillation (all guarded by 6 kill-criteria) | **✅ Applied — Stage 39C** (`packages/gfork_opt/`): 39C-Core (`f64` AVX2 Cholesky, 3-layer 0-C++ AD, `qLogNEHVI`/`qLogNParEGO`, `TuRBO`/`MORBO`, Spearman proxy gate) → 39C-Frontier (Matheron `f32` GPU sweeps, `ParetoView<M>`, C-ABI). |
| **4** | **Adversarial VOPR Falsification (`CVT-MAP-Elites` + Continuous Headroom Hooks)** *(Fix F4)* | Finds 3–10× more distinct distributed bug classes 10–100× faster than uniform `sim::swarm` | ~165 LOC | **0** | Single-bug-basin collapse; `gpu_vopr` & `sim` lacked scored/per-site hooks | **✅ Applied — Stage 39C** (`packages/gfork_opt/falsify.goose`): adds `gpu_vopr::run_seeds_scored` (~40 LOC) + `sim::Sim.probe_ppm_override` (~15 LOC) + `CVT-MAP-Elites` archive (~110 LOC). |
| **5** | **Anytime-Valid `SAVI` E-Values + `DtACI`/`Conformal PID` + `CRC`** *(Fix F3 + Cascade)* | Optional-stopping & Cauchy-safe live canaries; drift-adaptive calibration; provable LLM cascade abstention ($\le \alpha$) | ~180–250 LOC | **0** | E-values lose fixed-horizon power; static `LOCBO` breaks under step drift | **✅ Applied — Stage 39C & Stage 40A** (`packages/gfork_opt/safety_ctrl.goose` & `cascade.goose`): fixes peeking Welch under 20% Cauchy spikes + exports `CRC` abstention via `libgfork_opt.a`. **❌ Rejected:** standalone `stdlib/` silo & overriding Stage 37A fixed-batch `dudect`. |
| **6** | **Contextual Bandits (`D-LinUCB`, `LinTS`, `EXP3`, `BwK`)** | `<1 µs` embedded online routing under joint latency + dollar budgets | ~200–280 LOC | **0** | Non-stationary drift; stochastic exploration adds hot-path jitter | **✅ Applied — Stage 40A** (`packages/gfork_opt/bandit.goose`, demand-gated, reuses `K1`/`K2` + G1 `prof.goose`). **❌ Rejected:** injecting bandit exploration into Stage 36C `gpu_hybrid.goose` (keeps deterministic 5 ns EWMA). |
| **7** | **CRN-`SPSA` + Square-Root UKF (`SR-UKF`)** | High-$D$ ($50\text{--}500$) simulator calibration with 10–100× CRN variance drop; zero-GC PSD state filtering | ~210–290 LOC | **0** | Overlaps 39C `CMA-ES` + `Conformal PID` until high-$D$/telemetry consumer demands it | **⏸ Trigger-Gated Beyond 40C** (moved out of mandatory 40A-1 during 95/5 compression pass — rides free on `K2` Cholesky if triggered!). |
| **8** | **Local Verified Code/Kernel Evolver (`AlphaEvolve`-Lite: `MAP-Elites` + `MCTS`)** | `5–15 ms/candidate` verified local evolution of SIMD/GPU kernels, codecs & `egraph` rewrites with 0 spec-hacking | ~350–500 LOC | **0** | Spec gaming if `--spec-lock` skipped; Goose lacks LLM pretraining mass | **✅ Applied — Stage 40B** (`packages/gfork_evolve/`, demand-gated): composes 36A CAS + 37A `http_client` + 38A `--spec-lock` + `@verify::shadow` + PMU + 39C `K4` + G2 `egraph` CSR fix. **❌ Rejected:** external Goose LLM-pretraining RLVR corpus. |
| **9** | **Sound CPU Sparse-CSR MDP `OVI`/MEC + Conformal IMDPs (`PRISM`-Lite)** | Certifies $P(\text{recovery} \le K) \ge 1 - 10^{-6}$ under empirical Conformal drop-rate intervals | ~900–1,400 LOC | **0** | Sound MDPs need MEC collapsing; `gpu_bfs.goose:215` stores no VRAM CSR edges | **✅ Applied — Stage 40C** (`packages/gfork_prism/`, demand-gated): runs on CPU sparse CSR via 36B `packages/gfork_tla/` Tarjan SCC + G3 `e_act` + G4 `spec::Emitter` weights + 39C Conformal intervals. **❌ Rejected:** bolting MDP/MEC onto bitset-only `gpu_bfs.goose`. |
| **10** | **Histogram `GBDT` + `CQR` Over `GforkColumns`/Parquet** | Zero-ETL in-process tabular ML & large-$N$ ($>2000$) mixed-space surrogate | ~1,100–1,600 LOC | **0** | Feature creep toward LightGBM clone | **⏸ Trigger-Gated Beyond 40C** (NOT scheduled): Arrow IPC / Parquet (35A) already bridges zero-ETL to LightGBM/XGBoost; `TuRBO`/`MORBO` caps 39C GP windows at $N \le 512$. |
| **11** | **Constrained Decoding / Token Mask Engine** | `<50 µs/token` grammar/type mask C-ABI for inference engines | ~350–500 (regex) / ~1.5k–2k (full) | **0** | 256k-BPE UTF-8 splits + GPU-DMA overlap; `regex.goose` is ASCII regular only | **❌ Rejected** (full `XGrammar`/`LLGuidance` 256k-BPE clone — MIT/Apache-2.0 Rust/C++ engines already hit `<40–50 µs`); **⏸ Trigger-Gated (>40C)** tiny anchored regex-subset masker over `regex.goose`. |
| **12** | **Standalone `SMC` LLM Particle Resampler (`libgfork_smc.a`)** | `GenLM`-style token-stream particle steering | ~350–550 LOC | **0** | Resampling 64 floats is `<1 µs` in Python; 99.9% bottleneck is GPU KV-cache branching | **❌ Rejected** (permanently pruned — belongs inside GPU KV-cache engines like vLLM/SGLang, zero C-ABI moat). |
| **13** | **RK4 Physics `MADS` & Full Tensor Autograd / Deep Learning / Dynamic HMC PPL** | Differentiable continuous physics, neural training & offline Bayesian data science | 20k–100k+ LOC | **Huge** | Gfork simulators are discrete-event; zero moat vs PyTorch/JAX/cuDNN/Stan | **❌ Rejected** (permanently pruned — integrate cleanly at the edge via Apache Arrow IPC / Parquet & `--static-lib` C-ABI!). |

---

## 4. Positioning Against Adjacent Languages & Ecosystems (2025–2026)

| Ecosystem | Where They Lead | Structural Bottleneck in the 2025–2026 Outer Loop | Where a Verified Systems Language (`Gfork`-Class) Wins |
| :--- | :--- | :--- | :--- |
| **Python (`PyTorch`, `BoTorch`, `GenLM`, `DSPy`)** | Training, massive ecosystem, rapid prototyping | Multi-GB runtime, GIL, 50–500 ms step overhead, zero compile-time/SMT safety | Embeddable `~300 KiB` C-ABI libraries (`--static-lib`) running 100–1000× faster inside live servers, edge devices, and inference engines |
| **Rust (`Verus`, `Egg`, `LLGuidance`)** | Memory safety, strong systems ecosystem | Slow incremental compiles (seconds per RLVR rollout), no built-in deterministic VOPR simulator or zero-SDK GPU BFS | Sub-10 ms incremental compile+verify, native TLA+/GPU-VOPR, built-in anti-vacuity `--spec-audit` |
| **Verification Languages (`Dafny`, `Lean 4`)** | Deep proof ecosystems (`Mathlib`, `DafnyPro`, `Vero`) | Heavy runtimes (C#/JVM) or steep manual tactic cliff (~27% unguided LLM pass rate in Lean 4); no bare-metal SIMD/GPU/storage stack | Dafny-class SMT automation + bare-metal AVX2/GPU execution + crash-safe storage + VOPR in one language |
| **Differentiable Frameworks (`JAX`, `DiffTaichi`, `Reactant.jl`)** | Large-scale array/physics reverse-mode AD | Heavy XLA/compiler stacks, weak systems/networking/storage/formal-verification story | Small-to-medium verified real-time loops (100–1000 Hz), closed-loop adaptive storage/networking, zero-SDK portable GPU |

---

## 5. Key Architectural Principles (Avoiding the "Reinvent Everything" Trap)

1. **Own the Outer Loop; Integrate the Inner Tensor Engine**: Never chase cuDNN, FlashAttention, or LLM training. Speak **Apache Arrow IPC / Parquet** and **clean C99 ABI (`--static-lib`)** at the boundary so PyTorch/vLLM/llama.cpp/DuckDB plug in cleanly while the verified systems runtime owns speed, safety, search, and state.
2. **Enforce Epistemic Honesty (Hard Symbolic vs. Statistical Guarantees)**:
   - Use **SMT / `linear` types / `@spec` state machines** for *hard symbolic invariants* (bounds, memory budgets, actuation caps, dwell hysteresis, instant rollback, zero-OOB indexing).
   - Use **Conformal Prediction / E-Values (`SAVI`) / GP posteriors** for *distribution-free or probabilistic risk bounds*—and label them transparently as statistical, never "SMT-proved."
3. **Keep Core & `stdlib/` Pristine**: Only bleed down tiny, universally useful primitives (e.g., `erf`/`erfc`/`erfcx`/`lgamma`/`norm_*`, `View2D<T>`). Isolate domain engines cleanly in opt-in packages with **0% overhead** when unused and **strict quantitative kill-criteria** (must beat dumb Sobol/random baselines wall-clock-inclusive!).

---

## 6. 3-Agent Adversarial Audit & Judicial Rulings (Grounded in Live Gfork Codebase)

To prevent Second-System Syndrome (Gfork already has 12 stages queued across Phases 36–39, `stdlib/` is at **83 files**, and `docs/agents.md` is at **95/110 lines**), a 3-agent panel (**Frontier Explorer** + **Current-State & Synergy Evaluator** + **Scrutinizer / Challenger**) audited every primitive above against live code (`HEAD 1e2e6793`) under one strict rule: **hold all new phases/packages unless a provably real bug or soundness hole is found in existing code or active plans.**

### 6.1 Four Verified Real Defects Found (Fixed Surgically In-Place — 0 New Phases, 0 New Packages)

| # | Live / Planned Site (`file:line`) | Verified Defect / Soundness Hole | Surgical In-Place Fix | Target Stage |
| :--- | :--- | :--- | :--- | :--- |
| **F1** | **Live DTMC checker `tools/tla/live.goose:1045-1115`** | Single-sided Gauss-Seidel Value Iteration starts at `cur_p = 0.0`, stops at `diff < 1e-10` or silent `10000`-iter cap, and checks `p_init <= pq.threshold` against an under-converged lower bound (classic Baier CAV '17 unsoundness bug — falsely passes `P <= bound` on slow-mixing chains!). | Upgrade unbounded `live_check_prob` to sound **DTMC Interval Iteration** (`lo` from `0`, `hi` from `1` on `can_reach`, stop iff `max(hi - lo) < eps`, fail-closed `INCONCLUSIVE` if threshold falls inside `[lo, hi]` or iter cap expires; **~35–45 Goose LOC, 0 C++**). | **Stage 36B** (`packages/gfork_tla/`) |
| **F2** | **Live `src/z3prove.h:241, 253, 2538, 3953-3958, 4070, 4077-4078` + `src/comptime.h:351-356` + Stage 38A `--spec-audit`** | Three live RLVR / AI-agent specification-hacking holes: (1) `unbroken` tautological `ensures` clauses are logged only and **ignored** by `pass` (`:4077`) & JSON/SARIF; (2) deleting contracts skips `Mutate()` (`:241` → `PASS`), and `abort()`/`:2538` or `trusted`/`as!` escapes aren't gated; (3) `SStruct::invariants` (`src/ast.h:2121`) is not emitted into Stage-1 `DT_CLAUSE`, so `checks::api_diff` (`stdlib/checks.goose:82-144`) cannot detect silent spec deletion/weakening! | Emit `unbroken` in JSON/SARIF & gate `unbroken == 0` + escape deltas (`abort`/`trusted`/`extern`/`as!`) under `--spec-audit` (~15 C++ LOC `z3prove.h`); emit `SStruct::invariants` into `DT_CLAUSE` (~15 C++ LOC `comptime.h`); add `checks::spec_diff` / `--spec-lock` BLAKE3 digest locking `decl_fns` + `decl_clauses` + `sealed struct invariant` + `@spec::*` (~45–55 Goose LOC `checks.goose`). | **Stage 38A** (`--spec-audit`) |
| **F3** | **Planned Stage 39C `packages/gfork_opt/safety_ctrl.goose` & `gp.goose`** (`future_plan_phases37_plus.md:137, 140, 142`) | Double statistical bug: (1) using a fixed-horizon Welch $t$-test ($p < 0.01$) inside a continuously-peeking `TV-GPBO` live shadow-canary explicitly stressed with **20% Cauchy spikes** violates optional stopping AND breaks Welch's finite-variance assumption; (2) static exchangeable `LOCBO` collapses under step workload drift + performative actuation feedback. | Swap the sequential canary gate inside `packages/gfork_opt/safety_ctrl.goose` to a **paired-sign / bounded-indicator sequential betting e-process (`SAVI`)** (heavy-tail & optional-stopping safe; **0 `stdlib/` bloat**!), and make online **`DtACI` / `Conformal PID` + bounded-loss `CRC`** the primary online calibration law (keeping static `LOCBO` for offline batch diagnostics; honestly noting transient shift miscoverage; **~60–90 Goose LOC**). *(Stage 37A fixed-batch cropped Reparaz `dudect` stays untouched!)* | **Stage 39C** (`packages/gfork_opt/`) |
| **F4** | **Planned Stage 39C `falsify.goose` vs. live `stdlib/gpu_vopr.goose:10-16` & `stdlib/sim.goose:38, 273`** | Two missing hooks + single-basin collapse: (1) `gpu_vopr::run_seeds` returns only binary `fail_seeds` (no continuous STL headroom `min_headroom: f32` or `params: const f32[:]` fault vector); (2) `sim::Sim` has no per-site `probe_ppm_override` table for `sim::fault(s, site, ppm)`; (3) pure MF-MOBO minimizing $\rho(\tau)$ collapses onto the first shallow bug basin instead of finding orthogonal bug classes. | Add ~40-LOC `run_seeds_scored` in `gpu_vopr.goose`, ~15-LOC `probe_ppm_override` in `sim.goose`, and wrap `falsify.goose` in a ~110-LOC **`CVT-MAP-Elites`** behavioral-niche archive (keeping min-$\rho(\tau)$ per fault-class cell for 3–10× more distinct bug classes!). | **Stage 39C** (`packages/gfork_opt/`) |

### 6.2 Final Judicial Disposition Summary (Reconciling Explorer, Evaluator & Challenger)

| Primitive | Final Plan Placement | Rationale |
| :--- | :--- | :--- |
| **1. `SAVI` E-Values + `DtACI`/`PID`/`CRC`** | **✅ Stage 39C** (F3 canary/calibration) + **✅ Stage 40A** (`cascade.goose`); **❌ Prune** `stdlib/` silo & 37A `dudect` override | Fixes real Defect F3 inside `packages/gfork_opt/`; exports `CRC` abstention via `libgfork_opt.a` with 0 `stdlib/` bloat while preserving 37A fixed-batch `dudect` power. |
| **2. `MF-MOBO` + Pareto + 0-C++ AD (`GforkOpt`)** | **✅ Stage 39C** (with F3 + F4 fixes) | Already queued as 39C-Core + 39C-Frontier gated by 6 hard kill-criteria. |
| **3. RLVR / AlphaEvolve (`MAP-Elites` + `MCTS`)** | **✅ Stage 38A** (F2 `--spec-lock`), **✅ Stage 39C** (F4 `CVT-MAP-Elites`), **✅ Stage 40B** (`packages/gfork_evolve/` local evolver); **❌ Prune** external Goose RLVR corpus | Goose lacks LLM pretraining mass for external RLVR; local anti-spec-hacking + VOPR bug diversity + local kernel/rewrite evolution capture the real moat. |
| **4. `SMC` Particle Steering vs. `SR-UKF`** | **⏸ Trigger-Gated (>40C)** `srukf.goose` on `K2`; **❌ Hard Prune** `libgfork_smc.a` LLM resampler | Resampling 64 floats is `<1 µs` even in Python; real LLM SMC bottleneck is GPU KV-cache prefix sharing in vLLM/SGLang. `SR-UKF` waits for a real telemetry/control consumer (39C already ships `Conformal PID`). |
| **5. Contextual Bandits (`D-LinUCB`/`EXP3`/`BwK`)** | **✅ Stage 40A** (`packages/gfork_opt/bandit.goose`, demand-gated); **❌ Prune** from 36C `gpu_hybrid` | Stage 36C `gpu_hybrid.goose` needs deterministic 5 ns EWMA; `bandit.goose` rides cleanly on 39C `K1`/`K2` for `<1 µs` budgeted LLM/service routing. |
| **6. `PRISM`-Lite Probabilistic Model Checking** | **✅ Stage 36B** (F1 DTMC II) + **✅ Stage 40C** (`packages/gfork_prism/` CPU CSR MDP `OVI`/IMDP); **❌ Hard Prune** VRAM MDP on `gpu_bfs` | `tools/tla/live.goose` already has DTMC + Tarjan SCC (F1 + G3/G4 unlock sound CPU MDP/IMDP cleanly); `gpu_bfs.goose:215` has no VRAM CSR edges. |
| **7. Constrained Decoding Mask Engine** | **❌ Hard Prune** full 256k-BPE clone; **⏸ Trigger-Gated (>40C)** tiny anchored regex-subset masker | `XGrammar` (C++) and `LLGuidance` (Rust) already hit `<40–50 µs/token` with 256k-BPE byte-tries & GPU-DMA overlap; `regex.goose` is ASCII regular only. |
| **8. `CRN-SPSA` vs. RK4 Physics `MADS`** | **⏸ Trigger-Gated (>40C)** `CRN-SPSA` (~60 LOC); **❌ Hard Prune** RK4 physics `MADS` | 39C already ships `CMA-ES` + `TuRBO`; add `CRN-SPSA` only if a real $D > 50$ simulator needs it. Gfork's simulators are not continuous ODE physics engines. |
| **9. Columnar `GBDT` & Tensor/HMC** | **⏸ Trigger-Gated (>40C)** `packages/gfork_gbdt/`; **❌ Hard Prune** Tensor Autograd / HMC | Integrate via zero-ETL Apache Arrow IPC / Parquet (35A) into LightGBM/XGBoost/PyTorch/Stan; `TuRBO`/`MORBO` caps 39C GP windows at $N \le 512$. |

### 6.3 Four Minimum Composable Math Kernels (Shared Backbone Across Stages 39C & Phase 40)
Almost the entire verified adaptive, evolutionary, and quantitative-verification surface collapses onto just **4 reusable pure-Goose kernels** (0 C++ LOC):
1. **K1 — Log-Space Betting & Multiplicative Weights** (~110–140 LOC in `packages/gfork_opt/`): `logsumexp`, paired-sign/bounded ONS `eprocess`, `Hedge`, `Conformal PID`/`DtACI`/`CRC` (born in F3 → reused by `bandit.goose` & `cascade.goose` in 40A!).
2. **K2 — Dense `f64` Cholesky + Rank-1 Schur Update/Downdate** (0 extra LOC — built in Stage 39C `linalg.goose`!): powers GP, `D-LinUCB`/`LinTS`, `SR-UKF`, and `CMA-ES`.
3. **K3 — Sparse CSR + Tarjan SCC + Sound Interval/Optimistic Value Iteration (`OVI`)** (reuses `stdlib/csr.goose` + `tools/tla/live.goose:882-922` Tarjan SCC + F1 DTMC II → powers 40C `packages/gfork_prism/` MDP/IMDP verification!).
4. **K4 — BLAKE3-Memoized `CVT-MAP-Elites` + CRN Harness** (born in F4 inside 39C `falsify.goose` + Stage 36A BLAKE3 CAS → powers 40B `packages/gfork_evolve/` verified code/kernel evolution!).

### 6.4 Phase 40 Pre-Materialization Gap Check & Cross-Phase Synergy Plan

Before materializing **Phase 40 (Demand-Gated Post-39 Horizon — 0 C++ LOC, 0 `stdlib/` Engine Bloat)**, live codebase inspection verified **4 tiny prerequisite gaps** (total ~100–120 pure-Goose LOC) and exact cross-phase synergy links:

| Gap # | Live Codebase Receipt (`file:line`) | Missing Seam / Bottleneck | Minimal Fix (~LOC) | Unlocked Phase 40 Synergy |
| :--- | :--- | :--- | :--- | :--- |
| **G1** | `stdlib/prof.goose:85-134` | `prof::summarize` returns `{ count, min, p50, p95, p99, max, mean }` — missing `stddev` and `trimmed_mean` needed for robust online reward normalization and PMU variance filtering. | ~25 Goose LOC in `prof.goose` (0 C++). | Directly feeds 39C `safety_ctrl`, 40A `bandit`/`cascade`, and 40B `gfork_evolve` PMU scoring. |
| **G2** | `stdlib/egraph.goose:290` | Live `todo: @perf index e-nodes by class to avoid O(N^2) scan in OP_SHL/OP_FILTER/double-negation` bottlenecks large saturation/CSE passes. | ~35 Goose LOC CSR class→enode index reusing Stage 36B `stdlib/csr.goose`. | Accelerates BOTH 39C `ExprGraph` symbolic AD/CSE AND 40B `gfork_evolve` rewrite/kernel evolution. |
| **G3** | `tools/tla/live.goose:1045-1060` | CSR graph stores `g_off`/`g_dst`/`e_weight` (single DTMC distribution per state), with NO `e_act: i32[>..]` nondeterministic action ID per edge for MDPs. | ~25 Goose LOC optional `e_act` array in `packages/gfork_tla/`. | Unlocks 40C `packages/gfork_prism/` sound MDP MEC-collapsing + `OVI` directly over TLA+ state graphs with 0 duplicate parser/BFS! |
| **G4** | `stdlib/spec.goose:17-20, 86-94` | `ActionNote.weight: i64 = 1` is declared at `:19` but dropped by `Emitter<M>` (`:86-94`) and `verify_exact<M>` (`:401-480`). | ~20 Goose LOC optional `weights: f64[>..]` on `Emitter<M>` (0 cost when default `1.0`). | Lets native Goose `@spec` models run directly through 40C `packages/gfork_prism/` `OVI` & Conformal IMDPs! |

**Cross-Phase Synergy Chain (Phases 36 → 40):**
- **40A-1 (`packages/gfork_opt/` extensions: `bandit.goose` + `cascade.goose`, ~320–440 LOC, 0 new packages, 0 external AI deps)** ← rides 100% on **39C `K1`/`K2`** + **35C `--static-lib` `libgfork_opt.a`** + **G1 `prof.goose`** + **37A `AtomicSnap`**.
- **40A-2 (`packages/gfork_decide/`: Share-Nothing System-1 Decision Engine, ~450–650 LOC)** ← composes **40A-1 `bandit`/`cascade`** + **37A `json::decode` / `http_client` / `SecretBytes`** + **38B `///` `doc_of` / `SVariant.notes` / `decl_field_access` advisor** + **`.rodata` pre-baked request prefix (`<200 ns`)**.
- **40B (`packages/gfork_evolve/`: Local Verified Code/Kernel Evolver + Offline `--spec-lock`ed `synth`, ~350–500 LOC)** ← composes **36A BLAKE3 CAS (`<4 ms` compile)** + **37A `http_client`** + **38A `--spec-audit`/`--spec-lock` (F2)** + **34B `@verify::shadow` & `prof` PMU** + **39C `CVT-MAP-Elites` (`K4`)** + **G2 `egraph` CSR index**.
- **40C (`packages/gfork_prism/`: Sound CPU MDP `OVI`/Interval Iteration + Conformal IMDPs, ~900–1,400 LOC)** ← composes **36B `packages/gfork_tla/` + Tarjan SCC + F1 DTMC II** + **G3 `e_act`** + **G4 `spec::Emitter` weights** + **39C/40A Conformal uncertainty intervals** (proving $P(\text{recovery} \le K) \ge 1 - 10^{-6}$ under empirical drop-rate & System-1 confusion intervals!).
- **Trigger-Gated Beyond 40C (Explicitly NOT Scheduled)**: `CRN-SPSA` (~60 LOC) & `SR-UKF` (~180 LOC) inside `packages/gfork_opt/`, `packages/gfork_gbdt/` (columnar `u8`-GBDT + `CQR` over 35A `GforkColumns`/Parquet), & anchored regex-subset prefix masker (~350–500 LOC over `stdlib/regex.goose`, hard-capped below 256k-BPE Earley/GPU-DMA `XGrammar`/`LLGuidance`).

---

## 7. Open Discussion Questions (For External Review / Gist Discussion)

1. **RLVR Anti-Hacking Benchmarks**: Beyond diff-locking specs (`DafnyPro`) and mutation-based anti-vacuity (`--spec-audit`), what are the sharpest real-world reward-hacking failure modes people are seeing when training or steering coding LLMs against SMT/TLA+ verifiers?
2. **SMC Steering vs. Constrained Decoding**: In practice for code & structured tool-calling, how often does byte/type-prefix constrained decoding alone get trapped in probability distortion / dead ends where `GenLM`-style SMC particle resampling pays back its $K\times$ compute cost?
3. **Anytime-Valid E-Values in Production**: Are teams actually replacing fixed-horizon t-tests with `SAVI` / betting martingales for automated canary rollbacks and LLM cascade evaluation, and what are the gotchas under non-stationary diurnal traffic?
4. **Probabilistic Model Checking (`PRISM`-lite) on Real Protocols**: Where is the highest-value real-world boundary between deterministic simulation (VOPR / FoundationDB-style) and explicit-state MDP Value Iteration?
5. **The `~300 KiB` Embeddable Outer-Loop Library**: Which single C-ABI library would systems/AI engineers actually link into an existing Rust/Zig/C++/Python inference or database stack first: (a) sub-ms `MF-MOBO` + Conformal Risk Control, (b) `<50 µs/token` grammar/type mask engine, (c) `SMC` particle steering, or (d) an anti-hacking RLVR/AlphaEvolve evaluator?
