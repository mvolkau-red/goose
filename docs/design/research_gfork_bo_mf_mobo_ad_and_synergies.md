# Research Synthesis: `GforkOpt` — Verified Multi-Objective, Multi-Fidelity Bayesian Optimization (`MF-MOBO`), Gaussian Processes, Differentiation & Cross-Cutting Adaptive Primitives

> [!NOTE]
> **Implementation Feedback (`HEAD d5ec7774`, 2026-12-20)**: `packages/gfork_opt/` shipped lean in Stage 39C (`44592bae`) + 40B (`da0e6016`): forward `Dual64`/`Dual4` (`ad.goose` 120L), GP+Schur+Murray VJP+Krawczyk (`linalg.goose`/`gp.goose`), `qLogEI`/`qLogNEI`/`qLogNParEGO`/`pareto_hv_2d`/`TuRBO`/`ProxyGate`/`Sep-CMA-ES` (`mobo.goose`), `bandit`/`BwK`/`CRC`/`CVT-MAP-Elites`. **Not shipped (intentionally pruned)**: `WengertTape`/comptime `ExprGraph` AD, `gpu_sweep.goose`, `bridge.goose`, `qLogNEHVI`, AR(1)/ICM/RGPE/LOCBO/CVaR, `#tune`. Live locations: `View2D<T>` is in `packages/gfork_search/gfork_search.goose:33`; `stdlib/` has 97 files; `docs/agents.md` is 101/110. Missing `simd` keywords & `potrs_buf` 32 KiB stack memset (`5–8×` `D-LinUCB`) are folded into Stage `43A`.

> **Date**: 2026-12-15  
> **Method**: 3-agent adversarial research panel grounded in the live Gfork codebase (`HEAD fb77cf6c`) — **(1) Frontier Explorer** (2024–2026 BO/GP/AD/Conformal SOTA & sub-millisecond compiled synergies), **(2) Current-State & Synergy Evaluator** (line-referenced compiler/stdlib/hardware ground truth & internal dogfood knobs), and **(3) Scrutinizer / Challenger** (numerical traps, compiler bloat cliffs, epistemic honesty, and kill-criteria) — synthesized via an independent **Judge** pass into **Stage 39C (`packages/gfork_opt/`)** and minimal cross-cutting bleed-downs in **[Future Roadmap (Phases 37–39+)](future_plan_phases37_plus.md)**.

---

## 1. Executive Judicial Verdict

**Core Finding:** Multi-Objective, Multi-Fidelity Bayesian Optimization (`MF-MOBO`) with Gaussian Processes is the single highest-leverage "more-for-less" ML/optimization workload Gfork can build and dogfood internally — **provided it respects three live compiler/hardware realities** uncovered by codebase inspection:

1. **No C++ compiler AD or expression-AST reflection:** `src/comptime.h:508-522` (`BodyNodeRow`) exposes only 5 coarse post-Purity markers (`BODY_CALL`, `BODY_LOOP`, `BODY_RETURN`, `BODY_IF`, `BODY_MATCH`) in Stage-1 `#check #run`, not expression ASTs for `#insert`. Meanwhile, Goose has no operator overloading (`src/typecheck_exprs.h:2828-2885` allows *elementwise* `*`/`/` on homogeneous float structs!). **Judicial fix (0 C++ LOC):** Combine (a) 6-line closed-form analytic GP MLL gradients + 15-line Murray (2016) Cholesky reverse-mode `chol_vjp` (**20–40× faster** than AD-through-Cholesky), (b) sentinel-guarded forward-mode `Dual64`/`Dual4` (`vsimd::f64x4`) where a non-float `_guard: u8 = 0` field turns accidental `a * b` into a **compile-time error** via `ElementwiseOK`, and (c) comptime symbolic `ExprGraph` AD + `egraph` CSE (`#insert #run`) + flat-arena `WengertTape` — all verified against finite differences via `@verify::shadow`!
2. **Hardware-matched Hybrid Precision (`f64` AVX2 CPU + `f32` GPU Sweeps, 0 C++ LOC in `src/gpu_emit.h`):** `PtxEmitter` (`src/gpu_emit.h:208, 668`) and `GlslEmitter` (`:1702`, Stage 36C `cute_spirv`) are strictly `f32` with only `sqrt`/`mul_add`, AND consumer GPUs (GTX 1050 Ti) have **1:32 FP64:FP32** throughput while `f32` Cholesky collapses at $\kappa > 10^6$. **Judicial fix:** CPU AVX2 (`vsimd::f64x4`, already lowering `+,-,*,/` to `GS_VEC` at `src/codegen_values.h:1971-2050`) owns ALL exact `f64` GP linear algebra (`potrf`, $O(qN^2)$ Schur updates, rank-1 downdates, MLL L-BFGS-B, Matheron weight solves $v^{(s)}$ — **0.05–2 ms** for $N \le 512$). GPU `#gpu::kernel` (`f32` across CUDA, Stage 36C Vulkan `vk_rt`, and `CpuEmu`) owns massively parallel **100k–1M Gray-code Sobol + Matheron pathwise acquisition sweeps** (using pure-Goose inlined polynomial `exp_f32`/`erfc_f32`, reading back `<4 KiB` top-$K$ for exact `f64` CPU polish) AND **co-evolving `gpu_vopr` fault-schedule falsification at `39.5M` seeds/s**!
3. **Strict Epistemic Split (Never Over-Claim Z3 on Floats/GPs!):** `src/z3prove.h:17` explicitly models floats as unconstrained unknowns (`0` `Z3_mk_fpa_*` calls), and no SMT solver can prove a physical OS/NVMe obeys an RKHS GP prior. **Judicial fix:** Separate cleanly into:
   - **Layer 1 — Formally Verified Hard Symbolic Envelope (Z3 `QF_BV`/`LIA` + Axiom A1 `linear` + Axiom A4 `@spec` + VOPR):** Typed `#tune` config structs with `sealed invariant` domain/memory constraints (statically impossible to emit invalid configs!), `checkfree` zero-OOB matrix loops, `linear` actuation caps, and `@spec`-proved dwell-time hysteresis / `<1 µs` `AtomicSnap` rollback state machines.
   - **Layer 2 — Distribution-Free Statistical Risk Control (Explicitly Labeled `statistical`, NEVER `Z3-proved`):** **Online `DtACI` / `Conformal PID` + bounded-loss `CRC`** for drift-adaptive live calibration (with **zero-extra-Cholesky GP LOO Conformal `LOCBO`** restricted to offline batch diagnostics, honestly noting transient shift miscoverage), **Conformal `CVaR`** risk-averse tuning under workload uncertainty, trimmed-median `prof::summarize` + **paired-sign / bounded-indicator sequential betting e-process (`SAVI`, heavy-tail Cauchy-safe & optional-stopping safe under continuous peeking — never fixed-horizon Welch!)**, and a **Spearman $\hat{\rho} \ge 0.6$ lying-proxy circuit-breaker** on multi-fidelity sources!

**Net Budget:** **~1,400–1,800 LOC pure Goose** in opt-in **`packages/gfork_opt/`** (**0 C++ LOC**, **0 new reserved keywords**, **0 lines added to `docs/agents.md`** [stays 95/110], **0% release overhead when unused**), plus **~120–170 LOC** of universally reusable `stdlib/` bleed-downs (`math.goose` special functions + shared `View2D<T>` already planned in Stage 39A).

---

## 2. Judicial Scorecard: Resolving All 7 Panel Conflicts

| # | Axis | Frontier Explorer Bet | Scrutinizer / Evaluator Finding | Judicial Ruling (Extra-Mile + Zero Bloat) | Target |
|---|---|---|---|---|---|
| **1** | **Automatic Differentiation** | `#ad::grad`/`vjp` compiler pass (~600–900 C++ LOC) + `DualN` + analytic matrix adjoints + `egraph` DAG AD. | `BodyNodeRow` only exposes 5 post-Purity tags; compiler reverse-mode AD + Revolve loops costs 2.5k–5k C++ LOC; `ElementwiseOK` silently breaks naive `Dual { v, d }` on `*`/`/`; 6-line closed-form GP MLL gradient is 20–40× faster. | **ADOPT 3-Layer Pure-Goose AD (0 C++ LOC):** (1) analytic GP MLL + 15-line Cholesky `chol_vjp`; (2) sentinel-guarded `Dual64`/`Dual4` (`_guard: u8 = 0` → compile error on raw `*`/`/`); (3) comptime `ExprGraph` symbolic AD + `egraph` CSE (`#insert #run`) + flat `WengertTape`, all `@verify::shadow`-checked. **REJECT** C++ compiler AD pass. | **39C-Core** |
| **2** | **GPU Acceleration** | Hybrid split: `f64` CPU AVX2 Cholesky + `f32` GPU Matheron/QMC/L-BFGS sweeps + GPU-VOPR falsification. | `PtxEmitter`/`GlslEmitter` are `f32`-only (`sqrt`/`mul_add` only); GTX 1050 Ti has 1:32 FP64; small-$N$ Cholesky is PCIe/latency-bound. | **ADOPT Hybrid Split (0 C++ LOC in `gpu_emit.h`):** CPU `vsimd::f64x4` owns `f64` Cholesky/Schur/MLL; `#gpu::kernel` `f32` (CUDA + 36C Vulkan `vk_rt` + `CpuEmu`) owns 100k–1M Gray-code Sobol + Matheron sweeps (inlined polynomial `exp_f32`/`erfc_f32`) & 39.5M seeds/s `gpu_vopr` falsification. **REJECT** GPU FP64 / cuBLAS clone. | **39C-Frontier** |
| **3** | **GP Scaling & Acquisitions** | `qLogEI`/`qLogNEI`, `qLogNEHVI` ($M\le4$) + `qLogNParEGO` ($M\ge5$), Matheron pathwise conditioning, `TuRBO`/`MORBO`, `CASMOPOLITAN`, `PFES`/`JES`/`TAKG`. | Exact GP dies past $N>1500$ & $D>15$; `qNEHVI` blows up for $M>4$; Sobol+ASHA/CMA-ES beat GP on mixed/high-D/tiny-$N$ workloads. | **ADOPT Tiered Engine:** Always log-space (`qLogEI`/`qLogNEI` w/ `erfcx` `log_h`, `log_ndtr` constraints); `qLogNEHVI` ($M\le4$) → auto-switch `qLogNParEGO` ($M\ge5$); `TuRBO`/`MORBO` capping $N_{\text{local}} \le 512$; `CASMOPOLITAN` mixed kernel; `Sobol+ASHA` warm-up + `CMA-ES` fallback; Matheron pathwise backbone (~150 LOC) unifying TS/`MORBO`/`PFES`/GPU sweeps! | **39C-Core + 39C-Frontier** |
| **4** | **Multi-Fidelity & Lying Proxies** | AR(1)/ICM discrete + Exponential-Decay continuous fidelity kernels + learned log-cost GP + RGPE cross-commit warm-start. | Microbenchmarks (L1-resident 64 KiB) & `goose sim` frequently miscorrelate or anti-correlate with full silicon runs ($\rho < 0.4$), trapping naive MF-BO in cheap garbage proxies. | **ADOPT AR(1)/ICM + Exp-Decay + Learned Log-Cost GP + Cross-Commit RGPE**, **HARD-GATED** by live paired **Spearman $\hat{\rho} \ge 0.6$** & cost-benefit check $c_{\text{hi}}/c_{\text{lo}} > 1/(1-\hat{\rho}^2)$ — auto-demoting misleading LF sources within $\le 10$ paired samples! | **39C-Core (ASHA gate) + 39C-Frontier** |
| **5** | **Safety, Stability & Risk Control** | `SafeOpt`/`StageOpt`, `CVaR` risk-averse BO, `LOCBO` LOO Conformal Calibration, `TV-GPBO` live drift + `AtomicSnap` shadow-canary rollback, Z3 `sealed invariant` domain pruning. | `z3prove.h:17` ignores floats; RKHS SafeOpt priors aren't Z3-provable; live online tuning oscillates under heavy-tailed OS noise without hysteresis & rollback. | **ADOPT Strict 2-Layer Architecture:** Layer 1 (Z3/`@spec`/VOPR hard symbolic bounds, `linear` actuation cap, dwell hysteresis, `<1 µs` `AtomicSnap` rollback); Layer 2 (statistical-labeled zero-extra-Cholesky GP LOO Conformal `LOCBO`/`ACI` + Conformal `CVaR` + `TV-GPBO` Schur downdates + `prof` Welch/Mann–Whitney $p<0.01$ gate). | **39C-Core (Layer 1) + 39C-Frontier (Layer 2)** |
| **6** | **Storage, Views & External Bridges** | `GforkKV` BLAKE3 trial cache, `ParetoView` over `GforkRecords`/`sse::SharedStream` → `gfork_dash`, `libgfork_opt.a` C-ABI bridge. | Stage 35B `#view` is strictly closed to Abelian `(Z, +, 0, -)` (`gfork_views.goose:1-12`), rejecting `min`/`max` by design; `stdlib/` already has 83 files. | **ADOPT in `packages/gfork_opt/`:** `GforkKV` BLAKE3 trial memoization (`<100 ns` CI dedup) + zero-ETL Parquet/Arrow export to BoTorch/DuckDB; dedicated **Append-Monotone `ParetoView<M>`** (outside Abelian `#view`) streaming SSE diffs to `gfork_dash`; `--static-lib --header` `libgfork_opt.a` (~300 KiB C-ABI). | **39C-Core + 39C-Frontier** |
| **7** | **VOPR / Verification Falsification** | Adversarial MF-MOBO driving `gpu_vopr` (`39.5M` seeds/s) → `SimBlockDev` → Jepsen using quantitative STL robustness $\rho(\tau)$ to find rare bugs 10–100× faster. | Unanimously endorsed by ALL 3 agents as Gfork's **#1 uncopiable moat** — zero Python BO tool can co-evolve fault schedules inside a verified distributed simulator at 39.5M seeds/s! | **ADOPT as Flagship Extra-Mile Showcase:** First-class `gfork_opt::falsify` driver targeting `sim.goose`, `gpu_vopr.goose`, and `packages/gfork_tla/` + feeding counterexamples straight into `sim::shrink_ops`! | **39C-Frontier** |

---

## 3. Generalized Cross-Cutting Primitives (Maximum More-For-Less Across Gfork)

Rather than building an isolated ML silo, `GforkOpt` unlocks **five reusable primitives** that strengthen the rest of Gfork while keeping `stdlib/` lean:

### 3.1 Minimal `stdlib/` Bleed-Downs (~120–170 Goose LOC, 0 C++ Compiler LOC)
1. **Special Probability & Log-Tail Functions (`stdlib/math.goose`, ~60–90 Goose LOC, optional ~12 C LOC in `runtime_ext.h`):**
   - `erf`, `erfc`, `erfcx` (scaled complementary error function — eliminates underflow in `qLogEI` tails for $z < -25$!), `lgamma`, `erfinv`, `norm_cdf`, `norm_pdf`, `norm_ppf`, `log_ndtr`.
   - **Immediate cross-reuse:** Rides cleanly in **Stage 37A** alongside `prof::dudect_t_stat` (exact Welch $t$-test p-values!), statistical testing, scientific computing, and finance.
2. **Shared Strided 2D View (`View2D<T>`, ~80 Goose LOC — ALREADY budgeted in Stage 39A!):**
   - `sealed struct View2D<T> invariant self.w >= 0 && self.h >= 0 && self.w <= self.stride` (`research_type_system_axes_views_linear_regions.md:21`).
   - **Shared identically** across **Stage 39A `packages/gfork_search/`** (transposed `u8[192×32]` RaBitQ FastScan blocks), **Stage 39C `packages/gfork_opt/`** (dense `f64` Gram/Cholesky matrices & candidate batches), and GPU `SharedTile` staging.
3. **Optional `fma_f64x4` / `sqrt_f64x4` (`stdlib/vsimd.goose`, ~16 Goose + ~16 C LOC):**
   - Reused by `GforkColumns` analytical aggregates, `GforkSearch` exact rescoring, and `gfork_opt/linalg.goose` blocked 4×4 Cholesky/TRSM microkernels.
4. **Zero-Cost Compiler Synergies Already Planned in Phases 36–38:**
   - Stage 36B `effects<F>()` `Abort`/`AsNarrow` + Z3 `div`/narrowing `nochk` → proves `linalg.goose` Cholesky/TRSM/Sobol loops `checkfree`.
   - Stage 36C per-`colidx` `SliceRestrict` (~20 C++ LOC) → restores `__restrict` auto-vectorization (up to 3.3×) on multi-column `soa` candidate batches.
   - Stage 36C zero-SDK Vulkan (`packages/vk_rt/`) → runs `f32` GPU Matheron/QMC sweeps portably on NVIDIA, Intel UHD 630/Arc UMA, AMD, macOS, and `CpuEmu`.
   - Stage 37A `linear PageBuf<T>` + `SharedPage<T>` → zero-copy transfer of large posterior/Sobol slabs across worker threads and UMA GPU.
   - Stage 38A `@law` + `--verdict --claims` → proves Cholesky reconstruction residual, Pareto dominance transitivity, HV monotonicity, Dual-vs-FD gradient identity, and deterministic replay.

### 3.2 Unified Opt-In Package Architecture (`packages/gfork_opt/`)

| Module | Tier | Est. LOC | Core Capabilities |
|---|---|---:|---|
| `linalg.goose` | 39C-Core | ~320–380 | `View2D<f64>` AVX2 `f64x4` blocked `potrf` (adaptive jitter ladder $10^{-8}\dots10^{-4}$ + pivoted fallback), `trsv`/`trsm`/`potrs`/`syrk`, **$O(qN^2)$ block Schur-complement append**, **rank-1 `choldowndate`** (for sliding-window `TV-GPBO`), 6-line analytic MLL gradient + 15-line Murray `chol_vjp`, `sealed struct CholeskyFactor`. |
| `ad.goose` | 39C-Core | ~200–250 | Sentinel-guarded forward `Dual64` / AVX2 `Dual4` (`_guard: u8 = 0` compile-error guard against `ElementwiseOK`), flat-arena `WengertTape` reverse-mode AD, comptime `ExprGraph` symbolic AD + `egraph` CSE (`#insert #run`), `@verify::shadow` FD oracle. |
| `qmc.goose` | 39C-Core | ~140 | Gray-code `u32` Owen-scrambled Sobol QMC ($d \le 64$, CPU + `#gpu::kernel` compatible) + Latin Hypercube. |
| `gp.goose` | 39C-Core + Frontier | ~350–450 | Matérn-5/2 ARD, RBF, `CASMOPOLITAN` continuous+categorical/Hamming kernel, `L-BFGS-B` warm-started MLE; **Frontier:** AR(1)/ICM discrete + Exponential-Decay continuous MF kernels, learned log-cost GP, **Matheron Pathwise Conditioning** (`RFF` + precomputed $v^{(s)}$), `TV-GPBO` forgetting kernel, **zero-extra-Cholesky GP LOO Conformal (`LOCBO`/`ACI`)**. |
| `mobo.goose` | 39C-Core + Frontier | ~380–460 | `#tune` struct reflection + `sealed invariant` feasible-region filter, `Sobol+ASHA` + **Spearman $\hat{\rho} \ge 0.6$ lying-proxy gate**, `TuRBO`/`MORBO` ($N_{\text{local}} \le 512$) + `CMA-ES` fallback, log-space `qLogEI`/`qLogNEI` + `qLogNEHVI` ($M \le 4$) / `qLogNParEGO` ($M \ge 5$) + log-feasibility constraints + Conformal `CVaR`, `GforkKV` BLAKE3 trial cache + RGPE cross-commit warm-start + Parquet export, Append-Monotone `ParetoView<M>`. |
| `safety_ctrl.goose` | 39C-Core + Frontier | ~160–200 | `@spec::model("opt_safety_ctrl")` dwell-time hysteresis, bounded flip rate, `linear` actuation token, `prof::summarize` trimmed-median + **paired-sign / bounded-indicator sequential betting e-process (`SAVI`, optional-stopping & Cauchy-safe)**, wait-free `AtomicSnap<T>` shadow-canary + `<1 µs` watchdog rollback. |
| `gpu_sweep.goose` + `falsify.goose` + `bridge.goose` | 39C-Frontier | ~330–400 | `#gpu::kernel` `f32` 100k–1M Sobol+Matheron acquisition sweep (inlined `exp_f32`/`erfc_f32`, `<4 KiB` D2H top-$K$ → `f64` CPU polish); **MF-MOBO + `CVT-MAP-Elites` Adversarial Falsification** (reusing minimal ~40-LOC `gpu_vopr::run_seeds_scored` & ~15-LOC `sim::Sim.probe_ppm_override` hooks to eliminate single-basin collapse across `gpu_vopr` → `SimBlockDev` → `elle`/`linearize`); `--static-lib --header` `libgfork_opt.a` C-ABI (`~300 KiB`). |

---

## 4. Concrete Internal Dogfooding Targets (Line-Referenced Knobs in This Repo)

1. **VOPR & GPU-VOPR Adversarial Bug Hunter *(Flagship Gfork-Exclusive Moat)*** — `stdlib/sim.goose:38, 173-206, 273-287`, `stdlib/gpu_vopr.goose:10-16`, `packages/gfork_tla/`:
   - **Knobs:** `fault_rate_ppm`, per-site BUGGIFY rates, torn-write/reorder/LSE/gray-slowness rates, partition/drop/dup rates, `±60s` clock skew, `swarm_mask`.
   - **Objectives:** Minimize quantitative safety/liveness headroom $\rho(\tau)$ + maximize rare `@sometimes` coverage + minimize counterexample length.
   - **Fidelity Ladder:** 64-step `gpu_vopr` (`0.02 ms` / 256 seeds) → 256-step `gpu_vopr` (`0.10 ms` / 4,096 seeds) → CPU `SimBlockDev` + `elle`/`linearize` → real-process Jepsen.
   - **Target:** **10–100× faster** rediscovery of seeded consensus/crash/livelock bugs vs. uniform `sim::swarm`!
2. **`egraph::CostModel` & Query Planner Calibration** — `stdlib/egraph.goose:46-68`:
   - **Knobs:** Exact 7-parameter `CostModel` (`mul_cost`, `filter_cost`, `scan_cost`, `join_cost`, `index_probe_cost`, `zone_skip_cost`, `agg_cost`) + `gpu_cost_model`.
   - **Objectives:** Real `prof::rdtscp` query latency vs. extraction compile time (zero external servers — runs in CI!).
3. **Pure-Goose Compression Codecs (`zstd`/`brotli`/`gzip`)** — `stdlib/compress_core.goose:18, 354`, `stdlib/brotli.goose:308, 411, 480`, `stdlib/gzip.goose:104, 230, 275`, `stdlib/zstd.goose:1101`:
   - **Knobs:** Hash shift/table size, chain probe depth, lazy-match threshold, incompressible bailout, `FAST_BITS`.
   - **Objectives:** Pareto `(MB/s, compression_ratio, -RAM_KiB)` across 64 KiB → 1 MiB → 64 MiB corpus (with Spearman proxy gate catching L1/L3 cliffs!).
4. **`io_ring` v2 / Fourneau / `$12 Server` & `GforkKV` / `GforkLedger`** — `packages/http_io/src/io_ring.c:120-121, 786, 1436-1440`, `bench/fourneau/conduit_gfork.goose:125`, `stdlib/gfork_core.goose:23-25, 45`:
   - **Knobs:** `IOR_TX_POOL_SLOTS`, `IOR_TX_POOL_BLK`, `sq_entries`, `pbuf` ring, SKB `(rcvbuf, sndbuf)`, WAL rotation/micro-batch window, `prefetch_dist`, `DirectIoRing` batch depth.
   - **Objectives:** Pareto `(req/s or TPS, -p99_ms, -peak_RSS_MiB)` across 2s burst → 10s → 60s full `oha`/`k6`/`memtier`.
5. **`GforkColumns` + Stage 36C `gpu_hybrid.goose` + Stage 39A `GforkSearch`** — `stdlib/gfork_columns.goose:17-24`, `stdlib/gpu_col.goose:27, 81`:
   - **Knobs:** `DICT_MAX_STR_LEN`/`CAP`/`PROBE`, `RG_ROWS`, `gpu_hybrid` EWMA $\alpha$ / CPU chunk / GPU backoff / `min_gpu_morsels`, `GforkSearch` `nprobe` / RaBitQ rerank $k'$ / selectivity bypass.
   - **Objectives:** Latency vs. **Pennycook $\Phi$ portability** (AVX2 + Intel UHD 630 + GTX 1050 Ti) vs. Recall@10 / S3 GET cost.

---

## 5. Non-Negotiable Kill-Criteria & Benchmark Gates (Must Pass Before Promoting 39C-Core → 39C-Frontier)

1. **Cholesky Torture & AD Exactness Gate:** 10,000 random & adversarial near-duplicate point sets ($\|x_i - x_j\| = 10^{-12}$, $N=256, D=10$) → **0 NaN/Inf**, **0 negative variances**, **0 aborts**, $\|LL^\top - (K + \lambda I)\|_\infty / \|K\|_\infty < 10^{-10}$, analytic MLL / `chol_vjp` / `Dual64` / `ExprGraph` gradients match central FD to `< 1e-6` relative error (`@verify::shadow`).
2. **Beat-the-Dumb-Baseline Gate:** Across 5 real Gfork tuning targets (`egraph::CostModel`, `brotli`/`zstd`, `GforkSearch` RaBitQ/IVF, `io_ring`/Fourneau, plus noisy Hartmann-6D/Branin-2D) × 20 seeds: GP/`TuRBO`/`MORBO` MUST beat **Sobol QMC + ASHA** by **≥10% hypervolume/regret** at equal wall-clock budget (including optimizer overhead) — else keep only Sobol+ASHA+CMA-ES for that regime.
3. **Lying-Proxy Circuit-Breaker Gate:** Synthetic anti-correlated ($f_{\text{lo}} = -f_{\text{hi}}$) and low-correlation ($\rho = 0.2$) benchmarks → Spearman gate detects and disables bad LF within **$\le 10$ paired samples**, wasting **$<15\%$** budget vs. single-fidelity.
4. **Noisy Oscillation & Rollback Gate (`@spec` + `goose sim` VOPR):** 10,000 VOPR seeds with 20% heavy-tailed Cauchy latency spikes + step workload drift + sudden thermal throttle → **0 uncontrolled SLA breaches** (rollback within 1 dwell window via `AtomicSnap`), bounded knob-flip rate, **100% `@spec` safety pass**, **`SAVI` continuous-peeking false-alarm rate $\le \alpha$**, and **`DtACI`/`Conformal PID` long-run empirical coverage within $\pm 3\%$** of nominal $(1-\alpha)$.
5. **Sub-Millisecond Latency & Footprint Gate (vs. Python BoTorch / Ax / Optuna):**
   - Single-obj `qLogEI` ($N=100, D=8$): **< 0.5 ms** CPU (**> 100×** faster than BoTorch CPU);
   - Multi-obj `qLogNEHVI` ($N=200, D=10, M=3$): **< 5 ms** CPU / **< 2 ms** hybrid GPU;
   - Rank-1 Schur `tell()` ($N=256$): **< 50 µs**;
   - Static binary / `libgfork_opt.a` footprint: **< 500 KiB** (0 Python/PyTorch/CUDA SDK).
6. **Zero-Bloat Hygiene Gate:** **0 C++ compiler LOC**, **0 new reserved keywords**, **0 lines added to `docs/agents.md`** (stays ≤ 95/110), **0 engine files in `stdlib/`** (100% isolated in `packages/gfork_opt/`).

---

## 6. Explicitly Pruned Traps (Do NOT Re-Introduce)

- **❌ C++ Compiler Source-to-Source Reverse-Mode AD or Full Expression-AST Reflection in `src/comptime.h`** → Costs 2,500–5,000+ C++ LOC, breaks `BoundStacks()`/upstream merges/TinyCC JIT, blows `docs/agents.md` 110-line cap, and is 20–40× slower than analytic GP MLL + 15-line `chol_vjp` + sentinel-guarded `Dual64`/`Dual4` + comptime `ExprGraph` AD.
- **❌ GPU FP64 GP / Cholesky / Transcendental Extensions in `src/gpu_emit.h`** → `PtxEmitter`/`GlslEmitter` are `f32`-only (`sqrt`/`mul_add`), consumer GPUs have 1:32 FP64, and small-$N$ Cholesky is PCIe/latency-bound; keep `f64` Cholesky on AVX2 CPU and limit GPU strictly to `f32` Matheron/QMC sweeps & `gpu_vopr` falsification.
- **❌ Claiming Z3 "Formally Verifies" GP / SafeOpt RKHS Confidence Bounds** → `src/z3prove.h:17` models floats as unconstrained unknowns and physical systems cannot be Z3-proved to obey RKHS priors; keep Z3 strictly on Layer-1 hard symbolic envelopes (`sealed invariant`, `linear` caps, `@spec` dwell/rollback) and label GP/Conformal `LOCBO`/`CVaR` honestly as statistical bounds.
- **❌ General-Purpose BLAS/LAPACK/PyTorch/BoTorch Clone or Exact `qNEHVI` ($M > 4$) in `stdlib/`** → Violates Governing Principles #2 & #3 (`stdlib/` already has 83 files); cap exact local GP at $N_{\text{local}} \le 512$ (`TuRBO`/`MORBO`), auto-switch to `qLogNParEGO` for $M \ge 5$, and export Parquet/Arrow to BoTorch/Ax when heavy ML is needed.
- **❌ Unguarded Online Production Autotuning Without Dwell Hysteresis, Significance Gating & `<1 µs` Rollback** → Heavy-tailed OS jitter & lying proxies cause production oscillation worse than static defaults.
