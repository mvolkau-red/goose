# Frontier Research: Looped Transformers, TRM-Class Recursive Models, SmolLM2 Upcycling & Formally Verified Consumer-Laptop ML

> [!NOTE]
> **Implementation Feedback (`HEAD d5ec7774`, 2026-12-20)**: All Phase 40.5 empirical pilots completed (`85cb3d1e`): **PASSED**: `P1` (`SmolLM2-360M` `65%->75%` + CRC safe; note `135M` FAILED CRC at `0.3333` risk), `P2` Mode A (`gamma_eff=0.8647` + pure-Goose `Iv` IBP), `B1` (`144 B` `.rodata` — note calibrated 5%-FPR threshold is `1.815`, not `0.0`), `B2b` `EggMind` (`21.5 KiB`, `67.2%` cost cut), `LoRA-GSPO` + `<800 B` `CVT-MAP-Elites` skill archive, & `P3` Wall-Ads (`3.59 ms` 720p AVX2). **KILLED empirically**: `B2a` SetFit, `B3`, `P4+` `ESSA` (measured `svd_ms = 928.33 ms` [46× slower than `<20 ms` est.] & `candidate_apply_ms = 1.63 ms`, `beats_sobol: false`), `P5` `UpLoop`, `P2` Goose autograd, & `P3` UHD 630 tiny-ROI offload.

> **Date**: 2026-12-17  
> **Triggering Question**: *"Look at looped transformers and SmolLM2 models: what is the research and experiments, how close/usable are those models to training on a consumer laptop, can we use our ML stack to train better/faster and also verify model inputs, latent loops, and outputs? Do bold frontier research and challenge the status quo."*  
> **Hardware Ground Truth**: Intel Core i9-8950HK (6C/12T AVX2), 31.7 GB RAM, NVIDIA GTX 1050 Ti Max-Q (`sm_61` Pascal, **4 GB VRAM**, ~1.8–2.1 TFLOPS FP32, **0 Tensor Cores**, FP16 at 1/64 speed ≈ 28 GFLOPS, INT8 DP4A supported, no FlashAttention-2/3).  
> **Guardrails**: **0 C++ compiler bloat** · **Pristine `stdlib/`** · **Honest separation of symbolic guarantees vs. statistical/conformal bounds** · **Falsifiable kill criteria before any production investment**.  
> **Companion Blueprints**: [Outer-Loop ML, Probabilistic & RLVR Research](research_frontier_ml_probabilistic_rlvr_and_llm_outer_loop.md) · [Hermetic `#synth`, Verifier-Amplified SLMs & Non-Transformer Paradigms](research_hermetic_synth_slms_non_llm_and_eshkol_synergies.md) · [Phases 37–40+ Future Roadmap](future_plan_phases37_plus.md)

---

## 1. Executive Thesis: Challenging the Status Quo

The prevailing ML dogma is: *"Rent H100s, pretrain giant dense Transformers with PyTorch/AdamW, spend test-time compute horizontally by generating thousands of verbose chain-of-thought tokens, and bolt soft guardrails on top."*

For **verified systems engineering** and **consumer-laptop hardware**, every pillar of that dogma is inverted in 2025–2026:

1. **Vertical Depth Beats Parameter Bloat**: Weight-tied **Looped Transformers** (and **TRM-class 2M–15M recursive models**) trade physical VRAM for iterative latent depth—turning a 4 GB laptop GPU (or 6-core AVX2 CPU) into a real training rig for deep algorithmic reasoning.
2. **Don't Pretrain World Knowledge—Upcycle or Specialize**: Pretraining a SmolLM2-tier language model from scratch on a 1050 Ti is delusional (11T tokens). **Upcycling** SmolLM2-135M into a gated looped model (`UpLoop` / `LoopUS` + **Muon**), or training **5M–7M TRM solvers from scratch** on closed structured domains, is practical *today* in minutes to hours.
3. **Gfork's Unfair Training Advantage Is the Outer Loop, Not Cloning cuDNN**: On small models, RLVR / self-play training is bottlenecked by **environment/verifier latency**, not matmuls. Gfork compiles + Z3-proves + VOPR-simulates in **`<10–15 ms`** (and `gpu_vopr` hits `39.5M seeds/s`) with anti-spec-hacking (`--spec-lock`), while `GforkOpt` (`MF-MOBO` + anytime-valid `SAVI` e-values) kills bad training runs early with mathematical Type-I bounds.
4. **The Real Verification Breakthrough — Contractive Looped Transformers Collapse Formal Verification from $O(L)$ Exponential Blowup to $O(1)$**: Standard 32-layer dense Transformer verification ($\alpha,\beta$-CROWN / IBP) explodes as $\prod_{l=1}^{32} L_l$. A **weight-tied contractive looped block** ($\text{Lip}_z(f_\theta) \le \gamma < 1$) requires certifying **one 2-layer block once**—giving a Banach fixed-point perturbation bound and guaranteed halting across **all $R \to \infty$ reasoning loops**.

---

## 2. The 2025–2026 Research Landscape

### 2.1 Looped Transformers (Vertical Latent Test-Time Compute)

Rather than spending test-time compute *horizontally* (bloating context with verbose text CoT), looped / recurrent-depth architectures spend compute *vertically* by iterating a compact shared core (`prelude → core^R → coda`) in continuous latent space:

| Paper / Model (2025–2026) | Core Mechanism & Breakthrough | Key Empirical / Theoretical Result |
| :--- | :--- | :--- |
| **Saunshi et al. (ICLR 2025)** — *Reasoning with Latent Thoughts* | Theoretical analysis of weight-tied depth recurrence | Shallow looped blocks simulate deep logical circuits far beyond fixed-depth Transformers of equal parameter count. |
| **Huginn-3.5B (Geiping et al., 2025)** | Public recurrent-depth `prelude → core → coda` LLM | Popularized variable test-time loop counts without retraining; global workspace / Jacobian-lens interpretability shows iterative algorithmic stepping and self-correction. |
| **Ouro-1.4B / 2.6B (ByteDance, 2026)** | Deeply supervised pre-trained LoopLMs | Compact physical weights match traditional dense models up to **~12B parameters** while slashing inference memory-bandwidth pressure. |
| **TRM — Tiny Recursive Model (Jolicoeur-Martineau, Oct 2025)** | Single **2-layer** network (**5M–7M params**) recursively refining latent scratchpad $z$ and answer $y$ with deep supervision & `no_grad` outer cycles | **87.4% Sudoku-Extreme** (5M MLP), **85.3% Maze-Hard** (7M Att), **~45% ARC-AGI-1 / ~8% ARC-AGI-2** trained on ~1,000 examples—beating frontier LLMs at <0.01% of the parameters. |
| **Mixture-of-Recursions (MoR) & LoopFormer (ICLR 2026)** | Token-level adaptive recursion routers + shortcut modulation + time-step encodings | Hard tokens loop deeply while easy tokens exit early; eliminates representation drift across elastic test-time budgets. |
| **Upcycling (`UpLoop`, `LoopUS`, `LoopRes`, 2025–2026)** | Convert pretrained dense SLMs into looped models via hidden-wise residual gates, selective input gates, or depth-attention residual keys | Inherits 11T tokens of syntax/world facts while unlocking $R=2\text{--}4+$ test-time depth without pretraining from scratch. |
| **Muon Optimizer + Weight Tying (2025–2026)** | Newton–Schulz matrix orthogonalization ($UV^T$) on 2D hidden/core weights + AdamW on embeddings/norms/heads | Reaches target loss in **~48–52% of AdamW FLOPs** and uniquely stabilizes **gradient pooling** in weight-tied recurrent loops. |

### 2.2 SmolLM2 & SmolLM3 (Massively Overtrained Dense SLMs)

| Model | Architecture | Training Scale | Consumer-Laptop Reality |
| :--- | :--- | :--- | :--- |
| **SmolLM2 (135M / 360M / 1.7B)** | Dense Llama-style decoder, GQA, tied embeddings | Up to **11 trillion tokens** (FineWeb-Edu, math, code, synthetic mixtures) on enterprise H100 clusters | Inference: `<1–1.5 GB` RAM/VRAM (or Q4/Q8 GGUF on CPU/edge). Fine-tuning: 135M/360M LoRA/QLoRA runs smoothly in `1.5–2.5 GB` VRAM. |
| **SmolLM3 (3B)** | GQA (4 groups), hybrid **NoPE** (RoPE dropped every 4th layer), 128k context, dual thinking/direct mode | **11.2 trillion tokens** + reasoning post-training (`nanotron`) | Inference: `2–4 GB` VRAM quantized; too tight for full training on 4 GB GTX 1050 Ti, usable for inference or QLoRA with tight context. |

**Key Structural Takeaway**: Dense SLMs like SmolLM2 solve *broad linguistic fluency and factual recall*; looped/recursive architectures solve *deep iterative computation per byte of VRAM*. Upcycling SmolLM2-135M (`Encoder → Gated Looped Core → Decoder`) bridges both worlds on consumer hardware.

---

## 3. Deep Dive: What Is a TRM-Class Looped Recursive Model (2M–15M)?

Introduced in *"Less is More: Recursive Reasoning with Tiny Networks"* (Jolicoeur-Martineau, Samsung SAIL Montréal, Oct 2025), **TRM** stripped away the biological dual-network complexity of its 27M-param predecessor (HRM) down to a **single 2-layer network** that edits a complete candidate answer $y$ in place using a latent scratchpad $z$.

### 3.1 The Core Algorithm (~15 Lines)

```python
def latent_recursion(x, y, z, n=6):
    # Inner loop: update latent reasoning scratchpad z using (problem x, draft y, scratchpad z)
    for _ in range(n):
        z = f_theta(x + y + z)
    # Answer update: refine entire candidate answer y from (y, z)
    y = f_theta(y + z)
    return y, z

def deep_recursion(x, y, z, n=6, T=3):
    # Run T - 1 full reasoning cycles WITHOUT storing activations (O(1) VRAM in T!)
    with no_grad():
        for _ in range(T - 1):
            y, z = latent_recursion(x, y, z, n)
    # Backprop ONLY through the final cycle
    y, z = latent_recursion(x, y, z, n)
    return detach(y), detach(z), output_head(y), halt_head(y)
```

- **Deep Supervision ($N_{\text{sup}} \le 16$)**: Each problem runs up to 16 sequential `deep_recursion` steps, taking a supervised loss + optimizer step on `output_head(y)` and a binary ACT `halt_head(y)` after every refinement (detaching $y, z$ between steps), stabilized with EMA weights.
- **Physical vs. Effective Depth**: Only **2 layers** (~5M–7M params = **20–28 MB FP32**), yet $T(n+1)\times 2 = 42$ effective layers per supervision step and up to **672 effective layers** across 16 steps—with **constant activation memory**.
- **Two Variants**:
  - **`TRM-MLP` (~5M params)**: MLP-Mixer-style token mixing; shines on fixed-size grids (**87.4% Sudoku-Extreme** from 1,000 puzzles where frontier LLMs score ~0%).
  - **`TRM-Att` (~7M params)**: 2-layer self-attention; shines on larger/variable structures (**85.3% Maze-Hard** 30×30, **~45% ARC-AGI-1**, **~8% ARC-AGI-2**).

### 3.2 Why Smaller Beat Bigger — And the Honest Catch

On small, logic-heavy datasets (~1,000 examples), 27M–7B networks memorize and overfit. Constraining the model to 2 weight-tied layers repeated dozens of times acts as a **strong algorithmic inductive bias**: the only way to reduce loss is to discover an iterative solver.

**Honest limitations (do not overhype)**:
- **Not a general chatbot**: 7M parameters cannot store world facts, prose fluency, or general multi-language coding knowledge.
- **Bounded structured I/O**: Designed for compact structured states (grids, graphs, IR/e-graph vectors, AST node sequences of ~50–1,024 tokens), not 32k-token essays.
- **Requires task data or a fast simulator/verifier**: Excels when paired with data augmentation or an ultra-fast ground-truth reward oracle.

---

## 4. Brutal Consumer-Laptop Feasibility Matrix

Grounded in **Intel i9-8950HK (6C/12T AVX2) + 31.7 GB RAM + GTX 1050 Ti Max-Q (4 GB VRAM, `sm_61` Pascal, ~1.8–2.1 TFLOPS FP32, 0 Tensor Cores)**:

| Workload | Verdict on This Laptop | Memory & Compute Ground Truth |
| :--- | :---: | :--- |
| Pretrain **SmolLM2-135M / 1.7B** from scratch | ❌ **Delusional** | 11T tokens at ~2 TFLOPS FP32 takes centuries; even Chinchilla-optimal 3B tokens for 135M takes weeks–months. |
| Full unrolled BPTT on **SmolLM2-1.7B** | ❌ **OOM** | Weights + optimizer states exceed 20 GB (>5× VRAM). |
| **LoRA / QLoRA SFT** on **SmolLM2-135M / 360M** | ✅ **Usable (Minutes–Hours)** | 135M FP32 is `540 MB`; 360M LoRA/QLoRA with grad checkpointing fits comfortably in `1.5–2.5 GB` VRAM. |
| **Upcycling SmolLM2-135M → Gated Looped Core (`UpLoop` / `LoopUS` + Muon)** | ✅ **Usable (2–6 Hours)** | Freeze embeddings/prelude/coda; train only looped middle core + zero-initialized residual gates with truncated/1-step recurrence (~`1.8–3.0 GB` VRAM). |
| **Train TRM-Class Looped Model (2M–15M) from scratch** | ✅ **Sweet Spot (Minutes–Hours)** | 7M FP32 weights = **28 MB** (<1% of VRAM!). `no_grad` outer cycles keep activations tiny (`<1 GB` VRAM)—and even trains cleanly on 6C AVX2 CPU with 31.7 GB RAM and zero VRAM cap. |

---

## 5. Four Bold Frontier Shifts Using Gfork's Stack

### Shift 1: Attack the *Outer Loop* Where Python Loses by 50–300× (Don't Clone PyTorch)

Trying to beat cuDNN on 70B dense matmuls in Goose is a waste of time. On small looped models and RLVR (Reinforcement Learning with Verifiable Rewards), **training speed is dominated by three bottlenecks PyTorch ignores**:

1. **Sub-15 ms Verifiable Reward Loops (50–300× faster than Rust/Lean/Python)**: Gfork compiles + Z3-proves + runs `@spec` / VOPR in `<10–15 ms` (and `gpu_vopr` runs `39.5M seeds/s`), while Stage 38A `--spec-lock` + anti-vacuity mutation auditing stops RLVR **reward hacking** (models deleting assertions or weakening contracts).
2. **Sample-Efficient Training Control via `GforkOpt` (`MF-MOBO` + `SAVI`)**: On a slow 4 GB laptop GPU, wasted runs are fatal. Gfork's Stage 39C `packages/gfork_opt/` (`qLogNEHVI`, multi-fidelity AR(1) with Spearman proxy gating $\hat{\rho} \ge 0.6$, and anytime-valid `SAVI` e-values) automatically tunes loop count $R$, Muon LR, gate temperature, and curriculum—killing dominated runs early with formal Type-I error bounds.
3. **Pascal-Native `O(1)`-Memory Micro-Trainers**: PyTorch treats Pascal `sm_61` as legacy (no FlashAttention-2/3, 2 GB Python overhead). A 2-layer TRM (`d = 256..512`) trained with **Muon** (5 Newton–Schulz iterations per step on small square matrices) + `no_grad` outer cycles fits in `<1,000` lines of pure Goose over AVX2 / Vulkan / CUDA (`vk_rt` / `cuda_rt`) with zero Python runtime tax.

### Shift 2 (The Theoretical Moat): Contractive Looped Transformers Collapse Formal Verification from $O(L)$ to $O(1)$

- **Why standard Transformer verification fails**: $\alpha,\beta$-CROWN / interval bound propagation (IBP) through 32 distinct layers multiplies layer-wise Lipschitz constants ($\prod_{l=1}^{32} L_l$), producing vacuous bounds.
- **The Contractive Looped Inversion**: A Looped Transformer iterates **one shared operator** $\mathbf{z}_{k+1} = f_\theta(\mathbf{z}_k, \mathbf{x})$. If $f_\theta$ is trained with **spectral / monotone contraction constraints** ($\text{Lip}_z(f_\theta) \le \gamma < 1$, pairing naturally with Muon's spectral control and damped residual gates):
  1. **Provable Halting**: By the Banach Fixed-Point Theorem (or Krasnosel'skiĭ–Mann iteration for averaged monotone operators), the reasoning loop is guaranteed to converge to a unique fixed point $\mathbf{z}^\star(\mathbf{x})$—eliminating representation drift and infinite loops.
  2. **Single-Block Certification for Arbitrary Depth $R \to \infty$**: Certifying **one 2-layer block** once (using outward-rounded interval arithmetic—already planned via `ADR-0058` in [research_hermetic_synth_slms_non_llm_and_eshkol_synergies.md](research_hermetic_synth_slms_non_llm_and_eshkol_synergies.md#L118)) yields an input-to-equilibrium perturbation bound independent of loop count:
     $$\|\mathbf{z}^\star(\mathbf{x}') - \mathbf{z}^\star(\mathbf{x})\| \le \frac{L_x}{1 - \gamma}\,\|\mathbf{x}' - \mathbf{x}\|$$
  3. **Zero-Trust Runtime Halting**: Inference checks $\|\mathbf{z}_{k+1} - \mathbf{z}_k\| \le \varepsilon$ directly, turning adaptive test-time compute into a verifiable numerical contract.

### Shift 3: The 3-Layer End-to-End Verification Sandwich (Never Conflate Weights with Systems)

Even for general non-contractive SLMs (like SmolLM2-135M/360M), inputs, latent loops, and outputs can be verified end-to-end by assigning each layer the *right* mathematical guarantee:

```mermaid
flowchart LR
    In["Untrusted Input"] --> L1["Layer 1: Hard Symbolic Input Guard (<1 ms)\nsealed types, Z3 requires, #secret/#pii holds_note, SafeExternalUrl"]
    L1 --> L2["Layer 2: Latent Loop & Uncertainty Guard\nContraction ||z_{k+1}-z_k|| <= eps + Conformal CRC/DtACI halting (err <= alpha)"]
    L2 --> L3["Layer 3: Hard Symbolic Output Guard (<15 ms)\nConstrained Decoding + Z3 ensures + @verify::shadow + --spec-lock + linear caps"]
    L3 -- "Fail + 60-tok goose explain" --> L2
    L3 -- "Pass" --> Out["Verified Action / Artifact"]
```

1. **Layer 1 — Hard Input Verification (`<1 ms`, 100% Symbolic)**: Gfork `sealed` types, Z3 `requires` invariants, compile-time `#secret`/`#pii` taint (`holds_note`), and `SafeExternalUrl`/schema guards block prompt-injection and Lethal-Trifecta data exfiltration *before* tokens enter the model (already demonstrated in [test/auth/agent_plan_sandbox.goose](../../test/auth/agent_plan_sandbox.goose)).
2. **Layer 2 — Latent-Loop & Halting Verification (Dynamical + Distribution-Free Statistical)**: Residual contraction checks + **Conformal Risk Control (`CRC` / `DtACI`)** on the loop-halting / confidence head guarantee in finite samples that early exits or non-escalated answers have error rate $\le \alpha$, even under covariate drift (honestly labeled *statistical*, never SMT-proved).
3. **Layer 3 — Hard Output Verification (`<15 ms`, Symbolic + Constrained Decoding)**: Grammar/DFA-constrained decoding eliminates syntax errors; post-generation outputs remain *"guilty until proven safe"* and must pass Gfork compilation, Z3 `ensures`, `@verify::shadow`, `--spec-lock`, and `linear` one-shot action tokens—feeding 60-token `goose explain` + `goose query` blame chains back into the loop on failure.

### Shift 4: Break the "Text-In, Text-Out" Dogma for Local Specialists

Forcing a 135M language model to generate English prose just to steer a compiler or scheduler wastes 99% of its capacity on syntax. A **5M–15M TRM-class specialist** with a **closed structured output space** has **0% syntax hallucination**, trains in under an hour on a GTX 1050 Ti against Gfork's `<10 ms` reward oracle, and is small enough for genuine fixed-point / interval certification:

- **`egraph` rewrite-schedule & compiler pass ordering** (input: compact e-graph summary; output: rewrite rule sequence; verifier: `egraph` + hardware PMU).
- **Adversarial VOPR / `gpu_vopr` fault-schedule synthesis** (input: protocol state summary; output: fault-injection schedule; verifier: TLA+ / linearizability oracle).
- **Z3 tactic / contract repair action selection** (closed action vocabulary over AST/query plan edits).

---

## 6. Concrete 3-Experiment Laptop Roadmap (With Falsifiable Kill Criteria)

| Experiment | Model & Hardware Budget | Hypothesis Tested | Falsifiable Kill Criterion |
| :--- | :--- | :--- | :--- |
| **Exp A: Contractive TRM-7M + Muon** | 2-layer looped model (5M–7M params), `<1 GB` VRAM, **30–90 min** on GTX 1050 Ti (or AVX2 CPU) | (1) Muon reaches target accuracy in ~50% fewer steps than AdamW on weight-tied loops; (2) adding spectral contraction ($\gamma < 0.95$) preserves test-time loop extrapolation ($R=4 \to 16$) while yielding non-vacuous single-block Banach IBP bounds on Sudoku / `egraph` scheduling. | **Kill contraction penalty** if $\gamma < 0.95$ drops accuracy by $>10\%$ vs. unconstrained TRM; **kill custom trainer** if PyTorch/CPU beats Goose prototype by $>2\times$ at equal batch size. |
| **Exp B: Upcycling SmolLM2-135M (`UpLoop` + Muon)** | Slice SmolLM2-135M (30 layers) into `0..5` prelude, `6..23` gated looped core ($R \in \{1,2,3\}$, zero-init residual gates), `24..29` coda; **~2.5 GB VRAM, 2–6 hrs** | Gated looping + Gfork `<10 ms` verifier rejection-sampling / RLVR + `CRC` halting head beats base SmolLM2-135M (and rivals 360M) on structured repair/reasoning without representation drift. | **Kill upcycling** if $R=2,3$ fails to beat $R=1$ by $\ge 3\%$ accuracy or if `CRC`-calibrated early exit cannot save $\ge 30\%$ FLOPs at $\alpha = 0.05$. |
| **Exp C: 3-Layer Verified Loop (Zero Training)** | SmolLM2-360M (or Exp B checkpoint) + live Gfork `goose fix` + `goose explain` + Z3/`linear` sandbox + `CRC` gate; **runs today (`<15 ms`/step)** | Verifier-amplified loop (`pass@1 → pass@4`) + `CRC` escalation matches a 10× larger unverified model on closed Gfork repair/policy tasks with **0** Lethal-Trifecta escapes. | **Kill local proposer** on open Goose syntax if base `pass@1 < 5%` ($p \approx 0$ collapses $1-(1-p)^N$); restrict local models strictly to closed-output System-1 / repair tasks and route open synthesis to frontier models (`Minions` pattern). |

---

## 7. Architectural Guardrails (What Stays Out of Gfork Core)

- **Zero C++ Compiler/Runtime Changes**: Every experiment above lives strictly in external Python/PyTorch baselines or opt-in user-space Goose packages (`packages/gfork_opt/` Stage 39C, `packages/gfork_evolve/` Stage 40B, or a future demand-gated `packages/gfork_trm/`).
- **Zero Honest-Label Drift**: Symbolic guarantees (Layer 1 & Layer 3 Z3/`linear`/`--spec-lock`), numerical fixed-point guarantees (Layer 2 outward-rounded contraction bounds), and distribution-free statistical guarantees (Layer 2 `CRC`/`DtACI`/`SAVI`) must **always** remain explicitly separated in types, docs, and verdicts.

---

## 8. Widened Research Pass (3-Agent Trio): LoRA/SVF, Evolution Strategies, Serving > Model Wins, In-House Gfork Dogfooding, Futamura Comptime & Potato-Hardware 3D-Ad Demonstrator

> **Triggering Extension**: Widened via a 3-agent trio (*Frontier ML/Serving Explorer*, *Pragmatic Gfork Codebase/Comptime/Bug Auditor*, *Ruthless Scrutinizer & Challenger*) to evaluate: (1) LoRA/LoRA-XS/**Transformer² (SVF)** + **Evolution Strategies / EGGROLL / MeZO / Sakana Merging**, (2) **serving/runtime > model** levers & memory shrinking, (3) **in-house pure-Goose ML dogfooding** (zero Python/PyTorch) with **bonus-even-if-main-objective-fails** core synergies, (4) **Futamura comptime specialization** vs. automatic compiler lifting/inline asm, and (5) a concrete multi-ML potato-hardware demonstrator (**In-Game 3D Streamer Wall/Banner Ad Insertion**).
> **Hardware Ground Truth (Full Laptop Inventory)**:
> - **CPU**: Intel Core i9-8950HK (6C/12T, ~3.4–3.6 GHz sustained, AVX2+FMA3, no AVX-512/VNNI, 31.7 GB DDR4-2666 @ ~34–38 GB/s, ~250–380 GFLOPS FP32).
> - **dGPU**: NVIDIA GTX 1050 Ti Max-Q (`sm_61`, **4 GB GDDR5 @ 112 GB/s**, ~1.8–2.0 TFLOPS FP32, 0 Tensor Cores, FP16 1/64 ≈ 28 GFLOPS, **INT8 `dp4a` ~7–8 TOPS**, pinned PCIe ~10 GB/s).
> - **Hidden Asset — Idle iGPU**: Live `vulkaninfo` ([research_gpu_portability_hybrid_and_scale.md §1.2](research_gpu_portability_hybrid_and_scale.md)) confirms **Intel UHD Graphics 630** with **`0x000f` `UnifiedCoherent` UMA** (`0 µs` PCIe copy, ~400 GFLOPS FP32) sitting **100% idle** while a live 3D game saturates the GTX 1050 Ti!

---

## 9. Parameter-Efficient Adaptation (`LoRA`, `LoRA-XS`, `Transformer²` SVF) & Evolution Strategies (`ES`, `EGGROLL`, `Sep-CMA-ES`, `MeZO`, `Sakana Merging`)

### 9.1 PEFT & Transformer² SVF (`arXiv:2501.06252`, ICLR 2025)

| Method & Citation | Trainable Params / Matrix | 2-Layer TRM-7M ($d=512$, 12 mats) | SmolLM2-135M ($d=576$, ~180 mats) | Zero-Overhead Fold? | Laptop / Gfork Verdict |
| :--- | :--- | :--- | :--- | :---: | :--- |
| **LoRA / PiSSA** (ICLR '22 / NeurIPS '24) | $r(m+n)$ | $r=8$: 98K (393 KiB) | $r=8$: ~1.8M (~7.2 MB) | ✅ $W + BA$ | Best baseline when backprop fits in VRAM. |
| **DoRA / VeRA** (ICML '24 / ICLR '24) | $r(m+n)+m$ / $m+r$ | 104K / 6.2K | 1.9M / 105K | ✅ | Good; VeRA still scales with width $m$. |
| **LoRA-XS** (`arXiv:2405.17604`) | **$r^2$** (width-independent!) | $r=8$: **768 (3 KiB!)** | $r=8$: **11.5K (46 KiB!)** | ✅ $W + U_r \Sigma_r R V_r^T$ | Allows cross-singular mixing in KiB; prime ES target. |
| **SVF — Transformer²** (`arXiv:2501.06252`, ICLR '25) | $\min(m,n)$ (or top-$k$) | Full: **6.1K (24 KiB)** · Top-64: **768 (3 KiB!)** | Full: **~98K (~392 KiB)** · Top-64 on $W_{\text{down}},W_O$: **1.5K–7.7K** | ✅ $U \operatorname{diag}(\sigma \odot z) V^T$ | **Unique Contractive Synergy**: $\|W'\|_2 = \max_i(\sigma_i |z_i|)$ → clamping $z_i \in [0, z_{\max}]$ preserves Banach fixed-point contraction ($\text{Lip}_z \le \gamma < 1$) by construction! |

- **CRITICAL SVF Runtime Trap (Scrutinizer Math)**:
  - Offline CPU `f64` SVD of SmolLM2-135M takes only **2–5 seconds once**.
  - However, evaluating **full-rank** $y = U(\operatorname{diag}(\sigma\odot z)(V^T x))$ unfolded at runtime doubles weight bandwidth (halving batch-1 tok/s on 112 GB/s GDDR5), and dynamically refolding 30 layers costs ~120 GFLOPs $\approx$ **65 ms on GTX 1050 Ti** (**4× an entire 60 FPS frame budget!**).
  - **Rule**: Use SVF ONLY via **(a) static per-game / per-scene folding** (fold once on scene switch → 1 normal matmul at runtime, 0% tax) OR **(b) low-rank delta SVF** $W' = W_0 + U_k \operatorname{diag}(\sigma_k \odot \Delta z_k) V_k^T$ ($k \in \{16, 32, 64\}$, 5–10% extra FLOPs). On TRM-7M (12 matrices), folding takes **`<0.5 ms`** and adapts all $R$ loops simultaneously.

### 9.2 Evolution Strategies, Genetic Algorithms & Zeroth-Order Optimization — Exact Dimension & Sample-Budget Math

Forward-only methods (**OpenAI ES** `arXiv:1703.03864`, **CMA-ES / Sep-CMA-ES**, **MeZO** `arXiv:2305.17333`, **EGGROLL** `arXiv:2511.16652` low-rank $A B^T$ batched ES at ~91% pure-inference throughput, and **Sakana Evolutionary Model Merging** *Nature MI* Jan 2025 `arXiv:2403.13187` evolving `TIES`/`DARE`/`SLERP` + dataflow routing) eliminate **100% of backward activations and AdamW states** (cutting 4 GB VRAM OOM cliffs down to ~75–150 MB INT8/Q4 inference footprints!) AND optimize **non-differentiable black-box rewards** (Gfork Z3/VOPR verdicts, pure-integer networks without STE hacks, RANSAC+shader+matting IoU, PMU latency).

**Honest Scaling Boundary on GTX 1050 Ti + i9-8950HK**:

| Parameter Regime | Dimension $D$ | Winning Method | Eval Budget & Wall-Clock | Verdict |
| :--- | :--- | :--- | :--- | :---: |
| **CV/tracker/blender/schedule knobs, merge weights, halting gates** | $D \in [10, 500]$ | `GforkOpt` `MF-MOBO` ($D \le 30$) → **CMA-ES / Sep-CMA-ES** | 1.2k–6k evals → **5–60 sec** (2–10 ms/eval) | ✅ **GENUINE WIN** |
| **Pruned SVF $z$-vectors (top-$k=64$), LoRA-XS cores, tiny TRM control heads** | $D \in [500, 8{,}000]$ | **Antithetic OpenAI ES / Sep-CMA-ES / EGGROLL** w/ **CRN + centered rank shaping** | ~9.6k evals (64/gen × 150 gens) → **2.4–10 min** | ✅ **GENUINE WIN** |
| **Memory-starved pretrained SLM SFT** | $D \sim 10^8$, low $r_{\text{eff}}$ | **MeZO** (~600 MB VRAM, 2 fwd/step) | 10k–50k steps → **8–25 min** | ⚠️ **NICHE** *(loses to LoRA when LoRA fits)* |
| **Full dense weight FT / from-scratch training** | $D > 10^6$, full-rank | ES / GA | $10^7\text{--}10^9$ evals → **weeks–years** *(vs 30–90 min Muon backprop; also higher catastrophic forgetting `arXiv:2604.01499`)* | ❌ **HARD FAIL** |

- **Optimal Laptop Recipe**: Train/upcycle the compact core with **Backprop + Muon**; adapt, merge (`TIES`/`DARE`/dataflow), and co-tune non-differentiable hybrid pipelines with **SVF / LoRA-XS + Sep-CMA-ES / EGGROLL / Gfork `MF-MOBO`** (always using **Common Random Numbers `CRN` + antithetic pairs + centered rank shaping**; crossover is only valid in a fixed SVD basis like SVF, never raw permuted neurons!).

---

## 10. Memory Shrinking & Serving/Runtime > Model Wins (2024–2026 + Live Gfork Audit)

Optimizing runtime & serving delivers **2–10× speedups with 0% accuracy loss** — and directly exposes 3 concrete Gfork core wins audited in live source:

1. **CRITICAL LIVE FINDING — Global `fp contract(off)` Halves AVX2 GEMM Throughput (`src/runtime/runtime.h:97-103`)**:
   - `runtime.h:97-103` disables FP contraction globally, so `a * b + c` on `vsimd::f32x8` / `f64x4` emits separate `vmulps` + `vaddps` instead of FMA — even though `GS_SIMD_TARGET1` already enables `"avx2,fma"` (`runtime.h:445`)!
   - **Win (~25 C + ~10 Goose LOC)**: Exposing `vsimd::fma_f32x8` & `vsimd::fma_f64x4` (`_mm256_fmadd_ps/pd`) immediately **doubles** FP32/FP64 GEMM/GEMV and Stage 39C Cholesky throughput.
2. **CONVERGENCE BREAKTHROUGH — `T-MAC` (EuroSys 2025, `arXiv:2407.00088`) `vpshufb` LUT GEMV == Stage 39A `GforkSearch` 4-Bit RaBitQ FastScan**:
   - `stdlib/vsimd.goose` **already ships** `pshufb_u8x32` (`:212`), `shr4_u8x32` (`:219`), `broadcast16_u8x32` (`:220`), and `u8x32` add/and (with SW + AVX2 + WASM `v128` parity).
   - Adding just **5 missing widening/dot intrinsics** (~45–70 C + ~35 Goose LOC: `u16x16`/`i16x16`, `maddubs_u8_i8`, `madd_i16`, `cvtepi8_i16x16`, `sign_i8x32` for 1.58-bit **BitNet** `arXiv:2504.12285`) lets **ONE verified pure-Goose kernel (~180–240 LOC)** power BOTH **Stage 39A 4-bit RaBitQ vector search** AND **4-bit/2-bit/1.58-bit `T-MAC` CPU/WASM neural inference** (up to 4× faster than dequant+FMA!).
3. **Pascal `sm_61` INT8 `dp4a` (~7–8 TOPS vs 2 TFLOPS FP32 & 28 GFLOPS FP16)**:
   - `src/gpu_emit.h` currently has 0 `dp4a` support; `GlslEmitter` restricts SSBOs to 32-bit `u32`/`i32`/`f32`. Packing 4×`i8` (or 8×4-bit nibbles) into `const u32[:]` already works on **both** CUDA and Vulkan with 0 C++ changes, and an optional trigger-gated `gpu::dp4a_s32` (~25–35 C++ LOC in `gpu_emit.h` + `@verify::shadow`) unlocks 4× Pascal throughput when INT8 GPU kernels are triggered.
4. **Static 0-Malloc Memory Planning + Zero-Copy `mmap`/`SharedPage` + Cross-Loop KV Sharing + GPU Pass Replay**:
   - **ExecuTorch / TVM / IREE static arena planning**: Interval-graph color activation lifetimes at `#run` time into 1 static buffer (`30–60%` less peak RAM/VRAM, 0 `malloc` jitter).
   - **Cross-Loop KV Sharing (`CLA` `arXiv:2405.12981` / `YOCO` / `MLA` + `KIVI` 2-bit KV + `QuaRot`/`SpinQuant` W4A4KV4)**: Keeps Looped Transformer KV cache **$O(1)$ in loop depth $R$** instead of $R\times$, paired with **LayerSkip** self-speculative early-exit ($R_{\text{draft}}=1\text{--}2 \to$ batched $R_{\text{full}}$ verify).
   - **Small-Model Launch Bottleneck**: On tiny models (TRM-7M / ROI seg nets), 150–300 launches take `1.5–3 ms` host overhead! `packages/vk_rt/src/vk_rt.c:573-635` **already ships** an 8-slot reusable `VkPassSlot[8]` (`<2 µs`/pass) + automatic RAW/WAW/WAR barriers; trigger-gated `cuGraph*` in `packages/cuda_rt/src/cuda_rt.c` (~90 C LOC) or persistent `VkCommandBuffer` replay (~60 C LOC) collapses multi-kernel pipelines to `~5–15 µs` with 0 C++ compiler LOC.

---

## 11. Futamura Comptime Specialization vs. Automatic Lifting & Inline Assembly (Reality Check)

### 11.1 Hard Technical Ceilings Audited in Live `src/comptime.h` & `src/codegen_values.h`
1. **The `BlobRaw` Weight-Baking Cliff (`src/codegen_values.h:1784-1805`, `bench/comptime_bake.md:16-28`)**: `B_CT_BAKE` emits ASCII decimal C byte arrays (`~3.6×` source inflation: 4 MB → 14.5 MB C, `1.6 s` gcc; 28 MB TRM → ~100 MB C; 540 MB SmolLM2 → ~1.9 GB C OOM!). **Hard rule**: Bake **only `<256 KiB–4 MiB`** artifacts into `.rodata` (static arena offset tables, LUTs, SVF $z$-vectors `<32 KiB`, tiny `<256 KiB` micro-nets, pseudo-3D room scenes); load larger weights via `mmap` / `DirectIoRing` / `SharedPage`.
2. **TinyCC `#run` Sandbox (`src/comptime.h:975-1000`)**: `#run` and `#insert #run` execute under unoptimized TinyCC (`GS_SIMD=0`, no native C packages like `cuda_rt`/`vk_rt`); only `#check #run` supports `#comptime(native)` (`:3024-3185`). Heavy `MF-MOBO`/ES/GPU schedule search must therefore run as an offline compiled Goose build step writing a tiny hermetic schedule file consumed by `#insert #run`.
3. **Why Automatic C++ BTA / Loop-Lifting Supercompilation Is REJECTED**: Adding general Binding-Time Analysis + automatic loop lifting into `src/comptime.h` (already 3,588 LOC) would cost **3,000–8,000 C++ LOC**, break upstream `aardappel/goose` merges, risk non-termination and Stage 36A BLAKE3 CAS thrashing, and run lifted loops 10–30× slower under TinyCC!
4. **Why User-Inserted Raw Inline Assembly (`#asm`) Is PERMANENTLY REJECTED**: Breaks `--audit-policy`, Axiom A3 `effects<F>()`, Z3 contracts, `VerifyGpuAbortFree`, WASM `GS_GROW_CHECK`, TinyCC JIT, and `goose asm --ct=strict`.

### 11.2 The Winning 0-C++-LOC Pattern (90%+ of the Power, 100% Verified)
- **User-Space Futamura 1st/2nd-Projection `#insert #run` Generators**: Emit shape-specialized, statically unrolled pure-Goose CPU (`const for`, `vsimd`, multi-accumulator interleaving) or `#gpu::kernel` code + **static arena byte-offset plans** (`arena_base + CONST_OFF` → 0 `malloc`, 100% Z3 `checkfree`!).
- **Offline `GforkOpt` (`MF-MOBO`/Sep-CMA-ES) + `egraph` CSE Schedule Baking**: Search tile sizes, unroll/interleave widths, bank-padding (`[32][33]`), and static `vk_rt`/`cuda_rt` pass boundaries offline against `goose asm --mca --opt-remarks` (LF) → `goose bench --pmu --gpu` (HF), verify equivalence via **`@verify::shadow("pure_ref")`**, and bake the tiny `<64 KiB` schedule into `.rodata` (100% BLAKE3 CAS hermetic!).

---

## 12. Flagship Potato-Hardware Dogfood Demonstrator: In-Game 3D Streamer Wall/Banner Ad Insertion

### 12.1 Why This Demonstrator Is an Ideal Gfork Stress-Test (Even If 1080p60 SLO Misses!)
1. **Zero 3D Engine Needed — Futamura-Compiled Pseudo-3D Game Oracle (~300–400 LOC pure Goose)**: Built purely on existing `stdlib/{vec,mat,quat,os}.goose` (all verified algebraically clean!). Renders a deterministic 3D room/corridor with moving camera, textured walls, foreground occluders (weapon bob, avatars, pillars, HUD, smoke, lighting flicker, H.264/motion-blur noise) headless into `PageBuf<u8>`/`SharedPage<u8>` at **1,000–5,000 FPS** while emitting **exact mathematical ground truth every frame**: exact 4-corner homography $H^*$, exact Z-buffer occlusion mask $M^*$, and analytical lighting $L^*$ — letting `GforkOpt`/CMA-ES evaluate 1,000 CRN frames in **<1–2 seconds** with zero manual labeling! *(Always cross-check final quality on 20–30 real gameplay keyframes to catch sim-to-real gaps.)*
2. **Tiered Classical+Neural Pipeline + Hidden Idle Intel UHD 630 Asset**:
   - Never copy full 1080p RGBA over PCIe or drop a 1 GB model onto a game-saturated 4 GB GTX 1050 Ti!
   - Run **pyramid downsample + 64-pt 3-lvl Lucas-Kanade optical flow + RANSAC homography + One-Euro filter + quad-bbox warp/photometric blend** on **2–4 AVX2 CPU cores (`<32 MB` RAM, `0 MB` dGPU VRAM)**.
   - Offload the **`128×96` ROI-cropped** tiny occlusion segmentation net to either 4C AVX2 or the laptop's **100%-idle Intel UHD 630 iGPU (`UnifiedCoherent` UMA via Stage 36C `vk_rt`, `0 µs` PCIe, `0 MB` dGPU VRAM!)**, fused with the **LK homography-residual motion mask** ($\|\mathbf{p}_t - H_t \mathbf{p}_{t-1}\| > \tau$) + **Layer-1 Hard HUD Mask** + **Conformal Risk Control (`CRC`/`DtACI`) abstention gate** (fading opacity to `0.0` before ever painting over a crosshair/face/HUD!).
   - Adapt per game genre (dark FPS vs. bright arena vs. racing) offline via **pruned SVF $z$-vectors / LoRA-XS + ~15 CV knobs** jointly tuned by **`GforkOpt` (`MF-MOBO` + Sep-CMA-ES)** and statically folded per scene (`0%` runtime overhead).

### 12.2 Honest Millisecond Budget (i9-8950HK AVX2 + Idle UHD 630 UMA / GTX 1050 Ti)

| Pipeline Stage | Compute & Bandwidth Physics | 720p (`1280×720`) | 1080p (`1920×1080`) |
| :--- | :--- | ---: | ---: |
| **1. Downsample + 3-lvl Gray Pyramid** | 1 streaming AVX2 pass @ ~30 GB/s | `0.35–0.60 ms` | `0.80–1.30 ms` |
| **2. Per-Frame Planar Tracker** (64–96 pts LK + RANSAC $H_t$ + One-Euro) | ~0.85 MFLOPs on pyramid (resolution-independent) | `0.60–1.30 ms` | `0.60–1.30 ms` |
| **3. Async Keyframe Wall Detector** (`320×180`, 2–4 Hz) | `3–8 ms` CPU / `0.8–1.5 ms` GPU ÷ 20 frames (off critical path) | `0.15–0.45 ms` | `0.15–0.45 ms` |
| **4. ROI `128×96` Occlusion Net + Guided Upsample + `CRC` Gate** | ~0.05 GFLOPs: `0.8–1.8 ms` 4C AVX2 or `0.5–1.2 ms` idle UHD 630 UMA + bbox upsample + `CRC` (`<0.05 ms`) | `1.15–2.65 ms` | `1.40–3.20 ms` |
| **5. Quad-BBox Perspective Warp + Border-Ring Reinhard Blend** | Touches only 10–20% of pixels in AVX2 `f32x8`/`u8x32` | `0.25–0.65 ms` | `0.50–1.25 ms` |
| **TOTAL (ROI + AVX2 / Idle UHD 630 UMA)** | **`0 MB` dGPU VRAM contention** | **`2.5–5.6 ms`** *(720p60 ✅)* | **`3.5–7.5 ms`** *(1080p30 ✅ / 60 ⚠️)* |
| *Naive Full-Frame 1080p PCIe + Heavy Uncropped Seg* | *Full-frame DMA + 10–40 GFLOPs/frame* | *`25–80+ ms` ❌* | *`35–110+ ms` ❌* |

---

## 13. Bonus-Even-On-Failure Synergy Matrix & Fastest-Signal Experiment Roadmap

Every piece built in-house for these experiments directly strengthens Gfork core — **so Gfork wins even if a specific ML hypothesis fails its kill criterion**:

| # | Experiment / Deliverable | Verdict | Time-to-Signal | Permanent Gfork Core Bonus Even If ML Fails | Falsifiable Kill Criterion |
| :---: | :--- | :---: | :---: | :--- | :--- |
| **P1** | **Exp C: 3-Layer Verified Loop (Zero Training)** — SmolLM2-135M/360M + live `<15 ms` Gfork verifier + `goose explain` + `CRC` | **GO (Hours 1–2)** | 1–2 hrs | Stress-tests `goose explain`/`fix`, `--spec-lock`, `linear` sandbox, & `CRC` abstention at 0 training cost | Kill open-syntax local SLM if base `pass@1 < 5%`; restrict to closed-output repair/policy |
| **P2** | **Exp A: Contractive TRM-7M + Muon** *(150-LOC PyTorch baseline FIRST; port frozen inference + IBP to Goose ONLY if math passes)* | **REFRAME → GO (Hours 2–6)** | 2–4 hrs | Outward-rounded IBP (`ADR-0058`) + `egraph` pass-ordering dataset/verifier stay useful permanently | Kill contraction penalty if $\gamma < 0.95$ drops accuracy $>10\%$; don't write Goose autograd trainer unless Muon beats AdamW $\ge 1.5\times$ |
| **P3** | **Pilot #1: Pure-Goose Pseudo-3D Game Oracle + `<5 ms` AVX2 Wall-Ad Tracker/Blender + `CRC` Gate + `CMA-ES`/`GforkOpt` + Idle UHD 630 `vk_rt` Stretch** | **GO (Hours 6–14)** | 4–8 hrs | Delivers `fma_f32x8`/`fma_f64x4` (2× Cholesky/GEMM), `T-MAC` `vpshufb` LUT GEMV (shared 1:1 with Stage 39A RaBitQ!), `SharedPage`/`GpuSharedRo` video pipeline, `vk_rt` UMA validation, `CMA-ES`/`Sep-CMA-ES` (`GforkOpt` 39C), `CRC` (`cascade.goose` 40A), & killer visual demo | Kill 720p60 claim if track+ROI-mask+warp `>10 ms`; kill neural occlusion net if bleed reduction `<50%` vs temporal-residual baseline at `<3 ms`; kill UHD 630 offload if Vulkan dispatch+sync `>3 ms` |
| **P4** | **Pruned SVF-ES / LoRA-XS ($D \le 8{,}000$, static per-scene fold or $k \le 64$ delta) & Sakana Evolutionary Merge** | **GO (Scoped)** | 3–6 hrs | Directly powers Stage 39C `GforkOpt` (`CMA-ES`+`SAVI`+CRN) & Stage 40B `gfork_evolve` | Kill SVF-ES if it fails to beat LoRA/Sobol at equal laptop wall-clock minutes or adds $>1.35\times$ runtime latency |
| **P5** | **Exp B: Upcycling SmolLM2-135M (`UpLoop` + Muon)** | **DEFER (Gate on P1 & P2)** | 4–8 hrs | Gated-loop & `CRC` early-exit eval harness | Run only after P1+P2 pass; kill if $R=2,3$ gains `<3%` over $R=1$ or `CRC` saves `<30%` FLOPs |
| **P6** | **Trigger-Gated `cuGraph*` (~90 C) / Persistent `VkCommandBuffer` (~60 C) / Pascal `dp4a_s32` (~30 C++)** | **DEFER (Trigger-Gated)** | 2–4 hrs | Speeds up every multi-kernel `GforkColumns`/`GforkSearch`/ML pipeline (0 compiler bloat) | Trigger only when launch overhead exceeds `>5%` wall time (`vk_rt` already `<2 µs`/pass) or INT8 GPU GEMM is needed |
| **—** | **Automatic C++ BTA/Loop-Lifting Supercompiler, User `#asm`, Full-Dense ES ($D > 10^6$), & Per-Frame Full-Rank SVF Refold** | **REJECT (Permanent)** | — | Protects 0-C++-bloat, upstream merges, Z3/WASM/CT soundness, & laptop compute budget | Permanent architectural rejection |

---

## 14. Verified Live Compiler Soundness Bugs Found During Audit (Queued for Stage 38A Only)

Auditing `src/comptime.h`, `src/gpu_emit.h`, `stdlib/{vsimd,mat,math,os}.goose`, and `src/runtime/runtime_ext.h` verified all stdlib math/SIMD/matrix primitives clean and caught **2 genuine live C++ soundness bugs** (~24 LOC total, scheduled solely into Stage 38A — no features added to the roadmap without approval):

1. **`src/comptime.h:1958` (Stage-0 C++ Note Evaluator Truncated `%` Bug)**: `EvaluateComptimeNotes` computes `r = lv.ival % rv.ival;` (C++ truncated remainder) instead of Goose Euclidean modulo (`gs_mod_i64`, `src/runtime/runtime.h:692-698`), causing negative-dividend `@note(...)` `%` expressions to silently disagree with runtime and TinyCC JIT (~4 LOC fix).
2. **`src/gpu_emit.h:46-56, 92-97, 605-609, 2214-2216` (Signed `INT_MIN / -1` Abort-Free Gap + GLSL `%` Expression Triplication)**: (a) `VerifyGpuAbortFree` checks only `divisor != 0`, certifying signed `INT_MIN / -1` and `INT_MIN % -1` as `abortfree` even though CPU traps (`runtime.h:688, 705`) and PTX/GLSL diverges/UB; (b) `GlslEmitter::Expr` (`:2214-2216`) lowers signed `ls % rs` inline evaluating both `ls` and `rs` **3 times** instead of binding temps like `T_MODEQ` (`:2447-2451`) (~20 LOC fix).



---

## 15. Re-Alignment & Deep Technical Extraction: 4 *Желтый AI (T-Bank)* Talks & 2025–2026 Frontier Papers (3-Agent Trio Judge Synthesis)

> **Preservation & Approval Contract**: **100%** of §§1–14 (Shifts 1–4, 3-Layer Verification Sandwich, Exp A/B/C, Pilots P1–P6, SVF/LoRA-XS/ES/Sakana, `fma_f32x8`/`T-MAC`-RaBitQ, Futamura ceilings, Pseudo-3D Game Oracle, and the 2 Stage 38A soundness bugs) are **preserved intact**. Sections 15–19 stack and fuse 4 new *Желтый AI (T-Bank AI Research)* talks + Non-Hallucinating System 1+ research directly onto **Track B** and **Track C** to form **Fused Track B+** and **Fused Track C+** for review — **no unapproved ML features have been added to `future_plan_phases37_plus.md`**.

### 15.1 Video 1 (`DlTToJCRTtM`) — Convergence & Optimization in Looped Transformers
- **Speaker & Lineage**: Глеб Герасимов (*Gleb Gerasimov*, T-Tech / T-Bank AI Research — also first author of **LIMe**, `arXiv:2502.09245`, Layer-Integrated Memory reusing cross-layer KV buffers to prevent representation collapse).
- **Verified Paper Stack**:
  - *Iterative Optimization / Mesa-Optimization*: Yang et al. (`arXiv:2311.12424`, `<10%` params on ICL); Gatmiry et al. (`arXiv:2410.08292`, looped transformers implement multi-step preconditioned GD); Fan et al. (`arXiv:2409.15647`, adaptive loop length generalization); Saunshi et al. (`arXiv:2502.17416`, ICLR 2025, reasoning-vs-memorization dichotomy); Huginn-3.5B (`arXiv:2502.05171`); Ouro (`arXiv:2510.25741`, 1.4B/2.6B matching 12B dense); **OperLoop** (Huang et al., `arXiv:2609.37379`, Sep 2026 — models recurrent hidden state as "fast weights", fixing read/write input-map transposition mismatches + explicit weight decay + adaptive step sizes).
  - *Convergence Conditions (What HELPS vs. What HURTS)*:
    - **Helps**: Contractive fixed points $\rho(J) < 1$ via input recall + outer norm (`arXiv:2604.15259`); pre-norm + residual scaling + Krasnosel'skiĭ–Mann (KM) update damping $\mathbf{z}_{k+1} = (1-\alpha_k)\mathbf{z}_k + \alpha_k T_\theta(\mathbf{z}_k, \mathbf{x})$ (**FPRM**, Movahedi et al., `arXiv:2606.18206`); **Attractor Models** (`arXiv:2605.12466` — equilibrium internalization with $O(1)$ implicit-diff training memory; 770M beats 1.3B dense and often bypasses solver at inference); **2-loop full-BPTT scaling sweet spot** (`arXiv:2610.26030`, −27% non-embedding params vs compute-optimal non-looped); **Jacobian-Free Backprop (`JFB`)** (Fung et al., `arXiv:2103.12803`, proving TRM's `no_grad` outer-loop + 1-step final backprop is a guaranteed descent direction whenever $\operatorname{sym}(I - J_f) \succ 0$, scaling training depth $T = 6\text{--}16+$ at `<512 MB` activation VRAM!).
    - **Hurts**: Expansive Jacobians $\rho(J) > 1$ (`arXiv:2604.15259`); cross-loop workspace cancellation (`arXiv:2609.01924`, *Jacobian Lens* — fix via content-gated residuals/decay); naive over-truncated TBPTT without contractive implicit diff (`arXiv:2610.26030`); SGD's rigid training-contract **"Budget Law"** $v \sim n_{\text{train}}/T_{\text{train}}$ (`arXiv:2607.20594`, requiring principled adaptive halting $\tau(n,i)$).
- **Judge Mathematical Bright Line (CRITICAL — Split Into Two Honest Modes!)**:
  - Relaxing strict contraction ($\gamma < 1$) to plain non-expansiveness ($\gamma = 1$, KM averaged) or heuristic JFB **DESTROYS the formal $O(1)$ Banach IBP bound** ($\frac{1}{1-\gamma} \to \infty$; IBP degrades from $O(1)$ to $O(R)$, and $G = I$ has non-unique fixed points!).
  - **Mode A — Formally Certified TRM (Exp A `O(1)` Banach IBP)**: **HOLD THE LINE.** Keep strict global OR box-certified local contraction $\gamma_{\text{loc}} < 1$ (`ADR-0058` outward-rounded IBP, giving $\gamma_{\text{eff}} = (1-\alpha) + \alpha\gamma_{\text{loc}} < 1$) or strongly monotone MonDEQ ($m > 0$) clamped via SVF $\|W\|_2 \le c$.
  - **Mode B — Empirical Depth-Extrapolation LoopLM (Exp B `UpLoop` / `FPRM` / `Attractor` / 2-loop BPTT)**: **BE BOLDER!** Use KM damping + residual scaling + JFB ($O(1)$ VRAM) + mesa-opt warm-start + `LIMe` KV reuse, verified honestly via **Layer-2 runtime residual halt ($\|\Delta z_k\| \le \varepsilon$) + `CRC`/`DtACI` + Layer-3 symbolic Z3/VOPR** (zero Banach $O(1)$ IBP claims).

### 15.2 Video 2 (`jf4Y55cZFHs`) — `ESSA`: Gradient-Free Post-Training of LLMs (`arXiv:2507.04453`)
- **Paper**: *ESSA: Evolutionary Strategies for Scalable Alignment* (Korotyshova, Shaposhnikov, Malakhov et al., T-Tech / T-Bank, EMNLP, `arXiv:2507.04453`).
- **Mechanism**: Run a brief **SFT LoRA warm-start** ($\Delta W_{\text{SFT}} = BA$, rank $r \ll \min(m, n)$), compute one-time thin SVD of the rank-$r$ LoRA matrices ($O(r^2(m+n))$, `<20 ms` CPU once!), **freeze all SFT-aligned singular vectors $(U_r, V_r)$**, and run **inference-only CMA-ES** strictly over the top diagonal singular values $\Sigma$!
- **Why It Completely Lifts Full-Rank SVF's `65 ms` Refolding Wall & Online-RL VRAM OOM**:

| Dimension / Metric | `Transformer²` SVF (`arXiv:2501.06252`) | `LoRA-XS` (`arXiv:2405.17604`) | **`ESSA` (`arXiv:2507.04453`, T-Tech)** |
| :--- | :--- | :--- | :--- |
| **SVD Basis Source** | Pretrained base $W_0$ *(generic)* | Pretrained base $W_0$ top-$r$ | **SFT LoRA $\Delta W_{\text{SFT}} = BA$** *(task-aligned!)* |
| **Search Dim $D$ / Matrix** | $\min(m, n)$ (or manual top-$k$) | $r^2$ *(quadratic; allows rotation)* | **$r$ (fused) / $2r$ (split)** *(linear in $r$!)* |
| **TRM-7M (12 mats, $r=8$)** | Full `6.1K` · Top-64 `768` | `768` (`3 KiB`) | **`96`–`192` (`384–768 B`!)** |
| **SmolLM2-135M (~180 mats, $r=8$)** | Full `~98K` *(CMA-ES intractable)* | `11.5K` (`46 KiB`) | **`720`–`1,440` (`2.8–5.6 KiB` — fits `.rodata`!)** |
| **Dynamic Candidate Apply (135M)** | **`~65 ms` ❌** *(4× 60 FPS frame!)* | `~1–2 ms` | **`<0.5 µs` GPU / `<0.1 ms` CPU (`>650×` faster!), `<2.8%` extra FLOPs!** |
| **Frozen Quantized Base (Q4/INT8/`T-MAC`)?** | ❌ Full-rank fold forces FP dequant | ✅ Yes | **✅ Yes (100% frozen Q4/INT8 + batched $W_0 X$ across population!)** |
| **Contraction Bound ($\text{Lip}_z \le \gamma$)** | Exact: $\|W'\|_2 = \max_i(\sigma_i |z_i|)$ | Weyl: $\|W_0\|_2 + \|\Sigma_r R\|_2$ | **Closed-form Weyl**: $\|W'\|_2 \le \|W_0\|_2 + \|\Sigma_r\|_\infty$ |

- **Empirical Paper Numbers & Laptop Calibration**:
  - Matches or beats LoRA-GRPO / Online DPO / PPO on GSM8K (+12.6% over GRPO on Qwen2.5-Math-7B), MATH500, IFEval, HelpSteer2; **2× faster on 16 GPUs** and **6–7.8× faster on 128 GPUs** (Qwen2.5-32B); scales to 72B under INT4/INT8!
  - **Scrutinizer Laptop Reality Check (2 Hard Limits UNCHANGED!)**:
    1. **Fixed Subspace Span Wall**: Freezing $(U_r, V_r)$ restricts search to $\operatorname{span}\{u_i v_i^T\}_{i=1}^r$ — ESSA **cannot** create missing capabilities or rotate across singular vectors. It is strictly a **post-SFT alignment / RL-replacement** stage (never replaces backprop+Muon SFT; fall back to `LoRA-XS` $r\times r$ mixing when subspace rotation is required!).
    2. **Strip the 128-GPU AllReduce Headline on 1× GTX 1050 Ti (4 GB VRAM)**: On a single GPU, 128-token free-form CoT rollouts ($\lambda=32 \times 16$ prompts $= 65.5\text{K}$ tok/gen) still take `65–130 s/gen` (`1.8–3.6h` for 100 gens). **Gfork's 4 GB Sweet Spot**: short/closed rollouts (prefill-only System 1, 1–16 token System 1+ actions, TRM-7M control heads, `<10 ms` Gfork verifiers) run **100 gens in `5–15 min`**! Always switch from full CMA-ES ($O(D^3)$) to **`Sep-CMA-ES` / `LM-CMA-ES`** above $D \approx 1{,}000$, and stack **CRN + antithetic pairs + centered rank shaping + `MF-MOBO`/`SAVI` early-kill**!

### 15.3 Video 3 (`XHoGUCVBBXU`) — `T-Search` (`arXiv:2610.06782`), `GSPO` (`arXiv:2507.18071`) & `TRuST`
- **Speaker & Weights**: Анатолий Потапов (*Anatoly Potapov*, T-Bank / T-Tech); HF `t-tech/T-Search`; base model **`Qwen3.6-35B-A3B`** (35B total / 3B active MoE).
- **4 Core Mechanisms**:
  1. **Retriever-Only Decoupling (`Retriever ≠ Generator`)**: Never generates unconstrained end-user prose! Inside a bounded harness ($r \in \{1, 3, 5\}$ rounds), executes iterative search and outputs **strictly ranked evidence chunk IDs (`chunk_id`) + short justifications**.
  2. **Adversarially Filtered Corpus-Native Synthetic Task Factory**: Generates hard compositional multi-hop retrieval tasks directly from the corpus and **drops every task solvable by 1-shot dense/BM25 retrieval** (exact verifiable gold `chunk_id`s, zero human labeling!).
  3. **Round-Sliced SFT → Pure Recall-Reward RL via `GSPO` (`arXiv:2507.18071`, Qwen Team)**: Optimizes verifiable **`Recall@k`** directly (zero LLM-judge hacking!). Replaces GRPO's volatile per-token importance ratios with **length-normalized sequence-level importance ratios** and tight sequence clipping ($\epsilon \approx 3\text{--}4 \times 10^{-4}$):
     $$s_i(\theta) = \left(\frac{\pi_\theta(y_i \mid x)}{\pi_{\theta_{\text{old}}}(y_i \mid x)}\right)^{\frac{1}{|y_i|}}$$
     Eliminating long-rollout variance collapse and MoE Routing Replay (~15 LOC!).
  4. **Parallel Rollout Fusion & `TRuST` Benchmark**: Across 7 hard-search suites including **`TRuST`** (324 native Russian multi-step questions), base Qwen3.6-35B-A3B scores **41.5%** Recall@10 → `T-Search` ($N=1$) hits **56.0%** (+14.5 pts) → **$N=3$ parallel rollouts fused via RRF hits 61.3%** (+19.8 pts!).
- **4 GB Potato-Hardware Transfer Split**:
  - **HARD REJECT Locally**: `Qwen3.6-35B-A3B` Q4_K_M is `~21–22 GB` (`5.5×` over 4 GB VRAM; ~6–12 tok/s CPU DDR4 offload; local RL impossible). Never chase 35B MoE or open-world trivia inside a 135M model!
  - **ADOPT / BE BOLDER Locally**: (1) Decoupled pointer-only retriever over `<1–3 ms`/round **Stage 39A `GforkSearch`** (SPFresh + 4-bit RaBitQ + `u16` BMW/BMP), (2) **~15-LOC `GSPO`** replacing GRPO for dense 135M–360M / TRM-7M multi-turn search/compiler-repair RL, (3) **deterministic Goose AST/call-graph + Z3 + VOPR synthetic multi-hop task factory** (filtering out 1-shot solves), and (4) **distilled 135M–360M retriever + `ESSA` (laptop) / `GSPO` (cluster) + 3-rollout RRF fusion**!

### 15.4 Video 4 (`zdhhi-KzO6s`) — Real-Time LLM-Based TTS Production Serving
- **Speaker & Frontier Stack**: Никита Панков (*Nikita Pankov*, T-Bank VoiceKit); anchored by **`VoxServe`** (`arXiv:2602.00269`, 3 asynchronous GPU lanes: LM / Background Codec / Urgent First-Chunk → 10–20× throughput, 1.5× request rate at `<200 ms` TTFA), **`VoXtream 1→2→3`** (`arXiv:2509.15969` → `2603.13518` → Dec 2026: `102 → 74 → 20 ms` TTFA on 1 consumer GPU @ >10× real-time), **`FlashTTS`** (`arXiv:2606.09141`, 2-NFE Mean Flow + MTP), and **`CosyVoice 2`** (`arXiv:2412.10117`).
- **Strip H100-Only Tricks** (FP8 Tensor Cores, NVLink TP, 132-SM MIG, multi-GB Python/TensorRT-LLM stacks) **→ Keep the 6 Universal Serving Physics Levers Mapped 1:1 to Gfork**:
  1. **First-Chunk Streaming Overlap & Headerless Raw Streaming**: `stdlib/io_ring.goose` + `linear PageBuf<T>`/`SharedPage<T>` (`~5 ns` 16 B move via `qput`/`qget`, 0 `memcpy`) + `sse::SharedStream`/`ws.goose` + Stage 37A-3b `Backpressure`/`LoadShedder` (eliminates 50–200 ms container/buffering stalls).
  2. **Urgent-Control vs. Heavy-Render Heterogeneous Lanes (`VoxServe` Principle)**: Mapped 1:1 via live **Stage 36C `stdlib/gpu_hybrid.goose`** across **3 disjoint engines**: **i9-8950HK AVX2** (Urgent Lane: `<2.5 ms` 3D-Ad LK+RANSAC+warp, `io_ring`, `GforkKV`, symbolic guards, `T-MAC`) + **Idle Intel UHD 630 `UnifiedCoherent` UMA (`vk_rt`, `0 µs` PCIe, DDR4-budgeted)** (Background Lane: `128×96` ROI occlusion net / chunked vocoder / cold `GforkSearch` scan) + **GTX 1050 Ti (`cuda_rt`/`vk_rt`, `dp4a`)** (batched LLM/TRM/ESSA rollouts OR 100% free for the live 3D game!).
  3. **Launch-Overhead Collapse**: Live **`VkPassSlot[8]` (`<2 µs`/pass)** + trigger-gated **Persistent `VkCommandBuffer` (~60 C)** & **`cuGraph*` (~90 C)** collapse 150–300 eager launches (`1.5–5 ms`) to `~5–15 µs`.
  4. **Static Zero-Malloc Arenas**: `#run` interval-graph offset planning (`arena_base + CONST_OFF`, 0 `malloc`, Z3 `checkfree`) + `VkPipelineCache` warmup kills p99.9 jitter.
  5. **Prefix / Reference KV Caching + $O(1)$ Cross-Loop KV**: Live **`GforkKV` (`~35–150 ns` AVX2-BLAKE3) + `SingleFlight`** keyed by `BLAKE3(SCHEMA_PREFIX || voice_id || prompt_prefix)` (`85–90%+` KV reuse!) + `LIMe`/`CLA`/`YOCO` cross-loop KV sharing.
  6. **Bucketed Static Micro-Batching (CRITICAL TRAP GUARD)**: Dynamic loop depth $R$ or variable early-exit breaks CUDA Graph / `VkCommandBuffer` replay — **NEVER re-capture on the hot path**; enforce fixed shape buckets ($B \in \{1, 4, 16\}$, $L \in \{16, 64, 256, 1024\}$) or masked fixed-stride loops!

---

## 16. Non-Hallucinating System 1+ Architecture (Anti-Hype Ground Truth + Gfork Ladder)

### 16.1 Mathematical Impossibility & Anti-Hype Bright Line
- **Open-prose hallucination is mathematically inevitable**: *Hallucination is Inevitable* (Xu et al., `arXiv:2401.11817`), *On the Fundamental Impossibility of Hallucination Control* (Karpowicz, `arXiv:2506.08253`), and *Why Language Models Hallucinate* (Kalai et al., `arXiv:2509.04664` — pretraining IIV error floor + binary `+1/0` eval incentives mathematically force models to bluff!).
- **The System-2 Abstention Paradox (`AbstentionBench`, `arXiv:2506.09038`, 20 datasets / 35k queries)**: Scaling barely improves abstention, and **System-2 CoT RLVR degrades abstention by ~24%** because reasoning models force guesses on underspecified inputs!
- **Marketing Trap Exposed (`0% Fabrication ≠ 0% Error!`)**: *System 1 Agents* (`arXiv:2611.21053`) and *Narrow Decision Models* (`arXiv:2610.25553`) achieve **"0% invented content"** ONLY by banning free-form text and compiling schemas into closed multiple-choice heads (`noul`/`choice`/`score`) — they still incur **~3% wrong-choice error** (97% accuracy)!

### 16.2 The 4 Non-Negotiable Architectural Criteria for Genuine Non-Hallucinating System 1+
1. **Closed Output Space / Pointer-Only Evidence IDs (`0%` Fabrication by Construction)**: Ban free-form prose on the decision path; emit strictly typed enums (`Decision<T>`), bounded scores, or **corpus pointers `{ chunk_id: u64, byte_span: (u32, u32) }`** constrained by classification head or logit-masking DFA.
2. **Deterministic Layer-1 / Layer-3 Symbolic Verifier (`<0.1 ms`, 100% Formal)**: Every emitted pointer ID, byte span, tenant ACL, `#secret`/`#pii` guard (`holds_note`), `linear` capability, and Z3 `requires`/`ensures` / `--spec-lock` check executes deterministically outside the neural weights.
3. **Abstention-Aware RL (`TruthRL` / `Abstain-R1` via `GSPO` or `ESSA`) + Conformal Abstention (`CRC`/`DtACI`/`BB-CRC`)**: Replace binary `+1/0` rewards with ternary hallucination-penalizing rewards (`+1` correct, `0` abstain/clarify, `-penalty` wrong — *TruthRL* ICML '26, *Abstain-R1* ACL '26 where 3B matches DeepSeek-R1 on unanswerables, *Behaviorally Calibrated RL*) and gate inference via distribution-free **Conformal Abstention (`arXiv:2405.01563`) / `BB-CRC` (`arXiv:2509.23007`)** guaranteeing empirical risk $\le \alpha$, stress-tested under `+0.35` drift & label-flip attacks in `SimDecisionModel` VOPR.
4. **Strict 3-Tier Epistemic Labeling (NEVER Blurred)**: **(1) Symbolic** (`100%` formal: Z3, `linear`/`sealed`, `--spec-lock`, pointer/ACL existence) vs. **(2) Grounded-Extractive** (`0%` fabrication, non-zero selection/omission error: System 1+ pointers & `T-Search` chunk IDs) vs. **(3) Statistical** (calibrated risk $\le \alpha$: `CRC`/`DtACI`/`SAVI`/`gfork_prism` IMDPs). Grounded-Extractive and Statistical tiers **NEVER** bypass Symbolic `#policy`/auth/ledger gates!

### 16.3 The 3-Tier Non-Hallucinating System 1+ Ladder (Composing Stages 39A, 40A-2, 40B, 40C)

```mermaid
flowchart TD
    In["Untrusted Query / State"] --> L1["Layer 1: Hard Symbolic Guard (<1 ms)\nsealed types, #secret/#pii holds_note, SafeExternalUrl, EF_NET|EF_BLOCKING quarantine"]
    L1 --> S1["Tier 0 / System 1 (14 ns – 39 ms, 0 prose tokens)\n• 0a: Futamura .rodata classifier (14 ns, ~81.75% auto-resolved)\n• 0b: GforkKV AVX2-BLAKE3 cache + SingleFlight (~150 ns)\n• 1: Prefill-only Decision<T> (Clef/Jev noul/choice/score, .rodata SCHEMA_PREFIX <200 ns)"]
    S1 -- "CRC Pass (err <= alpha)" --> Out1["Typed Decision<T> (Statistical)"]
    S1 -- "CRC Abstain / Multi-Hop Needed" --> S1P["Tier 1+ / Non-Hallucinating System 1+ (5 – 40 ms, CLOSED-SET ONLY)\n• Path A (5–15 ms): Mode-A/B TRM-7M / UpLoop (1–4 latent loops) -> enum ActionId\n• Path B (10–40 ms): Distilled Tiny Agentic Retriever (135M–360M + ESSA/GSPO + 3-rollout RRF)\n  over Stage 39A GforkSearch (<1–3 ms/round, 2–4 rounds)\n  emitting STRICTLY { chunk_id: u64, byte_span: (u32, u32) } + closed action tokens"]
    S1P --> V3A["Layer 3a: Deterministic Grounding & ACL Check (<0.1 ms, 100% Symbolic)\nVerify BLAKE3 chunk_id exists, byte_span in bounds, !#secret, tenant ACL ok"]
    V3A --> CRC1P["Layer 2b: TRuST-Calibrated CRC / DtACI Sufficiency Gate (err <= alpha)\nFeeds empirical recall/confusion intervals into Stage 40C gfork_prism Conformal IMDPs!"]
    CRC1P -- "Pass" --> Out1P["VerifiedEvidence<K> / Typed ActionId (Grounded-Extractive + Statistical)"]
    CRC1P -- "CRC Abstain" --> S2["Tier 2 / System 2 (200 ms – 5 s, Escalation-Only)\nRemote T-Search-35B-A3B / Frontier LLM (Minions / offline synth)\nWrapped in Layer 1 + Layer 3 Z3 ensures + @verify::shadow + --spec-lock + linear caps"]
    S2 --> Out2["Symbolically Verified Artifact / Safe Fallback"]
```

---

## 17. Fused **Track B+** & **Track C+** Blueprint (100% Existing Details Preserved!)

### 17.1 **Fused Track B+**: Verified Looped ML + Production Serving + Potato-Hardware 3D-Ad Demonstrator
*(Preserves 100% of §§1–14: Shifts 1–4, 3-Layer Sandwich, Exp A/B/C, Pilots P1/P2/P3/P5/P6, `fma_f32x8`/`T-MAC`-RaBitQ [promoted in `Track 37C-Perf-3`], Pseudo-3D Game Oracle, Futamura ceilings, & Stage 38A soundness bug fixes!)*

| Pilot | Preserved Track B Scope (§13) | **New Fused Upgrade (Videos 1, 3, 4)** | Updated Falsifiable Kill Criterion |
| :---: | :--- | :--- | :--- |
| **P1 (Exp C+)** | 3-Layer Verified Loop (0 training): SmolLM2-135M/360M + `<15 ms` Gfork verifier + `goose explain` + `CRC` | Add `GforkKV` prefix cache + `.rodata` `SCHEMA_PREFIX` (`<200 ns`) + closed-set DFA output check | Kill open-syntax local SLM if base `pass@1 < 5%`; restrict to closed-output System 1/1+ repair & policy. |
| **P2 (Exp A+)** | 150-LOC PyTorch Contractive TRM-7M + Muon baseline FIRST; outward-rounded `ADR-0058` IBP; Sudoku / `egraph` / VOPR | **+ Video 1 (Honest 2-Mode Split)**: **Mode A** (Formal `O(1)` Banach IBP): keep strict global/box-local $\gamma_{\text{eff}} < 1$ + SVF clamp; **Mode B** (Empirical): add KM averaging + JFB ($T=6\text{--}16$, `<512 MB` VRAM) + mesa-opt warm-start + `OperLoop` decay | Mode A: kill contraction if local $\gamma_{\text{eff}} < 0.98$ drops accuracy `>10%`; Mode B: kill if depth extrapolation $R=4\to 16$ fails; don't write Goose autograd unless Muon beats AdamW `>=1.5×`. |
| **P3 (Pilot #1+)** | Pure-Goose Pseudo-3D Game Oracle (`1k–5k FPS`) + `<5 ms` AVX2 Wall-Ad Tracker/Blender + `CRC` + `CMA-ES`/`GforkOpt` + Idle UHD 630 `vk_rt` + `fma_f32x8`/`T-MAC` | **+ Video 4**: Formalize **`VoxServe`-style 2-Lane Urgent/Background scheduler** over `io_ring` + `SharedPage`/`GpuSharedRo` + `#run` static arena + `gpu_hybrid` DDR4 bandwidth guard (reusable for real-time chunked TTS/video serving!) | Kill 720p60 if Urgent+ROI+warp `>10 ms`; kill neural occlusion net if bleed reduction `<50%` vs temporal residual at `<3 ms`; kill UHD 630 offload if Vulkan sync `>3 ms` or DDR4 contention slows CPU tracker `>20%`. |
| **P5 (Exp B+)** | Upcycling SmolLM2-135M (`UpLoop` + Muon + `CRC` early exit + `CLA`/`YOCO`/`LayerSkip`), gated on P1+P2 | **+ Video 1 & 3**: Add **2-loop full-BPTT** / KM-damped residual gates + `LIMe` KV reuse + evaluate as System 1+ Path A/B backbone | Run only after P1+P2 pass; kill if $R=2,3$ gains `<3%` over $R=1$ or `CRC` saves `<30%` FLOPs. |
| **P6 (Trigger-Gated)** | `cuGraph*` (~90 C) / Persistent `VkCommandBuffer` (~60 C) / Pascal `dp4a_s32` (~30 C++) | **+ Video 4**: Enforce **static shape buckets** ($B\in\{1,4,16\}$, $L\in\{16,64,256,1024\}$) or fixed-stride masked loops so dynamic $R$ never triggers hot-path graph re-capture | Trigger only when host launch overhead `>5%` wall time (`vk_rt` already `<2 µs`/pass) or INT8 GPU GEMM is needed. |

### 17.2 **Fused Track C+**: `ESSA` Gradient-Free Alignment + `SVF`/`LoRA-XS`/Sakana + **Non-Hallucinating System 1+**
*(Preserves 100% of Track C: `Transformer²` SVF, `LoRA-XS`, `EGGROLL`/`Sep-CMA-ES`/`MeZO`/Sakana Merging, CRN+antithetic+rank-shaping, `GforkSearch` 39A, `GforkOpt` 39C, `gfork_decide` 40A-2 + 5 Safety Contracts, `gfork_evolve` 40B, `gfork_prism` 40C, & Permanent Kill List!)*

| Pilot / Stage | Preserved Track C Scope (§§9, 13) | **New Fused Upgrade (Videos 2 & 3)** | Updated Falsifiable Kill Criterion |
| :---: | :--- | :--- | :--- |
| **P4+ (`ESSA` + SVF/`LoRA-XS` + Sakana)** | Pruned SVF-ES / `LoRA-XS` ($D \le 8{,}000$), `EGGROLL`, `MeZO` (niche), Sakana `TIES`/`DARE`/`SLERP` merging via `GforkOpt` (39C) & `gfork_evolve` (40B) | **+ Video 2 (`ESSA`)**: Promote **SFT-LoRA SVD Singular-Value `Sep-CMA-ES`** ($D \in [96, 1{,}440]$, `<8 KiB`, `<0.1 ms` apply, frozen Q4/INT8 + batched $W_0 X$) to primary Track C+ post-SFT alignment engine for **short/closed rollouts** (`5–15 min` on 4 GB VRAM!), supercharged by **CRN + `MF-MOBO`/`SAVI` early-kill + MAP-Elites `.rodata` niche archive + permutation-free Sakana $\Sigma$-merging**! *(Keep `LoRA-XS` $r\times r$ when subspace rotation is needed; keep full-rank static SVF solely for 12-matrix TRM-7M IBP clamping.)* | Kill `ESSA` if it fails to match/beat LoRA-GSPO at equal laptop wall-clock minutes OR fails to beat Sobol by `>=5%` reward; never run `ESSA` without a `pass@1 >= 5%` SFT LoRA warm-start or on verbose CoT rollouts! |
| **39A + 40A-2+ (Non-Hallucinating System 1+)** | `GforkSearch` (39A) + `packages/gfork_decide/` (40A-2: Tier-0 `14 ns`, `150 ns` `GforkKV`, prefill `Decision<T>`, `CRC`/`BwK`, 5 Safety Contracts, `SimDecisionModel` VOPR) + `gfork_prism` (40C IMDPs) | **+ Video 3 (`T-Search` + `GSPO` + Synthetic Factory + `TRuST`)**: Insert **Tier 1+ (`5–40 ms`)** closed-set `TRM`/distilled tiny retriever over `<1–3 ms` `GforkSearch` (2–4 rounds, **3-rollout RRF fusion**), emitting strictly verified `(chunk_id, byte_span)` checked by **Layer 3a symbolic grounding/ACL (`0%` fabrication)**, trained via **Goose AST/Z3/VOPR synthetic multi-hop factory → round-sliced SFT → ternary `TruthRL`/`Abstain-R1` + `Recall@k` via `GSPO` (15 LOC) or `ESSA` (laptop)**, gated by **`TRuST`-calibrated `CRC`**, with recall/confusion intervals proved in **`gfork_prism` IMDPs**! | Kill local System 1+ retriever if 2–4 round `GforkSearch` loop exceeds `40 ms` p95 OR fails to beat 1-shot RaBitQ+BM25 by `>=15%` Recall@k on hard multi-hop repo split; escalate failed queries to System 2 via `CRC`. |

---

## 18. Master Boldness Calibration Table (What Limits Were Actually Lifted vs. Unchanged)

| Prior Track B / Track C Limit | Evidence From 4 Talks + System 1+ Literature | Verdict | Actionable Calibration |
| :--- | :--- | :---: | :--- |
| **1. Strict contraction ($\gamma < 1$) required for ALL Looped Transformers** | FPRM / Attractor / JFB achieve stable deep extrapolation without strict $\gamma < 1$, **but** relaxing $\gamma < 1$ destroys Banach $O(1)$ IBP ($\frac{1}{1-\gamma} \to \infty$). | **SPLIT: LIFTED (Empirical) / UNCHANGED (Formal IBP)** | **Be bolder** on Mode-B `UpLoop`/FPRM (KM damping + JFB + `CRC` halt); **hold strict $\gamma < 1$** whenever claiming Mode-A $O(1)$ Banach IBP! |
| **2. SVF-ES dim ceiling ($D \approx 98\text{K}$ on 135M) & `65 ms` full-matrix refold tax** | **`ESSA` (`arXiv:2507.04453`)** runs SVD on rank-$r$ SFT LoRA: $D$ collapses `98K → 720–1,440`, candidate apply drops `65 ms → <0.1 ms`, base $W_0$ stays frozen Q4/INT8! | **LIFTED (Be Bolder!)** | Upgrade P4 to **`ESSA` + `Sep-CMA-ES` + CRN + `SAVI`** as primary post-SFT alignment engine for short/closed rollouts on 4 GB VRAM. |
| **3. ES replacing SFT / fast on long CoT rollouts on 1× 1050 Ti** | `ESSA` freezes SFT $(U_r, V_r)$ (fixed subspace span!) and 7.8× speedup was at 128 GPUs; 128-tok CoT still takes `1.8–3.6h`/100 gens on 1× 1050 Ti. | **UNCHANGED + NEW TRAP** | **Hold the line**: Backprop+Muon/LoRA acquires skills; `ESSA` strictly aligns short/closed outputs (`5–15 min` on 4 GB) — use `LoRA-XS` if subspace rotation is needed! |
| **4. Multi-step tool/search RL unstable under GRPO** | **`GSPO` (`arXiv:2507.18071`)** length-normalized sequence ratios (~15 LOC) eliminate GRPO's token-ratio clipping collapse on long multi-turn rollouts & MoEs. | **LIFTED (Be Bolder!)** | Replace GRPO with **`GSPO`** as default RL objective for multi-round `GforkSearch` & compiler-repair trajectories. |
| **5. Tiny local models (135M–360M / TRM-7M) cannot do multi-hop search** | **`T-Search` (`arXiv:2610.06782`)** proves decoupled pointer-only retriever + adversarial synthetic factory + round-sliced SFT + `GSPO` Recall@k + 3-rollout RRF transfers cleanly to closed corpora; **35B MoE itself (`~22 GB` Q4) cannot run/train on 4 GB VRAM**. | **LIFTED (Closed/Repo Corpora) / UNCHANGED (35B MoE & World Trivia)** | Build AST/Z3/VOPR synthetic multi-hop factory over `<1–3 ms` `GforkSearch` + distill to 135M–360M/TRM-7M + 3-rollout RRF; **never** chase 35B MoE locally! |
| **6. "Non-Hallucinating System 1+" eliminates all errors** | `arXiv:2401.11817`, `2506.08253`, `2509.04664` prove open-prose hallucination is inevitable; `AbstentionBench` shows System-2 CoT hurts abstention ~24%; `arXiv:2611.21053` hits `0%` *fabrication* via closed choice (still ~3% selection error!). | **UNCHANGED + NEW TRAP** | **Kill any claim equating `0%` fabrication with `0%` error!** Enforce all 4 criteria: closed pointers + Layer-1/3 symbolic check + ternary RL/`CRC` abstention + strict 3-tier epistemic labels. |
| **7. Serving/runtime beats model tricks on potato hardware** | LLM-TTS serving (`VoxServe`/`VoXtream`/`FlashTTS`) confirms universal serving laws (streaming overlap, urgent-vs-background CPU+UHD630+1050Ti lanes, `VkPassSlot[8]`/`cuGraph*`, static arenas, `GforkKV` prefix cache) slash latency & hardware without H100 FP8/NVLink. | **LIFTED (Be Bolder!) + NEW TRAP** | Build `VoxServe`-style Urgent/Background lane template in Pilot #1+; **Trap**: dynamic loop depth $R$ breaks CUDA Graph capture — use static shape buckets / fixed-stride masked loops; respect DDR4/GDDR5 Roofline ceilings! |

---

## 19. Verified arXiv & Source Index (Added in Re-Alignment)
- **Video 1 (`DlTToJCRTtM`, Looped Transformers — G. Gerasimov / T-Tech)**: `2103.12803` (JFB), `2311.12424` (Yang), `2409.15647` (Fan), `2410.08292` (Gatmiry), `2502.05171` (Huginn), `2502.09245` (LIMe), `2502.17416` (Saunshi), `2510.25741` (Ouro), `2604.15259` (Labovich stability), `2605.12466` (Attractor Models), `2606.18206` (FPRM), `2607.20594` (Budget Law), `2609.01924` (Jacobian Lens), `2609.37379` (OperLoop), `2610.26030` (2-Loop BPTT Scaling).
- **Video 2 (`jf4Y55cZFHs`, Gradient-Free Post-Training)**: `2507.04453` (**ESSA**, Korotyshova, Shaposhnikov, Malakhov et al., T-Tech).
- **Video 3 (`XHoGUCVBBXU`, Agentic Multi-Step Search — A. Potapov / T-Tech)**: `2507.18071` (**GSPO**, Qwen Team), `2610.06782` (**T-Search** & **TRuST**, `t-tech/T-Search`).
- **Video 4 (`zdhhi-KzO6s`, Real-Time LLM-TTS Serving — N. Pankov / T-Bank VoiceKit)**: `2412.10117` (CosyVoice 2), `2509.15969` (VoXtream), `2602.00269` (**VoxServe**), `2603.13518` (VoXtream 2), `2606.09141` (FlashTTS).
- **Non-Hallucinating System 1+ & Conformal Abstention**: `2401.11817` (Hallucination is Inevitable), `2405.01563` (Conformal Abstention), `2506.08253` (Impossibility of Hallucination Control), `2506.09038` (**AbstentionBench**), `2509.04664` (Why LLMs Hallucinate), `2509.23007` (BB-CRC / RBWA-CRC), `2610.25553` (Narrow Decision Models), `2611.21053` (System 1 Agents), plus *TruthRL* (ICML 2026), *Abstain-R1* (ACL 2026 Findings), *Behaviorally Calibrated RL* (2025/2026).
- **Continual Learning with Evolution Strategies (2025–2026)**: `2509.24372` (*ES at Scale*, Qiu et al., ICML '26), `EGGROLL` (Sarkar et al., Nov '25–Feb '26), `ZO-FC` (Yu et al., WACV '26), `2601.20861` (*ES at Scale Lead to Catastrophic Forgetting*, Abdi et al., ACL '26), `2605.30148` (*Overcoming Forgetting in LLM Fine-Tuning with ES — Anchored Weight Decay `AWD`*, Schweighofer et al., May '26), `2610.24137` (*Continual Test-Time Learning with ES — `ESRL`*, Hao et al., Oct '26), plus `SST` (Chavan et al., Oct '26) / `Share` (Feb '26) / `SLoRA`.

---

## 20. Continual Learning with Evolution Strategies (`AWD` + `ESRL` + `SST` + `MAP-Elites` $\Sigma$-Archive)

Re-evaluating the `ESSA` claim that Evolution Strategies transfer cleanly to continual learning against the 2025–2026 arXiv/ACL/ICML/WACV literature yields a critical 3-act reality check and a high-leverage Gfork fusion:

1. **Counter-Proof Against Naive Full-Parameter ES (`arXiv:2601.20861`, ACL '26)**: Full-parameter ES (`arXiv:2509.24372`) suffers **severe catastrophic forgetting** over multi-step/sequential updates because black-box ES updates are much denser (less sparse) with orders-of-magnitude larger $\ell_2$ norms than GRPO/SGD.
2. **Three 2026 Mechanisms That Fix ES Forgetting**:
   - **Anchored Weight Decay (`AWD`, `arXiv:2605.30148`, May '26)**: Proves ES forgetting is largely null-space random-walk drift; pulling softly toward anchor parameters $-\lambda(\theta - \theta_0)$ stabilizes prior tasks at lower compute than large ES populations.
   - **Anchor-Population Test-Time Learning (`ESRL`, `arXiv:2610.24137`, Oct '26)**: Replaces a single drifting policy with a parameter-space population perturbed around an anchor policy, preventing label-free test-time policy collapse.
   - **Subspace Isolation (`ZO-FC` WACV '26, `ESSA` `2507.04453`, `SST` Oct '26, `Share`/`SLoRA`)**: Restricts zeroth-order/ES updates to compact low-rank/singular-value subspaces (`<8 KiB` $\Sigma$ in `ESSA`, or bottom singular directions in `SST`), preserving flat minima and protecting up to 99% of principal directions.
3. **Gfork Track C+ / `P4+` Continual-Learning Fusion (0 Compiler Bloat, Python/TRL at Edge Behind `P1` Gate)**:
   - **`ESSA` + 1-Line `AWD` + `SAVI` Canary Shield**: Optimize `<8 KiB` $\Sigma$ via Stage 39C `Sep-CMA-ES` with anchor pull $-\lambda(\Sigma - \Sigma_0)$ while scoring candidates jointly on new-task reward + a frozen regression canary suite through Gfork's `<10–15 ms` deterministic verifiers (`--verdict=full`, `@verify::shadow`, PMU benches) and `SAVI` early-kill.
   - **`CVT-MAP-Elites` $\Sigma$-Skill Archive (Zero-Forgetting by Construction)**: Store up to 100 orthogonal `<8 KiB` $\Sigma_k$ skill vectors (`<800 KiB` total in `GforkKV` / `.rodata`) instead of overwriting one mutable weight matrix; route at `<1 µs` via Stage 40B `D-LinUCB`/`BwK` + `CRC` abstention, blend via permutation-free Sakana $\Sigma$-merging, and fall back via Stage 39C `<1 µs` `AtomicSnap` rollback if `DtACI` detects drift.
   - **Honest Limits Unchanged**: `ESSA` + `AWD` solves **continual alignment / domain-drift adaptation / routing** within the frozen SFT subspace (never continual pretraining; use backprop + Muon / `LoRA-XS` / `SST` when new knowledge/rotation is needed) and stays fast on 1× 4 GB GTX 1050 Ti **only on short/closed rollouts** (`5–15 min`/100 gens).

---

## 21. Phase 40.5 Empirical Pilot Verdict Ledger (`40.5-0` → `40.5G`, Executed & Verified)

> **Hardware & Runtime Receipt (`40.5-0`, `bench/ml_pilots/check_env.py` `CHECK_ENV: PASS`)**: NVIDIA GeForce GTX 1050 Ti Max-Q (`sm_61`, `4096 MiB` total / `3023 MiB` free VRAM, PyTorch `2.5.1+cu118`, FP32 auto-selected on `sm < 7.0` since Pascal lacks FP16 Tensor Cores), Intel UHD Graphics 630 (`Vulkan` `UnifiedCoherent` UMA), `llama-server` built with Clang 21.1.8 AVX2 (`96.2 tok/s` on `SmolLM2-135M-Instruct-Q8_0.gguf` w/ JSON-schema DFA), `OMP_NUM_THREADS=4`, `MKL_NUM_THREADS=4`, warm `goose check --verdict=full` **`16.6 ms`**, `goose query unslop` **`7.18 ms`**. All ML caches/weights/venvs kept strictly outside git.

| Stage / Pilot | Measured Hardware & Quality Results | Verdict | Permanent Core Bonus Kept |
| --- | --- | :---: | --- |
| **`40.5A` — `P1` (`Exp C+`)** (`bench/ml_pilots/p1_exp_c/`) | **`0.0%`** schema fabrication on both `SmolLM2-135M-Q8_0` & `360M-Q4_K_M`. Closed zero-shot System 1/1+: `43.3%` (`135M`, `476.9 ms` med) & `40.0%` (`360M`, `783.4 ms`, `CRC` `0.0%` val risk @ `93.3%` abstain). Open-syntax Goose repair: `135M` **`7/20 (35.0%)` `pass@1`** (`15.8 ms` verifier); `360M` **`13/20 (65.0%)` `pass@1` → `15/20 (75.0%)` `pass@4`** w/ `--explain` (`18.0 ms` verifier). Pure-Goose seam: `.rodata` schema build **`18.7 ns`**, `CRC risk_hi = 0.0249 <= 0.05`. | **PASS** *(kill `<5%` not triggered; untuned zero-shot confirms need for Tier-0 + `CRC` fallback)* | Pre-baked `.rodata` schema templates (`<30 ns`), `GforkKV`/BLAKE3 cache, `CRC` abstention gate shipped in `40D`. |
| **`40.5B` — `P2` (`Exp A+` Contractive TRM-7M + Muon)** (`bench/ml_pilots/p2_trm7m/`) | GTX 1050 Ti (`22.9–27.4 MiB` peak VRAM, `234k` params). **Mode A (SVF Banach IBP + Muon)**: `gamma_eff = 0.8647 < 0.98`, Sudoku 4×4 **`99.12%` (`R=4`) → `99.09%` (`R=16`, residual `0.342 → 1.2e-5`, residual-halt stops at `8/16` steps!)**, beat Mode B Muon (`-0.62%` drop), `egraph` schedules **`84.8%`** (`gamma_eff = 0.8335`). **Mode B (KM+JFB AdamW)**: **`99.39%` cell / `99.25%` valid Sudoku** in `5.3 s`. **Muon vs AdamW**: `1.0×` epoch ratio (AdamW `2.3×` faster wall-clock). Pure-Goose `p2_ibp_verify.goose`: **`PASS`** (`gamma_up = 0.86464`, `rad_star_up = 0.07388`, 100% outward-rounded enclosure). | **Mode A & B: PASS** · **Goose Autograd/Muon Trainer: KILL** | Frozen Mode-A Contractive TRM + pure-Goose `ADR-0058` Banach IBP certifier shipped in `packages/gfork_decide/tsearch.goose`; training stays in PyTorch. |
| **`40.5C` — Path-B Neural Anti-Slop (`B1`/`B2a`/`B2b`/`B3`)** (`bench/ml_pilots/unslop_neural/`) | Evaluated **strictly on held-out real Phases 37–39 git diffs** (`160` hunks / `12` commits): **`B1` (144 B Tier-0 `.rodata`)**: held-out `F1 = 0.250` (`Prec 75.0%`) @ `FPR = 5.0%`, **`1.46 ns/eval`** unhoisted Goose (`0` unslop). **`B2a` (`SetFit`/`bge-small`, `45.2 s`, `1477 MiB` VRAM)**: held-out `F1 = 0.092` @ `FPR = 3.75%` (`-0.158` vs `B1`). **`B2b` (`EggMind` `21.52 KiB` FP32 MLP, `0.21 s`)**: **`87.33%` val acc**, **`67.17%` cost reduction** (`67.91%` oracle), `0.0%` soundness risk. **`B3` (Gen LoRA)**: Tier-A/B already `>= 70%`. | **`B1` & `B2b`: PASS** · **`B2a` & `B3`: KILL** | `B1` 144 B Tier-0 `.rodata` + §8.2 hard shield shipped in `packages/gfork_decide/`; `0` MB embedding/LoRA bloat in `goose.exe`. |
| **`40.5D` — `P4+` (`ESSA` + Continual-Learning ES)** (`bench/ml_pilots/p4_essa_cl/`) | GTX 1050 Ti (`3123.4 MiB` peak VRAM, `SmolLM2-135M`, `D=96` / `384 B` $\Sigma$-vectors, FP32). SFT warm-start: `A=100% / B=91.7% (0.8254)`. Plain `ESSA` (`34.7 s`): `A=100% / B=100% (0.9225)`. `ESSA+AWD+Canary` (`64.1 s`): `A=100% / B=100% (0.9169)`. Sakana $\Sigma$-merge: `100%/100% (0.9068)`. `CVT-MAP-Elites` (`768 B`): `100%/100%`. Sobol (`42.9 s`): `0.9002`. **15-LOC LoRA-`GSPO` (`22.9 s`, 20 steps)**: **`A=100% / B=100% (0.9833)`** — beat `ESSA` in both reward & `2.8×` wall-clock! | **`ESSA` vs `GSPO`: KILL** *(when local gradients exist)* | Pure-Goose `p4_sigma_archive.goose` (**`46.9 ns/op`** wait-free `AtomicSnap` + `BwK` router, `21×` faster than `<1 µs`); `ESSA` kept strictly for black-box non-differentiable verifiers. |
| **`40.5E` — `P3` (`Pilot #1+` Potato 3D-Ad Demonstrator)** (`bench/ml_pilots/p3_wall_ads/`) | **Win11 (Clang 23.1.3 + live Intel UHD 630 `Vulkan` `UnifiedCoherent`)**: `720p_AVX2` **`3.59 ms/frame`** (`278 FPS`), `1080p_AVX2` **`8.82 ms/frame`** (`113 FPS`), `roi_cpu = 0.0057 ms`, `GforkOpt` Owen-Sobol `thresh_q8 = 81`, bleed **`697,986 → 15,469 (-97.78%)`**, `CRC risk_hi = 0.0476 <= 0.05`. `720p_GPU_ROI` (UHD 630): `7.50 ms/frame` (`-98.93%` bleed), `gpu_kern = 0.035 ms` vs **`roi_occ = 3.71 ms`** host Vulkan sync (`> 3.0 ms` UHD 630 offload kill!). **WSL2 (GCC 15.2)**: `720p_AVX2` **`6.24 ms`**, `1080p_AVX2` `14.47 ms`, visual `.pgm` frames verified. | **720p/1080p AVX2 + `CRC` + `GforkOpt`: PASS** · **UHD 630 offload for tiny 128×96 ROI: KILL** | Full pure-Goose Pseudo-3D Game Oracle + AVX2 LK/Reinhard tracker + Z3-verified `#gpu::kernel` + `CRC` bleed gate (`0` unslop). |
| **`40.5F` — `P5` (`UpLoop` + `LIMe`) & Cond `P6`** (`bench/ml_pilots/p5_uploop/`) | GTX 1050 Ti (`3.23 s`): frozen `SmolLM2-135M` hidden states looped `R=1,2,3` scored `84.17%` overall (`68.33%` 2-hop hard) at all 3 depths (**`+0.0% < +3%` gain**). `CRC` early-exit saved **`33.3%` FLOPs** (`avg_loops = 2.0`, `85.0%` acc). **`P6`**: deferred (`0` C++/`src/` edits) since `P3` CPU AVX2 (`0.0057 ms`) beats UHD 630 kernel alone (`0.035 ms`) by `6×` and `P5` was killed; documented `3.68 ms` Win11 `vk_rt` round-trip as future trigger. | **`P5` UpLoop: KILL** · **`P6`: DEFERRED (`0` C++ LOC)** | `CRC` early-exit compute savings (`33.3%` FLOPs saved) & zero compiler bloat. |
| **`40.5G` — Stage `40D` (`packages/gfork_decide/`)** (`packages/gfork_decide/`, `test/phase40d_*`) | **Pure Goose (`0` C++ LOC, `0` local weights)**: Tier-0 `B1` `.rodata` + NaN/Inf + §8.2 shield **`14.40 ns`** WSL2 / **`27.63 ns`** Win11; `.rodata` schema build **`27.48 ns`** WSL2 / **`29.59 ns`** Win11 (`7×` faster than `<200 ns`); bounded BLAKE3 hot cache hit **`195.2 ns`** WSL2 / **`205.0 ns`** Win11; live `llama-server` HTTP E2E **`369.2 ms → 2.0 µs`** cache hit; Conditional Tier-1+ Mode-A Banach-IBP TRM + 3-rollout RRF `T-Search` pointer-only retriever over live `GforkSearch` (`0` fabricated spans, `0` cross-tenant leaks); 100k-seed `SimDecisionModel` drift+injection+CB+`CRC+ACI` VOPR **`marginal_risk = 0.0420 <= 0.05`**, **`9,462` injections caught (100%)**. | **PASS — SHIPPED** *(3-round converged `0 P0/P1/P2`, `6/6` mutants killed, `3/3` compile-fail tests PASS)* | Production-hardened `packages/gfork_decide/` ready for Phase 41+ with all 5 Hardened Safety Contracts. |

