# Research: The **Eshkol** Programming Language (`tsotchke/eshkol`) — Deep Dive, Architectural Critique & Gfork Synergies

> **Date**: 2026-12-16 *(Updated 2026-12-18 with Full 3-Agent Source-Code Audit of `v1.4.0-connection` [`c0a9b99`])*  
> **Source Reviewed**: [`tsotchke/eshkol`](https://github.com/tsotchke/eshkol) (`README.md`, `docs/breakdown/TYPE_SYSTEM.md`, `docs/reference/ad/support-matrix.md`, `ICC_CONTRACT_SURFACE.md`, `AD_TAYLOR_TOWER.md`, `AD_CAMPAIGN.md`, `lib/backend/thread_pool.cpp`, `eshkol.ai`, ADRs `0002`, `0007`, `0013`, `0016`, `0017`, `0018`, `0027`, `0029`, `0031`, `0042`, `0056`, `0057`, `0058`, `0061`, and `v1.4.0-connection` source files: `ozaki_scheme.c`, `gpu_memory_cuda.cpp`, `cublas_loader.cpp`, `blas_peak_calibration.h`, `diff_egglog.cpp`, `gflownet_ebm.cpp`, `staged_value_grad.cpp`, `sblc/relax.esk`, `ml/gradient_estimators.esk`, `certified_solve_pullback.esk`, `dbsp/ad.esk`, `ad/rigorous_interval.esk`, `math/special.esk`, `grothendieck/probability_sheaves.esk`, `repl/repl_jit.cpp`, `inc/eshkol/ad_node_registry.def`, `.icc/silent-wrong-ledger.yaml`)  
> **Companion Blueprints**: [Phases 31–36 Roadmap](followup_plan_phases31_plus.md) · [Future Roadmap (Phases 37–39+)](future_plan_phases37_plus.md) · [`GforkOpt` BO/GP/AD Synthesis](research_gfork_bo_mf_mobo_ad_and_synergies.md) · [Type System Axes, Views & Linear Regions](research_type_system_axes_views_linear_regions.md) · [GPU Portability & Hybrid Execution](research_gpu_portability_hybrid_and_scale.md)

---

## 1. Executive Summary

**Eshkol** is an R7RS-small Scheme dialect written in C++ targeting scientific computing, gradient-based optimization, and neuro-symbolic AI. It pairs an **LLVM native compiler (AOT + JIT)** with a **~73-opcode bytecode VM** (`.eskb`, compiled via Emscripten to WebAssembly for browser REPL + WebGPU execution) and heterogeneous GPU backends (**CUDA/cuBLAS**, **Apple Metal**, **WebGPU**, and an **XLA** selector).

What separates Eshkol from mainstream numerical/functional ecosystems (Julia, JAX, PyTorch, Dex, Chez Scheme/Racket, Lean, Rust) is its attempt to combine **seven ideas normally kept in separate languages**:
1. **3-mode compiler-primitive Automatic Differentiation (AD)** with perturbation-confusion-free **Recursive Taylor Level Carriers** (`ADR-0027`).
2. **Exact-rational tensor elements (`'exact`, `ADR-0058`)** composable with recursive AD and outward-rounded interval certification.
3. **Zero-GC Scheme** via **OALR** (Ownership-Aware Lexical Regions), escape-promoting arenas, and linear resource tracking (`ADR-0056`).
4. **Triple-layer type system** (16-byte tagged runtime values + gradual static checking owned by a single `TypeRelation` [`ADR-0013`] + HoTT-inspired $\Pi$/$\Sigma$/erased-path dependent tensor dimensions [`ADR-0042`]).
5. **Built-in "Consciousness Engine"** compiling logic programming, active inference (factor graphs / free-energy minimization), and Global Workspace Theory directly into runtime primitives.
6. **Dual-engine differential execution** (LLVM native vs. bytecode VM/WASM) plus **Metal `SF64`** software float64 emulation on Apple Silicon.
7. **Formal math namespaces** (`core.curvature` stereographic geometry [`ADR-0018`], `core.sheaf`, `core.topos`, `core.ring`, `core.category`) and **independent proof replay** (`ADR-0061`).

**90/10 Gfork Verdict:** Eshkol contains **four surgical, high-ROI ideas** worth studying/adopting in opt-in packages or compiler hygiene (`ADR-0027` perturbation-safe Taylor level carriers, `ADR-0058` outward-rounded interval/exact certification, `ADR-0061` independent proof replay, and Metal `SF64` double-double FP64 emulation), alongside **four explicit anti-patterns to reject** (16-byte tagged values everywhere, OALR+`call/cc` arena retention, warn-only gradual typing mixed with dependent proofs, and baking domain cognitive frameworks into compiler/runtime C++).

---

## 2. Background Primer: What Is Automatic Differentiation (AD)?

Because AD is Eshkol's flagship compiler primitive, it helps to separate the three ways programs compute derivatives of $f(x)$:

| Method | Mechanism | Precision | Loops / Branches | Scaling |
| --- | --- | --- | --- | --- |
| **Numerical (Finite Differences)** | $\frac{f(x + h) - f(x)}{h}$ for small $h$ | Truncation + catastrophic cancellation error | Yes | $O(n)$ evals for $n$ inputs |
| **Symbolic (CAS / SymPy)** | Algebraic expression-tree rewrite | Exact formula | Poor (expression swell, control flow hard) | Exponential worst-case size |
| **Automatic Differentiation (AD)** | Applies the **chain rule** step-by-step to elementary ops (`+`, `*`, `sin`, `exp`, ...) as code executes or at compile time | **Exact to machine precision** (or exact rational under `ADR-0058`) | Native (`if`, `for`, recursion, helpers) | Small constant factor over $f(x)$ |

- **Forward-mode AD (dual numbers / jets):** Propagates $(v, \dot{v})$ ("value + tangent") forward through the program. Best for **few inputs, many outputs** ($1$ pass per input); generalizes cleanly to truncated Taylor polynomials (*jets* / *Taylor towers*) for higher-order derivatives.
- **Reverse-mode AD (backpropagation / adjoints):** Records intermediate values on a forward *tape* (or compiler-generated adjoint CFG), then propagates sensitivities backward. Best for **many inputs, 1 scalar output** (e.g., neural-network loss or GP marginal log-likelihood: $1$ backward pass yields all partial derivatives simultaneously).

---

## 3. Deep Architectural Breakdown of Eshkol's 7 Differentiated Subsystems

### 3.1 Compiler-Primitive 3-Mode AD & Recursive Taylor Level Carriers (`ADR-0027`)
Unlike PyTorch (runtime operator-overloaded tape) or JAX (Python trace capture), Eshkol embeds **symbolic**, **forward-mode**, and **reverse-mode** AD plus vector calculus operators (`derivative`, `gradient`, `jacobian`, `hessian`, `divergence`, `curl`, `laplacian`, `taylor`) directly in the language and type system (`AD_NODE` is a `CALLABLE` subtype; `DUAL_NUMBER` is a core runtime type; `eshkol_jet_tensor_matmul` and `dtype DUAL` handle batched tensor tangents).

- **Solving Perturbation Confusion (`ADR-0027`):** Naive dual-number AD breaks on nested derivatives such as $\frac{d}{dx}\!\left(x \cdot \frac{d}{dy}(x + y)\right)$ because inner and outer $\epsilon$ infinitesimals collide (the Siskind & Pearlmutter *perturbation confusion* bug). Under `ADR-0027`, every active differentiation pass opens a tagged **level** representing a truncated Taylor series in its own perturbation; its coefficients are themselves carriers from enclosing levels. Distinct passes' perturbations never mix—they only meet when belonging to the exact same pass—enabling arbitrary-depth, arbitrary-order nested AD across LLVM JIT/AOT and the bytecode VM.

### 3.2 Exact-Rational Tensor AD (`ADR-0058`) & Outward-Rounded Intervals
Mainstream ML/AD systems assume IEEE-754 floats (`f16`/`bf16`/`f32`/`f64`). Eshkol extends the full R7RS numeric tower (`int64`, bignums, rationals, `double`, complex) directly into tensors:
- **`'exact` tensor dtype (`ADR-0058`):** Stores exact arbitrary-precision rationals inside tensors and composes directly with recursive AD across JIT, AOT, and VM, eliminating floating-point drift in exact linear algebra and PSD (positive semidefinite) certificates.
- **Mixed exact/inexact interval arithmetic:** Rounds interval endpoints strictly outward until bounds are certified, contrasting with standard double-double baselines.

### 3.3 Zero-GC Scheme via OALR + Escape Promotion (`ADR-0056`)
Virtually every Scheme/Lisp implementation (Chez, Racket, SBCL, Guile) requires tracing GC to support cons cells, closures, and first-class `call/cc` continuations. Eshkol eliminates tracing GC using **OALR (Ownership-Aware Lexical Regions)**:
- **Lexical arenas (`with-region`):** Combines global and per-thread bump arenas (nurseries and explicit handles) that reclaim memory deterministically at region exit.
- **Escape promotion:** Values surviving past a `with-region` boundary are promoted into the enclosing arena—cons cells and closures are copied out, while objects with out-of-line payloads (vectors, bignums) preserve their arena block paths.
- **Compile-time linear ownership & borrow checking (`owned` / `borrow` / `shared`, `--strict-resources`):** Tracks linear resource handles (sockets, I/O, owned buffers) across JIT, AOT, REPL, and VM to prevent use-after-free and double-free.

### 3.4 Triple-Layer Type System & Single `TypeRelation` Authority (`ADR-0013`, `ADR-0042`)
1. **Runtime Layer — Uniform 16-Byte Tagged Values (`docs/breakdown/TYPE_SYSTEM.md`):**
   ```c
   typedef struct eshkol_tagged_value {
       uint8_t  type;      // 8-bit primary type discriminator
       uint8_t  flags;     // exactness, linearity, ownership flags
       uint16_t reserved;  // extensibility
       union {
           int64_t int_val;
           double  double_val;
           // heap pointers / payloads (8-byte heap headers carry subtype tags)
       };
   } eshkol_tagged_value_t;
   ```
   Heap-allocated objects carry 8-byte headers storing subtype discriminators for consolidated polymorphic dispatch without external metadata tables.
2. **Gradual Static Layer (`ADR-0013` — One Gradual Type Relation):** A single `TypeRelation` class (`type_relation.h`/`.cpp`) is the sole owner of *all* type judgments—static subtyping, gradual consistency, consistent subtyping, occurrence-test narrowing, joins/meets, casts, flow evidence, and diagnostics (`TypeEnvironment` is a thin facade). In default gradual mode, type mismatches raise compile-time warnings rather than hard errors.
3. **HoTT-Inspired Dependent Layer (`ADR-0042`):** Adds a stratified universe hierarchy ($U_0, U_1, \dots$), dependent function types ($\Pi$-types), dependent pair types ($\Sigma$-types), and runtime-erased identity/path types ($\mathrm{Id}_A(a, b)$) with transport. Static tensor shapes and length-indexed vectors are checked via **definitional equality by normalization** (`TypeEnvironment::areEquivalent`); unlike gradual mismatches, violating a dependent constraint is a fatal compile-time error.

### 3.5 Built-in "Consciousness Engine" (Neuro-Symbolic Runtime Primitives)
Uniquely among compiled languages, Eshkol ships cognitive/neuro-symbolic mechanisms as **compiled language builtins** rather than external libraries:
- **Logic programming:** Dedicated `ESHKOL_VALUE_LOGIC_VAR` runtime tag (`10`), quoted logic variables (`?x`), unification, and knowledge-base queries (`kb-query`).
- **Active inference:** Built-in factor graphs, belief propagation, and variational free-energy minimization.
- **Global Workspace Theory:** Primitives for competing functional modules (softmax competition) and workspace content broadcasting.

### 3.6 Dual-Backend Execution, Heterogeneous GPUs & Metal `SF64`
- **LLVM + Bytecode VM/WASM:** A single source language runs through LLVM (AOT/JIT) and a ~73-opcode bytecode VM (`.eskb` / `eshkol-vm.wasm`), with cross-engine differential tests verifying parity.
- **Heterogeneous GPU targets:** Dispatches tensor workloads to **CUDA/cuBLAS**, **Apple Metal**, **WebGPU** (browser, `ADR-0029`), and an **XLA** backend selector (`ICC_CONTRACT_SURFACE.md`).
- **Metal `SF64`:** Because Apple Silicon Metal hardware lacks native FP64, Eshkol implements software float64 (`SF64`) on Metal to preserve scientific FP64 semantics across GPU vendors.
- **Parallelism:** Built-in `parallel-map`, `parallel-fold`, `parallel-filter`, `parallel-execute`, and `future`/`force` run atop a C++ Chase–Lev work-stealing thread pool (`lib/backend/thread_pool.cpp`) with per-thread arenas.

### 3.7 Formal Math Stdlib & Independent Proof Replay (`ADR-0018`, `ADR-0061`)
- **`ADR-0018` (`core.curvature`):** Unified signed-curvature stereographic geometry alongside finite decidable math modules (`core.sheaf`, `core.topos`, `core.ring`, `core.category`).
- **`ADR-0061` (Verificatum Independent Proof Replay):** Enables independent external replay/checking of verification artifacts rather than blindly trusting a monolithic solver run.

---

## 4. Honest Engineering Critique & Structural Trade-Offs

1. **16-byte tagged values vs. unboxed systems speed:** Every scalar occupies 16 bytes (2× `f64`/`i64` bandwidth) and requires tag/flag dispatch unless specialization completely unboxes hot loops. For dense columnar analytics, SIMD, and low-latency servers, unboxed value/SoA layouts (Rust, Zig, Goose) avoid this structural tax by construction.
2. **OALR + `call/cc` arena-retention cliff:** Lexical arena promotion shines for scoped numerical loops (`with-region`), but graph-shaped Lisp workloads and escaping first-class continuations (`call/cc` + `dynamic-wind`) hit the classic Tofte–Talpin / MLKit region tradeoff: either heavy deep-copying on escape or memory accumulating in outer arenas until long-lived scopes exit.
3. **"HoTT-inspired" $\neq$ full proof assistant:** Eshkol's HoTT layer is tailored for normalized tensor-dimension checking and erased equality proofs inside a gradually typed Scheme—not a total, terminating cubical proof assistant (Lean 4 / Cubical Agda). Allowing gradual warn-only mismatches next to dependent types creates a porous soundness boundary unless strict mode is mandatory.
4. **Enormous TCB & maintenance surface:** Combining R7RS Scheme (`syntax-rules`, `call/cc`, full numeric tower), OALR, 3-mode AD, HoTT dependent types, logic vars, factor graphs, Global Workspace Theory, LLVM, a 73-opcode VM, WASM/WebGPU, CUDA, Metal `SF64`, and XLA inside one C++ compiler/runtime creates a very large soundness and maintenance surface compared to a small orthogonal core.

---

## 5. Surgical Adopt / Study / Reject Matrix for Gfork

Evaluated strictly against Gfork's guardrails (**0 new keywords**, **5-axiom orthogonal core**, **unboxed value/SoA layouts**, **0% stdlib tax for opt-in packages**, and `research_gfork_bo_mf_mobo_ad_and_synergies.md` ruling out C++ compiler AD):

| Eshkol Mechanism | Verdict | Rationale & Target Placement in Gfork |
| --- | --- | --- |
| **`ADR-0027` Recursive Taylor Level Carriers** | **Study / Adopt in pure Goose (opt-in)** | If Stage 39C `packages/gfork_opt/ad.goose` adds nested/higher-order forward AD (e.g., exact Hessians / Hessian-vector products), tag each active differentiation level with an explicit pass ID so nested `Dual64` / Taylor jets cannot suffer perturbation confusion (**0 C++ LOC**). |
| **`ADR-0058` Outward-Rounded Interval / Exact Certification** | **Study / Adopt selectively (opt-in)** | Pairing fast `f64` execution with outward-rounded interval certification fits Gfork's verified numerics ethos (already aligned with Stage 36B Track 3 sound DTMC Interval Iteration and Stage 39C `packages/gfork_opt/`). Full exact-rational tensors remain low-ROI for Gfork's primary workloads. |
| **`ADR-0061` Independent Proof Replay** | **Reinforces Existing Plan** | Validates Gfork's exact Stage 38A Wave 3 design: `--verdict --claims` emitting Farkas + Z3 unsat-core certificates verified by an independent pure-Goose `tools/verify_claims.goose` checker with zero trust in compiler optimizer complexity. |
| **`ADR-0013` Single `TypeRelation` Authority** | **Architecture Hygiene Pattern** | Good compiler-refactoring discipline whenever touching Goose's type/coercion checks—centralize subtyping/narrowing/widening rules in one authority (similar to the `SourceType` widening bug class fixed in `src/z3prove.h`). |
| **Metal `SF64` (Software Float64 on Apple GPU)** | **Park / Trigger-Gated** | Valuable portability technique *only* if/when post-36 `metal_rt` needs FP64 parity on Apple Silicon (Stage 36C Vulkan/CUDA kernels are intentionally `f32` with CPU AVX2 `f64` polish). |
| **16-Byte Tagged Runtime Values** | **Reject** | Directly undermines Gfork's unboxed `soa struct`, 128 B-aligned AVX2, and zero-overhead C-ABI performance edge. |
| **C++ Compiler AD Pass (`AD_NODE` / `DUAL_NUMBER`)** | **Reject** | Already rejected in `research_gfork_bo_mf_mobo_ad_and_synergies.md` §2 (2.5k–5k C++ LOC cost; 3-layer pure-Goose analytic + sentinel `Dual64`/`Dual4` + comptime `ExprGraph` covers 99% of value at 0 C++ LOC). |
| **OALR Escape-Promoting Arenas + `call/cc`** | **Reject** | Goose already achieves zero-GC deterministic memory cleanly via stack/region ownership, `linear` types (Axiom A1), lifetime provenance checking, and explicit arenas without `call/cc` escape-copying overhead. |
| **Gradual Warn-Only Types / Built-in Consciousness Engine** | **Reject** | Violates fail-closed static verification and Gfork's minimal-core principle; cognitive/logic/active-inference algorithms belong strictly in opt-in user-space packages, never compiler/runtime C++. |

---

## 6. `v1.4.0-connection` (`c0a9b99`, 2026-12-16) — Source-Code Trio Re-Audit & Delta

Re-evaluating Eshkol's `v1.4.0-connection` release by inspecting its actual C++ and Scheme source tree (3-agent trio: Frontier Explorer + Gfork Synergy/Simplification Architect + Tarpit/Reality Scrutinizer) reveals a sharp split between **~37,000+ LOC of compiler/GPU TCB bloat & academic demos to reject** and **6 surgical, zero-compiler-LOC gems** that directly improve Gfork's security, Stage 39C `GforkOpt`, Stage 40A `gfork_prism`, and Stage 40C `gfork_evolve`:

### 6.1 Six Surgical Wins Adopted / Fused (`0` C++ Compiler LOC, `~12 C` + `~195–205` Pure-Goose LOC)

| # | `v1.4.0-connection` Mechanism (`file:line`) | Verdict | Exact Gfork Placement (`file:line`) | Payoff & Simplification |
| :--- | :--- | :---: | :--- | :--- |
| **1** | **Safe DLL/SO Loader Flags** (`lib/backend/gpu/cublas_loader.cpp:233-236`) *(reject `cuBLAS` itself)* | ✅ **ADOPT (Security Fix)** | `packages/cuda_rt/src/cuda_rt.c:498-502`, `packages/vk_rt/src/vk_rt.c:17`, `packages/tls_crypto/src/tls_crypto.c:20` (`~12 C` in `Track 39B-F*`) | Fixes live Windows CWD DLL search-order hijacking (`LoadLibraryA` → `LoadLibraryExA(..., LOAD_LIBRARY_SEARCH_SYSTEM32 / DEFAULT_DIRS)`) and adds missing `RTLD_LOCAL` in `cuda_rt.c:500-502`. |
| **2** | **`ADR-0057` §1 Monotonic `u64` AD Pass Tag** (`0057-nested-differentiation-in-every-mode.md:31-74`) | ✅ **ADOPT & SIMPLIFY** | Stage 39C `packages/gfork_opt/ad.goose` (`0` extra LOC, **`-1` field, `-8 B`/struct**) | Prevents pass-ID wraparound (`u32` → `u64`). Because live `src/typecheck_exprs.h:2888-2895` (`ElementwiseOK`) *already* rejects raw `*`/`/` on mixed `f64`+`u64` structs, **deletes** the planned `_guard: u8 = 0` sentinel and packs `Dual64` cleanly into **24 B** (25% smaller!). |
| **3** | **SmoothE Analytical E-Graph Cost Adjoint** (`lib/core/diff_egglog.cpp:240-317`) *(reject Eshkol's $O(N^2)$–$O(N^3)$ C++ e-graph)* | ✅ **ADOPT & SUPERSEDE** | Stage 40C `packages/gfork_evolve/` over live `stdlib/egraph.goose:47-55, 270-305, 560-613` (`~60 Goose`) | Gibbs-softmin Bellman DP + ~25-LOC exact analytical reverse adjoint (`∂V_T[root]/∂cost[nid]`, 0 FD evals) running directly over Gfork's **270× CSR `egraph.goose`** differentiates root cost w.r.t. the 7 `egraph::CostModel` fields — **superseding black-box GP-BO for continuous `CostModel` calibration** (`100×` fewer PMU runs!). |
| **4** | **Discrete Proposal Hygiene** (`lib/core/sblc/relax.esk:173-311`, `lib/core/ml/gradient_estimators.esk:261`) *(reject SBLC itself)* | ✅ **ADOPT SELECTIVELY** | Stage 40C `packages/gfork_evolve/` (`~65–75 Goose`) | Imports 3 domain-general patterns: (a) LOO-centered Rao-Blackwellized REINFORCE + Welford variance-reduction confidence gate (composing with 39C `SAVI`), (b) compacted contiguous legal-action slice (`exact 0.0` illegal mass), (c) strict discrete projection + `projection_residual` + fail-closed `--spec-lock`/`@verify::shadow` re-verification (plus 1-line `s + stop_grad(h - s)` if needed). |
| **5** | **Portable `nextafter` Outward Rounding + Outward `f64` Krawczyk Check** (`rigorous_interval.esk`, `certified_solve_pullback.esk`) | ✅ **REFINE PLAN** | Stage 40A `gfork_prism` (`0` extra LOC) & Stage 39C `linalg.goose` / Mode-A Contractive TRM (`~25 Goose`) | Uses portable `nextafter` (`fl_next_down`/`fl_next_up`) instead of ambient `fesetround` (broken across JIT/WASM/`-O3`). Rejects Eshkol's `n≤64` exact-rational 4-solve pullback (100× slower than Murray's 15-LOC `chol_vjp`); reuses 40A `nextafter` intervals for ~25-LOC outward `f64` Krawczyk residual checks (`θ = ‖I - RA‖_∞ < 1` via factored $L$, plus zero-BPTT-memory `(I - J_z)⁻¹ J_θ` sensitivity if Mode-A Contractive TRM triggers). |
| **6** | **`is_finite(rate) && rate > 0.0` Guard + Silent-Wrong / Exhaustive-Op Hygiene** (`blas_peak_calibration.h:30`, `ad_node_registry.def`, `.icc/silent-wrong-ledger.yaml`) | ✅ **MICRO-GUARD / PROCESS GATE** | `stdlib/gpu_hybrid.goose:397, 498, 545` (`~6 Goose`) + `tools/regression_watchdog.goose` (`~40 Goose`, in `Track 39B-F*`) | Live `gpu_hybrid.goose` EWMA already beats monotonic high-water `PeakCalibration` under laptop thermal throttling; ports only the 6-LOC NaN/clock-skew guard. Formalizes `SILENT-WRONG`/`VACUOUS-ASSURANCE` red-proof closure feeding `DICE*` `evidence_bundle.goose`. |

### 6.2 `v1.4.0-connection` Components Explicitly Rejected (Source-Verified)

| Rejected Component (`file:line`) | Empirical Reason Rejected for Gfork |
| :--- | :--- |
| **Generalized Ozaki Scheme II (`math.ozaki`, `ozaki_scheme.c:468-473`, `gpu_memory_cuda.cpp:363-374, 465-472, 659-667, 704-712`)** | Eshkol's *own* guards disable Ozaki-II below **`1024^3`** / `2e8` FLOPs, omit Pascal `sm_61` (GTX 1050 Ti has 0 Tensor Cores), pay **1.20–3.16 ms** fixed overhead (8 `cudaMalloc`/`cudaFree` per matmul!), and abort on exponent skew `>44` bits (tripped by GP $10^{-8}$ jitter). i9-8950HK AVX2 `f64` finishes $N=256$ Cholesky in `0.03 ms` / $N=512$ in `0.25 ms`, while TRM/RaBitQ wants FP32/INT8/4-bit `T-MAC`. *(Park alongside Metal `SF64` for future `sm_80+`/Metal FP64 demand.)* |
| **`lib/math/special.esk:119-205` (`erf`/`erfc`/`erfinv`/`normcdf`)** | **Superseded by live `stdlib/math.goose:109-302`**, which already ships faster branchless Cody rational Chebyshev `erf`/`erfc`/`erfcx` (`checkfree`) + log-space Halley `erfcinv`/`erfinv` (no underflow down to `1e-300`), vs. Eshkol's 200-iter series / 300-iter Lentz CF (10–30× slower) and cancellation-prone `0.5*(1+erf)`. *(Keep `gammainc` demand-gated at ~50 Goose LOC.)* |
| **`bench/dbsp_streaming_gradient.esk` & `lib/core/dbsp/ad.esk:18, 24, 36-46`** | Frozen-parameter theater (updating SGD weights $\theta \to \theta'$ invalidates all $N$ rows!) + mathematical bug: raw `f64` retraction is **not an Abelian group** (`+1e16 + 1.0 - 1e16 = 0.0` drift). Keep live `stdlib/gfork_views.goose` strictly exact `i64`; in Stage 40B `D-LinUCB`, update only data-only sufficient stats (`X^T X`, `X^T y`) via exact fixed-point `i128` or snapshot + `choldowndate`. |
| **Compiler-Baked ML Ops (`lib/backend/tensor*codegen*.cpp`, 14 files = `21,544+` LOC) & `lib/core/staged_value_grad.cpp` (`545` LOC)** | Violates *"OWN the vertical moat, INTEGRATE ML training at the edge"*. `staged_value_grad.cpp` is a 12-op scalar switch-case Wengert-tape interpreter (already pruned in 39C Lean); PyTorch/TRL owns heavy training while Futamura `#insert #run` owns any future tiny TRM micro-trainer at 0 C++ LOC. |
| **`lib/core/gflownet_ebm.cpp` (`683` LOC), `probability_sheaves.esk` (`1,086` LOC), `sblc.esk` (`1,046` LOC)** | `gflownet_ebm` trains tabular finite-DAG TB logits when exact $O(V+E)$ DP sits in the same file (`:274-288`); `probability_sheaves` hardcodes quoted S-expressions (`:747-753, 1046-1070`) stamping `'certified-symbolic-hoare-rule` + `'all-pass #t` without proving continuous theorems; `sblc`/`relax.esk` is hard-capped at `≤16 bits` (`:385`). |
| **`repl_jit.cpp` Sidecar Manifests (`stdlib-jit-v5-*-syms.cache`) & `function_cache.cpp` (`182` LOC)** | Needed only to avoid re-parsing multi-MB LLVM `stdlib.bc` at REPL startup (`function_cache.cpp` is just 12 cached `libc` declarations). Superseded by Gfork's live Stage 36A/38B atomic BLAKE3 CAS (`mono_obj1`, `z3fn1`, `bench1`, `tla_pass1`, `<0.2 ms` warm comptime). |
