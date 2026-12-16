# Research: The **Eshkol** Programming Language (`tsotchke/eshkol`) — Deep Dive, Architectural Critique & Gfork Synergies

> **Date**: 2026-12-16  
> **Source Reviewed**: [`tsotchke/eshkol`](https://github.com/tsotchke/eshkol) (`README.md`, `docs/breakdown/TYPE_SYSTEM.md`, `docs/reference/ad/support-matrix.md`, `ICC_CONTRACT_SURFACE.md`, `AD_TAYLOR_TOWER.md`, `AD_CAMPAIGN.md`, `lib/backend/thread_pool.cpp`, `eshkol.ai`, and ADRs `0013`, `0018`, `0027`, `0029`, `0042`, `0056`, `0058`, `0061`)  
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
