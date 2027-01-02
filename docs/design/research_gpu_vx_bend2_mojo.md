# GPU Compute & Heterogeneous Formalization for Goose: Vx, Bend2, Mojo & Existing Goose Design

**Date:** 2026-12-10
**Status:** Research note & Post-Phase-26 (Phase 27+) track proposal
**Related Goose Docs:**
- [llm_frontier.md §4.5 ("The same bodies on a GPU")](llm_frontier.md#L1473-L1585)
- [research_simd_parallel.md](research_simd_parallel.md)
- [research_vx.md](research_vx.md) | [research_vx_dst.md](research_vx_dst.md)
- [research_bend2_interaction_nets_laws.md](research_bend2_interaction_nets_laws.md)
- [research_linear_capability_types.md](research_linear_capability_types.md)
- [research_mechanical_sympathy_simd_swar_apl.md](research_mechanical_sympathy_simd_swar_apl.md)
- [gfx_compute.goose](../../test/gfx/gfx_compute.goose)

---

## 1. Local Hardware & Toolchain Verification (Tested Live on This Machine)

Real GPU compute can be developed, compiled, and differentially tested **right now on this machine** on both Windows and WSL2 with **zero external CUDA Toolkit (`nvcc`) or Vulkan SDK installation**:

| Device | Hardware Specs | Windows Host | WSL2 Ubuntu 26.04 |
|---|---|---|---|
| **Discrete GPU (Primary)** | **NVIDIA GeForce GTX 1050 Ti with Max-Q Design** (Pascal, Compute Capability **`sm_61`**, **4,096 MiB VRAM**, Driver `528.79`) | **CUDA 12.0 Driver API** (`C:\Windows\System32\nvcuda.dll`) + **Vulkan 1.3.224** (`vulkan-1.dll`, `vulkaninfo.exe`) | **`/dev/dxg` + `/usr/lib/wsl/lib/libcuda.so.1`** active (`nvidia-smi` sees GPU) + `libvulkan.so.1.4.341` |
| **Integrated GPU** | **Intel UHD Graphics 630** | **Vulkan 1.2.177** | Intel Vulkan ICD present |

**Verified local GPU compilation paths:**
1. **Goose built-in `gfx` compute (`SDL3 GPU` + `src/shaderc.h` + `cute_spirv`)**: already compiles GLSL compute shaders at Goose compile time (`embed_shader("comp", ...)`) to SPIR-V / DXIL / MSL and dispatches storage buffers, storage textures, atomics, and uniforms ([gfx_compute.goose](../../test/gfx/gfx_compute.goose)).
2. **Direct NVIDIA PTX with zero CUDA SDK**:
   - Verified live in WSL2: **Ubuntu Clang 21.1.8** (`clang --cuda-gpu-arch=sm_61 -S -O2 -x cuda -nocudalib -nocudainc --cuda-device-only`) emits clean `.version 5.0` / `.target sm_61` PTX directly to stdout.
   - **Windows WinLibs `llc`** has `nvptx` and `nvptx64` targets registered.
   - **WSL2 Zig 0.17.1** natively lists `nvptx64-cuda`, `spirv32-vulkan`, and `spirv64-vulkan` targets.
   - Because `nvcuda.dll` (Windows) and `/usr/lib/wsl/lib/libcuda.so.1` (WSL2) expose the CUDA Driver API (`cuInit`, `cuCtxCreate`, `cuMemAlloc`, `cuMemcpyHtoD`, `cuModuleLoadData`, `cuLaunchKernel`), Goose can load and run raw PTX strings via runtime `dlopen` — the exact same zero-link-dependency pattern already proven in Phase 24 for `libssl.so.3` TLS 1.3.
3. **Hardware scope notes for local testing (`sm_61`)**:
   - Great for FP32/INT32 compute, coalesced SoA bandwidth benchmarks, shared-memory tree reductions, PTX/SPIR-V lowering correctness, TLA+ GPU frontier hashing (~250M 16-byte fingerprints fit in 4 GiB VRAM), and CPU-vs-GPU bit-exact differential testing.
   - Pascal `sm_61` has no Tensor Cores (`bf16`/`fp8`/WMMA require `sm_70+`/`sm_80+`), and `f64` runs at 1/32 FP32 rate — so local benchmarks should focus on FP32/INT32/u32/byte kernels and PCIe transfer break-even points rather than Tensor Core matmul.

---

## 2. Existing Goose GPU Design & Upstream State

- **Upstream `aardappel/goose`** (checked 2026-12-10): only two branches exist (`master` and `rfc-par-for`); there is no upstream Goose-to-GPU kernel compiler branch yet.
- **What Goose already has in `src/` and `stdlib/`**:
  - `gfx` (SDL3 GPU) headless compute pipelines + compile-time GLSL→SPIR-V/DXIL/MSL via `embed_shader` ([gfx_compute.goose](../../test/gfx/gfx_compute.goose)).
  - `par for` / `simd for` structural race-free admission (`src/par.h`), `distinct` (`__restrict`), `chunk` / `chunk_at`, and deterministic tree-shaped `reduce`.
  - `soa struct` contiguous column storage, `u32 in a` index types, `linear` handles, `sealed` structs, `#if`/`#for`/`#assert`/`#requires`/`#run`, Z3 bitvector prover (`src/z3prove.h`), `checks::` compile-time rules, and `tools/tla/` model checker.
- **Key findings already established in [llm_frontier.md §4.5](llm_frontier.md#L1473-L1585) and [research_simd_parallel.md](research_simd_parallel.md)**:
  - An admitted `par for` + `abortfree` body already satisfies almost every GPU kernel restriction across CUDA, OpenCL, SYCL, WGSL, rust-gpu, Mojo, and Chapel (no heap, no pointers-in-data, no recursion, no exceptions, disjoint writes).
  - Goose's **unique differentiator** over every shipping GPU language: `abortfree` + BCE + Z3 proves **zero out-of-bounds accesses at compile time**, eliminating both runtime robustness overhead (WGSL clamping, Vulkan `VK_EXT_robustness2`, Futhark's 1.04–1.66× check flag) and silent UB/context faults (CUDA, Metal).
  - Four real mismatches to handle explicitly:
    1. **Layout (`std430` vs packed AoS)**: `soa struct` sidesteps AoS padding mismatches for the common case.
    2. **32-bit indices**: GPUs emulate `i64` (NVIDIA) or make it optional (Vulkan/WGSL); Goose kernels should index with `u32 in a` and `i32`/`u32`.
    3. **Workgroups, shared memory, barriers, atomics**: needed for fast reductions, scans, and tiled stencils beyond simple map kernels.
    4. **Float exactness**: GPU fast-math/denormal behavior must be explicitly opted into (like `mul_add`) rather than silently breaking Goose's exact float guarantee.

---

## 3. Comparative Analysis: Vx vs. Bend2 vs. Mojo vs. Goose

### 3.1 Language-by-Language Summary

1. **Vx (`vxlang.org` / `vx-lang/Vx`, arXiv `2611.32217`)**:
   - Rust + MLIR/LLVM 22 systems language targeting *"one language, every chip"* (CPUs, NVIDIA/Apple GPUs, NPUs).
   - **Core strengths**:
     - Memory placement in the type system (`Tensor<f32, [4,4], Memory::GPU_HBM>`): host dereference of device memory is a compile error (`E6003`); crossing memories requires explicit `transfer()`.
     - Compile-time **capacity admission** (`E6009`/`E6010`) checking working sets against machine memory/SMEM files (`fleet/`).
     - **Seam contracts** (`--verify-seams`, `E6004`): Z3 checks that asynchronous transfers synchronize before reads.
     - Modular Z3 contracts ("signature is the whole contract"), `--audit` / `--no-trusted-code`, and 57,950 `comptime_twins` differential tests.
   - **Weaknesses / non-fits for Goose**: 152k LOC + MLIR/LLVM 22 weight; runtime bounds checks off by default (#3791); opt-in seam verifier with narrow test coverage; heavy machine-topology solver & planned custom SMT solver.

2. **Bend2 (`bend2.dev` / `bendlang/bend` / `BendRT`)**:
   - Ground-up redesign of Bend. **Crucial architectural validation**: Bend2 **dropped Bend1's dynamic HVM interaction-net graph reduction** (which suffered pointer-chasing & cache misses on dense array workloads) and switched to **BendRT** compiling affine/functional code directly to **C, CUDA, and Metal** via `!` parallel annotations.
   - **Core strengths**:
     - Explicit mathematical specifications (`LAWS.bend`) checked against implementations to block AI/human logic bugs before merge.
     - Erased proof parameters (0 runtime cost) + single trust gate (`--verdict`).
     - Interaction-net mathematical legacy: **strong confluence (Church–Rosser)** + **disjoint active pairs** = deterministic lock-free parallelism.
   - **Weaknesses / non-fits for Goose**: Dependent types / manual proof scripts violate Goose's *"no ghost code, no lemmas"* budget; Perceus RC reuse is unnecessary in Goose's flat arena/stack model.

3. **Mojo / MAX (Modular)**:
   - MLIR-based vendor-agnostic GPU programming model (NVIDIA + AMD) competing directly with CUDA/HIP.
   - **Core strengths**:
     - Clean host orchestration via `DeviceContext` (`enqueue_create_buffer`, `enqueue_copy`, `enqueue_function`, `synchronize`).
     - **`TileTensor`** (superseding `LayoutTensor`): parametric multi-dimensional view carrying `(mut, dtype, Layout, Origin, Engine)`, `.tile[...]()`, and masked async tile copiers (`GenericToSharedAsyncTileCopier(masked=True)`) to eliminate raw `y * stride + x` math.
     - `comptime` `@parameter` kernel specialization & autotuning of block/tile dimensions across GPU architectures.
     - Ownership/borrow **`Origin`** tracking (`MutAnyOrigin`, `ImmAnyOrigin`) ensuring backing buffers outlive tensor views.
   - **Weaknesses / non-fits for Goose**: Heavy MLIR/LLVM stack; no compile-time out-of-bounds proof (relies on manual `if i < size:` guards or `UnsafePointer`); no static data-race verifier for parallel GPU writes.

### 3.2 Side-by-Side Comparison Matrix

| Dimension | **Vx** | **Bend2** | **Mojo / MAX** | **Goose (Target 80/20 Design)** |
|---|---|---|---|---|
| **Execution Model** | `spawn on(Topology::GPU)`, `unroll across(...)`, explicit `transfer()` | Fork-join `!` lowered by `BendRT` to C / CUDA / Metal | `DeviceContext` + SPMD kernels over `TileTensor` | Unified **"share immutable, own your output"**: same `par for` / `@gpu_kernel` lowered to CPU `simd`/`par`, GLSL/SPIR-V (`gfx`), or PTX (`libcuda`) |
| **Memory Placement & Layout** | `Memory::GPU_HBM` in type + `fleet/` machine files | Managed by `BendRT` (affine + RC) | `TileTensor` layouts + `AddressSpace.SHARED` | **`soa struct`** (zero `std430` padding + coalesced warp loads!) + opaque `linear GpuBuf<T>` + `SharedTile<T, N>` |
| **Bounds Safety on GPU** | Z3 contracts (runtime bounds off by default) | Dependent types + `LAWS` | Manual bounds guards + `masked=True` async copiers | **`abortfree` + BCE + Z3** proves 0 OOB at compile time → unchecked GPU loads/stores with zero robustness tax |
| **Async Sync / Race Safety** | Z3 `--verify-seams` + capacity admission | Affine/pure functional | Manual `synchronize()` / `barrier()` | Structural write disjointness (`par for` + `distinct`) + **`linear PendingCopy<T>`** seam tokens + **`tools/tla/`** protocol specs |
| **Specialization & Tuning** | Comptime + differential `comptime_twins` | Static specialization | MLIR `@parameter` + autotuning | `#run` / `#if` / `#for` / `#assert` + `const` params (0 MLIR dependency) |
| **Compiler Footprint** | 152k LOC Rust + MLIR/LLVM 22 | Custom C/CUDA/Metal emitter | Full MLIR/LLVM stack | **~600–1,500 LOC**: GLSL text into existing `embed_shader` (`cute_spirv`), plus optional PTX emitter / `clang --cuda-device-only` |

### 3.3 Explicit Adopt / Reject Decisions (80/20 Filter)

| Source | **Adopt (High ROI, Fits Goose)** | **Reject (Bloat / Non-Fit)** |
|---|---|---|
| **Vx** | 1. Typed host vs. device buffer separation (`linear GpuBuf<T>`).<br>2. Compile-time SMEM/alignment capacity admission via `#assert` + `sizeof`.<br>3. Seam contracts enforced structurally via `linear PendingCopy<T>` (0 Z3 cost).<br>4. CPU-vs-GPU differential twins (`comptime_twins` discipline). | MLIR/LLVM 22 backend; full hardware topology/route solver (`fleet/`); custom SMT solver; disabling runtime bounds by default. |
| **Bend2** | 1. Relational `@law` (`gpu_kernel(x) == cpu_spec(x)`).<br>2. Z3 monoid confluence check (associativity + identity) for deterministic GPU tree reductions.<br>3. 0-byte `sealed` witnesses (`CoalescedLayout`, `FitsSharedMem`, `Synced`).<br>4. Single `--verdict` trust gate covering GPU kernels. | Dynamic HVM interaction nets; dependent types / inductive proof scripts; Perceus reference counting. |
| **Mojo** | 1. `DeviceContext` + `TileView<T, R, C>` pure-Goose ergonomics.<br>2. `#if`/`#for`/`const` kernel tile specialization (block sizes, unrolled stencils) & optional offline build-time autotuner in `build.goose`. | MLIR stack; `UnsafePointer` manual bounds discipline; library-only unchecked parallelism. |

---

## 4. Deep Synergy With Goose's Architecture & Formalization Stack

Every piece of Goose's existing and Phase 22–26 stack composes cleanly into GPU execution with **zero new reserved keywords**:

1. **`soa struct` → Coalesced Warp Memory & `std430` Immunity:**
   - AoS structs (`struct Particle { p: float3, v: float3, m: f32 }`) both break `std430` alignment and cause strided uncoalesced GPU loads.
   - Goose's `soa struct` already splits fields into dense flat columns (`xs: f32[]`, `ys: f32[]`, ...), matching GPU coalesced access patterns naturally and allowing 1:1 buffer uploads with zero layout translation.
2. **`u32 in a` Index Types + BCE + Z3 `abortfree` → Proven Zero-Overhead GPU Indexing:**
   - 32-bit index types (`u32 in buf`) avoid emulated 64-bit GPU integer arithmetic (23–30% speedup seen in Futhark) while feeding BCE and Z3 the exact range facts needed to prove `abortfree`.
   - Any kernel with a remaining unproven bounds or division-by-zero check is rejected at compile time rather than silently corrupting GPU memory or paying `robustBufferAccess` overhead.
3. **`par for` / `reduce` + Z3 Monoid Confluence → One Body, CPU or GPU:**
   - `src/par.h` already proves write disjointness and purity for `par for` and `distinct` parameters.
   - Adding a Z3 associativity + identity check on custom reduction combiners guarantees that a 2-level GPU shared-memory warp/workgroup reduction matches CPU `par reduce` bit-for-bit on integers (and follows a deterministic tree order on opt-in floats).
4. **`linear` Handles + 0-Byte `sealed` Witnesses → Compile-Time Seam & Lifecycle Contracts:**
   - `linear GpuBuf<T>`: eliminates VRAM leaks and double-frees.
   - `linear PendingCopy<T>`: consumes the buffer handle during async host↔device DMA and returns it only via `await_copy(pending)` — **Vx's seam contract enforced structurally at 0 ms compile cost and 0 runtime bytes**.
   - `linear ComputePass`: enforces `begin_compute` / `dispatch` / `end_compute` pairing (exact same Higher RAII pattern as Phase 24's `linear ChunkPort`).
   - 0-byte `sealed` witnesses (Phase 26): `sealed struct CoalescedLayout {}`, `sealed struct UniformBarrier {}`, erased to 0 bytes in C/GLSL/PTX.
5. **`#run` + `#assert` + `checks::` + `#platform gpu` → Comptime Kernel Generation & Static Guardrails:**
   - `#run` inspects `fields<T>` on `soa struct`s to generate matching GLSL `std430` buffer bindings or PTX parameter marshaling automatically.
   - `#assert sizeof<SharedTile> <= GPU_SMEM_BYTES` enforces Vx-style hardware capacity admission at compile time.
   - `checks::` rules enforce *"every `@gpu_kernel` is `abortfree`, non-recursive, uses only 32-bit indices, and contains no `i64` division"*.
6. **`tools/tla/` Model Checking → Async DMA Pipelines & Barrier Uniformity:**
   - Model multi-stream double-buffered host↔GPU ring buffers (`gpu_stream.tla`) to prove absence of DMA/compute races and deadlocks.
   - Model workgroup barrier control flow to verify **barrier uniformity** (catching divergent-branch barrier deadlocks before driver execution).
7. **High-Value Dogfooding Targets in This Repo:**
   - **`tools/tla/` GPU Frontier Accelerator**: batch-hash & deduplicate `soa` BFS state frontiers on GPU (GTX 1050 Ti's 4 GiB VRAM holds ~250M 16-byte state fingerprints).
   - **Data/Compute Benchmarks (`bench/`)**: `mandelbrot`, `blur`, `saxpy`, `nbody`, `fft`, and columnar `soa` filter/scan pipelines with automated CPU (`simd`/`par`) vs. GPU differential testing and end-to-end PCIe break-even measurements.

---

## 5. Practical Staged Path (Post-Phase-26 / Phase 27+ GPU Track)

All three stages below are **self-contained, zero-new-keywords, and directly testable on this machine's GTX 1050 Ti (Windows & WSL2)**:

### Stage G1 — Safe GPU Host Runtime & Dual Backend (`stdlib/gpu.goose`, ~250–350 LOC, 0 compiler changes)
- **Deliverables:**
  - `stdlib/gpu.goose`: `DeviceContext`, `linear GpuBuf<T>`, `linear PendingCopy<T>` (structural seam contract), `linear ComputePass`, `TileView<T>`, `#assert` SMEM/uniform layout validation.
  - **Backend A (Portable Vulkan/D3D12/Metal)**: thin wrapper over existing `gfx` (`embed_shader("comp", ...)`).
  - **Backend B (Zero-SDK NVIDIA PTX)**: runtime `dlopen("nvcuda.dll" / "libcuda.so.1")` loader executing PTX via `cuModuleLoadData` + `cuLaunchKernel` (tested on Windows + WSL2 GTX 1050 Ti).
  - Formal model `docs/design/gpu_stream.tla` checked in `tla_ci` verifying async double-buffered DMA + fence safety.
- **Exit gate:** `saxpy`, `blur`, and `mandelbrot` execute on both `gfx` Vulkan and `libcuda` PTX backends on the GTX 1050 Ti with 0 leaks (`linear` compile-fail tests for unawaited `PendingCopy` & dropped `GpuBuf`) and bit-exact agreement with CPU `par for`.

### Stage G2 — Proven `abortfree` Goose-to-GLSL/PTX Kernel Lowering (~400–800 LOC)
- **Deliverables:**
  - Admit `@gpu_kernel` / `gpu for` over `par for`-admitted, `abortfree`, non-recursive bodies operating on `soa struct` columns and `u32 in a` indices.
  - Lower directly to GLSL (piped into existing `src/shaderc.h` / `cute_spirv` for SPIR-V/DXIL/MSL) and/or CUDA-C/PTX (via `clang --cuda-gpu-arch=... -nocudalib -nocudainc --cuda-device-only` or direct PTX emission).
  - Integrate with `checks::` (reject non-`abortfree`, recursive, or unproven-bounds kernels) and `--verdict` (report GPU kernels proven OOB-free).
  - Differential test suite (`test/gpu_twins_verify.goose`): every kernel runs on CPU `par for` and GPU GTX 1050 Ti and checks bit-exact integer / bounded-ULP float equivalence.
- **Exit gate:** Zero manual GLSL/PTX required for map & stencil kernels; compiler rejects any kernel with an unproven OOB index; measured CPU-vs-GPU speedup & PCIe break-even table published in `bench/`.

### Stage G3 — Workgroups, `SharedTile<T, N>` & Z3-Verified Monoid `gpu reduce` (~400 LOC)
- **Deliverables:**
  - `SharedTile<T, N>` (workgroup shared memory with compile-time `#assert` capacity admission & Z3 bounds elimination) + uniform `workgroup_barrier()`.
  - Z3 monoid confluence check (associativity + identity) enabling deterministic two-level warp/workgroup tree reductions (`reduce +`, `min`, `max`, custom pure combiners).
  - Dogfood prototype: GPU-accelerated `soa` columnar filter/scan and/or `tools/tla/` batch state-fingerprint hashing on the GTX 1050 Ti.
- **Exit gate:** Z3 rejects non-associative/bad-identity custom `gpu reduce` combiners at compile time; GPU `reduce` matches CPU `par reduce` bit-for-bit across all sizes (including non-power-of-two tails); end-to-end throughput & memory numbers measured on GTX 1050 Ti.
