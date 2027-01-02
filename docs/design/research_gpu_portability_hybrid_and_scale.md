# GPU Portability, Hybrid CPU+GPU Compute & Multi-Device Scalability for Gfork

> [!NOTE]
> **Implementation Feedback (`HEAD 8ee2abb8`, 2026-12-21)**: Zero-SDK CUDA + Vulkan (`packages/vk_rt/`) + UMA `gpu_hybrid` `WorkDeque` + SMEM Top-K/GroupBy/4b-LUT + `dual_gpu_filter_sum_u32` all shipped (`36C`, `43B`). Follow-up bare-metal audit ([`research_distributed_compute_and_demos.md`](research_distributed_compute_and_demos.md), **`CP-147`**) uncovered 3 multi-GPU/overlap ceilings: (1) `gpu::upload_slice:1057` calls `stream_sync` synchronously & `vk_rt.c:918` blocks in `vkWaitForFences` on 1 staging buffer; (2) `dual_gpu_filter_sum_u32:757-879` reloads PTX/SPIR-V & reallocs 8 VRAM buffers per call with static `split_pct_a`; (3) `runtime_os.h:3820` lacks NUMA-local allocation. Scheduled cleanly into **`44D`** (dual-stream N-GPU `WorkDeque` + CUDA P2P / Vulkan async transfer queue beside compressed NVMe→GPU SMEM) and **`47A`** (`os::alloc_huge_numa`).

> **Date**: 2026-12-15 *(Trio + Pragmatic Balance Judge Converged Blueprint)*  
> **Status**: Post-Phase-34 Research & Architecture Blueprint (feeds **Stage 35B**, **Stage 36C**, and demand-gated **Post-36** packages; builds beyond [research_gpu_vx_bend2_mojo.md](research_gpu_vx_bend2_mojo.md))  
> **Live Reference**: [docs/gfork_gpu.md](../gfork_gpu.md) · [docs/benchmarks.md §5](../benchmarks.md#5-verified-gpu-compute--live-gtx-1050-ti-sm_61-benchgpureadmemd) · [docs/design/gpu_stream.tla](gpu_stream.tla)

---

## 1. Live Ground-Truth Audit (`e:\Dev\goose` + Host `vulkaninfo`)

### 1.1 Compiler & Runtime Ceilings Today
- **`src/gpu_emit.h` (2,063 LOC) & `src/par.h` (~980 LOC GPU checker)**:
  - `PtxEmitter` (~1,400 LOC) covers `bool`, `f32`, `u8..u64`, `i8..i64`, unit enums (1B/2B), `soa struct` slices, `SharedTile`, 32/64-bit atomics, warp collectives (`warp_ballot`/`warp_lane`/`warp_alloc_u32`), branchless `setp`/`selp` `match`, helper inlining, and Z3-proved `@monoid(id)` reductions (`gpu_reduce_ptx`).
  - Hardcoded PTX ceilings: `.version 6.0` / `.target sm_61` (`gpu_emit.h:1375`), `.param .u32` slice lengths (`<= 4.29B` elements, `L1423`), and hardcoded warp width `32` (`par.h:1145`, `gpu_emit.h:1069, 1087, 1100`).
  - `GlslEmitter` (~425 LOC) supports 32-bit `f32`/`u32`/`i32` scalars/SSBOs/`SharedTile` only — no atomics, no warp ops, no `match`/helpers, no `@monoid` reduce.
- **Vendored `third_party/cute_spirv/cute_spirv.h` & `src/shaderc.c` (325 LOC)**:
  - Already emits **SPIR-V 1.3 + MSL + HLSL + unused `emit_wgsl`** (`GSHD` v1 `gs_gfx_blob_header`) and already supports 32-bit atomics (`atomicAdd`/`Or`/`CompSwap`), `bitCount`/`findLSB`/`findMSB`, `shared`, and `barrier()`.
  - **Hard `cute_spirv` walls**: no `u64`/`i64` (`OpCapability Int64`), no 64-bit atomics, no `f64`, and no subgroup ops (`OpGroupNonUniform*`).
- **`packages/cuda_rt/src/cuda_rt.c` (539 LOC) & `stdlib/gpu.goose` (519 LOC)**:
  - Zero-SDK `LoadLibraryA("nvcuda.dll")` / `dlopen("libcuda.so.1")` works cleanly on Windows, WSL2, and Linux (including ARM64!).
  - **Four concrete ceilings**: (1) allocates/frees pinned staging (`cuMemAllocHost_v2`/`cuMemFreeHost`) on *every* async transfer (`L384–L463`); (2) discrete-only `cuMemAlloc_v2` (no UMA `cuMemAllocManaged`/`DEVICEMAP`); (3) no per-thread `cuCtxSetCurrent` multi-GPU guard; (4) 32-arg launch cap (`L525`); plus `stdlib/gpu.goose` hard-imports `cuda_rt` with no Vulkan or CPU-emulation host runtime.

### 1.2 Live Local Dual-GPU `vulkaninfo` Reality (Important Portability Proof Point!)
Queried live on this exact Windows 11 development host:
- **GPU0 — Intel UHD Graphics 630** (Vulkan `1.2.177`): `shaderInt64 = true`, `shaderInt16 = true`, `VK_EXT_subgroup_size_control = true` (`min=8, max=32`), `memoryTypes` includes `0x0007` (`DEVICE_LOCAL|HOST_VISIBLE|HOST_COHERENT`) and `0x000f` (`+HOST_CACHED` — **true zero-copy coherent UMA**), **but `shaderBufferInt64Atomics = false`!**
- **GPU1 — NVIDIA GTX 1050 Ti** (Vulkan `1.3.224` + CUDA `12.0`): `shaderInt64 = true`, `shaderBufferInt64Atomics = true`, `min/maxSubgroupSize = 32`.

---

## 2. Hardware Tiers & Workload Fit (iGPUs, dGPUs, UMA Superchips, Cloud & ASICs)

| Hardware Tier | Memory & Driver Physics | Gfork Workloads That **WIN** | Workloads That **STAY on CPU** |
| --- | --- | --- | --- |
| **Tier 1: Integrated GPUs** *(Intel UHD 630 / Iris Xe / Arc, AMD Radeon 780M/890M & **Strix Halo**, Apple M1–M4)* | Shared DRAM (`40–256+ GB/s`), **0 µs PCIe copy**, `~10–30 µs` dispatch | Ad-hoc single-pass `GforkColumns` scans/filters/SMEM-DFA/`@monoid` (`>= 16–32` morsels); `GforkSearch` 1b/4b RaBitQ (`bitCount`, `>= 50k` vecs); laptop/CI `gpu_vopr` & medium `gpu_bfs` with zero NVIDIA GPU | OLTP (`GforkKV`, `GforkRecords`, `GforkLedger`), `< 64 KiB` batches, `< 2%` selectivity index bypasses, branchy parsers (`gjq`/`ggrep`/`zstd`/`brotli`) |
| **Tier 2: Discrete & Cloud GPUs** *(GTX 1050 Ti / RTX 4090 / L40S / H100 / B200 / AMD MI300X)* | Dedicated GDDR/HBM (`112–8,000 GB/s`), PCIe (`11–50 GB/s`) | VRAM-resident `GpuColCache`, resident `GforkSearch` RaBitQ (10M–100M+ vecs: **540M–16B vec/s**), `gpu_bfs` (**95M–1B+ states/s**), `gpu_vopr` (**5B–100B+ trans/s**), double-buffered NVMe→VRAM streaming | Single-pass uncached simple scans (`SELECT SUM(x)` on cold RAM — PCIe loses to DDR5 CPU!) |
| **Tier 3: High-BW Coherent UMA Superchips** *(NVIDIA **DGX Spark GB10** 128 GB / 273 GB/s + 200GbE ConnectX-7, **Apple M4 Max/Ultra** 546–800 GB/s, **AMD Strix Halo** 128 GB / 256 GB/s)* | **128–512 GB unified coherent RAM**, **0 PCIe copy**, hardware cache coherence | Everything in Tiers 1 + 2 at massive scale with 0 eviction thrashing: 500M+ RaBitQ vecs, 100+ GB shared CPU+GPU `GforkColumns` scans, multi-billion-state `gpu_bfs` | `< 50 µs` OLTP & tiny `< 16`-morsel queries |
| **Cloud AMD CDNA (`MI300X`/`MI325X`)** | Compute-only ROCm containers ship `libamdhip64`/`libhiprtc`, **no Vulkan ICD**, wavefront = **64** | Demand-gated `HipEmitter` (~350 C++) + `packages/hip_rt/` (`dlopen` `libhiprtc`, ~450 C) **only when MI300X CI runner exists** | Never ship untested dead backends |
| **Apache Spark / Ray / DuckDB / Polars** | Columnar Arrow/Parquet ecosystem (Spark RAPIDS wins via zero-serde Arrow + Parquet) | **Zero-ETL Parquet + Arrow C Data Interface** (Stages 35A/36C) + optional `packages/gfork_arrow_flight/` later | **Never** build a JVM bridge or distributed Spark shuffle clone in Goose |
| **Specialized AI Chips & Client NPUs** *(Google TPU, AWS Trainium/Inferentia, Groq LPU, Cerebras, Intel NPU, AMD XDNA, Apple ANE)* | Non-SIMT VLIW / systolic / cycle-scheduled SRAM dataflow behind closed vendor compilers | **Edge interop only** (Arrow/Parquet or `dlopen` ONNX/CoreML if ever needed) | **Permanent HARD REJECT** for native compiler backends in `src/gpu_emit.h` |

---

## 3. 2025–2026 Languages & Academic Papers Synthesis

### 3.1 Heterogeneous Languages Compared
- **Mojo / MAX (Modular)**: MLIR-based `DeviceContext` + **`TileTensor`** (CuTe-inspired coordinate layouts + `Origin` lifetimes) + `@parameter` autotuning targeting NVIDIA (incl. Blackwell & DGX Spark), AMD MI300X, Apple Metal (AIR 2.7), and community Intel Arc (SPIR-V + Level Zero). **Where "write once" breaks**: warp/wavefront 16/32/64 leaks (`u32` vs `u64` ballots), `@parameter if is_nvidia_gpu()` branch proliferation, heavy MLIR stack, **no compile-time OOB proof** and **no static GPU data-race proof**.
- **Vx (`vxlang.org`, arXiv `2611.32217`)**: 152k LOC Rust + MLIR/LLVM 22; memory placement in types (`Memory::GPU_HBM`), `fleet/<sku>.vx` static capacity admission, Z3 `--verify-seams`. **Overreaches**: baking static node topologies into types breaks on elastic clusters & adds UMA `transfer()` ceremony; runtime bounds checks off by default (`#3791`).
- **Bend2 (`BendRT`, `LAWS.bend`)**: **Crucial historical lesson** — Bend2 **abandoned Bend1's HVM interaction-net graph reduction** because heap-allocated graph nodes caused allocator pressure, pointer chasing, and zero SIMD vectorization. Switched to direct affine/fork-join C/CUDA/Metal codegen (`BendRT`) + erased formal laws (`LAWS.bend`) + `--verdict`. Validates Gfork's core bet: explicit data-parallelism + flat `soa` + `linear` ownership + erased verification.
- **Adjacent Benchmarks**:
  - **CubeCL** (Rust `#[cube]`): 4 orthogonal axes (`Vector × Plane × Cube × Grid`) across CUDA/HIP/Metal/SPIR-V/WGSL/CPU SIMD — teaches width-agnostic **`Plane`/subgroup** thinking.
  - **Halide (PLDI '13) & Exo 2 (ASPLOS '25)**: Algorithm-vs-schedule separation + user-extensible schedules outside the compiler — maps cleanly to Gfork's `#comptime` configs (`SharedTile`, tile sizes, `#for` unrolling) and **`Stage 44D` `tools/tune.goose` (`struct Schedule` + `@law::equiv("ref_kernel")`, `0` C++; see [`research_agda_and_peer_pl_synergies.md`](research_agda_and_peer_pl_synergies.md))**.
  - **Futhark & Slang**: Futhark's stream fusion fits Stage 35B `egraph` `#query`; Slang validates typed static specialization over preprocessor `#ifdef` soup.

### 3.2 Foundational & 2024–2026 Systems Papers
1. **Portability**:
   - **Pennycook, Sewall & Lee (P3HPC '16 / FGCS '19)**: Harmonic-mean performance portability metric $\Phi(a, p, H) = \frac{|H|}{\sum_{i \in H} 1/e_i}$ (collapses to 0 if any platform in $H$ is unsupported). Adopted as a lightweight ~20-LOC analytical metric in `bench/gpu/` (not a flaky thermal CI failure gate).
   - **Kokkos / RAJA**: Orthogonal Execution × Memory Spaces; **Khronos 2025–2026 convergence**: Vulkan 1.4 Subgroups + `VK_KHR_cooperative_matrix` + AMD ROCm 7.x `amdgcnspirv`.
2. **Hybrid CPU+GPU & Unified Memory Co-Execution**:
   - **StarPU (Augonnet et al.)**: Multi-implementation codelets + calibrated `dmda` (Earliest Finish Time = exec + transfer).
   - **Legion & Realm (Bauer et al., SC '12)**: Logical regions + static privileges (`READ`/`WRITE`/`REDUCE`) — already encoded statically in Gfork by `const` slices + `distinct` + `@monoid` + `linear PendingUpload/Download`!
   - **UMA Co-Execution & Coherence Rules (FinePar, Apple M4, Strix Halo, DGX Spark GB10)**: CPU+GPU co-execution collapses under page-fault thrashing & cache-coherence ping-pong if both touch the same cache lines/pages concurrently → enforce frozen `const` inputs, disjoint `>= 128 B`-aligned outputs, and coarse morsel-level handoffs.
   - **Hybrid DB Analytics**: **Morsel-Driven Parallelism (Leis, SIGMOD '14)** → **HetExchange (VLDB '19)**, **Crystal (SIGMOD '20)**, **Sirius / DuckDB-GPU (2025–2026)**: CPU runs irregular parsing/skewed joins while GPU saturates dense columnar scans/hash-probes/RaBitQ on the **same 2,048-row columnar morsels**.
   - **Merrill–Garland Decoupled Look-Back Scan (2016)**: Single-pass scan — **portability deadlock hazard** on Intel iGPUs, Metal, and WebGPU due to missing inter-block forward-progress guarantees. Use deadlock-free **2-pass `reduce-then-scan`** whenever prefix scan is needed.
3. **Scalability**: Double-buffered NVMe (`DirectIoRing`) → Pinned Pool → VRAM streaming (`gpu_stream.tla`), `cuCascade`-style out-of-core spill (`gfork_ckpt` in `gpu_bfs.goose`), NVLink / ConnectX-7 200GbE / UCX / NCCL, and Arrow/Parquet zero-copy exchange.

---

## 4. Converged Architecture (Balance Judge Rulings on 4 Tensions)

### 4.1 Tension #1 — Portable IR: Strict 2-Step Path (`Step 1 = GO`, `Step 2 = Trigger-Gated DEFER`)
- **Step 1 (Stage 36C, ~240 LOC C++ + ~550 LOC C)**: Upgrade existing `GlslEmitter` → vendored `cute_spirv` (32-bit atomics with statement-level result hoisting, `bitCount` for `popcount_u32`, `match`/helpers, `@monoid` workgroup tree reductions, and workgroup-shared `warp_alloc_u32` needing **zero** subgroup extensions!) + zero-SDK **`packages/vk_rt/`** (`dlopen("vulkan-1.dll" / "libvulkan.so.1" / "libMoltenVK.dylib")`).
  - Covers **100% of 32-bit `GforkColumns` OLAP, `GforkSearch` 1b/4b RaBitQ (`bitCount`), `SMEM-DFA`, `SharedTile` sorts**, and runs immediately on **Intel UHD 630 UMA + GTX 1050 Ti + AMD + macOS (MoltenVK)** while preserving free MSL/HLSL/WGSL emission.
  - **Why defer Step 2 (`SpirvEmitter`, ~1,100 LOC C++)**: Intel UHD 630, Apple M1/M2, and WebGPU all lack 64-bit hardware atomics anyway! Zero throwaway work: `packages/vk_rt/` consumes standard SPIR-V, so Step 2 drops in seamlessly *only* if a real non-NVIDIA workload hits an `Int64Atomics` or `VK_KHR_cooperative_matrix` wall.

### 4.2 Tension #2 — UMA Zero-Copy API: Runtime `MemoryTier` + `linear HostView<T>` (`GO`)
Reject viral comptime `DeviceContext<M>` generic proliferation. Probe hardware **once** in `gpu::open()`:
```goose
enum MemoryTier : u8 {
    Discrete,        // Separate VRAM + pooled pinned staging DMA (GTX/RTX/H100 PCIe)
    UnifiedZeroCopy, // Shared physical RAM, explicit cache flush/invalidate (non-coherent iGPU)
    UnifiedCoherent, // Shared coherent RAM, 0-copy CPU/GPU access (DGX Spark GB10, Apple M1–M4, Strix Halo, Intel coherent iGPU)
}
```
Add zero-copy linear borrow seam on `stdlib/gpu.goose` (Axiom A1, 0 new keywords, 1 portable binary):
- `gpu::alloc_shared<T>(ctx, n) -> linear GpuBuf<T>, bool` (maps `DEVICE_LOCAL | HOST_VISIBLE` on Vulkan UMA or `cuMemAllocManaged`/`DEVICEMAP` on CUDA UMA; transparent discrete fallback).
- `gpu::acquire_host<T>(ctx, buf: linear GpuBuf<T>) -> linear HostView<T>` (consumes `GpuBuf<T>` so concurrent GPU dispatch is **unrepresentable at compile time** — statically eliminating UMA cache-coherence ping-pong! Yields a zero-copy `T[:]` view on UMA after optional cache-invalidate, or D2H on discrete).
- `gpu::release_to_gpu<T>(ctx, view: linear HostView<T>) -> linear GpuBuf<T>, Synced` (flushes non-coherent UMA or uploads on discrete, restoring GPU ownership; refines `gpu_stream.tla` with 0 weakened invariants).

### 4.3 Tension #3 — Pure-Goose Hybrid Scheduler (`stdlib/gpu_hybrid.goose`, ~220 LOC)
Over immutable 2,048-row `GforkColumns` `soa` morsels `[0..M-1]`:
- **50 ns bypass gate**: if `!ctx.ok` or `M < min_gpu_morsels` (`16` on UMA, `64` on discrete) → direct CPU `par for` (0% tax).
- **Double-ended `#align(128)` `CachePadded<u64>` work-stealing**: CPU AVX2/NEON workers claim 1–4 morsels from `head`; 1 GPU feeder claims EWMA-sized batches (`B_gpu` shrunk near convergence to prevent tail stragglers; auto-backs off if `gpu_mpms < 0.25 * cpu_mpms`) from `tail` — zero-copy on UMA, double-buffered async DMA on discrete.
- **Exact deterministic merge**: folds CPU + GPU partials with the Z3-proved `@monoid` combiner, modeled by `gpu_hybrid.tla` (~80 LOC).

### 4.4 Master GO / DEFER / REJECT Decision Table & Phased Budget
*(Net core compiler C++ across Stage 35B + Stage 36C: **~255 LOC**, **0 new keywords**, **0 new CLI flags**, **0 touches to Stages 34C/35A/35C/36A/36B/37–39**.)*

| Proposal | Verdict | Phase | Est. LOC | Notes / Guardrails |
| --- | :---: | --- | ---: | --- |
| Live `docs/gfork_gpu.md` + `index.md`/`stdlib.md` links + `bench/gpu/README.md` fix | **GO** | **Done Now** | Docs | Strictly shipped reality only |
| `cuda_rt.c` bounded pinned staging pool (64 MiB cap), `cuCtxSetCurrent` multi-GPU guard, lift 32-arg cap, UMA attr probe | **GO** | **Stage 35B** | ~120 C | Eliminates per-transfer `cuMemAllocHost_v2` bottleneck; bounds host RAM |
| Runtime `MemoryTier` + `linear HostView<T>` + `Backend.CpuEmu` (`GOOSE_GPU_BACKEND=emu`) + remove `% 32` hardcode (`par.h:1145`) | **GO** | **Stage 35B** | ~15 C++ / ~190 Goose | 1 binary for PCIe + UMA; GPU-less CI; 0 new CLI flags |
| Step 1 Vulkan: `GlslEmitter` → `cute_spirv` (32b atomics w/ result hoisting, `bitCount`, `match`/helpers, `@monoid`, SMEM `warp_alloc_u32`) + zero-SDK `packages/vk_rt/` (UMA-aware) + `gpu_bundle(fn)` | **GO** | **Stage 36C** | ~240 C++ / ~550 C / ~40 Goose | Tested live on Intel UHD 630 UMA + GTX 1050 Ti + MoltenVK |
| `stdlib/gpu_hybrid.goose` + `gpu_hybrid.tla` + NVMe `DirectIoRing`→VRAM streaming + static multi-GPU sharding + Pennycook $\Phi$ bench table | **GO** | **Stage 36C** | ~310 Goose / ~80 TLA | Unifies 35C `DirectIoRing` + 35B pinned pool + 36C Zero-ETL Parquet/GPU |
| Step 2 Direct `SpirvEmitter` (`Int64Atomics`/`OpGroupNonUniform*`/`VK_KHR_cooperative_matrix`), `packages/metal_rt/`, `HipEmitter`+`packages/hip_rt/` (MI300X), PTX `sm_80`/`u64`-len, `packages/gfork_arrow_flight/`, portable 2-pass `gpu::scan` | **DEFER** | **Post-36 (Trigger-Gated)** | Opt-in `packages/` | Zero untested dead backends; drop cleanly into `vk_rt`/`gpu.goose` when triggered |
| Comptime `DeviceContext<M>`, Vx `fleet/` solver, Merrill–Garland look-back scan, Exo-2/CubeCL IR / MLIR-LLVM, StarPU/Legion/NCCL C++ runtimes, Bend1 HVM, native TPU/Trainium/Groq/Cerebras/NPU backends | **REJECT** | **Permanent** | — | Preserves 5-Axiom Core, 1-binary portability & zero bloat |

---

## 5. Post-36C Deep Audit — GPU & Apple Metal Safety, Liveness, Mechanical Sympathy & Cross-Feature Synergies (2026-12-16 Fresh 3-Agent Trio)

> Audited live `src/par.h`, `src/gpu_emit.h`, `src/shaderc.c`, `third_party/cute_spirv/cute_spirv.h`, `src/runtime/runtime_os.h`, `packages/{vk_rt,cuda_rt}/`, `stdlib/gpu*.goose`, and `docs/design/gpu_{stream,hybrid}.{tla,cfg}` via an independent **Frontier / Pragmatic / Scrutinizer** trio. Materialized as **`Track 37C-GPU`** in [future_plan_phases37_plus.md](future_plan_phases37_plus.md).

### 5.1 Pass 1 vs. Trio Judge Rulings (Prevented Bugs & Bloat)
| Proposal | Trio Verdict | Live Code Proof (`file:line`) |
| --- | :---: | --- |
| **`packages/metal_rt/`** (`dlopen` + raw C `objc_msgSend`) | **DEFER `metal_rt` (trigger-gated on real Apple Silicon CI) → DO 4 Metal-readiness fixes NOW** | Violates *"never ship untested dead backends"* (`L37, L105`; `.github/workflows/ci.yml:48` virtualized macOS has `MTLCreateSystemDefaultDevice() == nil`); uncast `objc_msgSend` w/ by-value `MTLSize`/`NSRange` + missing autorelease pool is an ARM64/x86_64 ABI landmine. **Do NOW (~70 LOC, 100% testable today)**: (1) 10-LOC macOS 16 KiB `mmap` fix (`src/runtime/runtime_os.h:3726-3743`), (2) fix `cute_spirv` MSL/SPIR-V double-barrier, (3) enforce 32 KiB SMEM + 31-buffer check, (4) fix missing `VK_KHR_portability_subset` on MoltenVK (`vk_rt.c:827-833`) + MSL codegen unit test (`main0`, UBO=`buffer(0)` → RO → RW). |
| **Auto-vectorizing `ld.global.v4` / `uvec4` in `src/gpu_emit.h`** | **REJECT general auto-vec → SAFE `ld.global.nc.` + `restrict`** | PTX `ld.global.v4.u32` hardware-traps on non-16B addresses; breaks `VerifyGpuAbortFree` (`gpu_emit.h:11-159`) on `n % 4 != 0` tails & GLSL `std430` scalar ABI. Emit `ld.global.nc.` on `const` slices in `PtxEmitter` + `restrict` on GLSL SSBOs (~15 LOC, 0 UB); confine 4× unroll / runtime `(ptr & 15) == 0` `v4` + tail strictly to `EmitMonoidReduce`. |
| **`vk_rt.c` manual `barrier: bool` opt-out** | **REJECT → Automatic RAW+WAW+WAR Inference (~20 LOC)** | Manual `barrier = false` invites silent GPU races. Track `written[64]` (RAW/WAW) **and** `read[64]` (WAR!) inside `VkPassObj` from `ro_bufs`/`rw_bufs` (`vk_rt.c:1253-1255`) → automatic race-free barrier elision with **0 API changes**. |
| **`vk_rt.c` `VkPassSlot` pool + `VkPipelineCache`** | **KEEP w/ UAF & Concurrency Guardrails** | `vk_rt.c:1201-1251` currently runs `vkCreateBuffer`+`vkAllocateMemory` (64 KiB) + `vkCreateDescriptorPool`/`Fence`/`QueryPool` on *every* pass (`50–300 µs` → `<2 µs`). Use 8-slot pool + heap fallback for double-buffered passes, load `ResetFences`/`ResetDescriptorPool`/`ResetCommandBuffer`, **never** recycle slot unless `WaitForFences == VK_SUCCESS`, and drain in `goose_vk_ctx_close`. |
| **Reduction barriers (`gpu_hybrid`/`gpu_col`/`EmitMonoidReduceGlsl`)** | **SPLIT: PTX `17→1` & `144→8` NOW / REJECT GLSL subgroup** | `src/par.h:974` requires 2 barriers/step in `gpu_hybrid`/`gpu_col` (never weaken globally — `k_tile_sort256_u32` has a real WAR race!), and `cute_spirv.h` has **0%** `OpGroupNonUniform*` + Intel UHD 630 has variable subgroup size `8..32`. Use `warp_shfl_xor` in PTX `gpu_col.goose` (`17→1` / `144→8` barriers, 0 compiler LOC) + PTX `EmitMonoidReduce` warp tail (`9→4`); fixing `cute_spirv`'s double-barrier immediately cuts Metal barriers **2×** (`34→17`)! |

### 5.2 Live Safety & Liveness Bugs Uncovered (Must Close in `Track 37C-GPU`)
1. **`src/par.h:885-906,1262-1317` — `LoopExpr` (`loop {}`) omitted from `JudgeGpuKernel`**: Bypasses barrier-divergence and 2-pass SMEM back-edge checks (including TRE-synthesized loops!).
2. **`src/par.h` + `VerifyGpuAbortFree` — LBE Forward-Progress Deadlock Hole**: `while gpu::atomic_load_u64(flag, 0) == 0 {}` passes today and hard-hangs Apple Silicon, Intel UHD 630, and WebGPU. Add ~30-LOC **Static LBE Spin-Wait Ban** rejecting `while`/`loop` conditioned on `IsGpuAtomic` (unless CUDA-only `allow_spin: true`).
3. **Uniformity & Indexing Tightening (`src/par.h:608,778-910`, `src/gpu_emit.h:2714-2743`)**: Latch `ctrl_var++` on divergent `return` so post-return assignments stay tainted varying; treat non-`const` buffer loads as varying (100% WGSL uniformity parity for Stage 39A `WgslEmitter`); validate `gid_x < width` on `IK_GID_2D` & host `gy == 1 && gz == 1` for 1D kernels; enforce **32 KiB portable SMEM cap** (counting `warp_alloc_u32`'s +8B) + 31-buffer Metal check; stamp 1-bit `FLAG_PURE_ELEMENTWISE` so Metal only uses non-uniform `dispatchThreads:` on barrier/collective-free kernels.
4. **Infinite Fence/Stream Wait & TDR Process Crash (`vk_rt.c:742,1382`, `cuda_rt.c:527,550,721`, `gpu.goose:1254,1262`)**: Replace `~0ULL` waits & hard `assert(ms >= 0.0)` with bounded timeouts (`1500 ms` default) + recoverable `DeviceStatus::{Ok, Timeout, DeviceLost}` on `try_await_compute` so `gpu_hybrid` permanently latches `backoff = true` and finishes 100% of remaining morsels on CPU AVX2.
5. **Vulkan Sync, Portability & Lifetime Bugs (`vk_rt.c:547-551,827-833,868-878,953-1056,1346-1350,1395`)**: Sync in-flight passes before UMA `b->mapped` CPU `memcpy`; add missing `SHADER_WRITE -> TRANSFER_READ` (`VK_STAGE_TRANSFER_BIT`) and `TRANSFER_WRITE -> HOST_READ` barriers on discrete readbacks; enable mandatory `"VK_KHR_portability_subset"` device extension on MoltenVK; mask `ts[1] - ts[0]` by `c->ts_bits` (36-bit Intel wraparound); add `VkCtxObj` `live_children` refcount + mutex protecting `cpool`/`queue`/`stage`.
6. **CUDA Multi-GPU & Host Wrapper Bugs (`cuda_rt.c:167-305,492-508`, `gpu.goose:89-147,670-693`, `gpu_hybrid.goose:289,311,365,407,483`)**: Fix cross-context staging eviction starvation, context-less `cuMemFreeHost` leak, and `g_tls_ctx` desync on `ctx_close`; fix fake-zero-copy CUDA UMA `host_read_*` & unsynchronized `g_emu_*`; fix `gpu_hybrid` per-call re-JIT, sync upload stall, EWMA double-count (`gdt = g_upload_ms + kms + g_finish_ms`), and `dual_gpu` OOM `assert`.
7. **`cute_spirv` Double-Barrier Bug (`gpu_emit.h:2270,2807`, `cute_spirv.h:10230,4426`)**: `memoryBarrierShared(); barrier();` lowers to **2× `threadgroup_barrier` on MSL** AND a redundant **Device-scope** `OpMemoryBarrier(dev, 0x108)` on SPIR-V; emit `barrier()` alone.
8. **TLA+ Temporal Liveness Closure (`gpu_stream.cfg`, `gpu_hybrid.cfg`)**: Add weak fairness (`WF_vars`) + `GpuTimeout`/`DeviceLost` recovery transitions proving `<>IdleDone` and `<>AllCompleted` (zero orphaned linear handles or lost morsels even under Windows 2 s WDDM TDR / macOS watchdog kills).

### 5.3 Multiplicative Cross-Feature Synergies
- **Unified 3-Backend Zero-Copy `PageBuf<T>` / `SharedPage<T>` → GPU Bridge**: Fixing `src/runtime/runtime_os.h:3726-3743` (`gs_os_alloc_huge` to use `mmap` rounded to `sysconf(_SC_PAGESIZE)` = 16 KiB on macOS ARM64 instead of `calloc`) unlocks 0-copy `os::read_file`/`s3_dr`/Parquet → `SharedPage<T>` → Axiom A1 `linear GpuMappedPage<T>` / `GpuSharedRo<T>` across **Metal** (`newBufferWithBytesNoCopy`), **Vulkan** (`VK_EXT_external_memory_host`), and **CUDA** (`cuMemHostRegister` / UMA direct ptr) — directly feeding `GpuColCache`, `gpu_hybrid`, and Stage 39A `GforkSearch` (`AtomicSnap<SharedPage<RaBitQSeg>>`) with **0 `memcpy`**.
- **Perfetto GPU Timeline + `goose bench --gpu` + Stage 39C `MF-MOBO`**: Wire `VkQueryPool` timestamps, `cuEventElapsedTime`, `cuFuncGetAttribute` occupancy, and future Metal `GPUStartTime`/`GPUEndTime` into `trace_ir::emit_chrome_trace` (`pid="GPU"` track aligned with CPU `par for`) + `goose bench --gpu` (`gpu_ms`, `host_overhead_us`, `achieved GB/s`, Pennycook $\Phi$) → Stage 39C `MF-MOBO` GPU schedule autotuning (`block_x`, `SharedTile` bank-padding `[32][33]`, `EmitMonoidReduce` unroll, `min_gpu_morsels`).

### 5.4 Two-Track Execution Split (Zero Untested Dead Code)
- **Track 37C-GPU (Immediate — 100% testable on current Windows/Linux hardware, ~110 C++ + ~180 C + ~120 Goose + ~45 TLA LOC)**: All §5.2 safety/liveness/perf fixes + `cute_spirv` single-barrier + MSL codegen unit test + `vk_rt` `VkPassSlot[8]`/`VkPipelineCache`/RAW+WAW+WAR inference + `PtxEmitter` `ld.global.nc.`/GLSL `restrict`/`gpu_col` `warp_shfl_xor` + 10-LOC macOS 16 KiB `mmap` & `VK_EXT_external_memory_host`/`cuMemHostRegister` `GpuSharedRo<T>` + Perfetto GPU track + `goose bench --gpu`.
- **Trigger-Gated Apple Silicon / `sm_80+` / 128 GB UMA Track (Activated Only With Hardware CI)**: Zero-SDK `packages/metal_rt/` (Metal 3 baseline via strictly typed `objc_msgSend` + autorelease pool + `MTLBinaryArchive` + `setBytes` inline UBO + `newBufferWithBytesNoCopy` + `GPUStartTime`/`GPUEndTime`, plus runtime `respondsToSelector:` Metal 4 `MTL4CommandAllocator`/`MTL4ComputeCommandEncoder`/`MTLResidencySet`); CUDA Graphs + PTX JIT CAS cache + `cuMemPrefetchAsync` + `--gpu-arch=sm_80+` + `u64` slice lengths + `f16`/`u8`/`u16` portable storage.

