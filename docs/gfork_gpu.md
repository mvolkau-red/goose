# Gfork Verified GPU Compute (`#gpu::kernel`, `stdlib/gpu.goose`)

> **Status**: Live through **Phase 53C ✅ COMPLETE** (Phases 28–53C incl. `gpu_wgsl`, `gpu::open_best()`, 32-bit `run_exact_bfs_u32`, `VK_KHR_shader_atomic_int64`, 4-bit GPU SMEM `4.72–5.59×`, N-GPU `WorkDeque`, `ActivePairArena`, GPU SFU + async readback, `gpu_abi_layout`, `dp4a_s32`, GPU BFS v2 `Quotient32BTable` `5.69 B/st` / `GpuTreeDb2L` / `GpuBfsArena` / `TSTS2`, portable `2×u32` CAS 64-bit GPU tables + on-GPU `ws_rehash` + 16-level `ws_step` + 3→1 readback [`53C-CROSS-PILLAR-TRANSPLANTS`], & **CUDA/Vulkan 32-slot VRAM sub-pool, Vulkan Dynamic UBO + ping-pong bind cache + in-pass `pass_memset_u32`, & CUDA `WaitableTimer` + `CUevent` pool [`53C`]**) — **zero CUDA Toolkit AND zero Vulkan SDK required** (`LoadLibraryExA` / `dlopen(..., RTLD_LOCAL)` for `nvcuda.dll`/`vulkan-1.dll`/`libcuda.so.1`/`libvulkan.so.1`/`libMoltenVK.dylib`, plus `Backend.CpuEmu` for GPU-less CI).  
> **Note**: [`docs/design/gpu.md`](design/gpu.md) is upstream `aardappel/goose`'s separate, unimplemented future design note (`gpu fn` / `gpu simd fn`); this guide documents Gfork's live, verified `#gpu::kernel` + `gpu_bundle` compute stack.  
> **Companion Docs**: [Benchmarks §5 & §8.4–§8.5](benchmarks.md#85-stage-36c-measured-zero-etl-parquetarrow--multi-backend-gpu-cuda--zero-sdk-vulkan-dgpuuma--pennycook-phi-showcase) · [Verification & Formal Methods §7](gfork_verification_and_formal.md#7-verified-gpu-compute-gpukernel-phase-28) · [Mechanical Sympathy](gfork_mechanical_sympathy.md) · [DMA TLA+ Model](design/gpu_stream.tla) · [Hybrid Scheduler TLA+ Model](design/gpu_hybrid.tla) · [Portability & Hybrid Compute Research](design/research_gpu_portability_hybrid_and_scale.md)

Every `#gpu::kernel` in Gfork is standard Goose code that passes **three static proofs before a single GPU instruction is emitted**:
1. **Race & barrier uniformity proof (`ParCheck::JudgeGpuKernel`, `src/par.h`)**: per-`(base, colidx)` disjoint global stores (allowing concurrent reads of SoA col A at arbitrary index `j` while writing col B at `gid_x`, plus `gid_y * uniform + gid_x`, `bid_x` under `tid_x == 0`, or a single clean monotonic `IK_ATOMIC_SLOT`), compile-time `SharedTile` SMEM capacity check (`<= smem_max`), RAW/WAR `workgroup_barrier()` checking, and structurally uniform barriers.
2. **Zero-OOB & abortfree proof (`VerifyGpuAbortFree` + BCE + Z3, `src/gpu_emit.h` & `src/z3prove.h`)**: rejects any kernel with an unproven array/slice/atomic bounds check, reachable `abort`/`assert`, unproven integer division/modulo by zero, or unproved `@monoid`. Dead-column pruning (`CollectGpuUsedCols`) automatically omits unreferenced `soa struct` columns from both PTX `.param` and Vulkan SSBO bindings. Because safety is proved statically, kernels emit unchecked GPU loads/stores with **zero runtime robustness clamping tax**.
3. **Linear host DMA, UMA coherence & lifetime safety (`stdlib/gpu.goose` + `docs/design/gpu_stream.tla` + `docs/design/gpu_hybrid.tla`)**: `linear` handles (`DeviceContext`, `GpuBuf<T>`, `HostView<T>`, `PendingUpload<T>`, `PendingDownload<T>`, `ComputePass`, `PendingCompute`) prevent VRAM leaks, use-after-free, unawaited async DMA, UMA cache ping-pong, and inverted upload/download waits at compile time (`--verdict --format=sarif` reports every kernel under `goose/gpu/proved`).

---

## 1. End-to-End Quickstart

<!-- check-only -->
```goose
import std, gpu;

#gpu::kernel(256)
fn saxpy(a: f32, x: const f32[:], y: f32[:]) {
    let i = gpu::gid_x();
    if i < x.len && i < y.len {
        y[i] = a * x[i] + y[i];
    }
}

fn main() {
    let ctx, ok = gpu::open(0);
    if !ok { eprint("no CUDA GPU: ", gpu::last_error()); gpu::close(ctx); return; }

    let ptx = gpu_ptx(saxpy);                         // compile-time verified PTX 6.0 bytes
    let kern, kok = gpu::load_ptx(ctx, ptx, "saxpy");
    assert(kok);

    var hx: f32[>..] = [1.0, 2.0, 3.0, 4.0];
    var hy: f32[>..] = [10.0, 20.0, 30.0, 40.0];
    let dx, ox = gpu::alloc<f32>(ctx, hx.len);
    let dy, oy = gpu::alloc<f32>(ctx, hy.len);
    assert(ox && oy);

    // Linear seam tokens: `dx`/`dy` cannot be dispatched until `await_upload` returns them!
    let px = gpu::upload_async<f32>(ctx, dx, hx[..]);
    let py = gpu::upload_async<f32>(ctx, dy, hy[..]);
    let dx2, _ = gpu::await_upload<f32>(px);
    let dy2, _ = gpu::await_upload<f32>(py);

    // PTX ABI for each slice parameter: (device_ptr: u64, len: u32)
    let args: u64[5] = [
        gpu::arg_f32(2.0),
        gpu::buf_ptr<f32>(dx2), gpu::arg_u32(hx.len as u32),
        gpu::buf_ptr<f32>(dy2), gpu::arg_u32(hy.len as u32),
    ];
    var pass = gpu::begin_compute(ctx);
    gpu::dispatch(pass, kern, gpu::grid_1d(hx.len as u32, 256), 1, 1, 256, 1, 1, 0, args[..]);
    let _, ms = gpu::end_compute(pass);

    let dl = gpu::download_async<f32>(ctx, dy2);
    let dy3, _ = gpu::await_download_f32(dl, hy[..]);
    print("hy=", hy, " kernel_ms=", ms);

    gpu::free<f32>(dx2);
    gpu::free<f32>(dy3);
    gpu::unload(kern);
    gpu::close(ctx);
}
```

---

## 2. Compiler Builtins & Kernel Configuration

### 2.1 `#gpu::kernel(...)` Note (`stdlib/gpu.goose:18-28`)
Attach `#gpu::kernel(256)` or named fields via `gpu::KernelCfg`:
- `block_x: i64 = 256`, `block_y: i64 = 1`, `block_z: i64 = 1`
- `smem_max: i64 = 49152` (48 KiB default `GPU_SMEM_BYTES` per block; checked statically against total `SharedTile<T, N>` bytes)
- `fast_math: bool = false` (IEEE-754 exact rounding `*.rn.f32` by default; opt-in only)

### 2.2 Compile-Time Emission Builtins (`src/builtins.h`)
- **`gpu_ptx(fn) -> const u8[:]`**: Proves `fn` abortfree + race-free and embeds verified PTX 6.0 (`sm_61`) bytes.
- **`gpu_glsl(fn) -> const u8[:]`**: Emits verified GLSL 450 compute shader source (`set=0` RO SSBO, `set=1` RW SSBO, `set=2` `std140` UBO).
- **`gpu_spirv(fn) -> const u8[:]`**: Compiles `gpu_glsl(fn)` at compile time via vendored `cute_spirv` (`src/shaderc.c`) into a `GSHD` v1 `gs_gfx_blob_header` carrying SPIR-V 1.3 + MSL + HLSL (usable with `gfx` compute pipelines).
- **`gpu_wgsl(fn) -> const u8[:]`** *(Stage 39B, `src/gpu_wgsl.{h,c}`)*: Emits WebGPU WGSL compute shader source directly from the verified `cute_spirv` IR (powering browser/WASM compute such as `gfork_search::k_rabitq1_scan_u32` with zero Dawn/Tint/Naga dependency).
- **`gpu_reduce_ptx(monoid_fn[, block_x]) -> const u8[:]`**: Requires a pure `@monoid(id)` `(T, T) -> T` combiner for `u32` or `i32` (`block_x` is an optional power-of-two literal in `32..1024`, default `256`; emits PTX entry `"reduce_<fn_name>"`). Z3 proves associativity + identity (`ast.proved_monoids`) AND checks commutativity in `< 1 ms`:
  - **Commutative** → coalesced 256-block grid-stride accumulation + bank-conflict-free sequential SMEM tree (**83.2 GB/s** on GTX 1050 Ti).
  - **Non-commutative** (e.g., `first_nonzero_u32`) → order-preserving contiguous-chunk + adjacent-pair SMEM tree.
- **`gpu_bundle(fn[, block_x]) -> const u8[:]`** *(Stage 36C)*: Auto-detects `#gpu::kernel` OR `@monoid(id)` reducers and emits a single content-cached `"GBDL"` v1 blob packing **both** verified PTX 6.0 and `GSHD` v1 SPIR-V 1.3 + param-tag demux metadata (`S`/`G`/`r`/`w`/`R`/`W`/`A`). Loaded once via `gpu::load_bundle(ctx, blob, entry)` and dispatched identically on **CUDA**, **Vulkan (Intel UHD 630 UMA, GTX 1050 Ti, AMD, MoltenVK, Mesa `llvmpipe`)**, and **`Backend.CpuEmu`** (64-bit PTX-only kernels soft-fail SPIR-V cleanly to PTX-only bundles).

---

## 3. Kernel Language Subset & Intrinsics (`stdlib/gpu.goose`)

### 3.1 Builtin Kernel Intrinsics (with CPU Fallback Stubs for Differential Twins)
- **Thread / Block Coordinates**: `gpu::gid_x()`, `gid_y()`, `tid_x()`, `tid_y()`, `bid_x()`, `bid_y()`, `bdim_x()`, `bdim_y()` (all `-> u32`).
- **Shared Memory & Synchronization**: `gpu::SharedTile<T, const N>` (1D `tid_x`-indexed workgroup SMEM tile) + `gpu::workgroup_barrier()` (statically verified uniform across control flow).
- **Global Atomics (Z3/BCE bounds-checked)**:
  - `gpu::atomic_cas_u64(buf: u64[:], idx: u32, expected: u64, desired: u64) -> u64`
  - `gpu::atomic_cas_u32(buf: u32[:], idx: u32, expected: u32, desired: u32) -> u32`
  - `gpu::atomic_add_u32(buf: u32[:], idx: u32, val: u32) -> u32`
  - `gpu::atomic_or_u32(buf: u32[:], idx: u32, val: u32) -> u32`
  - `gpu::atomic_load_u64(buf: const u64[:], idx: u32) -> u64` (`ld.global.cg.u64`) & `gpu::atomic_load_u32(buf: const u32[:], idx: u32) -> u32` *(50A-1)*
- **Warp Collectives & Packed Dot-Product (32-lane PTX 6.0 + portable SPIR-V/WGSL/HLSL/MSL)**:
  - `gpu::warp_ballot(pred: bool) -> u32` (`vote.sync.ballot.b32`), `gpu::warp_all(pred: bool) -> bool`, `gpu::warp_any(pred: bool) -> bool` *(50A-1, warp-uniform in `ParCheck`)*
  - `gpu::warp_lane() -> u32` (`%laneid`), `gpu::dp4a_s32(a: u32, b: u32, acc: i32) -> i32` *(50A-1: PTX `dp4a.s32.s32` / GLSL `dotPacked4x8EXT` / WGSL `dot4I8Packed`)*
  - `gpu::warp_alloc_u32(buf: u32[:], idx: u32, active: bool) -> u32` (1 global `atomicAdd` per 32-thread warp + `shfl.sync.idx.b32` compaction; returns `0xffffffff` for inactive lanes)
- **Static Uniformity, Cross-ABI Layout & Spill Gates (`48C-0` + `50A-1` + `50B`)**: static warp-divergence / 32-bank SMEM / PTX `.local 0 B` spill gate (`CP-034`), `SU/SL/SV` (`bra.uni`) + `PureArms`/`selp` + `Fits32` (`50B` `E2`), `#check #run checks::gpu_abi_layout(struct, abi)` (`CUDA`/`std430`/`std140`/`WGSL`/`HLSL_cbuffer`/`MSL`) + `claims.gpu` + `.note.gfork.cert` GPU proof binding (`CP-185`), and differential `tools/gpu_fuzz.py` (`50B` `E7`).

### 3.2 Live Backend Capability Matrix (`src/gpu_emit.h` — Stage 36C)

| Capability | `PtxEmitter` (`gpu_ptx` / `gpu_reduce_ptx` / `gpu_bundle`) | `GlslEmitter` (`gpu_glsl` / `gpu_spirv` / `gpu_bundle`) |
| --- | --- | --- |
| **Target / Output** | PTX 6.0, `.target sm_61` (forward-JITs on Pascal → Blackwell / DGX Spark) | GLSL 450 → `cute_spirv` (`GSHD` v1: SPIR-V 1.3 + MSL + HLSL) |
| **Scalar & Buffer Types** | `bool`, `f32`, `u8/i8/u16/i16/u32/i32/u64/i64`, unit enums, dead-col-pruned `soa struct` slices | **32-bit portable** (`bool`, `f32`, `u32`, `i32`, unit enums, dead-col-pruned 32-bit `soa` columns & `SharedTile`) |
| **Atomics & Collectives** | `atomic_cas_u64`/`u32`, `atomic_add_u32`, `atomic_or_u32`, `atomic_load_u64`, `warp_ballot`/`shfl_xor`/`alloc_u32`, `popcount_u32` | Statement-hoisted 32-bit `atomic_add_u32`/`or_u32`/`cas_u32`, workgroup-shared `warp_alloc_u32` (0 subgroup extensions!), `popcount_u32` (`bitCount`) |
| **Control Flow, Helpers & `@monoid`** | Branchless `setp`/`selp` `match`, `#bits` unpack, helper inlining, `@monoid` reductions | Guarded `match` (unit enums + int ranges), value/block `if`, topological pure helpers, `InlineBlock`/`EarlyBlock` scoping, Z3 `@monoid` workgroup tree reductions (`g_gdim` = launched `gx`) |
| **Unsupported Today** | `f64`, `f16`/`bf16`, nested AoS structs, generic/extern kernels | `f64` (64-bit `atomic_cas_u64`/`atomic_load_u64` supported on devices exposing `VK_KHR_shader_atomic_int64` [`44D`]; otherwise use portable split `(lo: u32, hi: u32)` carry-propagating sums!) |
| **Zero-SDK Host Runtime** | `stdlib/gpu.goose` → `packages/cuda_rt/` (64 MiB pooled pinned staging, `cuCtxSetCurrent`, UMA `HostView<T>`) | `stdlib/gpu.goose` → **`packages/vk_rt/`** (zero Vulkan SDK `dlopen`, UMA `UnifiedCoherent`/`UnifiedZeroCopy` `HostView<T>`, `SHADER_WRITE -> HOST_READ` barrier, chunked <=64 MiB discrete staging) + `Backend.CpuEmu` |

---

## 4. Linear Host Runtime Reference (`stdlib/gpu.goose`)

- **Discovery & Multi-Backend Lifecycle**: `gpu::Backend::{Cuda, Vulkan, CpuEmu}`, `GOOSE_GPU_BACKEND=cuda|vulkan|emu`, `gpu::device_count()`, `gpu::device_count_for(b)`, `gpu::device_name_for(b, dev_idx)`, `gpu::best_hardware_device()` / `gpu::open_best()` *(44B: CUDA dGPU > Vulkan Discrete > Vulkan iGPU, skipping `llvmpipe`)*, `gpu::has_atomic_int64(ctx)` / `gpu::has_transfer_queue(ctx)` *(44D)*, `gpu::open(dev_idx)` / `gpu::open_backend(dev_idx, b) -> linear DeviceContext, bool`, `gpu::memory_tier(ctx) -> MemoryTier::{Discrete, UnifiedZeroCopy, UnifiedCoherent}`, `gpu::close(ctx)`, `gpu::sync(ctx) -> Synced`.
- **0-Byte Sealed Proof Witnesses** (`#assert sizeof == 0`): `gpu::Synced`, `gpu::CoalescedLayout` (minted via `gpu::coalesced_witness<T>()` only for 4/8/16-byte `T`), plus `sealed struct TileView<T> invariant self.width <= self.stride` (`gpu::tile_view`).
- **Device Memory & UMA Zero-Copy `linear HostView<T>`**: `gpu::alloc<T>` / `gpu::alloc_shared<T>(ctx, n) -> linear GpuBuf<T>, bool`, `gpu::acquire_host<T>(ctx, buf) -> linear HostView<T>` (Axiom A1 statically forbids concurrent GPU dispatch during host borrow; zero staging copies on Intel UHD 630 / UMA), `gpu::host_write<T>` / `host_read_{u32,f32}`, `gpu::release_to_gpu<T>(ctx, view) -> linear GpuBuf<T>, Synced`, `gpu::free<T>(buf)`, `gpu::memset_u32<T>`.
- **Direction-Split Async DMA Seam Tokens** (verified by `docs/design/gpu_stream.tla`):
  - `gpu::upload_async<T>(ctx, buf: linear GpuBuf<T>, src: const T[:]) -> linear PendingUpload<T>` → `gpu::await_upload<T>(p) -> linear GpuBuf<T>, Synced`.
  - `gpu::download_async<T>(ctx, buf: linear GpuBuf<T>) -> linear PendingDownload<T>` → `gpu::await_download<T>(p)` or zero-alloc typed `await_download_{f32,u32,i32,u64}(p, dst)`.
  - Synchronous resident helpers: `gpu::upload_slice<T>`, `gpu::readback_u32s`, `gpu::readback_u64s`, `gpu::write_u64_at`.
- **Execution, Non-Blocking Overlap & Reduction**: `gpu::load_bundle(ctx, bundle, entry)` / `load_ptx` / `load_spirv`, `gpu::unload(k)`, `gpu::begin_compute(ctx) -> linear ComputePass`, `gpu::dispatch(...)`, non-blocking `gpu::submit_compute(pass) -> linear PendingCompute` / `gpu::poll_compute(pc) -> bool` / `gpu::await_compute(pc) -> Synced, f32`, `gpu::end_compute(pass) -> Synced, f32`, `gpu::reduce_u32`/`reduce_i32`/`reduce_u32_timed`.

---

## 5. Shipping GPU Engines

1. **GPU-Resident Exact Frontier BFS v2 (`stdlib/gpu_bfs.goose`, `packages/gfork_tla/gpu_arena.goose`, `50B` `CP-176`)**:
   - `gpu_bfs::run_exact_bfs` (`<= 63`-bit `u64` CUDA / Vulkan `has_atomic_int64`), portable `gpu_bfs::run_exact_bfs_u32` (`<= 31`-bit `u32` SPIR-V on Intel/AMD/NVIDIA), **`Quotient32BTable`** (`5.69 B/st` exact `<=64b`, beating `warpspec`'s `5.9 B/st`), **`GpuTreeDb2L`** (2-level quotiented GPU TreeDB `3–6 B/st` lossless for `>64b && --exact`), persistent **`linear GpuBfsArena` / `GpuEpochArena`** (`0.0 ms` epoch reset, `goose tla gpu-arena` + `gpu::cuda_driver_sig`/`ptx_to_cubin`), and **`TSTS2` + `run_inv_rescan_gpu`** (`<2 ms` GPU invariant rescan + sound delta-BFS), with crash-safe out-of-core spill via `--spill-dir`.
   - Kernel contract: `fn bfs_step(cur_front: const u64[:], cur_len: u32, nxt_front: u64[:], seen: u64[:], table_mask: u32, meta: u32[:], viol: u64[:])` (`0` is reserved empty sentinel; pack states as `packed + 1`).
2. **GPU-Parallel Multi-Seed VOPR (`stdlib/gpu_vopr.goose`)**:
   - `gpu_vopr::run_seeds(ctx, k, cfg: GpuVoprCfg, rep: GpuVoprReport&)`: runs `cfg.num_seeds` deterministic VOPR seeds in parallel using shared `gpu_vopr::mix64` and 1-atomic/warp `gpu::warp_alloc_u32` failure compaction, returning `fail_seeds`/`fail_steps` for bit-exact CPU replay + shrinking (`stdlib/sim.goose`).
3. **VRAM Columnar Cache & Async WAL→Columnar CDC (`stdlib/gpu_col.goose`, Stage 35B + 37C)**:
   - Persistent VRAM `GforkColumns` cache (`GpuColCache`), SMEM-DFA multi-pattern string filtering (`warp_ballot` + `popcount_u32`), `warp_shfl_xor` 1-barrier GroupBy8 (`1.398 ms / 85.85 GB/s`), comptime-generated `WarpSort32`/`TileSort256` comparator networks, and async CDC from `GforkCore` WAL rotations.
4. **Pure-Goose Hybrid CPU+GPU Work-Stealing, Compressed SMEM & Multi-GPU Engine (`stdlib/gpu_hybrid.goose` + `docs/design/gpu_hybrid.tla`, Stage 36C + 44D + 45A)**:
   - Single-atomic packed `(head: u32, tail: u32)` `#align(128)` `CachePadded<u64>` `WorkDeque` (single-CAS linearizable, 0 ABA, verified by `gpu_hybrid.tla` across 333 distinct states / 5 live actions / 5 `@sometimes` witnesses in `3 ms`), 50 ns bypass gate, EWMA batch sizing + anti-straggler shrink + throughput backoff, non-blocking `submit_compute`/`poll_compute` overlapped with CPU AVX2 `par for`, portable 32-bit-ABI grid-stride `k_hybrid_filter_sum_u32` / `k_hybrid_filter_gb8_u32` / `k_hybrid_filter_compact_u32` (carry-propagating exact 64-bit sums), **compressed 4-bit NVMe→GPU SMEM (`stream_bitpacked_filter_sum_u32`: `4.72×` Win11 / `5.59×` WSL2)**, N-GPU (iGPU + dGPU) `WorkDeque` frontier stealing (`44D`), `k_active_pair_reduce_u32` GPU Active-Pair parity (`45A`), and `pennycook_phi`.

---

## 6. Empirical Performance & Performance Portability (Live Dual-GPU: GTX 1050 Ti + Intel UHD 630 UMA)

| Workload | CPU Baseline (Win / WSL2) | GPU Kernel (Win / WSL2) | GPU E2E w/ Transfer | Takeaway |
| --- | ---: | ---: | ---: | --- |
| **Exact Frontier BFS** (`16.78M` states, 253 lvls) | `1.88 / 1.51 Mstates/s` | **`94.90 / 93.42 Mstates/s`** (`50.5–61.9×`) | **`82.84 / 70.79 Mstates/s`** (`44.1–46.9×`) | VRAM-resident wins decisively |
| **Multi-Seed VOPR** (`gpu_vopr`) | — | **`39.5M` seeds/s (`5.06B` trans/s)** | Only failing seeds read back | High ALU + near-0 D2H |
| **Mandelbrot 1024×1024** (256 iter, 0 err) | `53.09 / 49.16 ms` | **`1.132 / 1.109 ms`** (`44.3–46.9×`) | **`4.265 / 5.344 ms`** (`9.2–12.5×`) | High ALU amortizes PCIe |
| **Z3 `@monoid(0)` Reduce 8M `u32`** | `1.893 / 1.396 ms` | **`0.406 / 0.403 ms`** (`83.2 GB/s`, `3.5–4.7×`) | **`1.226`** / `2.666 ms` (+4 B D2H) | Win `1.54×` E2E when resident |
| **Stage 35B/37C `GpuColCache` 10M Filter+Sum / GroupBy8** | `4.61 ms` Win / `5.75 ms` WSL2 | **`0.833 ms` (`96.0 GB/s`) / `1.398 ms` (`85.85 GB/s`)** | VRAM-resident (`9.0–13.1×` DuckDB) | `warp_shfl_xor` 1-barrier; lifted >32-arg CUDA cap |
| **Stage 36C Portable `gpu_bundle` Filter+Sum 12.58M `u32`** (`bench/gpu/parquet_gpu_showcase.goose`) | `2.25–3.71 ms` (`13.6–22.4 GB/s`, 12T AVX2) | **Vulkan GTX 1050 Ti `0.611 ms` (`82.33 GB/s`)** · **CUDA GTX 1050 Ti `0.649 ms` (`77.5 GB/s`)** · **Vulkan Intel UHD 630 UMA `3.02–3.21 ms` (`15.7–16.7 GB/s`)** | **Intel UHD 630 UMA `7.96–9.59 ms` beats discrete PCIe E2E (`8.94–12.45 ms`)!** | **Pennycook $\Phi_{\text{app}} = 0.988$** across 4 platforms from 1 source kernel; **100% bit-exact** vs DuckDB 2.0.1 & PyArrow 26.0.1 |
| **Stage 44D Compressed 4-Bit NVMe→GPU SMEM (`stream_bitpacked_filter_sum_u32`, 1M)** | `5.280 / 7.515 ms` (32-bit E2E) | **`1.118 ms` Win11 (`4.72×`) / `1.344 ms` WSL2 (`5.59×`)** | 8× smaller PCIe payload (`512 KiB` vs `4 MiB`) | Bit-exact across `bw=1,4,8,16,32`; CUDA P2P + Vulkan async transfer queue |

**Current Ceilings**:
- `src/gpu_emit.h` passes slice lengths as `.param .u32` (max `2^32 - 1` elements per slice); `GlslEmitter` targets 32-bit portable SPIR-V 1.3 (64-bit sums use split `(lo, hi)` carry propagation, 100% bit-exact across CUDA & Vulkan).

---

## 7. Shipped Roadmap & Future Trigger-Gated Extensions

- **Stage 35B (✅ SHIPPED)**: `cuda_rt` 64 MiB pinned staging pool + `cuCtxSetCurrent` + `MemoryTier` / `linear HostView<T>` + `Backend.CpuEmu` + `GpuColCache`.
- **Stage 36C (✅ SHIPPED)**: Zero-SDK Vulkan Compute (`packages/vk_rt/` + upgraded `GlslEmitter` + `gpu_bundle`), per-`colidx` `SliceRestrict` + GPU dead-column pruning + per-`(base, colidx)` `ParCheck`, pure-Goose `stdlib/gpu_hybrid.goose` + `docs/design/gpu_hybrid.tla`, streaming Parquet Statistics zero-I/O pruning + multi-page `decode_u32_col_chunk`, and live Dual-GPU + Pennycook $\Phi$ showcase.
- **Stage 37C `Track 37C-GPU` & `Track 37C-Perf-3` (✅ SHIPPED)**: Compiler Static LBE atomic spin-wait ban, `LoopExpr` barrier checking, 32 KiB portable SMEM cap & 31-buffer Metal cap, `FLAG_PURE_ELEMENTWISE`, single-barrier MSL/SPIR-V lowering (`cute_spirv` 2× barrier cut), PTX `ld.global.nc.` + GLSL `restrict`, `warp_shfl_xor` 1-barrier `gpu_col` (`1.388 ms / 86.44 GB/s` on 10M GroupBy8, **+11.8%**), `vk_rt` `VkPassSlot[8]` + `VkPipelineCache` + automatic RAW/WAW/WAR barrier inference + bounded fence timeouts + recoverable `DeviceStatus::{Ok, Timeout, DeviceLost}` TDR CPU-AVX2 fallback (temporal liveness proved in `gpu_{stream,hybrid}.tla`), Axiom A1 zero-copy `linear GpuSharedRo<T>` over `SharedPage<T>`, Perfetto `pid="GPU"` Chrome Trace + `goose bench --gpu`, portable `gpu_hybrid::default_config_for(op, tier, residency)` + persistent `HybridState` EWMA, and 4 portable 32-bit `gpu_bundle` kernels (`k_hybrid_fma_score_f32`, `k_hybrid_dict_mask_filter_u32`, `k_hybrid_quant_scan_u32`, `k_hybrid_hash_probe_u32`).
- **Phase 44 (`44B` `a90a1412` + `44D` `37fa3ed1`) & Phase 45 (`45A` `3dfc8766` + `45B` `8e1de5a1`) (✅ SHIPPED)**: `gpu::open_best()` + portable `<= 31`-bit `run_exact_bfs_u32` + `tla-auto --gpu=auto` (`44B`); optional `VK_KHR_shader_atomic_int64` (`32..63`-bit Vulkan), CUDA P2P (`cuMemcpyPeerAsync`) + Vulkan async `VK_QUEUE_TRANSFER_BIT` ring, compressed 4-bit NVMe→GPU SMEM (`4.72×` Win11 / `5.59×` WSL2), & N-GPU `WorkDeque` (`44D`); `ilp::ActivePairArena` `k_active_pair_reduce_u32` GPU parity (`45A`); Flight-lite H2 Arrow IPC (`45B`).
- **Phases 47–50 (`02ed0d2e..9607a04a`) (✅ SHIPPED)**: `47A` (`CP-161`) GPU SFU + async readback; `48C-0` (`CP-034`) static warp-divergence / 32-bank SMEM / PTX `.local 0 B` spill gate; `50A-1` (`CP-175a`/`CP-185`) `soa State3W[:]` PTX param fix, `warp_all`/`warp_any`/`atomic_load_u32`/`dp4a_s32`, `checks::gpu_abi_layout` + `claims.gpu` + `gfork.cert.v1` GPU proof binding + `docs/design/par_gpu_uniformity.tla`; `50B` (`CP-176`/`CP-192b`) GPU BFS v2 (`Quotient32BTable` `5.69 B/st`, `GpuTreeDb2L`, `GpuBfsArena`, `TSTS2` + `run_inv_rescan_gpu`, `goose tla gpu-arena`, `gpu::cuda_driver_sig`/`ptx_to_cubin`), `SU/SL/SV` (`bra.uni`) + `PureArms`/`selp` + `Fits32` (`E2`), & `tools/gpu_fuzz.py` (`E7`); `50C-Close` (`CP-201`) `k_rabitq1_scan_u32` `abortfree` proof fix.
- **Trigger-Gated Post-51** (see [docs/design/future_plan_phases46_plus.md](design/future_plan_phases46_plus.md)): direct `SpirvEmitter`, `metal_rt`, `hip_rt`, `float2/3/4` SROA, and verified AoS POD SSBO/UBO lowering.
