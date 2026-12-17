# Phase 28 Verified GPU Compute Benchmarks (Live NVIDIA GeForce GTX 1050 Ti `sm_61`)

All GPU kernels below are written in pure Goose (`#gpu::kernel` and Z3-verified `@monoid(0)` combiners), statically proven **abortfree + race-free** (0 unproven bounds, 0 integer div-by-zero, 0 data races, structurally uniform `workgroup_barrier()`), lowered directly to PTX 6.0 (`sm_61`) & GLSL 450 / SPIR-V (`cute_spirv`), and executed live on the NVIDIA CUDA Driver API (`nvcuda.dll` on Windows, `/usr/lib/wsl/lib/libcuda.so.1` on WSL2) with **zero CUDA Toolkit / SDK installed**.

## Hardware & Build Configuration
- **GPU**: NVIDIA GeForce GTX 1050 Ti with Max-Q Design (`sm_61`, 6 SMs, 49,152 B SMEM/block, 112 GB/s theoretical GDDR5 peak)
- **Driver**: `528.79` (Windows `nvcuda.dll` + WSL2 `/usr/lib/wsl/lib/libcuda.so.1`)
- **Command**: `goose build -O2 -o bench_gpu bench/gpu/bench_gpu.goose && ./bench_gpu`
- **Correctness**: SAXPY error `< 1e-3`, Mandelbrot `0` pixel mismatches vs CPU `par for`, Z3 `@monoid(0)` reductions **bit-exact** across all sizes (`1..8,388,608` + non-commutative order-preserving verification).

## 1. SAXPY (`y[i] = a * x[i] + y[i]`, 12 B/elem traffic) — Resident vs PCIe Break-Even

| N (`f32`) | CPU `par for` (Win / WSL2) | GPU Kernel-Only (Win / WSL2) | GPU Bandwidth | GPU Kernel vs CPU `par` | GPU E2E w/ PCIe (Win / WSL2) | GPU E2E vs CPU `par` |
|---:|---:|---:|---:|---:|---:|---:|
| `65,536` | `0.070 ms` / `0.310 ms` | **`0.012 ms`** / **`0.011 ms`** | `65.5–69.8 GB/s` | **5.85× / 27.49× faster** | `3.35 ms` / `7.42 ms` | `0.021×` / `0.042×` (PCIe-bound) |
| `262,144` | `0.043 ms` / `0.314 ms` | **`0.041 ms`** / **`0.042 ms`** | `74.9–77.1 GB/s` | **1.06× / 7.48× faster** | `3.47 ms` / `7.17 ms` | `0.012×` / `0.044×` (PCIe-bound) |
| `1,048,576` | `0.227 ms` / `0.438 ms` | **`0.134 ms`** / **`0.137 ms`** | `92.0–93.8 GB/s` | **1.69× / 3.20× faster** | `6.82 ms` / `14.91 ms` | `0.033×` / `0.029×` (PCIe-bound) |
| `4,194,304` | `1.836 ms` / `2.572 ms` | **`0.514 ms`** / **`0.528 ms`** | `95.3–98.0 GB/s` | **3.57× / 4.87× faster** | `25.17 ms` / `42.94 ms` | `0.073×` / `0.060×` (PCIe-bound) |
| `8,388,608` | `4.011 ms` / `3.966 ms` | **`1.020 ms`** / **`1.018 ms`** | **`98.7–98.9 GB/s`** | **3.93× / 3.90× faster** | `52.86 ms` / `82.27 ms` | `0.076×` / `0.048×` (PCIe-bound) |

- **Why**: Compiled Goose PTX saturates **88.3% of GTX 1050 Ti's 112 GB/s theoretical peak GDDR5 bandwidth** (`98.9 GB/s` at 8M elements), delivering **`3.9–4.9×`** over multi-core CPU `par for` when data stays GPU-resident. Single-pass 12-B/elem SAXPY over PCIe (`~2–4 GB/s` pinned staging + host copy) is strictly PCIe-transfer-bound — motivating GPU-resident pipelines and `PendingUpload`/`PendingDownload` double-buffering.

## 2. Mandelbrot 2D Compute-Bound (256 iterations, exact `u32` parity)

| Resolution | CPU `par for` (Win / WSL2) | GPU Kernel-Only (Win / WSL2) | GPU Kernel vs CPU `par` | GPU E2E w/ PCIe D2H (Win / WSL2) | GPU E2E vs CPU `par` | Mismatches |
|---:|---:|---:|---:|---:|---:|---:|
| `512 × 512` | `14.51 ms` / `14.59 ms` | **`0.308 ms`** / **`0.314 ms`** | **47.08× / 46.41× faster** | **`1.498 ms`** / **`3.397 ms`** | **9.68× / 4.29× faster** | **0** |
| `1024 × 1024` | `53.09 ms` / `49.16 ms` | **`1.132 ms`** / **`1.109 ms`** | **46.92× / 44.34× faster** | **`4.265 ms`** / **`5.344 ms`** | **12.45× / 9.20× faster** | **0** |

- **Why**: High arithmetic intensity (up to 256 IEEE-754 `*.rn.f32` iterations per 4-byte pixel) completely amortizes PCIe D2H readback, yielding **`44.3–47.1×`** kernel-only and **`9.2–12.5×`** end-to-end speedup over multi-core CPU `par for` with **0 pixel mismatches**.

## 3. Z3-Verified `@monoid(0)` Two-Level Workgroup Tree Reduction (`u32` sum, bit-exact)

| N (`u32`) | CPU 1T (Win / WSL2) | CPU `par for` (Win / WSL2) | GPU Kernel-Only (Win / WSL2) | GPU Bandwidth | GPU Kernel vs CPU `par` / 1T | GPU + 4B Readback (Win / WSL2) | GPU+Readback vs CPU `par` |
|---:|---:|---:|---:|---:|---:|---:|---:|
| `1,048,576` | `0.431 ms` / `0.379 ms` | `0.370 ms` / `0.234 ms` | **`0.087 ms`** / **`0.089 ms`** | `47.3–48.5 GB/s` | **4.27× / 4.98×** (Win), **2.63× / 4.27×** (WSL2) | `1.207 ms` / `1.899 ms` | `0.31×` / `0.12×` |
| `8,388,608` | `2.170 ms` / `3.337 ms` | `1.893 ms` / `1.396 ms` | **`0.406 ms`** / **`0.403 ms`** | **`82.6–83.2 GB/s`** | **4.66× / 5.34×** (Win), **3.46× / 8.27×** (WSL2) | **`1.226 ms`** / `2.666 ms` | **1.54× faster** (Win) / `0.52×` (WSL2) |

- **Why**: Z3 proves `@monoid(0)` associativity + identity AND checks commutativity in `< 1 ms`. When commutative, `gpu_reduce_ptx` emits a coalesced 256-block grid-stride accumulation + bank-conflict-free sequential shared-memory tree (`4.45×` faster than naive 1-elem/thread reduction, reaching **`83.2 GB/s`** / **`4.66×`** vs CPU `par for` and **`5.34–8.27×`** vs CPU 1T); when non-commutative (e.g. `first_nonzero_u32`), it automatically emits order-preserving contiguous per-thread chunks + adjacent-pair shared-memory tree.

## 4. Phase 31C Verified GPU-Resident Exact Frontier BFS (`bench/gpu/gpu_bfs_bench.goose`)

Exact 0-collision BFS over a 4-shard bounded state graph (`64^4 = 16,777,216` exact states, 253 BFS levels, ~134M transitions), keeping the 256 MiB open-addressed `u64` seen-table and both 16 MiB double-buffered frontiers strictly resident in VRAM (0 per-level PCIe state copies; only a 16-byte `meta` status vector is read back per level). Compiled directly through Goose's Z3+BCE-proved abortfree and `ParCheck`-proved race-free `#gpu::kernel` PTX 6.0 64-bit atomic emitter (`gpu::atomic_load_u64`, `atomic_cas_u64`, `atomic_add_u32`, `atomic_or_u32`).

- **Command**: `goose build --release bench/gpu/gpu_bfs_bench.goose -o gpu_bfs_bench && ./gpu_bfs_bench`

| Platform (GTX 1050 Ti `sm_61`) | CPU Exact BFS (`1.05M` states) | GPU Exact BFS Kernel (`16.78M` states, 253 levels) | GPU Exact BFS E2E (incl. VRAM alloc/zero/sync) | GPU Kernel vs CPU Exact | GPU E2E vs CPU Exact | Collisions / Parity |
|---|---:|---:|---:|---:|---:|---:|
| **Windows 11 (`nvcuda.dll`)** | `558.0 ms` (`1.88 Mstates/s`) | **`176.8 ms` (`94.90 Mstates/s`)** | **`202.5 ms` (`82.84 Mstates/s`)** | **`50.5× faster`** | **`44.1× faster`** | **0 / bit-exact** |
| **WSL2 Ubuntu (`libcuda.so.1`)** | `695.3 ms` (`1.51 Mstates/s`) | **`179.6 ms` (`93.42 Mstates/s`)** | **`237.0 ms` (`70.79 Mstates/s`)** | **`61.9× faster`** | **`46.9× faster`** | **0 / bit-exact** |

- **Out-of-core exact spill**: Verified exact recovery of all `65,536` states (`524,288 B` exact spill files) under both forced VRAM table pressure (`table_bits = 12`, 243 spills) and forced frontier overflow (`frontier_cap = 256`, 2,049 spills) with 0 dropped states.
