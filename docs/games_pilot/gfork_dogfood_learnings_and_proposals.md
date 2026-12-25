# Gfork Games Pilot — Dogfooding Learnings, Surprises, Benchmarks & Proposals

> **Purpose**: Capture everything we learn by pushing Gfork beyond status quo on a real 3D playable game + trained real-time ML ad-translation workload (`SECTOR-09: THE CUBE ATRIUM`, branch `games-pilot-p3`): new primitives invented, shader & ML DX breakthroughs, empirical surprises, head-to-head benchmarks, and high-leverage `20% → 80%` proposals for Gfork's core language & stdlib.

---

## 1. New Primitives & Patterns Invented During the Pilot

1. **Zero-Dependency Native Win32 Framebuffer + Raw Mouse Package (`packages/gfork_win/`)**:
   - ~115 C LOC (`user32` + `gdi32` only; 0 external DLLs, 0 SDL3/CMake bloat) + ~45 Goose LOC, imported via relative path with **0 C++ compiler changes**.
   - Single canonical `u32` `XRGB8888`/`BGRA` pixel format shared by `#gpu::kernel` → `download_async` → `StretchDIBits(biHeight=-h)` → **0 CPU pixel swizzle, 0 vertical flip**!
   - Built-in `#else` headless stubs so the exact same game binary runs `--headless --record-demo` in Linux/WSL2 CI.
2. **Pure-Scalar Portable 32-Bit GPU Shader Math Kit (`gpu_bundle` PTX + SPIR-V Parity)**:
   - Demonstrates how to write a full hybrid Voxel-DDA + Analytic-SDF + 1-Bounce Mirror + Volumetric Height-Fog + Rain + Live CCTV 3D renderer inside a single Z3-proved abortfree `#gpu::kernel` that compiles to **both CUDA PTX 6.0 and Vulkan SPIR-V 1.3** from 1 Goose source file!
3. **Reference-Free Moving-Surface P3 ML Pipeline (`p3_ml.goose` + `trainer.goose`)**:
   - Upgrades Phase 44C's static-wall oracle-`ref_rgb` demo into a **100% reference-image-free** multi-surface translator handling **both static megastructure billboards AND moving player-back holographic plates + animated multi-frame video ads**.
   - Key insight: storing `prev_roi_y` in **canonical surface `(u, v)` space** makes a moving player's backplate temporally stationary in `(u, v)` while sweeping weapons, crosshairs, rockets, and crossing bots spike — paired with lighting-invariant chromaticity residuals `RGB/Y - r0g0b0`!
   - Two-stage hybrid inference: trained `int4` T-MAC (`vsimd::tmac_gemv32_i8`) screens 32 pixels/call in `<0.15 ms`, and Futamura-baked `P3AdTranslator_infer` (`gfork_ml::bake`, Stage-2 IBP certified, `0` Alloc, `0` Blocking) refines uncertain boundary pixels!

---

## 2. High-Leverage Language / Stdlib Proposals for Gfork ("New New Status Quo")

| Proposal | Est. Cost | Leverage (`20% → 80%`) | Why Dogfooding Proved It |
| :--- | :---: | :--- | :--- |
| **P1. GPU Scalar Math Intrinsics (`abs/min/max/clamp/floor/sin/cos/exp2/rsqrt`)** | ~60 C++ LOC (`src/gpu_emit.h`) | Eliminates 100+ LOC of manual polynomial helpers in every graphics/physics/ML kernel; 1-cycle hardware SFU on CUDA/Vulkan | Raymarcher + fog + rain + procedural noise need `floor`/`abs`/`min`/`max`/`sin`/`exp` on every pixel |
| **P2. GPU Value-Struct SROA (`float2/float3/float4` inside `#gpu::kernel`)** | ~180 C++ LOC (`src/par.h`, `src/gpu_emit.h`) | Turns 3× verbose scalar raymarching (`ox,oy,oz,dx,dy,dz`) into readable GLSL-grade Goose (`ro, rd: float3`) with zero runtime overhead & full Z3 abortfree proofs | Writing a 450-LOC 3D raymarcher with 9 scalar registers per vector is the #1 shader DX friction in Gfork today |
| **P3. Single-File `.gfm` v2 (`f32` SIMD + `int4` T-MAC + Multi-Layer Futamura `bake`)** | ~160 Goose LOC (`packages/gfork_ml/`) | Lets `gfork_ml::bake` emit AVX2 `f32x8` AND `vsimd::tmac_gemv32_i8` quantized heads with Stage-2 IBP from ONE BLAKE3-pinned `.gfm` artifact | Today we have to pair a `.gfm` v1 `f64` MLP with a separate packed `int4` weight table |
| **P4. Persistent Pinned Staging Pool for CUDA `download_async` + Vulkan Async Ring** | ~110 C LOC (`stdlib/gpu.goose`, `packages/vk_rt/`) | Cuts Win11 CUDA E2E frame readback by **4.6×** (`30.8 ms -> <7 ms`) and gives Vulkan/CUDA symmetric `<1.5 ms` 1080p host transfers | Measured live: Win11 CUDA per-frame `cuMemHostAlloc` took ~24 ms vs Vulkan `~2 ms`! |
| **P5. Tiny Opt-In `packages/gfork_win/` + `packages/gfork_img/` (PNG/QOI)** | ~160 LOC | Instant zero-dependency playable desktop demos & crisp lossless screenshots on Windows/macOS/Linux without SDL3/Pillow | Zero-DLL Win32 `StretchDIBits` + `WM_INPUT` works out of the box in 115 C LOC! |
| **P6. `#import_file` Direct `.rodata` Materialization + `par for` Local-Slice Writes** | ~80 C++ LOC (`src/comptime.h`, `src/par.h`) | Eliminates `#insert #run` boilerplate for binary weight tables (`p3_tmac_w.bin`) and lets `par for` call SIMD helpers writing thread-local scratch slices | Both hit directly during P3 T-MAC + 12-thread ROI occlusion parallelization (`GI-12`, `GI-13`) |
| **P7. Canonicalize Transitive Package Paths on Relative CLI Invocations** | ~15 C++ LOC (`src/module.h`) | Fixes `goose build examples/foo/main.goose` failing transitive `../../packages/X` source equality check when invoked with a relative path | Hit during `--unslop` and verify runs (`GI-14`) |

---

## 3. Empirical Benchmarks & Surprises (Live Measured on Win11 Hardware)

### Hardware Baseline
- **CPU**: 12-thread x86-64 AVX2 (Windows 11)
- **GPU 0 (Discrete)**: NVIDIA GeForce GTX 1050 Ti with Max-Q Design (4096 MiB, CUDA `sm_61` + Vulkan)
- **GPU 1 (Integrated UMA)**: Intel(R) UHD Graphics 630 (1024 MiB UMA, Vulkan `UnifiedCoherent`)

### Measured 3-GPU + Strictly Black-Box P3 Benchmark Matrix (`--release`, 0 warnings)

#### Pass 4 — Beyond-Status-Quo Projective Ad Boundaries + `dm-style` OKLab/APCA/CVD + 4-Season Atomic Heart Cube Biomes (`--release`, 0 warnings)

| Scenery / Lag Condition | GPU E2E (`FPS`) | P3 CPU (`FPS`) | Static Rec | Bot-Back Rec | FG Bleed | UV Drift | Perceptual Audit (`percept.goose`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **Scene 1: 4-Season Plaza (Winter×Summer×Spring) (`540p`, `LAG 0F`)** | `6.55 ms` (`153 FPS`) | `4.56 ms` (`219 FPS`) | **`93.71%`** (`+4.7%`!) | **`59.56%`** | **`0.00000%`** | **`0.46 px`** | `hud_apca=60.3`, `ad_apca=20.6`, `cvd_de=0.148`, `clutter=0.045` (`PASS`) |
| **Scene 1: 4-Season Plaza (`1280×720` HD, `LAG 0F`)** | `10.76 ms` (`93 FPS`) | `6.80 ms` (`147 FPS`) | **`95.15%`** (`+3.8%`!) | **`76.58%`** | **`0.00000%`** | **`0.48 px`** | `hud_apca=58.3`, `ad_apca=19.6`, `cvd_de=0.181`, `clutter=0.043` (`PASS`) |
| **Scene 2: Gloomy Autumn Pillar Breach + 2 Rebar Banner Holes (`540p`)** | **`5.07 ms`** (`197 FPS`) | `5.01 ms` (`200 FPS`) | **`83.27%`** (`+18.6%`!) | **`39.08%`** (`+16.9%`!) | **`0.00862%`** | **`0.39 px`** | `uv_jump=0.044` (halved!), `0` SLA breaches |
| **Scene 3: Winter×Spring Mirror Hall + Twin-Bot Combat (`540p`, `LAG 0F`)** | `5.74 ms` (`174 FPS`) | `6.62 ms` (`151 FPS`) | **`75.31%`** (`+4.9%`!) | **`87.43%`** (`+7.6%`!) | **`0.00139%`** | **`0.70 px`** | **Zero twin-bot spanning! Mirror ads replaced! `cvd_de=0.176` (`PASS`)** |
| **Scene 3: Simulated Async Overlay (`--sim-lag 2`, `LAG 2F`)** | `5.70 ms` (`175 FPS`) | `6.13 ms` | `59.08%` (`-16.2%`) | `46.29%` (`-41.1%`!) | **`1.1202%` (`806×` worse!!)** | Visible ghost trail! | Proves `<7 ms` `LAG 0F` lockstep across direct & mirror ads! |
| **Pass-4 Verification Suite (`games_pilot_verify.goose`)** | Vulkan live | **`3.80 ms`** (`263 FPS`) | **`94.12%`** | **`64.13%`** (`+13.2%`!) | **`0.00190%`** | Sub-pixel | **`GATE_PERCEPT_POLISH pass=true` (`ad_blend.cfg` loaded!)** |

#### Pass 3 — Pure-Goose MF-MOBO Pareto Front (`p3_mobo.goose`: Perceptual Accuracy vs Gamer FPS/Resource Pressure)

Dogfooding Gfork's OWN `packages/gfork_opt/` (`GpModel`, `TurboRegion`, `gp_propose_qlogei`, `nparego_scalarize`, `pareto_hv_2d`, `ProxyGate` Spearman `>= 0.6`, `sobol_point`) directly on live GPU-rendered 3-scene framebanks (`480×270 × 36f` low-fid → `960×540 × 72f` high-fid, **`30.3 s` total**):
- **Objectives**: Perceptual Disruption $J_{\text{perc}} = 400 \cdot \text{bleed} + 0.55(1-\text{static}) + 0.30(1-\text{bot}) + 0.045 \cdot \text{drift\_px} + 0.35 \cdot \text{uv\_jump}$ (high weight $w_{\text{perc}} \in [0.60, 0.88]$!) vs Gamer Resource Pressure $J_{\text{perf}} = t_{\text{p3}}/16.67 + 0.5\max(0,(t_{\text{p3}}-6)/6)^2$.
- **Exact 2D Hypervolume (`pareto_hv_2d`, Ref `(1.5, 1.5)`)**: **`0.2688` (Pass-2 baseline) → `1.6178` (Pass-3 MF-MOBO) = `+501.7%` HV lift!**
- **Live `ProxyGate` Lying-Proxy Catch**: `270p` low-fid misranked `stride=2` (`Spearman rho = 0.119 < 0.60`), automatically tripping `gfork_opt::ProxyGate` and launching 6 direct `540p` High-Fidelity `qLogNParEGO` recovery evaluations — immediately uncovering the `stride=4` (`3.55 ms`, `130 stream FPS`) & `stride=3` (`4.24 ms`) true knees!

| Pareto Point (`960×540` 3-Scene Hi-Fid Bank) | $J_{\text{perc}}$ (Lower=Better) | $J_{\text{perf}}$ (Lower=Better) | P3 CPU ms | Stream FPS | Static Rec | Bot-Back Rec | FG Bleed | UV Drift (px) | Key Config (`stride / dc / scut / bcut`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **Pass-2 Baseline** | `0.4761` | `1.2374` | `12.08 ms` | `~61 FPS` | `73.4%` | `74.0%` | `0.0014%` | `5.12 px` | `4 / 1.80 / 1.6 / 4.5` |
| **MF-MOBO Ultra-Perceptual (`ND_2`)** | **`0.2450`** | `0.4619` | `7.30 ms` | `~87 FPS` | `75.1%` | **`81.6%`** | `0.0018%` | **`0.68 px`** | `2 / 1.26 / 14.0 / 22.4` |
| **MF-MOBO Perceptual Knee (`ND_9`, $w=0.75$)** | **`0.2455`** | `0.3898` | `6.45 ms` | `~94 FPS` | **`75.3%`** | **`81.6%`** | `0.0019%` | **`0.70 px`** | `2 / 0.94 / 10.1 / 23.9` |
| **MF-MOBO Shipped Golden Knee (`ND_10`)** ★ | **`0.2525`** (`-47%`!) | **`0.2128`** (`-83%`!) | **`3.55 ms`** (`3.4×`!) | **`~130 FPS`** | **`75.2%`** | **`81.5%`** (`+7.5%`) | **`0.0020%`** | **`0.77 px`** (`6.7×`!) | `4 / 0.56 / 13.8 / 17.9` |
| **MF-MOBO Speed-First (`ND_13`)** | `0.2603` | **`0.2098`** | **`3.50 ms`** | **`~131 FPS`** | `73.9%` | `81.4%` | `0.0019%` | `0.78 px` | `4 / 0.25 / 8.5 / 22.9` |

#### Pass-3 Live 3-Scene + `LAG 0F` vs `LAG 2F` Desync Verification (`sector09.exe`, `--release`, `ND_10` Shipped!)

| Scenery / Lag Condition | GPU E2E (`FPS`) | P3 CPU (`FPS`) | Combined E2E | Static Rec | Bot-Back Rec | FG Bleed | UV Drift | Verdict |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **Scene 1: Plaza + HUD + CCTV (`540p`, `LAG 0F`)** | `5.88 ms` (`170 FPS`) | **`3.29 ms`** (`304 FPS`) | **`109 FPS`** | **`89.0%`** (`+3.7%`) | **`57.5%`** (`+14.0%`!) | **`0.00137%`** | **`0.41 px`** | Sub-pixel lock! |
| **Scene 1: Plaza + HUD (`720p` HD, `LAG 0F`)** | `9.78 ms` (`102 FPS`) | `7.01 ms` (`143 FPS`) | `60 FPS` | **`91.4%`** | **`75.7%`** (`+16.8%`!) | **`0.00021%`** | **`0.44 px`** | Sub-pixel HD! |
| **Scene 2: Pillar Breach + 2 Rebar Banner Holes (`540p`, `LAG 0F`)** | **`4.58 ms`** (`218 FPS`) | **`3.60 ms`** (`278 FPS`) | **`122 FPS`** | `64.7%` *(2 craters!)* | `22.2%` | **`0.00213%`** | **`0.59 px`** | Crater UV anchored! |
| **Scene 3: Mirror Hall + Bot-Back Combat (`540p`, `LAG 0F`)** | **`4.90 ms`** (`204 FPS`) | `4.54 ms` (`220 FPS`) | **`106 FPS`** | **`70.4%`** (`+3.5%`) | **`79.8%`** (`+1.7%`) | **`0.00218%`** | **`0.63 px`** | Razor-locked bots! |
| **Scene 3: Simulated Async Cloud/GPU Overlay (`--sim-lag 2`, `LAG 2F`)** | `5.17 ms` (`193 FPS`) | `4.47 ms` | Async (`+33 ms`!) | `59.5%` (`-10.9%`) | `47.3%` (`-32.5%`!) | **`0.9957%` (`456×` worse!!)** | Visible ghost trail! | Proves why `<4 ms` `LAG 0F` matters! |

#### Pass 2 (Cinema ACES Filmic + Banner Destruction + HUD + Articulated Bots + Hardware GPU SFU + Hard-Negative ML)

| Configuration / Scenery Act | 3D Game GPU Kernel | 3D Game GPU E2E | Black-Box P3 CPU (`0 MiB` dGPU!) | Static Ad Recall | Moving Bot-Back Recall | FG Bleed (Target `<0.05%`) | Notes |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **Scene 1: Moody Plaza + HUD + Live CCTV (`960×540`, Vulkan)** | **`4.43 ms`** (`226 FPS`) | **`6.59 ms`** (`152 FPS`) | **`3.80 ms`** (`263 FPS`!) | **`85.3%`** | **`43.5%`** | **`0.00005%`** | Combined live 3D + P3 = **`10.39 ms` (`96.2 FPS`)**; `0` SLA breaches |
| **Scene 1: Moody Plaza (`1280×720` HD, Vulkan)** | **`7.41 ms`** (`135 FPS`) | **`9.73 ms`** (`103 FPS`) | **`5.23 ms`** (`191 FPS`!) | **`94.8%`** | **`58.9%`** | **`0.00009%`** | Combined live 720p 3D + P3 = **`14.96 ms` (`66.8 FPS`!)**; `0` SLA breaches |
| **Scene 2: Pillar Breach + Live Banner Destruction (`960×540`, Vulkan)** | **`3.49 ms`** (`287 FPS`) | **`5.22 ms`** (`192 FPS`) | **`3.04 ms`** (`329 FPS`!) | **`68.8%`** *(2 craters punched!)* | **`21.0%`** | **`0.00212%`** | `41` voxels carved + **`2` jagged rebar banner holes** cleanly excluded! |
| **Scene 3: Mirror Hall + Close Bot-Back Combat (`960×540`, Vulkan)** | **`3.38 ms`** (`296 FPS`) | **`5.01 ms`** (`200 FPS`) | **`3.59 ms`** (`279 FPS`!) | **`66.9%`** | **`78.1%`** | **`0.00041%`** | Articulated Soviet bots + angled backpacks + mirrors; combined **`8.60 ms` (`116 FPS`!)** |
| **Scene 1: GTX 1050 Ti CUDA (`960×540`, PTX SFU)** | **`8.74 ms`** | `27.93 ms` (`35.8 FPS`) | **`2.86 ms`** (`350 FPS`!) | **`93.1%`** | **`59.0%`** | **`0.00011%`** | Same `gpu_bundle` PTX SFU; Win11 Optimus WDDM flush bottleneck (`GI-11`) |
| **Scene 1: Intel UHD 630 Vulkan iGPU UMA (`960×540`)** | `32.44 ms` | `33.84 ms` (`29.6 FPS`) | **`3.03 ms`** (`330 FPS`!) | **`92.9%`** | **`58.9%`** | **`0.00000%`** | Portable `#gpu::kernel` runs unmodified on integrated laptop GPU w/ **0.0% bleed!** |
| **Pass-2 Pure-Goose Trainer (`trainer.goose`, 3 scenes + Round-2 HNM)** | `480×270` × 120f | **`9.00 s` total** | N/A | **`91.85%` holdout** | **`100.0%` holdout** | **`99.97%` FG protect** | `train=26,169`, `holdout=9,612`, `205` hardest crater/HUD/smoke pixels ×3 mined; `98.89%` surf acc |
| **Pass-2 Verification Suite (`games_pilot_verify.goose`)** | `960×540` × 24f | Vulkan live | **`2.88 ms`** (`347 FPS`!) | **`92.96%`** | **`49.96%`** | **`0.00000%`** | Q3 stop **`100.0 ms`**, RJ **`5.46×`**, `62` vox, **`2` banner holes**, `400` `#sm`, `--verdict=full PASS`, `0` unslop |

### Theoretical Silicon Performance Floor Roofline Analysis (Pass 2)

| Subsystem & Hardware | Theoretical Silicon Floor | Pass 1 Measured | **Pass 2 Measured (with 2× richer ACES/destruction/bots!)** | Efficiency vs Floor & Next Bottleneck to Crack |
| :--- | :---: | :---: | :---: | :--- |
| **GPU 3D Kernel (`960×540`, GTX 1050 Ti Pascal `112 GB/s`, `2.1 TFLOPS`, 768 CUDA cores)** | `~1.8–2.5 ms` (memory/SFU-bound 32-step DDA + SDF + shadows + bounce) | `4.86–5.95 ms` (software Newton `sqrt` + minimax `sin/cos/exp`) | **`3.38–4.43 ms`** (**1-cycle hardware SFU via `GI-01/GI-08` fix!**) | **~58–74% of theoretical floor!** Next wall: `GI-02` `float3` register packing & warp-coherent DDA binning (`~2.0 ms` achievable) |
| **GPU Readback (`960×540` × 4B = `2.07 MB` fb, PCIe 3.0 x16 ~12 GB/s)** | `~0.35 ms` raw DMA (`~1.2 ms` Vulkan sync fence) | `1.78 ms` Vulkan / `23.9 ms` CUDA | **`1.63–2.16 ms` Vulkan** / `19.2 ms` CUDA (WDDM flush) | Vulkan at **~70% of sync-fence floor**; CUDA needs 1-frame async overlap ring (`GI-11`) to hit `<0.5 ms` visible stall |
| **Black-Box P3 CPU ML (`960×540` scan + ROI T-MAC + Futamura MLP + warp, 12T AVX2 ~35 GB/s)** | `~1.2–1.8 ms` (2 MB frame scan + L1/L2 ROI T-MAC + bilinear relit warp) | `3.38–5.32 ms` | **`2.50–3.80 ms`** (`263–400 FPS`!, **`2.88 ms` verify avg**) | **~50–65% of theoretical floor!** Next wall: `f32x8` AVX2 Futamura `.gfm` v2 (`P3`) + `par for` stack arrays `>128 B` (`GI-15`) could push `<1.5 ms` (`660+ FPS`!) |

#### Pass 1 Historical Baseline (for Progression Comparison)
| Configuration | 3D Game GPU Kernel | 3D Game GPU E2E | Black-Box P3 CPU | Static Rec | Bot-Back Rec | FG Bleed |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Pass-1 GTX 1050 Ti Vulkan `960×540` | `4.86–5.95 ms` | `6.64–9.76 ms` | `3.38 ms` | `88.4–89.4%` | `60.9–67.5%` | `0.00016%` |
| Pass-1 GTX 1050 Ti Vulkan `1280×720` | `7.07–8.76 ms` | `10.11–12.19 ms` | `5.06–6.22 ms` | `86.0–95.8%` | `58.6–63.6%` | `0.00046%` |

### Head-to-Head vs Phase 44C & EmbyAd Architecture

| Dimension | Phase 44C Baseline (`p3_real_pipeline`) | **Games Pilot (`SECTOR-09` + Black-Box P3)** | EmbyAd-Class Commercial Reference |
| :--- | :--- | :--- | :--- |
| **Game Coupling** | Used oracle `ref_rgb` clean wall + known quad coords | **100% Strictly Black-Box (`const u32[:]` only; 0 game imports!)** | Black-box video stream (cloud/heavy GPU inference) |
| **Surfaces Handled** | 1 static wall | **Multi-surface: 3 static billboards + animated 16f video ad + 4 moving AI bot-back ads** | Static + moving surfaces |
| **ML Model Training** | Fixed hand-tuned weights | **Real GPU-rendered pure-Goose SGD trainer -> BLAKE3 `.gfm` + Futamura `gfork_ml::bake` Stage-2 IBP + 16-feat `int4` T-MAC** | Heavy PyTorch/TensorRT CNN/UNet (`~2–6 GiB` VRAM) |
| **dGPU VRAM Steal** | `0 MiB` | **`0 MiB` (runs entirely on CPU AVX2 + `par for`!)** | `1–4+ GiB` VRAM / dedicated encode GPU |
| **Latency & FG Bleed** | `2.37 ms` / `0.10%` bleed | **`3.38–6.22 ms` / `0.00015–0.00051%` bleed** | `15–50+ ms` pipeline latency |
| **Formal Verification** | `6/6` mutants | **`--verdict=full PASS`, `0` unslop, `0` traps, `sealed struct` Z3 + `#sm::machine` (`0 B` release) + `7/7` mutants killed** | None |

---

## 4. Empirical Surprises Log

1. **Surprise #1 — Vulkan SPIR-V Beat CUDA PTX by `4.6×` E2E (`6.64 ms` vs `30.84 ms`) AND `1.21×` Kernel (`4.86 ms` vs `6.39 ms`) on the Exact Same GTX 1050 Ti!**
   - We initially assumed CUDA would be faster on NVIDIA Pascal. Measuring live revealed two real mechanical truths: (a) CUDA `download_async` on Win11 WDDM allocates/frees pinned pages per frame (`~24 ms` overhead — logged as `GI-11`), whereas Vulkan `readback_u32s` took only `~1.8–2.5 ms`; and (b) NVIDIA's SPIR-V shader compiler scheduled our scalar branchy brickmap DDA registers ~20% tighter than PTX 6.0!
2. **Surprise #2 — Naive `par for` Over Tiny Moving Bot-Back ROIs Was `1.6×` SLOWER Than 1-Threaded (`10.41 ms` vs `6.08 ms`), While an Adaptive `>= 4096 px` Threshold Delivered a `3.08×` Speedup (`10.41 ms -> 3.38 ms`)!**
   - When 5 moving bot-back plates (`~480 px` each) were visible, waking 12 Windows worker threads per tiny ROI spent more time in barrier synchronization than computing pixels. Gating `par for` on `rw * rh >= 4096` immediately dropped 540p P3 latency to **`3.38 ms` (`296 FPS`, `0` SLA breaches)** and 720p to **`5.06 ms` (`198 FPS`)**!
3. **Surprise #3 — Conformal `CrcCalibrator` Finite-Sample Cold-Start Bound Triggered `bleed_alarm` on Frames `0..7` Even With `0.00%` Error!**
   - `crc_certified_risk_hi(st.crc)` mathematically outputs `1/(n+1) > 0.12` for `n < 8`. Combined with our Z3-proved rule `"do not raise 0 opacity under bleed_alarm"`, that suppressed ads on the first 8 frames until we added a statistically proper `st.total_frames >= 10` warmup gate.
4. **Surprise #4 — Pure-Goose GPU-Rendered Dataset + Neural-Net Training Took Only `3.67 s` End-to-End (Zero Python/PyTorch/ONNX)!**
   - Rendering 80 frames on Vulkan, harvesting `19,810` balanced 16-D raw-pixel samples, training BOTH `16->16->3` `P3SurfDet` and `16->16->2` `P3OccMlp` (28 epochs SGD+momentum with `4×` asymmetric FN penalty), verifying strict temporal holdout (`99.81%` acc, `100%` FG protection), and writing BLAKE3-signed `.gfm` + `128 B` `int4` T-MAC weights ran in **3.67 seconds** in a single standalone `.exe`!
5. **Surprise #5 — Our Red-Team Mutant `M7` Exposed Metric Dilution Before Shipping!**
   - Dividing foreground bleed pixels by *entire-screen* foreground pixels (dominated by the huge FPS rocket launcher far away from billboards) allowed a disabled-occlusion mutant to score `0.65% < 2.0%`. Tightening the verification gate to `< 0.05%` (while the real engine achieves **`0.00016%`** — 300× lower!) instantly killed `M7` (`7/7` killed, `0/7` survivors).
6. **Surprise #6 — `stdlib/math.goose` Empty Namespace Blocked `#gpu::kernel` `sqrt` (`GI-08`) & `GlslEmitter` Short-Circuit RHS Blocked `gpu_bundle` SPIR-V (`GI-10`)!**
   - Dogfooding a real 840-LOC 3D raymarcher caught 7 actionable compiler/stdlib gaps (`GI-08`–`GI-14`) with exact `file:line` repros for the main `fork` agent — proving the immense value of non-toy flagship demos!
7. **Surprise #7 — Fixing `GI-01` & `GI-08` (1-Cycle GPU SFU Intrinsics) Made Pass 2 FASTER Than Pass 1 Despite 2× Heavier Cinema Shading!**
   - Pass 2 added ACES filmic tonemapping, sRGB gamma, 4 warm sodium sconces, oily puddles, damp concrete grime, 6-part articulated Soviet bots, 5-part brushed-steel launcher, lower-left smoked-glass HUD, absorptive dark rocket smoke + ballistic sparks, and 3D parallax blasted banner rebar craters — yet replacing software Newton `sqrt` + minimax `sin/cos/exp` with 1-cycle hardware SFU instructions (`sqrt.approx.f32`, `sin/cos/ex2/floor/ceil/fma`) DROPPED `k_render_arena` from `4.86–5.95 ms` down to **`3.38–4.43 ms` (`226–296 FPS`!)**!
8. **Surprise #8 — Pass-2 Round-2 Hard-Negative Mining on Destroyed Banner Craters + HUD + Smoke Drove Live FG Bleed to `0.00000%`!**
   - Without Hard-Negative Mining, desaturated moody cyan/rust billboards can easily bleed onto glowing ember crater rims, soot coronas, or smoked-glass HUD borders. Mining the `205` hardest false-positive pixels across all 3 cinema scenes and oversampling them 3× in `trainer.goose` (`9.00 s` total!) achieved **`99.97%` holdout FG protection**, **`100.0%` bot-back holdout recall**, and **`0.00000%` live FG bleed** in `games_pilot_verify` and on Intel UHD 630 — cleanly wrapping ads around BOTH blasted jagged rebar holes AND mid-air rocket fireballs!
9. **Surprise #9 — Pinning CUDA Readback (`GI-11`) Exposed the Real Win11 Optimus WDDM Flush Wall!**
   - Routing `goose_cuda_dtoh_sync_u32` through persistent pinned `g_stage_pool` saved ~3 ms (`30.8 -> 27.9 ms`), revealing that the remaining ~19 ms on Win11 laptops with hybrid Intel/NVIDIA Optimus is the synchronous WDDM command-queue flush per `cuStreamSynchronize` — proving that a 1-frame async double-buffered ring (not just pinned alloc) is the true fix for CUDA parity!
10. **Surprise #10 — `gfork_opt::ProxyGate` Caught a Real `270p`→`540p` Multi-Fidelity Rank Inversion Live (`Spearman rho = 0.119`)!**
   - During Pass-3 MF-MOBO (`p3_mobo.goose`), low-fidelity `480×270` thought Stage-1 `stride=2` was nearly free (`32k` cells) and pushed 10/12 candidates to `stride=2`, whereas at `960×540` (`130k` cells) `stride=2` cost `+2.9 ms` for only `0.007` extra perceptual score. `gfork_opt::ProxyGate` automatically tripped (`rho = 0.119 < 0.60`), triggered 6 direct `540p` `qLogNParEGO` recovery evaluations, and discovered `PARETO_ND_10` (`stride=4, dc=0.56, scut=13.8, bcut=17.9`) — cutting UV swim **6.7× (`5.12 -> 0.77 px`)**, lifting moving bot-back recall **`+7.5%`**, and speeding P3 up **`3.4×` (`+501.7%` 2D Hypervolume!)**!
11. **Surprise #11 — Three Root Causes Behind Cut, Spanned & Missing Distant Ads (Visual Inspection Caught All 3!)**
   - *(a) Diamond-extrema slicing*: `min(x+y)/max(x-y)` slices oblique perspective trapezoids diagonally. Replacing it with **Andrew's Monotone-Chain Convex Hull (`O(H)` zero-sort over row extrema, remembering `+y` down flips `cross2d` sign!) → Visvalingam-Whyatt 4-vertex simplification + polar-angle CW ordering + sub-pixel edge snap** recovered exact full-trapezoid boundaries!
   - *(b) Mirror ground-truth label poisoning*: Labeling `bounce == 1` mirror-reflected billboards/bots as Class `0` in `trainer.goose` actively poisoned `P3SurfDet` against ALL low-contrast/misty/reflected banners! Tagging chrome-mirror reflections cleanly jumped holdout static recall **`97.3% → 99.73%`** and live Scene-3 bot-back recall **`78.3% → 87.43%`** — replacing ads seamlessly **even inside real-time 1-bounce chrome mirrors**!
   - *(c) Additive warm-sconce chroma inversion*: Warm orange sconce light (`+R`) flipped `(g+b)-2r` negative on the lit corner of cool billboards, causing our fast pre-screen to slice off lit corners before the MLP saw them! Adding a warm-sconce-invariant pre-screen + Koschmieder fog-invariant relative chromaticity jumped Scene-2 recall **`+18.6%` (`64.7% → 83.27%`)** and Scene-1 `720p` recall to **`95.15%` (`0.0%` bleed!)**!
12. **Surprise #12 — Adapting `dm-style` (`dadhi/dmax` PRs #208–210) OKLab/APCA-W3/Machado-CVD Science Into 3D Games Worked on Frame 1!**
   - Porting OKLab/OKLCH, APCA-W3 $L^c$, and Machado deuteranopia $\Delta E$ into a 190-LOC pure-Goose `percept.goose` module gave BOTH an **automated visual-polish CI gate (`GATE_PERCEPT_POLISH`)** AND **100% black-box seasonal OKLab ad blending** driven by external `ad_blend.cfg` (`--blend-profile cinema|clarity|subtle|vivid`) — making the exact same consumer ad look frost-kissed in Winter, sun-baked in Summer, rain-dimmed in Autumn, and crisp in Spring from raw pixels alone!

12. **Pass-5 Dogfood Breakthrough: General-Purpose Visual-VOPR (`packages/gfork_opt/visual_vopr.goose`) — Why Aggregate Metrics Lie & Closed-Loop Visual Fix-Guidance**:
   - **The Blind Spot**: Aggregate whole-screen recall (`static_rec = 93.7%`) completely hid 4 human-visible defects: (1) cross-banner spanning (`100%` pixel recall when 1 stretched slot spans 2 touching bots!), (2) 2-px border slicing (`EDGE_SLICE`) caused by `fit_convex_quad` half-cell vertical shrinkage + indiscriminate `n3` dilation eroding billboard rims next to dark steel bezels, (3) warm-sconce `can_step_bfs` vs Stage-1 parity mismatch shattering lit banner corners (`INST_UNDERCOV`), and (4) `min_cells = 6` + `MAX_SLOTS = 12` silently dropping distant/mirror banners (`FAR_MISS`), plus `percept.goose`'s `(x, y-16)` interior self-sampling blind spot on tall billboards!
   - **The Gfork Instrument (`0` C++, `0` new `stdlib/`, `0` new packages, `+0` lines in `correction_plan.md`)**: One ~500-LOC pure-Goose leaf module **`packages/gfork_opt/visual_vopr.goose`** composing directly with `stdlib/sim.goose` & `packages/gfork_opt/` (`FalsifyCampaign`/`CrcCalibrator`). In `<0.4 ms/frame` (stride-2 single pass + stack `16×16` confusion matrix), `audit_visual_frame` + `audit_quad_geometry` evaluate **7 worst-case per-instance invariants (`I1..I7`)** — Panoptic Quality (`PQ = SQ × RQ`), 1:1 slot purity/anti-spanning (`I2`), cohesion (`I2b`), 2-px inner boundary completeness (`I3`), CW convexity & homography Jacobian sign (`I4/I5`), distant zero-recall floor (`I6`), and **worst-slot** 4-side exterior-ring `dm-style` OKLab/APCA/CVD (`I7`) — returning signed VOPR robustness `rho <= 0` + shrunk culprit `(seed, frame, bbox, code)` + deterministic **`visual_fix_guidance(code)`**!
   - **Live Closed-Loop Proof on `SECTOR-09` (`Phase-A → Phase-B`)**:

| Visual-VOPR Arm (`visual_vopr_pilot.goose`) | Phase-A (Pass 4) `PQ` / `SQ` | Phase-B (Pass 5 Guided) `PQ` / `SQ` | `edge_slice` (Before → After) | `far_miss` (Before → After) |
| :--- | :---: | :---: | :---: | :---: |
| **`ARM0_PLAZA_4SEASON`** | `0.608` / `0.734` | **`0.650` / `0.776`** (`RQ=0.815`) | `63` → **`30` (`-52.4%`)** | `8` → **`7`** |
| **`ARM1_BANNER_CRATERS`** | `0.489` / `0.689` | **`0.537` / `0.763`** (`spans=0`) | `44` → **`26` (`-40.9%`)** | `13` → **`12`** |
| **`ARM2_MIRROR_TWINBOTS`** | `0.697` / `0.869` | **`0.681` / `0.868`** (`twists=0`) | `113` → **`86` (`-23.9%`)** | `17` → **`16`** |
| **`ARM3_FUZZ_OBLIQUE_FAR`** *(seeded `sim::Sim`)* | `0.488` / `0.665` | **`0.518` / `0.704`** (`spans=0`) | `22` → **`8` (`-63.6%`)** | `4` → **`2` (`-50.0%`)** |
| **`games_pilot_verify.goose` (`GATE_VISUAL_VOPR`)** | *(no panoptic gate)* | **`PQ=0.688` / `SQ=0.917` / `spans=0` / `twists=0`** | **`99.07%` static rec** | **`0.0021%` FG bleed** |
| **5-Mutant Visual Red-Team Gate (`VM1..VM5`)** | *(aggregate recall missed 4/5)* | **`5/5` KILLED** (`VM1` span, `VM2` cut, `VM3` far miss, `VM4` twist, `VM5` glare `Lc=96.3`) | `5.38 s` total | `0` unslop / `PASS` |

   - **Cross-Domain Generalization**: Promoted in-place into **`CP-163`** (`48C` & optional `47D` browser UI smoke audit) with `+0` lines in `correction_plan.md` — directly reusable via `git show games-pilot-p3:packages/gfork_opt/visual_vopr.goose` for `#gpu::kernel` shaders, CV/AR pipelines, Web/WASM/`dm-style` UIs, `46A` `goose replay` visual traces, and `48C` multi-objective visual superoptimization!

13. **Pass-6 Dogfood Breakthrough: `gfork_ml::bake_f32x8` AVX2 Futamura Baker (`CP-163`), 12-Thread `f32` Stage 4B & `PQ = 0.885 / SQ = 0.995` (`2.51 ms` / `398 FPS` P3!)**:
   - **Root Cause of Pass-5 `6–14 ms` P3 Floor**: (a) `gfork_ml::bake` emitted scalar `f64` loops with ~300 runtime `float_text::f64_from_bits` calls per inference; (b) `extract_pixel_features` used a 128-B `f64[16]` vector with 27 float luma unpacks/muls; (c) Stage 4B physical relighting ran single-threaded in `f64` across 100k–250k billboard pixels + a redundant 518k-pixel matte-counting RAM scan; and (d) unconditional `n3` dilation on compact `mv == 2` (`8–16 px`) bot-backs eroded 25–45% of their area, dropping Panoptic `TP`!
   - **Pure-Goose `CP-163` Primitive (`packages/gfork_ml/bake.goose` — `0` C++, `0` extern escapes)**: `gfork_ml::bake_f32x8` transposes `W1` column-major at comptime into 32-byte aligned `.rodata` `vsimd::f32x8` YMM vectors (8 hidden neurons/register -> 32 AVX2 FMAs for `16→16`), emits cross-OS deterministic integer fixed-point `f32` literals, keeps full BLAKE3 content-pin + Stage-2 outward-rounded IBP certification, and uses value-constructed ReLU (`vsimd::f32x8 { v: [...] }`) so it is 100% `checkfree pure fn`, `par for` data-race-free, and `0`-escape under `goose check --verdict=full`!
   - **Live Hardware Proof (`--release --cpu=native`, `0` SLA breaches across ALL 3 scenes)**:

| Metric / Visual-VOPR Arm | Pass 4 (Baseline) | Pass 5 (V-VOPR v1) | Pass 6 (`bake_f32x8` + `par-f32` 4B) | Gain (Pass 4 → Pass 6) |
| :--- | :---: | :---: | :---: | :---: |
| **Scene 1 P3 Latency (`960×540`)** | `4.56 ms` (`219 FPS`) | `7.64 ms` | **`2.51 ms` (`398 FPS`!)** | **`3.04×` vs P5 / `1.82×` vs P4** |
| **Scene 2 P3 Latency (`960×540`)** | `5.01 ms` (`200 FPS`) | `7.65 ms` | **`2.69 ms` (`371 FPS`!)** | **`2.84×` vs P5, `0` SLA breaches** |
| **Scene 3 P3 Latency & Bot Recall** | `6.62 ms` / `87.43%` | `8.61 ms` / `88.15%` | **`3.92 ms` (`255 FPS`) / `98.54%`!** | **`2.20×` faster & `+11.1%` bot rec** |
| **`games_pilot_verify` (`GATE_VISUAL_VOPR`)** | *(no PQ gate)* | `PQ=0.688` / `SQ=0.917` / `6.16 ms` | **`PQ=0.885` / `SQ=0.995` / `2.92 ms` (`343 FPS`)** | **`+28.6%` PQ, `99.07%` static, `95.25%` bot** |
| **`ARM0_PLAZA_4SEASON` (`PQ` / `edge_slice`)** | `0.608` / `63` | `0.650` / `30` | **`0.732` / `8`** (`spans=0`) | **`+20.4%` PQ, `-87.3%` edge slices** |
| **`ARM1_BANNER_CRATERS` (`PQ` / `edge_slice`)** | `0.489` / `44` | `0.537` / `26` | **`0.716` / `14`** (`spans=0`) | **`+46.4%` PQ, `-68.2%` edge slices** |
| **`ARM2_MIRROR_TWINBOTS` (`PQ` / `edge_slice`)** | `0.697` / `113` | `0.681` / `86` | **`0.739` / `31`** (`SQ=0.938`) | **`+6.0%` PQ, `-72.6%` edge slices** |
| **`ARM3_FUZZ_OBLIQUE_FAR` (`PQ` / `far_miss`)** | `0.488` / `4` (`22` slice) | `0.518` / `2` (`8` slice) | **`0.567` / `1` (`3` slice)** (`spans=0`) | **`+16.2%` PQ, `-75%` far miss, `-86.4%` slice** |

14. **Pass-7 Massive `fork @ a3db7679` Re-Sync & Bidirectional Cross-Domain Synthesis (Phases 46–48A ↔ `SECTOR-09`)**:
   - **Zero-Diff Compiler Rebase (`0` C++ / `0` C core overrides!)**: Merging `fork @ a3db7679` (`Phase 46` + `Phase 47` complete!) dropped ALL 3 Pass-2 branch overrides (`src/par.h`, `src/gpu_emit.h`, `packages/cuda_rt/src/cuda_rt.c`) cleanly to `0` diff while immediately delivering:
     1. **`47A` 1-cycle `rsqrt`/`abs`/`min`/`max`/`clamp`/`fract` SFUs**: Replacing 12+ per-pixel `1/sqrt` chains in `render_gpu.goose` cut live GPU kernel latency by **`-12.3%` to `-14.1%`** (`Scene 1: 5.17 → 4.53 ms` / `E2E 6.28 ms` / **`P3 2.34 ms = 427 FPS`**; `Scene 2: 3.38 → 3.01 ms = 332 FPS` / `E2E 4.78 ms` / **`P3 2.64 ms = 379 FPS`**; `CUDA Scene 1`: **`P3 2.29 ms = 437 FPS`**, `98.82%` static, `96.13%` bot-back, `0.0%` bleed!).
     2. **`47B-1` direct runtime `#import_file`**: Deleted the 11-LOC `#insert #run` `P3_TMAC_RODATA` byte-emitter in `p3_ml.goose` (cutting comptime TCB from `12` down to `7` directives!).
     3. **`47B-2` TLA+ Speedups & `98/2` `goose tla review`**: Authored **`examples/games_pilot/sector09_p3_pipeline.tla`** modeling 0-frame lockstep, `AtomicSnap<Homog8>` seqlock, and multi-slot `AdSlotMachine` + `\* @mutex AntiSpanExclusive`. Running `goose tla review --format=agent` caught 62 weak-invariant / redundant-guard mutants on draft 1, driving exact lockstep/seqlock/binding invariants that verified **`7,851` states (`1,450` distinct, exact BFS `0` collisions) in `41 ms`**!
   - **Extended Visual-VOPR as Universal Agentic Verification Pattern**: Upgraded `packages/gfork_opt/visual_vopr.goose` to strict `import std, math;` (`0` OS/FS/GPU deps -> `<15 KiB` `wasm32` portable for `47D`), domain-neutral `visual_fix_guidance(code)`, compact `<=4 KB` `format_agent_packet` (`gfork.visual_vopr.v1` mirroring `47B-2`'s `gfork.review.v1 --format=agent`), and `<2 ms` pure-CPU `64×64` `visual_vopr_self_test()` (`5/5` synthetic mutants — plugging straight into `48B` `CP-218` verifier `--self-test`, `48C` `opt_eval1` CAS receipts, and `49B` `gfork_mem` `TrustTier.VerifierProved`!).
   - **Next Silicon Floor (`~1.26 ms` / `~790 FPS` P3 — Unlocked by `47A` `GI-15` + `CP-163/173/174`)**: `47A`'s `GI-15` (`>128 B` `par for` C-stack arrays) + `CP-174`'s `pure extern` `v32_{max,min,fma}_f32` unlock **8-pixel horizontal SoA batching (`bake_f32x8_batch8`, `f32x8[16] = 512 B`, 8-YMM accumulator tiling = 100% Skylake FMA port saturation -> `~19 cyc/px`)**, unifying seamlessly with `CP-173`'s `FP8`/`Q8_0` (`1 B/w` tier for `>=32 KiB` nets) + Helion L1D/YMM pruner, `CP-035` (`GOOSE_NO_HW` A/B parity), `CP-172` (`--fail-on-vec-missed` & `--fp-contract=off|fast`), and `48A` `ModelSlotRing`/`.note.gfork.cert` hot-swap admission!
   - **5 Residual Gaps Audited & Logged in `CP-174` (`48C-0`)**: (1) `GI-13b` `ParCheck::Classify` (`src/par.h:107-128`) rejecting `h0.v[r] = 0.0` struct fixed-array fields; (2) `GI-14b` relative CLI paths mismatching `#insert #run app::wire` injected package sources; (3) `GI-04` discrete `gpu::acquire_host<T>` (`stdlib/gpu.goose:777-819`) still allocating through `emu_alloc_bytes`; (4) `GI-09` Win32 eager `z3.lib` link lacking `/DELAYLOAD:libz3.dll`; (5) `GI-16` `vsimd::simd_raw::v32_{max,min,fma}_f32` non-`pure` + `GlslEmitter::CollectHelpers:2825` empty-ns skip!

15. **Pass-9 Complete Playable Game, CleverLang × Futamura Zero-Trap UI, Calm Realistic Graphics, Controlled CV/Resolution/MF-MOBO Stability Experiments & Emerging Proposals for `fork`**:
   - **Controlled Scientific Experiments Settling Video Jitter/Undulation & Ad Foreignness**:
     We systematically tested 5 hypotheses on the live GTX 1050 Ti GPU (`visual_vopr_pilot.exe` 48-frame consecutive 30-FPS campaigns + `games_pilot_verify.exe` + `p3_mobo.exe`):

| Experiment | Method / Hypothesis Tested | `verify` `max_wob` / `max_jit` / `ebleed` | `ARM0` `jit_max` / `wob_max` / `jitter#` | `ARM1` `jit_max` / `wob_max` / `uv_rms` | Verdict & Root-Cause Insight |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **Exp 1A** | Interior 16-pt 2D Lucas-Kanade optical flow + `gs=2` + sub-px + mipmaps | `4.92°` / `3.86 px` / `4.40%` | `7.83 px` / `44.3°` / `132` | `31.6 px` / `30.4°` / `0.044` | **Rejected (aperture problem!)**: flat carrier interiors with `y&3` scanlines have `gx≈0`, causing horizontal LK drift; transparent reflex-sight glass bled cyan carrier (`33.8%` `ARM1` bleed). |
| **Exp 1B** | Replace interior LK with Huber-IRLS 3-DOF similarity + non-rigid damping (`max_nr=0.9 px`) + match-only pickups | `2.79°` / `2.36 px` / `3.86%` | `7.07 px` / `37.2°` / `108` | `31.6 px` / `27.3°` / `0.059` | **Partial win**: cut `verify` jitter/wobble ~2×, but symmetric `0.9 px` clamp froze un-occluding quads at half-width (`ARM2 uv_rms=0.369`). |
| **Exp 1C** | Opaque smoked-amber reflex sight + `gs=3` + retrained Pass-9 ML (`trainer.exe` `6.1 s`, `99.94%` FG protect) | `6.81°` / `2.82 px` / `2.57%` | `5.17 px` / `26.7°` / `111` | `40.4 px` / `15.1°` / `0.056` | **Bleed fixed**: `ARM0` ebleed `4.25% → 0.90%`, `ARM3` ebleed `0.0%`; proved reflex sight pass-through caused the bleed. |
| **Exp 2A** | Ridge Huber-IRLS 4-line fit + asymmetric un-occlusion (`area_growing`) + opaque muzzle core | `15.7°` / `6.16 px` / `2.62%` | `10.0 px` / `26.1°` / `101` | `42.2 px` / `26.2°` / `0.032` | **Un-occlusion solved** (`ARM2 uv_rms 0.386 → 0.231`), but independent per-corner `vel_filter_step` (`+0.72*dx_hat`) caused overshoot ringing! |
| **Exp 3** | **Resolution A/B (`540p` vs `1280×720`)** | *(campaign only)* | `52.7 px` / `28.2°` / `184` | `111.6 px` / `32.6°` / `0.033` | **Proved NOT a resolution problem**: 720p worsened raw pixel jitter (`52.7 px` vs `10.0 px`) — root cause is coarse-grid phase aliasing + ringing corner filters! |
| **Exp 4** | **Direct 1-px Edge-Normal Sub-Pixel Bezel Tracker** (`±7 px` normal rays, **MAP temporal slope prior** `a=(cov+λ·prev_a)/(var+λ)`) + **Zero-Overshoot Coupled Centroid/Shape Filter** + 3-level Jacobian mipmaps | **`0.95°` / `4.80 px` / `2.25%`** | **`5.29 px` / `6.54°` / `32`** (`slice=0`) | **`10.5 px` / `7.76°` / `0.034`** (`jitter=17`) | **BREAKTHROUGH**: **6.8× lower `ARM0` wobble (`44.3° → 6.54°`)**, **4.1× fewer jitter events**, **`0.95°` verify wobble**, **`0` edge slices**, rock-solid consecutive frames! |
| **Exp 5** | **Upgraded Visual-VOPR MF-MOBO (`p3_mobo.goose`)** on 90 consecutive 30-FPS frames (`w_stab=0.85`, generous `<=12 ms` budget, `ProxyGate Spearman rho=0.853`) | **`+17.3%` HV lift** (`3.96 → 4.64`) | `1.36 px` avg jit, `1.40°` avg wob | `0.052` avg und, `0.041%` avg ebleed (`3.85 ms`) | **Settled**: MF-MOBO automatically chose `gs=3` (1-px edge-normal already locks bezels!), `surf_thresh=0.04`, stronger MAP slope prior (`stat_beta=0.87`, `λ=522`), & `occ_bias` protection! |

   - **5 Emerging Generalizable Proposals Worth Promoting Directly Into `fork`**:
     1. **Proposal P9-1 (`packages/gfork_ui/` — CleverLang `clever-tui` × Gfork Futamura 1st-Projection Zero-Trap Layout Algebra)**:
        Inspired by CleverLang's `clever-tui` (`Rect`/`Constraint` pure layout algebra + `@noabort` bounds proofs) fused with Gfork's `#insert #run emit(...)`, `examples/games_pilot/ui_layout.goose` (`import std;` ONLY — zero OS/GPU deps, 100% portable to TUI, Win32, and `47D` `wasm32`!) solves declarative constraint trees ONCE at compile time (`#run`), proves bounds-inclusion & pairwise sibling disjointness via compile-time `#assert`, and emits static `0`-alloc coordinate tables (`ui_futamura.goose`). **Promote `ui_layout` into a tiny `packages/gfork_ui/layout.goose` (`<=150 LOC`)** with `split_h`/`split_v`/`grid` so every Gfork CLI/TUI/WASM/GUI app gets compiler-proved zero-overlap UIs for `0 B` runtime layout cost!
     2. **Proposal P9-2 (`packages/gfork_opt/` — Broadcast-Grade Direct Edge-Normal Sub-Pixel Tracker & Coupled Zero-Overshoot Filter)**:
        The mathematical split — unclamped 3-DOF rigid similarity motion `(tx, ty, sc)` + 1-px edge-normal MAP-regularized line fit (`a_map = (cov + λ·prev_a)/(var + λ)` with zero-lag intercept `b_map = mv - a_map·mu`) + zero-overshoot coupled `(centroid, shape)` smoothing — beat both interior Lucas-Kanade optical flow (aperture failure on uniform panels) and independent velocity-predicted OneEuro corner filters (overshoot ringing). Worth extracting as a reusable planar-tracking primitive in `packages/gfork_opt/` for AR/broadcast/robotics tracking.
     3. **Proposal P9-3 (Consecutive-Frame Visual-VOPR Objectives in `48C` Superoptimization / MF-MOBO)**:
        Switching `p3_mobo.goose` from strided 10-FPS recall/speed proxies to **consecutive 30-FPS `VisualReport` objectives** lifted `ProxyGate` calibration from `rho = 0.119` (Pass 3 inversion!) to **`Spearman rho = 0.853`** (`0` tripped restarts, `+17.3%` HV). Recommendation for `48C` / `gfork_opt`: any temporal pipeline optimized with MF-MOBO must feed consecutive frames (`step_stride = 1`) into `ProxyGate`-calibrated stability metrics.
     4. **Proposal P9-4 (Precomputed 3-Level Mipmap Pyramid + Exact Projective Homography Jacobian LOD in `SharedPage<u8>`)**:
        Packing `MIP0 + MIP1 + MIP2` inside one immutable `linear SharedPage<u8>` (`+31.25%` memory) and computing exact screen-space projective footprint `max(||∂(u,v)/∂x||², ||∂(u,v)/∂y||²)` eliminated oblique text moiré/shimmer with `0` hot-loop allocations. Reusable helper for any software rasterizer / video compositor / WASM canvas renderer in Gfork.
     5. **Proposal P9-5 (`packages/gfork_win/` — Atomic Capture-Transition Input Flush + `WM_CHAR` Ring)**:
        Clearing `keys/mbtns/mbtns_edge/mdx/mdy/hotkeys_edge/nav_edge/char_len` atomically on BOTH capture acquire and release (plus `WM_KILLFOCUS`) prevents UI menu clicks from firing Weapon Frame 1 in interactive apps, while the 64-byte `WM_CHAR` ring unlocks zero-dependency live text inputs in native Gfork Win32 apps without pulling in ImGui/SDL.

14. **Pass-10 Update — Deterministic `.s09rec` Input-Stream Replay Player, Generalized 2D Futamura `split_axis`, Cross-File Semantic Compression & `0`-Finding `--unslop` Closure**:
   - **Deterministic Match Recorder & Interactive Replay Player (`examples/games_pilot/replay.goose`, `173 LOC`)**:
     - Rather than recording lossy/huge video frames (`>30 MiB/s` raw), recording quantized `1e-6` fixed-point `PlayerInput` streams (`36 B` LE header + `20 B/tick` = **`2.4 KiB/s`**, `~144 KiB/min`, 100% bit-exact BLAKE3 parity between live match & replay, and `0`-pixel diff across all 48 GPU frames!) turns `sector09.exe` itself into an instant-seekable interactive Replay Player where users can toggle the **Live Black-Box Stream Ad Embed Hood ON/OFF/SPLIT/MATTE**, cycle ad creatives, edit custom text, or switch blend moods in real time over the exact same recorded match!
     - **Emerging Generalizable Pattern (Proposal P10-1 — Deterministic Input-Stream Replay Primitive for VOPR/Games/Simulations)**: Feeding the exact same `pack_tick -> unpack_tick` quantized input into live simulation (`log_record_input`) guarantees zero float-drift between live runs and `.s09rec` playback without snapshotting world state, enabling instant deterministic timeline scrubbing (`seek_to`), regression bug repros, and live post-processing/ML overlay evaluation on identical recordings.
   - **Generalized 2D Zero-Trap Futamura Layout (`examples/games_pilot/ui_layout.goose`, strict `import std;` ONLY)**:
     - Collapsed separate vertical/horizontal splitters into a single hardened `split_axis(parent, cons, gap, horiz, out)` (safe under zero/negative extents, negative `gap`, and `span < gap * (lim - 1)`) + `verify_siblings` + `emit_rect_table`, solving the 11-row modal menu, 2-button horizontal Pause row, AND 4-widget Replay Player transport bar once at compile time (`#run`). Ready to extract directly into `packages/gfork_ui/layout.goose`.
   - **Cross-File Semantic Compression & `0`-Finding `--unslop` Closure**:
     - Unified `render_gpu::{open_arena_gpu, open_vulkan_or_best, upload_world_if_dirty, dispatch_arena_pair}` and `p3_ml::{compose_embed_hood, eval_gbuf_frame, audit_p3_visual_frame}` across all 5 pilot entry points (`main`, `games_pilot_verify`, `visual_vopr_pilot`, `p3_mobo`, `trainer`), cutting `~240 LOC` of duplicated boilerplate (`-42` net LOC in `verify`, `-82` in `p3_mobo`, `-74` in `visual_vopr_pilot`, `-41` in `trainer`).
     - Deduplicated `packages/gfork_opt/ad.goose` (`rev_const -> rev_var`), eliminating the sole remaining `--unslop` finding (`[us_37b6a4cb] U5`) so **`goose check --unslop --fail-on-proven`** reports **`0` findings and `0` warnings across all 5 pilot binaries**!
     - Round-3 `/ponytails` + Generalization audit: **`CONVERGED (0 P0, 0 P1, 0 P2)`** (10 real findings caught & fixed across Rounds 1–2, including mid-match recording determinism flush, Replay EOF auto-rewind, `F5` `record_enabled` sync, `split_axis` degenerate bounds, Pause Row 10 dead-gap/hover fix, and `EMBED_OFF -> ON` temporal reset).

15. **Pass-11 Update — Ground-Up Quake III Arena Smooth Analytic PBR Ray-Tracer, 3D Muzzle-Aligned Rocket Launcher, 40s Action Replay & Portable SPIR-V/Z3 GPU Ergonomics**:
   - **Scrapped Blocky `1.0 m` Voxel Renderer -> Smooth Floating-Point Analytic PBR Ray-Tracer (`render_gpu.goose`, `-613 LOC` net smaller!)**:
     - Replaced voxel DDA staircasing with smooth analytic architecture (beveled travertine/basalt courtyard, chiseled ashlar masonry with band-limited bump normals, 4 exact wedge ramps, 5 fluted cylindrical columns + live 3D CSG spherical blast cavities `WorldCrater[8]`, twin chrome mirrors, Cook-Torrance GGX PBR, real analytical sun shadow rays `trace_sun_shadow`, noise-free analytic AO, and carrier-boundary-safe `2× RGSS` anti-aliasing `primary_surf == s_surf`) — running at **`13.4–15.0 ms` Vulkan (`65–74 FPS` raw, `50–55 FPS` E2E)** on GTX 1050 Ti!
     - Replaced 2D screen-edge launcher with a **true 3D camera-space ray-traced Q3 4-round rotary launcher** (`hit_cyl_t` unified axis-agnostic cylinder intersector) positioned naturally in lower-right-center pointing straight at the crosshair, paired with exact 3D muzzle-tip rocket spawning (`trace_crosshair_dist` + `spawn_rocket_at` in `gsim.goose`) that preserves the `5.46×` Q3 rocket-jump apex at point-blank.
   - **Emerging Gfork GPU Compiler & Verification Learnings Worth Tracking in `fork`**:
     1. **Proposal P11-1 (`gpu_bundle` Silent SPIR-V Fallback Guard)**: When a `#gpu::kernel` uses `i64` locals, untyped `f64` branch literals, or GLSL `bool == bool` equality, `gpu_bundle` can emit PTX-only while dropping SPIR-V silently (passing CUDA builds while failing Vulkan `gpu::load_bundle` at runtime). Recommendation: emit a loud compiler warning (or hard error under `--strict-gpu`) whenever `gpu_bundle` drops any target backend, and auto-lower `bool == bool` to `(!a != b)` in `GlslEmitter`!
     2. **Proposal P11-2 (Z3 Signed `i32` Offset-Wrap Ergonomics in `#gpu::kernel`)**: Checking `if b + 9 < scene_f.len` on a signed `i32` fails Z3 bounds proof due to potential signed overflow of `b + 9`, whereas `if b < 0 || b > 374` proves instantly. Documenting or recognizing constant-stride index ranges in Z3's GPU bounds prover removes boilerplate index guards.
     3. **Proposal P11-3 (Physical + Geometric Tracking Invariants in Black-Box Visual-VOPR)**:
        - Enforcing upright CW orientation (`top_y < bot_y && lft_x < rgt_x`) in `align_quad_temporal` prevents 90°/180° flips on compact square moving targets.
        - Anisotropic `(sx, sy)` scale prediction for vertical rotating actors (`cls == 2`) tracks yaw foreshortening cleanly without destabilizing static planar surfaces.
        - 3-cluster UV-overlap-validated splitting in `unpack_gbuf` (with deferred ID allocation) cleanly separates direct + dual-mirror instances without falsely splitting crater-bisected billboards.
     - Retrained `P3SurfDet` (`99.76%`), `P3OccMlp` (`99.94%` FG protect), and T-MAC `int4` on the Q3 PBR renderer (`16.6 s`); verified **`0` `--unslop` findings across all 5 targets**, **`GAMES_PILOT_VERIFY_ALL_PASS`** (`PQ=0.916, RQ=1.0, last_uv_rms=0.051, max_jit=2.08 px, max_wob=1.16°, max_undul=0.128, avg_p3_ms=2.30–2.60 ms`), **`VISUAL_VOPR_MUTANTS_KILLED=12/12`** (`22.5 s`), and Round-3 `/ponytails` **`CONVERGED (0 P0, 0 P1, 0 P2)`**!
