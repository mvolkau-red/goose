# Research: Dreamy Voxels, Artifact-Free Smooth Clay & Silky Blurred Shadows (`EXP-DREAMY-VOXELS`)

> **Scope**: Deep-dive 3-Spectre Trio (`Beyond Explorer`, `Mechanic`, `Pragmatic Architect`) + **real-metal dual-GPU prototype shootout** on **NVIDIA GTX 1050 Ti (Vulkan)** and **Intel UHD 630 (Potato iGPU Vulkan)** @ `960×540`, inspecting side-by-side renders & zoomed crops across 5 concrete implementations (`P0_BASE` through `P4_HIRES96_HALF`).
> **Sources Synthesized**: Alex Evans (*Dreams*, SIGGRAPH 2015), Sebastian Aaltonen (*Claybook*, GDC 2018 — triangulated SDF soft shadows & 3D SDF mipmaps), Tomasz Stachowiak (*Tiny Glade*, GPC 2024/2025 — pastel GI & edge-preserving À-Trous denoising), plus Gfork's live `sculpt_clay.goose` / `farm_gpu.goose` / `shinkai_w2.goose` / `src/par.h`.

---

## 1. Root-Cause Visual Forensics of Current `CREAMY FARM` (`7e0da1f2`)

Direct high-resolution pixel inspection of `docs/assets/creamy_farm_showcase.png` (`P0_BASE`) + GPU kernel profiling diagnosed **6 compounding root causes** of every visible small artifact:

| # | Visible Artifact in `P0_BASE` | Exact Root Cause in `farm_gpu.goose` / `farm_world.goose` | Proven Fix |
| :-: | :--- | :--- | :--- |
| **1** | **White sky-hole smudges** behind flying pie & on left meadow | `34`-step clay raymarch exhaustion + aggressive `0.96` step factor on non-1-Lipschitz `sd_ellipsoid` / `CLAY_OP_SUB` exits with `hit_kind == 0` (sky) | **`44`-step conservative march (`0.88`) + 0-load Secant root snap** (`< 0.5 mm` iso-surface precision) |
| **2** | **Blocky `0.50 m` rectangular shadow & AO quilt** on buttercream courtyard + Peter-Panning | Nearest-voxel rounded shadow & AO lookup + huge `+0.48 m` normal bias + `+0.24 m` SDF pad (`±0.84` luminance jump across `0.5 m` cell boundaries!) | **Multi-scale trilinear `L0→L1→L2` Aaltonen (2018) triangulated soft shadow** (`n_off = 0.26 m`, `st_t = 0.28 + ign·0.24`, backface skip `ndl <= 0.04`) + **2-pass `3×3` À-Trous blur** |
| **3** | **Floating animals** (0 ground shadows under Goose/Rooster/Pig/Sheep) | Dynamic entities in `ent_f` are never tested in the shadow/contact loop | **Closed-form Analytic Entity Soft Shadows + Soft Contact Puddle** (`0` extra SSBOs, `~0.014 ms` 1050 Ti / `~0.066 ms` UHD 630) |
| **4** | **Zero colored bounce GI** & flat cartoon pond | Hardcoded lavender shadow fill (`0` indirect color bleed from strawberry roof / pistachio hills); pond uses hardcoded ellipse & flat noise | **Dirty-only `72 KiB` `mip12` (`L1 32×16×32 + L2 16×8×16`)** storing surface-weighted sunlit pastel radiance -> **3-cone rotated bounce GI** + **blurred pond reflections + dynamic `L0` SDF shoreline foam** (`0.000 ms/frame` steady-state!) |
| **5** | **Blocky nearest-corner gloss + `56`-load normal bottleneck (`~3.4 ms` UHD 630) + `0.50 m` stripes** | `hit_m16` gloss never interpolated; `8×7 = 56` scattered SSBO loads for `2`-cell normal stencil; `((x+z)&7)<3` voxel stripes; `0.50 m` cell under-samples `0.42 m` trunks/fences | **Algebraic `20`-load `±0.5`-cell Trilinear CD normal** (incremental `for c in 0..8` -> `<= 24` live regs, `2.8×` fewer loads, `C^0` continuous everywhere, smooth RGB + smooth gloss!) + **FREE `0.40 m` tight framing** (`25.6×12.8×25.6 m` on same `512 KiB` buffer = **`1.95×` density, `0` B, `0.00 ms`**) + smooth world-space meadow tint |
| **6** | **SSBO saturation (`8/8`) & ParCheck in-place mip ban (`src/par.h:976, 1574`)** | `k_render_creamy_farm` uses all `8/8` SSBOs; ParCheck forbids in-place read-8-children + write-offset on one `distinct` buffer | **SSBO compaction**: merge `tile_t0+tile_mask -> tile_pack` (`-1` SSBO) + `cam_p+ent_f -> scene_f[144]` (`-1` SSBO), reuse **`gfork_gfx::pack_gbuf_anime`** (`d16 | oct_n10<<16 | oid<<26`, `0` extra VRAM!), and build `d_mip12` (`72 KiB`) via 2 `IK_GID_X` dirty-only kernels |

---

## 2. Real-Metal Dual-GPU Shootout Results (`960×540`, GTX 1050 Ti + Intel UHD 630)

Built & executed in isolated scratch harnesses (`scratch/exp_dreamy_voxels.goose` V1 & `scratch/exp_dreamy_v2.goose` V2; `100%` ParCheck + Z3 `abortfree`, `<= 8` SSBOs, `0` C++, `0` edits to `packages/` or `examples/`).

### V2 Clean Shootout (Visual Bugs Fixed + Register-Lean Incremental `20`-Load Normal)

| Prototype (`960×540` + Muon Gelato `K=4 9³` LUT9) | **GTX 1050 Ti (VK)** | **Intel UHD 630 (VK)** | Floor Roughness *(↓ smoother)* | Foot Contact Shadow *(↑ grounded)* | `I12` Alias Margin | UHD 630 `>= 60 FPS` Gate |
| :--- | ---: | ---: | ---: | ---: | ---: | :---: |
| **`P0_BASE`** (Current `64³ @ 0.50 m`, 56-ld norm, nearest sh, 0 GI) | `3.60 ms` (`278 FPS`) | `10.86 ms` (`92.1 FPS`) | `0.01701` | `0.0087` | `+3.42 dB` | PASS (artifacts) |
| **`P1_MIP_V2`** (Full-res inline `L0/L1/L2` Aaltonen + 3-cone GI) | `3.77 ms` (`265 FPS`) | `18.82 ms` (`53.1 FPS`) | `0.01511` | `0.0243` | `+3.44 dB` | **FAIL (`< 60 FPS`)** |
| **`P3_1P_ATROUS`** (`64³ @ 0.40 m` + `480×270` IGN + 1-pass À-Trous) | **`2.71 ms` (`369 FPS`)** | **`11.15 ms` (`89.7 FPS`)** | `0.01452` | `0.0165` | **`+3.49 dB`** | **PASS (`+5.5 ms` spare)** |
| **`P3_2P_ATROUS` (🏆 WINNER)** (`64³ @ 0.40 m` + `480×270` IGN + **2-pass `3×3` À-Trous `stride=1,2`** = `14×14` full-res watercolor velvet!) | **`2.81 ms` (`355 FPS`, `1.28×` faster than `P0`!)** | **`11.38 ms` (`87.9 FPS`, `+0.52 ms` vs `P0`!)** | **`0.01450` (smoothest!)** | **`0.0166` (`1.9×` `P0`)** | **`+3.43 dB`** | **PASS (`+5.3 ms` spare!)** |

**Per-Pass Millisecond Breakdown of Winner `P3_2P_ATROUS` (`960×540`)**:
- `k_clay_mip_l1 + k_clay_mip_pack12` (dirty edit frames ONLY -> **`0.000 ms/frame` steady-state**): `0.140 ms` (1050 Ti) / `0.094 ms` (UHD 630).
- `k_gbuf_64_lean` (`960×540`, 44-step Secant + **20-load incremental CD normal**): **`1.60 ms`** (1050 Ti) / **`7.02 ms`** (UHD 630 — `-3.8 ms` vs baseline!).
- `k_half_shgi_64` (`480×270`, `518 KiB` L2/L3-resident, 9-step IGN Aaltonen `L0→L1→L2` + 3-cone rotated pastel GI + analytic entity shadows): **`0.28 ms`** (1050 Ti) / **`1.16 ms`** (UHD 630).
- `k_atrous_half × 2` (`480×270`, `stride = 1, 2`, depth+oct-normal+oid edge-stopping): **`0.23 ms`** (1050 Ti) / **`0.74 ms`** (UHD 630).
- `k_upsample_shade_v2` (`960×540`, strict-`oid` halo-free `2×2` joint-bilateral upsample + crisp shade): **`0.25 ms`** (1050 Ti) / **`1.04 ms`** (UHD 630).

### V1 Empirical Hardware-Cliff Probes (Why `P2`, `P4`, Sparse Bricks & Tricubic Were Killed)

| Killed Variant | Measured V1 Delta vs `P3_HALF_ATROUS` | Exact Hardware Reason |
| :--- | :--- | :--- |
| **`P4_HIRES96_HALF`** (`96×48×96`, `1.69 MiB` L0 + `243 KiB` mip12) | **`+11.6%` ms** 1050 Ti (`2.99 vs 2.68 ms`), **`+22.6%` ms** UHD 630 (`52.0 vs 42.4 ms`), **`3.8×` slower mip build** (`0.357 vs 0.094 ms`) | Evicts GTX 1050 Ti `1 MiB` L2 & UHD 630 `640 KiB` L3; visually near-identical to `64³ @ 0.40 m` + `20`-load CD + Secant + `2p` À-Trous! |
| **`P2_QUADB_MIP`** (`27`-load `3×3×3` Quadratic B-Spline) | **`+8.1%` ms** UHD 630 (`49.4 vs 45.7 ms`) vs `P1` | `20`-load `±0.5` CD + `2p` À-Trous already delivers marshmallow-smooth clay with 26% fewer loads & lower reg pressure! |
| **Monolithic `36`-scalar Unrolled Normal** (V1) | **`3.7×` UHD 630 cliff** (`42.4 ms` V1 -> **`11.38 ms` V2!**) | **Critical Metal Law**: Keeping `v000..v111 + w000..w111` simultaneously live spills Gen9.5 GRF registers to scratch DRAM! Incremental `for c in 0..8` (`8` live scalars) recovered **`31 ms`** on Intel UHD 630! |
| **Shadow Far-Skip Subtraction Bug** (V1) | `floor_rough = 0.0573` (zebra bands) -> **`0.0145`** in V2 | **Critical Metal Law**: NEVER subtract conservative raymarch far-skip pad (`-0.70 m`) from Aaltonen's shadow penumbra numerator `d_perp` — only use it for step advance! |
| **Sparse `8×8×8` Brick Pager (`128³`)** / **64-tap Tricubic** / **Temporal SVGF** | Static hardware cliff (`~420` active bricks = `840 KiB > 640 KiB` UHD L3; `64` scalar loads `> 36` regs; ghosting on live craters) | Killed cleanly by hardware math & ParCheck `0`-atomic live sculpting laws. |

---

## 3. Two Tiny Polish Refinements Spotted During High-Res Visual Review (Included Free in Apply #1/#2)

1. **Pond Reflection Smoothing (`0.00 ms` avg)**: Switch the single pond reflection lookup (`~8%` of pixels) from 1-tap nearest `L2` to trilinear `L1` so pond reflections have zero subtle `1.6 m` square tiles.
2. **Silhouette Fresnel Softening (`0` bytes, `0.00 ms`)**: Pack crisp `f32` rim/wrap cleanly (or soften oct-normal grazing rim scale `0.40 -> 0.24`) so `5+5`-bit oct normal quantization never creates a faint `1 px` bright rim on foreground snow mounds.

---

## 4. Cross-Pillar Synergies & Emergent Free Features

- **Reusable Shared Half-Res À-Trous & Joint-Bilateral Lighting Primitives (`gfork_gfx`)**: `k_atrous_half` (`3` SSBOs, `<= 22` regs) and the `pack_gbuf_anime` (`d16 | oct_n10<<16 | oid6`) contract work verbatim across **`CREAMY FARM`**, **`FORKY-GOOSE`** (already emits `pack_gbuf_anime`!), and **`RAVINE 97/3`** (denoises `128²` RC GI & canyon shadows!).
- **Single-Source Tight `0.40 m` Framing (`sculpt_clay.goose`)**: Parameterizing/upgrading `CLAY_CELL = 0.40, CLAY_OX = -12.8, CLAY_OZ = -12.8` lifts all `0.42 m` fences & tree trunks above Nyquist (`2.1` voxels) while preserving 100% `512 KiB` L2/L3 residency and exact CPU/GPU parity!
- **Zero-Cost Dirty-Only `mip12` (`72 KiB`)**: Builds in `0.09–0.14 ms` ONLY when a crater/mound/paint is stamped -> **`0.000 ms/frame`** during normal play, unlocking multi-scale soft shadows, 3-cone colored pastel bounce GI, AND blurred pond reflections from ONE `72 KiB` buffer!

---

## 5. Judge-Call & Numbered Decision Card

| # | Proposal | Verdict | Placement & Impact |
| :-: | :--- | :---: | :--- |
| **1** | **`PR2-GFX-DREAMY-MIP-ATROUS`** — Dogfood into `packages/gfork_gfx/sculpt_clay.goose` (+ `oct_decode` helper in `math_sdf.goose`): SSBO-compacted `tile_pack` (`(t0_u16<<16)|mask16`) + `scene_f[144]`, dirty-only `72 KiB` `mip12` builders (`k_clay_mip_l1`, `k_clay_mip_pack12`), `0.40 m` tight `64³` framing (`1.95×` free density, `0` B), and reusable `480×270` edge-preserving cross-bilateral `3×3` À-Trous (`k_atrous_half`) | **`APPLY`** | **Immediate (Shared Core)** — `0` C++, `0` new stdlib/pkgs, `<= 8` SSBOs, `100%` ParCheck + Z3 `abortfree`. Reusable across `creamy_farm`, `forky_goose`, and `ravine_97_3`. |
| **2** | **`PR2-FARM-DREAMY-V2`** — Upgrade `examples/creamy_farm/{farm_world,farm_gpu,main,farm_verify}.goose` to **`P3_2P_ATROUS`** (`44`-step Secant G-buffer w/ register-lean `20`-load `±0.5` CD normal + smooth gloss -> `480×270` IGN 9-step Aaltonen `L0→L1→L2` soft shadows & 3-cone rotated pastel bounce GI + analytic entity contact/soft shadows -> 2-pass `3×3` À-Trous -> strict-`oid` halo-free `2×2` upsample + trilinear pond reflection + smooth meadow tint), re-verify dual-GPU (`>= 85 FPS` UHD 630, `>= 350 FPS` 1050 Ti!), and regenerate `docs/assets/creamy_farm_showcase.png` + `creamy_farm_demo.webp` + PR #2 | **`APPLY`** | **Immediate (After #1)** — Eliminates ALL sky-hole smudges, blocky `0.5 m` shadows, floating animals, and flat pond; **`1.28×` FASTER on 1050 Ti (`2.81 ms / 355 FPS`)** & **`87.9 FPS` (`11.38 ms`) on Intel UHD 630**! |
| **3** | **Full-Res Inline `P1_MIP_V2` & `27`-Load Quad B-Spline `P2`** | **`DROP`** | Fails `>= 60 FPS` potato gate on Intel UHD 630 (`18.82 ms / 53.1 FPS`); superseded by `P3_2P_ATROUS` (smoother `0.0145` vs `0.0151` AND `1.65×` faster!). *(Unlock: dedicated `>= 80 GB/s` GPU-only preset.)* |
| **4** | **Dense `96×48×96` (`P4`, `1.93 MiB`) & Sparse `128³` Brick Pager** | **`DROP`** | Evicts 1050 Ti L2 & UHD 630 L3 (`+23%` ms UHD 630, `3.8×` mip build, `3.38×` RAM) for negligible visual gain over `64³ @ 0.40 m` + `20`-ld CD + Secant + `2p` À-Trous. *(Unlock: `> 40 m` multi-story cavern level.)* |
| **5** | **`64`-Tap Scalar Tricubic (`D3`) & Temporal SVGF Reprojection** | **`DROP`** | `std430` lacks HW `sampler3D` (`64` scalar loads spill `> 36` regs); temporal SVGF adds `+2` SSBOs & ghosts on live berry-pie craters. *(Unlock: native hardware `sampler3D` / multi-bounce path tracer.)* |
