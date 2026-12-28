# Research: Procedural Celestial Summer Anime 3D Game (`forky-goose`) on Potato Hardware in Pure Gfork

> **Date**: 2026-12-28 · **Branch**: `games-pilot-p3` (PR #2) · **Companion Pilot**: `examples/games_pilot/` (`SECTOR-09`)  
> **Goal**: Survey 2025–2026 X/Three.js/WebGPU/Shadertoy stylized anime & vibe-coded 3D game techniques, reimplement the highest-leverage rendering/UI/engine primitives natively in pure Gfork (`packages/gfork_ui/`, `packages/gfork_gfx/`), and ship **`examples/forky_goose/`** — a playable, zero-asset procedural Makoto Shinkai / Studio Ghibli summer anime shooter where white & gray geese hurl giant gleaming silver forks across a coastal sanctuary on potato GPUs (`GTX 1050 Ti` / `Intel UHD 630`).

---

## 1. X / Three.js / WebGPU / Shadertoy Tech-Art Survey (2025–2026)

| Technique / Source | Origin in Web / Indie Ecosystem | Native Gfork Re-Implementation Strategy (Potato-Hardware 60+ FPS) |
| :--- | :--- | :--- |
| **Towering Cumulonimbus Sky + Single-Tap Directional Derivative** | Inigo Quilez (`iq`), Maxime Heckel, `nicksonthc/ghibli-threejs` (`threejs-ghibli-sky-clouds`) | **Pass 0 Baked Panorama (`k_bake_shinkai_sky`, `1024×384` `u32`, `1.5 MiB`, baked once in `<6 ms`)**: 32-step raymarched Worley-FBM cumulus towers + single-tap directional derivative `D(p + L·ε) - D(p)` cel-quantized into warm cream sunlit crests & cobalt-periwinkle bellies + diagonal cirrus + subtle hidden Gfork cloud silhouette. Runtime sampling costs **1 bilinear tap (`~0.05 ms`)** and makes water & puddle reflections practically free! |
| **Spherical-Normal Transfer ("Puff Foliage")** | Kristof Dedene, Lightning Boy Studio, `nicksonthc/ghibli-threejs` (`threejs-ghibli-toon-shading`) | Evaluate tree canopies as `smin`-blended SDF foliage clusters, but **replace the raw SDF gradient with the enclosing canopy sphere normal** `normalize(p - center)` + 3-band cel ramp + warm backlit golden-lime subsurface rim! Eliminates noisy leaf shading completely. |
| **Never-Grey Warm-Sun / Cool-Cobalt Cel Lighting** | Studio Ghibli / Makoto Shinkai film color grading, `craftzdog/ghibli-style-shader` | Never multiply albedo by flat grey in shadow: sunlit bands receive warm cream-gold `(1.08, 1.02, 0.90)` while shadow bands shift chroma toward saturated cerulean-indigo `(0.34, 0.48, 0.80)` with crisp `smoothstep`-feathered 3-stop ramps + bright sunlit silhouette rims. |
| **Crystal Turquoise Coral Water (Beer-Lambert + Voronoi Caustics + Shore Foam + Glints)** | `cortiz2894/water-anime-shader`, `norio/three-stylized-water`, Shadertoy `#beerlambert` | Analytic `y=0` water plane intersecting continuous `terrain_h(x, z)` underwater seabed: exact depth `d = water_y - bed_y`, exponential Beer-Lambert transmission `exp(-σ·d)` (turquoise shallows → deep sapphire), crisp cel Voronoi caustics on sunlit sand/reef, painted white sine-modulated shoreline foam (`d < 0.35 m`), and 4-point diamond sun-glint sparkles. |
| **Shinkai Mirror Rain Puddles + Concentric Ripples** | *Weathering With You* / *Garden of Words* shaders, planar sky-reflection trick | Flat shallow rainwater puddles (`Puddle[6]`) on the sunlit coastal lane reflecting the **baked 32-step Shinkai sky dome + nearby trees/geese** with Fresnel blend + expanding concentric `sin(r·f - t)` splash ripples (spawned live by goose footsteps & fork impacts!) + subtle hidden Gfork puddle reflection rune. |
| **Wind-Swept Ghibli Meadow & Wildflowers (Zero Moiré)** | `ghibli-grass`, Three.js Grassworks / TSL, Gfork MAPSYNTH Nyquist `f_fbm2_px` | Multi-band emerald/chartreuse cel grass with sweeping world-space wind-gust brightness waves + jittered cell-hashed wildflowers (daisies, buttercups, poppies, bluebells) **Nyquist-faded by ray-cone footprint `px`** and audited by `gfork_opt::audit_spectral_aliasing` (`I12`, `<= +6 dB`!). |
| **Selective Depth/Normal Anime Ink Outlines + Sun Starburst & Rainbow Lens Flare** | Acerola (`AcerolaFX`), Maxime Heckel (Moebius/painterly post-FX), Shinkai anamorphic flare | **Pass 2 Compute Post-FX (`k_post_anime`, `<1.2 ms`)**: reads compact `8 B/px` (`d_color` + packed depth/oct-normal/entity-ID `d_gbuf`), runs 3×3 Sobel ink outlines in **deep cobalt-indigo** selectively on geese, forks, pavilion, boardwalk, trees & cliffs (skipping grass/water/sky noise), plus depth-occluded 6-point sun starburst & diagonal pastel chromatic lens-flare rings! |
| **Zero-Asset Procedural Worlds + Compile-Time UI** | `viber3d`, Cursor Vibe Jam zero-asset demos, Gfork Futamura `#insert #run` | **Zero external assets** (0 PNGs, 0 meshes, 0 fonts, 0 DLLs). Shared **`packages/gfork_ui/`** (compile-time `#insert #run` zero-trap layout + BGRA canvas) and **`packages/gfork_gfx/`** (cross-module `#gpu::kernel`-callable SDF/noise/cel-shading math + unified Vulkan/CUDA host opener) power BOTH `SECTOR-09` and `forky-goose`! |

---

## 2. Cross-Pilot Emergence: Improving BOTH `SECTOR-09` and `forky-goose`

Building two visually opposite pilots side-by-side in the same PR #2 forces real engine generalization instead of one-off demo code:

| Shared Package | Emerged From | Used By `SECTOR-09` | Used By `forky-goose` |
| :--- | :--- | :--- | :--- |
| **`packages/gfork_ui/`** (`layout.goose`, `canvas.goose`) | `games_pilot/ui_layout.goose` + `ui_futamura.goose` | Modal Start/Pause menu, Replay bar, 5×7 font, PPM capture | Coastal Start/Pause/Victory menu, 5×7 font, PPM capture |
| **`packages/gfork_gfx/`** (`math_sdf.goose`, `gpu_host.goose`) | `games_pilot/render_gpu.goose` + Pass-12 SDF/Toksvig + Anime research | Vulkan/CUDA `open_best_gpu`, shared SDF/smoothstep/Nyquist primitives | Vulkan/CUDA `open_best_gpu`, 3-pass compute SDF/noise/cel-ramp/oct-normal primitives |
| **`packages/gfork_win/`** | PR #2 native zero-DLL Win32 window | 120 Hz raw mouse + BGRA display | 120 Hz raw mouse + BGRA display + `[V]` 1st/3rd person + `[E]` Honk |
| **`packages/gfork_opt/visual_vopr.goose`** | Pass-8..12 98/2 Visual VOPR | 13-mutant P3 ad-embed & spectral aliasing gate | `I12` Nyquist spectral aliasing gate (`audit_spectral_aliasing`) & deterministic frame-hash replay parity |

---

## 3. Potato-Hardware Performance Architecture (`<= 14 ms` @ `960×540` on GTX 1050 Ti)

1. **Startup-Baked Sky Panorama (`Pass 0`)**: Moves 32-step volumetric Shinkai cloud raymarching out of the per-frame budget (`<6 ms` once at startup → `0.05 ms/frame` lookup for sky + water + puddles!).
2. **8-Byte Compact G-Buffer (`Pass 1 → Pass 2`)**: Only `d_color: u32` + `d_gbuf: u32` (`16-bit depth | 10-bit oct-normal | 6-bit outline-id`) = **`4.1 MiB` total at `960×540`** (fits cleanly in VRAM/UMA caches on both GTX 1050 Ti and Intel UHD 630).
3. **Bounding-Sphere-Culled Articulated SDFs**: Geese (`<= 7` bots + player), flying forks (`<= 12`), stuck quivering forks (`<= 24`), and Ghibli trees (`5`) are all tight bounding-sphere culled before evaluating SDF capsules/ellipsoids, keeping Pascal register pressure low (`<= 64` regs/thread) and warp divergence minimal.
4. **Zero-Allocation Fixed-Size Simulation**: `120 Hz` deterministic `ForkySim` with `0` heap allocations per tick and exact CPU/GPU parity on `terrain_h(x, z)`.
