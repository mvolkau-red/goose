# `FORKY-GOOSE // GFORK COVE` — Pure-Gfork Procedural Celestial Summer Anime Goose Shooter

> **3D Showcase Pilot 3/4 (`54B-PILOT-FORKY-GOOSE`, `8` files total — `ui_layout.goose` folded into `ui_menu.goose` and `shinkai_weights.goose` folded into `render_gpu.goose`)**
> **Zero external engines · Zero PNGs/meshes/fonts/binary assets · Zero DLLs (`packages/gfork_win/`) · `0` diff to `src/` or `stdlib/` · `0` `--unslop --fail-on-proven` findings · `PR2-NEURAL-ANIME-TINYMLP` (`1,996 B` H=16 fused 20-reg GPU TinyMLP, Banach `0.850 < 1.0`) · Wave-2 Shinkai (`128/128` toroidal cloud puffs + `9^3` tetrahedral 3D-LUT + `NTC-Lite 64x64x4` + Muon NS3) · `54B-MHC-TRM-LOOP` (`0/2,000` div) · `54B-TITANS-FASTWEIGHT` (`max_frob <= 1.200`) · `I12` Nyquist spectral margin**

## What It Is
An open coastal summer sanctuary 3D shooter inspired by **Makoto Shinkai** and **Studio Ghibli** summer anime — where **actual sculpted 3D white and gray geese** waddle, sprint, **double-wing flutter-jump**, **HONK (`[E]` / RMB)** to deflect incoming projectiles, and **hurl giant gleaming 4-tine stainless-steel dinner forks** that stick quivering into the hills, boardwalk, pavilion, and trees, bursting rival geese into fluttering feathers!

Built side-by-side with `examples/games_pilot/` (`SECTOR-09`) in PR #2 to **emerge reusable Gfork packages** (`packages/gfork_ui/`, `packages/gfork_gfx/`, typed `gfork_win::poll_input`) and prove single-source CPU+GPU procedural rendering (`world::terrain_h` & `world::bridge_deck_y` called directly inside `#gpu::kernel`) on **potato hardware** (`GTX 1050 Ti` & `Intel UHD 630`).

---

## Showcase Scenes (`960×540`, 100% Procedural Pure-Gfork GPU)
*(Zero binary assets live in `examples/forky_goose/`; showcase WebP captures land in `54A-README-VISUAL-SHOWCASE`.)*

- **Scene 2 (`--scene 2`)**: Over-the-shoulder `[V]` 3rd-person snow-white goose trotting along the sunlit coastal railway tracks: raised gleaming steel rails cut across feathered mirror rain puddles reflecting the startup-baked sphere-traced cumulus tower + expanding splash ripples + diagonal rainbow lens flare.
- **Scene 1 (`--scene 1`)**: 1st-person white goose wingtip gripping a giant gleaming 4-tine stainless-steel fork facing rival white & slate-gray geese across the wildflower headland, hipped coastal pavilion, and spherical-normal Ghibli summer trees.
- **Scene 3 (`--scene 3`)**: Analytic Beer-Lambert depth absorption over refracted coral/sand seabed (`y = 0`), dual-layer Voronoi underwater caustics, painted white shoreline foam bands, animated diamond sun-glints, and timber arch bridge pilings.
- **Compile-Time Futamura Summer Menu (`ESC`, folded in `ui_menu.goose`, backed by `packages/gfork_ui/`)**: Zero-overlap `#insert #run` layout with live mouse/keyboard navigation.

---

## Subtle Hidden Gfork Clues (No Ads — Woven Into Nature!)
Look closely (or **HONK `[E]` / RMB** nearby) to spot all **3 subtle hidden Gfork clues** (`CLUES 0..3/3`):
1. **Sky Cloud Clue**: A delicate organic 3-prong fork silhouette tucked high inside the eastern cumulus puffs.
2. **Tree Branch Clue**: The Grand Overlook Tree's upper dark-bark limbs beneath its sunlit Ghibli canopy form a symmetrical 4-tine fork geometry.
3. **Tranquil Puddle Reflection Clue**: Peer down into the shrine rain puddle along the coastal railway lane to catch an inverted shimmering 4-tine Gfork reflection rune!

---

## 4-Pass Potato-Hardware GPU + Neural Architecture (`render_gpu.goose` + `packages/gfork_gfx/` + `packages/gfork_ml/`)
1. **Pass 0 (`k_bake_shinkai_sky` + `k_blend_cloud_puffs_sky`, `1536×576`, baked ONCE at startup)**: 56-step Perlin-Worley volumetric cumulonimbus towers + 4-tap directional sun + zenith sky-light optical depth + diagonal cirrus wisps + 128 differentiable toroidal painterly cloud puffs (`3.6 KiB`, `+8.9 dB` PSNR). Runtime sky, lagoon, and rain-puddle reflections cost a single bilinear tap (`~0.05 ms`).
2. **Pass 1 (`k_render_forky_scene`, `8 B/px` G-Buffer)**: Single-source `world::terrain_h` & `world::bridge_deck_y` compiled directly into SPIR-V 1.3 + PTX 6.0, Beer-Lambert crystal lagoon + Voronoi caustics + shore foam, feathered mirror puddles + live splash ripples, spherical-normal 6-lobe Ghibli trees, articulated SDF white & gray geese, unified 27-slot flying + quivering stuck forks, and 1st-person wing + silver fork viewmodel.
3. **Pass 1.5 (`gfork_gfx::k_tinymlp_oklab` / `k_tinymlp_oklab_r2` OR Wave-2 `k_bilat_neck_60x34` + `k_lut9_tetra_grade`)**: Shared across pilots (`PR2-NEURAL-ANIME-TINYMLP` + `PR2-W2-SHINKAI-PIPELINE`). Fused 20-reg scalar-unrolled `H=16` contractive `TinyMLP` (`499` params = `1,996 B` FP32, Banach `||W_rec||_inf = 0.850 < 1.0`, BLAKE3 content pin, `-71.9%` R=1 / `-72.7%` R=2 holdout OKLab RMSE trained via 3-step Newton-Schulz Muon in `anime_nn_train.goose`, plus `--dump-pairs` Tier-2 offline teacher export) alongside the `0.24–0.64 ms` Wave-2 `K=4 9^3` tetrahedral 3D-LUT + `NTC-Lite 64×64×4` path (`nn_mode == 3`).
4. **Pass 2 (`k_post_anime`)**: 4-tap G-buffer edge-aware bilateral upsample of the OKLab residual (zero silhouette haloing, applied BEFORE ink & HDR starburst!), silhouette-only cobalt-indigo anime ink outlines, depth-occluded 6-point Makoto Shinkai sun starburst + 3 diagonal pastel rainbow lens-flare rings, 5-tap sky bloom, summer saturation lift, and 2D SDF anti-aliased HUD & crosshair.
5. **Certified Goose Squad AI (`sim.goose` → `packages/gfork_ml/`)**: Combines **`54B-MHC-TRM-LOOP`** (`gfork_ml::trm_mhc_decide_f64` 3-step Sinkhorn-Knopp `mHC` contractive `TRM-16`, `0/2,000` divergence on 4× OOD spikes, `5.22` avg ELT steps, `3.21 µs/dec`) + **`54B-TITANS-FASTWEIGHT`** (`gfork_ml::TitansFastWeight` surprise-gated rank-1 fast-weight slot inside `tau_f = 1.2` Frobenius ball, `0.22 µs/upd`, `80%` vs `0%` post-adversarial retention, `0%` ball violation, bit-exact BLAKE3 replay!).

---

## Build, Train, Play & Verify
```powershell
# Interactive playable game (960x540 or --720p; add --igpu to test Intel UHD 630!)
goose build --release --cpu=native examples/forky_goose/main.goose -o forky_goose.exe
.\forky_goose.exe

# Headless cinema benchmarks & Tier-2 offline teacher G-buffer export
.\forky_goose.exe --headless --scene 2 --frames 60 --nn 1
.\forky_goose.exe --headless --igpu --scene 2 --frames 30 --nn 2
.\forky_goose.exe --headless --scene 1 --frames 60 --stride 10 --dump-pairs pairs_out

# Tier-1 pure-Goose OKLab Shinkai TinyMLP + Wave-2 trainer (or --distill-dir pairs_out for Tier-2!)
goose build --release --cpu=native examples/forky_goose/anime_nn_train.goose -o anime_nn_train.exe
.\anime_nn_train.exe --out shinkai_weights_baked.goose

# 98/2 deterministic physics + 8/8 SPIR-V/PTX bundles + TRM-16/Titans/Muon mutants (headless CI mode)
goose run examples/forky_goose/forky_verify.goose -- --cpu-only

# Full live 4-pass Vulkan GPU + Wave-2 Shinkai + I12 spectral gate
goose build --release --cpu=native examples/forky_goose/forky_verify.goose -o forky_verify.exe
.\forky_verify.exe
```

**Controls**: `WASD` Run/Waddle · `Space` (×2) Double-Wing Flutter Jump & Glide · `Mouse` Look · `LMB` Hurl Big Silver Fork · `E` / `RMB` HONK (deflect enemy forks + discover clues!) · `R` Scoop Fresh Forks · `V` Toggle 1st-Person Fork / 3rd-Person White Goose · `T` Toggle Cobalt Ink Outlines · `C` Cycle Shinkai Neural (`H16 R=1` / `H16 R=2` / `W2:LUT9+NTC` / `OFF`) · `ESC` Summer Menu.
