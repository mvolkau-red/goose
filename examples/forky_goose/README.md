# `FORKY-GOOSE // GFORK COVE` — Pure-Gfork Procedural Celestial Summer Anime Goose Shooter

> **Pure Gfork Companion Pilot (`branch: games-pilot-p3`, PR #2 → `fork @ a2009ad4`)**  
> **Zero external engines · Zero PNGs/meshes/fonts · Zero DLLs (`packages/gfork_win/`) · `0` diff to `src/` or `stdlib/` · `0` `--unslop --fail-on-proven` findings across all 10 targets · `1.9–2.3 ms` startup Shinkai sky bake · `6.1–10.1 ms` Vulkan GTX 1050 Ti (`99–163 FPS` raw / `85–116 FPS` E2E) · `29.3 ms` (`34 FPS`) live on Intel UHD 630 potato iGPU · `-1.49..-1.63 dB` `I12` Nyquist spectral margin (`0` aliasing) · Round-3 `/ponytails` `CONVERGED (0 P0, 0 P1, 0 P2)`**

## What It Is
An open coastal summer sanctuary 3D shooter inspired by **Makoto Shinkai** and **Studio Ghibli** summer anime — where **actual sculpted 3D white and gray geese** waddle, sprint, **double-wing flutter-jump**, **HONK (`[E]` / RMB)** to deflect incoming projectiles, and **hurl giant gleaming 4-tine stainless-steel dinner forks** that stick quivering into the hills, boardwalk, pavilion, and trees, bursting rival geese into fluttering feathers!

Built side-by-side with `examples/games_pilot/` (`SECTOR-09`) in PR #2 to **emerge reusable Gfork packages** (`packages/gfork_ui/`, `packages/gfork_gfx/`, typed `gfork_win::poll_input`) and prove single-source CPU+GPU procedural rendering (`world::terrain_h` & `world::bridge_deck_y` called directly inside `#gpu::kernel`) on **potato hardware** (`GTX 1050 Ti` & `Intel UHD 630`).

---

## Showcase Renders (`960×540`, 100% Procedural Pure-Gfork GPU)

### Scene 2 (`--scene 2`): 3rd-Person Running Snow-White Goose, Coastal Railway, Mirror Rain Puddles & Colossal Shinkai Cumulus Tower
![Scene 2: 3rd-Person Running White Goose + Mirror Rain Puddles](../../docs/assets/forky_goose_scene2_puddle_goose.webp)

*Over-the-shoulder `[V]` 3rd-person snow-white goose trotting along the sunlit coastal railway tracks (`6.96 ms` GPU / `111 FPS` on GTX 1050 Ti, **`34 FPS` live on Intel UHD 630 iGPU!**): raised gleaming steel rails cut cleanly across feathered mirror rain puddles reflecting the startup-baked sphere-traced cumulus tower + expanding splash ripples + diagonal rainbow lens flare!*

### Scene 1 (`--scene 1`): 1st-Person Big Gleaming Silver Fork, Hipped Terracotta Pavilion, Ghibli Puff Trees & White/Gray Geese Duel
![Scene 1: 1st-Person Big Silver Fork + Sunlit Meadow Duel](../../docs/assets/forky_goose_scene1_meadow_duel.webp)

*1st-person white goose wingtip gripping a giant gleaming 4-tine stainless-steel fork (`7.0–10.1 ms` GPU, **`-1.63 dB`** Nyquist spectral margin) facing rival white & slate-gray geese across the wildflower headland, hipped coastal pavilion, and spherical-normal Ghibli summer trees.*

### Scene 3 (`--scene 3`): Crystal Turquoise Coral Lagoon, Wooden Arch Footbridge & Coastal Cove Skirmish
![Scene 3: Crystal Turquoise Coral Lagoon + Wooden Arch Footbridge](../../docs/assets/forky_goose_scene3_coral_lagoon.webp)

*Analytic Beer-Lambert depth absorption over refracted coral/sand seabed (`y = 0`), dual-layer Voronoi underwater caustics, painted white shoreline foam bands, animated diamond sun-glints, and timber arch bridge pilings (`6.12 ms` GPU / `116 FPS`)!*

### Compile-Time Futamura Summer Menu (`ESC`, Backed by Shared `packages/gfork_ui/`)
![Forky-Goose Futamura Summer Menu](../../docs/assets/forky_goose_menu.png)

---

## Subtle Hidden Gfork Clues (No Ads — Woven Into Nature!)
Look closely (or **HONK `[E]` / RMB** nearby) to spot all **3 subtle hidden Gfork clues** (`CLUES 0..3/3`):
1. **Sky Cloud Clue**: A delicate organic 3-prong fork silhouette tucked high inside the eastern cumulus puffs.
2. **Tree Branch Clue**: The Grand Overlook Tree's upper dark-bark limbs beneath its sunlit Ghibli canopy form a symmetrical 4-tine fork geometry.
3. **Tranquil Puddle Reflection Clue**: Peer down into the shrine rain puddle along the coastal railway lane to catch an inverted shimmering 4-tine Gfork reflection rune!

---

## 3-Pass Potato-Hardware GPU Architecture (`render_gpu.goose` + `packages/gfork_gfx/`)
1. **Pass 0 (`k_bake_shinkai_sky`, `1024×384`, `1.9–4.6 ms` ONCE at startup)**: Sphere-traced sculpted cauliflower cumulonimbus towers (zero onion-ring slicing!) + 2-tap directional sun self-shadowing + diagonal cirrus wisps + electric ultramarine→cerulean→cyan sky gradient. Runtime sky, lagoon, and rain-puddle reflections cost a single bilinear tap (`~0.05 ms`).
2. **Pass 1 (`k_render_forky_scene`, `8 B/px` G-Buffer)**: Single-source `world::terrain_h` & `world::bridge_deck_y` compiled directly into SPIR-V 1.3 + PTX 6.0, Beer-Lambert crystal lagoon + Voronoi caustics + shore foam, feathered mirror puddles + live splash ripples, spherical-normal 6-lobe Ghibli trees, articulated SDF white & gray geese, unified 27-slot flying + quivering stuck forks, and 1st-person wing + silver fork viewmodel.
3. **Pass 2 (`k_post_anime`, `<1.2 ms`)**: Silhouette-only cobalt-indigo anime ink outlines (zero interior normal-quantization zebra bands!), depth-occluded 6-point Makoto Shinkai sun starburst + 3 diagonal pastel rainbow lens-flare rings, 5-tap sky bloom, summer saturation lift, and 2D SDF anti-aliased HUD & crosshair.

---

## Build, Play & Verify
```powershell
# Interactive playable game (960x540 or --720p; add --igpu to test Intel UHD 630!)
goose build --release --cpu=native examples/forky_goose/main.goose -o forky_goose.exe
.\forky_goose.exe

# Headless cinema benchmarks
.\forky_goose.exe --headless --scene 2 --frames 60
.\forky_goose.exe --headless --igpu --scene 2 --frames 30

# 98/2 deterministic physics + shared-package + live Vulkan I12 spectral verification
goose build --release --cpu=native examples/forky_goose/forky_verify.goose -o forky_verify.exe
.\forky_verify.exe
```

**Controls**: `WASD` Run/Waddle · `Space` (×2) Double-Wing Flutter Jump & Glide · `Mouse` Look · `LMB` Hurl Big Silver Fork · `E` / `RMB` HONK (deflect enemy forks + discover clues!) · `R` Scoop Fresh Forks · `V` Toggle 1st-Person Fork / 3rd-Person White Goose · `T` Toggle Cobalt Ink Outlines · `ESC` Summer Menu.
