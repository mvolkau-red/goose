# `SECTOR-09: THE CUBE ATRIUM` — Playable 3D Q3 Arena + Strictly Black-Box P3 Livestream Ad Translator

> **Pure Gfork Flagship Pilot (`branch: games-pilot-p3`, synced cleanly to `fork @ 9f57bc84`, `0` C++ / `0` C core diff!, PR #2 → `fork`) — Pass 8 (4-Supporting-Line Projective Quad Fitter + Velocity-Predicted Similarity Tracking + Mechanical 98/2 Visual-VOPR Gate)**  
> **Zero external game engines · Zero Python/PyTorch/ONNX · Zero DLLs (`packages/gfork_win/`) · `0` core compiler diff · `0 MiB` dGPU VRAM stolen by P3 ML · `2.09–4.31 ms` P3 CPU (`232–479 FPS`!) · `0.000–0.010%` FG Bleed · 98/2 Visual-VOPR (`PQ=0.880`, `SQ=0.990`, `14/14` CPU + `12/12` Live GPU + `8/8` Surgical Source Mutants Killed)**

All three stacked demos showcase **4 distinct Atomic Heart Cube seasonal micro-climates** (**Freezing Snowy Winter** × **Hot Steamy Summer** × **Moisty Gloomy Autumn** × **Fresh Sparkling Sunny Spring**), Valve TF2 Fresnel bot rims, critically damped camera strafe-roll & inertial weapon sway, our **Pass-8 4-Supporting-Line Projective Quad Fitter + Velocity-Predicted Similarity Tracker**, and Gfork's upgraded **`packages/gfork_opt/visual_vopr.goose`**: **`2.09–4.31 ms` P3 CPU (`232–479 FPS`)**, **`96.5–99.0%` static recall**, **`86.9–95.9%` moving bot-back recall**, **`0.000–0.010%` FG bleed**, **`GATE_VISUAL_VOPR` Panoptic `PQ = 0.880` (`SQ = 0.990`, `max_jit = 3.52 px`, `max_wob = 4.10°`, `max_ebleed = 1.86%`, `replay_ok = true`, `self_test = true`)**, and **`0`-frame lockstep**!

---

## 3 Live Cinema Scenery Demos (Stacked: Raw Livestream Above / Strictly Black-Box P3 Below)

### Scenery 1 (`--scene 1`): Moody Plaza, Smoked-Glass HUD, Brushed-Steel Launcher, Live CCTV & Leaping Bot Occlusion
![Scene 1 Stacked Demo: Moody Plaza + HUD + Weapon + CCTV + Leaping Bot](../../docs/assets/games_pilot_scene1_plaza_hud.webp)

*ACES filmic tungsten/sodium-amber wet plaza (`4.49 ms` GPU kernel, `2.54 ms` P3 CPU / `393 FPS`, **`0.000015%` FG bleed**): replaces static megastructure billboards (`GFORK Z3` weathered obsidian/brass) and the 16-frame animated video display (`FUTAMURA #RUN`) with exact 4-corner perspective alignment while leaving the lower-left smoked-glass HUD, 5-part brushed-steel rocket launcher, rotating chrome rings, live CCTV screen, AND a leaping articulated bot passing right in front of the billboard untouched — while simultaneously warping a separate ad onto the leaping bot's moving backpack!*

### Scenery 2 (`--scene 2`): Destructible Voxel Pillar Breach & Live Rocket Banner Destruction (3D Rebar Craters!)
![Scene 2 Stacked Demo: Pillar Breach + Live Banner Destruction](../../docs/assets/games_pilot_scene2_banner_destruction.webp)

*Direct rocket impacts physically carve `41` concrete pillar voxels AND blow **2 jagged glowing-ember exposed-rebar holes** straight through the East Billboard with true 3D recessed concrete parallax behind the steel grid (`3.03 ms` GPU kernel, `2.91 ms` P3 CPU / `344 FPS`, **`0.010%` FG bleed**). Our strictly blind ML wraps the weathered poster seamlessly around BOTH blasted rebar craters AND live mid-air explosion fireballs without bleeding onto soot, glowing embers, steel rebar, or the live CCTV feed!*

### Scenery 3 (`--scene 3`): Mirror Hall & Close-Range Articulated Bot-Back Combat
![Scene 3 Stacked Demo: Mirror Hall + Close Bot-Back Combat](../../docs/assets/games_pilot_scene3_mirrors_bot_backs.webp)

*Close-quarters fight against 6-part articulated Soviet-industrial bots wielding rocket launchers (`3.48 ms` GPU kernel, `4.31 ms` P3 CPU / `232 FPS`, **`93.79%` moving bot-back recall**, **`0.0009%` FG bleed**): embeds weathered gunmetal/gold armor badges (`GFORK / Z3 OK`, `0-ALC / AVX2+`) onto 12° tilted moving backpacks and extrapolates steep oblique mirror-hall billboards with crisp 4-corner perspective behind occluding bots!*

---

## Visual Proof: Why `<4 ms` `LAG 0F` Matters — Gfork `LAG 0F` (Top) vs Simulated 2-Frame Async Overlay `LAG 2F` (Bottom)
![LAG 0F vs LAG 2F Desync & Trail Proof](../../docs/assets/games_pilot_lag0_vs_lag2.png)

*Exact same Scene-3 frame (`F36`): **Top (`LAG 0F`, `DRIFT 1.3PX`, `95.91%` bot-back recall, `0.0007%` bleed)** keeps all 4 real & mirror-reflected billboards straight and razor-locked behind the bots with zero triangular slicing. **Bottom (`--sim-lag 2`, simulating a 33 ms async cloud/GPU overlay)** visibly detaches the badge off each bot's back onto its legs and bleeds onto concrete (**`1,428×` higher FG bleed: `0.993%`**, **`-32.7%` bot recall**)!*

---

## Full-Resolution Showcase Keyframes (`960×1084` Stacked PNGs)

| Scene 1: Moody Plaza, HUD & Leaping Bot | Scene 2: Double Rebar Banner Destruction | Scene 3: Articulated Bot-Back Combat |
| :---: | :---: | :---: |
| ![Scene 1 Keyframe](../../docs/assets/games_pilot_scene1_plaza_hud.png) | ![Scene 2 Keyframe](../../docs/assets/games_pilot_scene2_banner_destruction.png) | ![Scene 3 Keyframe](../../docs/assets/games_pilot_scene3_mirrors_bot_backs.png) |

---

## Architecture Highlights

- **Strict Black-Box EmbyAd-Class Firewall (`p3_ml.goose` + `p3_feat.goose`)**:
  - `p3_ml.goose` **never imports `world`, `gsim`, or `render_gpu`** — enforced at compile time!
  - `p3_translate_stream_frame(raw_fb: const u32[:], ...)` receives ONLY raw XRGB8888/BGRA livestream frames, solving the generalized Twitch/Kick/OBS virtual ad replacement problem at a fraction of commercial GPU/VRAM overhead (`0 MiB` dGPU VRAM, `3.38 ms` @ 540p, `5.06 ms` @ 720p).
- **100% Pure-Goose GPU-Rendered ML Training, Round-2 Hard-Negative Mining & Futamura Baking (`trainer.goose` → `gfork_ml::bake`)**:
  - `trainer.goose` renders 120 frames across all 3 moody cinema scenes on GPU (`train=26,169`, `holdout=9,612`), runs **Round-2 Hard-Negative Mining** (`205` hardest crater/HUD/smoke/bot pixels × 3 oversampled), trains two 2-layer ReLU MLPs (`P3SurfDet` `16->16->3` + `P3OccMlp` `16->16->2`) + 16-feature packed `int4` T-MAC weights in **`9.00 s`**, verifies **`99.97%`** FG protection / **`100.0%`** bot-back holdout recall / **`98.89%`** surface accuracy, and writes BLAKE3-signed `.gfm` binaries.
  - `p3_ml.goose` compiles them via `#insert #run emit(gfork_ml::bake(...))` into `checkfree pure fn`, Stage-2 outward-rounded IBP-certified, `#assert !Alloc && !Blocking` functions!
- **Playable Quake 3 Arena (`world.goose` + `gsim.goose` + `render_gpu.goose` + `packages/gfork_win/`)**:
  - **2-Level `64×32×64` Voxel Brickmap** (`8 KiB` L0 macro + `64 KiB` L1 bricks) with live **spherical rocket crater carving** on concrete pillars/crates AND **`BannerCrater[8]` 3D parallax blasted rebar holes** punched straight through ad banners!
  - **120 Hz Q3 `pmove`**: `100 ms` crisp non-glassy dead-stop (`FRIC_STOP = 19.5`), `85 ms` jump buffer, `75 ms` coyote time, `1.05 m` step-up, `5.46×` rocket-jump apex (`7.88 m`), 4 articulated Soviet-industrial AI rocket bots, **300-tick bit-exact BLAKE3 replay**.
  - **Single Portable `#gpu::kernel` (`gpu_bundle` + Pass-2 Hardware SFU `GI-01/GI-08` Fix!)**: Pass 1 orbiting Security Drone CCTV (`240×135`) → Pass 2 ACES Filmic Hybrid Brickmap DDA + Analytic SDF Atomic Cube & Chrome Rings + 4 Warm Sodium Sconces + Oily Puddles + 1-Bounce Planar Mirrors + Blasted Banner Rebar Holes + Smoked-Glass HUD + 5-Part Launcher — verified across **GTX 1050 Ti Vulkan (`3.38–4.43 ms` kern / `152–200 FPS` E2E @ 540p, `103 FPS` E2E @ 720p)**, **GTX 1050 Ti CUDA**, and **Intel UHD 630 Vulkan UMA**!
- **All 5 Gfork Core Axioms Verified**:
  - **A1**: `linear DeviceContext`, `linear GpuBuf<T>`, `linear SharedPage<u8>` consumer ad bank.
  - **A2**: Z3-proved `#gpu::kernel`, `sealed struct VerifiedAdSlot`, Stage-2 Outward-Rounded IBP `.gfm` cards.
  - **A3**: `#assert !Alloc && !Blocking` on baked neural nets + 0-alloc hot frame loop.
  - **A4**: `#sm::machine struct AdSlotMachine` (`400` exhaustive transitions verified, `0 B` harness in `--release`) + 300-tick BLAKE3 determinism.
  - **A5**: `goose check --unslop --fail-on-proven` (`0` findings), `goose check --verdict=full` (`PASS`), **`7/7` Red-Team Mutants killed**, Round-2 `/ponytails` Audit **`CONVERGED (0 P0, 0 P1)`**.

---

## Quickstart (Build, Play, Train, Record & Verify)

```powershell
# 1. Build & play interactively in a zero-DLL Win32 window (WASD+Space, Click=Mouse Capture, LMB=Rocket!)
#    Hotkeys: T=Toggle Black-Box P3 | Tab=Split View | C=Cycle Consumer Ads | V=CCTV Drone POV | M=ML Matte | R=Reset
goose build --release -o sector09.exe (Resolve-Path examples/games_pilot/main.goose)
.\sector09.exe

# 2. Headless 3-GPU & 3-Scenery Benchmarks (Vulkan dGPU default, --cuda, --igpu Intel UHD 630 UMA, --720p)
.\sector09.exe --headless --scene 1 --540p --frames 120
.\sector09.exe --headless --scene 2 --540p --frames 132
.\sector09.exe --headless --scene 3 --540p --frames 120
.\sector09.exe --headless --scene 1 --720p --frames 60
.\sector09.exe --headless --cuda --scene 1 --540p --frames 30
.\sector09.exe --headless --igpu --scene 1 --540p --frames 30

# 3. Record stacked Raw-on-Top / Black-Box-P3-on-Bottom frames for any scenery act (--scene 1|2|3)
.\sector09.exe --headless --scene 2 --540p --frames 132 --stride 3 --record-stacked rec_s2

# 4. Run Pure-Goose Multi-Fidelity MOBO (`gfork_opt` GP + TuRBO + qLogNParEGO + ProxyGate) (~30 s!)
goose build --release -o p3_mobo.exe (Resolve-Path examples/games_pilot/p3_mobo.goose)
.\p3_mobo.exe

# 5. External `dm-style` OKLab/APCA Ad Blending Config (`examples/games_pilot/ad_blend.cfg`) or Mood Preset!
.\sector09.exe --headless --scene 1 --blend-profile subtle --frames 60
.\sector09.exe --headless --scene 1 --blend-cfg examples/games_pilot/ad_blend.cfg --frames 60

# 6. Visually compare Gfork 0-frame lockstep vs simulated 2-frame async desync (`--sim-lag 2`)
.\sector09.exe --headless --scene 3 --540p --frames 60 --sim-lag 2 --record-stacked rec_lag2

# 7. Re-train the strictly black-box P3 neural networks & T-MAC int4 weights across all 4 seasons (~7 s!)
goose build --release -o p3_trainer.exe (Resolve-Path examples/games_pilot/trainer.goose)
.\p3_trainer.exe

# 8. Run the General Visual-VOPR Bug Hunter & 12-Mutant Visual Red-Team Gate (`packages/gfork_opt/visual_vopr.goose`, ~10.6 s!)
goose build --release --cpu=native -o visual_vopr_pilot.exe (Resolve-Path examples/games_pilot/visual_vopr_pilot.goose)
.\visual_vopr_pilot.exe

# 9. Verify the Multi-Slot Lockstep & Anti-Spanning TLA+ Spec (`47B-2` TLA+ Engine, ~41 ms!)
goose tla check examples/games_pilot/sector09_p3_pipeline.tla

# 10. Run the full 5-Axiom + Q3 Physics + Black-Box P3 + `GATE_VISUAL_VOPR` Verification Suite
goose check --unslop --fail-on-proven (Resolve-Path packages/gfork_opt/visual_vopr.goose)
goose check --unslop --fail-on-proven (Resolve-Path examples/games_pilot/main.goose)
goose check --verdict=full (Resolve-Path examples/games_pilot/p3_ml.goose)
goose build --release --cpu=native -o games_pilot_verify.exe (Resolve-Path examples/games_pilot/games_pilot_verify.goose)
.\games_pilot_verify.exe
```

---

## Companion Dogfooding Ledgers

- [Research & Master Plan (`RESEARCH_AND_PLAN.md`)](../../docs/games_pilot/RESEARCH_AND_PLAN.md)
- [Gfork Issues Found & Fixes / Deferred to Main Agent (`gfork_issues_and_fixes.md`)](../../docs/games_pilot/gfork_issues_and_fixes.md)
- [Dogfooding Learnings, Benchmarks & Language Proposals (`gfork_dogfood_learnings_and_proposals.md`)](../../docs/games_pilot/gfork_dogfood_learnings_and_proposals.md)
