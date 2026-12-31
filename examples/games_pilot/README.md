# `SECTOR-09: THE CUBE ATRIUM` — Complete Playable 3D Arena Game + Zero-Jitter Black-Box Stream Ad Translator

> **Pure Gfork Flagship Pilot (`branch: games-pilot-p3`, PR #2 → `fork @ a2009ad4`) — Pass 12 (Rebased on `fork @ a2009ad4` + `54-PILOT-SDF-P3` 2D SDF HUD/Reticle AA, Soft Centerpiece Penumbra & `smin` Smoke/Fireballs + MAPSYNTH Ray-Cone/Toksvig/3D-Solid PBR & `VDEF_ALIAS_BAND` `I12` Spectral Oracle)**  
> **Zero external game engines · Zero Python/PyTorch/ONNX · Zero DLLs (`packages/gfork_win/`) · `0` core compiler diff (`src/` & `stdlib/`) · `0` `--unslop` findings across all 5 targets · `0 MiB` dGPU VRAM stolen by P3 ML · `0.00011%` FG Bleed · `1.10°` verify wobble / `0.052` last UV RMS / `1.39 px` max jitter / `0.056` max undul · `-1.90..-2.61 dB` Nyquist spectral margin (`0` aliasing) · `tot_ebleed=0` across all 4 arms · `13/13` Live Visual-VOPR Mutants (`15/15` pure-CPU self-test) · `7,851` TLA+ states (`42 ms`) · Round-3 `/ponytails` `CONVERGED (0 P0, 0 P1, 0 P2)`**

**What's New in Pass 12 (Rebase onto `fork @ a2009ad4` + `54-PILOT-SDF-P3` + MAPSYNTH Spectral/Material Closure):**
- **Clean Linear Rebase onto `fork @ a2009ad4`** (`Phase 52-0` → `Phase 53B-CEX-FLYWHEEL`, `0` diff to `src/` or `stdlib/`, `0` `--unslop --fail-on-proven` findings across all 5 targets, `tlc.exe` `7,851` states / `0` errors in `42 ms`).
- **`54-PILOT-SDF-P3` (SDF #1 in `render_gpu.goose`)**:
  - **2D SDF Anti-Aliased HUD & Reticle (`sd_box2d`, `sd_seg2d`, `hud_pip_signed_a`)**: resolution-independent 1-px SDF anti-aliased chamfered HUD, brushed-brass stroke, `+` icon, armor badge, rounded HP/Armor/Ammo/Reload pips, and razor-thin capsule-SDF crosshair + hit-confirm X with `primary_fg = 1; primary_surf = 0;` on `alpha > 0.15`.
  - **Soft SDF Centerpiece Penumbra (`trace_sun_shadow`)**: bounding-sphere-culled 14-step IQ soft-shadow march against `sdf_atomic_cube`, casting smooth moving twilight penumbra shadows from the floating monolith & chrome rings onto the sunlit floor, dais, and columns.
  - **Polynomial `f_smin` Volumetric Rocket Smoke & Rising 3-Lobe Fireballs**: fuses trailing rocket exhaust puffs & swirling multi-lobe explosions smoothly via IQ `f_smin` with opaque-core foreground gating (`a > 0.56` / `core,smk > 0.62`).
- **MAPSYNTH Ray-Cone/Toksvig/3D-Solid PBR & `VDEF_ALIAS_BAND` (`I12`) Spectral Aliasing Oracle**:
  - **Ray-Cone Footprint `px`, `f_fbm2_px` & `toksvig_rough`** (`render_gpu.goose`): anisotropic Nyquist-gated FBM + exact GGX Toksvig normal-variance-to-roughness folding + unified 3D solid `face_broken=true` interior stone strata + squared-distance-culled blast scorch `burn` halo + arena traffic-lane wear.
  - **Phase-Invariant 4-Octave `16×16` Haar Spectral Oracle (`I12`)** (`packages/gfork_opt/visual_vopr.goose`, `0` FFT, `0` heap allocs, strict `import std, math;`): `vis_octave_spectrum`, `vis_spectral_dist_db`, and `audit_spectral_aliasing` wired centrally into `p3_ml::audit_p3_visual_frame` -> enforced automatically in `games_pilot_verify` (`-2.43 dB`), `visual_vopr_pilot` (`-1.90..-2.61 dB` + `VM13_SPECTRAL_ALIAS` `13/13` live mutants), `p3_mobo` Objective 0, and `visual_vopr_self_test` (`VM15`, `15/15` synthetic mutants)!
  - **Retrained Black-Box P3 (`trainer.exe` in `5.94 s`!)**: `ROUND2_HOLDOUT`: `surf_acc=99.58%`, `static_rec=99.59%`, `bot_back_rec=100.0%`, `fg_protect=99.99%`, `clean_pass=99.60%`!

**Pass 11 Foundation Included (Ground-Up Quake III Arena Analytic PBR + Muzzle-Aligned 3D Weapon + 40s Action Replay):**
- **Ground-Up Smooth Floating-Point Analytic PBR Ray-Tracer (`render_gpu.goose`, `-613 LOC` shorter than the scrapped voxel renderer!)**:
  - **ZERO `1.0 m` voxel blocks or staircasing**: smooth beveled travertine/basalt courtyard slabs + inlaid bronze compass ring, chiseled ashlar perimeter walls with band-limited bump normals & vertical weathering streaks, vaulted twilight-sunset cathedral skylight + twin overhead steel trusses, **4 true smooth analytic inclined ramps** (exact wedge intersection), upper riveted steel catwalks, **5 monumental fluted stone columns** with bronze collars & **live 3D CSG spherical blast craters** (`WorldCrater[8]`), 2 framed 1-bounce chrome mirrors, glowing warm sconces, pulsing golden Q3 jump pads, and smooth sculpted 3D armored gladiator bots!
  - **Cook-Torrance GGX PBR + Real Analytical Sun Shadow Rays (`trace_sun_shadow`) + Dynamic Rocket/Explosion Point Lights + Noise-Free Analytic AO + Zero-Bleed 2× RGSS Anti-Aliasing** (`primary_surf == s_surf` carrier-edge guard) — compiled cleanly from a single `#gpu::kernel` to **both Vulkan SPIR-V 1.3 and CUDA PTX 6.0** with Z3 abort-free proofs!
- **True 3D Camera-Space Ray-Traced Q3 Rocket Launcher + Exact Muzzle-Aligned Firing (`render_gpu.goose` + `gsim.goose`)**:
  - Natural lower-right-center stance pointing straight at the razor-thin Q3 crosshair (cylindrical titanium barrel with cooling rings & slotted muzzle brake, cylindrical rear breech, exposed 4-round rotating rotary drum showing loaded brass/olive warheads, top optical rail + amber sight pip, starburst muzzle flash, and real metallic PBR flash reflections).
  - Rockets spawn directly from the **exact 3D barrel muzzle tip** (`(+0.16, -0.17, +0.86)`) aimed dead-on at the crosshair hit point (`trace_crosshair_dist`), while preserving the authentic `5.46×` Q3 rocket-jump apex at point-blank (`t_aim < 2.2`).
- **40-Second Continuous Q3 Combat Action Replay & Retrained Black-Box P3 (`p3_ml.goose`, `gsim.goose`, `.gfm` models)**:
  - Extended Scene-1 demo director into a continuous arena patrol & bot-targeting combat AI (`4,800` ticks = `40 s`, `114` rockets, `19` craters in `96 KiB` `.s09rec`) so interactive replay playback showcases sustained Q3 action with live Ad-Embed Hood ON/OFF toggling!
  - Retrained `P3SurfDet` (`99.76%` acc), `P3OccMlp` (`99.94%` FG protect), and T-MAC `int4` on the new Q3 PBR renderer (`16.6 s`), added upright CW enforcement in `align_quad_temporal`, anisotropic `(sx, sy)` yaw-foreshortening prediction for rotating bots, and 3-cluster multi-mirror GT splitting in `unpack_gbuf` (`verify`: **`PQ=0.916, RQ=1.0, spans=0, twists=0, last_uv_rms=0.051, max_jit=2.08 px, max_wob=1.16°, max_undul=0.128, avg_p3_ms=2.30–2.60 ms`**; `visual_vopr_pilot`: **`12/12` Mutants Killed**!).

**Pass 10 Foundation Included (Match Recorder, Replay Player & 2D Futamura UI):**
- **Deterministic Match Recorder (`.s09rec`)**: Records live gameplay into a compact, seekable binary input stream (`36 B` LE header + `20 B/tick` quantized `1e-6` inputs = **`2.4 KiB/s`**, `<= 10 min`, 100% bit-exact BLAKE3 parity across live play & replay!). Toggle auto-record in the Start/Pause menu, press **`[F5]`** in-game to start/save, or pass `--record-replay <file.s09rec>`.
- **Interactive Replay Player w/ Live Ad-Embed Hood (`PLAY RECORDING` / `--play-replay <file.s09rec>`)**: Use `sector09.exe` directly as a replay player with a compile-time Futamura-solved transport bar (**`Space`/click Play/Pause** with EOF auto-rewind, **clickable Timeline Scrubber**, **`Left`/`Right` `-2s/+2s` seek**, **`0.5X / 1.0X / 2.0X` speed**, **`[R]` Restart**, **`[V]` CCTV POV**) AND toggle the **Live Black-Box Stream Ad Embed Hood ON/OFF (`[T]` / clickable `[AD HOOD]` button, `[Tab]` Split, `[M]` Matte, `[C]` Cycle Ad, `[ESC]` Pause Menu to edit Custom Headline/Subline & Blend Mood live over the playing recording!)**!
- **Generalization, Zero-Unslop & Semantic Compression**:
  - Generalized `ui_layout.goose` onto shared `packages/gfork_ui/layout.goose` (`split_v` + `split_h` + `verify_siblings` + `emit_rect_table`) solving the 11-row modal menu, 2-button Pause row, AND 4-widget Replay transport bar once at compile time (`#insert #run` directly in `ui_futamura.goose`).
  - Unified cross-entrypoint GPU/render/compositor/evaluation helpers (`gfork_gfx::open_best_gpu`, `open_vulkan_or_best`; `render_gpu::upload_world_if_dirty`, `dispatch_arena_pair`; `p3_ml::compose_embed_hood`, `eval_gbuf_frame`, `audit_p3_visual_frame`), removing `~240 LOC` of duplicated boilerplate across `verify`, `visual_vopr_pilot`, `p3_mobo`, and `trainer`.
  - Deduplicated `packages/gfork_opt/ad.goose` (`rev_const -> rev_var`), achieving **`unslop: 0 finding(s)`** (`--fail-on-proven`) and **`0` warnings** across all 5 pilot binaries!

**Pass 9 Foundation Included:**
- **Complete End-to-End Playable Single-Level Arena Game**: Full match loop (`10`-frag target, victory/defeat summary, player & bot health/armor/ammo, 6 physical 3D in-world pickups — medkits, armor, ammo crates — death & respawn), selectable **Difficulty (`RECRUIT` / `VETERAN` / `NIGHTMARE`)**, and selectable **AI Opponents (`0–6` bots)**!
- **Calm, Detailed Architectural Graphics**: 4-tap 3D voxel contact Ambient Occlusion, 3-octave FBM cast-concrete formwork & tie-rod dimples, damp stone slabs with physical Fresnel reflections, recessed dark-steel floor grates, and calm architectural lighting.
- **Redesigned Sculpted Rocket Launcher**: Deeply shaded cylindrical matte-titanium barrel, integrated **4-round rotating rotary rocket cylinder** (visible loaded olive/brass warheads vs empty chambers), coated dark optical reflex sight with amber dot, hydraulic recoil damper, 2nd-order spring-damper recoil, barrel heat glow, cordite smoke wisp, and `[R]` tilt-and-load reload animation!
- **Settled Zero-Jitter Native P3 Ads (Controlled Experiments + Visual-VOPR MF-MOBO)**: Direct 1-px edge-normal sub-pixel bezel tracking with MAP temporal slope prior (`λ=522`), zero-overshoot coupled centroid/shape filter, 3-level precomputed mipmaps with exact homography Jacobian LOD, physical per-pixel illumination transfer, and soft 4-neighbor edge feathering — cutting edge wobble **6.8× (`44.3° → 6.54°` on `ARM0`, `0.95°` on `verify`)** with **+17.3% MF-MOBO HV lift (`Spearman rho = 0.853`)**!

---

## Interactive Replay Player w/ Live Ad-Embed Hood ON/OFF (`PLAY RECORDING` / `--play-replay`)

![Interactive Replay Player: Live Ad-Embed Hood ON vs OFF](../../docs/assets/games_pilot_replay_player.png)

*Exact same recorded `.s09rec` match frame (bit-exact `0`-pixel diff across camera, launcher, bots, and world geometry) played back in `sector09.exe`: **Top** shows `AD HOOD: LIVE [T]` seamlessly embedding billboards and the moving bot's back-plate right over the replay; **Bottom** toggles `AD HOOD: OFF [T]` to reveal the raw carrier surfaces — controlled via the compile-time Futamura-solved 4-widget transport bar (`[|| PAUSE | CLICKABLE TIMELINE | SPD 1.0X | AD HOOD]`)!*

---

## Futamura Zero-Trap Start/Pause Menu & Live Custom-Text Stream Ad Emulation

| Futamura Zero-Trap Start & Live Pause Menu (`ESC`) | Live Custom-Text Stream Ad Warped & Relit in 3D |
| :---: | :---: |
| ![Futamura Start Menu](../../docs/assets/games_pilot_futamura_menu.png) | ![Live Custom Text Ad](../../docs/assets/games_pilot_custom_ad_live.png) |

*Left: Compile-time solved & `#assert`-proved modal UI (`ui_layout.goose` + `ui_futamura.goose`) for Difficulty, AI Opponents (`0–6`), Stream Ad Emulation (`LIVE / SPLIT / MATTE / OFF`), Ad Blend Mood, Ad Creative Presets, and live keyboard Custom Headline/Subline editing. Right: Custom typed text (`MY STREAM LIVE / ZERO-JITTER GFORK P3`) rebuilt into a 3-level mipmapped `SharedPage<u8>` in `<2 ms` and warped seamlessly onto the 3D concrete bunker billboard with `0.0%` foreground bleed!*

---

## 3 Live Cinema Scenery Demos (Stacked: Raw Livestream Above / Strictly Black-Box P3 Below)

### Scenery 1 (`--scene 1`): Quake III Arena Cathedral Plaza, 3D Rotary Launcher, Sun Shadows, Live CCTV & Column Occlusion
![Scene 1 Stacked Demo: Quake III Arena Cathedral Plaza + 3D Rocket Launcher + CCTV](../../docs/assets/games_pilot_scene1_plaza_hud.webp)

*Smooth analytic Q3 cathedral plaza with 2× RGSS + real sun shadow rays (`14.7 ms` Vulkan GPU, `3.34 ms` P3 CPU / `300 FPS`, **`93.2%–97.6%` static recall**, **`99.3%` verify bot-back recall**, **`0.00004%–0.0003%` FG bleed**, **`1.35 px` avg drift**): dark anodized signage (`GFORK Z3` & `#SM TLA+ OK`) locks rock-solid behind monumental fluted columns and inside wall mirrors while bots duel across the courtyard!*

### Scenery 2 (`--scene 2`): 3D CSG Column Blast Craters, Muzzle-Aligned Rocket Fire & Live Banner Destruction
![Scene 2 Stacked Demo: 3D CSG Column Craters + Live Banner Destruction](../../docs/assets/games_pilot_scene2_banner_destruction.webp)

*Direct muzzle-aligned rockets carve glowing 3D spherical CSG cavities directly into fluted stone columns AND punch jagged ember-lit rebar holes straight through the East Billboard (`13.7 ms` Vulkan GPU, `3.25 ms` P3 CPU / `308 FPS`, **`96.2%` static recall**, **`0.00017%` FG bleed**, **`uv_rms_avg = 0.035`**, **`0` SLA breaches**)!*

### Scenery 3 (`--scene 3`): Mirror Hall & Sculpted Armored Gladiator Bot-Back Combat
![Scene 3 Stacked Demo: Mirror Hall + Armored Gladiator Bot-Back Combat](../../docs/assets/games_pilot_scene3_mirrors_bot_backs.webp)

*Close-quarters fight in the Mirror Hall (`15.0 ms` Vulkan GPU, `4.23 ms` P3 CPU / `236 FPS`, **`95.2%` moving bot-back recall**, **`0.004%` FG bleed**): embeds matte weathered badges onto 12° recessed armor backpacks and tracks both direct & 1-bounce chrome mirror reflections cleanly!*

---

## Visual Proof: Why `<6 ms` `LAG 0F` Matters — Gfork `LAG 0F` (Top) vs Simulated 2-Frame Async Overlay `LAG 2F` (Bottom)
![LAG 0F vs LAG 2F Desync & Trail Proof](../../docs/assets/games_pilot_lag0_vs_lag2.png)

*Exact same Scene-3 frame: **Top (`LAG 0F`, `95.37%` bot-back recall, `0.00004%` bleed)** locks all billboards & moving bot-backs cleanly with zero slip. **Bottom (`--sim-lag 2`, simulating a 33 ms async cloud/GPU overlay)** detaches badges off moving bots and bleeds `1.08%` onto foreground geometry (**`>25,000×` higher FG bleed**)!*

---

## Full-Resolution Showcase Keyframes (`960×1084` Stacked PNGs)

| Scene 1: Calm Plaza, Rotary RL & Leaping Bot | Scene 2: Muzzle Flash, Fireball & Crater Occlusion | Scene 3: Mirror Hall & Bot-Back Combat |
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
# 1. Build & play the complete single-level game + match recorder + interactive replay player in a zero-DLL Win32 window!
#    Start/Pause Menu (ESC): Play Recording, Record Match [F5], Difficulty (RECRUIT/VETERAN/NIGHTMARE), AI Opponents (0-6),
#    Ad Embed Hood (LIVE/SPLIT/MATTE/OFF), Blend Mood, Ad Presets & Live Custom Text!
#    Live Play: WASD+Space=Move/Jump | LMB=Rocket | R=Reload | F5=Record/Save | T=Ad Hood | Tab=Split | M=Matte | C=Cycle Ad | ESC=Menu
#    Replay Player: Space/Click=Play/Pause | Click Timeline=Seek | Left/Right=-2s/+2s | S/Click=Speed | R=Restart | T/Click=Ad Hood ON/OFF | Tab=Split | C=Cycle Ad | ESC=Menu
goose build --release --cpu=native -o sector09.exe (Resolve-Path examples/games_pilot/main.goose)
.\sector09.exe

# 1A. Record a deterministic `.s09rec` replay headlessly and play it back interactively with live Ad-Embed Hood controls!
.\sector09.exe --headless --scene 1 --frames 120 --record-replay my_match.s09rec
.\sector09.exe --play-replay my_match.s09rec

# 1B. Headless Custom-Text Live Stream Ad, Menu & Replay Player UI Captures
.\sector09.exe --headless --scene 2 --custom-h1 "MY STREAM LIVE" --custom-h2 "ZERO-JITTER GFORK P3" --frames 20 --record rec_custom
.\sector09.exe --headless --play-replay my_match.s09rec --frames 48 --record-replay-ui replay_ui.ppm --record-menu menu_preview.ppm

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
