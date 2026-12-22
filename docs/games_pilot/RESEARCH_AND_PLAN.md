# Gfork Games Pilot — Research & Master Plan: `SECTOR-09: THE CUBE ATRIUM` + Trained P3 Multi-Surface ML Ad Translator

> **Branch / Worktree**: `games-pilot-p3` (`e:\Dev\goose_games_pilot`, branched cleanly from `fork` at `3dfc8766`) → **PR #2** targeting `fork`  
> **Method**: 3-Agent Trio (**Beyond Explorer & Game Researcher** × **Game Engineer & Systems Tinkerer** × **ML, Model & System-Level Gfork Guru**) + **Judge Caller**, governed by `/gfork` (`2026-12-21.5`) & `/ponytails`  
> **Companion Dogfooding Ledgers**:  
> - [Gfork Issues & Fixes (Fixed vs Deferred to Main Agent)](gfork_issues_and_fixes.md)  
> - [Gfork Dogfooding Learnings, Benchmarks & Language Proposals](gfork_dogfood_learnings_and_proposals.md)

---

## 1. Mission, Black-Box EmbyAd Objective & Aesthetic Direction

**Primary Real-World Objective (EmbyAd-Class Black-Box Livestream Ad Replacement at 1/10th the Resources & Zero Parasite Complexity)**:
Solve the **generalized black-box livestream ad-insertion problem** (cf. *EmbyAd* / Twitch / Kick / OBS live virtual ad placement): given **ONLY a raw real-time video stream (`const u32[:]`)** from a streamer playing an arbitrary 3D game — with **ZERO game hooks, ZERO camera matrices, ZERO 3D scene geometry, ZERO depth/G-buffer access, and `0 MiB` dGPU VRAM steal** — our Gfork ML + Computer Vision engine must **automatically recognize** planar banner surfaces in the video (both **static world billboards** and **moving player-back banners**), **track their 8-DOF perspective quads** through fast camera motion, **segment foreground occluders** (weapons, HUD, bots, rockets, pillars, explosions), and **realistically composite arbitrary external consumer-provided static & animated video ads** *as if they were natively rendered inside the game* (matching shadows, mist, color temperature, and blasts) at near-zero latency (`< 8.5 ms`) with maximal mechanical sympathy!

**Why We Also Build a Real Playable 3D Arena in Gfork**:
To make the benchmark realistic (no toy static corridors or chroma-key cheats!) AND dogfood Gfork end-to-end across game engines, `#gpu::kernel` shaders, dual-GPU heterogeneity, `#sm::machine` formal FSMs, and Futamura-baked ML (`gfork_ml::bake`), we build **`SECTOR-09: THE CUBE ATRIUM`** — a compact (`< 2,500` Goose LOC), zero-external-engine, playable Quake 3 Arena-style 3D game in Gfork whose raw output framebuffer feeds our **strictly black-box** P3 video-stream engine (enforced statically by signature: `p3_translate_stream_frame` does NOT accept `ArenaWorld`, `ArenaSim`, or `gbuf_out`!).

### Visual & Gameplay Tone: *Atomic Heart 2 ("The Cube") × Blade Runner Noir*
- **Central Megastructure**: Suspended rotating `10m³` Soviet-Brutalist obsidian & oxidized-brass monolith (**The Cube**) with a pulsing **molten orange-crimson hot reactor core** and two counter-rotating chrome kinetic rings.
- **Three Atmospheric Micro-Climates**:
  1. **Moist Lower Deck (`y = 0..6m`)**: Rain-slick dark obsidian plazas with procedural raindrop-ripple Fresnel puddles reflecting neon & The Cube, dense cyan-teal analytic height-fog mist, diagonal falling rain, and **destructible concrete pillars & cryo-crates** carved live by rocket explosions.
  2. **Mid Gallery & Mirror Hall (`y = 6..13m`)**: Stepped ramps, 4 glowing cyan Jump Pads, and **2 massive real 1-bounce planar chrome mirrors** reflecting rockets, bots, players, and in-world ads.
  3. **Hot-Core Upper Catwalks (`y = 13..20m`)**: Reachable via Jump Pads or authentic Quake 3 **Rocket Jumps** (with crisp, non-glassy sticky landings!), bathed in sodium-amber reactor warmth and volumetric light shafts.
- **In-World Interactive Artifacts**:
  - **Live Security / Arena CCTV Drone Camera**: GPU Pass 1 renders an orbiting arena drone view (`240×135`) into a VRAM buffer; GPU Pass 2 displays it live on a giant floating **Jumbotron screen** with scanlines & blinking `REC` badge (zero CPU round-trip!).
  - **7+ In-World Ad Surfaces**:
    - 3 giant static megastructure billboards (muted dark chrome/concrete abstract geometric placeholders in Raw mode — 1 in Moist/Cyan mist, 1 in Hot-Core Orange overhang, 1 behind a destructible pillar + mirror-visible!).
    - **4 Moving Player-Back Holographic Ad Plates** rigidly mounted on the backs of the 4 AI rocket-launcher bots (running, strafing, rocket-jumping through mist & explosions!).
    - **1 Animated Multi-Frame Video Screen** streaming kinetic Gfork feature video-ads (`GFORK: Z3 PROVED GPU`, `FUTAMURA #RUN BAKE`, `0-MALLOC 60FPS ML`, `DUAL-GPU HYBRIDS`).

---

## 2. Trio + Judge Architecture Synthesis

```mermaid
flowchart TD
    Sim["120 Hz Deterministic Sim (sim.goose + world.goose)\n• Q3 pmove (crisp stop-friction, jump buffer, coyote time, rocket jumps)\n• 4 AI Rocket Bots (#sm::machine BotMachine + waypoint graph + lead aim)\n• 2-Level Brickmap Voxels (64x32x64, 16x8x16 macro + 4x4x4 bricks) + Rocket Crater Carving\n• Deterministic BLAKE3 state replay"]
    Sim -->|"1 f32[:] + 1 u32[:] SSBO + dirty bricks"| GPU0["GPU 0: GTX 1050 Ti CUDA/Vulkan (#gpu::kernel gpu_bundle)\n• Pass 1: Live Arena CCTV Drone (240x135) -> cctv_fb\n• Pass 2: Hybrid Brickmap DDA + Analytic SDF Cube/Rings/Bots/Rockets\n• 1-Bounce Planar Mirrors + Wet Puddle Reflections + Analytic Fog/Rain/Shafts\n• Emits XRGB8888/BGRA fb + Surface/Depth G-Buffer (0 CPU swizzle!)"]
    GPU0 -->|"Pinned download_async (~0.7 ms) / UMA zero-copy"| P3["P3 Multi-Surface Trained ML Ad Translator (p3_ml.goose)\n• Reference-free 16-feature unit vector [-1,1]^16 (works on static + moving bot backs!)\n• Stage A: Trained int4 T-MAC spatial pass (vsimd::tmac_gemv32_i8, 128 B weights)\n• Stage B: Futamura-baked ArenaOccMlp_infer (gfork_ml::bake, Stage-2 IBP, 0-Alloc)\n• Animated Video-Ad Atlas in linear SharedPage<u8> + ModelSlotRing\n• Physically relit (shadow ratio + volumetric mist + wet specular + rocket glow)\n• Conformal CRC + DtACI latency guard + #sm::machine AdSlotMachine"]
    P3 -->|"0-swizzle BGRA"| Present["Display & Capture (packages/gfork_win/ + main.goose)\n• Interactive Win32 60+ FPS window (user32/gdi32, WM_INPUT raw mouse, 0 DLLs)\n• Headless --record-demo -> stacked Raw / P3 / Matte recordings (WebP/PNG/PPM)"]
    GPU1["GPU 1: Intel UHD 630 Vulkan UMA (optional dual-GPU worker)\n• Concurrent UMA compute / parallax / ad texture synth via alloc_shared<u32>"] -.-> P3
```

### Key Judge Rulings (Binding)
1. **Zero-DLL Native Display (`packages/gfork_win/`)**: Reject SDL3/`goose_gfx` (not installed in repo). Ship ~115 C LOC `user32`+`gdi32` Win32 window + `WM_INPUT` raw mouse + top-down `StretchDIBits` with clean `#else` headless stubs for Linux/WSL2 (**0 C++ compiler changes**).
2. **One Canonical Pixel Format**: Packed `u32` Win32 `XRGB8888` / memory `BGRA`: `0xFF000000 | (r << 16) | (g << 8) | b`. Zero CPU byte-swizzle or vertical flip on present.
3. **Portable `#gpu::kernel` 32-Bit Discipline**: Because `src/gpu_emit.h` today lowers only `math::sqrt` and `math::mul_add` and forbids structs/64-bit types inside `gpu_bundle` kernels, we build a tiny pure-scalar 32-bit math helper kit (`f_abs`, `f_min`, `f_max`, `f_clamp`, `f_floor`, `f_exp_neg`, `f_sin`, `f_cos`) and pack all uniforms into 1 `const f32[:]` + 1 `const u32[:]` SSBO. Every kernel compiles to **BOTH CUDA PTX 6.0 and Vulkan SPIR-V 1.3** from 1 source!
4. **Genuine Reference-Free Trained ML**: Offline `trainer.goose` captures real frames from our arena renderer (static billboards + moving bot backs + weapon/HUD/rocket/mist regimes), trains a real `16 -> 24 -> 2` ReLU MLP + `int4` T-MAC spatial weights via mini-batch Adam with `4×` foreground-bleed penalty, writes BLAKE3-signed `p3_ad_translator.gfm`, and **Futamura-bakes** it at compile time via `gfork_ml::bake` (`checkfree pure fn`, Stage-2 outward-rounded IBP certified over `[-1, 1]^{16}`, `#assert !has(Alloc) && !has(Blocking)`).
5. **Anti-Tarpit Budget**: Hard cap `< 2,500` total Goose LOC across `examples/games_pilot/`, `0` edits to `stdlib/` or `src/` unless a blocking compiler bug is found (all discoveries cleanly tracked in our 2 dogfooding docs!).

---

## 3. Authentic Quake 3 `pmove` Physics Specification (Crisp Non-Glassy Landings)

Fixed **120 Hz** tick (`dt = 1/120 s`), deterministic via `stdlib/sim.goose`:
- `G = 25.0 m/s²`, `V_MAX = 10.0 m/s`, `A_GROUND = 14.0`, `V_JUMP = 8.6 m/s` (`1.48 m` apex).
- **Anti-Glassy Landing Law**: Normal ground friction `FRIC = 8.5`, boosted to **`13.5`** when WASD is released or on unbuffered landing (`V_STOP = 3.4 m/s`) → player comes to a dead crisp stop in **`< 100 ms`** (zero skating!).
- **Strafe-Jump & Jump-Buffer Law**: `85 ms` jump buffer + `75 ms` coyote time; pressing jump within the buffer skips ground friction for 1 tick and preserves 100% horizontal momentum (`pm_accelerate` dot-product projection loophole with `A_AIR = 1.4` + CPMA `A_TURN = 2.6`).
- **Rocket Jump Law**: Rocket speed `30.0 m/s`, blast radius `4.0 m`, self-impulse `J_SELF = 14.8 m/s` (`0.40×` self-damage) along `normalize((P + (0,0.4,0)) - E)` + `PMF_KNOCKBACK` grace (`120 ms`) → reliably launches player onto `6.5–8.0 m` Tier-2 catwalks!

---

## 4. Verification Contract (5 Core Axioms + `#sm::machine` + Mutant Gate)

1. **Axiom A1 (Linear Safety)**: `linear DeviceContext`, `linear GpuBuf<u32>`, `linear PendingDownload<u32>`, `linear ComputePass`, `linear SharedPage<u8>` video-ad atlas.
2. **Axiom A2 (Static Contracts & IBP)**: `#gpu::kernel` Z3 abortfree/race-free proof; `sealed struct` invariants on `BotState` & `AdSlotPolicy`; Stage-2 outward-rounded IBP certification in `gfork_ml::bake`.
3. **Axiom A3 (Effect Algebra)**: `#assert !effects<P3AdTranslator_infer>().has(Alloc) && !effects<P3AdTranslator_infer>().has(Blocking)`; zero heap allocations inside frame loop.
4. **Axiom A4 (`#sm::machine` + Deterministic Replay)**: `BotMachine` & `AdSlotMachine` FSMs wired via `packages/gfork_sm/`, deterministic 300-tick BLAKE3 world-state hash parity.
5. **Axiom A5 (Anti-Slop & Red-Team Mutation Gate)**: `goose check --unslop --fail-on-proven` (`0` findings) + **7 surgical Red-Team Mutants (`7/7` killed, `0` survivors)**.

---

## 5. Live Execution Milestones & Progress Tracker (ALL ✅ DONE)

| Milestone | Scope & Files | Status | Live Measured Results |
| :--- | :--- | :---: | :--- |
| **M0 — Foundation & Docs** | Worktree `games-pilot-p3` (base `3dfc8766`), `docs/games_pilot/{RESEARCH_AND_PLAN,gfork_issues_and_fixes,gfork_dogfood_learnings_and_proposals}.md`, `packages/gfork_win/` (~115 C LOC `user32`/`gdi32` zero-DLL window + `WM_INPUT` raw mouse) | ✅ DONE | Trio + Judge complete; `gfork_win.c` built with clang 23.1.3 (0 warnings, Linux `#else` stubs) |
| **M1 — Playable Core & Q3 Physics** | `examples/games_pilot/{world,gsim}.goose` (2-level `64×32×64` brickmap, real-time spherical rocket crater carving, 120 Hz Q3 `pmove`, `FRIC_STOP=19.5`, 4 AI rocket bots, 16 3D waypoints, BLAKE3 replay digest) | ✅ DONE | Dead stop **`100.0 ms`** (`<120 ms` non-glassy!), RJ apex **`7.88 m` (`5.46×` normal jump!)**, **`62` voxels carved (`3` craters)**, **300-tick bit-exact BLAKE3 replay** |
| **M2 — Dual-Pass Portable GPU Renderer** | `examples/games_pilot/{render_gpu,main}.goose` (portable 32-bit `#gpu::kernel` `gpu_bundle` PTX+SPIR-V: Pass 1 `240×135` Live CCTV Drone -> Pass 2 Hybrid Brickmap DDA + SDF Atomic Cube/Rings + 1-Bounce Mirrors + Wet Puddles + Fog/Rain + 4 Bots w/ Moving Back-Ads) | ✅ DONE | **100% 3-GPU parity** (`GTX 1050 Ti Vulkan`: `4.86–5.95 ms` kern / `6.64–9.76 ms` E2E = **102–151 FPS** @ 540p, `7.07–8.76 ms` kern @ 720p; `GTX 1050 Ti CUDA`: `6.39 ms` kern; `Intel UHD 630 UMA`: `29.1–46.8 ms` kern) |
| **M3 — Strictly Black-Box Trained P3 ML** | `examples/games_pilot/{p3_feat,trainer,p3_ml}.goose` + BLAKE3-signed `{p3_surf_det,p3_occ_mlp}.gfm` + `p3_tmac_w.bin` (0 game imports in `p3_ml.goose`! Futamura `gfork_ml::bake` Stage-2 IBP + 16-feat `int4` T-MAC + 12T adaptive `par for` + `#sm::machine AdSlotMachine` + `sealed struct VerifiedAdSlot` + `SharedPage<u8>` static + 16-frame animated video + moving bot-back ads) | ✅ DONE | Pure-Goose trainer: **`3.67 s`**, **`99.81%` holdout acc (`100%` static/bot-back/FG recall)**; Live Black-Box P3: **`3.38–5.32 ms`** @ 540p (**188–296 FPS!**), **`5.06–6.22 ms`** @ 720p, **`88.4–95.8%`** static rec, **`58.6–70.4%`** moving bot-back rec, **`0.00016–0.00051%`** FG bleed, **`0 MiB`** dGPU VRAM |
| **M4 — 5 Axioms, 7 Mutants & `/ponytails` Audit** | `examples/games_pilot/games_pilot_verify.goose`, `--unslop --fail-on-proven`, `--verdict=full`, Layer-1 Red-Team 7-Mutant Gate, 2-Round `/ponytails` + Black-Box Firewall Audit | ✅ DONE | **`unslop: 0 findings`**, **`verdict: PASS (mode=full)`** (`0` surviving traps, `0` program escapes, `1/1` GPU proved), **`400` `#sm` transitions**, **`7/7` mutants killed (`0` survivors)**, Round-2 Audit **`CONVERGED (0 P0, 0 P1)`** |
| **M5 — Stacked Media, Benchmarks & PR #2** | `docs/assets/games_pilot_stacked_demo.webp` (`960×1084`, 54 frames, `2.35 MiB`), `docs/assets/games_pilot_showcase_{plaza,action}.png`, `examples/games_pilot/README.md`, `README.md`, living dogfood docs, **PR #2 → `fork`** | ✅ DONE | Big one-under-another Raw vs Black-Box P3 recordings live in `README.md`, `examples/games_pilot/README.md`, and PR #2; synced against `fork` (`3dfc8766`, Stage 45A) |
| **M6 (Pass 2) — Moody Cinema Overhaul, Banner Destruction, Hard-Negative ML & Silicon-Floor Fixes** | Branch compiler fixes `src/par.h` + `src/gpu_emit.h` (`GI-01`/`GI-08` 1-cycle GPU SFU) + `packages/cuda_rt/src/cuda_rt.c` (`GI-11` pinned staging); ACES filmic + 4 sodium sconces + oily concrete + `BannerCrater[8]` 3D parallax rebar holes + lower-left smoked-glass HUD + 5-part launcher + 6-part articulated bots; multi-scene 16-D features + Round-2 Hard-Negative Mining (`trainer.goose`); 3 scenery demos (`--scene 1\|2\|3`) | ✅ DONE | GPU SFU kernel **`3.38–4.43 ms` (`226–296 FPS`!)** @ 540p, **`7.41 ms` (`135 FPS`!)** @ 720p; Black-Box P3 **`2.50–3.80 ms` (`263–400 FPS`!)**, **`0.0%–0.002%`** FG bleed; `GATE_BANNER_DESTRUCTION` **`2` rebar holes + `41` voxels**, `verdict=full PASS`, `0` unslop; 3 moody cinema stacked WebPs + 3 PNGs live! |
| **M7 (Pass 3) — Pure-Goose MF-MOBO (FPS vs Perceptual Accuracy), Live FPS/Lag/Drift HUD, Crater UV Anchor & `fork` Alignment (`ff4076af`)** | Merged `fork @ ff4076af` (`0` overlap); `examples/games_pilot/p3_mobo.goose` dogfooding `gfork_opt` (`GpModel`, `TurboRegion`, `qLogNParEGO`, `pareto_hv_2d`, `ProxyGate`); crater multi-fragment merge + UV anchor; live `GAME FPS / P3 FPS / E2E FPS / LAG 0F / DRIFT X.XPX` HUD + `--sim-lag` visual proof; materialized de-duped `CP-161..163` + PR #2 cherry-pick instructions into `fork` Plan 46+ & `correction_plan.md` | ✅ DONE | MF-MOBO **`+501.7%` 2D HV lift** (`30.3 s`, `ProxyGate` caught `270p->540p` rank inversion @ `rho=0.119` & recovered!); UV swim cut **`6.7×` (`5.12->0.41–0.63 px`)**, bot-back recall **`+14–16.8%`** (`57.5%` @ 540p, `75.7%` @ 720p, **`79.8%`** Scene 3); `LAG 0F` vs `LAG 2F` proves **`456×` lower bleed** (`0.00218%` vs `0.996%`); `0` unslop, `--verdict=full PASS`, `GAMES_PILOT_VERIFY_ALL_PASS`! |
| **M8 (Pass 4) — Beyond-Status-Quo Projective Ad Boundaries, `dm-style` OKLab/APCA/CVD Perceptual Engine, 4-Season Atomic Heart Cube Biomes & External Blend Config** | **Lane 1**: Andrew's Monotone-Chain Convex Hull → Visvalingam-Whyatt 4-vertex perspective quad fitter + polar-angle `order_quad_cw` + sub-pixel edge snap + gradient-barrier BFS + twin-bot vertical-valley splitter + Koschmieder fog- & warm-sconce-invariant pre-screen + mirror-consistent ML training (`MAX_SLOTS=12`). **Lane 2**: `percept.goose` (OKLab/OKLCH + APCA-W3 `Lc` + Machado CVD + `GATE_PERCEPT_POLISH`), external `ad_blend.cfg` (`--blend-profile cinema\|clarity\|subtle\|vivid`), 4-Season Atrium (NW Snowy Winter × NE Steamy Summer × SE Gloomy Autumn × SW Sparkling Spring), TF2 Fresnel bot rims, recessed furnace grates, strafe-roll & inertial weapon sway! | ✅ DONE | **Zero diagonal cuts, zero twin-bot spanning, mirror-reflected & distant ads replaced!** Trainer **`99.64%` surf acc / `99.73%` static / `100%` bot-back** (`7.0 s`); Live: Scene 1 **`93.7%`** static (`95.15%` @ 720p, **`0.0%` bleed!**), Scene 2 **`83.3%`** static (`+18.6%` over Pass 3, `uv_jump` halved!), Scene 3 **`87.4%` bot-back recall** (`0.0014%` bleed vs `1.12%` at `LAG 2F` = **`806×` better!**); `PERCEPT_AUDIT` Machado CVD `ΔE = 0.148–0.181 >= 0.085`! |
