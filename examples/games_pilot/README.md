# `SECTOR-09: THE CUBE ATRIUM` — Playable 3D Q3 Arena + Strictly Black-Box P3 Livestream Ad Translator

> **Pure Gfork Flagship Pilot (`branch: games-pilot-p3`, PR #2 → `fork`)**  
> **Zero external game engines · Zero Python/PyTorch/ONNX · Zero DLLs (`packages/gfork_win/`) · `0 MiB` dGPU VRAM stolen by P3 ML**

![SECTOR-09 Stacked Demo: Top = Raw Livestream 3D Arena | Bottom = Gfork Strictly Black-Box P3 Multi-Surface Static + Animated Video + Moving Bot-Back Ads](../../docs/assets/games_pilot_stacked_demo.webp)

*Top: Raw real-time livestream output from `SECTOR-09` (portable `#gpu::kernel` `gpu_bundle` running on Vulkan/CUDA/iGPU). Bottom: Gfork's **strictly black-box** P3 ML stream engine operating **solely on raw `const u32[:]` video pixels** (zero game imports, zero camera matrices, zero 3D quads, zero depth/G-buffer) — discovering & perspective-warping static billboards (`GFORK Z3`), a 16-frame animated video billboard (`FUTAMURA #RUN` / `#SM TLA+ OK` / `T-MAC INT4`), and moving AI bot-back holographic armor ads while protecting crosshairs, weapons, bots, rockets, concrete pillars, and rotating chrome rings with **`0.00016%` foreground bleed** in **`3.38–6.22 ms` CPU**!*

---

## Showcase Keyframes (Full `960×1084` Stacked: Raw Above / Black-Box P3 Below)

### 1. Wet Obsidian Plaza, Live Security Drone CCTV Jumbotron, Static + Video Billboards & Moving Bot-Back Ads
![Plaza Showcase](../../docs/assets/games_pilot_showcase_plaza.png)

### 2. Rocket-Jump Airborne View & Pixel-Perfect Rotating Chrome Ring + Pillar Occlusion (`0.00016%` FG Bleed!)
![Action Showcase](../../docs/assets/games_pilot_showcase_action.png)

---

## Architecture Highlights

- **Strict Black-Box EmbyAd-Class Firewall (`p3_ml.goose` + `p3_feat.goose`)**:
  - `p3_ml.goose` **never imports `world`, `gsim`, or `render_gpu`** — enforced at compile time!
  - `p3_translate_stream_frame(raw_fb: const u32[:], ...)` receives ONLY raw XRGB8888/BGRA livestream frames, solving the generalized Twitch/Kick/OBS virtual ad replacement problem at a fraction of commercial GPU/VRAM overhead (`0 MiB` dGPU VRAM, `3.38 ms` @ 540p, `5.06 ms` @ 720p).
- **100% Pure-Goose GPU-Rendered ML Training & Futamura Baking (`trainer.goose` → `gfork_ml::bake`)**:
  - `trainer.goose` renders 80 diverse arena frames on GPU, trains two 2-layer ReLU MLPs (`P3SurfDet` `16->16->3` + `P3OccMlp` `16->16->2` with `4×` asymmetric FN penalty) + 16-feature packed `int4` T-MAC weights in **`3.67 s`**, verifies **`99.81%`** strict temporal holdout accuracy (`100%` static/bot-back/FG recall), and writes BLAKE3-signed `.gfm` binaries.
  - `p3_ml.goose` compiles them via `#insert #run emit(gfork_ml::bake(...))` into `checkfree pure fn`, Stage-2 outward-rounded IBP-certified, `#assert !Alloc && !Blocking` functions!
- **Playable Quake 3 Arena (`world.goose` + `gsim.goose` + `render_gpu.goose` + `packages/gfork_win/`)**:
  - **2-Level `64×32×64` Voxel Brickmap** (`8 KiB` L0 macro + `64 KiB` L1 bricks) with live **spherical rocket crater carving** on destructible concrete pillars & cryo-crates.
  - **120 Hz Q3 `pmove`**: `100 ms` crisp non-glassy dead-stop (`FRIC_STOP = 19.5`), `85 ms` jump buffer, `75 ms` coyote time, `1.05 m` step-up, `5.46×` rocket-jump apex (`7.88 m`), 4 AI rocket-launcher bots, **300-tick bit-exact BLAKE3 replay**.
  - **Single Portable `#gpu::kernel` (`gpu_bundle`)**: Pass 1 orbiting Security Drone CCTV (`240×135`) → Pass 2 Hybrid Brickmap DDA + Analytic SDF Atomic Cube & Chrome Rings + 1-Bounce Planar Mirrors + Wet Puddle Reflections + Blade Runner Height-Fog Mist & Rain — verified across **GTX 1050 Ti Vulkan (`102–151 FPS`)**, **GTX 1050 Ti CUDA**, and **Intel UHD 630 Vulkan UMA**!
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

# 2. Headless 3-GPU Benchmarks (Vulkan dGPU default, --cuda, --igpu Intel UHD 630 UMA, --720p)
.\sector09.exe --headless --540p --frames 96
.\sector09.exe --headless --720p --frames 60
.\sector09.exe --headless --cuda --540p --frames 60
.\sector09.exe --headless --igpu --540p --frames 30

# 3. Record stacked Raw-on-Top / Black-Box-P3-on-Bottom frames
.\sector09.exe --headless --540p --frames 108 --stride 2 --record-stacked rec_out

# 4. Re-train the strictly black-box P3 neural networks & T-MAC int4 weights in pure Goose (~3.7 s!)
goose build --release -o p3_trainer.exe (Resolve-Path examples/games_pilot/trainer.goose)
.\p3_trainer.exe

# 5. Run the full 5-Axiom + Q3 Physics + Black-Box P3 Verification Suite
goose check --unslop --fail-on-proven (Resolve-Path examples/games_pilot/main.goose)
goose check --verdict=full (Resolve-Path examples/games_pilot/p3_ml.goose)
goose build --release -o games_pilot_verify.exe (Resolve-Path examples/games_pilot/games_pilot_verify.goose)
.\games_pilot_verify.exe
```

---

## Companion Dogfooding Ledgers

- [Research & Master Plan (`RESEARCH_AND_PLAN.md`)](../../docs/games_pilot/RESEARCH_AND_PLAN.md)
- [Gfork Issues Found & Fixes / Deferred to Main Agent (`gfork_issues_and_fixes.md`)](../../docs/games_pilot/gfork_issues_and_fixes.md)
- [Dogfooding Learnings, Benchmarks & Language Proposals (`gfork_dogfood_learnings_and_proposals.md`)](../../docs/games_pilot/gfork_dogfood_learnings_and_proposals.md)
