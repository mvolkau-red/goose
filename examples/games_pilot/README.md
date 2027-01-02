# `SECTOR-09: THE CUBE ATRIUM` — Pure-Gfork Analytic PBR 3D Arena + Black-Box Stream Ad Pipeline

> **3D Showcase Pilot 4a/4 (`54B-PILOT-SECTOR09-CORE`, `8` files total — `ui_layout.goose` + `replay.goose` inlined into `ui_futamura.goose`, `p3_feat.goose` inlined into `percept.goose`, promoted `7,851`-state TLA+ spec in `docs/design/sector09_p3_pipeline.{tla,cfg}`)**
> **Zero external engines · Zero binary assets in Core · Zero DLLs (`packages/gfork_win/`) · `0` diff to `src/` or `stdlib/` · `0` `--unslop --fail-on-proven` findings · Z3 `abortfree` dual-backend `k_render_arena` (SPIR-V 1.3 + PTX 6.0) · `7,851` TLA+ states (`0` violations)**

## Core Modules (`54B-PILOT-SECTOR09-CORE` — 4a/4)
*(Showcase WebP captures land in `54A-README-VISUAL-SHOWCASE`; the P3 ML translator, trainer, MOBO, playable shell & full verifier land next in `54B-PILOT-SECTOR09-P3-AND-CLOSE-PR2`.)*

| File | Role |
| :--- | :--- |
| `world.goose` | `64×32×64` 2-level brickmap + live spherical blast craters (`WorldCrater[8]` & `BannerCrater[8]`) + BLAKE3 world digest |
| `gsim.goose` | 120 Hz Quake-3 `pmove` physics (`FRIC_STOP`, jump buffer, coyote time, `1.05 m` step-up, `5.46×` rocket-jump apex), 0–6 AI rocket bots, pickups, fail-closed NaN input guard & canonical BLAKE3 `sim_digest` |
| `render_gpu.goose` | Single portable Z3-proved `#gpu::kernel` (`k_render_arena`, SPIR-V 1.3 + PTX 6.0): Cook-Torrance GGX PBR, 2× RGSS AA, analytic sun shadows & SDF centerpiece penumbra, `f_smin` smoke/fireballs, 3D camera-space rotary rocket launcher, 2D SDF AA HUD & reticle, ray-cone/Toksvig roughness |
| `ui_futamura.goose` | Compile-time `#insert #run` Futamura layout (13-slot menu, 2-button pause row, 4-widget replay transport bar) + `.s09rec` `S09R` seekable replay adapter over `packages/gfork_ui/` |
| `percept.goose` | Strict black-box firewall (`import std, math, gfork_opt;` only — ZERO `world`/`gsim`/`render_gpu`): OKLab/APCA-W3/Machado CVD visual auditor + 16-D raw-pixel multi-scale feature extractor (`f64` & `f32`) |
| `docs/design/sector09_p3_pipeline.{tla,cfg}` | Promoted multi-slot `AdSlotMachine` + 0-frame lockstep + `AtomicSnap` seqlock TLA+ spec (`7,851` states / `1,450` distinct / `0` violations / `AntiSpanExclusive` `@mutex`) |

## Verify Core (`54B-PILOT-SECTOR09-CORE`)
```powershell
# Standalone 98/2 type/Z3/BCE + unslop check across all 5 Core modules
goose check examples/games_pilot/world.goose --unslop --fail-on-proven
goose check examples/games_pilot/gsim.goose --unslop --fail-on-proven
goose check examples/games_pilot/render_gpu.goose --unslop --fail-on-proven
goose check examples/games_pilot/ui_futamura.goose --unslop --fail-on-proven
goose check examples/games_pilot/percept.goose --unslop --fail-on-proven

# Promoted 7,851-state TLA+ safety & audit verification
goose tla audit docs/design/sector09_p3_pipeline.tla
```
