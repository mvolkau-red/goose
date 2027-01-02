# CREAMY FARM — Gelato Barnyard (3rd Pilot Game)

Bright, ice-creamy, pastel-sculpted clay barnyard arena built in 100% pure Gfork (`0` C++, `0` external textures/meshes/audio, **334.8 FPS / 2.99 ms** on GTX 1050 Ti and **75.8 FPS / 13.20 ms** on Intel UHD 630 @ `960×540`).

Fuses ALL 6 Gfork game pillars into one clean zero-asset architecture:
- **`gfork_gfx::sculpt_clay` (`P3_2P_ATROUS` Dreamy Voxels V2)**: `512 KiB` L2-resident `u32`-packed `(i16_sdf << 16) | u16_mat` deformable clay volume + dirty-only `72 KiB` `mip12` (`L1 32×16×32 | L2 16×8×16`, `0.000 ms` steady-state), `1-Lipschitz` live CPU/GPU stamping, `8×8` tile coarse cone-trace pre-pass, 64-step Secant snap + 20-load $C^1$ `±0.5` trilinear CD normals, half-res IGN Aaltonen `L0→L2` soft shadows + analytic entity contact shadows + 3-cone colored pastel bounce GI, 2-pass edge-preserving cross-bilateral À-Trous (`k_atrous_half`, `14×14` full-res watercolor blur), strict-`oid` zero-phase `2×2` joint-bilateral upsample, and Nyquist-gated *Dreams* micro-flecks.
- **`gfork_gfx::shinkai_w2` + `farm_train.goose`**: Pure-Goose **3-step Newton-Schulz Muon** (`muon_ns3_orth_f64`) trainer (`-74.3%` held-out OKLab RMSE vs SGD, Banach `0.850`) baking an `11.7 KiB` `K=4 9³` Gelato Pastel Tetrahedral 3D-LUT (`farm_lut9.goose`) + `60×34` depth-bilateral neck.
- **`gfork_ml::squad_trm`**: Shared Banach-certified `Sinkhorn-mHC TRM-16` (`||W_rec||_inf = 0.880 < 1.0`) + `TitansFastWeight` (`tau_f = 1.2`) squad AI brain deduplicated with `examples/forky_goose/`.
- **`gfork_ui::replay_tape` + `slug_font`**: Shared `2.4 KiB/s` bit-exact 120 Hz `.grec` match recorder & seekable replay player deduplicated with `examples/games_pilot/` + crisp GPU 3D Lengyel Slug signage.
- **`gfork_win::synth`**: Zero-alloc, non-blocking 48 kHz procedural farmyard DSP voices (`SFX_HONK`, `SFX_FORK_CLANG`, `SFX_CROW`, `SFX_PIE_SPLAT`, `SFX_WOOL_BOING`, `SFX_SPLASH`).

## 4 Playable & AI Sculpted Farm Animals

| Key | Animal | Primary (`LMB`) | Special (`RMB` / `E`) |
| :---: | :--- | :--- | :--- |
| **`1`** | **White Goose** (`100 HP`) | **Big 4-Tine Silver Fork** (fast dart, dabs mint icing) | **Honk Shockwave** (deflects projectiles + knockback) + Flutter Jump |
| **`2`** | **Barn Rooster** (`90 HP`) | **Butter-Popcorn Scatter** (5 golden pellets + butter splats) | **Dawn Crow Surge** (1.4 s speed & rapid-fire boost) |
| **`3`** | **Pastel Pig** (`130 HP`) | **Berry-Cream Pie Mortar** (carves **permanent clay crater** `CLAY_OP_SUB`!) | **Whipped-Cream Mound** (stamps **permanent climbable mound** `CLAY_OP_UNION`!) |
| **`4`** | **Fluffy Sheep** (`120 HP`) | **Wool-Roll Bowling Ball** (bouncing ricochet ball + heavy knockback) | **Fluff-Hop Slam** (springy mega-bounce + radial push) |

## Controls
- **Click** capture mouse | **`WASD`** move | **`Space`** jump / Goose flutter jump
- **`LMB`** primary weapon | **`RMB` / `E`** special | **`1`–`4`** live hero swap
- **`V`** 1st/3rd person | **`C`** toggle Muon Gelato LUT9 | **`F5`** live `.grec` recording | **`R`** reset clay & match | **`ESC`** release / quit
- **Replay Player (`--replay match.grec`)**: **`Space`** pause/play | **`Left`/`Right`** scrub ±1 s | **`V`** camera | **`C`** toggle LUT9

## Build, Train, Record & Verify
```powershell
goose build --release examples\creamy_farm\farm_train.goose -o farm_train.exe
.\farm_train.exe                                           # Re-train Muon K=4 9^3 Gelato LUT (~69 ms)
goose build --release examples\creamy_farm\farm_verify.goose -o farm_verify.exe
.\farm_verify.exe                                          # Full dual-GPU + tape + audio + mutant gate
goose run examples/creamy_farm/farm_verify.goose -- --cpu-only # Headless CI gate (sim + tape + audio + VOPR + 13/13 SPIR-V/PTX)
goose build --release examples\creamy_farm\main.goose -o creamy_farm.exe
.\creamy_farm.exe                                          # Interactive playable barnyard
.\creamy_farm.exe --replay creamy_farm_match.grec          # Seekable deterministic replay player
.\creamy_farm.exe --headless --frames 150 --stride 2 --record-dir frames_out --save-tape match.grec
```
