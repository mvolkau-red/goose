# CREAMY FARM — Gelato Barnyard (3rd Pilot Game)

Bright, ice-creamy, pastel-sculpted clay barnyard arena built in 100% pure Gfork (`0` C++, `0` external textures/meshes/audio, `>= 60 FPS` @ `960×540` on **BOTH** GTX 1050 Ti and Intel UHD 630).

Synthesizes the verified laws from our *Dreams* (Alex Evans, 2015) / *Tiny Glade* (Tomasz Stachowiak, 2024/2025) / *Claybook* (Sebastian Aaltonen, 2018) research into shared Gfork primitives (`packages/gfork_gfx/sculpt_clay.goose` + `packages/gfork_win/synth.goose`).

## 4 Playable & AI Sculpted Farm Animals

| Key | Animal | Primary (`LMB`) | Special (`RMB` / `E`) |
| :---: | :--- | :--- | :--- |
| **`1`** | **White Goose** (`100 HP`) | **Big 4-Tine Silver Fork** (fast dart, sticks & dabs mint icing) | **Honk Shockwave** (deflects projectiles + knockback) + Flutter Jump |
| **`2`** | **Barn Rooster** (`90 HP`) | **Butter-Popcorn Scatter** (5 golden pellets + butter splats) | **Dawn Crow Surge** (2.5 s speed & rapid-fire boost) |
| **`3`** | **Pastel Pig** (`130 HP`) | **Berry-Cream Pie Mortar** (carves **permanent clay crater** `CLAY_OP_SUB`!) | **Whipped-Cream Mound** (stamps **permanent climbable mound** `CLAY_OP_UNION`!) |
| **`4`** | **Fluffy Sheep** (`120 HP`) | **Wool-Roll Bowling Ball** (bouncing ricochet ball + heavy knockback) | **Fluff-Hop Slam** (springy mega-bounce + radial push) |

## Controls
- **Click** capture mouse | **`WASD`** move | **`Space`** jump / Goose flutter jump
- **`LMB`** primary weapon | **`RMB` / `E`** special | **`1`–`4`** live hero swap | **`V`** 1st/3rd person | **`R`** reset clay & match | **`ESC`** release / quit

## Build & Verify
```powershell
goose build --release examples\creamy_farm\main.goose -o creamy_farm.exe
goose build --release examples\creamy_farm\farm_verify.goose -o farm_verify.exe
.\farm_verify.exe
.\creamy_farm.exe            # Interactive Win32 playable barnyard
.\creamy_farm.exe --headless --igpu --frames 60
```
