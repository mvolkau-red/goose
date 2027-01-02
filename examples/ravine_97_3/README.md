# RAVINE 97/3 — Pure-Math Zero-Asset Waterfall Ravine Showcase

A `< 450G` GPU renderer (`~655G` total), `0 B` external-asset real-time waterfall ravine built in pure Gfork that fuses all 5 `PR2-PILOT` pure-math & Wave-2 primitives at **`>= 60 FPS` @ `960×540` on BOTH NVIDIA GTX 1050 Ti AND Intel UHD 630**:

1. **Startup GPU Hydraulic Erosion + Live Pipe-Model SWE (`packages/gfork_gfx/water_sim.goose`)**:
   - 200-step `256²` hydraulic canyon erosion chunked `<= 18` steps/pass under `vk_rt.c`'s 64-dispatch pool cap.
   - Live 6-SoA `IK_GID_X` gather-only Shallow-Water Equations (`K`-clamped `water >= 0`, `mass_drift < 1e-6%`) + FREE 5-tap Laplacian refracted turquoise caustics & waterfall foam.
2. **Toroidal Vortex-Ring Waterfall Spray & Bubbles (`k_vortex_spray_step`)**:
   - `4,096` particles (`16` `sm_61` regs) swirling upward from the plunge-pool impact ring + buoyant rising bubbles.
3. **4-Cascade 2.5D Heightfield Radiance Cascades GI (`k_rc25d_trace` + `k_rc25d_merge`)**:
   - `128×128` (`1.0 MiB`) SDF-skip indirect bounce GI (warm limestone + emerald moss/fern + turquoise caustic uplight), amortized 2 cascades/frame.
4. **Wave-2 Shinkai Pipeline (`packages/gfork_gfx/shinkai_w2.goose`)**:
   - Pass-0 `128` Muon/OMP-fitted painterly Gaussian cloud puffs (`3.6 KiB`) baked once into the `1024×384` sky dome (`0.00 ms/frame`).
   - Pass-2 `60×34` depth-bilateral spatial context neck + `K=4` `9³` tetrahedral 3D-LUT (`11.7 KiB`) + `NTC-Lite` `64×64×4` brushstroke atlas (`16 KiB`).
5. **Eric Lengyel Slug GPU Vector Typography (`packages/gfork_ui/slug_font.goose`) & Live Procedural Audio (`packages/gfork_win/synth.goose`)**:
   - `14.7 KiB` quadratic Bézier vector font with analytic `3×3` `H_inv` Jacobian 3D perspective signpost (`k_slug_draw_quad_3d`).
   - Compiler-proved `#assert !Alloc && !Blocking` 48 kHz stereo procedural DSP (canyon wind + SWE-coupled waterfall roar + granular rising bubble pops) via zero-thread `CALLBACK_NULL` `winmm` `waveOut` ring.

## Run & Verify

```powershell
# Mechanical 98/2 verification gate (proves >= 60 FPS on BOTH dGPU & Intel UHD 630 + BLAKE3 audio + I12!)
goose build examples/ravine_97_3/ravine_verify.goose -O2 -o ravine_verify.exe
.\ravine_verify.exe

# Headless CI verification (audio BLAKE3, CPU ravine BLAKE3, Slug font, & 13/13 SPIR-V+PTX kernel bundles)
goose run examples/ravine_97_3/ravine_verify.goose -- --cpu-only

# Interactive fly-camera showcase (WASD + Mouse + Space/Shift, [T]=GI, [C]=Wave-2 LUT9)
goose build examples/ravine_97_3/main.goose -O2 -o ravine_97_3.exe
.\ravine_97_3.exe
```
