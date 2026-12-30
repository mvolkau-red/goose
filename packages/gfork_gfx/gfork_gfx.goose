// Shared Portable Procedural Graphics, SDF & Multi-Pass Compute Host Package (`packages/gfork_gfx/`)
// Emerged across `examples/games_pilot/` (SECTOR-09 PBR) and `examples/forky_goose/` (Anime Summer).
// All `math_sdf.goose` helpers are `pure inline fn` callable directly from `#gpu::kernel` (SPIR-V + PTX).
namespace gfork_gfx;

import math_sdf, oklab, shinkai_w2, shinkai_w2_assets, water_sim, sculpt_clay, gpu_host;

const PACKAGE_VERSION: const u8[:] = "0.1.0";
