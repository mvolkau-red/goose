// Stage 39C: `packages/gfork_opt/` Lean — Verified AVX2 GP-BO, Sep-CMA-ES + SAVI,
// `#tune`/`@spec` Safety Controller, and CVT-MAP-Elites VOPR Falsifier.
// Zero C++ compiler edits, zero stdlib bloat, 100% pure Goose.
namespace gfork_opt;

import linalg, ad, qmc, gp, mobo, bandit, cascade, savi, safety_ctrl, falsify, superopt_core, visual_vopr, game_vopr, silicon_algebra, cbf, vopr_multiverse;

const PACKAGE_VERSION: const u8[:] = "0.1.0";
