// Stage 44B: Strict 1-Cone Userspace ML Package (`packages/gfork_ml/`).
// Dependency Cone (ENFORCED, `CP-015`):
//   ONLY `std, math, vsimd, blake3, binary, os, gpu, gpu_hybrid, comptime, egraph, law, gfork_prism`.
//   ZERO `gfork_opt`, `gfork_cluster`, `http_client`, `gfork_search`, `gfork_decide`, `gfork_evolve`, `json`!
namespace gfork_ml;

import dtype;
import formats;
import ir_egraph;
import kernels;
import bake;
import slot_ring;
import continual;
import squad_trm;

const PACKAGE_VERSION: const u8[:] = "0.1.0";

#import law, dtype;
#check #run {
    law::prove_all_u16("gfork_ml_f16_to_f32_exact") { h => gfork_ml_dtype::f16_to_f32_oracle_ok(h) };
};
