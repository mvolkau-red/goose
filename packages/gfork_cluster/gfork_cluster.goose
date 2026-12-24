// Stage 34C Step 0: Tier-2 Clustered & Ledger Storage Package (`packages/gfork_cluster/`).
// Houses opt-in distributed & ledger modules (`gfork_vsr`, `gfork_2pc`, `gfork_wire`, `merkle_log`)
// while keeping lean single-node embedded storage (`gfork_core`, `gfork_kv`, `gfork_ckpt`) in `stdlib/`.
// Registered in `src/blessed.txt` so `import gfork_vsr;`, `import gfork_2pc;`, `import gfork_wire;`,
// `import merkle_log;`, or `import gfork_cluster;` all resolve transparently with 0 native-C build cost.
namespace gfork_cluster;

import gfork_vsr, gfork_2pc, gfork_wire, merkle_log, learner, shard_router, s3_dr, gfork_stream, sidecar, flow, cert_admit;

const PACKAGE_VERSION: const u8[:] = "0.1.0";
