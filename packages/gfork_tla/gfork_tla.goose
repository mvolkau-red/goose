// Stage 36B Track 3: Dual-Use `packages/gfork_tla/` Package Root.
// Re-exports core, audit, and shrink under `namespace gfork_tla;` so callers can write:
//   import gfork_tla;
//   var rep = gfork_tla::AuditReport {};
//   let ok = gfork_tla::audit("specs/Raft.tla", "specs/Raft.cfg", gfork_tla::AuditOpts { deep: true }, rep);
namespace gfork_tla;

import core, audit, shrink, init, review, imdp, session, dap, studio, lsp, gen_tests, gpu_arena, refine, endive, qd_hunt;

const PACKAGE_VERSION: const u8[:] = "1.0.0";
