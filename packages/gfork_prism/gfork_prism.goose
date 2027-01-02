// Phase 40 Stage 40A: `packages/gfork_prism/` — Sound CPU Sparse-CSR Quantitative
// Probabilistic Model Checker (MEC Collapse + OVI + Interval Iteration + Outward-Rounded
// Conformal IMDPs). Zero C++ LOC, zero `fesetround`, zero `stdlib/` bloat.
namespace gfork_prism;

import interval, mdp, imdp, mec, solver, bridge;

const PACKAGE_VERSION: const u8[:] = "0.1.0";
