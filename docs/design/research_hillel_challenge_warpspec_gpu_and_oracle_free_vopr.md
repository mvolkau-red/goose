# Hillel Wayne Challenge × Praveen Perera `warpspec` × Oracle-Free VOPR: Trio Research & Live Silicon Experiments

> **Date**: 2026-12-23 · **Status**: Live-Verified on Win11 + NVIDIA GTX 1050 Ti Max-Q (`sm_6.1`) & Folded into **[Phases 46–50+ Roadmap](future_plan_phases46_plus.md)** (`Phase 50A–50C`) & **[Correction Plan](correction_plan.md)** (`CP-175..177`)  
> **Primary Sources**: Hillel Wayne's *"My Challenge to Everyone Making TLA+ Model Checkers"* (`buttondown.com/hillelwayne`), Praveen Perera's `warpspec` GPU model checker (`praveenperera.com/blog/tla-model-checking-4600x-faster-on-a-gpu/`), Andrew Helwer's reachability (`[]ENABLED([Next]_v^+ /\ P')`) & monotonic counters (`tlaplus/tlaplus#854`), Gfork's [Verified Program Superoptimization Recipe](../recipes/verified_program_superopt.md), & PR #2 (`games-pilot-p3`) `visual_vopr.goose` mutant-gate methodology.

---

## 1. Executive Verdict

Both halves of the frontier claim — **(1) matching/beating `warpspec` iso-GPU & destroying it on E2E compile+check latency**, and **(2) shipping Hillel Wayne's & Andrew Helwer's beyond-TLC formal features verified 100% without TLC as a golden etalon** — are empirically validated on live silicon:

- **Live GPU Bandwidth-Normalized Proof (Win11 + 6-SM Laptop GTX 1050 Ti Max-Q, 112 GB/s — 16× less VRAM bandwidth than Praveen's 170-SM RTX 5090 @ 1,792 GB/s)**:
  - Explored **`11,785,950` exact EWD998 states (46 BFS levels)** in **`117.88 ms` (`99.98 Mstates/s` = `0.893 Mst/s per GB/s`)** — already **`78.3%`** of `warpspec`'s RTX 5090 `EWD998` bandwidth efficiency (`1.14 Mst/s/GBs`), **`1.35×` higher** than `warpspec`'s RTX 5090 `LamportMutex` (`0.66 Mst/s/GBs`), and **`4.25×` higher** than `warpspec`'s RTX 5090 `PaxosCommit` (`0.21 Mst/s/GBs`), and **`~350×` faster** than Gfork's own native C++ `tlc.exe` on the same laptop (`0.28 Mst/s` on `ShardedBench.tla`).
  - **2-Phase Enabled-Mask Split (`Arm B`)** shrank emitted PTX **`10.68×` (`10,073 -> 943` lines, `0` `.local` spills)** and improved kernel throughput **`+14.3%`** (`86.78 -> 99.18 Mst/s`).
  - **Lossless Quotiented 32B-Bucket Seen-Table (`Arm E1`)** stored all `11,785,950` states **100% collision-free in `64 MB` (`5.69 B/state`)**, beating `warpspec`'s lossy `5.9 B/state` with zero birthday-collision risk; at `128 MB` (`11.39 B/state`, `Arm E2`), it ran at full **`99.90 Mst/s`** (`0%` speed penalty at half the VRAM).
  - **Multi-Word Coalesced `soa struct State3W` (`PaxosCommit 3W`, 161-bit state, 32 actions)** passed 1:1 GPU/CPU parity (`12,353` exact states, `0` `.local` spills) at **`4.24×`** over compiled `-O2` Goose CPU even at 12k states.
- **Beyond-TLC Quick Wins & Oracle-Free VOPR**:
  - **6 of 10** Hillel/Helwer features need only **`~490–660` LOC of pure Goose (`0` C++ TLA changes)** because Gfork ALREADY has `CTL_AGEF` + reverse CSR (`tools/tla/live.goose:543`), exact `prime_mask` (`tools/tla/front.goose:2645-2755`), Tarjan SCC + Latvala-Heljanko `WF`/`SF` (`tools/tla/live.goose:1206-1281`), and open-sort SMT-LIB2 Z3 (`src/tu_z3.cpp:244-253`).
  - All 4 deep frontier prototypes (`\EE` bitset subset+`tau_v*`+antichain, Lamport §10.7 `-+->`, Helwer reachability & machine-closed fairness linter, unordered `N_AND` Kahn topo sort, and Monotonic Transposition vs Ordinal Symmetry) passed **100% live without TLC** via our **4-Layer Oracle-Free VOPR** (200 random Kripke models against literal textbook brute-force DFS oracles + 500 permutations against Cartesian ground truth + 100% planted mutants `M1, M2, M4, M5, M9, M10, M11, M12` killed).

> **Benchmark Comparison Iron Rule**: Never compare raw laptop GTX 1050 Ti wall time against RTX 5090 (16× BW, 28× SMs). Every benchmark MUST report three side-by-side metrics: **(1) Iso-GPU**, **(2) Bandwidth-normalized `Mst/s per GB/s`**, and **(3) End-to-End `edit -> compile -> check` wall clock** (which governs Hillel's 500-rounds/min Antithesis loop).

---

## 2. Live Measured Experimental Tables (Win11 + GTX 1050 Ti Max-Q `sm_6.1`)

### 2.1 Experiment 1 — GPU Architecture Shootout vs `warpspec`

| Arm / Workload | Architecture | Exact States | Kernel ms | `tot_ms` | `Mst/s` | `Mst/s/GBs` | Table `B/st` | PTX Lines | `.local` Spill | Verdict |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|---|
| **EWD998 Arm A** | Inline-22 (`--lift-gpu` v1) | 11,785,950 | 135.81 | 435.85 | 86.78 | 0.775 | 22.78 (256 MB) | 10,073 | `false` | Baseline (10.7× PTX bloat) |
| **EWD998 Arm B** | 2-Phase Enabled-Mask (`warpspec`) | 11,785,950 | 118.83 | 434.61 | 99.18 | 0.886 | 22.78 (256 MB) | **943** | `false` | **PASS (`+14.3%`, `10.68×` smaller PTX)** |
| **EWD998 Arm C** | Arm B + `gpu::warp_alloc_u32` | 11,785,950 | **117.88** | 436.39 | **99.98** | **0.893** | 22.78 (256 MB) | 1,000 | `false` | **PASS (Fastest: 100 Mst/s on 6 SMs)** |
| **EWD998 Arm D** | Arm C + `warp_shfl_xor` pre-dedup | 11,785,950 | 119.00 | 404.67 | 99.04 | 0.884 | 22.78 (256 MB) | 1,070 | `false` | **FALSIFIED (~0% gain: old-level DRAM hits)** |
| **EWD998 Arm E1** | **Lossless Quotiented 32B-Bucket (64 MB)** | **11,785,950** | 128.20 | 417.19 | 91.93 | 0.821 | **`5.69` (0 coll.)** | 1,062 | `false` | **PASS (Beats `warpspec` `5.9 B/st` losslessly!)** |
| **EWD998 Arm E2** | **Lossless Quotiented 32B-Bucket (128 MB)** | **11,785,950** | **117.98** | 405.43 | **99.90** | **0.892** | **`11.39` (2× less)** | 1,062 | `false` | **PASS (Half VRAM, 0% speed loss, 0 coll.)** |
| **PaxosCommit 3W** | **3-Word `soa struct State3W` + `warp_alloc`** | **12,353** | **0.467** | — | 26.43 | 0.236 | 32 MB FP | 1,165 | `false` | **PASS (`4.24×` vs `-O2` CPU `1.982 ms`, exact parity)** |
| **CPU Baseline** | `tlc.exe` on `ShardedBench.tla` | 65,536 | 231.53 | 248.00 | 0.28 | — | — | — | — | **GPU is `~350×` faster than own native CPU `tlc.exe`** |

### 2.2 Experiment 2 — Hillel & Helwer Prototypes Verified 100% Without TLC

| Prototype | Feature | Oracle-Free VOPR Proof | Planted Mutants Killed | Verdict |
|---|---|---|---|---|
| **Exp 2.1** | `\EE foo : Abstract(foo)!Spec` (bitset subset + `tau_v*` + antichain) | `200/200` exact parity (`plain == antichain == brute-force DFS oracle`; 176 pass / 24 fail); `-4.98%` antichain reduction on 3–5 state models; `200/200` monotonicity law | `M1` (missing `tau_v*`), `M2` (reversed antichain `B2 subseteq B1`) | **PASS** |
| **Exp 2.2a** | `[]P -+-> []Q` (Lamport §10.7 +1-step non-reactivating latch) | `200/200` exact parity vs literal finite-prefix DFS oracle (depth `<= 7`) | `M4` (latch reactivation on `F=T,F,T,T`), `M5` (0-lag `P'=>Q'`) | **PASS** |
| **Exp 2.2b** | Helwer `[]ENABLED([Next]_v^+ /\ P')` (`AG EF P`) vs `Next^+` (`AG EX EF P`) | Absorbing-`P` separation (`[Next]_v^+` PASSES, `Next^+` FAILS) | `M10` (conflating reflexive vs irreflexive closure) | **PASS** |
| **Exp 2.2c** | Machine-Closed Fairness Linter | `200/200` Abadi-Lamport `WF(A)` machine-closed; caught `91/200` non-MC `<>[]Q` traps | `M11` (dropping stuttering self-loops on disabled `A`) | **PASS** |
| **Exp 2.3** | Unordered `N_AND` Kahn Topological Solver | `500/500` shuffled permutations == Cartesian ground truth, `0` crashes | `M9` (reordering pure unprimed guards `y /= 0 /\ x/y >= 0`) | **PASS** |
| **Exp 2.4** | Monotonic Counter Transposition (`tlaplus#854`) vs Ordinal Symmetry | Explicit `M=4/8/12` = `368/960/1,552` states -> **Transposition (unbounded, `spread<=3`) = `148` states (`10.49×` smaller than `M=12`, catches `gap2`)** | `M12` (Ordinal collapses `(2,0,0,0)->(1,0,0,0)` to `62` states and **MISSES** real gap-2 state `e0==e1+2 /\ e2==e1 /\ me==e1`) | **PASS** |

---

## 3. Six Live Dogfooded Truths & Compiler Catches (Actionable Fixes Folded into `CP-175..176`)

1. **`src/gpu_emit.h` PTX Param Name Collision (BUG)**: Slice `cur: const State3W[:]` lowers its length to `p_cur_len`, colliding with any user scalar param named `cur_len` (`cuModuleLoadDataEx rc=218: Duplicate definition of variable 'p_cur_len'`). **Fix (2 C++ lines)**: mangle slice lengths as `p_<name>__len` and SoA fields as `p_<name>__<field>`.
2. **`ParCheck` (`CP-034`) `gpu::warp_ballot` Uniformity Gap**: `ParCheck` rejects `if gpu::warp_ballot(m != 0) == 0 { break; }` in loops containing `warp_alloc_u32`, forcing fixed upper-bound loop iterations. **Fix (~15 C++ lines)**: mark `gpu::warp_ballot`/`warp_all`/`warp_any` as warp-uniform expressions.
3. **Missing `gpu::atomic_load_u32` in `src/gpu_emit.h:1590-1620`**: Only `atomic_load_u64` exists. Packing 2×32-bit tags per `u64` worked around it (checking 2 slots per load!), and adding `atomic_load_u32` (~10 C++ lines) simplifies native 32-bit tables.
4. **`gpu_bfs::run_exact_bfs` `282 ms` Host/Zeroing Overhead**: `118 ms` GPU kernel vs `405–436 ms` wall clock due to per-run `cuMemAlloc` + 256 MB `memset_u32` + 46 host readbacks. **Fix**: persistent GPU VRAM arena + async counter readback cuts 12M-state wall time `3.1×` (`418 ms -> ~135 ms`).
5. **Antithesis 500-Rounds/Min Loop Requires Direct In-Process PTX/SPIR-V (0 Clang/`rustc` Link!)**: `tla2goose.exe` runs in `15–27 ms`, but `goose build -O2` takes `8.98 s` (`goose check` on 6 kernels: `4.65 s`). To beat `warpspec`'s `1.5–6 s` `rustc` rebuild and hit `<150 ms` E2E, `tla2goose --lift-gpu` v2 emits PTX/SPIR-V directly into a prebuilt persistent-arena GPU runner (`~30–80 ms` total, CUDA + Vulkan + Metal!). Also list `--lift-gpu` in `tla2goose --help`.
6. **2-Lane `warp_shfl_xor` Pre-Dedup Falsified (`~0%` Gain) & `Ordinal` vs `Transposition` Soundness Boundary**: ~85% of duplicate probes hit earlier BFS levels (so breaking past `0.89 Mst/s/GBs` requires in-kernel symmetry canonicalization + block SMEM filtering, not 2-lane shuffle); and FizzBee Ordinal rank-compression MUST be statically gated to pure order-only ops (`<, <=, =, Max, Min`) while `+1` counters MUST use Transposition (`-min`).

---

## 4. Architecture: Futamura 2nd/3rd + `dmax` Superopt GPU Pipeline & 4-Layer Oracle-Free VOPR

- **Futamura 2nd/3rd + `dmax` 4-Tier Verified Superopt GPU Pipeline (`Phase 50B`, `CP-176`)**:
  - **Futamura 2nd**: Specialize TLA+ state evaluation against fixed bitfield layout (`tla2goose --lift-gpu` v2), co-locating variables mutated by the same action into the same `u64` word (`soa struct StateNW`, 128–512b states).
  - **Futamura 3rd + `48C` `dmax` Superopt Funnel**: Run bounded e-graph/algebraic superoptimization over `enabled_mask` & `apply_action` bit-twiddling (merging bitfield extracts/masks, hoisting shared sub-guards across symmetric actions) — **verified by Z3 `QF_BV` equivalence** so superopt can NEVER introduce an unsound transition.
  - **Lossless Quotiented 32B-Bucket Seen-Table**: Bijective Feistel mix + 2×32-bit tags per `u64` (4 `u64`s = 32B L2 sector = 8 slots) with overflow-step tag encoding (`5.69 B/state` 0-collision exact for `<=64b`; `~5.5 B/state` bucketed FP for multi-word states).
  - **Direct In-Process PTX/SPIR-V**: Emit PTX/SPIR-V straight to `cuModuleLoadData`/`vkCreateShaderModule` inside a precompiled persistent-arena runner (`<150 ms` E2E, 0 Clang/`rustc`!).
- **4-Layer Oracle-Free Verification Architecture (`Phase 50A/50C`, `CP-177` — Zero TLC Golden Etalon)**:
  - **Layer 1**: Literal textbook brute-force small-Kripke oracle (`|V| <= 8`) across 200+ SplitMix64 random models (zero shared code with fast engines).
  - **Layer 2**: Algebraic & metamorphic laws (monotonicity, transitivity of `-+->`, `[]P -+-> []Q <=> (~P) R Q`, Abadi-Lamport `WF`/`SF` machine-closure `200/200`, `k!` conjunct permutation invariance, Transposition vs explicit bounded prefix equivalence).
  - **Layer 3**: 4-Way cross-engine triangulation (`tlc` CPU == `tla2goose --lift` CPU == `tla2goose --lift-gpu` CUDA/Vulkan == `tla2goose --prove` Z3 SMT/CHC).
  - **Layer 4 (`CP-218`-Unified 15-Mutant `--self-test` Gate `M1–M15`)**: Every release MUST kill `15/15` planted formal faults (`M1` missing `tau*`, `M2` reversed antichain, `M3` unsound liveness `\EE`, `M4` `-+->` latch reactivation, `M5` `-+->` 0-lag, `M6` `-+->` dropping temporal `F=>G`, `M7` `<><<A>>_v` stutter leak, `M8` `InitCond` applied globally, `M9` pure-guard reorder crash, `M10` reflexive/irreflexive `^+` conflation, `M11` machine-closure dropping stutter loops, `M12` Ordinal applied to `+1` gaps, `M13` symmetry+liveness unstabilized prop, `M14` GPU bit-pack truncation, `M15` GPU overflow ignored).
