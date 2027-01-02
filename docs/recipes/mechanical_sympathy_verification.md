# Mechanical Sympathy & Verified Performance Playbook (`Gfork`)

> **Goal**: Close the full gap from algorithmic sketch to hardware-roofline silicon speed **without sacrificing determinism, soundness, or readability** (Zero C++ hacks; `0.0%` normal build tax).
> **Related**: [Agent Guide](../agents.md) · [Verified Superopt](verified_program_superopt.md) · [CLI Flags](../gfork_cli_flags.md)

---

## 1. The 4-Stage Silicon Funnel (Diagnose Before Touching Code!)

Run the two zero-config probes first so every optimization targets a *measured* hardware bottleneck:

```bash
goose run tools/metal_probe.goose -- --out .gfork/local/metal_profile.json  # Calibrate L1/L2/L3, STLB, DSB, pext, roofline (v2)
goose run tools/sympathy.goose -- <file.goose> [--fn=<sym>] [--profile-cmd=...] # X-Ray spills, 32B JCC cliffs, STLF, --simd-report, W1..W10
```

| Stage | Microarchitecture Bottleneck | Exact Signal (`sympathy` / `llvm-mca`) | Proven Gfork Remedy |
| :---: | :--- | :--- | :--- |
| **1. Frontend** | 4 KiB DSB µop-cache overflow · 32 B JCC alignment cliff | `code_bytes > 4096` · `jcc_32b_cliffs > 0` | Shrink hot loop body, split cold path (`#cold`), opt-in `--jcc-align` (never global!), PGO+Ext-TSP on Linux (`--pgo-gen`/`--pgo-use`) |
| **2. Midend** | Serial latency chain (`K=1` FMA/ALU) · unpredictable branch | `dep_cycles_pct > 40%` · branch mispredict | Split `@monoid` / `reduce var` into `K = fma_k` (4–8) independent accumulators (`7.67×`); `simd for` + `distinct` + `.chunk()` (`E1` scalar `fast_*_f32` auto-vec) |
| **3. Load / Store** | Register stack spills · STLF width mismatch · 4 KiB STLB page-walk cliff (`7.26×`!) | `stack_ratio > 0.15` · narrow store -> wide load · `> 1,536` random 4K pages | Reduce unroll/live YMMs (`helion_prune_tile_ok`), match `load_le64`/`store_le64` widths, pack slabs / `os::alloc_huge` / Eytzinger (`std::eytzinger_*`) |
| **4. Prefetch / Coherency** | DRAM RFO stalls · 4K alias · 64 B/128 B MESI false sharing · DRAM WB wall | `res_pressure_pct` / bandwidth saturation | `prefetch_write` (`PREFETCHW`, `2.00×` RMW) for *dependent* pointer-chase/RMW only; `#align(128)` Flat Combining (`2.14×`) or sharded `@monoid`; fuse FastLanes in-register (0 DRAM WB!) |

---

## 2. Deep Silicon Algebraic Patterns (Pure Goose, Z3 / Differential Proved)

1. **Auto-Vectorized Scalar Math (`stdlib/math.goose`, `E1`)**: Call `math::fast_{exp,log,sin,cos,tanh,sigmoid,gelu}_f32` inside `simd for` loops — `codegen_spmd.h` lowers `gs_f32_to_bits` + `mul_add` directly to AVX2/AVX-512/NEON/WASM128 (`<= 1 ULP`, `0` cross-OS `libm` drift, `6–16×` speedup).
2. **Transition-Monoid Parallel FSM (`gfork_opt::fsm_run_monoid_par`)**: Any `|Q| <= 16` DFA compiles to a 4 KiB L1D `vsimd::u8x16[256]` table composed via `vpshufb_u8x16` (`4.10×` 1-core / `5.63–20×` multi-core, Z3-proved associative).
3. **`Minotaur-Lite` 4-Bit Split-Nibble Register ALU (`gfork_opt::gf256_mul_xor_vpshufb`)**: Synthesize and exhaustively prove `f(x) == lo[x & 15] ^ hi[x >> 4]` (`2× vpshufb + vpxor`, **0 L1D LUT loads**, `15.83×` L2 / `28.19 GB/s` GF(256) RS).
4. **Fused FastLanes 1024-Bit Tiles & Entropy (`packages/gfork_pack/fastlanes.goose`)**: Fuse `fl_fused_delta_u8_count_range` strictly in-register (`3.39×` / `9.5 B ints/s`); use `svb_decode_u32` (`16.15 GB/s`), `zipnn_split_bf16`/`f32` + `rans4_encode` (`3.14×`), `alp_encode_f32`, and `Ribbon8`.
5. **Hardware Double-Mapped Ring (`os::VirtualRing`)**: Zero wrap branches and zero split copies (`2.25×` ring throughput, unprivileged Win11 `VirtualAlloc2` + Linux `memfd_create`).
6. **`#align(128)` Flat Combining (`gfork_opt::FlatCombiner`)**: Never align shared combiner slots `< 128 B` (Coffee Lake adjacent-line prefetcher degrades unaligned FC to `0.76×`!).

---

## 3. Proof-Carrying Autotune & Regression Gate (`tune` + `watchdog`)

```bash
# Single-shot proof-carrying autotune (F-1 Helion -> F0 RFF/CAS -> F1 Metal/GEPA -> F2 CRN SAVI + verdict):
goose run tools/tune.goose -- --target=app.goose --fn=hot_kernel --budget=12 --format=json

# Persistent JSONL stdio worker (eliminates per-trial Win32 spawns -> 3-10x faster campaigns!):
goose run tools/tune.goose -- --batch
goose run tools/regression_watchdog.goose -- --batch --max-traps 0 --max-stack 64
```

### Hard Guardrails (Never Violate!)
- **Always benchmark `--release`** (never TinyCC JIT `goose run`), with `--fp-contract=off` for cross-OS FMA determinism.
- **Check roofline headroom first**: Never run superopt campaigns on DDR4-bandwidth-saturated kernels (`GforkColumns`/`blake3`) expecting ALU wins.
- **No manual `select()` sweeps** on simple `if` accumulators (Clang 23 auto-if-converts) and **no flat IMV** on independent gathers (OoO ROB already hides LFB latency).
- **Open-loop & flight-ring diagnostics (`51C–51D`)**: Measure real tail latency (`p50..p99.99/max` + Gil Tene CO backfill) via `prof::HdrHist` + `OpenLoopPacer` + `io_amp_report()` (`stdlib/prof.goose`), and capture zero-alloc lock-free span rings + folded FlameGraphs via `trace_ir` (`stdlib/trace_ir.goose`).
- **Mandatory proof before shipping**: `goose check --verdict=full --fp-contract=off` + `goose asm --verify-gates --fail-on-vec-missed` + `GOOSE_NO_HW=all` scalar parity (`0` diff).
