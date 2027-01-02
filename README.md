<p align="center">
  <a href="docs/logo/gfork_icon.png">
    <img src="docs/logo/gfork_icon_mini.png" alt="Gfork — Goose with a fork" width="144">
  </a>
</p>

<h1 align="center">Gfork — The Goose Programming Language Fork</h1>

<p align="center">
  <strong>Zero-heap, zero-GC systems performance meets compile-time Z3 proofs, internalized TLA+, zero-SDK GPU compute, completion I/O, and verified storage &amp; CLI tooling — with <code>0</code> new reserved keywords.</strong>
</p>

<p align="center">
  <a href="docs/goose_readme.md"><strong>Original Goose README</strong></a> ·
  <a href="#10-second-verify-it-yourself">10-Second Verify</a> ·
  <a href="#where-rivals-win--known-boundaries">Where Rivals Win</a> ·
  <a href="docs/benchmarks.md">Benchmarks</a> ·
  <a href="docs/gfork_capability_matrix.md">Capability Matrix</a> ·
  <a href="docs/gfork_verification_and_formal.md">Verification &amp; TLA+</a> ·
  <a href="docs/agents.md">Agent Guide</a> ·
  <a href="docs/index.md">All Docs</a>
</p>

> **About this fork**: **Gfork** is the active fork of [aardappel/goose](https://github.com/aardappel/goose) developed on branch `fork` ([PR #1](https://github.com/mvolkau-red/goose/pull/1)), synced **`0` commits behind** upstream `master` (`76077934`).
> Upstream Goose (by Wouter van Oortmerssen) eliminates heap allocation, GC, and lifetime annotations via compiler-assigned data stacks, inline variable-sized enums, and relative references — see the **[Original Upstream Goose README](docs/goose_readme.md)** for the core language tour.
<!-- gfork:live-snapshot:start -->
> **Live SDLC Telemetry** *(auto-synced by `gmem sdlc land` / `plan render --docs`)*: `HEAD 2e29c16f` · **`180 DONE`** · **`2 IN_PROG`** · **`71 PLANNED`** · **WIP `2/3`** · **MMR `1db3a9c7cfc3`** · **Active**: `54B-ARROW-C-ZEROCOPY-AND-MEMSTORE-COMPACT` (CLAIMED), `54A-SYNTAX-V2-FLOW-SYNTAX` (CLAIMED)
<!-- gfork:live-snapshot:end -->

---

## Pure-Gfork 3D & GPU Showcase (0 External Engines, 0 SDK Headers)

All four interactive 3D pilots live directly in `examples/` and compile pure Goose `#gpu::kernel` shaders to **Vulkan SPIR-V 1.3** and **CUDA PTX** alongside zero-alloc CPU physics, procedural audio, and formal verification:

<table>
  <tr>
    <td align="center" width="25%">
      <a href="examples/forky_goose/"><img src="docs/assets/forky_goose_showcase.webp" alt="FORKY-GOOSE anime meadow duel"></a><br>
      <a href="examples/forky_goose/"><strong>FORKY-GOOSE</strong></a><br>
      <sub>Cel-shaded SDF + Muon OKLab + mHC-TRM</sub>
    </td>
    <td align="center" width="25%">
      <a href="examples/creamy_farm/"><img src="docs/assets/creamy_farm_showcase.webp" alt="CREAMY FARM sculpted clay SDF"></a><br>
      <a href="examples/creamy_farm/"><strong>CREAMY FARM</strong></a><br>
      <sub>Deformable clay SDF + Squad TRM + CBF</sub>
    </td>
    <td align="center" width="25%">
      <a href="examples/games_pilot/"><img src="docs/assets/sector09_showcase.webp" alt="SECTOR-09 black-box P3 ad injection"></a><br>
      <a href="examples/games_pilot/"><strong>SECTOR-09</strong></a><br>
      <sub>Black-box P3 ML + Visual-VOPR + TLA+</sub>
    </td>
    <td align="center" width="25%">
      <a href="examples/ravine_97_3/"><img src="docs/assets/ravine_97_3_showcase.webp" alt="RAVINE 97/3 procedural canyon waterfall"></a><br>
      <a href="examples/ravine_97_3/"><strong>RAVINE 97/3</strong></a><br>
      <sub>3D canyon raymarch + SWE water sim</sub>
    </td>
  </tr>
</table>

---

## 10-Second Verify It Yourself

Download a prebuilt release tarball (`linux-x64`, `linux-arm64`, `macos-arm64`, `windows-x64`) from [GitHub Releases](https://github.com/mvolkau-red/goose/releases) — or build from source below — and run four independent checks without trusting any claim in this README:

```bash
# 1. Verify Z3 contracts, BCE & surviving traps with machine-readable JSON verdict
goose check --deep --verdict=full --format=json examples/verified_claim_sm.goose

# 2. Prove contracts are non-vacuous by mutating conditions & checking Z3 kills them
goose check --contracts-mutate examples/verified_claim_sm.goose

# 3. Run the internalized zero-JVM TLA+ model checker & review gate on a real protocol spec
goose tla review docs/design/io_ring.tla

# 4. Run deterministic simulation (VOPR) and verify bit-exact replay
goose sim examples/live_auction.goose --seed 1 --verify-determinism
```

---

## What Gfork Adds Over Upstream Goose

Gfork preserves 100% of upstream Goose's memory model while maintaining **`0` new reserved keywords (`45` total)**, a strict **4-sigil split** (`#` comptime/codegen/GPU, `@` verification/specs only, `$` interpolation/templates, `const` immutability), **`89` top-level (`102` total) `stdlib/` files** (`0` Gfork-invented `stdlib/` files), **`23` packages**, **`6` standalone CLIs**, **`23` `docs/design/*.tla` specs**, and **`docs/agents.md` `101/110` lines**.

| Pillar | Status | Capabilities Shipped on `fork` | Docs & Code |
| :--- | :---: | :--- | :--- |
| **Compiler, Build & DX** | ✅ Live | 17-TU modular C++ build + PCH; bundled TinyCC `--fast` (`56–72 ms` warm edits) & resident `goose dev` (`37–77 ms`); BLAKE3 CAS (`goose store`); sharded parallel C emission; `--release` ThinLTO & `--profile checked`; universal `//#line` source maps; single-file `--overlay` & multi-file `goose query unslop`; 588-binding Cross-ABI check & 2-dir reproducible builds; Syntax V2 prelude (`str`/`buf`, Odin zero-init, `contains<T>`, `split_once`, `strip_utf8_bom`, zero-alloc `.lines().trim()`, `fs::with_temp_dir`, `0 B`-release `.probe()`/`.tap()`). | [`docs/gfork_cli_flags.md`](docs/gfork_cli_flags.md)<br>[`docs/gfork_syntax_and_dx.md`](docs/gfork_syntax_and_dx.md)<br>[`docs/targeting_gfork.md`](docs/targeting_gfork.md) |
| **98/2 Z3 Proofs & Verification** | ✅ Live | Compile-time Z3 BV + Spacer CHC + `ArrayValHull` post-loop value hulls (`requires`/`ensures`/`invariant`/`sealed struct`); conjunctive VC split, `--z3-quake`, closed-set Liskov DbC, `goose check --deep[=full]`, `--contracts-mutate`, multi-solver `verify_claims --cross-check`, & differential optimizer oracle (`replay --opt-check`); executable `@spec::scenario` + `goose tla trace` bridge; `#secret` taint, binary `CT_MEM_INDEX`/`CT_STACK_SPILL` gates, & sampled `--release` `@verify::shadow` fallback. | [`docs/gfork_verification_and_formal.md`](docs/gfork_verification_and_formal.md)<br>[`tools/verify_claims.goose`](tools/verify_claims.goose)<br>[`tools/sdlc_verify.goose`](tools/sdlc_verify.goose) |
| **Comptime & Pattern Matching** | ✅ Live | `#run` (including block `#run { ... }` & `InitOrderSafe` defaults), `#insert #run`, `#check #run`, `#import_file`, whole-program `GFTBLv1` reflection, `app::auto`; declarative `#record`, `#policy` (ROBDD diff), `#migrate`, `#view`, `#query`, `#sm::machine`; tagged DSLs (`#html"""`, `sql"""`, `#doc"""`); `StrPat` & `#bits`. | [`docs/gfork_comptime.md`](docs/gfork_comptime.md)<br>[`docs/gfork_pattern_matching.md`](docs/gfork_pattern_matching.md) |
| **Internalized TLA+ (`gfork-tla-v1.0`)** | ✅ Live | Zero-JVM, 24-verb `goose tla` suite (`review`, `check`, `prove`, `shrink`, `mutate`, `trace`, `studio`, `lsp`, `gpu-arena`, …); `tla2goose` C-compiled engine + `Endive`/`Basilisk` unbounded-$N$ synthesis + 1-WL auto-symmetry; `93/94` `tlaplus/Examples` exact parity; standalone `--profile tla` tarball. *(4 of 23 `.tla` specs are trace-coupled to live code; 19 are standalone design models.)* | [`docs/gfork_tla_adoption_guide.md`](docs/gfork_tla_adoption_guide.md)<br>[`packages/gfork_tla/`](packages/gfork_tla/) |
| **Zero-SDK Portable GPU** | ✅ Live | `#gpu::kernel` compiling pure Goose to CUDA PTX, Vulkan SPIR-V 1.3 (`vk_rt` dynamic loader), and WebGPU WGSL; Z3/BCE `abortfree` & `ParCheck`; UMA `HostView<T>`; 32-slot VRAM sub-pool; `2×u32` CAS 64-bit GPU BFS tables across CUDA, discrete Vulkan, and Intel UHD 630 UMA; `gfork_gfx` SDF/OKLab/Clay/SWE + `gfork_ui` Lengyel Bézier `slug_font` + `gfork_win`. | [`docs/gfork_gpu.md`](docs/gfork_gpu.md)<br>[`packages/gfork_gfx/`](packages/gfork_gfx/)<br>[`packages/vk_rt/`](packages/vk_rt/) |
| **Web, Completion I/O & Security** | ✅ Live | Unified `io_ring` (`io_uring` `SINGLE_ISSUER\|DEFER_TASKRUN` + `PBUF_RING` / IOCP / `epoll` / `kqueue`), Landlock + `seccomp-bpf` + `IORING_REGISTER_RESTRICTIONS` confinement; thread-per-core `web_rt` (HTTP/1.1, HTTP/2 `h2c`/ALPN, TLS 1.3 kTLS, Datastar SSE, RFC 9112/9113 hardening, socket-free `TestClient`, real-crypto `oidc::TestIdp`); SHA-NI, AES-128-GCM/CTR+CRC32C, `GFE2` BLAKE3-SIV, FIPS 203 `ML-KEM-768` (Z3 0-overflow-trap NTT + C2SP CCTV parity). | [`stdlib/web_rt.goose`](stdlib/web_rt.goose)<br>[`stdlib/io_ring.goose`](stdlib/io_ring.goose)<br>[`packages/tls_crypto/`](packages/tls_crypto/) |
| **Storage, OLTP/OLAP, Consensus & DST** | ✅ Live | `gfork_core` (`O_DIRECT` A/B WAL + S3 CoW DR), `gfork_kv` (SwissTable + `SimdBTree16`), `gfork_records` (`#record`/DBSP `#view`/Free Join), `gfork_columns` + `gfork_pack` (`FastLanes`, `BitPackedSoA`, `FSST`, `ALP`, Parquet v2 & Arrow IPC `12/12` vs PyArrow/DuckDB), `gfork_ledger`, `gfork_vsr` (1×-write VSR + mTLS), `gfork_stream`, `gfork_crdt`, `gfork_search` (RaBitQ + BM25), `gfork_opt` (BO/MDP/Visual-VOPR), `gfork_ml` (mHC-TRM + AnchoredFalcon), & `goose sim` VOPR 2.0. | [`docs/gfork_capability_matrix.md`](docs/gfork_capability_matrix.md)<br>[`packages/gfork_cluster/`](packages/gfork_cluster/)<br>[`packages/gfork_opt/`](packages/gfork_opt/) |
| **Polyglot FFI, OPFS & 6 Pure-Goose CLIs** | ✅ Live | `--shared --flat-c-abi` + `goose bindgen` for 6 SDKs (C#, Java Panama, Python PyCapsule, TS/WASM, Go, Rust/C11/Zig); browser `OpfsBlockDev`; `6` standalone CLIs (`gmem`, `ggrep`, `gfd`, `gdu`, `gjq`, `gawk`) with 0-diff parity; `goose init --agentic` & zero-overwrite `gmem sdlc` workflow. | [`docs/gfork_polyglot_interop.md`](docs/gfork_polyglot_interop.md)<br>[`docs/gfork_cli_suite.md`](docs/gfork_cli_suite.md)<br>[`tools/cli/`](tools/cli/) |

---

## Headline Verified Numbers (`docs/benchmarks.md` §1.19 & Core Suites)

Every public claim is governed by the 10 Anti-Bench-Tricking Clauses in [`docs/benchmarks.md`](docs/benchmarks.md) (quiet CPU, matched flags, exact output parity, and explicit thread/hardware disclosure). Full tables, commands, and historical baselines live in [`docs/benchmarks.md`](docs/benchmarks.md) and [`bench/summary.md`](bench/summary.md).

| Domain | Gfork Measured (`53C` Quiet Re-Bench / Core Suite) | Comparison & Honesty Disclosure |
| :--- | :--- | :--- |
| **Core 16-Bench Language Suite** | **3.51–3.54×** idiomatic C++ · **1.24–1.26×** expert C++ · **1.13–1.19×** safe Rust | `1.25–1.95×` less peak RAM, 0 GC, 0 heap ([`bench/summary.md`](bench/summary.md)) |
| **Web (`Fourneau` vs `fourneau-zig`, 4w WSL2)** | **451.6k** `h2c` (`1.15×`, `-29.4%` p99) · **421.9k** TLS 1.3+H2 kTLS · **122.7k** Catalog (`1.67×`) · **199.2k** SSE (`1.34×`) · **+1.15 MiB** `CON-10K` (`11.2×` less RSS) | `3.70 MiB` ELF vs `18 MiB` Zig; **loses** H1 (`185.5k` vs `247.2k`), P16 (`74.4k` vs `78.1k`), and Echo (`179.3k` vs `182.9k`, `-27.2%` p99) |
| **Columnar OLAP & Multi-GPU BFS** | `10M Filter+GroupBy`: **5.49 ms** (`29.16 GB/s` logical / `~18.1 GB/s` phys) · `RawVarlen`: **14.24 GB/s** `[L2]` · GPU Exact BFS (`1M` states): **`cuda0` 26.34 Mst/s (`14.64×` CPU)**, **`vulkan0` 7.48 Mst/s (`4.15×`)**, **`vulkan1` UHD 630 3.51 Mst/s (`1.95×`)** | `12/12` Parquet/Arrow parity vs PyArrow & DuckDB; physical vs logical bandwidth separated |
| **Ledger & KV (`GforkLedger` / `GforkKV`)** | `GforkLedger` Zipf(1.1)+2PC: **6.92 M TPS** in-mem / **0.739 M TPS** `O_DIRECT` (**1.40×** SQLite 3.49.1 WAL FULL `527.9k`) · `GforkKV`: **9.21×** SQLite `range64`, **2.17×** `#bits` vs RESP3 | Bit-exact BLAKE3 / top-64 balance parity |
| **Pure-Goose CLIs (`tools/cli/`, `§1.7`)** | `gjq` (`nw=6` MT): **11.0–12.2×** `jq` / **23.6–30.2×** `jaq` (1T) · `gawk` (`nw=6` MT): **2.52–6.11×** `mawk` / **9.51–16.25×** GNU `gawk` (1T) · `gdu`: **2.60×** `dua` · `gfd`: **1.10×** `fd` · `ggrep -z`: **1.03–2.18×** `rg -z` (`2.18×` `.gz`, `1.03×` `.zst`, `1.47×` 40-shard `.zst`) | **Explicit MT-vs-1T note**: `gjq`/`gawk` parallelize NDJSON/record chunks across `nw=6` threads while `jaq`/`jq`/`mawk`/`gawk` are 1T; 0-diff stdout parity |
| **TLA+ (`gfork-tla-v1.0`, `§1.8`)** | **11–814×** Java TLC (`93/94` `tlaplus/Examples`) · **23–216 ms** `Endive` unbounded-$N$ synthesis | `0` JVM; `23` `docs/design/*.tla` specs (`4` trace-coupled, `19` design models) |

---

## Where Rivals Win & Known Boundaries

| Area | Honest Current Limitation / Where Incumbents Win |
| :--- | :--- |
| **HTTP/1.1 & Pipelined Echo** | `fourneau-zig` beats Gfork on WSL2 `53C` quiet H1 (`247.2k` vs `185.5k`), P16 (`78.1k` vs `74.4k`), and Echo throughput (`182.9k` vs `179.3k`). |
| **Disk-Cold Parquet & Ad-Hoc SQL** | DuckDB wins disk-bound Parquet scans (`3.42×` in §1.5) and general SQL optimization; `GforkColumns` excels on in-memory/VRAM compressed scans. |
| **CLI Threading & Flat `rg`** | `gjq`/`gawk` headline speedups above use `nw=6` parallel chunking against 1T `jq`/`jaq`/`mawk`/`gawk`; `ripgrep` still beats `ggrep` on cold-cache/complex-regex flat scans. |
| **Cold `--release` Compile Time** | Warm `--fast` (`56–72 ms`) and `goose dev` (`37–77 ms`) are interactive, but cold `--release` Clang ThinLTO builds take **`12.5–29 s`** (warm `.o` CAS `~1.0 s`). |
| **TLA+ Trace Coupling** | `4` of `23` `docs/design/*.tla` specs (`io_ring`, `gpu_stream`, `par_pool`, `oidc_bff_flow`) have live trace coupling today; the other `19` are standalone design models. |
| **Trusted Computing Base (TCB)** | "0 unsafe in user code" relies on the C++ compiler, Z3 (checked via `--cross-check`), ~70k LOC C runtime (`src/runtime/`), and audited `trusted`/`extern`/`as!` leaves (inspect with `goose check --audit`). |
| **GPU & Platform Coverage** | `#gpu::kernel` targets CUDA PTX, Vulkan SPIR-V 1.3, and WGSL; native macOS Metal backend and macOS hardware benchmarks are not yet shipped. |
| **Active Roadmap Horizon** | Detailed ticket history lives in [`docs/fork_changes.md`](docs/fork_changes.md) and [`docs/design/future_plan_phases52_plus.md`](docs/design/future_plan_phases52_plus.md): Stage `53C` is complete; remaining `54A`/`54B` items are active contracted work; `54C` (DBM/CTMC/IMDP/SoA-SMT) and `54D` (upstream PRs) are **🗺️ Planned** (not yet implemented). |

---

## Quick Start (Build From Source)

Requires CMake 3.27+, a C++20 compiler (Clang, GCC, or MSVC), and optionally Z3 (`-DGOOSE_Z3=ON`). TinyCC is bundled in-tree.

```bash
git clone -b fork https://github.com/mvolkau-red/goose.git
cd goose
cmake -B build -DCMAKE_BUILD_TYPE=Release -DGOOSE_BUILTIN_LIBS=all
cmake --build build --config Release -j
```

```bash
build/goose run samples/01_tour.goose                               # TinyCC JIT
build/goose dev examples/live_auction.goose                         # Resident incremental dev loop
build/goose build --release --cpu=native --lto=thin app.goose -o app # Native ThinLTO release binary
build/goose check --deep --verdict=full app.goose                   # Z3 + BCE + DbC proof manifest
build/goose do cli-tools                                            # Build gmem, ggrep, gfd, gdu, gjq, gawk
```

---

## Documentation Hub

| Topic | Links |
| :--- | :--- |
| **Original Upstream Goose** | [`docs/goose_readme.md`](docs/goose_readme.md) · [`docs/tutorial.md`](docs/tutorial.md) · [`docs/reference.md`](docs/reference.md) · [`docs/goose_spec.md`](docs/goose_spec.md) · [`docs/stdlib.md`](docs/stdlib.md) |
| **Gfork Syntax, Flags & Agents** | [`docs/gfork_syntax_and_dx.md`](docs/gfork_syntax_and_dx.md) · [`docs/gfork_cli_flags.md`](docs/gfork_cli_flags.md) · [`docs/agents.md`](docs/agents.md) · [`docs/OPERATOR_CARD.md`](docs/OPERATOR_CARD.md) |
| **Verification, TLA+ & Comptime** | [`docs/gfork_verification_and_formal.md`](docs/gfork_verification_and_formal.md) · [`docs/gfork_tla_adoption_guide.md`](docs/gfork_tla_adoption_guide.md) · [`docs/gfork_comptime.md`](docs/gfork_comptime.md) · [`docs/gfork_pattern_matching.md`](docs/gfork_pattern_matching.md) |
| **GPU, Interop, CLIs & Benchmarks** | [`docs/gfork_gpu.md`](docs/gfork_gpu.md) · [`docs/gfork_polyglot_interop.md`](docs/gfork_polyglot_interop.md) · [`docs/gfork_cli_suite.md`](docs/gfork_cli_suite.md) · [`docs/benchmarks.md`](docs/benchmarks.md) · [`docs/gfork_capability_matrix.md`](docs/gfork_capability_matrix.md) |
| **Roadmap, Changelog & Examples** | [`docs/design/future_plan_phases52_plus.md`](docs/design/future_plan_phases52_plus.md) · [`docs/fork_changes.md`](docs/fork_changes.md) · [`samples/README.md`](samples/README.md) · [`examples/`](examples/) · [`docs/index.md`](docs/index.md) |

---

## License & Credits

Licensed under the [Apache License, Version 2.0](LICENSE). Upstream Goose was designed by **Wouter van Oortmerssen** ([`aardappel/goose`](https://github.com/aardappel/goose)) — see [`docs/goose_readme.md`](docs/goose_readme.md#authors).
