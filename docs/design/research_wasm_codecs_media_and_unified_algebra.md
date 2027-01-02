# Research & Design Note: WASM 3.0 Activation, Format-Aware Compression, Opt-In Media Microkernels & Unified 7-Kernel Algebra (`CP-193` + `CP-208`)

> **Date**: 2026-12-23 *(Trio of Spectre Roles Read-Only Forensic Audit @ `HEAD cc94230d` [post-`50A-Sync`] + 2025–2026 Web Survey [`WebAssembly 3.0`, Meta `OpenZL`, `Pcodec`, `ZipNN`, `BtrBlocks`, `QOA`/`FLAC`, `QOI`, `WebCodecs+WebGPU`] + **Experiment Six (`D1–D5`)** Empirically Verified on Intel Core i9-8950HK Win11 Clang 23.1.3 & WSL2 `zig 0.17.1`; **`CP-193`** folded into `50B`/`50C`, **`CP-208`** extended, & `§5` Killed Tarpits updated in [`future_plan_phases46_plus.md`](future_plan_phases46_plus.md) and [`correction_plan.md`](correction_plan.md)!)*  
> **Related Repo Notes**: [`future_plan_phases46_plus.md`](future_plan_phases46_plus.md) · [`correction_plan.md`](correction_plan.md) · [`research_wasm_frontier_and_hardened_plan.md`](research_wasm_frontier_and_hardened_plan.md) · [`research_metal_alignment_olokhtonov.md`](research_metal_alignment_olokhtonov.md) · [`research_verified_ml_and_math_frontier.md`](research_verified_ml_and_math_frontier.md) · [`research_perf_singularity_futamura_codecs_fusion_and_pruning.md`](research_perf_singularity_futamura_codecs_fusion_and_pruning.md)  
> **Governing Guardrails**: **`0` hot-upstream C++ edits** (`codegen_spmd.h`/`runtime_lanes.h`/`typecheck_flow.h`/`bce.h` untouched!) · **`0` new `stdlib/` files** · **`0` new reserved keywords** (`45` total) · **`+0` net lines in [`docs/agents.md`](../agents.md)** (`101/110`) · **`0.0%` Dragrace tax** · **`<250 KiB` WASM budget** · strict 1-cone `packages/` DAG.

---

## 1. Live Codebase Audit Catches (Line-Verified @ `HEAD cc94230d`)

### A. WASM Runtime & SIMD Cliffs (`src/runtime/*`, `src/build.h`, `stdlib/vsimd.goose`)
1. **`C0` LIVE WASM BUILD BREAK (`src/runtime/runtime_threads.h:1408-1419`)**: `gs_region_limit` (merged in `50A-Sync`) guards `static gs_mutex mutex = GS_MUTEX_INIT;` with `#if GS_NEED_THREADS` **without** `&& !defined(__wasi__) && !defined(__wasm__)` (unlike lines `107` & `1421`), causing **100% of `goose build --target wasm32-wasi` builds to fail** with 4 undeclared `gs_mutex` errors!
2. **`C0` `dlmalloc` Poisons `GS(0)` Stack Growth (`src/runtime/runtime_impl.h:900-945`, `runtime_os.h:4768,4807,5190`)**: On `wasm32`, `gs_grow_or_overflow` only grows `GS(0)` past `256 KiB` when `l_addr == mem_end`; calling any libc-heap helper (`PageBuf`/`SharedPage`/`VirtualRing`/`stdio`) advances `mem_end` via `sbrk -> memory.grow`, permanently capping `GS(0)` at `256 KiB`. Also `gs_os_reserve` (`:614`) / `gs_wasm_promote_tail` (`:1005`) leak pages past 4 GiB and `gs_wasm_freelist[128]` (`:584`) never coalesces.
3. **`C1` Hollow `--cpu=relaxed-simd` & Missing WASM128 Scans (`src/build.h:238-240`, `src/runtime/runtime_ext.h:1744-1999`, `runtime_impl.h:2336-2414`, `runtime.h:1366-1371`, `stdlib/vsimd.goose:654,726`)**:
   - `build.h:238` passes `-mrelaxed-simd`, yet `runtime_ext.h` has **zero `#ifdef __wasm_relaxed_simd__` paths** (`gs_v32_maddubs_u8_i8_hw` emits 10 WASM ops instead of 1 `wasm_i16x8_relaxed_dot_i8x16_i7x16_s`, `fma` emits 2-rounding `add(mul)`, `pshufb` masks `0x8F`).
   - `gs_scan_{any,mask64,pair}` (`runtime_impl.h:2336-2414`) ship AVX2, SSE2, and NEON — **zero WASM128 path** (forcing byte-by-byte scans on WASM!).
   - `vsimd.goose:654,726` routes `!BUILD_RELEASE` WASM builds into x86-only `gs_avx2_*` C scalar loops, and `GS_SPMD` stays `1` under `--cpu=no-simd` (`runtime.h:1368`).

### B. Compression Bugs & Gaps (`stdlib/{zstd,gzip,lz4,crc32,compress_core,gfork_columns}.goose`, `packages/gfork_pack/`)
1. **`C0` Silent Huffman-Off Cliff on UTF-8 & Binary (`stdlib/zstd.goose:1891-1896`)**: `if ... last_nz > 128 { emit_raw_lits(...); }` silently disables Huffman literals whenever *any* byte `>= 129` appears (all multi-byte UTF-8, floats, media, & binary streams!) because an FSE weight-table encoder is missing.
2. **`C0` Concatenated `.gz` Truncation (`stdlib/gzip.goose:1088-1097`)**: Stops at `d.mode == 3` after member 1 (violating RFC 1952 §2.2; breaks `bgzip`/`pigz`/`cat a.gz b.gz`).
3. **`C0` WASM/Global Stack Bloat (`zstd.goose:1066,1730`, `gzip.goose:751`)**: `EMPTY_DICT` adds `22.5 KiB` to `gs_globals_t` for every binary/worker importing `zstd`; `FrameState` (`154 KiB`) and `GzipDec` (`185 KiB`) nearly exhaust `wasm32`'s `256 KiB` data stack.
4. **`C1` Duplication & Scalar Gaps**: `compress_core.goose` lacks a shared `BitReader` (`gzip`/`zstd`/`gfork_pack`/`tla/engine` roll private ones) and `zstd.goose:132-178` duplicates 47L of `xxh64`; `gfork_columns.goose:3610` only ships `f64` ALP (no `f32` ALP or `ALPrd`); `gzip.goose:101` emits fixed-Huffman only; `crc32.goose:44` Adler-32 is scalar; `lz4.goose:161` uses `wildcopy8` instead of `wildcopy16`; `bitpacked_soa.goose:280,378` drops to scalar outside `{1,2,4,8}` (even `BW=16/32`).

---

## 2. Experiment Six (`D1–D5`) — Live Silicon & WASM Verification (`1,000.8 ms` Total, `0`-Diff Parity)

| Probe | Mechanism & Workload (`0`-diff lossless verified) | Live Baseline | Upgraded Arm | Measured Result | Ruling |
| :--- | :--- | :--- | :--- | :---: | :--- |
| **`D1`** | **WASM32 + SIMD128/Relaxed-SIMD** (`maddubs` + `pshufb` + `lz4` via WSL2 `zig 0.17.1`) | Native Win11 AVX2: `29.20` / `9.82` / `2.09 GB/s` | WSL2 `--target wasm32-wasi`: **COMPILE FAIL** at `runtime_threads.h:1409,1415` (`gs_mutex`) | **Live `C0` `50A-Sync` WASM build break caught!** | **FIX (`CP-193a` `50B`)** |
| **`D2a`** | **`zstd.goose:1893` Repro** + **`ZipNN` `.gfm` `bf16` Weights (`4 MiB`, `H0=2.545`)** | `zstd` ASCII `1.752×` vs `>=129` `1.655×`; raw `zstd` on `bf16` = **`1.000×`**, `lz4` = `0.996×` | **`ZipNN` + `4x-rANS`**: **`1.517×`** (`exp=2.549 b/s`, `0.004 b` from $H_0$!), `split=2.85`, `unsplit=6.66 GB/s` | **Doubles `.gfm` fitting in `256 KiB` bake cap!** | **PROMOTE (`CP-193b` `50C`)** |
| **`D2b`** | **`StreamVByte` (`vsimd::pshufb_u8x16`) & `Delta+Rice`** (`4 MiB` `u32` timestamps) | Live `zstd.goose`: `1.000×` @ `2.38 GB/s` | **`StreamVByte`**: **`3.20×` @ `16.15 GB/s`** (`6.8×` faster!); **`Delta+Rice(k=5)`**: **`4.83×`** @ `0.80 GB/s` | **`16.15 GB/s` single-core pure-Goose SIMD varints!** | **PROMOTE (`CP-193b` `50C`)** |
| **`D3`** | **Audio: `QOA` (4-tap LMS, `3.2 bps`, ~90L) & `FLAC`-LPC+Rice (~60L)** (`10 s` 48kHz stereo) | Raw `zstd`: **`1.000×`**; `lz4`: `0.996×` | **`QOA`**: **`5.00×`**, `47.15 dB` PSNR, **`253 MB/s` (`1,318×` RT)**; **`FLAC-LPC`**: **`1.358×`**, **`399 MB/s` (`2,077×` RT)** | **Both crush gates by `10–13×` in `<150` LOC!** | **TRACK (`CP-208` opt-in `gfork_media`)** |
| **`D4`** | **Image/Video (`1080p` `8.29 MB`)**: `QOI` (~90L), `16×16` Tile-Delta, `NV12→RGBA`, `checkfree` Demux | `lz4=16.8×`, `zstd=22.9×`; scalar `NV12=9.01 ms` | **`QOI`**: **`29.01×` @ `2,337 MB/s` (`3.55 ms`, `282 fps`)**; **Tile-Delta**: **`1,192×` (`52×` < zstd!) @ `6.21 GB/s`**; **`simd for` `NV12`**: `3.99 ms` (`2.26×`, strided UV); **IVF/MP4**: **`3.99 µs` / 1k frames**, `100%` fail-closed | **Monster QOI/Tile-Delta/Demux; `NV12` needs 2-px/UV `vsimd`** | **TRACK (`CP-208` `gfork_img`/`media`)** |
| **`D5`** | **Strict `§5` Gate**: Unified `BitIO+Rice` vs **`~95L` 4-Way `rANS`** vs live `zstd.goose` across 3 domains | (1) `ZipNN-Exp`: `1.65×` (`206 MB/s`); (2) Audio: `1.13×`; (3) `tla_sts1` row=`1.24×`, col=`1.63×` (`202 MB/s`) | **`4x-rANS`**: (1) **`3.14×` (`+90%`, `230 MB/s`)**; (2) **`2.07×` (`+83%`)**; (3) **`2.26×` (`+38%` col / `+82%` row, `313 MB/s` = `1.55×` faster!)** | **Cleared `§5` gate on ALL 3/3 domains!** | **PROMOTE `~95G` in `gfork_pack/` ONLY (`50C`)** |

---

## 3. Generalized 7-Kernel Systems Algebra (Unifying 8 Gfork Domains)

Every codec, columnar store, `.gfm` weight loader, audio/video microkernel, TLA+ state snapshotter, and browser WASM runtime collapses into **one 4-stage pipeline over 7 shared kernels**:

```text
Untrusted Bytes ─► [K7] checkfree Demux      (binary::SingleReadSpan<H> — MP4/IVF/Ogg/GGUF/.gfm/Parquet/tla_sts1)
                ─► [K5] Predict / Decorrelate (ALP/ALPrd · FLAC-LPC · QOA-LMS · 16×16 Tile-Delta · State-XOR)
                ─► [K3/K4] Split / Transpose  (FastLanes-1024 · ZipNN Exp-Mantissa + [K2] vpshufb/maddubs)
                ─► [K1/K6] Entropy / BitIO    (Unified BitReader+Rice · Fixed Zstd FSE [>128B!] · ~95L 4x-rANS)
```

- **1-Source Portable Compute/Transport**: One pure-Goose kernel (`simd for` + `vsimd` + `SingleReadSpan<H>` + Axiom A3 `effects<F>()`) compiles to **Native AVX2/NEON** (`par for` + `os::VirtualRing`), **WASM32/64** (`-msimd128` bit-exact VOPR + opt-in `--cpu=relaxed-simd` 1-op `dot`/`swizzle`/`madd` + `-mtail-call` + pinned linear-memory slab ring + JSPI), and **WebGPU/Vulkan/CUDA** (`src/gpu_wgsl.c`).
- **Comptime `OpenZL`-in-Goose**: Instead of Meta OpenZL's runtime DAG interpreter + SDDL parser, Gfork uses `#insert #run` + `decl_fields()` + `DT_CLAUSE` + `gfork_opt` offline plan search to emit monomorphized, zero-dispatch column-split codecs for `struct`s, `.gfm` tensors, and `tla_sts1` state graphs (`1.24× -> 2.26×` at `1.55×` faster decode!).

---

## 4. Exact Plan Fold Blueprint (`CP-193a` in `50B`, `CP-193b` in `50C`, Opt-In Media in `CP-208`)

1. **`CP-193a` (`50B`, `~85` Gfork-only C/C++ + `~15G`, `0` hot-upstream C++ — Natural Synergy with `50B` `tla_playground.wasm`!)**:
   - Fix `C0` `src/runtime/runtime_threads.h:1409,1415` (`#if GS_NEED_THREADS && !defined(__wasi__) && !defined(__wasm__)`), `C0` `runtime_impl.h:614,906,1005` (`dlmalloc` `GS(0)` protection + 4 GiB leak/coalescing), wire `#ifdef __wasm_relaxed_simd__` (`fma`, `relaxed_dot_i8x16_i7x16_s`, `relaxed_swizzle`, `relaxed_laneselect`) in `runtime_ext.h:1744-1999` + opt-in `-mtail-call` (`build.h`), add WASM128 path to `gs_scan_{any,mask64,pair}` (`runtime_impl.h:2336-2414`), fix `GS_SPMD=0` under `--cpu=no-simd` (`runtime.h:1368`) & `!BUILD_RELEASE` WASM dispatch (`vsimd.goose:654,726`) + mutants `M-W1..M-W3`.
2. **`CP-193b` (`50C`, `~360G` net after `~105G` dedup, `0` C++, `0` new `stdlib/` — Piggybacks on `CP-189b` `fastlanes.goose` & `CP-190a` `.gfm`!)**:
   - **Live `stdlib/` fixes (`~125G` net)**: Fix `C0` `zstd.goose:1893` `last_nz > 128` (compact FSE weight-table encoder) + delete `22.5 KiB` `EMPTY_DICT` global (`:1730`) + dedup 47L `xxh64`; fix `C0` `gzip.goose:1088` multi-member `.gz`; unify `BitReader` + branchless `Rice` in `compress_core.goose` (deduping `gzip`/`zstd` readers); `lz4.goose:161` `wildcopy16`; `crc32.goose:44` `simd for` Adler-32; `bitpacked_soa.goose` `BW=16/32` SIMD.
   - **Unified `packages/gfork_pack/` entropy toolkit (`~235G`)**: `StreamVByte` (`16.15 GB/s` `vpshufb`), `ZipNN` `bf16`/`f32` exp-mantissa split (`1.52×` lossless `.gfm` weights!), `~95G` pure-Goose 4-way order-0 `rANS` (`3.14×` `ZipNN-Exp`, `2.26×` `tla_sts1` ColSplit @ `313 MB/s`!), comptime `OpenZL`-style `compile_codec<T>()` + `f32` ALP/`ALPrd`, & mutants `M-C1..M-C4`.
3. **`CP-208` Demand-Gated Extensions (Post-50, `0` Bloat Until Pulled)**:
   - Opt-in `packages/gfork_img/` & `packages/gfork_media/` (`stdlib`-only 1-cone): `QOI` (`29×` @ `2,337 MB/s`), `16×16` VOPR Tile-Delta (`52×` < `zstd` @ `6.21 GB/s`), `QOA` (`5×`, `47.1 dB`, `1,318×` RT), `FLAC`-LPC+Rice (`2,077×` RT), `checkfree` `IVF`/`MP4`/`Ogg` zero-CVE demuxers (`<4 ns/frame`), 2-px/UV `vsimd` `NV12→RGBA` + WebCodecs/WebGPU `importExternalTexture`/DXVA zero-copy bridge; plus WASM pinned linear-memory slab ring + JSPI reactor bridge (`W3`/`W4`).

---

## 5. Permanently KILLED Scope (`§5` Enforcement)

- **No** `dav1d`/AV1 (~180k LOC ASM), H.264/HEVC/VP9, `libopus`/`libpng`/`libjpeg-turbo`, or FFmpeg clones (use OS/WebCodecs ASIC decode + `checkfree` demuxers + SIMD NV12); **no** WasmGC or WebAssembly Component Model `WIT` IDL compiler (forces copies, banned in `§5`); **no** default WASM `SharedArrayBuffer`/pthreads (COOP/COEP breaks third-party embeds/OAuth); **no** neural video/image codecs on 4 GB GTX 1050 Ti (violates `0 MiB` dGPU VRAM & `<8.5 ms` 720p60 budget); **no** custom WASM binary emitter / `wasm-opt` clone in `src/`; and **no** custom 8-way AVX2 `rANS`/`tANS` in `stdlib/` (keep `stdlib` on Zstd FSE; restrict tiny `~95G` pure-Goose 4-way `rANS` strictly to opt-in `packages/gfork_pack/` for order-0 `ZipNN` & `tla_sts1` streams).
