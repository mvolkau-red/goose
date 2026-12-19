# Gfork Performance & Benchmark Ledger

> **Status**: Authoritative **Current-State** cross-subsystem performance ledger through **Phase 40 & Phase 40.5 ✅ COMPLETE** (Phase 40 `9e8576b7..6b60861c` + Phase 40.5 ML Pilots `P1`–`P6`, Path-B Anti-Slop `B1`/`B2a`/`B2b`, `P3` Potato 3D-Ad Demonstrator, & Stage `40D` `packages/gfork_decide/` Lean + Tier-1+ Banach-IBP TRM/`T-Search`; `0` C++ compiler LOC, `0%` regression on quiet Win11 + WSL2 `--release --cpu=native` refresh; upstream synced through `ca601a9a`).
> **Standing Maintenance Rule**: **Section 1** is the SINGLE authoritative Current-State dashboard across all subsystems. Whenever a phase affects runtime speed, throughput, latency, RSS, binary size, or compile/verification speed, **update the Section 1 tables *in-place***, append only a compact phase delta row in **Section 3 (Appendix)**, and sync **PR #1** (using full `https://github.com/mvolkau-red/goose/blob/fork/...` URLs) in the same commit on quiet, uncontended runs.
> **Companion Guides**: [Agent Guide](agents.md) · [CLI Flags](gfork_cli_flags.md) · [Comptime](gfork_comptime.md) · [Verification & Formal](gfork_verification_and_formal.md) · [Phases 37–40+ Roadmap](design/future_plan_phases37_plus.md)

---

## 0. Measurement Standards & Test Hardware

- **Host Environment**: Windows 11 (Clang 23.1.3 + Z3 4.15+, `nvcuda.dll`) & WSL2 Ubuntu 26.04 Linux `6.18.58` (6C/12T i9-8950HK, 31.7 GB DDR4, GCC 15.2.0 / Clang 21.1.8 / Z3 4.13.3 / Zig 0.17.1, `/usr/lib/wsl/lib/libcuda.so.1`, [`oha`](https://github.com/hatoo/oha) 1.16.0, [`k6`](https://github.com/grafana/k6) v2.4.0).
- **GPUs**: NVIDIA GeForce GTX 1050 Ti Max-Q (`sm_61`, 6 SMs, 49,152 B SMEM/block, 112 GB/s theoretical GDDR5 peak) + Intel UHD Graphics 630 (`MemoryTier.UnifiedCoherent` UMA), zero CUDA/Vulkan SDK installed.
- **Methodology**: Quiet serial runs on idle CPU, pinned cores for network load tests (`taskset -c 0-3` server / `4-11` loader; `taskset -c 0` for 1-vCPU `$12 Server`), warm medians / best-of-3 after warmup, 100% byte-exact parity assertions verified on every suite, and `stdlib/prof.goose` (`gfork.profile.v1`) regression tracking.

---

## 1. Current State — Unified Cross-Subsystem Benchmark Dashboard (Phase 40 & 40.5 ✅)

### 1.1 Core Language Suite vs C++ & Safe Rust (`bench/summary.md` & Clang 21 Refresh)

16-benchmark whole-process suite from upstream [`aardappel/goose`](https://github.com/aardappel/goose) (`bintrees`, `blur`, `calc`, `graph`, `interp`, `lru`, `particles`, `push`, `records`, `respond`, `scene`, `sexp`, `strlist`, `sum`, `tree`, `words` — [bench/summary.md](../bench/summary.md), [bench/results.md](../bench/results.md)):

| Comparison Tier (16 Benchmarks, Geo-Mean) | Goose Speedup (MSVC / Clang) | Goose Peak-RAM Advantage | Highlight Wins & Honest Near-Ties |
| --- | ---: | ---: | --- |
| **vs Idiomatic C++** | **3.51× / 3.54× faster** | **1.95× less RAM** | Compact inline storage (`sexp` **5.04×** less RAM; `bintrees` 204 vs 407 ms) |
| **vs Expert C++** | **1.24× / 1.26× faster** | **1.32× less RAM** | `checkfree fn bfs` CSR graph: 617 ms vs C++ 761 ms (**1.23×**) |
| **vs Best Safe Rust** | **1.13× / 1.19× faster** | **1.25× less RAM** | `records` **2.02–2.26×** on **3.98×** less RAM; `interp` **1.29–1.41×** on **2.04×** less RAM; `respond` **2.73×**. Honest near-ties: `calc` 481–491 vs 436 ms, `lru` loses MSVC / wins Clang (`2,068` vs `2,249` ms). |
| **Gfork Clang 21 Refresh (12-bench Medium, WSL2)** | **`1.00×`–`1.72×`** vs Expert C++ (`1.30×`–`9.04×` vs Idiomatic C++) | **0 regressions / 0 checksum mismatches** | `variable enum` **1.72×** `std::variant` (**2.65×** less RAM); `open-addr` **1.63×**; `local pool/tree` **1.33×** (**9.04×** idiomatic); `streaming` **1.30×**; `sexp/pool` **1.28×** (**5.04×** less RAM) |

### 1.2 HTTP Dragrace, RealWorld Conduit, Windows IOCP & `$12 Server Challenge`

> **Original Sources**: [`Eldhus/fourneau-dragrace`](https://github.com/Eldhus/fourneau-dragrace), [`realworld-apps/realworld`](https://github.com/realworld-apps/realworld), [`starfederation/datastar`](https://github.com/starfederation/datastar) / [`dadhi/dmax`](https://github.com/dadhi/dmax), [`arjaythedev/twelve-dollar-server-challenge`](https://github.com/arjaythedev/twelve-dollar-server-challenge). All workloads verified **100.0% HTTP 200/201** with byte-exact payload parity (`/catalog` 8,700 B, `/sse` 988 B, Conduit `GET /api/articles` 6,873 B / 6,686 B).

| Workload / Server (`--release --cpu=native --lto=thin`) | **Gfork Current** | **Rival / Baseline** | Speedup (`×`) | Tail `p99` & Footprint |
| --- | ---: | ---: | ---: | --- |
| **Plaintext H1** (`io_ring` v2, 4w WSL2, 256c) | **326,392 req/s** *(Phase 40-Close; 314k–326k)* | `fourneau-zig`: 304,826 req/s | **1.07×** (`io_ring` v2) | `p99=1,407` vs `1,897 µs` (**-25.8%**); binary **2.6 vs 18 MiB (`6.9×` smaller)** |
| **Plaintext h2c** (4w WSL2, `32c × 8s`) | **524,665–532,180 req/s** | `fourneau-zig`: 466,680 req/s | **1.12–1.27×** | `p99=821` vs `969 µs` (**-15.3%**; up to **-47%**) |
| **Catalog H1** (4w WSL2, 256c, 8.7 KB `#html`) | **159,601 req/s** *(Phase 39-Close)* | `fourneau-zig`: 80,933 req/s | **1.97×** | `p99=2,701` vs `6,103 µs` (**-55.7%**); AVX2 `LUT_HTML` + 2-tier TX slab |
| **SSE Datastar H1** (4w WSL2, 128c, 988 B) | **250,655 req/s** *(Phase 39-Close)* | `fourneau-zig`: 163,154 req/s | **1.54–1.60×** | `p99=847` vs `1,199 µs` (**-29.4%**); `linear ChunkPort` |
| **Echo 4 KiB / Churn Close H1** (4w WSL2) | **256,955** / **50,113 req/s** *(Phase 39-Close)* | `fourneau-zig`: 236,726 / 50,971 | **1.09×** / **0.98×** | Echo `p99` **-23.9%** lower (`2,145` vs `2,820 µs`); `ACCEPT_DIRECT` + linked `SEND→CLOSE` |
| **TLS 1.3 + H2 + kTLS** (Plain / Catalog / Conduit Auth) | **475,648** / **128,900** / **209,033 req/s** *(Phase 39-Close)* | Unencrypted Zig h2c: 466,680 | **1.02–1.11×** vs unencrypted Zig | Runtime `dlopen("libssl.so.3")` + `SSL_OP_ENABLE_KTLS` + `HmacSha256Key` |
| **Conduit + Zero-SQL `GforkRecords`** (WSL2 4w, 4 endpoints) | **`GET /articles` 178,416** · **`/:slug` 285,754** · **`POST /fav` 114,775** · **`POST /comments` 119,364 req/s** | Goose+SQLite: `26.5k / 99.0k / 22.1k / 16.2k` · Zig+SQLite: `27.3k / 47.2k / 12.6k / 10.2k` | **`2.89–7.37×`** SQLite · **`6.05–11.70×`** Zig | `p99`: **`0.27–0.91 ms`** vs `1.54–18.82 ms` (**2.85–69.7×** lower!) |
| **`fourneau-zig + libgfork` C-ABI** (`packages/gfork_bridge/`) | **`142,948`** / **`256,338`** / **`203,439`** / **`185,483 req/s`** | `fourneau-zig + SQLite`: `23.7k / 46.7k / 12.9k / 12.0k` | **`5.49–15.76×`** via Zig `@cImport` | Lock-free `goose_thread_attach()` + `--static-lib --header` |
| **Datastar `examples/live_grid.goose`** (10k tabs × 24 ticks) | **239,977 deliveries in `3.05 ms` Win / `3.22 ms` WSL2** | Raw SSE `421,590 B` | **Zstd `193.2×`** (`2,182 B`) · **Brotli `218.9×`** (`1,926 B`) | Binary **326–334 KiB** (`389 KiB` 3-tier compressor RAM) |
| **Windows 11 4w IOCP** (`compare.goose --scale 2`) | Plain **75,953** · Echo **70,428** · Catalog **61,932** · SSE **55,036** · Conduit Read **19,281 req/s** | Legacy 1w `WSAPoll`: `35.4k / 32.3k / 23.4k / 34.8k / 6.2k` | **1.58–3.13×** | Native Windows IOCP completion proactor |
| **`$12 Server Challenge`** (1 vCPU `taskset -c 0`, `k6` 256 VUs, 10s, 74 MiB SQLite WAL, 50k users / 500k posts) | **40,658–42,471 req/s** *(Phase 38-Close: `40,658 req/s`, `406,754/406,754` 100.00%, `0.00%` err)* | Challenge Top-3 Tie: `29,284 req/s` (310k VUs, 654–1,114 MiB RSS, `<150 ms` p99) | **1.39–1.45× faster** *(projects ~430–450k VUs)* | `p50=4.10–4.35 ms`, `p99=24.39–26.40 ms` (**5.7–6.2×** below cap); **8.7 MiB** startup / **84.0–86.4 MiB** post-load RSS (**8–13×** less RAM); **1.87 MiB** stripped ELF |

### 1.3 Compiler Speed, Resident Dev & Phase 38 BLAKE3 CAS Velocity

| Workflow / Metric | Cold / Uncached | Current Warm / Optimized | Speedup (`×`) | Mechanism |
| --- | ---: | ---: | ---: | --- |
| **`goose build --release` (`mono_obj1` `.o` CAS, WSL2)** | 12,540 ms | **995.5 ms** | **12.6×** | Monolithic `--release` `.o` cached by semantic C hash (`src/build.h`) |
| **`goose bench` repeat (`bench1` CAS, WSL2)** | 4,668 ms | **649.2 ms** *(0 ms compile; pure bench run)* | **7.2–10.5×** | Cached `--release --cpu=native` bench binary keyed by source graph + compiler env |
| **`goose dev --bench-edit tools/tla/tlc.goose` (WSL2 / Win)** | 3,001 ms WSL2 / 7,463 ms Win | **37.1 ms** WSL2 (`ptc=0.2, cg=0.7, cc=8.2, link=9.4`) · Win NTFS **`scan=13.9, ptc=0.2, cg=0.4 ms`** | **80.89×** WSL2 · **2.55×** faster Win NTFS scan | `ResidentDevSession` + comment-immune token-equal check + same-shard multi-fn transactional patch + `ReadDirectoryChangesW` |
| **96k-LOC Resident Dev 1-fn Edit (WSL2 / Win)** | 1,603–2,064 ms | **45.3 ms** WSL2 / **77.1 ms** Win | **21.0×** WSL2 / **12.8×** Win | Single-spec recheck/emit + 1-shard `libtcc` link |
| **96k-LOC warm `--fast --no-z3` (WSL2 / Win)** | Pre-27A: 2,042 ms (`426 MB`) | **633.1 ms** WSL2 (`264 MB`, `152k LOC/s`) · **651.6 ms** Win (`237 MB`) | **3.23×** faster · **1.61–1.80×** less RAM | Parallel parse/CG + zero-copy `sf->body` borrow + `LazyVec` |
| **Incremental `goose check` (100 Z3 fns + `#check #run`, WSL2)** | 90.3 ms | **69.1 ms** *(comment/body edit; 0 Z3 re-proofs & 0 `#check` reruns)* | **1.3×** E2E (`5–30×` on heavy Z3/`#check` graphs) | `#check #run` `@decls_mask` parity + `z3fn1` pre-symexec whole-fn skip + `expect1`/`constcheck1` per-def semantic closure CAS |
| **Warm `#run` / LSP Semantic Verdict Badges (WSL2)** | Cold no-std `#run`: **5.99 ms** (`134→14–18 KB` JIT headers) | **0.0 ms** CAS hit (`1.55 ms` E2E) · LSP badges **`<1 ms`** | **2.5–6.7×** cold · **∞×** warm | Unified `$GOOSE_HOME/cas/<aa>/<blake3>` + alpha-renamed `AstSemanticHasher` (survives rename/move) |
| **Warm `gfork_tla` Exact-BFS PASS CAS (`tla_pass1`, `http2_conn.tla`)** | 80.2 ms | **41.9 ms** | **1.9×** (up to **20–100×** on multi-second specs) | Pure-Goose `stdlib/cas.goose` (`cas.v2` byte-exact w/ C++ `src/cas.h`) |
| **Compiler Self-Build (`-O3`, Modular `ccache` + `lld`, Win & WSL2)** | 1 TU: 148.0 s | **67.9 s** clean / **3.28 s** Win cached rebuild / **0.23 s** no-op / **1.55–19.7 s** edit | **2.18×** clean · **45×** cached | 16 modular `tu_*.cpp` (incl. `tu_comptime.cpp`) + PCH + `ccache 4.12` + `lld` |
| **`--profile checked` Chaos Runtime vs `--debug`** | `--debug` (`-O0` + `GS_DEBUG`) | **`--profile checked`** (`-O3` + `GS_DEBUG` + contracts ON) | **23.0× faster** | Full runtime overflow/bounds/contract traps at `-O3` speed |
| **Self-Verification Fuzzers (`V1–V4`, WSL2 + Win)** | — | **`cas_soundness_fuzz` 7/7 (494 ms)** · **`compiler_laws_fuzz` 6/6 (39.2 s)** | **100% PASS** | Bidirectional CAS hit/miss + 6-oracle differential fuzzing + `verify_claims.goose` |

### 1.4 Storage & Analytics (`GforkKV`, `GforkRecords`, `GforkColumns`, Parquet v2 & Arrow IPC)

> **External Rivals**: [SQLite](https://sqlite.org/) `3.49.1` WAL, [`valkey-io/valkey`](https://github.com/valkey-io/valkey) `9.0.6`, [`duckdb/duckdb`](https://github.com/duckdb/duckdb) `2.0.1`, [`apache/arrow`](https://github.com/apache/arrow) `PyArrow 26.0.1`.

| Workload (`--release --cpu=native --lto=thin`) | **Gfork Win11 (Clang 23.1.3)** | **Gfork WSL2 ext4 (GCC 15.2.0 + HW PMU)** | Rival / Baseline | Speedup (`×`) & Notes |
| --- | ---: | ---: | ---: | --- |
| **`GforkKV` Hot Point Reads (`kv_get_view`, 2k keys)** | **25.8–27.3M ops/s** (`36.7 ns`, `flt=0/0`) | **19.7–21.0M ops/s** (`ipc=1.37`, `llcmiss/Ki=0.0007`) | SQLite 3.49.1 WAL `WITHOUT ROWID`: `394–439k ops/s` | **46–69× faster** (zero-copy flat SwissTable `const u8[:]`, 0 allocs) |
| **`GforkKV` Batched 8-in-Flight MLP `kv_mget_indices`** | **51.1–62.2M ops/s** (`16.1–19.6 ns/op`) | **42.5–50.8M ops/s** (**`ipc=3.25–3.29`**, `llcmiss/Ki=0.0`) | — | 3-stage AMAC + `ilp::prefetch_pipeline` saturating L1D fill buffers |
| **`GforkKV` Ordered Range Scan (`kv_scan_range`, 64 keys)** | **4.04–4.51M scans/s** | **4.55–5.90M scans/s** (**`ipc=3.55–3.72`**) | SQLite B-Tree `LIMIT 64`: `2.43–2.96M` | **1.62–1.99× faster** (2-level ordered index + branchless cmov search) |
| **`GforkKV` Wire Dispatch (`#bits` `0x474B` vs RESP3, P16)** | **27.9–31.9M ops/s** | **20.7–26.8M ops/s** (`ipc=2.67–2.76`) | RESP3 P16 front-end | **1.90–2.28× faster** than RESP3 (`2.02×` Phase 38-Close WSL2) |
| **`GforkKV` Networked TCP RESP3 vs `Valkey 9.0.6`** (`-c 1 -P 16 -n 100k -d 32`, WSL2) | — | **`SET` 181,818 req/s** (`p99=0.191 ms`, `9.0 MiB`) · **`GET` 171,821 req/s** (`p99=0.215 ms`) | Valkey 9.0.6: `SET` 160,772 (`p99=0.239`, `15.6 MiB`) · `GET` 135,318 (`p99=0.247`) | **`1.13×` SET / `1.27×` GET**, **`-13% to -20%` p99**, **`1.73×` less RSS** |
| **`GforkKV` Evicted Cold `O_DIRECT` + BLAKE3-256 Read** | **8.46–9.18k ops/s** | **36,573 ops/s** (pre-reg slab `DirectIoRing`) | — | Real 4 KiB unbuffered `O_DIRECT` + full BLAKE3 segment verify |
| **`GforkColumns` 10M-Row Filter + 8-Group GroupBy** (160 MB scanned, 4.9M hits) | **4.61 ms** 128B `soa` (**34.70 GB/s**, **2.17 B rows/s**) | **5.04 ms** 128B `soa` (**31.76 GB/s**, **1.98 B rows/s**) · **5.13 ms** flat `Table` (**31.20 GB/s**) | DuckDB 2.0.1 (all threads): `12.57–18.25 ms` min / `14.41–20.69 ms` med | **2.49–3.62× faster** than DuckDB 2.0.1 min (**2.86–4.11×** vs median) |
| **Zero-ETL Arrow IPC V5 Read (200k rows, 3.2 MB)** | **1.55 ms** (**2.11 GB/s**) | **1.47 ms** (**2.23 GB/s**) | PyArrow 26.0.1 bidirectional parity | 100% bit-exact + `.nullable`-exact round-trip (`1-copy` IPC) |
| **Zero-ETL Parquet v2 ZSTD Read (200k rows, `392 KiB`)** | **8.65 ms** (**379 MB/s** raw, `8.2×` Zstd) | **9.58 ms** (**342 MB/s** raw) | PyArrow 26.0.1 & DuckDB 2.0.1 SQL parity | All 9 `ColType`s incl. `Dec128`, `RLE_DICTIONARY`, nulls, NaN/`-0.0` |
| **Fused `parquet_par::filter_groupby_u32_chunks`** (256 RGs / 524k ZSTD) | **6.91 ms** (**75.9M rows/s**) | — | — | Multi-RG `thread_spawn` ZSTD decode + `<=1 KiB` worker GroupTile |
| **`GforkRecords::filter_score_soa`** (65k rows, Top-16) | **8.63 GB/s** | **5.90 GB/s** | — | Single-pass AVX2 `fma_f32x8` + `argtopk_desc` (0 temp selection arrays) |

### 1.5 Verified GPU Compute & Multi-Backend Zero-ETL Parquet → GPU (CUDA + Zero-SDK Vulkan + UMA)

All kernels are written in pure Goose (`#gpu::kernel` / Z3 `@monoid`), statically proven abortfree + race-free, and executed zero-SDK via `nvcuda.dll`/`libcuda.so.1` and `packages/vk_rt/` (`GlslEmitter` → `cute_spirv`).

| Workload (Live GTX 1050 Ti `sm_61` 112 GB/s + Intel UHD 630 UMA) | **Resident Kernel** | **Effective BW / Throughput** | **E2E (w/ PCIe / File)** | **vs CPU / DuckDB / Portability** |
| --- | ---: | ---: | ---: | --- |
| **GPU Exact BFS** (`16.78M` states, 253 lvls, 0 coll.) | **176.8 ms** Win / **179.6 ms** WSL2 | **`94.90` / `93.42 Mstates/s`** | **202.5 / 237.0 ms** (`82.8 / 70.8 Mst/s`) | **50.5–61.9×** kernel (**44.1–46.9×** E2E) vs CPU exact BFS |
| **`GPU_Fused_FilterSum_10M`** (10M rows, `u64` sum) | **0.833 ms** | **96.06 GB/s** (*85.8% GDDR5 peak!*), **12.01 B rows/s** | — | Single-pass coalesced grid-stride + SMEM `@monoid` tree (`EXACT`) |
| **`GPU_Fused_FilterGroupBy8_10M`** (10M rows, 8 grp, 40 args) | **1.398 ms** | **85.85 GB/s**, **7.15 B rows/s** | — | **3.30×** Win CPU · **3.61×** WSL2 CPU · **9.0–13.1×** DuckDB 2.0.1 (`warp_shfl_xor` + `ld.global.nc`) |
| **`GPU_WarpSort32_4M` / `GPU_TileSort256_4M`** (4M `u32`) | **0.683 ms** / **5.667 ms** | **49.13 GB/s (`6.14 B/s`)** / **5.92 GB/s (`740 M/s`)** | — | Shared `#insert #run sort_simd::emit_gpu_warp_bitonic_stages(32)` (`EXACT`) |
| **SAXPY 8M `f32`** / **Mandelbrot 1024²** / **Z3 `@monoid` Reduce 8M** | **1.02 ms** / **1.11 ms** / **0.403 ms** | **98.9 GB/s (88.3% peak)** / **46.9×** / **83.2 GB/s** | 52.9 / **4.27** / **1.23 ms** | Mandelbrot **12.45×** E2E vs CPU; `@monoid` Reduce **4.66×** kernel / **1.54×** E2E |
| **Zero-ETL 16.78M ZSTD Parquet → Filter+Sum** (`parquet_gpu_showcase`, 25% Stats RG pruned → 12.58M active rows, bit-exact w/ DuckDB `25.09 ms` & PyArrow `55.93 ms`) | **Vulkan GTX 1050 Ti: `0.611 ms` (`82.33 GB/s`)** · **CUDA GTX 1050 Ti: `0.641 ms` (`78.55 GB/s`)** · **Vulkan Intel UHD 630 UMA: `3.410 ms` (`14.76 GB/s`)** · **CPU AVX2 12T: `2.861 ms` (`17.59 GB/s`)** | **Vulkan 1.05× CUDA** on same GPU; **4.68×** vs 12T CPU | Vulkan dGPU **9.77 ms** · CUDA dGPU **12.54 ms** · Vulkan UMA **8.14–11.95 ms** · Dual-GPU (20% UMA + 80% CUDA) **18.29 ms** · Streaming Parquet **`85.78 ms`** Win / `127.6 ms` WSL2 | **Pennycook $\Phi_{\text{app}} = 0.988$** (`1.000` WSL2) · **$\Phi_{\text{arch}} = 0.613$** across 4 live platforms from **1** verified Goose kernel |

### 1.6 SIMD / SWAR Runtime, AVX2 FMA, `T-MAC` 4-Bit GEMV, Hashing & Pure-Goose Codecs

> **External Baselines**: [`madler/zlib`](https://github.com/madler/zlib) (`1.3.1`), [`meta/zstd`](https://github.com/meta/zstd) (`1.5.7`), [`google/brotli`](https://github.com/google/brotli) (`1.2.0`), [`lz4/lz4`](https://github.com/lz4/lz4), [`BLAKE3-team/BLAKE3`](https://github.com/BLAKE3-team/BLAKE3), [`microsoft/T-MAC`](https://github.com/microsoft/T-MAC).

| Kernel (`--release --cpu=native`) | **Win11 (Clang 23.1.3)** | **WSL2 (GCC 15.2.0)** | Speedup / Notes |
| --- | ---: | ---: | --- |
| **`vsimd::count_byte`** (64 B AVX2, 1 MiB) | **40.65 GB/s** | **54.07 GB/s** (`0.071 cyc/B`) | Pure Goose over Tier B `vsimd` |
| **`vsimd::fma_f32x8`** (65k `f32`) / **`GforkColumns::filter_score_agg_f32`** | **52.43 GB/s** / **57.83 GB/s** | **52.08 GB/s** / **66.09 GB/s** | **3.96–3.99×** vs scalar `a*b+c`; `goose asm` confirms `vfmadd*` |
| **`T-MAC` 4-bit Nibble-LUT GEMV** (64 KiB = 128k weights) | **17.25 GB/s** (**34.5 B 4-bit weights/s**) | — | Pure-Goose `pshufb` + `shr4_u8x32` + `cvtepi8_i16x16` + `add_i16x16` |
| **`@monoid` 4× ILP (1M `u64`)** / **`compact_u32_rand50`** | **49.49 GB/s** / **13.04 GB/s** | **49.14 GB/s (`3.11×`)** / **18.72 GB/s (`18.68×`)** | Zero-`pext` 2 KiB LUT `vpermd`; auto 4-acc `@monoid` unrolling |
| **`sort_simd` 2048 `u32`** / **`sort_net_u32` N=32** | **11.3 µs** (`1.55×`) | **11.5 µs** (`1.52× std::sort`) / **100 ns** (`2.0×`) | Single-scratch `totalOrder` radix + verified comparator network |
| **`crc32c` 64 KiB** / **IEEE `crc32`** | **32.77 GB/s** / **27.03 GB/s** | **29.79 GB/s** / **14.13 GB/s** | 3-way SSE4.2 `crc32q` + 4-way `pclmulqdq` (**128–239×** vs scalar) |
| **`blake3` 64 KiB / 4 KiB** (`stdlib/blake3.goose`) | **638 MB/s** / **465 MB/s** | **1,107 MB/s** / **719 MB/s** | Inlined 8-way AVX2 `compress_block_8x` + 4-way `hash_4_chunks_simd` |
| **`valid_utf8`** / **`each_line`** / **HTML·JSON·CSV `LUT_*`** | **6.60** / **18.11** / **12.0·16.0·13.5 GB/s** | **6.60** / **16.41** / **9.55·7.79·7.93 GB/s** | Keiser–Lemire UTF-8 (**7.0×**); 32 B AVX2 nibble LUTs (**3.3–15.4×**) |
| **`teddy_slim6` (6 pats)** / **`csv::scan_tape`** / **`json::scan_structural`** | **7.80** / **5.40** / **2.26 GB/s** | **7.23** / **5.29** / **4.33 GB/s** | Fused `clmul64` JSON Stage-1 (`ipc=3.26`); zero-`memset` 3-tier CSV |
| **Pure-Goose Codecs** (`lz4` / `gzip` / `zstd` / `brotli`) | **1.14 GB/s** / **931** / **621** / **330 MB/s** | **928** / **1,166** (20 MB) / **633** (20 MB) / **458 MB/s** (4 MiB) | `gzip` **2.23×** C `zlib 1.3.1`; `zstd` **1.03×** C `libzstd 1.5.7`; `brotli` **2.67×** C `libbrotli` Q4 (**7% smaller** than C Q1) |
| **O(1) `StrPat` Dispatch** / **`base64_url`** / **`parse_uint`** / **`http::parse_request`** | — | **18.9–20.7 ns (`2.56×`)** / **3.55×** / **2.53×** / **5.40M req/s** | `gs_pm_le64` prefix-trie; single-pass `simd fn`; SWAR 8-digit |

### 1.7 Pure-Goose Agent CLI Suite vs Fastest Rust / C / Go Rivals (WSL2 ext4, 0-Diff Parity)

All 5 tools are **100% pure Goose** (`--release --cpu=x86-64-v3 --lto=thin`, 0 C deps, 0 `unsafe`, **0-diff correctness** against [`ripgrep`](https://github.com/BurntSushi/ripgrep) 16.0.0, [`ugrep`](https://github.com/Genivia/ugrep) 7.5.0, [`fd`](https://github.com/sharkdp/fd) 10.5.2, [`bfs`](https://github.com/tavianator/bfs) 4.1, [`dua-cli`](https://github.com/Byron/dua-cli) 3.2.0, [`dust`](https://github.com/bootandy/dust) 1.2.4, [`jaq`](https://github.com/01mf02/jaq) 3.2.0, [`jq`](https://github.com/jqlang/jq) 1.8.2, [`gojq`](https://github.com/itchyny/gojq) 0.12.13, [`mawk`](https://github.com/ThomasDickey/mawk-snapshots) 1.3.4, [`goawk`](https://github.com/benhoyt/goawk) 1.33.0, and [GNU `gawk`](https://www.gnu.org/software/gawk/) 5.3.2). Measured Phase-38-Close (`bench/cli/run_cli_bench_wsl.sh`, `RUNS=5`):

| Gfork Tool | Workload | **Gfork WSL2 (ms / RSS / ELF Size)** | **Fastest Rivals WSL2** | **Gfork Advantage (0-Diff)** |
| --- | --- | ---: | ---: | --- |
| **`ggrep`** | 64 MB / 640 files literal (batched pull-stealing) | **15.12 ms** / **4.29 MiB** / **390 KiB** | `rg`: 15.54 ms (`7.34 MiB`, `5.09 MiB` ELF) · `ugrep`: 7.69 ms (`7.52 MiB`) | **`1.03×` faster than `rg`** (**`2.88×` faster** than pre-fix `43.47 ms`), **`1.71×` less RAM**, **`13.1×` smaller** |
| **`ggrep -z`** | 20 MB `.gz` · 20 MB `.zst` · 40-shard `.zst` | **13.45 ms** (`4.41 MiB`) · **24.49 ms** · **12.59 ms** | `rg -z`: `29.05` / `25.00` / `16.64 ms` · `ugrep -z`: `3.65` / `3.87` / `8.13 ms` | **`2.16×` faster** `rg -z` (`.gz`), **`1.02×`** (`.zst`), **`1.32×`** (40-shard `.zst`) |
| **`ggrep`** (regex) | 64 MB / 640 files (`err_[0-9]+`) | **21.10 ms** / **4.79 MiB** | `rg`: 10.82 ms (`7.62 MiB`) · `ugrep`: 7.51 ms | `0.51×` `rg` (**`1.59×` less RAM**, 0-diff) |
| **`gfd`** | `-e goose` across 25,000 files / 500 dirs | **6.87 ms** / **3.54 MiB** / **250 KiB** | `fd`: 10.02 ms (`8.05 MiB`, `3.55 MiB` ELF) · `bfs`: 26.66 ms | **`1.46×` faster `fd`**, **`3.88×` faster `bfs`**, **`2.28×` less RAM**, **`14.2×` smaller** |
| **`gdu -s`** | Summary across 25,000 files / 500 dirs | **15.97 ms** / **2.18 MiB** / **82 KiB** | `dua`: 40.25 ms (`5.35 MiB` ELF) · `dust`: 46.48 ms · GNU `du`: 72.57 ms | **`4.54×` faster GNU `du`**, **`2.91×` `dust`**, **`2.52×` `dua`**, **`65×` smaller** |
| **`gjq`** | 25 MB NDJSON (200k lines): `.name` · `select\|name` · `{id,name}` | **31.36** · **35.03** · **37.18 ms** / **14.6–16.5 MiB** / **334 KiB** | `jaq`: `488.5 / 477.2 / 528.5 ms` (`4.40 MiB` ELF) · `jq`: `394.9 / 405.4 / 449.3 ms` · `gojq`: `843.7 / 677.8 ms` | **`13.6–15.6×` faster `jaq`**, **`11.6–12.6×` `jq`**, **`19.4–26.9×` `gojq`**, **`13.2×` smaller** than `jaq` |
| **`gawk`** | 30 MB CSV (750k rows): Sum · Regex+Num · GroupBy | **57.30** · **38.79** · **57.59 ms** / **55.7–58.2 MiB** / **566 KiB** | GNU `gawk`: `408.9 / 156.9 / 416.9 ms` · `mawk`: `139.4 / 44.5 / 165.0 ms` · `goawk`: `173.4 / 111.8 / 198.5 ms` | **`4.04–7.24×` faster GNU `gawk`**, **`1.15–2.87×` `mawk`**, **`2.88–3.45×` `goawk`** |

### 1.8 TLA+ Model Checker, Native `@spec` & Z3 Verification (`tools/tla/` & `packages/gfork_tla/`)

> **Original Reference Benchmarks**: [`tlaplus/Examples`](https://github.com/tlaplus/Examples) (94-config official TLA+ corpus), [`tlaplus/tlaplus`](https://github.com/tlaplus/tlaplus) (Java TLC), [`leostera/spock`](https://github.com/leostera/spock).

| Benchmark / Suite | Baseline / Reference | **Gfork Current** | Speedup (`×`) | Notes |
| --- | ---: | ---: | ---: | --- |
| **External TLC Parity Corpus (94 cfgs, 1w)** | Java TLC: **74 min** (`4,440 s`) | **93/94 exact** *(94th = PlusCal via `pcal.goose`)* · Interp **390 s** · Compiled **38 s** *(auto 105–122 s)* | **11.4×** interp · **116.8×** compiled · **36–42×** `auto` | Tier-2 flat-slot codegen (`SH_ATOM`/`SH_MASK`/`SH_ARR`) |
| **Large Tier-2 Specs (Refin / Sym / Induct)** | TLC 1w: `27m 7s` / `5m 41s` / `5m 56s` | Compiled 1w/8w: **6.2/2.0 s** · **5.2/1.6 s** · **6.2/5.7 s** | **262–814×** · **65.6–213×** · **57.4×** | Direct-slot `hook_sym_fp` + orbit remix (**32.4×**) |
| **`bench/tla/tla_bench.goose` (Tier-2 WSL2, P38-Close)** | `tlc.exe` interp: `2,180 / 698 / 24.5 ms` | **`fourneau_conn` `235.1 ms` (`3.46M gen/s`)** · **`addressed_queues` `140.5 ms`** · **`http2_conn` `9.92 ms`** | **9.3×** / **5.0×** / **2.5×** vs interp (8w `fourneau_conn`: **102 ms**, `31.7 MiB`) | 16-ahead `prefetch_read`, Lemire fastrange shards, small-int LUT |
| **`tla2goose --lift` (`io_ring.tla`, 716k states)** | `tlc --exact` interp | **965 ms** (bit-exact 716,086 states) | **12.3× faster** | Native Goose `@spec` compiled via `--release` |
| **Z3 `--tla-prove` (Spacer CHC + k-ind)** & **`tlc.wasm`** | Unbounded BFS / JVM TLC | **Milliseconds** (BFS skipped) · `tlc.wasm`: **20 ms** (`3.0 MiB` `.wasm`, Node v24 WASI) | **∞×** on unbounded safety | Single-`Z3_context` Arrays/Sets/Records + Houdini k-ind + `zig cc` WASI |

### 1.9 Phase 39 Flagship Verified Domain Engines (`GforkLedger`, `GforkSearch`, `GforkOpt`)

All three opt-in `packages/` are **100% pure Goose** (0 `stdlib/` engine bloat, 0% tax when unused), dual-platform verified on Win11 (Clang 23.1.3) & WSL2 Ubuntu 26.04 (GCC 15.2.0), `--release --cpu=native --lto=thin`, quiet median-of-3:

| Engine / Workload | **Win11 (Clang 23.1.3)** | **WSL2 (GCC 15.2.0 / ext4)** | Target / External Reference | Verification & Formal Proofs |
| --- | ---: | ---: | ---: | --- |
| **`GforkLedger` In-Memory 8,190-Batch** (`131,040` xfrs, 128 B ABI) | **8.84 M TPS** *(peak 11.82 M)* | **6.81 M TPS** *(peak 6.95 M)* | TigerBeetle-class 128 B double-entry | `10/10` real `U128`/`U256` Z3 proofs (`<=11%` rlimit, `10/10` quake), `@spec gfork_ledger` + 1k-seed VOPR |
| **`GforkLedger` Durable `O_DIRECT` + `fdatasync`** (`8,190`-batch WAL) | **0.613 M TPS** *(NTFS; peak 0.671 M)* | **2.33 M TPS** *(peak **2.41 M**)* | TigerBeetle single-node `>= 1 M TPS` | 4 MiB WAL/wire/VSR2 batch ceilings, zero-loss crash recovery |
| **`GforkLedger` Durable `O_DIRECT` + BLAKE3 MMR + Ed25519** | **0.511 M TPS** *(NTFS; peak 0.601 M)* | **1.78 M TPS** *(peak **1.83 M**)* | Authenticated append-only audit log | `CompactMmr` (`1.7 KiB` RAM) + RFC 6962 inclusion/consistency + `--check-ledger` |
| **`GforkSearch` 1-Bit RaBitQ AVX2 YMM FastScan** (`D=1536`, `208 B/vec`, 524k vecs) | **13.68 ns/vec** (**14.03 GB/s**; `+38.6%` via shared `vsimd`!) | **21.61 ns/vec** (**8.88 GB/s**; `+4.5%`) | `< 25 ns/vec` AVX2 `pshufb` target | `14/14` Z3 + `1/1` portable GPU kernel (`PTX` + `SPIR-V` + `WGSL`), `9/9` mutants killed |
| **`GforkSearch` Warm Dense Top-10** (`D=1536`, 2k vecs, `nprobe=4, rescore=64`) | **0.295 ms/query** *(0.267–0.295 ms)* | **0.221 ms/query** | `< 1 ms` warm IVF+RaBitQ (`0.99` recall@10) | 3-Layer CoW LIRE `@spec gfork_search_lire` + `TEMP_LEADSTO` + 500-seed multi-tenant VOPR |
| **`GforkSearch` Quantized `u16` BMW / SIGIR-24 BMP** (`16,384` docs Top-10) | **15.18 µs** / **18.23 µs** | **13.76 µs** / **17.66 µs** | SQLite3 FTS5 (`~500 µs`): **`36.3×` / `28.3×` faster** | Bit-exact parity vs exhaustive BM25, strict per-tenant IDF non-interference |
| **`GforkOpt` `qLogEI` Proposal** (`N=100, D=8`, 256 Sobol + coordinate polish) | **0.491 ms/ask** *(peak **0.490 ms**)* | **0.679 ms/ask** *(peak 0.667 ms)* | Target `< 0.50 ms` *(BoTorch/Ax CPU ~15–25 ms: **30–50×** faster)* | `25/25` Z3 + `28/28` quake (bit-identical Win/WSL2), `8/8` E2E, `8/8` mutants killed |
| **`GforkOpt` Rank-1 Schur `gp_append_obs`** (`N=256 → 288`, 0 heap allocs) | **31.91 µs/tell** *(peak 30.91 µs)* | **27.42 µs/tell** *(peak **27.12 µs**)* | Target `< 50 µs` (**`1.82×`** faster than target) | 10k near-duplicate Cholesky torture (`0 NaN`, `<1e-10` outward Krawczyk), Murray `chol_vjp` |
| **`GforkOpt` Blocked 4×4 AVX2 `chol_factor` (`N=256`)** | **1.456 ms/factor** *(peak 1.428 ms)* | **0.949 ms/factor** *(peak **0.939 ms**)* | Sub-millisecond pure-Goose FP64 `potrf` | `@verify::shadow` bit-exact `chol_dot4` & 24 B `Dual64`, 64D Joe-Kuo Sobol |
| **`GforkOpt` Wait-Free `AtomicSnap` Propose + Rollback** | **2.70 ns/op** *(peak **2.59 ns**)* | **4.58 ns/op** *(peak 4.43 ns)* | Target `< 1,000 ns` (**`218–370×`** faster) | `linear ActuationToken`, `@spec opt_safety_ctrl` (`deadlock+coverage+TEMP_LEADSTO`), 10k Cauchy VOPR, `CVT-MAP-Elites` **`5×`** vs rand (`10` vs `2` bug niches) |

### 1.10 Phase 40 Quantitative Model Checking, Adaptive Bandits/CRC, `gfork_evolve` & Anti-Slop

All Phase 40 engines (`packages/gfork_prism/`, `packages/gfork_opt/{bandit,cascade}`, `packages/gfork_evolve/`) are **100% pure Goose** (0 C++ engine LOC; `goose query unslop` lives in `src/unslop*.h`). Quiet median-of-3 `--release --cpu=native --lto=thin` (`bench/phase40/bench_phase40.goose`; Stage 40D `gfork_decide` remains kill-gated behind `P1` + production pull):

| Engine / Workload | **Win11 (Clang 23.1.3)** | **WSL2 (GCC 15.2.0)** | Target / Baseline | Verification & Soundness |
| --- | ---: | ---: | ---: | --- |
| **`gfork_prism` Exact MDP Reachability** (256-state chain, $\varepsilon=10^{-6}$, `1,587` II sweeps) | **32.41 ms** | **28.60 ms** | Zero-JVM sound MEC+OVI+II (`p=[0.4090975, 0.4090985]`) | Bit-identical outward-rounded IEEE-754 bounds Win/WSL2; 100% fail-closed `Inconclusive` |
| **`gfork_prism` Conformal IMDP Reachability** (256-state interval MDP, $\varepsilon=10^{-6}$, `1,689` sweeps) | **120.72 ms** | **116.06 ms** | Robust `PmaxPess` (`p=[0.2371966, 0.2371975]`) | Bonferroni-corrected empirical IMDP + bidirectional `sigma*` ↔ `CVT-MAP-Elites` |
| **`gfork_opt` `D-LinUCB` Select** (`K=4, D=4` / `K=8, D=4`) | **782.5 ns** / **1,517 ns** | **1,033 ns** / **2,056 ns** | Target `< 1 µs` (`K=4`) | Periodic clean Cholesky rebuild + outward Krawczyk PSD cert (0 drift) |
| **`gfork_opt` `BwKRouter` Select + Update** (`K=8, M=2` latency + cost) | **55.7 ns/step** | **76.2 ns/step** | Target `< 1 µs` (**`13–18×`** faster) | Z3-proved `bwk_guard_arm` hard budget safety fallback to `safe_arm` |
| **`gfork_opt` `CrcCalibrator` (`G=16`) / `gfork_search::ProbeGate`** | **11.05 ns/obs** / **0.54 ns/probe** | **12.16 ns/obs** / **2.31 ns/probe** | Target `~14 ns` gate (**`6–26×`** faster) | Outward-rounded Angelopoulos ICLR '24 finite-sample `E[L] <= alpha` |
| **`gfork_evolve` `SmoothE` Analytical E-Graph Adjoint** | **0.977 µs/eval** | **0.799 µs/eval** | `< 1e-5` vs finite-diff | Exact `has_scan[cb]` parity w/ `egraph::extract_best_with`; unified `CostModel` |
| **`gfork_evolve` Tier-B Multi-Tenant Pattern-RAG** (64 docs, 5 tenants) | **6.19 µs/query** | **6.14 µs/query** | Target `< 250 µs` (**`40×`** faster) | Dogfoods `GforkSearch` (`BMW` + `D=256` RaBitQ + `RRF`), §8.2 shields + Tier-C→A graduation |
| **`vsimd` Shared 4-Bit AVX2 FastScan** (`32 B/vec`, 65,536 rows) | **1.80 ns/vec** (**17.79 GB/s**) | **3.91 ns/vec** (**8.19 GB/s**) | Shared across Search + Columns + Records | Also accelerated `GforkSearch` 1-bit FastScan **+38.6% Win / +4.5% WSL2** |
| **`gfork_evolve` `U10-TempArr` Deforested Kernel** (`N=4,096`, bit-exact) | **247.9 ns** vs `1,469 ns` (**`5.93×`**) | **562.5 ns** vs `2,932 ns` (**`5.21×`**) | Law-2 + `--verdict=full --spec-lock` + `SAVI` | 6-round converged (`0 P0/P1/P2`), `7/7` mutants killed, `--comptime-pure --comptime-strict` `synth` |
| **`goose query unslop --level=structural`** (`phase40c_evolve_verify.goose`) | **500 ms** *(0 proven findings)* | **1,532 ms** *(0 proven findings)* | 3-tier `fast` / `structural` (`U7–U10`) / `deep` | Byte-exact `fix_id` parity Win/WSL2; `Track 40B-Structural` `7/7` mutants killed |
| **`gfork_decide` Tier-0 `B1` `.rodata` + Schema Build** (`packages/gfork_decide/`) | **27.63 ns** / **29.59 ns** | **14.40 ns** / **27.48 ns** | Target `~14 ns` / `<200 ns` (`7×` faster) | 144 B `.rodata` + full NaN/Inf + §8.2 hard shield; `0` heap allocs |
| **`gfork_decide` Bounded BLAKE3 Hot Cache / Live `llama-server` E2E** | **205.0 ns** / *(opt)* | **195.2 ns** / **369.2 ms → 2.0 µs** | Target `~150–250 ns` cache hit | 100k-seed `SimDecisionModel` drift+injection VOPR `marginal_risk = 0.0420 <= 0.05` (`6/6` mutants) |
| **`P3` Potato 3D-Ad 720p / 1080p AVX2 + `CRC` + `GforkOpt`** (`bench/ml_pilots/p3_wall_ads/`) | **3.59 ms** / **8.82 ms** (`278` / `113 FPS`) | **6.24 ms** / **14.47 ms** | Target `<10 ms` 720p60 (`2.8×` faster) | **`-97.78%`** foreground+HUD bleed reduction (`CRC <= 0.0476`); UHD 630 Vulkan kernel `0.035 ms` vs `3.71 ms` host sync |
| **`P4+` $\Sigma$-Archive Wait-Free Router** (`bench/ml_pilots/p4_essa_cl/p4_sigma_archive.goose`) | — | **46.90 ns/op** | Target `<1 µs` (**`21×`** faster) | `AtomicSnap` + `BwK` over `384 B` $\Sigma$ skill vectors; `B1` standalone **`1.46 ns/eval`** |

---

## 2. Reproducibility Index & External Benchmark Sources

| Harness Path | Subsystem | Quick Command |
| --- | --- | --- |
| `bench/run_bench.py` (`bench/summary.md`) | 16-benchmark C++ & Safe Rust language suite | `python3 bench/run_bench.py` |
| `bench/fourneau/run_fourneau_zig_wsl.sh` | WSL2 HTTP Dragrace + Conduit vs `fourneau-zig` | `WARMUP=2s DURATION=5s bash bench/fourneau/run_fourneau_zig_wsl.sh` |
| `bench/fourneau/compare.goose` | Windows 11 4w IOCP vs legacy `WSAPoll` | `goose run bench/fourneau/compare.goose -- --scale 2 --full-verify` |
| `bench/twelve_dollar/run_k6_wsl.sh` | Quarantined 1-vCPU `$12 Server Challenge` `k6` showdown | `bash bench/twelve_dollar/run_k6_wsl.sh` |
| `bench/compile_cost.goose` & `goose dev --bench-edit` | Compiler throughput, Peak RSS & Resident Dev latency | `goose run bench/compile_cost.goose -- --telemetry` · `goose dev --bench-edit tools/tla/tlc.goose tools/tla/tlc.goose` |
| `bench/gfork_kv/compare.goose` | `GforkKV` vs SQLite 3.49.1 WAL + Wire `#bits` vs RESP3 + `O_DIRECT` | `goose build --release --cpu=native -o kv_cmp bench/gfork_kv/compare.goose && ./kv_cmp` |
| `bench/phase35a_columns_bench.goose` | Tier B SIMD `compact`/`sort_simd`, `@monoid` 4× ILP, 10M `GforkColumns`, Parquet v2 & Arrow IPC | `goose build --release --cpu=native --lto=thin -o cols bench/phase35a_columns_bench.goose && ./cols` |
| `bench/gpu/gpu_col_bench.goose` & `parquet_gpu_showcase.goose` | Live GTX 1050 Ti CUDA + Zero-SDK Vulkan (dGPU + Intel UHD 630 UMA) + Pennycook $\Phi$ | `goose build --release --cpu=native -o pq_gpu bench/gpu/parquet_gpu_showcase.goose && ./pq_gpu` |
| `bench/gpu/bench_gpu.goose` & `gpu_bfs_bench.goose` | SAXPY, Mandelbrot, `@monoid` Reduce & GPU Exact BFS | `goose build --release bench/gpu/gpu_bfs_bench.goose -o gpu_bfs && ./gpu_bfs` |
| `bench/cli/run_cli_bench_wsl.sh` & `compare.goose` | Pure-Goose `ggrep`/`gfd`/`gdu`/`gjq`/`gawk` vs Rust/C/Go rivals | `RUNS=5 bash bench/cli/run_cli_bench_wsl.sh` |
| `bench/tla/tla_bench.goose` | TLA+ interpreter (`tlc`) + Tier-2 (`tla2goose`) throughput suite | `goose build --release --cpu=native -o tla_bench bench/tla/tla_bench.goose && ./tla_bench` |
| `test/phase37c_perf_verify.goose` & `test/{cas_soundness,compiler_laws}_fuzz.goose` | AVX2 FMA/`T-MAC`/Codecs/`GforkRecords` perf + `V1–V4` fuzzers | `goose run test/cas_soundness_fuzz.goose` · `goose run test/compiler_laws_fuzz.goose` |
| `bench/gfork_ledger/bench_ledger.goose` | `GforkLedger` 128 B in-memory, durable `O_DIRECT`, & BLAKE3 MMR + Ed25519 TPS | `goose build --release --cpu=native --lto=thin -o bench_ledger bench/gfork_ledger/bench_ledger.goose && ./bench_ledger` |
| `bench/gfork_search/bench_search.goose` | `GforkSearch` 1b FastScan, warm dense IVF+RaBitQ, & `u16` BMW/BMP lexical search | `goose build --release --cpu=native --lto=thin -o bench_search bench/gfork_search/bench_search.goose && ./bench_search` |
| `bench/gfork_opt/bench_opt.goose` | `GforkOpt` `qLogEI` ask, Schur rank-1 tell, AVX2 `potrf`, & `AtomicSnap` rollback | `goose build --release --cpu=native --lto=thin -o bench_opt bench/gfork_opt/bench_opt.goose && ./bench_opt` |
| `bench/phase40/bench_phase40.goose` | Phase 40 `gfork_prism` MDP/IMDP, `D-LinUCB`/`BwK`/`CRC`/`ProbeGate`, `SmoothE`, Pattern-RAG, FastScan4 & `U10` deforest | `goose build --release --cpu=native --lto=thin -o bench_p40 bench/phase40/bench_phase40.goose && ./bench_p40` |
| `test/phase40d_decide_verify.goose` & `bench/ml_pilots/p3_wall_ads/p3_wall_ads.goose` | Phase 40.5 `gfork_decide` Tier-0/Cache/TRM/`T-Search`/100k-seed VOPR & `P3` 720p/1080p AVX2+Vulkan 3D-Ad | `goose build --release --cpu=native -o p40d test/phase40d_decide_verify.goose && ./p40d` |

### 2.1 External Benchmark Sources, Challenges & Upstream Rivals

| Benchmark / Suite | Original Source / Spec | What Gfork Tests Against It |
| --- | --- | --- |
| **Core 16-Bench Language Suite** | [`aardappel/goose`](https://github.com/aardappel/goose) (`bench/summary.md`) | Upstream Goose vs Idiomatic C++, Expert C++, and Best Safe Rust |
| **HTTP Dragrace (`fourneau-zig`)** | [`Eldhus/fourneau-dragrace`](https://github.com/Eldhus/fourneau-dragrace) · [`Eldhus/fourneau`](https://github.com/Eldhus/fourneau) · [`Eldhus/roux`](https://github.com/Eldhus/roux) | HTTP/1.1, h2c, TLS+kTLS, `#html`, SSE, churn, & Conduit vs Zig `io_uring` |
| **RealWorld Conduit API** | [`realworld-apps/realworld`](https://github.com/realworld-apps/realworld) | Full-stack CRUD + JWT auth + comments/favorites (byte-exact JSON parity) |
| **Reactive Hypermedia SSE** | [`starfederation/datastar`](https://github.com/starfederation/datastar) · [`dadhi/dmax`](https://github.com/dadhi/dmax) | Client-agnostic SSE morph/signal streaming + 10k-tab `SharedStream` fan-out |
| **`$12 Server Challenge`** | [`arjaythedev/twelve-dollar-server-challenge`](https://github.com/arjaythedev/twelve-dollar-server-challenge) · [`grafana/k6`](https://github.com/grafana/k6) | Single-vCPU SQLite social-API throughput, `p99 < 150 ms`, minimal RAM |
| **TLA+ Corpus & Checkers** | [`tlaplus/Examples`](https://github.com/tlaplus/Examples) · [`tlaplus/tlaplus`](https://github.com/tlaplus/tlaplus) · [`leostera/spock`](https://github.com/leostera/spock) | 94-config exact-parity corpus vs Java TLC + native `@spec`/Z3/GPU verification |
| **Storage, KV & Columnar** | [`valkey-io/valkey`](https://github.com/valkey-io/valkey) · [SQLite](https://sqlite.org/) · [`duckdb/duckdb`](https://github.com/duckdb/duckdb) · [`apache/arrow`](https://github.com/apache/arrow) | Embedded/networked KV, zero-SQL records, 10M-row CPU/GPU analytics, Parquet/Arrow |
| **CLI Suite Rivals** | [`ripgrep`](https://github.com/BurntSushi/ripgrep) · [`ugrep`](https://github.com/Genivia/ugrep) · [`fd`](https://github.com/sharkdp/fd) · [`bfs`](https://github.com/tavianator/bfs) · [`dua-cli`](https://github.com/Byron/dua-cli) · [`dust`](https://github.com/bootandy/dust) · [`jaq`](https://github.com/01mf02/jaq) · [`jq`](https://github.com/jqlang/jq) · [`gojq`](https://github.com/itchyny/gojq) · [`mawk`](https://github.com/ThomasDickey/mawk-snapshots) · [`goawk`](https://github.com/benhoyt/goawk) · [GNU `gawk`](https://www.gnu.org/software/gawk/) | 0-diff parity, runtime, Peak RSS, and stripped pure-Goose ELF size |
| **Compression, Hashing & LUT GEMV** | [`madler/zlib`](https://github.com/madler/zlib) · [`meta/zstd`](https://github.com/meta/zstd) · [`google/brotli`](https://github.com/google/brotli) · [`lz4/lz4`](https://github.com/lz4/lz4) · [`BLAKE3-team/BLAKE3`](https://github.com/BLAKE3-team/BLAKE3) · [`microsoft/T-MAC`](https://github.com/microsoft/T-MAC) | Pure-Goose verified codecs, AVX2 hashing, and 4-bit nibble-LUT GEMV |
| **Cross-Language Microbenches & Load Gen** | [`Programming-Language-Benchmarks`](https://github.com/hanabi1224/Programming-Language-Benchmarks) · [`bddicken/languages`](https://github.com/bddicken/languages) · [`kostya/benchmarks`](https://github.com/kostya/benchmarks) · [`hatoo/oha`](https://github.com/hatoo/oha) | Upstream multi-language microbenchmark ports and HTTP load generators |
| **Domain Engine Rivals (Phase 39)** | [`tigerbeetle/tigerbeetle`](https://github.com/tigerbeetle/tigerbeetle) · [`turbopuffer`](https://turbopuffer.com) · [SQLite FTS5](https://sqlite.org/fts5.html) · [`meta-pytorch/botorch`](https://github.com/meta-pytorch/botorch) · [`optuna/optuna`](https://github.com/optuna/optuna) | 128 B double-entry ledger TPS, hybrid vector+BM25 search latency, and GP-BO/Schur optimization overhead |

---

## 3. Appendix: Historical Progression & Phase Deltas (Phases 27 → 40)

| Phase / Milestone | Key Performance & Velocity Progression |
| --- | --- |
| **Phases 27–30 (Compiler, `io_ring` & Dragrace)** | 96k-LOC `--fast` `2,042 → 633 ms` (**3.23×**), Peak RSS `426 → 237–264 MB` (**1.6–1.8×**); Resident Dev 1-fn edit `718 → 45.3 ms` (**15.9×**); Fourneau Dragrace h2c `532k` (**1.27×** Zig), Catalog `146k` (**1.77×**), SSE `239k` (**1.60×**), TLS+kTLS `455k`. |
| **Phases 31–32 (TLA+, GPU BFS, CLI Suite & `StrPat`)** | TLA+ 94-cfg corpus `4,440 s → 38 s` (**116.8×** vs Java TLC; up to **814×** on Refinement); GPU Exact BFS `94.9 Mstates/s` (**50–62×** CPU); Pure-Goose `ggrep`/`gfd`/`gdu`/`gjq`/`gawk` beating Rust/C/Go rivals at `82–566 KiB` ELFs; O(1) `StrPat` dispatch **2.56×**. |
| **Phases 34–35 (Storage, SIMD, Codecs, GPU Columns & `$12 Server`)** | `crc32c` **31–33 GB/s** (**128–239×**); `gzip` **2.23×** C `zlib`; `zstd` **1.03×** C `libzstd`; `brotli` **2.67×** C Q4; `GforkKV` **46–69×** SQLite & **1.13–1.27×** Valkey 9.0.6; `GforkRecords` Conduit **6–12×** Zig; `GforkColumns` 10M GroupBy **2.5–3.6×** DuckDB; GPU 10M Filter+Sum `0.833 ms` (**96 GB/s**); `$12 Server` `34,683 req/s` (**1.18×** top-3). |
| **Phase 36 (BLAKE3 CAS, `effects<F>()`, Zero-SDK Vulkan & Hybrid GPU)** | Unified atomic `$GOOSE_HOME/cas` + `134→14–18 KB` JIT header slimming (**2.5–6.7×** cold `#run`, `<1 ms` semantic LSP badges); Zero-SDK Vulkan GTX 1050 Ti `0.616 ms` (**81.7 GB/s**, faster than CUDA!) + Intel UHD 630 UMA zero-copy E2E; Pennycook $\Phi_{\text{app}} = 0.988$. |
| **Phase 37-Close (`907b3001`, Perf / GPU / Perf-2 / Perf-3 / ToC)** | `$12 Server` `34,683 → 42,471 req/s` (**+22.5%**, `1.45×` top-3); AVX2 `fma_f32x8` **52.4 GB/s** (**3.99×**); `T-MAC` **17.25 GB/s** (`34.5 B 4b/s`); `blake3` Win 64K `+32.7%`; GPU 10M GroupBy8 `1.552 → 1.388 ms` (**+11.8%**); Streaming Parquet Win `136 → 93.8 ms` (**1.45×**); Win NTFS `goose dev` scan `33.7 → 13.2 ms` (**2.55×**). *(Tracked `ggrep` flat-file 640-file literal regression `43.47 ms` for Phase-38-Close fix.)* |
| **Phase 38-Close (CAS Velocity, 5-Axiom Closure & `ggrep` Batch Fix)** | **`ggrep` flat 640-file literal `43.47 → 15.12 ms` (`2.88×` faster — now beating `rg` `1.03×` at `1.71×` less RAM!)**; **`mono_obj1` `--release` `.o` CAS `12.54 s → 0.996 s` (`12.6×`)**; **`bench1` CAS `7.2–10.5×`**; **`tla_pass1` CAS `1.9×`**; **`GforkColumns` WSL2 10M GroupBy `5.75 → 5.04 ms` (`31.76 GB/s`)**; **Streaming Parquet Win `93.8 → 85.8 ms`**; **`tla_bench` `addressed_queues` `146.8 → 140.5 ms`**; **`0.0%` hot-path regression** across GPU, SIMD, `$12 Server`, & `V1–V4` fuzzers (`7/7` + `6/6` PASS). |
| **Phase 39-Close (`f9c58638..44592bae`, Flagship Verified Engines & F\*/AC Hardening)** | **Step 0** modular `ccache`+`lld` (`3.28 s` Win cached rebuild / `0.23 s` no-op); **`GforkLedger`** **`2.33 M TPS`** median (`2.41 M` peak) WSL2 durable `O_DIRECT` / **`1.78 M TPS`** MMR+Ed25519 / **`8.84 M TPS`** Win in-mem (`10/10` real `U128`/`U256` Z3); **`GforkSearch`** **`16.81–18.97 ns/vec`** Win FastScan (`11.43 GB/s`), **`0.237 ms`** WSL2 warm dense, **`14.47 µs` BMW / `17.85 µs` BMP** (**`34.5×`/`28.0×`** SQLite FTS5) + `gpu_wgsl`; **`Track 39B-F*` + `39B-AC`** (`admit()` closure, `rlimit`-only Z3, `--spec-lock`, `1.7 KiB` `CompactMmr`, `16/16` mutants killed); **`GforkOpt`** **`0.491 ms/ask`** Win `qLogEI`, **`27.4 µs`** WSL2 Schur rank-1, **`0.949 ms`** WSL2 `potrf`, **`2.70 ns`** `AtomicSnap` rollback, `CVT-MAP-Elites` **`5×`** vs rand (`25/25` Z3, `8/8` mutants); **HTTP Dragrace new records**: H1 `314k`, h2c `525k`, Catalog **`160k` (`1.97×` Zig)**, SSE `251k`, TLS+kTLS **`476k`** (**0% regression**). |
| **Phase 40-Close (`9e8576b7..3daff93b`, Anti-Slop, `gfork_prism`, Adaptive Bandits/CRC & `gfork_evolve`)** | **Step 0 / 40A-Unslop-2 / 40B-Structural** (`src/unslop*.h` + `checks::anti_slop()`): 3-tier `fast`/`structural` (`U7–U10`)/`deep` Z3 anti-slop engine (`0` proven findings across all Phase 40 suites, byte-identical `fix_id` Win/WSL2, `7/7` mutants killed); **`gfork_prism`** 256-state exact MDP **`28.6 ms`** WSL2 / **`32.4 ms`** Win11 & Conformal IMDP **`116.1 ms`** / **`120.7 ms`** (bit-identical bounds); **`gfork_opt` 40B** `D-LinUCB (K=4)` **`782.5 ns`** Win, `BwKRouter` **`55.7–76.2 ns`**, `CrcCalibrator` **`11.1–12.2 ns`**, `ProbeGate` **`0.54–2.31 ns`**; **`gfork_evolve` 40C** `SmoothE` **`0.80–0.98 µs`**, Tier-B Pattern-RAG **`6.14–6.19 µs`** (**`40×`** faster than `<250 µs`), shared `vsimd` FastScan4 **`1.80 ns/vec` (`17.79 GB/s`)** speeding up `GforkSearch` 1b FastScan **+38.6% Win (`13.68 ns/vec`, `14.03 GB/s`) / +4.5% WSL2 (`21.61 ns/vec`)**, `U10` deforest **`5.21–5.93×`**, single-LSN `SharedPage<u8>` RYW + `--comptime-pure --comptime-strict` `synth` (`7/7` mutants killed); **0% regression** (new Plaintext H1 peak **`326,392 req/s`**, `p99=1,407 µs`; `goose dev` **`37.1 ms`**). |
| **Phase 40.5-Close (`P1`–`P6`, `B1`/`B2a`/`B2b`, `P3` 3D-Ad & Stage `40D` `gfork_decide`)** | Executed all empirical ML pilots on GTX 1050 Ti (`sm_61`), Intel UHD 630 UMA (`Vulkan`), & local `llama-server` (`SmolLM2-135M`/`360M` GGUF, `96.2 tok/s`): **PASS** `P1` (`0%` schema fabrication, `360M` `65%→75%` Goose repair), `P2` Contractive TRM-7M (`gamma_eff = 0.8647`, `99.1%` Sudoku, `84.8%` egraph, pure-Goose `ADR-0058` IBP), `B1` (`144 B` `.rodata`, `1.46 ns/eval`), `B2b` `EggMind` (`21.5 KiB`, `67.2%` cost reduction), `P3` (`3.59 ms` 720p / `8.82 ms` 1080p AVX2, `-97.8%` bleed, `CRC <= 0.0476`), & **Stage `40D` `packages/gfork_decide/`** (`14.4 ns` Tier-0, `27.5 ns` schema build, `195.2 ns` BLAKE3 hot cache, live `llama-server` HTTP E2E `369.2 ms → 2.0 µs`, 100k-seed drift+injection VOPR `marginal_risk = 0.0420 <= 0.05`, 3-round converged `0 P0/P1/P2`, `6/6` mutants killed, `3/3` compile-fail tests). **Honestly KILLED/DEFERRED**: `P2` Goose autograd/Muon trainer, `B2a` `SetFit` (`-0.158` F1 on real Phases 37–39 diffs), `B3`, `P4+` `ESSA` vs LoRA-`GSPO` (kept `46.9 ns/op` skill archive), `P3` UHD 630 tiny-ROI offload (`3.71 ms` sync vs `0.0057 ms` CPU), `P5` frozen `UpLoop` (kept `33.3%` `CRC` early-exit savings), `P6` (`0` C++ LOC, `0%` Phase 40 regression). |
