# Gfork Performance & Benchmark Ledger

> **Status**: Authoritative cross-subsystem performance tracker through **Phase 37 ✅ COMPLETE** (Stages 37A–37C incl. BEDD/Dogfoods `dd24f9bd`, `Track 37C-Perf` `3b99d804`, `Track 37C-GPU` `841bdd51`, `Track 37C-Perf-2` Waves 1–3B `20d0a791..4e4f1e1a`, `Track 37C-Perf-3` + `3B` `f0da2336..b0e25bc0`; upstream synced through `ca601a9a`).
> **Standing Maintenance Rule**: Whenever a phase affects runtime speed, throughput, latency, memory (RSS), binary size, or compile/verification speed, this document **and** PR #1 **must** be updated in the same commit with **both absolute measurements AND exact win/loss factors (`×` / `%`)** on quiet, uncontended runs.
> **Companion Guides**: [CLI Flags](gfork_cli_flags.md) · [Comptime](gfork_comptime.md) · [Verification & Formal](gfork_verification_and_formal.md) · [Phases 31–36 Roadmap](design/followup_plan_phases31_plus.md)

---

## 0. Measurement Standards & Test Hardware

- **Host Environment**: Windows 11 (Clang + Z3 4.15+, `nvcuda.dll`) & WSL2 Ubuntu 26.04 Linux `6.18.58` (12 cores, GCC 15.2 / Clang 21 / Z3 4.13.3 / Zig 0.17.1, `/usr/lib/wsl/lib/libcuda.so.1`, `oha 1.16.0`).
- **GPU**: NVIDIA GeForce GTX 1050 Ti Max-Q (`sm_61`, 6 SMs, 49,152 B SMEM/block, 112 GB/s theoretical GDDR5 peak), zero CUDA SDK installed.
- **Methodology**: Idle CPU, pinned cores for network load tests (`taskset -c 0-3` server / `4-11` loader), warm medians / best-of-3 after warmup, byte-exact parity assertions verified on every suite, and `stdlib/prof.goose --baseline` JSON regression tracking.

---

## 1. Core Language Benchmark Suite vs C++ & Safe Rust (`bench/summary.md` & Stage 35C Gfork Refresh)

16-benchmark whole-process suite (large sizes, geometric mean across `bintrees`, `blur`, `calc`, `graph`, `interp`, `lru`, `particles`, `push`, `records`, `respond`, `scene`, `sexp`, `strlist`, `sum`, `tree`, `words` — see [bench/summary.md](../bench/summary.md) & [bench/results.md](../bench/results.md)):

| Comparison Tier (16 Benchmarks, Geo-Mean — Upstream Baseline) | Goose Speedup (MSVC / Clang) | Goose Peak-RAM Advantage | Highlight Wins & Honest Near-Ties |
| --- | ---: | ---: | --- |
| **vs Idiomatic C++** | **3.51× / 3.54× faster** | **1.95× less RAM** | Compact variable-mode inline storage (`sexp` **5.04×** less RAM; `bintrees` 204 vs 407 ms) |
| **vs Expert C++** | **1.24× / 1.26× faster** | **1.32× less RAM** | `checkfree fn bfs` CSR graph: 617 ms vs C++ 761 ms (**1.23×**) |
| **vs Best Safe Rust** | **1.13× / 1.19× faster** | **1.25× less RAM** | `records` **2.02–2.26×** faster on **3.98×** less RAM; `interp` **1.29–1.41×** on **2.04×** less RAM; `graph` CSR **1.16–1.32×**; `respond` DTO 491 vs 1,338 ms (**2.73×**). Honest near-ties/losses: `calc` 481–491 vs 436 ms, `lru` loses MSVC / wins Clang (`2,068` vs `2,249` ms). |

### 1.1 Stage 35C Gfork Refresh (`bench/run_bench.py --toolchains clang`, WSL2 Clang 21.1.8, Medium, `reps=3`, 0 Checksum Mismatches, 0 Regressions)

| Workload | Gfork Goose | Expert C++ (Clang 21.1.8) | Speedup vs Expert / Idiomatic C++ | Notes |
| --- | ---: | ---: | ---: | --- |
| **`grow-only`** | **109.4 ms** | 109.4 ms | **1.00×** / **1.30×** `std::vector` | 0 regressions |
| **`array+refs`** | **105.8 ms** | 115.1 ms | **1.09×** | Bounds-checked + BCE |
| **`inline strings`** | **131.3 ms** | 168.1 ms | **1.28×** flat / **2.02×** `vector<string>` | Compact inline var-mode |
| **`variable enum`** | **155.7 ms** | 267.2 ms | **1.72×** `std::variant` / **2.88×** virtual | **2.65×** less RAM |
| **`case fns`** | **17.6 ms** | 21.8 ms | **1.24×** | Closed dispatch |
| **`CSR graph`** | **282.7 ms** | 336.3 ms | **1.19×** | `checkfree fn bfs` |
| **`open-addr`** | **395.7 ms** | 646.7 ms | **1.63×** / **2.98×** `unordered_map` | SwissTable flat layout |
| **`sexp/pool`** | **658.0 ms** | 844.9 ms | **1.28×** / **2.54×** | **5.04×** less RAM |
| **`local pool+ret`** | **198.8 ms** | 220.0 ms | **1.11×** / **3.96×** | Region pool return |
| **`local pool/tree`** | **114.6 ms** | 152.1 ms | **1.33×** / **9.04×** | Zero-free tree pool |
| **`streaming`** | **153.6 ms** | 199.1 ms | **1.30×** | Single-pass streaming |
| **`row slices`** | **40.0 ms** | 48.0 ms | **1.20×** / **1.44×** | Slice views |

---

## 2. HTTP Dragrace & RealWorld Conduit (`bench/fourneau/README.md`)

### 2.1 WSL2 Linux — Goose Fourneau Phase 30 (4w `io_ring`) vs `fourneau-zig` (4 shards `io_uring`)
Built with `goose build --release --cpu=x86-64-v3 --lto=thin` (bounds-checked + BCE) vs `fourneau-zig` (`ReleaseSafe x86-64-v3`), 2s warmup + 5s measured, **100.0% HTTP 200/201**, byte-exact parity (`/catalog` 8,700 B, `/sse` 988 B, official Conduit `GET /api/articles` **6,873 B**).

| Workload / Metric | **Goose Fourneau P30** | **`fourneau-zig`** | Goose / Zig (Δ) | p50 / p99 (Goose vs Zig) | Why |
| --- | ---: | ---: | ---: | ---: | --- |
| **Plaintext h2c** (`32c × 8s`) | **532,180 req/s** *(1.12× vs P26A)* | 420,167 req/s | **1.27×** (+26.7%) | **468 / 803** vs 574 / 1,523 µs *(p99 **1.90×** lower)* | Completion `io_ring` + `PBUF_RING` + single-pass `H2Req` + Huffman + `--release --lto=thin` |
| **Catalog H1** (`256c`, 8.7 KB) | **145,937 req/s** *(1.14× vs P26A)* | 82,239 req/s | **1.77×** (+77.5%) | **1,683 / 3,090** vs 2,917 / 5,780 µs *(p99 **1.87×** lower)* | Compiled `#html` + AVX2 `LUT_HTML` + `--release --cpu=x86-64-v3 --lto=thin` + linked `SEND→RECV` |
| **SSE Datastar H1** (`128c`, 988 B) | **239,499 req/s** *(1.14× vs P26A)* | 149,264 req/s | **1.60×** (+60.5%) | **541 / 1,156** vs 871 / 1,598 µs *(p99 **1.38×** lower)* | Single-pass `linear ChunkPort` + `dispatch.goose` O(1) word-switch + `SEND→RECV` |
| **Plaintext H1** (`256c`) | 303,929 req/s *(1.09× vs P26A)* | **310,949 req/s** | 0.98× (-2.3%) | 800 / **1,788** vs **761** / 2,226 µs *(p99 **1.24×** lower)* | Inline SWAR `find_crlf`/`parse_request`, `const`-specialized worker *(P35C `CQE_SKIP`/`SEND_ZC` target >1.0×)* |
| **Echo 4 KiB H1** (`256c`) | 236,669 req/s *(1.20× vs P26A)* | **242,689 req/s** | 0.98× (-2.5%) | 1,032 / 2,596 vs **1,013 / 2,586 µs** | 8 KiB `PBUF_RING` single-RECV + single-FFI `ior_rx_consume` + `SEND→RECV` |
| **Churn close H1** (`64c`) | 47,341 req/s *(1.24× vs P26A)* | **48,908 req/s** | 0.97× (-3.2%) | 1,370 / 2,137 vs **1,337 / 2,033 µs** | Multishot `ACCEPT_DIRECT` + linked `SEND→CLOSE` direct-slot teardown |
| **Conduit `GET /api/articles/:slug`** (`64c`) | **97,950 req/s** | 47,200 req/s | **2.08×** (+107.5%) | **619 / 1,383** vs 1,259 / 3,036 µs *(p99 **2.20×** lower)* | O(1) `SQLITE_PREPARE_PERSISTENT` `reg_stmt`, zero-alloc `lookup_uid`, zero-copy `r.json(200)` |
| **Conduit `POST /:slug/favorite`** (`16c`) | **24,516 req/s** | 12,633 req/s | **1.94×** (+94.1%) | **180 / 8,532** vs 344 / 19,241 µs *(p99 **2.26×** lower)* | Persistent `BEGIN IMMEDIATE`/`COMMIT` + `5000ms busy_timeout` + zero-alloc auth |
| **Conduit `POST /:slug/comments`** (`16c`) | **16,979 req/s** | 10,206 req/s | **1.66×** (+66.4%) | **257 / 18,729** vs 454 / 33,897 µs *(p99 **1.81×** lower)* | Streaming `json::reader` + `RETURNING id, created_at` + zero-copy `r.json(200)` |
| **Conduit `GET /api/articles`** (`64c`, 20 rows) | 26,614 req/s *(auth: 25,056)* | **27,315 req/s** *(auth: 27,722)* | 0.97× (-2.6%) | 2,249 / **5,437** vs **2,116** / 5,472 µs | Single-query `EXISTS` (0 N+1), byte-exact 6,873 B *(90%+ inside SQLite → P34C `GforkRecords` target 5–8×)* |
| **TLS 1.3 + H2 + kTLS** (Plain / Catalog) | **455,209** / **123,486 req/s** | — | **1.08× vs Zig h2c / 1.50× vs Zig H1** | 550 / 988 µs · 1,972 / 3,879 µs | Runtime `dlopen("libssl.so.3")` + ALPN `h2` + `SSL_OP_ENABLE_KTLS` |
| **Binary size / App LOC** (`server.goose`) | **2.2 MiB** / **78 LOC** (15 routes) | 18 MiB / — | **8.18× smaller** / **7.76×** vs pre-P24 | — | `#platform web`, `dispatch.goose`, `linear WebRes`, `#!web::*`, `.{...}`, `$for`/`$do` |

### 2.2 Windows 11 — 4-Worker IOCP vs Legacy 1-Worker `WSAPoll` (`compare.goose --scale 2 --full-verify`)

| Workload | Legacy `WSAPoll` (1w) | **`windows-iocp` (4w)** | Win Factor |
| --- | ---: | ---: | ---: |
| **Plaintext H1** | 35,423 req/s | **75,953 req/s** | **2.14×** |
| **Echo 4 KiB** | 32,274 req/s | **70,428 req/s** | **2.18×** |
| **Templates (`/catalog`)** | 23,392 req/s | **61,932 req/s** | **2.65×** |
| **SSE Datastar** | 34,755 req/s | **55,036 req/s** | **1.58×** |
| **Churn Close** | 424 req/s | **774 req/s** | **1.83×** |
| **Conduit Read** | 6,152 req/s | **19,281 req/s** | **3.13×** |
| **Conduit Write (1c / 8c)** | 4,186 / 10,614 req/s | **6,707 / 13,194 req/s** | **1.60× / 1.24×** |

### 2.3 Stage 35C `io_ring` v2 + `HmacSha256Key` Refresh & `fourneau-zig + libgfork` C-ABI Dogfood *(WSL2, 4w pinned `0-3`/`4-11`, 5s)*

| Workload | **Goose `io_ring` v2** | **`fourneau-zig`** | Goose / Zig (`×`) | p99 (Goose vs Zig) & Notes |
| --- | ---: | ---: | ---: | --- |
| **Plaintext H1** (`256c`) | **282,174 req/s** | 279,260 req/s | **1.01×** | **2,202** vs 2,390 µs (**-7.9%** p99); `RECV_MULTISHOT` + `NO_SQARRAY` + `CQE_SKIP_SUCCESS` + `DEFER_TASKRUN` |
| **Plaintext h2c** (`32c × 8s`) | **503,709 req/s** | 399,834 req/s | **1.26×** | **887** vs 1,511 µs (**-41.3%** p99) |
| **Catalog H1** (`256c`, 8.7 KB) | **117,334 req/s** | 72,851 req/s | **1.61×** | **-43.4%** p99; 4 MiB pooled TX slab |
| **SSE Datastar H1** (`128c`) | **221,692 req/s** | 141,331 req/s | **1.57×** | **-47.7%** p99 |
| **Churn close H1** (`64c`) | **44,416 req/s** | 44,526 req/s | **1.00×** | **-31.1%** p99 |
| **Echo 4 KiB H1** (`256c`) | **239,813 req/s** *(8 KiB RX)* / 155,451 *(2 KiB RX)* | 208,713–237,400 req/s | **1.01×** *(8 KiB RX)* | Binary **2.4 vs 18 MiB (`7.5×` smaller)** |
| **TLS 1.3 + H2 + kTLS** (Plain / Catalog) | **445,383** / **122,176 req/s** | — | **1.11×** vs unencrypted Zig h2c | Conduit Auth (`HmacSha256Key` midstate): **200,434 req/s** (`p99=727 µs`) |
| **`fourneau-zig + libgfork` (`packages/gfork_bridge/`)** | **`GET /api/articles` 142,948** · **`GET /:slug` 256,338** · **`POST /favorite` 203,439** · **`POST /comments` 185,483 req/s** | `fourneau-zig + SQLite`: `23,725` / `46,666` / `12,909` / `11,998 req/s` | **`6.03×`** / **`5.49×`** / **`15.76×`** / **`15.46×`** | Lock-free `goose_thread_attach()` + `goose build --static-lib --header` crossing Zig `@cImport` FFI |

### 2.4 Stage 35C Quarantined `$12 Server Challenge` 1-vCPU `k6` Showdown (`bench/twelve_dollar/run_k6_wsl.sh`)
Single-vCPU (`taskset -c 0` server / `4-11` `k6 v2.4.0`), 50,000 users / 500,000 posts SQLite WAL DB (74 MiB), `linux-iouring-proactor` (`idx_direct=true`, Stage 32D `#bits` mmap B-tree+WAL reader + 2-phase quiescent checkpoint + precomputed `HmacSha256Key` + inline micro-batch WAL group commit), 256 VUs, 10s, **0 lines added to `stdlib/`**:

| Metric | **Gfork `$12 Server` (1 vCPU)** | **$12 Challenge Top-3 Tie (310k VUs)** | Advantage (`×`) |
| --- | ---: | ---: | ---: |
| **Throughput (`100.00%` 347,132/347,132 checks, `0.00%` err)** | **34,683 req/s** *(projects **~367k VUs**)* | 29,284 req/s (310k VUs) | **1.18× faster** |
| **Latency (`p50` / `p95` / `p99`)** | **5.74 / 18.53 / 27.78 ms** *(avg 7.06 ms)* | `<150 ms` p99 cap | **5.4× below** p99 target |
| **Startup RSS / Post-Load RSS / Peak `VmHWM`** | **8.6 MiB** / **85.9 MiB** / **87.3 MiB** *(incl. 74 MiB `.db` mmap)* | 654–1,114 MiB RSS | **8–13× less RAM** |
| **Stripped Binary Size (incl. SQLite 3.49.1)** | **1.83 MiB** (`1,915,528 B`) | — | Self-contained ELF |

---

## 3. Compiler Speed, Resident Dev & Build Profiles (`bench/compile_cost.goose`)

| Benchmark | Prior / Baseline | Current Measured | Win Factor | Why |
| --- | ---: | ---: | ---: | --- |
| **96k-LOC Resident Dev 1-fn Edit (WSL2 ext4)** | 27A: 1,603 ms · 27D 1-edit: 718.1 ms | **45.3 ms** *(scan=1.6, **ptc=0.3, cg=0.3**, cc=20.2, link=22.9)* | **21.03×** vs cold (**15.85×** vs 27D, **35.4×** vs 27A) | `ResidentDevSession` interface-hash + single-spec recheck/emit + 1-shard `libtcc` link |
| **96k-LOC Resident Dev 1-fn Edit (Windows)** | 27A: 2,064 ms · 27D 1-edit: 746.3 ms | **77.1 ms** *(scan=33.7, **ptc=0.1, cg=0.2**, cc=19.5, link=23.1)* | **12.83×** vs cold (**9.68×** vs 27D, **26.8×** vs 27A) | Same single-spec incremental frontend + native Windows PE32+ `libtcc` shard re-link |
| **`tools/tla/tlc.goose` Resident Dev 1-fn Edit** | Cold: 550.1 ms WSL2 / 311.9 ms Win | **32.9 ms** WSL2 · **34.2 ms** Win | **16.73×** WSL2 / **9.11×** Win | Unchanged-interface fast path skips whole-program parse/tc/opt/cg |
| **96k-LOC warm `--fast --no-z3` (WSL2 / Win)** | Pre-27A: 2,042 ms · 27A: 1,603 / 2,064 ms | **633.1 ms** WSL2 (`152k LOC/s`) · **651.6 ms** Win (`147k LOC/s`) | **2.53–3.17×** vs 27A (**3.23×** vs Pre-27A) | Parallel parse/CodeGen + zero-copy single-ref `sf->body` borrow + warm `libtcc` shard cache |
| **96k-LOC Peak RSS (`--fast --no-z3`)** | Pre-27A: 426.4 MB · 27D: 339.9 / 321.9 MB | **264.4 MB** WSL2 · **237.4 MB** Win | **1.61–1.80× less RAM** vs Pre-27A (**1.29–1.36×** vs 27D) | Zero-copy single-ref AST borrow + 8 B `LazyVec` + canonical `TypeExpr *` interning |
| **`tools/tla/tlc.goose` warm `--fast`** | 27A: 809 ms WSL2 | **501.4 ms** WSL2 (`59.6 MB`) · **315.1 ms** Win (`58.7 MB`) | **1.61×** WSL2 vs 27A | Direct `TCC_OUTPUT_EXE` (`0.0 ms` link) + warm shard cache |
| **`goose_in_goose` (14 files) `--fast`** | `-O2 --no-shards`: 4,606 ms · 27A: 422 ms | **179.3 ms** WSL2 (`48.5 MB`) · **177.6 ms** Win (`46.4 MB`) | **2.35×** vs 27A (**25.7×** vs `-O2 --no-shards`) | Direct `TCC_OUTPUT_EXE` + parallel parse/codegen |
| **`tla2goose.goose` cold `-O2` (WSL2 GCC 15.2)** | `--no-shards`: 14.15 s | **6.28 s** (18 shards) | **2.25× faster** (-55.6%) | Auto action-group sub-sharding + parallel GCC + `@objs.rsp` |
| **Compiler self-build (`-O3`, GCC 15.2)** | 1 TU: 148.0 s clean / 145.0 s edit | **67.9 s** clean / **1.55–19.7 s** edit | **2.18×** clean · **7.4–93.5×** incremental | 15 modular `tu_*.cpp` + CMake PCH + out-of-line `runtime_inline.cpp` |
| **Phase 31D `--profile checked` Runtime** | `--debug` (`-O0` + `GS_DEBUG`) | **`--profile checked`** (`-O3` + `GS_DEBUG` + contracts ON) | **23.0× faster** than `--debug` | Keeps full runtime overflow/bounds/contract traps at `-O3` speed for VOPR/Jepsen chaos |
| **Stage 36A Cold/Warm `#run` + Unified BLAKE3 CAS** | Pre-36A cold `#run`: 15–40 ms (`134 KB` raw JIT C headers) · 6 legacy cache dirs | **No-stdlib `#run` WSL2**: **5.99 ms** cold E2E delta (`0.1 ms` JIT exec) / **0.0 ms** warm CAS (`1.55 ms` E2E); **`std` `#run`**: **20.9 ms** cold / **0.0 ms** warm CAS; **multi-stdlib Win**: **210 → 141 ms**; **Z3 rename/move**: **0 re-proofs**; **LSP badges**: **`<1 ms`** semantic CAS | **2.5–6.7×** faster cold `#run` · **`134 → ~14–18 KB`** JIT header slimming | Unified `$GOOSE_HOME/cas/<aa>/<blake3>[.ext]` + `RuntimeExtIndex` `usedexterns` filtering + `StdlibFileCache` + alpha-renamed `AstSemanticHasher` + fail-closed link-time `--comptime-pure` |

---

## 4. TLA+ Model Checker, Native `@spec` & Z3 Verification (`tools/tla/`)

| Benchmark / Suite | Baseline / Reference | Goose Result | Factor (`×` / Δ) | Why |
| --- | ---: | ---: | ---: | --- |
| **External TLC Parity Corpus (94 cfgs, 1w)** | Java TLC: **74 min** (`4,440 s`) | **93/94 exact** *(94th = PlusCal via `pcal.goose`)* · Interp **390 s** · Compiled **38 s** *(cold 330 s; `auto` 105–122 s)* | **11.4×** interp · **116.8×** compiled · **36–42×** `auto` vs TLC | Tier-2 flat-slot codegen (`SH_ATOM`/`SH_MASK`/`SH_ARR`), `rt_setup_table` (**27.0×** faster build) |
| **Large Tier-2 Specs (Refinement / Sym / Induct)** | TLC 1w: 27m 7s / 5m 41s / 5m 56s | Compiled 1w/8w: **6.2 / 2.0 s** · **5.2 / 1.6 s** · **6.2 / 5.7 s** | **262–814×** (Refin) · **65.6–213×** (Sym) · **57.4×** (Induct) vs TLC | Direct-slot `hook_sym_fp` + orbit remix (**32.4×**) + compiled `Init` |
| **Phase 31C `tla2goose --lift` (`io_ring.tla`, 716k states)** | `tlc --exact` interpreter | **965 ms** (bit-exact 716,086 states) | **12.3× faster** vs `tlc --exact` | Native Goose `@spec` compiled directly via `--release` |
| **`fourneau_conn.tla` (163,965 distinct / 814k gen)** | 1 worker: 196 ms / 25.4 MiB | 8 workers: **102 ms** / **31.7 MiB** | **1.92× faster** · **1.25× RSS** (+6.3 MiB for +7w) | Owner-sharded BFS + `SHARD_BATCH=64` + workers spawned before `hook_init()` |
| **Internal Specs (`addressed_queues` · 65k bitmask)** | `tlc.exe`: 649 ms · 239 ms | Tier-2: **159 ms** · **71 ms** (1w) → **29 ms** (4w) | **4.08×** · **3.37× (1w) / 8.24× (4w)** *(36M trans/s)* | 64-bit `pack64_fast` + owner-sharded BFS |
| **Phase 29A / 31B Z3 `--tla-prove` (Spacer CHC + k-ind)** | Unbounded / millions-state BFS | **Proved safe in milliseconds** (BFS skipped) | **∞×** on unbounded safety specs | Single-`Z3_context` Arrays/Sets/Records + Houdini k-ind + CTI + BMC + Spacer |
| **`tlc.wasm` (`wasm32-wasi`, Node v24 WASI)** | `par_pool.tla` (335 distinct states) | **20 ms** (`parse 12 + search 8 ms`), **3.0 MiB** `.wasm` | Zero-install browser/WASI checker | `zig cc 0.17.1` cross-compile + `#if TARGET_OS != "wasi"` |
| **`test/tla_ci.goose` Suite** | — | **19/19 PASS** (incl. 716k `io_ring.tla`, 20k `gpu_stream.tla`, 7 seeded faults) | 100% pass | Continuous formal CI gate on Win + WSL2 |

---

## 5. Verified GPU Compute — Live GTX 1050 Ti `sm_61` (`bench/gpu/README.md`)

All kernels written in pure Goose (`#gpu::kernel` / Z3 `@monoid`), statically proven abortfree + race-free, lowered directly to PTX 6.0 (`sm_61`, 112 GB/s theoretical GDDR5 peak) via zero-SDK `nvcuda.dll` / `libcuda.so.1`.

| Workload | CPU Baseline (Win / WSL2) | GPU Kernel-Only (Win / WSL2) | GPU Kernel vs CPU | GPU E2E w/ PCIe (Win / WSL2) | GPU E2E vs CPU | Why |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| **Phase 31C GPU Exact BFS** (`16.78M` states, 253 lvls, 0 coll.) | Exact CPU: `1.88` / `1.51 Mstates/s` | **`94.90` / `93.42 Mstates/s`** *(176.8 / 179.6 ms)* | **50.5× / 61.9×** | **`82.84` / `70.79 Mstates/s`** *(202.5 / 237.0 ms)* | **44.1× / 46.9×** | VRAM-resident 256 MiB `u64` exact seen-table + double-buffered frontiers (0 per-level PCIe state copies) |
| **SAXPY 8M `f32`** (12 B/elem) | `par`: 4.011 / 3.966 ms | **1.020 / 1.018 ms** (**`98.7–98.9 GB/s`**) | **3.93× / 3.90×** | 52.86 / 82.27 ms | 0.076× / 0.048× *(PCIe)* | Reaches **88.3% peak GDDR5**; single-pass 12 B/elem is PCIe-bound |
| **Mandelbrot 1024×1024** (256-iter, 0 err) | `par`: 53.09 / 49.16 ms | **1.132 / 1.109 ms** | **46.92× / 44.34×** | **4.265 / 5.344 ms** | **12.45× / 9.20×** | High ALU intensity amortizes PCIe D2H completely; 0 pixel mismatches |
| **Z3 `@monoid(0)` Reduce 8M `u32`** | `par`: 1.893 / 1.396 ms *(1T: 2.170 / 3.337)* | **0.406 / 0.403 ms** (**`82.6–83.2 GB/s`**) | **4.66× / 3.46×** *(1T: **5.34× / 8.27×**)* | **1.226** / 2.666 ms *(+4B D2H)* | **1.54×** Win / 0.52× WSL2 | Z3 commutativity proof enables coalesced grid-stride + sequential SMEM tree (**4.45×** vs naive) |

---

## 6. SIMD / SWAR Runtime & Stdlib Kernels

| Kernel | Scalar / Prior Baseline | Optimized Result | Factor (`×` / Δ) | Why |
| --- | ---: | ---: | ---: | --- |
| **`valid_utf8` (`gs_valid_utf8`)** | 943 MB/s | **6,597 MB/s (6.60 GB/s)** | **7.00×** (+600%) | Keiser–Lemire 3-table SIMD (`pshufb` / `vqtbl1q_u8`) + 16 B ASCII skip |
| **AVX2 `search.goose` — HTML (`LUT_HTML`, 16 MiB)** | P12 SSE2: 781–829 MB/s | Win Clang: **12.0 GB/s** · WSL2 GCC: **9.55 GB/s** | **14.5–15.4×** vs SSE2 | Runtime-CPUID 32 B AVX2 `gs_html_escape_scan_avx2` + exhaustive 0..256 LUT proof |
| **AVX2 `search.goose` — JSON (`LUT_JSON_ESC`, 16 MiB)** | P14–21 SWAR: 3.5–4.9 GB/s | Win Clang: **16.0 GB/s** · WSL2 GCC: **7.79 GB/s** | **3.3–4.6×** vs SWAR | 32 B AVX2 nibble LUT + inline 8 B SWAR short-key fast path |
| **AVX2 `search.goose` — CSV (`LUT_CSV`, 16 MiB)** | P0 `scan_tape`: 3.10 GB/s *(pre-P0: 1.50)* | Win Clang: **13.5 GB/s** · WSL2 GCC: **7.93 GB/s** | **4.36×** vs P0 (**9.01×** vs pre-P0) | 32 B AVX2 `gs_scan_mask64_tables_avx2` wired into `stdlib/csv.goose` |
| **`base64::{encode,decode}_url`** | 71 ms *(2-pass + temp allocs)* | **20 ms** *(0 temp allocs)* | **3.55×** (-71.8%) | Single-pass `simd fn` with RFC 4648 §3.5 canonical trailing-bit check |
| **`std::parse_uint`** *(+ `parse_int` / `parse_flt`)* | 81 ms *(9 / 11 ms)* | **32 ms** *(7 / 9 ms; raw ~5.3 GB/s)* | **2.53×** *(1.29× / 1.22×)* | Shared SWAR 8-digit `parse_dec_u64` + Eisel–Lemire `gs_f64_from_bits` |
| **`crc32c` 64 KiB (`stdlib/crc32.goose`, Stage 34A2 Tier A-Core)** | Scalar Castagnoli: 125–244 MB/s *(JIT: 41.6 MB/s)* | Win Clang: **31.21 GB/s** · WSL2 GCC: **30.03 GB/s** · Win JIT: **31.80 GB/s** | **128–131×** Win · **239×** WSL2 · **765×** JIT | 3-way interleaved SSE4.2 `crc32q` + `pclmulqdq` fold (`gs_crc32c_bytes`), unified across `GforkCore` WAL/superblock & `gfork_vsr` |
| **`crc32` IEEE 802.3 (`stdlib/crc32.goose`, Stage 34C Track 1)** | Scalar IEEE CRC32 | Win Clang L2: **27.03 GB/s** · WSL2 GCC DRAM: **14.13 GB/s** | **4-way PCLMULQDQ** | Hardware `pclmulqdq` fold + portable slice-by-4 fallback; accelerates `gzip` + streaming verification |
| **`gzip::GzipDec` 20 MB (`stdlib/gzip.goose`, Stage 34C Track 1)** | C `zlib 1.3.1`: 36.97 ms | WSL2 GCC: **16.61 ms (1,165.8 MB/s)** · `ggrep -z` `.gz`: **20.96 ms** | **2.23×** vs C `zlib` · **1.64×** vs `ugrep -z` · **1.57×** vs `rg -z` | 10-bit flat canonical Huffman LUT + 64-bit refill + `checkfree` 8 B wildcopy + 128 KiB streaming `ggrep -z` |
| **`zstd::ZstdDec` 20 MB (`stdlib/zstd.goose`, Stage 34C Track 1)** | C `libzstd 1.5.7`: 31.61 ms | WSL2 GCC: **30.58 ms (633.3 MB/s)** · `ggrep -z` `.zst`: **43.04 ms** | **1.03×** vs C `libzstd` *(0.84× `ugrep -z`, 0.63× `rg -z`)* | 64-bit branchless `load_le64` refill + 4-stream interleaved Huffman + zero double-`memset` |
| **`brotli::compress` 4 MiB (`stdlib/brotli.goose`, Stage 34C Track 1)** | C `libbrotli 1.2.0`: Q1 565 MB/s (505 KB) / Q4 171 MB/s | WSL2 GCC: **8.74 ms (457.5 MB/s, 469.9 KB)** | **2.67×** vs C `libbrotli` Q4 · **7% smaller** than C Q1 | Pure-Goose RFC 7932 encoder (`compress_core` `BitWriter` + LZ77 hash-chain), 0 static-dict bloat, differential-verified vs `brotli -d` |
| **Consolidated `search::scan_fast` Scanners (Stage 34C Track 3, WSL2)** | Repeated per-module 3-tier loops | CSV: **17.0 GB/s** (`0.29 cyc/B`) · URL: **3.74 GB/s** (`ipc=3.20`) · JSON: **2.56 GB/s** (`ipc=3.17`) · HTML dense: **0.97 GB/s** (`ipc=2.91`) | **0 regressions** (5 scanners unified) | `#inline(always)` `search::scan_fast` over 9 verified 2×16 B nibble LUTs (`html`, `json`, `csv`, `http`, `url`) |
| **`blake3` 64 KiB (`stdlib/blake3.goose`, Stage 34A1)** | Pure scalar Goose | WSL2 GCC: **1,014–1,196 MB/s** · Win Clang: **481 MB/s** | **8-way AVX2** | Pure-Goose `simd fn compress_block_8x`, bit-exact on all 11 official BLAKE3 v1.0 vectors |
| **`GforkCore` 128-op WAL + Cold Flush (`phase34a2_verify`, median-of-7)** | — | Win Clang: **0.075–0.078 ms** · WSL2 GCC: **0.084 ms** | — | Hardware 3-way `crc32c`, `#align(128)` `CachePadded<i64>` SPSC rings, `#bits` WAL codec, BLAKE3-256 Cold segment |
| **`byte_mask64` / `from_byte_set` / `bits::count`** | Scalar / non-POPCNT | **3.95 GB/s** · **~10.8 GB/s** | **6.43×** (`from_byte_set`) · **3.45×** (`bits::count`) | `-march=x86-64-v2` hardware `popcnt`/`pshufb` + AVX2 block masks |
| **`GforkColumns` Tier B SIMD & `@monoid` 4× ILP (Stage 35A, `bench/phase35a_columns_bench.goose`)** | Scalar `compact_u32` (1.0–1.2 GB/s) · `std::sort` (17.7–18.6 µs @ 2048) · 1× dep loop (15.3 GB/s) | **`compact_u32` (50% rand)**: **11.92 GB/s Win (`11.98×`)** / **19.13–19.86 GB/s WSL2 (`16.5–17.9×`)** · **`sort_simd` 2048**: **11.3–11.4 µs (`1.54–1.62×` `std::sort`)** · **`@monoid` 4× ILP (1M `u64`, `--lto=thin`)**: **46.1–48.0 GB/s (`3.13–3.25×`)** | **12–18×** (`compact`) · **3.1–3.3×** (`@monoid` 4×) · **1.5–1.6×** (`sort_simd`) | Typed `u8x32`/`u32x8`/`u64x4`/`f32x8`/`f64x4` `vsimd`, zero-`pext` 2 KiB LUT `vpermd`, auto 4-acc `@monoid` unrolling, single-scratch `totalOrder` radix sort; §6 `crc32c` **32.77 GB/s** (0 reg) |
| **Stage 35C SIMD/SWAR + CSV/JSON/Teddy Refresh (1 MiB, `--release --cpu=native --lto=thin`)** | Prior `each_line` / per-block `memset` CSV & JSON | **`vsimd::count_byte`**: **40.65 GB/s** Win / **54.07 GB/s** WSL2 (`0.071–0.080 cyc/B`, `ipc=2.14`) · **`crc32c_64k`**: **32.77 / 28.49 GB/s** (`0.000 llcmiss/Ki`) · **`std::each_line`**: **18.11 / 16.41 GB/s** (`ipc=2.88`) · **`teddy_slim6` (6 pats)**: **7.80 / 7.23 GB/s** (`ipc=3.19`) · **`csv::scan_tape` (8 cols + 10% quoted)**: **5.40 / 4.49 GB/s** (`ipc=3.04`) · **`json::scan_structural` (dense NDJSON)**: **2.26 / 4.33 GB/s** (`ipc=3.26`, `brmiss/Ki=0.0057`) | Pure Goose over Tier B `vsimd` + `clmul64` (0 extra C++ SIMD) | 64B `count_byte` & persistent `each_line`, stack `tmp[64]` zero-`memset` 3-tier CSV & fused `clmul64` JSON Stage-1, Slim/Fat Teddy multi-literal SIMD |
| **Core Stdlib Benchmarks** | Prior stdlib / `std::sort` | `http::parse_request` **5.40M req/s** · `radix_sort` **4.0× AOT / 6.3× JIT** · `stable_sort` **2.2–5×** · Schubfach **21×** · SwissTable `dictionary` **1.6–3.8×** / **2.35× less RAM** | See column | SWAR parser, constant-byte-skipping LSD radix, fluxsort, Schubfach, 5–9 B/slot `soa` SwissTable |

---

## 7. Phase 32 / Stage 35C Wave 2 Pure-Goose Agent CLI Suite vs Fastest Rust / C / Go Competitors *(✅ COMPLETE — Wave 2 Verified Win11 + WSL2)*

All 5 tools are **100% pure Goose** (`--release --cpu=x86-64-v3 --lto=thin`, 0 C deps, 0 `unsafe`, Z3/BCE-verified inner loops, **100% 0-diff parity** against rivals). Measured on WSL2 Ubuntu 26.04 native ext4 (`bench/cli/run_cli_bench_wsl.sh`, idle CPU, exact `vfork`+`wait4` child Peak RSS, stripped ELF sizes) and Windows 11 (`bench/cli/compare.goose`):

| Gfork Tool | Competitors Tested Live (WSL2) | Workload | Gfork WSL2 Wave 2 (ms / RSS / Size) | Fastest Rivals WSL2 (ms / RSS / Size) | Gfork Win11 (ms / PE Size) |
| --- | --- | --- | ---: | --- | ---: |
| **`ggrep`** | **`rg`** 16.0.0 (Rust), **`ugrep`** 7.5.0 (C++ AVX2 + libzstd/zlib) | 64 MB / 640 files literal · `-e` SlimTeddy 6-pat / FatTeddy 14-pat · `-z` 20 MB `.gz`/`.zst` & 40-shard `.zst` | **9.32 ms** literal · **17.08 ms** (`3.75 GB/s`) 6-pat / **36.54 ms** (`1.75 GB/s`) 14-pat · **`-z` `.gz`: 14.48 ms** · **`.zst`: 28.74 ms** · **40-shard `.zst`: 4.56 ms** *(**370 KiB** ELF)* | Literal: `0.93×` `rg` (**`2.43×` less RAM**, **`13.8×` smaller** than `5.0 MiB`); **`-z` 20 MB `.gz`**: **`2.33×`** faster `rg -z` (`33.72 ms`, **`1.50×` less RAM**; `ugrep -z` `3.46 ms`); **`-z` 20 MB `.zst`**: **`1.08×`** faster `rg -z` (`31.15 ms`); **`-z` 40-shard**: **`3.87×`** faster `rg -z` & **`1.94×`** faster `ugrep -z`; `-e` 6-pat: `0.70×` `rg -e` (`11.95 ms`) / `0.64×` `ugrep -e` (`10.96 ms`) — **0-diff** | 24 MB literal: **33.7 ms** · regex: **37.6 ms** *(**324 KiB** PE)* |
| **`gfd`** | **`fd`** 10.5.2 (Rust), **`bfs`** 4.1 (C async BFS) | `-e goose` across 25,000 files / 500 dirs (`openat` FD-chaining + pull work-stealing) | **6.74 ms** *(**218 KiB** ELF)* | **`1.41×`** faster `fd` (`9.50 ms`, **`2.26×` less RAM**, **`16.4×` smaller** than `3.5 MiB`), **`4.15×`** faster `bfs` (`27.96 ms`) — **0-diff** | 4k files: **51.6 ms** *(**246 KiB** PE)* |
| **`gdu`** | **`dua`** 3.2.0 (Rust), **`dust`** 1.2.4 (Rust), **GNU `du`** | `-s` summary across 25,000 files / 500 dirs (`openat` + pull work-stealing) | **16.50 ms** / **2.17 MiB** *(**82 KiB** ELF)* | **`4.86×`** faster GNU `du` (`80.16 ms`), **`3.16×`** faster `dust` (`52.16 ms`), **`2.69×`** faster `dua` (`44.34 ms`, **`65×` smaller** than `5.2 MiB`) | 4k files: **29.0 ms** *(**127 KiB** PE)* |
| **`gjq`** | **`jaq`** 3.2.0 (Rust), **`jq`** 1.8.2 (C), **`gojq`** 0.12.13 (Go) | 25 MB NDJSON (200k lines, ordered parallel + AVX2 `clmul64` + O(1) dedup): `-r '.name'` · `select(.score>90)\|.name` · `select(.score>90)\|{id,name}` | **37.88 ms** · **32.25 ms** · **37.69 ms** *(**302 KiB** ELF)* | **`.name`**: **`14.41×`** faster `jaq`, **`10.23×`** faster `jq`, **`23.68×`** faster `gojq`; **`select\|name`**: **`15.28×`** `jaq`, **`13.34×`** `jq`, **`22.42×`** `gojq`; **`{id,name}`**: **`14.45×`** `jaq`, **`12.16×`** `jq` — **`14.6×` smaller** than `jaq` (`4.3 MiB`), **0-diff** | Pipe-captured 25 MB: **414.5 ms** / **93.1 ms** / **153.2 ms** *(**279 KiB** PE)* |
| **`gawk`** | **`mawk`** 1.3.4 (C bytecode), **GNU `gawk`** 5.3.2, **`goawk`** 1.33.0 (Go) | 30 MB CSV (750k rows, hardened `@monoid` parallel + `csv::scan_delim_nl_64` + 1-pass `parse_flt_prefix`): sum · `/^eng,/ && $4>500` · `tot[$1]+=$4` groupby | **58.41 ms** · **40.28 ms** · **54.80 ms** *(**438 KiB** ELF)* | **Sum**: **`7.24×`** faster GNU `gawk`, **`2.48×`** `mawk`, **`3.09×`** `goawk`; **Regex+Num**: **`4.12×`** GNU `gawk`, **`1.17×`** `mawk`, **`2.87×`** `goawk`; **GroupBy**: **`8.28×`** GNU `gawk`, **`3.15×`** `mawk`, **`3.88×`** `goawk` — **0-diff** | 30 MB CSV: **167.0 ms** / **69.5 ms** / **209.7 ms** *(**485 KiB** PE)* |

*Note on `frawk`: no prebuilt `x86_64-linux` release binary was published on GitHub, so `gawk` was tested live against `mawk`, GNU `gawk`, and `goawk`. Install all 5 native binaries into `$GOOSE_HOME/bin/` via `goose do cli-tools`.*

### 7.1 Stage 32D O(1) `StrPat` Prefix-Trie & `gs_pm_le64` Dispatch Microbenchmark *(WSL2 GCC 15.2.0 `--profile fast`, 10M rotating 16-route HTTP dispatch)*

| Dispatch Strategy | Measured Latency | Speedup (`×`) | Allocations | Notes |
| --- | ---: | ---: | ---: | --- |
| Linear `if` / `==` chain (baseline) | **48.4–57.3 ns/op** | 1.00× | 0 | O(N) sequential byte compares across 16 routes |
| **Stage 32D O(1) `StrPat` length-switch + prefix-trie + `gs_pm_le64`** | **18.9–20.7 ns/op** | **2.55–2.91×** *(median **2.56×**)* | **0** | Inline `gs_pm_le64`/`32`/`16` word compares + discriminating-byte trie; dogfooded in `http::mime_for_ext` & `stdlib/platform/web.goose` |
| **Stage 32D Typed Capture `"/api/articles/${id: i64}"`** | **49.7–70.2 ns/op** | — | **0** | Inline `gs_pm_parse_i64` + prefix/suffix word-compare (0 heap allocs) |

---

## 8. Storage (`GforkKV` ✅ 34B · `GforkRecords` ✅ 34C · `GforkColumns` CPU ✅ 35A · VRAM `GpuColCache` ✅ 35B) *(Phases 34–35)*

### 8.1 Stage 34B Measured `GforkKV` vs Vendored SQLite 3.49.1 WAL + Wire P16 (`bench/gfork_kv/compare.goose`)
Built with `goose build --release --cpu=native`, measured via `stdlib/prof.goose` Muratori-style `repeat_test` (`rdtscp` serialized cycles, page faults, and live Linux `perf_event_open` hardware PMU IPC / branch-misses / LLC-misses on WSL2 ext4):

| Workload | **GforkKV Win11 (Clang 23.1.3)** | **GforkKV WSL2 ext4 (GCC 15.2.0 + HW PMU)** | Baseline / Rival | Speedup (`×`) & Mechanical Proof |
| --- | ---: | ---: | ---: | --- |
| **Hot Point Reads (`kv_get_view`, 2,048 keys, 64 B val)** | **25.8–27.3M ops/s** *(36.7–38.7 ns/op, 1.66 cyc/B, `flt=0/0`)* | **15.6–21.0M ops/s** *(47.7–64.3 ns/op, `ipc=1.38`, `llcmiss/Ki=0.0015`)* | SQLite 3.49.1 WAL `WITHOUT ROWID`: 394–423k (Win) / 392–439k (WSL2) | **61.1–69.3× faster** Win · **39.7–47.8× faster** WSL2 (zero-copy flat SwissTable `const u8[:]`, 0 allocs) |
| **Batched 8-in-Flight MLP `kv_mget_indices` (16-key batches)** | **51.1–62.2M ops/s** *(16.1–19.6 ns/op, `flt=0/0`)* | **42.5–46.0M ops/s** *(21.7–23.5 ns/op, **`ipc=3.29`**, `brmiss/Ki=0.24`, `llcmiss/Ki=0.019`)* | — | Stack-local `<=64` scratch + `ilp::prefetch_pipeline` saturating L1D fill buffers |
| **Ordered Range Scan (`kv_scan_range`, 64 keys)** | **4.04–4.51M scans/s** *(222–247 ns/scan)* | **4.55–5.90M scans/s** *(170–220 ns/scan, **`ipc=3.57`**, **`brmiss/Ki=0.0040`**)* | SQLite 3.49.1 B-Tree `LIMIT 64`: 2.47–2.79M (Win) / 2.43–2.96M (WSL2) | **1.62–1.67× faster** Win · **1.88–1.99× faster** WSL2 (branchless `select`/cmov binary search confirmed by `0.004 brmiss/Ki`) |
| **Pipelined Wire Dispatch (`#bits` `0x474B` vs RESP3, P16)** | **27.9–31.9M ops/s** vs **14.4–16.7M ops/s** | **20.7–26.8M ops/s** (`ipc=2.72–2.76`) vs **10.6–14.0M ops/s** | RESP3 P16 front-end | **1.90–1.95× faster** than RESP3 across Win + WSL2 (single-bounds-check `#bits` framing) |
| **Evicted Cold `O_DIRECT` + BLAKE3-256 Point Reads** | **8.46–9.18k ops/s** *(~109 µs/op unbuffered NVMe)* | **36,573 ops/s** *(Stage 35C pre-registered slab `DirectIoRing`, ~**2×** vs 34B `13.2–19.3k`)* | — | Real 4 KiB unbuffered `DirectIoRing` reads + full BLAKE3-256 segment verification (never `mmap`) |

#### Stage 35C External Networked TCP RESP3 Showdown: `GforkKV` vs `Valkey 9.0.6` *(WSL2 `valkey-benchmark 9.0.6`, `-c 1 -P 16 -n 100000 -r 10000 -d 32`, pinned `taskset -c 0` server / `4-11` loader)*

| Workload (TCP Loopback RESP3, `P16`) | **`GforkKV` (Pure Goose)** | **`Valkey 9.0.6` (C)** | Speedup & Latency / RSS Advantage |
| --- | ---: | ---: | --- |
| **`SET` (32 B val, 10k keyspace)** | **181,818 req/s** (`p50=0.071 ms`, `p99=0.191 ms`, RSS `3.0→9.0 MiB`) | 160,772 req/s (`p50=0.079 ms`, `p99=0.239 ms`, RSS `14.2→15.6 MiB`) | **`1.13×` faster**, **`-20%` p99**, **`1.73×` less RSS** |
| **`GET` (32 B val, 10k keyspace)** | **171,821 req/s** (`p50=0.071 ms`, `p99=0.215 ms`) | 135,318 req/s (`p50=0.087 ms`, `p99=0.247 ms`) | **`1.27×` faster**, **`-13%` p99** |

*Embedded Stage 35C WSL2 refresh (`bench/gfork_kv/compare.goose`): `hot_get` **19.7M ops/s (`46.17×` SQLite)**, `mget_mlp` **50.8M ops/s (`ipc=3.28`)**, `range64` **5.52M scans/s (`1.93×`, `ipc=3.68`)**, `wire_bits_p16` **26.8M ops/s (`2.28×` RESP3)**.*

### 8.2 Stage 34C Measured Zero-SQL `GforkRecords` Conduit Showdown & Datastar `SharedStream` SSE *(WSL2 4w `io_ring` `--release --cpu=native`, `oha 1.16.0`, pinned cores `0-3`/`4-11`, 100.0% 200 OK, exact 6,686 B payload)*

| Workload | **Goose + SQLite** | **Goose + `GforkRecords`** | **`fourneau-zig`** | Speedup (`GforkRecords` vs SQLite / Zig) | Latency p99 (`GforkRecords` vs SQLite) |
| --- | ---: | ---: | ---: | ---: | ---: |
| **Conduit `GET /api/articles`** (`64c`) | 26,500 req/s | **178,416 req/s** | 27,315 req/s | **6.73× SQLite** · **6.53× Zig** | **0.91 ms** vs 5.72 ms (**6.29×** lower) |
| **Conduit `GET /api/articles/:slug` auth** (`64c`) | 99,032 req/s | **285,754 req/s** | 47,200 req/s | **2.89× SQLite** · **6.05× Zig** | **0.54 ms** vs 1.54 ms (**2.85×** lower) |
| **Conduit `POST /:slug/favorite` auth** (`16c`) | 22,119 req/s | **114,775 req/s** | 12,633 req/s | **5.19× SQLite** · **9.09× Zig** | **0.28 ms** vs 8.68 ms (**31.0×** lower) |
| **Conduit `POST /:slug/comments` auth** (`16c`) | 16,200 req/s | **119,364 req/s** | 10,206 req/s | **7.37× SQLite** · **11.70× Zig** | **0.27 ms** vs 18.82 ms (**69.7×** lower) |
| **Datastar `examples/live_grid.goose`** (10,000 mixed Chrome/Safari/legacy tabs × 24 ticks) | Raw HTML SSE: `421,590 B` | **Zstd `2,182 B` (193.2×)** · **Brotli `1,926 B` (218.9×)** · **239,977 deliveries in `3.05 ms` Win / `3.22 ms` WSL2** | Binary: **326 KiB Win / 334 KiB WSL2** (`389 KiB` 3-tier compressor RAM) | **193–219×** wire reduction · **~9× smaller** than 3 MiB budget | `sealed struct SubRing` evicts slow tab #0 cleanly; Z3-proved `GridBoard_SHARED_VIEW_SAFE` |

### 8.3 Stage 35A Measured Zero-SQL `GforkColumns` CPU Engine & Zero-ETL Parquet v2 / Arrow IPC vs DuckDB 2.0.1 & PyArrow 26.0.1 *(✅ COMPLETE — Win Clang 23.1.3 & WSL2 GCC 15.2.0 `--release --cpu=native --lto=thin`)*

| Workload | **Gfork `GforkColumns` Win11 (Clang 23.1.3)** | **Gfork `GforkColumns` WSL2 (GCC 15.2.0)** | External Rival (WSL2, Same 10M Dataset) | Speedup (`×`) & Notes |
| --- | ---: | ---: | ---: | --- |
| **10M-Row Filter + 8-Group GroupBy** *(160 MB scanned, 4.9M hits, all threads)* | **4.61 ms** 128B `soa` (**34.70 GB/s**, **2.17 B rows/s**) · **4.70 ms** flat `Table` (**34.06 GB/s**) | **5.75–10.40 ms** 128B `soa` (**15.4–27.8 GB/s**) · **7.02–7.32 ms** flat `Table` (**21.8–22.8 GB/s**, **1.43 B rows/s**) | **DuckDB 2.0.1** (in-memory, all threads): **12.57–18.25 ms min** / **14.41–20.69 ms median** (`8.8–12.7 GB/s`) | **2.19–2.60× faster** than DuckDB 2.0.1 min (**2.50–2.95×** vs median) on WSL2; **34.7 GB/s** on Win11 (`par for`, 0 per-chunk heap allocs, zone maps, 128B scalar `GroupTile8`) |
| **Zero-ETL Arrow IPC V5 File Read (200k rows, 3.2 MB raw)** | **1.83–6.01 ms** (`0.54–1.80 GB/s`) | **1.47–3.51 ms** (`0.93–2.23 GB/s`) | **PyArrow 26.0.1** bidirectional verified | 100% bit-exact + `.nullable`-exact round-trip & bidirectional read/write parity (`sample_*.arrow`/`.arrows` ↔ `pyarrow_*.arrow`/`.arrows`) |
| **Zero-ETL Parquet v2 ZSTD Read (200k rows, `392 KiB` vs `3,226 KiB`)** | **8.65 ms** (`379 MB/s` raw, **`8.2×`** Zstd) | **9.71–9.76 ms** (`336–337 MB/s` raw) | **PyArrow 26.0.1 & DuckDB 2.0.1** SQL verified | 100% bidirectional parity across all 9 `ColType`s (incl. `Dec128`/FLBA16, `RLE_DICTIONARY`, Parquet 2.6 `ENC_RLE` bool, nulls, NaN/`-0.0`); **44/44** `phase35a_track2_verify` PASS |

### 8.4 Stage 35B Measured Live GTX 1050 Ti VRAM `GpuColCache`, Warp/Tile Comparator Sorts & DBSP-Lite `#view`/`#query` *(✅ COMPLETE — `bench/gpu/gpu_col_bench.goose`, live GTX 1050 Ti Max-Q `sm_61`, 112 GB/s theoretical GDDR5 peak, 100% `EXACT` parity vs CPU)*

| Workload (Pure Goose `#gpu::kernel`, 64-bit `u64` Sums) | **Measured Kernel Time** | **Effective Bandwidth** | **Throughput** | **vs CPU / DuckDB & Notes** |
| --- | ---: | ---: | ---: | --- |
| **`GPU_Fused_FilterSum_10M`** (10M rows, 64-bit `u64` sum) | **0.833 ms** | **96.00 GB/s** *(85.7% peak GDDR5!)* | **12.00 B rows/s** | Single-pass coalesced grid-stride + SMEM `@monoid` tree (`EXACT` vs CPU) |
| **`GPU_Fused_FilterGroupBy8_10M`** (10M rows, 8 groups, 40-arg launch) | **1.552 ms** | **77.30 GB/s** | **6.44 B rows/s** | **2.97× faster** than Win11 CPU `GforkColumns` (`4.61 ms`), **3.70–4.52×** WSL2 CPU, **8.10–11.76×** DuckDB 2.0.1 (`12.57–18.25 ms`); lifted >32-arg CUDA launch cap + Volta+ ITS `EmitWarpMaskClamp` |
| **`GPU_WarpSort32_4M`** (4M `u32` via `shfl.sync.bfly.b32` + `selp`) | **0.694 ms** | **48.33 GB/s** | **6.04 B elem/s** | Shares Stage 35A `#insert #run sort_simd::emit_gpu_warp_bitonic_stages(32)` comptime stage generator (`EXACT`) |
| **`GPU_TileSort256_4M`** (4M `u32` SMEM `SharedTile` comparator network) | **5.705 ms** | **5.88 GB/s** | **735.2 M elem/s** | Zero-divergence shared-memory 256-elem bitonic tile sort (`EXACT`) |
| **Stage 35B Track 2 DBSP `#view` + `#query` + Non-Voting `WalLearner` + `StaticShardRouter`** | **27/27 PASS** Win + WSL2 | **0% write-quorum tax** | **12/12 Z3 proved** (`0 unknown`) | Abelian group laws proved once by Z3; 0% runtime read-set tracking (`db.subscribe`); frame-aligned >64 KiB `OP_WAL_TAIL` & CRC32C `#bits` VSR wire |

### 8.5 Stage 36C Measured Zero-ETL Parquet/Arrow ↔ Multi-Backend GPU (CUDA + Zero-SDK Vulkan dGPU/UMA) & Pennycook $\Phi$ Showcase *(✅ COMPLETE — `bench/gpu/parquet_gpu_showcase.goose`, 16,777,216-row ZSTD Parquet, 16 × 1M RGs, 25% zero-I/O Statistics RG pruned → 12,582,912 active rows, 100% bit-exact parity `sum=471849903962, hits=6291332` across all 8 engines incl. DuckDB 2.0.1 & PyArrow 26.0.1)*

| Platform / Engine (`SELECT SUM(val), COUNT(*) WHERE val > 50000`) | **Resident Kernel / Scan** | **Effective Bandwidth** | **E2E (incl. Transfer / File)** | **Notes & Portability** |
| --- | ---: | ---: | ---: | --- |
| **Gfork Zero-SDK Vulkan — NVIDIA GTX 1050 Ti** (`MemoryTier.Discrete`, `gpu_bundle`) | **`0.616 ms`** | **`81.71 GB/s`** *(73.0% peak GDDR5!)* | `9.61–11.61 ms` | **3.65× faster** than 12T CPU AVX2; **4% faster** than native CUDA PTX on the same GPU! |
| **Gfork Zero-SDK CUDA — NVIDIA GTX 1050 Ti** (`MemoryTier.Discrete`, `gpu_bundle`) | **`0.642–0.649 ms`** | **`77.53–78.39 GB/s`** | `8.94–12.45 ms` | Same single pure-Goose `gpu_bundle(k_hybrid_filter_sum_u32)` (`<=256` grid-stride blocks, 3 KB D2H) |
| **Gfork Zero-SDK Vulkan — Intel UHD Graphics 630 UMA** (`MemoryTier.UnifiedCoherent`, `gpu_bundle`) | **`3.020–3.213 ms`** | **`15.66–16.67 GB/s`** | **`7.96–9.59 ms`** | Zero-copy UMA (`0x000f` `HOST_CACHED|HOST_COHERENT`) **beats discrete PCIe E2E by 12–23%!** |
| **Gfork CPU AVX2 12T `par for` + Z3 `@monoid(0)`** (`gpu_hybrid::cpu_eval_morsels_u32`) | **`2.252–3.708 ms`** | **`13.58–22.35 GB/s`** | `2.25–3.71 ms` (in-RAM) | 50 ns bypass gate keeps tiny batches (`<16` UMA / `<64` Discrete morsels) strictly on CPU |
| **Gfork Dual-GPU Concurrent** (Intel UHD 630 UMA 20% + GTX 1050 Ti CUDA 80%) | — | — | **`18.00–18.81 ms`** | Simultaneous Vulkan UMA + CUDA dGPU folded via Z3 `@monoid(0)` `agg_add_u64` (bit-exact) |
| **External Rivals (Cold/Warm Disk Parquet → Filter → Sum)** | — | — | **DuckDB 2.0.1 `23.81–25.37 ms`** · **PyArrow 26.0.1 `47.89–51.04 ms`** | 100% bit-exact parity (`sum=471849903962, hits=6291332`); Gfork streaming `DirectIoRing` + zero-I/O Stats prune + single-thread ZSTD decode: `136–149 ms`, plus Arrow IPC V5 summary export (`818 B`, bit-exact) |
| **Pennycook Performance Portability $\Phi(a, p, H)$** (`gpu_hybrid::pennycook_phi`, 4 live platforms) | **Application $\Phi_{\text{app}} = 0.987–0.990$** | **Architectural $\Phi_{\text{arch}} = 0.576–0.673$** | — | Harmonic mean across `{CPU AVX2, CUDA GTX 1050 Ti, Vulkan GTX 1050 Ti, Vulkan Intel UHD 630 UMA}` from **one** verified Goose kernel |

---

## 9. Reproducibility Index (All Benchmark Harnesses in `bench/`)

| Harness Path | Subsystem | Quick Command |
| --- | --- | --- |
| `bench/run_bench.py` (`bench/summary.md`) | 16-benchmark C++ & Safe Rust language suite | `python3 bench/run_bench.py` |
| `bench/fourneau/run_fourneau_zig_wsl.sh` | WSL2 HTTP Dragrace + Conduit vs `fourneau-zig` | `GOOSE_BIN=/home/dadhi/fourneau_goose30 WARMUP=2s DURATION=5s bash bench/fourneau/run_fourneau_zig_wsl.sh` |
| `bench/fourneau/compare.goose` | Windows 11 4w IOCP vs legacy `WSAPoll` | `goose run bench/fourneau/compare.goose -- --scale 2 --full-verify` |
| `bench/compile_cost.goose` | Cold/warm compiler throughput & Peak RSS | `goose run bench/compile_cost.goose -- --telemetry` |
| `goose dev --bench-edit <file>` | Resident Dev single-function edit latency | `goose dev --bench-edit tools/tla/tlc.goose` |
| `bench/gpu/bench_gpu.goose` & `gpu_bfs_bench.goose` | Live GTX 1050 Ti SAXPY, Mandelbrot, `@monoid` Reduce & GPU Exact BFS | `goose build --release bench/gpu/gpu_bfs_bench.goose -o gpu_bfs_bench && ./gpu_bfs_bench` |
| `bench/cli/compare.goose` & `run_cli_bench_wsl.sh` | Pure-Goose `ggrep`/`gfd`/`gdu`/`gjq`/`gawk` vs fastest Rust/C/Go rivals | `goose run bench/cli/compare.goose` · `RUNS=5 bash bench/cli/run_cli_bench_wsl.sh` |
| `bench/gfork_kv/` *(Stage 34B)* | `GforkKV` embedded YCSB (vs LMDB/RocksDB) & networked `memtier` (vs Valkey/Dragonfly/Garnet/NATS) | `goose run bench/gfork_kv/compare.goose` |
| `bench/phase35a_columns_bench.goose` *(Stage 35A)* | Tier B SIMD `compact`/`sort_simd`, `@monoid` 4× ILP, 10M-row `GforkColumns` vs DuckDB 2.0.1, Parquet v2 & Arrow IPC | `goose build --release --cpu=native --lto=thin -o bench35a bench/phase35a_columns_bench.goose && ./bench35a` |
| `bench/gpu/gpu_col_bench.goose` *(Stage 35B)* | Live GTX 1050 Ti VRAM `GpuColCache` 10M Filter+Sum / Filter+GroupBy8 + 4M WarpSort32 / TileSort256 | `goose build --release bench/gpu/gpu_col_bench.goose -o gpu_col_bench && ./gpu_col_bench` |
| `bench/gpu/parquet_gpu_showcase.goose` *(Stage 36C)* | Zero-ETL 16.78M-row ZSTD Parquet ↔ CUDA + Zero-SDK Vulkan (GTX 1050 Ti + Intel UHD 630 UMA) + Dual-GPU + Pennycook $\Phi$ vs DuckDB/PyArrow | `goose build --release bench/gpu/parquet_gpu_showcase.goose -o pq_gpu && ./pq_gpu` |
| `bench/twelve_dollar/run_k6_wsl.sh` *(Stage 35C / 37C)* | Quarantined 1-vCPU `$12 Server Challenge` `k6` showdown (`io_ring` v2 + `sole_writer` + `#bits` mmap SQLite B-tree/WAL + `HmacSha256Key`) | `bash bench/twelve_dollar/run_k6_wsl.sh` |
| `bench/tla/tla_bench.goose` *(Stage 37C Wave 3B)* | TLA+ interpreter (`tlc`) + Tier-2 (`tla2goose`) throughput suite w/ `prof.goose --baseline` | `goose build --release --cpu=native -o tla_bench bench/tla/tla_bench.goose && ./tla_bench` |
| `bench/plb/`, `bench/plb2/`, `bench/bddicken/`, `bench/kostya*` | Upstream cross-language microbenchmarks | See individual directory `README.md` |

---

## 10. Phase 37-Close Measured Refresh & Before/After Deltas (`--release --cpu=native`, Quiet Serial Runs)

Measured after landing all Phase 37 tracks (`37A`, `37B`, `37C` BEDD/Dogfoods, `37C-Perf`, `37C-GPU`, `37C-Perf-2` Waves 1–3B, `37C-Perf-3` + `3B`) on Windows 11 (Clang 23.1.3) and WSL2 Ubuntu 26.04 Linux (GCC 15.2.0, native ext4 for `$12 Server`, CLI, and Parquet):

| Subsystem / Workload | Pre-Phase-37 Baseline | Phase-37-Close Measured | Delta (`×` / `%`) | Why |
| --- | ---: | ---: | ---: | --- |
| **`$12 Server Challenge` (1 vCPU `k6`, 256 VUs, 10s)** | `34,683 req/s` (`p50=5.74 / p99=27.78 ms`, `1.18×` top-3) | **`42,471 req/s`** (`100.00%` 424,848/424,848, **`p50=4.10 / p95=15.16 / p99=24.39 ms`**, `86.4 MiB` RSS) | **`+22.5%` (`1.22×`)** · **`1.45×`** top-3 tie (`-28.6%` p50, `-12.2%` p99) | `sole_writer` `notify_commit` (0 `stat(2)`/GET), zero-copy page view, `MADV_WILLNEED`, 2-tier lazy TX pool, compact 1-arg cold traps |
| **`vsimd::fma_f32x8` AVX2+FMA** (`65k f32`) | Scalar `a*b+c`: `13.15 GB/s` | Win: **`52.43 GB/s`** · WSL2: **`52.08 GB/s`** | **`3.99×` Win / `3.96×` WSL2** | `GS_TGT_AVX2_FMA` (`_mm256_fmadd_ps`) bypassing `#pragma fp contract(off)`; `goose asm` confirms `vfmadd*` |
| **`GforkColumns::filter_score_agg_f32`** (`65k f32`) | — *(new in 37C-Perf-3)* | Win: **`57.83 GB/s`** · WSL2: **`66.09 GB/s`** | — | Branchless AVX2 `fma_f32x8` + `cmplt` + `blendv` |
| **`T-MAC` 4-bit Nibble-LUT GEMV** (`64 KiB` packed = 128k weights) | — *(new in 37C-Perf-3)* | Win Clang: **`17.25 GB/s`** (**`34.5 B 4-bit weights/s`**) | — | Pure-Goose `pshufb` + `shr4_u8x32` + `cvtepi8_i16x16` + `add_i16x16` |
| **`GforkRecords::filter_score_soa`** (`65k` rows, Top-16) | — *(new in 37C-Perf-3)* | Win: **`8.63 GB/s`** · WSL2: **`5.90 GB/s`** | — | Single-pass AVX2 `fma_f32x8` + `argtopk_desc` (0 intermediate selection arrays) |
| **`blake3` 64 KiB / 4 KiB** | Win: `481 MB/s` · WSL2: `1,014–1,196 MB/s` | Win: **`638 MB/s`** (`64K`) / **`465 MB/s`** (`4K`) · WSL2: **`1,107 MB/s`** (`64K`) / **`719 MB/s`** (`4K`) | **`+32.7%` Win 64K** | Inlined 8-way `compress_block_8x` + new 4-way 4 KiB `hash_4_chunks_simd` |
| **Pure-Goose Codecs** (`lz4`/`gzip`/`zstd`/`brotli` JSON) | — | Win: `lz4` **`1.14 GB/s`**, `gzip` **`931 MB/s`**, `zstd` **`621 MB/s`**, `brotli` **`330 MB/s`** · WSL2: `928 / 936 / 602 / 293 MB/s` | — | Rolling 64 KiB `lz4` slack + `wildcopy8`, 11-bit `gzip` LUT, `zstd` `store_le32`, comptime `brotli` LUT |
| **Live GTX 1050 Ti `GPU_Fused_FilterGroupBy8_10M`** | `1.552 ms` (`77.30 GB/s`, 6.44 B rows/s) | **`1.388 ms`** (**`86.44 GB/s`**, **`7.20 B rows/s`**, 40 args EXACT) | **`+11.8%` (`1.12×`)** | Track 37C-GPU `warp_shfl_xor` 1-barrier cut + PTX `ld.global.nc.` |
| **Zero-ETL 16.78M ZSTD Parquet → Filter+Sum / GroupBy** | Win streaming: `136–149 ms` | Win streaming (`parquet_par`): **`93.75 ms`** · WSL2 ext4 streaming: **`127.59 ms`** (DuckDB `15.97 ms` ext4 / `26.40 ms` Win) · **Fused `parquet_par::filter_groupby_u32_chunks`** (256 RGs / 524k ZSTD): **`6.91 ms`** (**`75.9M rows/s`**) · Vulkan GTX 1050 Ti **`0.612 ms` (`82.29 GB/s`)** · Intel UHD 630 UMA E2E **`8.14 ms`** | **`1.45–1.59×`** Win Parquet speedup · Pennycook $\Phi_{\text{app}} = 0.987$ Win / `1.000` WSL2 | Multi-RG `thread_spawn` ZSTD decode + fused `<=1 KiB` worker GroupTile + `VkPassSlot[8]` + zero-copy `GpuSharedRo<T>` |
| **`GforkColumns` & `GforkKV` Refresh** | `compact_u32`: `11.92 GB/s` Win · `@monoid`: `46.1–48.0 GB/s` · Arrow `1.83–6.01 ms` | `compact_u32`: **`13.04 GB/s`** Win (`+9.4%`) / **`18.72 GB/s` (`18.68×`)** WSL2 · `@monoid 4x`: **`49.49 GB/s`** Win · Arrow 200k: **`1.55 ms` (`2.11 GB/s`)** Win / **`1.50 ms` (`2.19 GB/s`)** WSL2 · `GforkKV` `hot_get` **`61.1×` SQLite** Win, `wire_bits_p16` **`1.73–1.98×` RESP3**, `range64` **`ipc=3.72`** | **`+9.4%`** Win `compact` · **`1.18–3.88×`** Arrow IPC | 1-copy Arrow IPC, 3-stage AMAC `kv_mget_indices`, 2-level ordered index, `#align(128)` `GroupTile64` |
| **`bench/tla/tla_bench.goose` (Tier-2 Compiled)** | `addressed_queues`: `159 ms` | Win / WSL2: `fourneau_conn` **`252.2 / 233.5 ms` (`3.23 / 3.49M gen/s`)**, `addressed_queues` **`155.7 / 146.8 ms`**, `http2_conn` **`10.75 / 8.35 ms`** | **`+8.3%`** WSL2 `addressed_queues` | 16-ahead batched `prefetch_read`, Lemire fastrange shards, small-int LUT |
| **Pure-Goose CLI Refresh (WSL2 ext4, 0-diff)** | `gjq -r '.name'`: `37.88 ms` · `ggrep -z .gz/.zst`: `14.48 / 28.74 ms` | **`gjq -r '.name'` `33.97 ms` (`15.54× jaq`, `11.25× jq`, `25.25× gojq`)** · **`ggrep -z .gz` `13.69 ms` (`2.34× rg -z`)**, **`.zst` `26.43 ms`** · **`gfd` `7.76 ms` (`1.72× fd`)** · **`gdu` `16.74 ms` (`4.45× du`, `82 KiB`)** *(honest regression noted: `ggrep` flat 640-file literal `43.47 ms` due to 1-file-per-msg pull stealing; tracked for batch-seed fix)* | **`+11.5%`** `gjq`, **`+5.8–8.7%`** `ggrep -z`, **`+22%`** `gfd` vs `fd` | Strict iterative `fast_skip_value`, `wildcopy8`, `gzip` 11-bit LUT, `openat` FD-chaining |
| **`goose dev --bench-edit tools/tla/tlc.goose`** | Win NTFS `scan=33.7 ms` | Win NTFS **`scan=13.2 ms`** (`ptc=0.2, cg=0.5 ms`) · WSL2 **`37.8 ms`** (`80.25×` vs cold; `ptc=0.2, cg=0.7, cc=8.4, link=8.9 ms`) | **`2.55×` faster Win NTFS scan** | Windows `ReadDirectoryChangesW` watcher + compact 1-arg traps |
