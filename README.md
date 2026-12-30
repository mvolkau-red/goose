<p align="center">
  <a href="docs/logo/gfork_icon.png">
    <img src="docs/logo/gfork_icon_mini.png" alt="Gfork — Goose with a fork" width="160">
  </a>
</p>

<h1 align="center">Gfork — The Goose Programming Language Fork</h1>

<p align="center">
  <strong>Zero-heap systems performance meets 98/2 compile-time verification, internalized TLA+, zero-SDK GPU compute, completion I/O, and batteries-included storage &amp; CLI tooling — with <code>0</code> new reserved keywords.</strong>
</p>

<p align="center">
  <a href="docs/goose_readme.md"><strong>Original Goose README</strong></a> ·
  <a href="#roadmap-status-in-progress-53c--planned-54">Live Roadmap Status</a> ·
  <a href="docs/gfork_capability_matrix.md">Capability Matrix</a> ·
  <a href="docs/benchmarks.md">Benchmarks</a> ·
  <a href="docs/gfork_syntax_and_dx.md">Syntax &amp; DX</a> ·
  <a href="docs/gfork_verification_and_formal.md">Verification &amp; Formal</a> ·
  <a href="docs/gfork_tla_adoption_guide.md">TLA+ Guide</a> ·
  <a href="docs/agents.md">Agent Guide</a> ·
  <a href="docs/index.md">All Docs</a>
</p>

> **About this fork**: **Gfork** is the active fork of [aardappel/goose](https://github.com/aardappel/goose) developed on branch `fork` ([PR #1](https://github.com/mvolkau-red/goose/pull/1)), synced **`0` commits behind** upstream `master` (`939062aa`).
> Looking for the core Goose language tour, data-stack memory model, relative references, and upstream background? Read the **[Original Upstream Goose README](docs/goose_readme.md)** (verbatim from `aardappel/goose`).
>
> **Live SDLC Snapshot** (`HEAD bf97cfb6`, synced via `gmem sdlc` / `lesson_live_readme_sync` on merges & phase closes): Phases `0` & `11–53B` + `8` Stage `53C` tickets are **✅ Live & Verified** (`68 DONE`); `1` ticket is **🟡 In Progress** (`53C-SCENARIO-SINGULARITY`); `21` Stage `53C` tickets are **🟡 Queued / Partial**; Phase `54+` (`54A–54D`) is **🗺️ Planned / Trigger-Gated (Not Yet Implemented)**.

**Status Legend**: **✅ Live** (shipped & verified on `fork`) · **🟡 In Progress / Partial** (active Stage `53C` work or contracted queue) · **🗺️ Planned** (Phase `54+` trigger-gated horizon — *not yet implemented*)

---

## Gfork Features & Additions (Front & Center)

Gfork preserves 100% of upstream Goose's zero-heap, zero-GC, zero-lifetime-annotation memory model while adding **0 new reserved keywords** (`45` total), a strict **4-sigil split** (`#` comptime/codegen/GPU, `@` verification/specs only, `$` interpolation/templates, `const` immutability), **`93` top-level (`108` total) `stdlib/` modules**, **`15` pure-Goose `gfork_*` domain packages** (`21` packages total), **`6` standalone agent/Unix CLIs**, and **`17` verification & ops tools**.

| Pillar | Status | What Gfork Adds Over Upstream Goose *(Live vs. Active `53C`)* | Key Entry Points & Docs |
| :--- | :---: | :--- | :--- |
| **Compiler, Build & DX Velocity** | ✅ Core Live<br>🟡 `53C` Active | **Live**: 17-TU modular C++ self-build + PCH (`2.2×` clean, `7–93×` incremental); TinyCC JIT TLS (`goose run` executes `thread_fn` & `par for` in-process); sharded parallel C emission + CAS shard PCH + BLAKE3-256 CAS (`goose store`); auto-ThinLTO `--release`, `--fast`, `--profile checked` & hybrid `--cc cppgm`; resident `goose dev` w/ POSIX `DevDirWatcher` + overlapped handoff; fast linker auto-detect (`mold` → `wild` → `lld`); Mach-O `LC_CODE_SIGNATURE` repair (`53C-MATH-NOERRNO`); `#!` cached scripts; `goose explain`, `goose fix --codemod`, `goose query`.<br>**Partial (`53C`)**: cross-ABI/repro (`53C-ABI-REPRO-DETERMINISM`), relational TVAL (`53C-RELATIONAL-TVAL`), Day-1 DX & repo diet (`53C-DAY1-DX-AND-REPO-DIET`). | [`docs/gfork_cli_flags.md`](docs/gfork_cli_flags.md)<br>[`docs/fork_changes.md`](docs/fork_changes.md)<br>[`docs/design/build_performance.md`](docs/design/build_performance.md) |
| **98/2 Formal Verification & Z3 Proofs** | ✅ Core Live<br>🟡 `53C` Active | **Live**: Z3 bitvector contracts (`requires`/`ensures`/loop `invariant`, Spacer CHC, `QF_LRA`, vacuity & `--contracts-mutate`); `goose check --verdict=full` (`VerdictManifest`) + `verify_claims.goose`; algebraic laws (`@law::*`, `@monoid`, `@associative`, `@commutative`); `sealed` invariants & 0-byte witnesses; `--audit-policy` FFI/effect perimeter; Ed25519 + DICE* `.note.gfork.cert` & DSSE/SLSA `evidence_bundle.goose`; `goose sdlc verify`; `SecretTaint`, `secret::scan_leak` & Bidi guards.<br>**In Progress / Partial (`53C`)**: `@spec::scenario` singularity (`53C-SCENARIO-SINGULARITY` *active*), P0 verification honesty (`53C-VERIF-HONESTY-P0`), DST/law synergy (`53C-DST-LAW-SYNERGY`), CI selftest/matrix/zero-orphan gate (`53C-VERIF-CI-DOGFOOD`), p99.9 soundness hardening (`53C-VERIF-P999-SOUNDS`), compiler regimes & `VERIFIER_EPOCH` (`53C-REGIMES-EPOCH-IMMUNE`). | [`docs/gfork_verification_and_formal.md`](docs/gfork_verification_and_formal.md)<br>[`tools/verify_claims.goose`](tools/verify_claims.goose)<br>[`tools/sdlc_verify.goose`](tools/sdlc_verify.goose)<br>[`tools/evidence_bundle.goose`](tools/evidence_bundle.goose) |
| **Comptime Metaprogramming & DSLs** | ✅ Live | **Live**: Jai-style `#run`, `#insert #run`, `#check #run`, `#import_file`, and Stage 1–3 whole-program `GFTBLv1` reflection (22 tables); progressive `#platform web\|bench` & `app::wire`; declarative `#record`, `#policy`, `#migrate`, `#view`, `#query`, `#sm::machine`; tagged multi-line DSLs (`#html"""..."""`, `sql"""..."""`, symbol-checked `#doc"""..."""`); unified O(1) `StrPat` / `#bits` / 6-site destructuring pattern matching. | [`docs/gfork_comptime.md`](docs/gfork_comptime.md)<br>[`docs/gfork_pattern_matching.md`](docs/gfork_pattern_matching.md)<br>[`docs/gfork_syntax_and_dx.md`](docs/gfork_syntax_and_dx.md) |
| **Internalized TLA+ Toolchain (`gfork-tla-v1.0`)** | ✅ Core Live<br>🟡 `53C` Active | **Live**: Zero-JVM, 24-verb `goose tla` suite (`init`, `review`, `audit`, `check`, `prove`, `shrink`, `mutate`, `eval`, `step`, `blame`, `reach`, `sweep`, `trace`, `imdp`, `infer-types`, `repl`, `dap`, `studio`, `lsp`, `gen-tests`, `gpu-arena`, `diff-tlc`, `graph`, `lift`); parallel `tlc` + `tla2goose` + `Endive`/`Basilisk` unbounded-$N$ synthesis (`23–216 ms`) + `QD-Hunt` + Prolog/JITI + `PAC`-backed `\EE` + full 2-clause Lamport `F -+-> G` + 5-Layer Soundness Fortress (`oracle_denot`, `FuzzTLA`, 19 `docs/design/*.tla` specs).<br>**Partial (`53C`)**: TLX auto-sym/1-WL & `stlaplus`/`warpspec` speedups (`53C-TLA-FIX-TURBO`); `--profile tla` release tarball (`53C`). *(`54C` DBM/CTMC/IMDP/SoA-SMT: 🗺️ Planned.)* | [`docs/gfork_tla_adoption_guide.md`](docs/gfork_tla_adoption_guide.md)<br>[`packages/gfork_tla/`](packages/gfork_tla/)<br>[`tools/tla/`](tools/tla/) |
| **Zero-SDK Portable GPU Compute** | ✅ Core Live<br>🟡 `53C` Active | **Live**: `#gpu::kernel` compiling pure Goose directly to CUDA PTX 6.0, Vulkan SPIR-V 1.3 (`vk_rt` dynamic loader, 0 SDK headers), and WebGPU WGSL; static Z3/BCE `abortfree`, race-free `ParCheck`, `checks::gpu_abi_layout`, and `dp4a_s32`; UMA zero-copy `HostView<T>`; adaptive 3-tier GPU Exact BFS v2 (`Quotient32BTable` `5.69 B/st`, `GpuTreeDb2L`, resident `GpuBfsArena` + `TSTS2`); `gpu_col` VRAM analytics (`96 GB/s`); `gpu_hybrid` CPU+GPU work-stealing; `gpu_vopr`.<br>**Partial (`53C`)**: CUDA/Vulkan WDDM VRAM sub-pool (`53C`) & `2×u32` GPU 64-bit transplant (`53C-CROSS-PILLAR-TRANSPLANTS`). *(`54B` packed upload/retire `gpu_col`, SDF & Meshlet VisBuf: 🗺️ Planned.)* | [`docs/gfork_gpu.md`](docs/gfork_gpu.md)<br>[`stdlib/gpu.goose`](stdlib/gpu.goose)<br>[`stdlib/gpu_bfs.goose`](stdlib/gpu_bfs.goose)<br>[`packages/cuda_rt/`](packages/cuda_rt/) · [`packages/vk_rt/`](packages/vk_rt/) |
| **Web, Completion I/O & Security** | ✅ Core Live<br>🟡 `53C` Active | **Live**: Unified `io_ring` proactor (`io_uring` `SINGLE_ISSUER\|DEFER_TASKRUN` + multishot `PBUF_RING` / Windows IOCP / `epoll` / `kqueue`); thread-per-core `web_rt` with HTTP/1.1, HTTP/2 (`h2c`/ALPN), WebSocket client/server, Datastar `sse::SharedStream`, form/multipart, `dotenv`, 3-tier `zstd`/`br`/`gzip`; TLS 1.3 kTLS + mTLS/SPIFFE + FAPI 2.0 DPoP/OIDC BFF; WireLab M1–M9 hardening; `HmacSha256Key`, `ML-KEM-768`, 8-primitive `dudect` CT gates (`53C-SEC-VERIFY`).<br>**Partial (`53C`)**: multi-param route trie, BDD `#policy` & zero-tax web obs (`53C-WEB-PE-HYGIENE-V2`); HTTP/H2 smuggling, zip/JSON bombs & Dolev-Yao TLA+ (`53C-SEC-HTTP-JSON-BOMB-DY`); pure-Goose CDP/Visual-VOPR engine (`53C-GOOSE-WRIGHT`). *(`54A` Landlock/seccomp & HW AEAD: 🗺️ Planned.)* | [`stdlib/web_rt.goose`](stdlib/web_rt.goose)<br>[`stdlib/io_ring.goose`](stdlib/io_ring.goose)<br>[`packages/http_io/`](packages/http_io/)<br>[`packages/tls_crypto/`](packages/tls_crypto/) |
| **Verified Storage, OLTP, OLAP & Lakehouse** | ✅ Core Live<br>🟡 `53C` Active | **Live**: `gfork_core` (`O_DIRECT` A/B WAL + BLAKE3 Cold + OOB blobs + S3 CoW DR & Diskless `s3_log`); `gfork_kv` (SIMD SwissTable + `SimdBTree16` + OCC); `gfork_records` (`#record`/`#policy`/`#migrate` + DBSP `#view` + `#query` Adaptive Free Join); `gfork_columns` + `gfork_pack` (`BitPackedSoA`, `FastLanes`, `EliasFano`, `FSST`, `ALP`, Barrett `rANS4`); Apache Parquet v2 & Arrow IPC V5 (`12/12` vs PyArrow & DuckDB); Hive/Delta/Postgres-TLS relays; `gfork_ledger`; `PropGraph` Cold-CSR + JITI + ReBAC + JTMS (`53C-GRAPH-JTMS-V3`).<br>**Partial (`53C`)**: Cold NVMe `QD=4` read pipeline (`53C-IO-READ-PIPELINE`) & dormant SIMD/Parquet harvest (`53C-PERF-ON-FLOOR`). *(`54B` zero-copy Arrow C, Egglog Datalog & Blocked SOAC: 🗺️ Planned.)* | [`docs/gfork_capability_matrix.md`](docs/gfork_capability_matrix.md)<br>[`stdlib/gfork_core.goose`](stdlib/gfork_core.goose)<br>[`stdlib/gfork_columns.goose`](stdlib/gfork_columns.goose)<br>[`packages/gfork_pack/`](packages/gfork_pack/) · [`packages/gfork_ledger/`](packages/gfork_ledger/) |
| **Consensus, Streaming, DST & Prod Replay** | ✅ Core Live<br>🟡 `53C` Active | **Live**: `gfork_vsr` (1×-write VSR + zero-trust mTLS + `WalLearner` + `StaticShardRouter`); `gfork_stream` (durable WAL topics, competing leases, DLQ, NATS/MQTT/Pandaproxy relays); `gfork_crdt` (8 Z3-proved δ-CRDT families + `EscrowCounter`); `#sm::machine` + `flow::p()` durable Sagas; `gfork_search` (1-bit/4-bit RaBitQ + BM25 + S3 cold tier); `goose sim` VOPR 2.0 + `elle` + Porcupine `linearize` + causal shrink (`53C-CAUSAL-CEX-V2`); `replay.goose`; `upgrade_check.goose`; `dr_gameday.goose`.<br>**Partial (`53C`)**: radius-sorted 32-vec shells (`53C-SEARCH-SHELLS`) & fused `demo8–demo10` (`53C-FUSED-EXAMPLES`). *(`54B` K-progress/lockdep & consensus elision: 🗺️ Planned.)* | [`packages/gfork_cluster/`](packages/gfork_cluster/)<br>[`packages/gfork_crdt/`](packages/gfork_crdt/)<br>[`packages/gfork_search/`](packages/gfork_search/)<br>[`tools/replay.goose`](tools/replay.goose) · [`tools/upgrade_check.goose`](tools/upgrade_check.goose) |
| **SIMD, Codecs & Mechanical Sympathy** | ✅ Core Live<br>🟡 `53C` Active | **Live**: Portable `vsimd` (AVX2/NEON/WASM128), `swar`, `sort_simd`, auto 4× `@monoid` ILP; pure-Goose `blake3` (`4.00 GB/s`), `zstd`, `gzip`, `brotli`, `lz4`, $O(N)$-seek `tar_util` (`53C-TAR-SEEK`), AVX2+`clmul64` `json`/`csv`/`regex` Teddy; `metal_probe.goose`; `sympathy.goose`; `tune.goose` 4-tier proof-carrying superoptimizer (`gfork_opt`, `gfork_prism`, `gfork_evolve`, `gfork_ml`).<br>**Partial (`53C`)**: zero-DOM `json::Tape` + parallel NDJSON (`53C-JSON-TAPE`), universal `gfork.oracle.v1` superopt (`53C-EXTERNAL-TUNE`), dormant codec/SIMD harvest (`53C-PERF-ON-FLOOR`). *(`54A-ZSTD-PARITY` dynamic-FSE encoder: 🗺️ Planned.)* | [`docs/recipes/mechanical_sympathy_verification.md`](docs/recipes/mechanical_sympathy_verification.md)<br>[`docs/recipes/verified_program_superopt.md`](docs/recipes/verified_program_superopt.md)<br>[`tools/sympathy.goose`](tools/sympathy.goose) · [`tools/tune.goose`](tools/tune.goose) |
| **Polyglot FFI, Browser OPFS & Agent CLI Suite** | ✅ Core Live<br>🟡 `53C` Active | **Live**: Hosted `--shared --flat-c-abi --symbol-prefix` + `goose bindgen` for **6 SDKs** (C#/.NET, JDK 22+ Panama, Python PyCapsule/PyArrow, TS/WASM/Bun, Go `purego`, Rust/C11/Zig) + `0x474B`/RESP2/3 + Polyglot Formal Oracle; browser `OpfsBlockDev` (`30–167×` IndexedDB); **`6` standalone pure-Goose CLIs** (`gmem`, `ggrep`, `gfd`, `gdu`, `gjq`, `gawk` — streaming & honest perf closure in `53C-CLI-HONEST-PERF`) + `goose init --agentic`.<br>**Partial (`53C`)**: zero-copy parallel NDJSON `gjq` (`53C-JSON-TAPE`) & 565-binding cross-ABI checker (`53C-ABI-REPRO-DETERMINISM`). *(`54A-GFD-TREE-META-PARKED`: 🗺️ Planned.)* | [`docs/gfork_polyglot_interop.md`](docs/gfork_polyglot_interop.md)<br>[`docs/gfork_cli_suite.md`](docs/gfork_cli_suite.md)<br>[`packages/gfork_bridge/`](packages/gfork_bridge/) · [`packages/gfork_mem/`](packages/gfork_mem/) |

---

## Roadmap Status: In-Progress (`53C`) & Planned (`54+`)

> Source of truth: [`.gfork/sdlc.jsonl`](.gfork/sdlc.jsonl) (`gmem sdlc status`) and [`docs/design/future_plan_phases52_plus.md`](docs/design/future_plan_phases52_plus.md). This table is kept live by the SDLC workflow on every ticket merge and phase close.

| Stage / Track | Status | Tickets & Scope |
| :--- | :---: | :--- |
| **Stage `53C` — Active Now** | 🟡 In Progress (`CLAIMED`) | **`53C-SCENARIO-SINGULARITY`**: Executable `@spec::scenario` singularity, zero-C++ auto-discovery, closed-loop flywheel, and Spec/TLA+/external-repo seams. |
| **Stage `53C` — Compiler, Verification & CI Queue** | 🟡 Partial / Not Yet Implemented (`9` tickets) | **`53C-VERIF-HONESTY-P0`** (P0 soundness & false-green compliance closure) · **`53C-DST-LAW-SYNERGY`** (PCT(d) + `vopr_multiverse` & `@law::*` auto-scenarios) · **`53C-DAY1-DX-AND-REPO-DIET`** (Day-1 `goose init --agentic` DX & `-4` `stdlib` diet) · **`53C-VERIF-CI-DOGFOOD`** (CI selftest/matrix/zero-orphan gate & mid-ISA sweep) · **`53C-VERIF-P999-SOUNDS`** (6 p99.9 soundness escapes + Z3 bit-field proofs) · **`53C-ABI-REPRO-DETERMINISM`** (565-binding cross-ABI & bit-for-bit repro) · **`53C-RELATIONAL-TVAL`** (compiler relational TVAL, sandboxed fuzz, DBSP checks) · **`53C-REGIMES-EPOCH-IMMUNE`** (cone-filtered wake, compiler regimes, `VERIFIER_EPOCH`) · **`53C`** (CI/19-examples closure, `--profile tla` + PGO/ThinLTO `goose` release, WDDM VRAM sub-pool, quiet re-bench, doc fences & `check-exe`). |
| **Stage `53C` — Perf, JSON, Storage & Benchmarks Queue** | 🟡 Partial / Not Yet Implemented (`7` tickets) | **`53C-JSON-TAPE`** (zero-DOM `json::Tape`, `decode_tape<T>`, parallel NDJSON `gjq`) · **`53C-PERF-ON-FLOOR`** (dormant 2–8× SIMD/codec/Parquet harvest) · **`53C-IO-READ-PIPELINE`** (Cold NVMe `QD=4` async read pipeline) · **`53C-SEARCH-SHELLS`** (`GforkSearch` radius-sorted 32-vec shells) · **`53C-CROSS-PILLAR-TRANSPLANTS`** (`2×u32` GPU 64-bit, lineage, span budget, GF2 CRC) · **`53C-EXTERNAL-TUNE`** (`gfork.oracle.v1` superopt/threshold engine & B-C-B cold judge) · **`53C-BENCH-REAVAL-RIVALS`** (anti-bench-tricking rival suites: TLA+, Datalog/SQL, Ledger, Interop, Verif-ML). |
| **Stage `53C` — Web, Security, TLA+, Browser & Examples Queue** | 🟡 Partial / Not Yet Implemented (`5` tickets) | **`53C-WEB-PE-HYGIENE-V2`** (multi-param route trie, `regex::bake` skip PE, BDD `#policy`, auto-`safe_url`, zero-tax web obs) · **`53C-SEC-HTTP-JSON-BOMB-DY`** (HTTP/H2 smuggling, zip/JSON bombs, nested JWT dup-keys, Dolev-Yao TLA+) · **`53C-TLA-FIX-TURBO`** (TLA+ parity, Hillel promises, TLX auto-sym/1-WL, `stlaplus`/`warpspec` speedups) · **`53C-GOOSE-WRIGHT`** (pure-Goose CDP Chrome/Lightpanda + pixel Visual-VOPR engine) · **`53C-FUSED-EXAMPLES`** (`demo8–demo10` full tool-coverage fused examples + real-TCP `demo3`). |
| **Track `54A` — Silicon, Confinement & Runtime Frontier** | 🗺️ Planned *(Not Yet Implemented)* | Strictly trigger-gated (`7` tickets + `54-PLUS`): **`54A-CAP-CONFINEMENT-STACK`** (Landlock/`io_uring`/seccomp) · **`54A-HW-CRYPTO-AEAD`** (SHA-NI, keyed AES-NI hash, 1-pass NT+AEAD) · **`54A-ASM-CT-MEM-EXTERN`** · **`54A-SIMPLEX-RV-DRIFT`** · **`54A-WEAKMEM-GPU-ATOMICS-GENMC`** · **`54A-ZSTD-PARITY`** (dynamic-FSE encoder) · **`54A-GFD-TREE-META-PARKED`** · plus `mpsc_slot_ring64`, `async_dns_udp`, `wasm_freestanding_strip`, `riblt_send_zc_splice`, `gfni`/`avx_vnni`. |
| **Track `54B` — Compound Data, ML, Consensus & Graphics** | 🗺️ Planned *(Not Yet Implemented)* | Strictly trigger-gated (`10` tickets + `54-PLUS`): **`54B-ARROW-C-ZEROCOPY-AND-MEMSTORE-COMPACT`** · **`54B-DATALOG-EGGLOG-V3`** · **`54B-GPU-PACKED-UPLOAD-AND-RETIRE-GPUCOL`** · **`54B-BLOCKED-SOAC`** · **`54B-UNSLOP-CALM-CLP-V2`** · **`54B-PROGRESS-LOCKDEP-ROLLUP`** · **`54B-META-TUNER`** · **`54B-MHC-TRM-LOOP`** · **`54B-TITANS-FASTWEIGHT`** · **`54B-SDF-GFX`** · **`54B-GFX-MESHLET-VISBUF`** · plus `geo_elastic_consensus_elision`, `crown_adaptive_db`/`sdlc_adaptive_routing`, `gfork_img`/`gfork_media`, `pq_slh_dsa`. |
| **Track `54C` — Formal & Symbolic Accelerators** | 🗺️ Planned *(Not Yet Implemented)* | Strictly trigger-gated (`8` tickets): **`54C-PRISM-CTMC-IMDP`** · **`54C-TLA-DBM-REALTIME`** · **`54C-TLA-PROVE-SOA-ENDIVE`** · **`54C-TLA-STUDIO-MBT-REALS`** · **`54C-TLA-AGENT-ORACLE-DX`** · **`54C-TLA-CORPUS-PARETO`** · **`54C-TLA-DISKFP-TLAPS-EPR`** · **`54C-TLA-TRACE-V3-SMC`** · plus CPU Saturation MDD, ByMC Cutoffs, GPU E-Graph. |
| **Track `54D` — Parked Compiler & Upstream PR Queue** | 🗺️ Planned *(Not Yet Implemented)* | Strictly trigger-gated: `z3_par_injectivity`, GPU `float2/3/4` SROA & AoS POD SSBO/UBO, clean Principle #9 upstream PRs to `aardappel/goose`, and `libcppgm_lowir.a` backend evaluation. |

*Already merged in Stage `53C` (**✅ Live**): `53C-UPSTREAM-SYNC`, `53C-TAR-SEEK`, `53C-CAUSAL-CEX-V2`, `53C-GRAPH-JTMS-V3`, `53C-WEB-BATTERIES`, `53C-CLI-HONEST-PERF`, `53C-SEC-VERIFY`, `53C-MATH-NOERRNO`.*

---

## Headline Verified Numbers

Full cross-subsystem tables, methodology, rival versions, and hardware specs live in **[`docs/benchmarks.md`](docs/benchmarks.md)** (plus upstream's 16-benchmark C++/Rust suite in [`bench/summary.md`](bench/summary.md) & [`bench/results.md`](bench/results.md)).
*Freshness note: cross-subsystem headline numbers below reflect verified Phase `51–53B` quiet baselines; full Stage `53C` cross-platform quiet re-benchmarking is tracked in `53C` & `53C-BENCH-REAVAL-RIVALS`.*

| Benchmark / Domain | Gfork Result | Comparison / Proof |
| :--- | :--- | :--- |
| **Core 16-Benchmark Language Suite** | **3.51–3.54×** vs idiomatic C++ · **1.24–1.26×** vs expert C++ · **1.13–1.19×** vs safe Rust | `1.25–1.95×` less peak RAM, 0 GC, 0 heap ([`bench/summary.md`](bench/summary.md)) |
| **Web Stack (`io_ring` v2 + `web_rt`)** | **331k req/s** H1 · **532k req/s** h2c · **475k req/s** TLS 1.3+H2 kTLS · **42.5k req/s** 1-vCPU `$12 Server` | **1.09–1.97×** vs `fourneau-zig`; **1.45×** vs `$12 Server` top-3 tie at `8–13×` less RAM |
| **Columnar OLAP (`GforkColumns` + `gfork_pack` + GPU)** | **21.9 B rows/s** `BitPackedSoA` · **54.6 GB/s** `FastLanes` · **96.0 GB/s** GTX 1050 Ti `gpu_col` | **2.5–4.1×** (CPU) & **9.0–13.1×** (GPU) vs DuckDB 2.0.1; `12/12` PyArrow/DuckDB parity |
| **Ledger, KV & Browser Storage** | **10.36 M TPS** in-mem / **2.33 M TPS** `O_DIRECT` `GforkLedger` · **1.13–1.27×** Valkey 9.0.6 (`1.73×` less RAM) | Browser `OpfsBlockDev` (`67.6 KiB` br): **30–167×** Chromium IndexedDB |
| **Pure-Goose CLI Suite (`tools/cli/`)** | `gjq` **10–15×** `jaq`/`jq` · `gawk` **2.5–8.3×** `mawk`/GNU `gawk` · `gdu` **2.7×** `dua` · `gfd` **1.4×** `fd` · `ggrep -z` **2.3–3.9×** `rg -z` | Fair drained `pipe()`, 0-diff stdout parity, single-binary pure Goose |
| **TLA+ & Formal Methods (`gfork-tla-v1.0`)** | **11–814×** Java TLC (`93/94` `tlaplus/Examples`) · **99.98 Mst/s** & **5.69 B/st** GPU BFS v2 · **23–216 ms** `Endive` unbounded-$N$ | Beats `warpspec` (`5.9 B/st`); `0` JVM; `19` `docs/design/*.tla` specs |

---

## Quick Start

### Build the compiler

Requires CMake 3.27+, a C++20 compiler (Clang, GCC, or MSVC), and optionally Z3 for compile-time contract proving (`-DGOOSE_Z3=ON`). TinyCC is bundled in-tree.

```bash
git clone -b fork https://github.com/mvolkau-red/goose.git
cd goose
cmake -B build -DCMAKE_BUILD_TYPE=Release -DGOOSE_BUILTIN_LIBS=all
cmake --build build --config Release -j
```

### Everyday commands

```bash
# Run directly in-process via TinyCC JIT (supports threads & par for!)
build/goose run samples/01_tour.goose

# Resident incremental dev loop (<50 ms edit-to-run)
build/goose dev examples/live_auction.goose

# Peak native release binary (or --profile checked for -O3 + contracts ON)
build/goose build --release --cpu=native --lto=thin app.goose -o app

# Full 98/2 compile-time verification manifest (Z3 + BCE + surviving traps)
build/goose check --verdict=full --format=json app.goose

# Zero-flag TLA+ formal review & model checking (24 verbs)
build/goose tla review Spec.tla

# Deterministic simulation & coverage-checked VOPR
build/goose sim app.goose --seed 1 --verify-determinism

# Build & install the 6 standalone pure-Goose CLIs (gmem, ggrep, gfd, gdu, gjq, gawk)
build/goose do cli-tools
```

---

## Documentation Hub

| Topic | Link |
| :--- | :--- |
| **Original Goose README** *(memory model, arrays, refs, enums, `return … from`, install, upstream history)* | [`docs/goose_readme.md`](docs/goose_readme.md) |
| **Language Core** *(Tutorial · Reference · Specification · Parallel Loops · Stdlib)* | [`docs/tutorial.md`](docs/tutorial.md) · [`docs/reference.md`](docs/reference.md) · [`docs/goose_spec.md`](docs/goose_spec.md) · [`docs/parallel_loops.md`](docs/parallel_loops.md) · [`docs/stdlib.md`](docs/stdlib.md) |
| **Gfork Syntax Delta, CLI Flags & Agent Cheat Sheet** | [`docs/gfork_syntax_and_dx.md`](docs/gfork_syntax_and_dx.md) · [`docs/gfork_cli_flags.md`](docs/gfork_cli_flags.md) · [`docs/agents.md`](docs/agents.md) · [`docs/OPERATOR_CARD.md`](docs/OPERATOR_CARD.md) |
| **98/2 Capability Matrix & Benchmarks** | [`docs/gfork_capability_matrix.md`](docs/gfork_capability_matrix.md) · [`docs/benchmarks.md`](docs/benchmarks.md) · [`bench/summary.md`](bench/summary.md) |
| **Verification, TLA+, Comptime & Pattern Matching** | [`docs/gfork_verification_and_formal.md`](docs/gfork_verification_and_formal.md) · [`docs/gfork_tla_adoption_guide.md`](docs/gfork_tla_adoption_guide.md) · [`docs/gfork_comptime.md`](docs/gfork_comptime.md) · [`docs/gfork_pattern_matching.md`](docs/gfork_pattern_matching.md) |
| **GPU, Polyglot Interop & Agent CLI Suite** | [`docs/gfork_gpu.md`](docs/gfork_gpu.md) · [`docs/gfork_polyglot_interop.md`](docs/gfork_polyglot_interop.md) · [`docs/gfork_cli_suite.md`](docs/gfork_cli_suite.md) |
| **Samples & Examples** (`36` upstream samples + `38` Gfork examples) | [`samples/README.md`](samples/README.md) · [`examples/`](examples/) |
| **Changelog & Active Forward Roadmap** | [`docs/fork_changes.md`](docs/fork_changes.md) · [`docs/design/future_plan_phases52_plus.md`](docs/design/future_plan_phases52_plus.md) · [`docs/index.md`](docs/index.md) |

---

## License & Credits

Licensed under the [Apache License, Version 2.0](LICENSE).

Upstream Goose was designed by **Wouter van Oortmerssen** ([`aardappel/goose`](https://github.com/aardappel/goose)) — see the [Original Goose README](docs/goose_readme.md#authors) for upstream authors, design philosophy, and history.
