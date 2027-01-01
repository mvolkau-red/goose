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
> **Live SDLC Snapshot** (**Stage `53C` ✅ 100% COMPLETE (`45/45`)** + `54B-META-TUNER`, synced via `gmem sdlc` / `lesson_live_readme_sync` on every checked step): Phases `0` & `11–53C` + **`54B-META-TUNER`** are **✅ Live & Verified** (`106 DONE`); Phase `54+` (`54A–54D`) is the active **🟡 Contracted / 🗺️ Trigger-Gated** forward frontier.

**Status Legend**: **✅ Live** (shipped & verified on `fork`) · **🟡 In Progress / Partial** (active Stage `53C` work or contracted queue) · **🗺️ Planned** (Phase `54+` trigger-gated horizon — *not yet implemented*)

---

## Gfork Features & Additions (Front & Center)

Gfork preserves 100% of upstream Goose's zero-heap, zero-GC, zero-lifetime-annotation memory model while adding **0 new reserved keywords** (`45` total), a strict **4-sigil split** (`#` comptime/codegen/GPU, `@` verification/specs only, `$` interpolation/templates, `const` immutability), **`89` top-level (`104` total) `stdlib/` modules** (`-4` diet in `53C-DAY1-DX-AND-REPO-DIET`), **`20` packages**, **`6` standalone agent/Unix CLIs**, **`23` `docs/design/*.tla` specs**, and **`docs/agents.md` `103/110` lines**.

| Pillar | Status | What Gfork Adds Over Upstream Goose *(Live vs. Remaining `53C`)* | Key Entry Points & Docs |
| :--- | :---: | :--- | :--- |
| **Compiler, Build & DX Velocity** | ✅ Live | **Live**: 17-TU modular C++ self-build + PCH (`2.2×` clean, `7–93×` incremental); opt-in `GOOSE_PGO`/`GOOSE_LTO` (`CMakeLists.txt`) + Linux 2-pass Clang+lld PGO+ThinLTO release tarballs + pure-Python Bloaty-lite ELF64/PE32+ `--check-exe` (`53C`); TinyCC JIT TLS + auto-escalating JIT & pre-TC `test_pass2` CAS (`53C-FAST-DEV-BUILD-CAS`); sharded parallel C emission + CAS shard PCH + BLAKE3-256 CAS (`goose store`); auto-ThinLTO `--release`, `--fast`, `--profile checked` & hybrid `--cc cppgm`; resident `goose dev` w/ POSIX `DevDirWatcher`, overlapped handoff & transactional shard rollback; **588-binding strict Cross-ABI checker & 2-dir bit-for-bit reproducible PE/ELF/Mach-O builds (`53C-ABI-REPRO-DETERMINISM`)**; relational TVAL/EMI++ (`53C-RELATIONAL-TVAL`); Day-1 `goose init --agentic` (`53C-DAY1-DX-AND-REPO-DIET`), 0-arg `goose run`, `goose doc --serve|--build`, & 23-example CI closure (`53C`); `goose explain`, `goose fix --codemod`, `goose query`. | [`docs/gfork_cli_flags.md`](docs/gfork_cli_flags.md)<br>[`docs/fork_changes.md`](docs/fork_changes.md)<br>[`docs/design/build_performance.md`](docs/design/build_performance.md) |
| **98/2 Formal Verification & Z3 Proofs** | ✅ Live | **Live**: Z3 bitvector contracts (`requires`/`ensures`/loop `invariant`, Spacer CHC, `QF_LRA`, vacuity, `--contracts-mutate`, p99.9 soundness `53C-VERIF-P999-SOUNDS`); `goose check --verdict=full` (`VerdictManifest`) + `verify_claims.goose`; executable `@spec::scenario` singularity (`53C-SCENARIO-SINGULARITY`) + **unified `spec::scenario_observe<S>` ↔ `goose tla trace` bridge, typed BDD `spec::scenario_examples<Row>`, zero-JS OKLCH `doc_serve` living HTML, exhaustive 4-mode `gfork_kv::kv_check_all_crash_boundaries`, workload-parameterized `dual_vopr::run_dual_vopr_with<Env, StepFn>`, & CI-verified [`docs/recipes/testing_http_auth_storage.md`](docs/recipes/testing_http_auth_storage.md) (`53C-TEST-STORY-SCENARIO-STORAGE-RECIPES`)**; PCT(d) + `vopr_multiverse` & `@law::*` auto-scenarios (`53C-DST-LAW-SYNERGY`); 6 composable compiler regimes & `VERIFIER_EPOCH=2` (`53C-REGIMES-EPOCH-IMMUNE`); fail-closed `spec::verify_exact` truncation (`53C-SPEC-TRUNC-FAILCLOSED`); 12/12 CI selftest, dual-solver & mid-ISA gate (`53C-VERIF-CI-DOGFOOD`); Ed25519 + DICE* `.note.gfork.cert` & DSSE/SLSA `evidence_bundle.goose`; `goose sdlc verify`; `SecretTaint` & Bidi guards. | [`docs/gfork_verification_and_formal.md`](docs/gfork_verification_and_formal.md)<br>[`docs/recipes/testing_http_auth_storage.md`](docs/recipes/testing_http_auth_storage.md)<br>[`tools/verify_claims.goose`](tools/verify_claims.goose)<br>[`tools/sdlc_verify.goose`](tools/sdlc_verify.goose) |
| **Comptime Metaprogramming & DSLs** | ✅ Live | **Live**: Jai-style `#run` (including block `#run { ... }` & `InitOrderSafe` struct defaults `53C-COMPTIME-RUN-STRUCT-SOUNDNESS`), `#insert #run`, `#check #run`, `#import_file`, `DeclIndex`, 1-line `app::auto`, and Stage 1–3 whole-program `GFTBLv1` reflection (`53C-COMPTIME-DX-SINGULARITY`, `53C-COMPTIME-ENGINE-PERF`); progressive `#platform web\|bench\|test\|build`; declarative `#record`, `#policy`, `#migrate`, `#view`, `#query`, `#sm::machine`; tagged multi-line DSLs (`#html"""..."""`, `sql"""..."""`, `#doc"""..."""`); unified O(1) `StrPat` / `#bits` / 6-site destructuring. | [`docs/gfork_comptime.md`](docs/gfork_comptime.md)<br>[`docs/gfork_pattern_matching.md`](docs/gfork_pattern_matching.md)<br>[`docs/gfork_syntax_and_dx.md`](docs/gfork_syntax_and_dx.md) |
| **Internalized TLA+ Toolchain (`gfork-tla-v1.0`)** | ✅ Live | **Live**: Zero-JVM, 24-verb `goose tla` suite (`init`, `review`, `audit`, `check`, `prove`, `shrink`, `mutate`, `eval`, `step`, `blame`, `reach`, `sweep`, `trace`, `imdp`, `infer-types`, `repl`, `dap`, `studio`, `lsp`, `gen-tests`, `gpu-arena`, `diff-tlc`, `graph`, `lift`); `2→1` `gfork_tla` + `tla2goose` + `Endive`/`Basilisk` unbounded-$N$ synthesis (`23–216 ms`) + `QD-Hunt` + `PAC`-backed `\EE` + full 2-clause Lamport `F -+-> G` + 5-Layer Soundness Fortress (`oracle_denot`, `FuzzTLA`, **23** `docs/design/*.tla` specs incl. Dolev-Yao `dolev_yao_net`/`vsr_mtls_handshake`/`dpop_envelope_seal` & rammux `http2_conn`) + **McKay/nauty 1-WL auto-symmetry, `stlaplus`/`warpspec` parity, & P0 liveness/`M12`/`3VL` closure (`53C-TLA-FIX-TURBO`)** + **`1–2 B/state` varint `StopPathLineage` (`53C-CROSS-PILLAR-TRANSPLANTS`)** + **`--profile tla` standalone release tarball in `release.yml` (`53C`)**. *(`54C` DBM/CTMC/IMDP/SoA-SMT: 🗺️ Planned.)* | [`docs/gfork_tla_adoption_guide.md`](docs/gfork_tla_adoption_guide.md)<br>[`packages/gfork_tla/`](packages/gfork_tla/)<br>[`tools/tla/`](tools/tla/) |
| **Zero-SDK Portable GPU Compute** | ✅ Live | **Live**: `#gpu::kernel` compiling pure Goose directly to CUDA PTX 6.0, Vulkan SPIR-V 1.3 (`vk_rt` dynamic loader, 0 SDK headers), and WebGPU WGSL; static Z3/BCE `abortfree`, race-free `ParCheck`, `checks::gpu_abi_layout`, and `dp4a_s32`; UMA zero-copy `HostView<T>`; adaptive 3-tier GPU Exact BFS v2 (`Quotient32BTable` `5.69 B/st`, `GpuTreeDb2L`, resident `GpuBfsArena` + `TSTS2`); **portable `2×u32` CAS 64-bit GPU tables, on-GPU `ws_rehash`, 16-level batched `ws_step` (verified across CUDA GTX 1050 Ti `14.6×`, Vulkan GTX 1050 Ti `4.15×`, & Intel UHD 630 UMA `1.95×` vs CPU), 3→1 packed readback & 64-bit CUDA/Vulkan GroupBy/HashJoin (`53C-CROSS-PILLAR-TRANSPLANTS`)**; **32-slot CUDA/Vulkan VRAM sub-pool, `CUevent` pool + hi-res Win32 waitable timer, Vulkan Dynamic UBO Set-2, ping-pong descriptor bind-cache, reusable oneshot cmd/fence, in-pass `gpu::pass_memset_u32`, & pure-WAR execution barriers (`2.08×` faster `phase37c_gpu_verify`, `53C`)**; `gpu_col` VRAM analytics (`96 GB/s`); `gpu_hybrid`; `gpu_vopr`. *(`54B` packed upload/retire `gpu_col`, SDF & Meshlet VisBuf: 🗺️ Planned.)* | [`docs/gfork_gpu.md`](docs/gfork_gpu.md)<br>[`stdlib/gpu.goose`](stdlib/gpu.goose)<br>[`stdlib/gpu_bfs.goose`](stdlib/gpu_bfs.goose)<br>[`packages/cuda_rt/`](packages/cuda_rt/) · [`packages/vk_rt/`](packages/vk_rt/) |
| **Web, Completion I/O & Security** | ✅ Live | **Live**: Unified `io_ring` proactor (`io_uring` `SINGLE_ISSUER\|DEFER_TASKRUN` + multishot `PBUF_RING` / Windows IOCP / `epoll` / `kqueue`, multi-listener single-worker ring, `MADV_DONTFORK`/`GOOSE_NO_THP`, `TCP_NODELAY`, `TCP_NOTSENT_LOWAT`, opt-in `--reuseport-cbpf`); thread-per-core `web_rt` with HTTP/1.1, HTTP/2 (`h2c`/ALPN) **rammux `H2FlowState`**, strict chunked TE & RFC 9112/9113 smuggling/DoS hardening, 2-tier `TimerWheel`, lazy POD `WsAsmSlot`, flat-slab `StaticAssetCache`, Datastar `sse::SharedStream`, form/multipart, `dotenv`, 3-tier `zstd`/`br`/`gzip` (8 MiB window & 512:1 zip-bomb caps), `JSON_MAX_DEPTH=128` + O(N) `validate_unique_keys` + AVX2 `format_escaped_simd` + 5-op AVX2 Base64, `io_poisoned` fsyncgate latch, cgroup v1/v2 CPU cap & Win32 hi-res clock/sleep (`53C-SEC-HTTP-JSON-BOMB-DY`); multi-param route trie, `regex::bake` skip PE, BDD `#policy`, auto-`safe_url`, zero-tax web obs (`53C-WEB-PE-HYGIENE-V2`); pure-Goose CDP/Visual-VOPR `goose_wright` (`53C-GOOSE-WRIGHT`); TLS 1.3 kTLS + mTLS/SPIFFE + FAPI 2.0 DPoP/OIDC BFF + Dolev-Yao TLA+ specs; `GFE2` BLAKE3-SIV-ChaCha20 (CMT-4 + NMR + O(1) `envelope_probe`), purpose/context-sealed `KeyRing`, master-key-encrypted rotatable `pwhash`, BLAKE3 XOF, barrier-first CT, FIPS 203 `ML-KEM-768` (`53C-SEC-VERIFY`, `53C-HYDRO-SECRET-HARDEN`); RFC 3986 §5.2.4 `url::remove_dot_segments`, curl authority/IPv4/IPv6 hardening, & bit-tagged Hybrid Lazy-DFA + PikeVM regex (`53C-URL-REGEX-HARDEN`); **socket-free HTTP/1.1 & HTTP/2 `web_rt::TestClient`/`test_call_ctx`/`inject_h2_ctx` (multi-cookie jar, `HEAD`/chunked-SSE, `:authority` CSRF, CRLF guards), race-free `127.0.0.1:0` `LiveServerReady`/`stop_live_server`, real-crypto `oidc::TestIdp` & `verify_bearer_viewer` (RFC 9449/8705 `cnf` fail-closed + RFC 8410 Ed25519 SPKI), unified `platform/web` `entry_test` (`ns::test_*` + `:memory:` DB + `@spec::scenario`), 1/2/3-param `X-Gfork-LSN` RYW + `oidc::p()` arity fix, & zero-WireMock `http_client::request_with_transport`/`_cb` on `SimClock` (`53C-TEST-STORY-WEB-AUTH`)**. *(`54A` Landlock/seccomp & HW AEAD: 🗺️ Planned.)* | [`stdlib/web_rt.goose`](stdlib/web_rt.goose)<br>[`stdlib/io_ring.goose`](stdlib/io_ring.goose)<br>[`packages/http_io/`](packages/http_io/)<br>[`packages/tls_crypto/`](packages/tls_crypto/) |
| **Verified Storage, OLTP, OLAP & Lakehouse** | ✅ Live | **Live**: `gfork_core` (`O_DIRECT` A/B WAL + BLAKE3 Cold + `QD=4` async read pipeline `53C-IO-READ-PIPELINE` + GF(2) 4K page CRC combine + OOB blobs + S3 CoW DR & Diskless `s3_log`); `gfork_kv` (SIMD SwissTable + `SimdBTree16` + OCC + sparse null-skipping secondary indexes `53C-KV-SPARSE-IDX`); `gfork_records` (`#record`/`#policy`/`#migrate` + DBSP `#view` + `#query` Adaptive Free Join); `gfork_columns` + `gfork_pack` (`BitPackedSoA`, `FastLanes`, `EliasFano`, `FSST`, `ALP`, Barrett `rANS4`, deduplicated hybrid-`lower_bound` PGM + `par_crc32c_bytes`); Apache Parquet v2 & Arrow IPC V5 (`12/12` vs PyArrow & DuckDB); `gfork_ledger`; `PropGraph` Cold-CSR + JITI + ReBAC + JTMS (`53C-GRAPH-JTMS-V3`); dormant SIMD/Parquet harvest (`53C-PERF-ON-FLOOR`). *(`54B` zero-copy Arrow C, Egglog Datalog & Blocked SOAC: 🗺️ Planned.)* | [`docs/gfork_capability_matrix.md`](docs/gfork_capability_matrix.md)<br>[`stdlib/gfork_core.goose`](stdlib/gfork_core.goose)<br>[`stdlib/gfork_columns.goose`](stdlib/gfork_columns.goose)<br>[`packages/gfork_pack/`](packages/gfork_pack/) · [`packages/gfork_ledger/`](packages/gfork_ledger/) |
| **Consensus, Streaming, DST & Prod Replay** | ✅ Live | **Live**: `gfork_vsr` (1×-write VSR + zero-trust mTLS + `WalLearner` + `StaticShardRouter` + Peak-EWMA P2C gray-failure hedging `53C-SHARD-GRAY-FAILURE`); `gfork_stream` (durable WAL topics, competing leases, DLQ, NATS/MQTT/Pandaproxy relays); `gfork_crdt` (8 Z3-proved δ-CRDT families + `EscrowCounter`); `#sm::machine` + `flow::p()` durable Sagas; `gfork_search` (1-bit/4-bit RaBitQ + radius-sorted 32-vec shells `53C-SEARCH-SHELLS` + BM25 + S3 cold tier); `goose sim` VOPR 2.0 + `elle` + Porcupine `linearize` + causal shrink (`53C-CAUSAL-CEX-V2`); `trace_ir` diff/FlameScope/COZ (`53C-TRACE-DIFF-HEATMAP-COZ`); flagship fused `demo2–demo10` (`53C-FUSED-EXAMPLES`); `replay.goose`; `upgrade_check.goose`; `dr_gameday.goose`. *(`54B` K-progress/lockdep & consensus elision: 🗺️ Planned.)* | [`packages/gfork_cluster/`](packages/gfork_cluster/)<br>[`packages/gfork_crdt/`](packages/gfork_crdt/)<br>[`packages/gfork_search/`](packages/gfork_search/)<br>[`tools/replay.goose`](tools/replay.goose) · [`tools/upgrade_check.goose`](tools/upgrade_check.goose) |
| **SIMD, Codecs & Mechanical Sympathy** | ✅ Live | **Live**: Portable `vsimd` (AVX2/NEON/WASM128), `swar`, `sort_simd`, auto 4× `@monoid` ILP; pure-Goose `blake3` (`4.00 GB/s`), `zstd`, `gzip`, `brotli`, `lz4`, $O(N)$-seek `tar_util` (`53C-TAR-SEEK`); V2 Stage-1 AVX2 `json::Tape` + `decode_tape<T>` (`53C-JSON-TAPE`); Skarupke hybrid `lower_bound` (`T=1024`), Orson Peters `foldhash`, Ben Joffe 0-div `fast-date-64` + `DIGITS2[200]`, GF(2) `crc32c_combine`, `csr` adaptive span budgets + `RecentKeyFilter4K`, & zero-alloc `prof::audit_stability`/`paired_confirm`/`IdleGate` (`53C-CROSS-PILLAR-TRANSPLANTS`); universal `gfork.oracle.v1` superopt & B-C-B cold judge (`53C-EXTERNAL-TUNE`); **anti-bench-tricking rival suites (`bench/{interop,verif_ml_ops,datalog_vs_sql,http_arena}` + Clauses 8–9 in `docs/benchmarks.md`), `tcp::set_nodelay`, packed 64 B `MetalCaps` (`c2c_ns`/`clock_cost_ns`/`thp_defrag`/`anon_huge_kib`), `prof::{env_audit,on_cpu_ratio,hdr_ks,hdr_fanout_percentile,check_budget,assert_budget}` + Sarle bimodality/Welch KS, `goose asm --mca` `avx_sse_transitions`/`false_dep_ops` hazards, QuestDB `W2-CMOV` + `METAL-4K-ALIAS`/`RUNQ-SAT` in `sympathy`, SwissTable `arr_ctrl` + `OP_ARR_INC_FC` in `gawk`, & contiguous RG-slab 2B rare-pair AVX2 prefilters in `gfork_columns` (`53C-BENCH-REAVAL-RIVALS`)**, plus full Stage `53C` quiet Win11+WSL2 re-bench (`docs/benchmarks.md` §1.19). *(`54A-ZSTD-PARITY` dynamic-FSE encoder: 🗺️ Planned.)* | [`docs/recipes/mechanical_sympathy_verification.md`](docs/recipes/mechanical_sympathy_verification.md)<br>[`docs/recipes/verified_program_superopt.md`](docs/recipes/verified_program_superopt.md)<br>[`tools/sympathy.goose`](tools/sympathy.goose) · [`tools/tune.goose`](tools/tune.goose) |
| **Polyglot FFI, Browser OPFS & Agent CLI Suite** | ✅ Live | **Live**: Hosted `--shared --flat-c-abi --symbol-prefix` + `goose bindgen` for **6 SDKs** (C#/.NET, JDK 22+ Panama, Python PyCapsule/PyArrow, TS/WASM/Bun, Go `purego`, Rust/C11/Zig) + `0x474B`/RESP2/3 + Polyglot Formal Oracle + **588-binding strict Cross-ABI checker (`53C-ABI-REPRO-DETERMINISM`)**; browser `OpfsBlockDev` (`30–167×` IndexedDB); **`6` standalone pure-Goose CLIs** (`gmem`, `ggrep`, `gfd`, `gdu`, `gjq`, `gawk`) with streaming/honest perf (`53C-CLI-HONEST-PERF`), zero-copy parallel NDJSON `gjq` (`53C-JSON-TAPE` + `53C-GJQ-QUADRATIC-FIX`), opt-in `.git/index` DIRC `--tracked` (`53C-GIT-DIRC-FASTWALK`), `goose init --agentic`, **`53C-AGENT-GUARD-HYGIENE`** (pure-Goose `gmem sdlc hook` `PreToolUse` locked-cone/secret/destructive-delete gate + `UserPromptSubmit` JIT rule restatement + O(delta) `<=256 KiB` tail-read + CMU `COMPACTION_THRASH_HALT`, bi-temporal `MemStore` superseding/abstention & `.gfmem` round-trip, `sdlc_meta` duplicate-`PRE`/`POST` dedup + real LOO `LooPrune` + `c_anchor_w` persistence, & `goose sdlc verify --lint-skills` YAML/trigger/Bidi/`Sketch256`/cross-skill `ColluSkill`/`hooks.json` linter), & **`54B-META-TUNER`** (Layer-M `MetaMoboTuner` MF-MOBO/`SepCmaEs`/`DroHedge` + 5-tactic `MetaVilleSwitch` `VilleFrustrationStop`/`TabuSet` ladder + magnitude-only `MagSaviTest` + chronological live+git blind-OOD `gmem sdlc tune` + real negative labels & `168` Tier-3 human teaches + concise non-blocking `advisory:` on `wake`/`claim`/`ask`, `0%` blocking). *(`54A-GFD-TREE-META-PARKED`: 🗺️ Planned.)* | [`docs/gfork_polyglot_interop.md`](docs/gfork_polyglot_interop.md)<br>[`docs/gfork_cli_suite.md`](docs/gfork_cli_suite.md)<br>[`packages/gfork_bridge/`](packages/gfork_bridge/) · [`packages/gfork_mem/`](packages/gfork_mem/) |

---

## Roadmap Status: In-Progress (`53C`) & Planned (`54+`)

> Source of truth: [`.gfork/sdlc.jsonl`](.gfork/sdlc.jsonl) (`gmem sdlc status`) and [`docs/design/future_plan_phases52_plus.md`](docs/design/future_plan_phases52_plus.md). This table is kept live on every checked step and phase close.

| Stage / Track | Status | Tickets & Scope |
| :--- | :---: | :--- |
| **Stage `53C` — Completed & Pushed (`45/45` ✅ 100%)** | ✅ Live (`106 DONE` total) | `53C-UPSTREAM-SYNC` · `53C-TAR-SEEK` · `53C-CAUSAL-CEX-V2` · `53C-GRAPH-JTMS-V3` · `53C-WEB-BATTERIES` · `53C-CLI-HONEST-PERF` · `53C-SEC-VERIFY` · `53C-MATH-NOERRNO` · `53C-SCENARIO-SINGULARITY` · `53C-VERIF-HONESTY-P0` · `53C-DAY1-DX-AND-REPO-DIET` · `53C-DST-LAW-SYNERGY` · `53C-JSON-TAPE` · `53C-WEB-PE-HYGIENE-V2` · `53C-COMPTIME-DX-SINGULARITY` · `53C-COMPTIME-ENGINE-PERF` · `53C-FUSED-EXAMPLES` · `53C-VERIF-P999-SOUNDS` · `53C-EXTERNAL-TUNE` · `53C-IO-READ-PIPELINE` · `53C-GOOSE-WRIGHT` · `53C-VERIF-CI-DOGFOOD` · `53C-PERF-ON-FLOOR` · `53C-REGIMES-EPOCH-IMMUNE` · `53C-RELATIONAL-TVAL` · `53C-GIT-DIRC-FASTWALK` · `53C-GJQ-QUADRATIC-FIX` · `53C-KV-SPARSE-IDX` · `53C-SHARD-GRAY-FAILURE` · `53C-SEARCH-SHELLS` · `53C-TRACE-DIFF-HEATMAP-COZ` · `53C-SPEC-TRUNC-FAILCLOSED` · `53C-FAST-DEV-BUILD-CAS` · `53C-TLA-FIX-TURBO` · `53C-COMPTIME-RUN-STRUCT-SOUNDNESS` · `53C-ABI-REPRO-DETERMINISM` · `53C-CROSS-PILLAR-TRANSPLANTS` · `53C-SEC-HTTP-JSON-BOMB-DY` · `53C-HYDRO-SECRET-HARDEN` · `53C-URL-REGEX-HARDEN` · `53C-AGENT-GUARD-HYGIENE` · `53C-TEST-STORY-WEB-AUTH` · `53C-TEST-STORY-SCENARIO-STORAGE-RECIPES` · `53C-BENCH-REAVAL-RIVALS` · **`53C` Closure** *(32-slot CUDA/Vulkan VRAM sub-pool, `CUevent` pool + hi-res Win32 waitable timer, Vulkan Dynamic UBO Set-2, ping-pong descriptor bind-cache, reusable oneshot cmd/fence, in-pass `gpu::pass_memset_u32`, pure-WAR execution barriers, Intel Gen9.5 SIMT `2×32` CAS reconvergence fix, opt-in CMake `GOOSE_PGO`/`GOOSE_LTO`, Linux 2-pass Clang+lld PGO+ThinLTO + `--profile tla` tarballs, pure-Python Bloaty-lite ELF64/PE32+ `--check-exe`, 50+ Phase `52B–54B` CI suites + 23 examples, real `P16`/`CON-10K` Fourneau harness, 0-arg `goose run` + `goose doc --serve|--build`, quiet Win11+WSL2 re-bench in `docs/benchmarks.md` §1.19, & full doc hygiene)*. |
| **Track `54A` — Silicon, Confinement & Runtime Frontier** | 🟡 Contracted (`54A-SIMPLEX-RV-DRIFT`, `54A-ZSTD-PARITY`) · 🗺️ Planned | Active `CONTRACTED` queue + trigger-gated frontier (`8` tickets + `54-PLUS`): **`54A-0-META-SIGNAL`** · **`54A-SIMPLEX-RV-DRIFT`** · **`54A-ZSTD-PARITY`** (dynamic-FSE encoder) · **`54A-CAP-CONFINEMENT-STACK`** (Landlock/`io_uring`/seccomp) · **`54A-HW-CRYPTO-AEAD`** (SHA-NI, keyed AES-NI hash, 1-pass NT+AEAD) · **`54A-ASM-CT-MEM-EXTERN`** · **`54A-WEAKMEM-GPU-ATOMICS-GENMC`** · **`54A-GFD-TREE-META-PARKED`** · plus `mpsc_slot_ring64`, `async_dns_udp`, `wasm_freestanding_strip`, `riblt_send_zc_splice`, `gfni`/`avx_vnni`. |
| **Track `54B` — Compound Data, ML, Consensus & Graphics** | 🟡 `1` Live (`54B-META-TUNER`) · `10` 🗺️ Planned | **✅ Live**: **`54B-META-TUNER`** (Layer-M MF-MOBO/`SepCmaEs`/`DroHedge` tuner + 5-tactic `VilleFrustrationStop`/`TabuSet` ladder + `MagSaviTest` + `gmem sdlc tune` + live non-blocking advisory; blind-OOD `n=987/2466`: `T1:Linear-LOO` `+13.97` net MDL, `AUROC 0.679`, `MagSaviW 3.05`). **🗺️ Planned** (`10` trigger-gated tickets + `54-PLUS`): **`54B-ARROW-C-ZEROCOPY-AND-MEMSTORE-COMPACT`** · **`54B-DATALOG-EGGLOG-V3`** · **`54B-GPU-PACKED-UPLOAD-AND-RETIRE-GPUCOL`** · **`54B-BLOCKED-SOAC`** · **`54B-UNSLOP-CALM-CLP-V2`** · **`54B-PROGRESS-LOCKDEP-ROLLUP`** · **`54B-MHC-TRM-LOOP`** · **`54B-TITANS-FASTWEIGHT`** · **`54B-SDF-GFX`** · **`54B-GFX-MESHLET-VISBUF`** · plus `geo_elastic_consensus_elision`, `crown_adaptive_db`/`sdlc_adaptive_routing`, `gfork_img`/`gfork_media`, `pq_slh_dsa`. |
| **Track `54C` — Formal & Symbolic Accelerators** | 🗺️ Planned *(Not Yet Implemented)* | Strictly trigger-gated (`8` tickets): **`54C-PRISM-CTMC-IMDP`** · **`54C-TLA-DBM-REALTIME`** · **`54C-TLA-PROVE-SOA-ENDIVE`** · **`54C-TLA-STUDIO-MBT-REALS`** · **`54C-TLA-AGENT-ORACLE-DX`** · **`54C-TLA-CORPUS-PARETO`** · **`54C-TLA-DISKFP-TLAPS-EPR`** · **`54C-TLA-TRACE-V3-SMC`** · plus CPU Saturation MDD, ByMC Cutoffs, GPU E-Graph. |
| **Track `54D` — Parked Compiler & Upstream PR Queue** | 🗺️ Planned *(Not Yet Implemented)* | Strictly trigger-gated: `z3_par_injectivity`, GPU `float2/3/4` SROA & AoS POD SSBO/UBO, clean Principle #9 upstream PRs to `aardappel/goose`, and `libcppgm_lowir.a` backend evaluation. |

---

## Headline Verified Numbers

Full cross-subsystem tables, methodology, rival versions, and hardware specs live in **[`docs/benchmarks.md`](docs/benchmarks.md)** (plus upstream's 16-benchmark C++/Rust suite in [`bench/summary.md`](bench/summary.md) & [`bench/results.md`](bench/results.md)).
*Freshness note: cross-subsystem headline numbers below combine verified Phase `51–53C` quiet baselines with the fresh Stage `53C` Win11 + WSL2 + 3-GPU re-bench & anti-bench-tricking rival suites in [`docs/benchmarks.md` §1.19](docs/benchmarks.md#119-stage-53c-quiet-cross-platform-re-bench--anti-bench-tricking-rival-suites-4545-).*

| Benchmark / Domain | Gfork Result | Comparison / Proof |
| :--- | :--- | :--- |
| **Core 16-Benchmark Language Suite** | **3.51–3.54×** vs idiomatic C++ · **1.24–1.26×** vs expert C++ · **1.13–1.19×** vs safe Rust | `1.25–1.95×` less peak RAM, 0 GC, 0 heap ([`bench/summary.md`](bench/summary.md)) |
| **Web Stack (`io_ring` v2 + `web_rt`)** | **331k req/s** H1 · **532k req/s** h2c · **475k req/s** TLS 1.3+H2 kTLS · **42.5k req/s** 1-vCPU `$12 Server` | **1.09–1.97×** vs `fourneau-zig`; **1.45×** vs `$12 Server` top-3 tie at `8–13×` less RAM |
| **Columnar OLAP (`GforkColumns` + `gfork_pack` + GPU)** | **21.9 B rows/s** `BitPackedSoA` · **54.6 GB/s** `FastLanes` · **96.0 GB/s** GTX 1050 Ti `gpu_col` | **2.5–4.1×** (CPU) & **9.0–13.1×** (GPU) vs DuckDB 2.0.1; `12/12` PyArrow/DuckDB parity |
| **Ledger, KV & Browser Storage** | **10.36 M TPS** in-mem / **2.33 M TPS** `O_DIRECT` `GforkLedger` · **1.13–1.27×** Valkey 9.0.6 (`1.73×` less RAM) | Browser `OpfsBlockDev` (`67.6 KiB` br): **30–167×** Chromium IndexedDB |
| **Pure-Goose CLI Suite (`tools/cli/`)** | `gjq` **10–15×** `jaq`/`jq` · `gawk` **2.5–8.3×** `mawk`/GNU `gawk` · `gdu` **2.7×** `dua` · `gfd` **1.4×** `fd` · `ggrep -z` **2.3–3.9×** `rg -z` | Fair drained `pipe()`, 0-diff stdout parity, single-binary pure Goose |
| **TLA+ & Formal Methods (`gfork-tla-v1.0`)** | **11–814×** Java TLC (`93/94` `tlaplus/Examples`) · **99.98 Mst/s** & **5.69 B/st** GPU BFS v2 · **23–216 ms** `Endive` unbounded-$N$ | Beats `warpspec` (`5.9 B/st`); `0` JVM; `23` `docs/design/*.tla` specs |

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
