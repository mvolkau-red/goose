# Gfork — What this fork adds to Goose

**Gfork** is the official name of this Goose fork. It tracks upstream `master` (`aardappel/goose`)
and develops on branch `fork` ([PR #1](https://github.com/mvolkau-red/goose/pull/1)).
For the current state, benchmark baselines, and agent handover, see [HANDOVER.md](../HANDOVER.md)
and the [gfork skill](../.agents/skills/gfork/SKILL.md).
For the authoritative **Gfork-vs-Goose Syntax Delta, 95/5 One-Way Rules & Live DX Gap Matrix**,
see [docs/gfork_syntax_and_dx.md](gfork_syntax_and_dx.md) *(superseding the archived Phase-21
[docs/design/feature_coherence.md](design/feature_coherence.md))*. Complete phase roadmaps live in
[docs/design/future_plan_phases37_plus.md](design/future_plan_phases37_plus.md) &
[docs/design/future_plan_phases46_plus.md](design/future_plan_phases46_plus.md);
earlier design notes and known gaps are in [docs/design/report_fork.md](design/report_fork.md) and
[docs/design/deficiencies.md](design/deficiencies.md). Compile-time cost is measured with
`bench/compile_cost.goose`.

## On `fork` now

> **Latest Milestone (`Phases 0 & 11–51 ✅ 100% COMPLETE`, `HEAD f5503d0e`, `0` behind upstream `6a4acbf2`)**: **Phases 0 & 11–51** are complete (`0` new reserved keywords, `docs/agents.md` `101/110`, **12/12 Production Domain Core `✅` + 7/7 2% Bridges `✅ LIVE` + `gfork-tla-v1.0`** in [docs/gfork_capability_matrix.md](gfork_capability_matrix.md)), adding Phase 46 Prod Replay & Mixed-Version Proofs, Phase 47 Hosted `--shared` + `goose bindgen` (6 SDKs, Arrow C Data, Browser `OpfsBlockDev`), Phase 48 `.note.gfork.cert`/DRR/Generic Superopt/`.gfm` v2, Phase 49 `gfork_mem`/`gmem`/CLI↔Core, Phase 50 upstream `6a4acbf2` SPMD `simd for` (`-1,580` C/C++), GPU BFS v2, WASM 3.0, `FastLanes`/`RIBLT`/`Free Join`/`ML-KEM-768`/`S3-CAS`/`SimPosixFs`/Metal Utilization, and Phase 51 `Endive`/`Basilisk`, Semantic Merge, 4-Law RSI, `QD-Hunt`, VOPR 2.0, Potato A/B WAL/`HdrHist`/`F1` Fusion, `web_rt` `32→2`/compact-RSS, `trace_ir` flight-ring, typed `WorkerRef<M>`, & Polyglot Formal Oracle. See [docs/benchmarks.md](benchmarks.md) for the Current-State benchmark ledger and [correction_plan.md](design/correction_plan.md) §3 for 12 verified post-51 residual items.

**Build performance & tooling** (details and benchmarks in [docs/design/build_performance.md](design/build_performance.md))
- Compiler self-build split into 17 modular subsystem TUs (`src/tu_*.cpp`, incl. `tu_comptime.cpp` + `tu_runtime_lanes.cpp`) + CMake PCH (`src/includes.h`)
  + out-of-line `src/runtime_inline.cpp` (unity build preserved via `-DGOOSE_UNITY_BUILD=ON`):
  clean Release build 2.2x faster (148s -> 67.9s), incremental edits 7–93x faster.
- TinyCC JIT TLS lift (`gs_tls_state()`): `goose run` now runs `thread_fn` and `par for` programs
  directly in-process (47/47 previously skipped threaded JIT tests + both threaded samples pass).
- Odin-style sharded multi-TU C emission + parallel compilation + unified atomic BLAKE3-256 CAS
  (`$GOOSE_HOME/cas/<aa>/<blake3>[.ext]`, replacing all 6 legacy cache dirs since Phase 36A), plus
  `goose build --fast` (in-process TinyCC `TCC_OUTPUT_OBJ` shard compilation) and `--no-shards` escape
  hatch: 100k-LOC incremental builds 12.8x faster (`-O2`) and 20.8x faster (`--fast`, ~16 ms per changed shard).
- Fast linker auto-detection (`mold` -> `wild` -> `ld.lld`, `GOOSE_LD` override), `(path, size,
  mtime)` toolchain probe cache, and `goose toolchain` linker report/hint.
- Z3 verification-condition CAS (`$GOOSE_HOME/cas/`, `GOOSE_NO_Z3_CACHE=1` opt-out),
  `#!` shebang support on line 1 (`#!/usr/bin/env -S goose run`), and CAS-backed compiled
  script caching (`--cache` / `--no-cache`, automatic for `#!` scripts: ~3 ms warm startup with
  automatic `.deps` invalidation).

**Metaprogramming & Embedded DSLs (0 new reserved keywords, strict 4-sigil `#`/`@`/`$`/`const` split)**
- Unified `#note` / `#!note` (comptime/codegen) & `@note` / `@!note` (verification/specs ONLY) metadata on
  top-level declarations and struct/variant fields, exposed to `#run` via `comptime.decl_notes()` (`DT_NOTE`),
  and preserved by `--dump` / `--roundtrip`.
- Batched, content-cached `#const_check` on `pure fn` (runs compile-time checks on constant calls
  and `<ns>::check_segments` for `from_interpolation`), deterministic `--comptime-steps N` step
  budget (loops + function entries), `comptime.gensym(prefix)`, and `#run` with threads/`par for`
  enabled on TinyCC JIT.
- Generalized tagged multi-line DSL literals: value-level `tag"""...${expr}..."""` (Roc-style
  `from_quote` / `from_interpolation` static dispatch via lazy generic `__GsInterpN`) and explicit
  comptime splice `#tag"""..."""` (`#insert #run tag::expand(...)` at top-level, statement, and
  expression positions), with tree-sitter `injections.scm` (`#set! injection.combined`) and VS Code
  TextMate highlighting for `tla`, `sql`, `html`, `regex`, `glsl`, and `wgsl`.
- Dogfooded stdlib modules: `stdlib/html.goose` (XSS-safe HTML escaping + compile-time `<script>`
  / `javascript:` rejection), `stdlib/regex.goose` (compile-time syntax validation + matcher),
  `stdlib/cli.goose` (struct-derived `--flag` parsing & usage via `const for` + `fields<T>`),
  `stdlib/sql.goose` (Roux-style compile-time `STRICT` SQLite schema checker + parameterized
  `sql"""..."""`), `stdlib/build.goose` (content-addressed build DAG runner), and
  `stdlib/tla.goose` (`tla::check_file`/`tla::check_inline`/`tla::emit_skeleton` bridge to `tools/tla/` + Z3 `REFINES`; legacy toy `#tla"""` DSL deleted in Phase 44A).
- Stage 1–3 whole-program reflection, static analysis, instrumentation & codemods: lazy post-Purity
  flat SoA reflection tables (`DT_CALL_EDGE`, `DT_EFFECT`, `DT_FN_LOC`, `DT_BODY_NODE` over
  `gs_ct_table`), `#check #run` / `#check #tag"""..."""` emitting diagnostics, synthetic
  `requires`/`ensures` contracts (`ct_add_requires`, `ct_add_ensures`), or bounded pre-Optimizer
  instrumentation (`ct_insert_before`, `ct_wrap_fn`, `ct_register_mutant` — max 1 clean re-check
  via `ResetTypeCheckState` before Z3/Optimizer), built-in checks and Stage 3
  instrumentation plugins in `stdlib/checks.goose` (`checks::must_use`,
  `checks::forbid_effects`, `checks::api_diff`, `checks::fn_coverage`,
  `checks::trace_noted`, `checks::domain_mutant`), and `goose fix --codemod <script.goose> [--check]` applying
  validated non-overlapping `SourceEdit`s (`ct_edit_bytes`, `ct_edit_lines`) formatted with
  `goose format`.
- Deterministic simulation & internalized TLA+ toolchain: `--audit-policy <file>`, `stdlib/cap.goose`
  sealed capability handles, `#import_dir`, contextual `expect` / `@expect pure fn` (`--expects`),
  `goose sim` + `stdlib/sim.goose` (baton scheduler, virtual clock, SplitMix64 RNG, fault injection,
  V4 check fire counters, `sim::sometimes`, P-style `monitor_expect`, `--verify-tla`),
  `stdlib/linearize.goose` (Wing–Gong / Porcupine checker), and `tools/tla/` (`tlc.goose` with
  persistent `mput`/`mget` sharded parallel BFS, 16-state-ahead `prefetch_read` MLP in `drain()`,
  `ModelValue`, `Sequences`, `Bags`, `FiniteSets!IsFiniteSet`, `TLC!{:>, @@, Permutations, SortSeq, Print, PrintT, Assert, RandomElement}`,
  floor `\div`, Euclidean `%`, `^`, `Int`, parameterized `LET`, multi-binder functions, tuple destructuring,
  `LOCAL`, `CONSTRAINT`/`ACTION_CONSTRAINT`/`POSTCONDITION`/`VIEW`/`CHECK_DEADLOCK`/`ALIAS`,
  `SYMMETRY` by the group the listed permutations generate, as TLC (Burnside-exact 288 → 80 on 3-RM
  TwoPhase, unions of `Permutations` sets), also compiled by `tla2goose` (tier 1), `\* @sometimes` reachability,
  `--simulate`, `--trace`, `--emit-test` replay, plus `tla2goose.goose` Tier-2 compiler & `--contracts`
  emitting `\* @type:`-typed pure Goose inductive invariants proved by Z3).

**Portable Zero-SDK Vulkan iGPU/dGPU, Per-`colidx` `SliceRestrict`/GPU Column Pruning, Pure-Goose Hybrid CPU+GPU Scheduler & Streaming Parquet/GPU Showcase (Phase 36 / Stage 36C)**
- **Compiler Zero-Syntax `soa` Optimizations & Upgraded `GlslEmitter` (`src/{ast,builtins,codegen_builtins,codegen_frames,gpu_emit,par,typecheck_*}.h`)**: Added per-`colidx` `SliceRestrict` (emitting C `__restrict` on distinct `soa struct` columns with zero new syntax, reset in `SlotView`), per-`(base, colidx)` `ParCheck::JudgeGpuKernel` (allowing concurrent reads of col A while writing col B, with overlap checks on atomic allocators), dead-column pruning (`CollectGpuUsedCols`) omitting unreferenced SoA columns from PTX & GLSL/SPIR-V, upgraded `GlslEmitter` (statement-hoisted 32-bit `atomic_add_u32`/`or_u32`/`cas_u32`, zero-subgroup-extension workgroup-shared `warp_alloc_u32`, `popcount_u32`, guarded `match`/enums/helpers, `scope_stack` control-flow soundness, Z3 `@monoid` workgroup reductions with launched `gx`), and BLAKE3-CAS-cached `gpu_bundle(fn[, block_x])` (`"GBDL"` v1 packing PTX 6.0 + `GSHD` SPIR-V 1.3 + param-tag demux metadata).
- **Zero-SDK Vulkan Compute (`packages/vk_rt/`, `stdlib/gpu.goose`)**: ~680 LOC C11 dynamic loader (`LoadLibraryA("vulkan-1.dll")` / `dlopen("libvulkan.so.1" | "libMoltenVK.dylib")`, zero Vulkan SDK headers), thread-safe `InitOnceExecuteOnce`/`pthread_once`, UMA `MemoryTier` detection (`UnifiedCoherent` on Intel UHD 630 `0x000f` vs `UnifiedZeroCopy` vs `Discrete`), zero-copy `HostView<T>` with `SHADER_WRITE -> HOST_READ` barrier, chunked <=64 MiB discrete staging, `cuEventQuery`/`pass_poll` non-blocking `linear PendingCompute`, and cross-device `ctx.ctx` guards.
- **Pure-Goose Hybrid CPU+GPU Work-Stealing & Streaming Parquet/GPU Showcase (`stdlib/{gpu_hybrid,parquet}.goose`, `docs/design/gpu_hybrid.tla`, `bench/gpu/parquet_gpu_showcase.goose`)**: Single-CAS 64-bit packed `(head: u32, tail: u32)` `#align(128)` `CachePadded<u64>` `WorkDeque` (verified by `gpu_hybrid.tla` 333 states / 5 live actions / 5 `@sometimes` witnesses in `3 ms`, `tla_ci` **19/19 PASS**), 50 ns bypass gate, EWMA batch sizing + anti-straggler shrink + backoff, concurrent `dual_gpu_filter_sum_u32`, `pennycook_phi`, and pure zero-I/O `parquet::{parse_footer_meta,meta_rg_may_match_u32_gt,decode_u32_col_chunk}` (PARQUET-686 safe, DataPage V1+V2, PLAIN+DICTIONARY, multi-page/`>2048`-row, deduplicated `read_table` net -141 LOC). Live Dual-GPU 16.78M-row ZSTD Parquet showcase: **Vulkan GTX 1050 Ti `0.616 ms` (`81.71 GB/s`)**, **CUDA `0.642–0.649 ms` (`77.5–78.4 GB/s`)**, **Intel UHD 630 UMA `3.02 ms` kernel / `7.96–9.59 ms` E2E (beating discrete PCIe E2E!)**, **Pennycook $\Phi_{\text{app}} = 0.987–0.990$** across 4 live platforms, **100% bit-exact** vs DuckDB 2.0.1 & PyArrow 26.0.1 (`phase36c_verify` **55/55 Win + 44/44 WSL2**).

**Tier B Portable SIMD, Auto 4× CPU ILP `@monoid`, `GforkColumns` & Zero-ETL Parquet/Arrow IPC (Phase 35 / Stage 35A)**
- Synced 18 upstream commits (`a8de9df3..34cdaa04`) while preserving Gfork AVX2 nibble-LUTs, RFC 4648 §3.5 canonical Base64URL, and VEH/JIT builders.
- `stdlib/vsimd.goose`: value-type portable SIMD vectors (`u8x16`/`u8x32`/`u32x8`/`u64x4`/`f32x8`/`f64x4`), `pshufb`/`movemask`/`permd`/`blendv`/`store_nt`, `clmul64`/`pext`/`pdep` (with Z3 BV semantics), and shared zero-`pext` 2 KiB LUT `mask_to_indices_u32`.
- Generalized `src/optimize_reassoc.h` to auto-4×-unroll Z3-proved `@monoid`/`@associative` reductions (**46.1–48.0 GB/s = 3.13–3.25×** under `--lto=thin`, with debug-safe signed fallback), pure `U128`, `Sep` single-rounding `parse_f32` + pure-bit `round_exact` + `parse_flt_prefix`, unsigned IEEE-754 `totalOrder` single-scratch `radix_sort_{i32,i64,f32,f64}`, `stdlib/sort_simd.goose` (`compact_u32` **12–18×** scalar, $N\le 32$ SIMD comparator networks, $O(N)$ `prof::summarize`).
- `stdlib/gfork_columns.goose` + `stdlib/parquet.goose` + `stdlib/arrow_ipc.goose`: Zero-SQL flat-slab columnar engine (2,048-row row-groups, 128B `soa` morsels, NaN-safe `totalOrder` zone maps, FOR+BitPack, Hybrid RLE, Adaptive Bounded Streaming Dict, `par for` aggregations/GroupBy/HashJoin/TopK: **4.61 ms / 34.7 GB/s / 2.17 B rows/s** Win11 & **2.19–2.60× faster than DuckDB 2.0.1** on WSL2 10M-row Filter+GroupBy) + full bidirectional zero-ETL Apache Parquet v2 (UNCOMPRESSED/ZSTD, `RLE_DICTIONARY`, `ENC_RLE` bool, `LogicalType`, `Statistics`) & Arrow IPC V5 File/Stream reader/writer verified bit-exact with **PyArrow 26.0.1** and **DuckDB 2.0.1** (`phase35a_track1_verify` **96/96**, `phase35a_track2_verify` **44/44**).

**Bare-Metal `io_ring` v2, External C-ABI Bridge, CLI Frontier Wave 2 & Quarantined `$12 Server` Showdown (Phase 35 / Stage 35C)**
- **Track 1 — `io_ring` v2, `HmacSha256Key`, `--static-lib --header` & `packages/gfork_bridge/` (`b7d98bbc`)**: Upgraded `packages/http_io/src/io_ring.c` + `stdlib/io_ring.goose` with `IORING_SETUP_SINGLE_ISSUER|DEFER_TASKRUN|CQSIZE|NO_SQARRAY`, `IORING_OP_RECV_MULTISHOT` + `PBUF_RING`, 4 MiB pooled TX slab, 65,536 `soa` slots, `IOSQE_CQE_SKIP_SUCCESS`, `set_skb_clamp`, and pre-registered ≥4 MiB slab multi-SQE `DirectIoRing` (`cold_io` **36,573 ops/s**, ~2× vs 34B); added precomputed `HmacSha256Key` midstate + stack zero-alloc `jwt_verify_hs256` (`stdlib/crypto.goose`, Conduit Auth **200,434 req/s**), lock-free per-thread `goose_thread_attach()`/`goose_thread_detach()`, `goose build --static-lib --header <out.h>`, and opt-in `packages/gfork_bridge/` dogfooded via `fourneau-zig + libgfork` (**`5.49–15.76×`** faster than `fourneau-zig + SQLite` across all 4 Conduit routes!).
- **Track 2 — CLI Frontier Wave 2 & `stdlib/` SIMD Bleed-Down (`6cc6fc10`)**: Pure Goose over Stage 35A `vsimd` + `clmul64` (0 extra C++ SIMD): `vsimd::count_byte` (**40.65 / 54.07 GB/s**), persistent 64B `std::each_line` (**18.11 / 16.41 GB/s**), Slim/Fat Teddy multi-literal SIMD (`stdlib/search.goose` + `stdlib/regex.goose`, **7.80 / 7.23 GB/s**), 3-tier AVX2+`clmul64` `csv::scan_tape_simd` (**5.40 / 4.49 GB/s**, stack `tmp[64]` zero-`memset`) + `csv::unescape_in_place` + `scan_delim_nl_64`, fused AVX2+`clmul64` `json::scan_structural_simd` (**4.33 GB/s** WSL2) + `skip_container_simd`, bounded `openat` FD-chaining + pull work-stealing (`stdlib/{os,fs,fs_par}.goose`), and hardened Windows `NtQueryDirectoryFile` class 37 (`runtime_os.h`). WSL2 Wave 2 CLI: `gjq` **`14.41–15.28× jaq` / `10.23–13.34× jq` / `22.42–23.68× gojq`**, `gawk` **`2.48–3.15× mawk` / `4.12–8.28× GNU gawk`**, `gdu` **`2.69× dua` / `4.86× du`** (82 KiB), `gfd` **`1.41× fd`**, `ggrep -z` **`.gz` `2.33× rg -z` / `.zst` `1.08× rg -z` / 40-shard `3.87× rg -z`** (`phase35c_track2_verify` **12/12 PASS** Win + WSL2).
- **Track 3 — Quarantined `$12 Server Challenge` Showdown (`bench/twelve_dollar/`, 0 lines in `stdlib/`) & Full Cumulative Refresh**: Pure-Goose Stage 32D `#bits` mmap SQLite B-tree + WAL reader (`sqlite_mmap.goose` + `mmap_bridge.c` via `server.build` sidecar) with 2-phase quiescent checkpoint, `salt1/salt2`+`schema_cookie` seqlock, `PRAGMA index_xinfo` tie-break guard, `RxSpillPool` lazy slab, `HmacSha256Key`, and inline micro-batch WAL group commit — 1-vCPU WSL2 `k6` **`34,683 req/s`** (`100.00%` 347,132/347,132 checks, **`1.18×`** 310k-VU top-3 tie, `p50=5.74 ms`, `p99=27.78 ms`, **8.6 MiB** startup RSS / **85.9 MiB** post-load, **1.83 MiB** binary). External networked `GforkKV` vs `Valkey 9.0.6` (`valkey-benchmark -P 16`): **`1.13× SET`** (`181.8k` vs `160.8k`, `-20%` p99, `1.73×` less RSS) & **`1.27× GET`** (`171.8k` vs `135.3k`, `-13%` p99); Fourneau `io_ring` v2 **`1.01×` Plaintext H1 / `1.26×` h2c / `1.61×` Catalog**; 16-bench WSL2 Clang 21.1.8 refresh (0 regressions).

**VRAM `GpuColCache`, UMA `HostView<T>`, DBSP-Lite `#view`, Loop-Free `#query` & Non-Voting WAL Learners (Phase 35 / Stage 35B)**
- Hardened `packages/cuda_rt/src/cuda_rt.c` + `stdlib/gpu.goose` + `src/gpu_emit.h` + `src/par.h`: context-scoped 64 MiB pinned staging pool + `g_ctx_epoch` ABA guard, per-thread `cuCtxSetCurrent`, lifted >32-arg launch cap, CUDA UMA probing (`MemoryTier::{Discrete, UnifiedZeroCopy, UnifiedCoherent}`), zero-copy `linear HostView<T>`, `Backend.CpuEmu` (`GOOSE_GPU_BACKEND=emu`), portable subgroup `EmitWarpMaskClamp` (Volta+ `sm_70+` ITS), `gpu::warp_shfl_xor` (`shfl.sync.bfly.b32`), `gpu::popcount_u32` (`popc.b32`), and `select` (`selp`).
- `stdlib/gpu_col.goose` + `bench/gpu/gpu_col_bench.goose`: VRAM-resident `GforkColumns` cache with async WAL→Columnar CDC (`rotate_wal` + `table_mask` filtering), SMEM-DFA multi-pattern string filtering, `warp_ballot` sparse compaction, and comptime-generated comparator sorts — live GTX 1050 Ti: **10M Filter+Sum `0.833 ms` (`96.00 GB/s`, `12.0 B rows/s`)**, **10M Filter+GroupBy8 `1.398 ms` (`85.85 GB/s`, `9.0–13.1×` DuckDB 2.0.1)**, **4M WarpSort32 `0.694 ms` (`48.33 GB/s`)** (`phase35b_track1_verify` **16/16 CpuEmu + 28/28 Live CUDA**).
- `stdlib/gfork_views.goose` + `stdlib/gfork_query.goose` + relational `stdlib/egraph.goose` + `packages/gfork_cluster/{learner,shard_router,gfork_vsr,gfork_wire}.goose`: Closed-algebra DBSP-Lite `#view` (`Count`/`Sum`/`GroupCount`/`GroupSum`, **12/12 Z3-proved Abelian group laws, `0 unknown`**), loop-free/recursion-free `#query` (iterative 3-color DFS + `LoopExpr` → `BODY_LOOP` + static `(table_mask, field_mask, key_bloom_64, SHARED_VIEW_SAFE)` + auto-reactive `<Q>_subscribe`/`_poll`/`_as_of` + sound relational `egraph` pushdown), live CRC32C `#bits` VSR/Learner transport (`OP_WAL_TAIL` frame-aligned pagination, `OP_WATCH_FROM`, `OP_VSR_MSG`), generalized `apply_repair_chunk<D>`, non-voting `WalLearner` (0% write-quorum tax, atomic two-phase CRC WAL apply, stale-key-pruning resync), and opt-in `StaticShardRouter` (`phase35b_track2_verify` **27/27 PASS** Win + WSL2, dogfooded in `live_auction`, `live_grid`, and `gfork_dash`).

**Verified Mechanical Sympathy, Algebraic Laws & Fourneau Web Stack (Phases 14–21)**
- Single-command audit gate `goose check --verdict [--contracts-mutate]`, Z3 algebraic law proving
  (`@associative`, `@commutative`, `@monoid(id)` + `EvalPureCall` + `const_globals` folding),
  Godbolt `GS_LIKELY`/`GS_UNLIKELY` + `cold, noinline` abort outlining, and portable `gs_lut16`
  (SSSE3 `_mm_shuffle_epi8` / NEON `vqtbl1q_u8` / scalar fallback) exported via `GS_API` to AOT & JIT.
- Z3-verified `stdlib/swar.goose` (`ascii_lower8`, `is_eight_digits`, `parse_eight_digits` at ~5.3 GB/s,
  `prefix_xor64`, exact Langdale–Lemire `odd_backslash_mask`, broadword `select64`, carry-free `add8_sat`),
  APL/BQN `stdlib/bits.goose` (`where`, `compress`, `prefix_xor`, `select_kth`,
  tail-safe `not`), `stdlib/std.goose` (`eytzinger_build`/`eytzinger_lower_bound`, `radix_sort_u32`/`u64`
  with constant-byte pass skipping: **4.0× faster AOT / 6.3× faster JIT** than `std::sort`),
  2-level 64-way `slot_pool::bitmap_pool<T>` (1.016 bits/slot), SwissTable `string_dictionary` (5 B/slot),
  and flat-arena equality saturation `stdlib/egraph.goose` with Z3-verified bitvector/TLA+/SQL rulesets.
- Complete Fourneau full-stack HTTP/1.1 + HTTP/2 + SQLite WAL engine (`packages/http_io`, `packages/sqlite`,
  `stdlib/{http,html,sse,crypto}.goose`, `stdlib/{base64,csv,json}.goose` SIMD/SWAR):
  SWAR `http::parse_request` (**5.40M req/s**), full RFC 7541 Appendix B Canonical HPACK Huffman,
  zero-cost `linear` `http::ResponsePort`/`StreamPort` + `sealed` proof witnesses (`http::ValidUtf8Witness`,
  `html::SafeHtmlWitness`), `nietras/Sep` `csv::scan_tape` (**2,465 MB/s**), SWAR `json` (**3.5–4.9 GB/s**),
  compiled streaming `#html"""..."""` templates + hybrid SSE2 `html::escape` (**77.7K–136.9K renders/s**),
  `stdlib/sse.goose` (standard SSE + Datastar/dmax hypermedia helpers), `stdlib/base64.goose` (SIMD
  standard + URL-safe), `stdlib/crypto.goose` (`to_hex` via `gs_lut16`, SHA-256, HMAC, HS256 JWT),
  `goose dev` hot-reload, `checks::forbid_blocking_in_handlers`, and the complete 6-benchmark Roux/Fourneau
  dragrace server & profiled 4-way comparative suite in [bench/fourneau/README.md](../bench/fourneau/README.md)
  (1.58 MiB binary; beats fair hand-written C on 4 of 8 workloads and ties on the other 4:
  Plaintext **42,850 req/s** (~1.00× C), Templates 23.7 KiB **25,714 req/s = 2.41× fair C / 7.20× Node.js / 8.95× Python**,
  SSE 10-ev **41,744 req/s = 1.16× C**, Conduit WAL Read **26,533 req/s = 1.17× C**, and async group-commit Conduit Write 8c
  **29,904 req/s = 6.11× C / 5.88× Node.js / 21.3× Python**).

**Contracts, proved by Z3 at compile time**
- `requires`, `ensures` (with `result`) and loop `invariant`, lowered to checks with the clause text;
  a Z3 tier (`src/z3prove.h`) proves what it can over the inlined code and keeps the rest as checks.
- Bitvector integers (wraparound and shift masking modeled), array lengths through push/pop/resize,
  value-ifs, `for` ranges, `while` conditions, invariants proved on entry and kept by one pass.
- Every contract broken at least once: vacuous proofs reported (V1); `--contracts-mutate` flips
  operators and moves literals and names which clause kills each mutant (V2, per clause).
- Bounds checks BCE kept are proved from contract facts (`--z3-bounds` for all functions).
- `--contracts-report`, `--contracts-test` (`// contract:proved|kept|vacuous`, `// z3:elide|keep`,
  `// mutants:...` annotations), `--no-z3`. No cost for programs without contracts.

**Compile-time execution (Jai style)**
- `#insert #run f(args);` at file scope and in function bodies: the generator runs on the embedded
  TinyCC and its emitted Goose text is spliced in.
- `let T = #run f(args);` bakes a value (numbers, structs, arrays, strings) as static data, with no
  re-parse: a 1M-entry table compiles in 0.3 s where printed literals took minutes.
- `--audit` lists every `extern fn` and `trusted fn` the program reaches, by source file.
- `#import_file "x" as name;` declares a `#run`'s file inputs (in the cache key by construction);
  a `#run` reading an undeclared file warns, and `--comptime-strict` refuses it.
- `#import` for generator-only modules, cache keyed by sources, files read and compiler version,
  `--comptime-limit` (CPU seconds), `comptime.fail(msg, file, line)`, `//#line` source maps,
  `comptime.decls`/`decl_*` declaration tables.
- Every run's text is dumped to `comptime-generated/`; errors, aborts and `-g` point there.

**Linear handles & `sealed` fields** (linear handles merged from upstream `fe4f36ad`)
- Upstream `linear`, `take`, `replace`, `trusted fn`, linear `slot_pool`/`slice_pool`.
- Fork addition: `sealed` fields, written only by the declaring file and `trusted fn`s.

**Data parallelism (Synced with Upstream `6a4acbf2` in `50A-Sync` `cc94230d`, `-1,580` C/C++)**
- Unified upstream SPMD `simd for`, `par for`, and `par simd for` on `gs_pool` with `distinct` slice aliasing guarantees, `.chunk()` / `.chunk_at()` partitions, `--simd <level>[+]` + `--simd-report`, and deterministic int & float `reduce var` (Gfork's earlier `reduce(op)` and duplicate CPU `ParCheck`/`gs_par` stack were deleted cleanly in `50A-Sync`; `src/par.h` is now strictly Gfork-only `#gpu::kernel`).
- `E1` pure-scalar 1-ULP minimax math (`math::fast_{exp,log,sin,cos,tanh,sigmoid,gelu}_f32`) auto-vectorizes across AVX2/AVX-512/NEON/WASM128 via `simd for`, and `E3` feeds `distinct` + `TableBounds` into Z3 (`src/z3prove.h`).
- BCE `i + K <= s.len` window invariant + proven `assert(...)` elision, no-alias hints (`GS_IVDEP`), and `restrict` on slice parameters.

**Standard library and runtime**
- `stable_sort` from Odin's hodgepodge sort (fluxsort partition, branchless merge): 2.2-5x faster.
- Float to text by Schubfach: 21x faster, digits identical to the old code.
- `each_split` via memchr (2.6x), `parse_int` base 10 (1.6-1.8x), `valid_utf8` (new),
  `load_le64/32`, dictionary lookups with a caller's hash and equality (`ordered_dictionary`),
  `rand_range` overflow check (upstream `fe4f36ad` also brings `mul_hi`/`mul_wide`/`add_carry`/`sub_borrow` and `goose run -g` backtraces).
- `bool as i64` (any integer, `as!` too) is 0 or 1; `filter` and `retain` write every element and advance
  by the condition (no branch per element); `bits`: a bit array in `u64` words with compare-to-mask
  `from`, `and/or/xor/andnot`, `count` and a ctz `each_set`.

**Soa structs and zero-size fields**
- `soa struct R { ... }` stores each top-level field as its own 64-byte cache-line-aligned column in
  one growable region, with one length and one bounds check; rows iterate by value, row literals,
  `copy`, per-column `trim_memory`.
- Release x86-64 builds default to `-march=x86-64-v2` (respecting explicit `-march=`/`-mcpu=`),
  giving hardware `popcnt`/`pshufb`/SSE4.2 (`bits::count` 3.45x faster); `simd fn` AVX2/AVX-512
  dispatch now builds under both GCC and Clang, and `par for` pool counters are cache-line padded.
- Portable hardware-backed primitives (`byte_mask64`, `bits::from_byte_set` — 6.4x faster on 10 MB
  JSON structural scan, `match_byte16`, `match_high_bit16`, `prefetch_read`/`prefetch_write`,
  `add_sat`/`sub_sat`), Z3-verified `stdlib/swar.goose` (11/11 kernels proved at `-O0`), and
  SwissTable default `stdlib/dictionary.goose` (aligned 16-byte SIMD `sealed tag: u8` groups on
  64 B-aligned `soa`, 87.5% load, 9 B/slot sets via `dictionary<K, empty>`, tombstone-free
  `WasNeverFull` erase, in-place cycle-chasing rehash; up to 3.8x faster iteration, 1.6x faster
  sets/misses, and up to 2.35x less RAM at high load; no duplicate `swiss_dictionary` module).
- An empty struct takes 0 bytes as a field: `set` is `dictionary<K, empty>`, 9 B per u64 slot.
- `ordered_dictionary` (dense insertion order, 4-10x faster iteration, and caller-hashed
  `find_hashed`/`get_or_insert_hashed` interning tables) and `string_dictionary` (owns its text
  keys in a byte arena).

**More from the prover**
- Modular calls: the callee's `requires` checked and `ensures` assumed at a call, only its
  effects forgotten; `old(e)`; overflow freedom as a proof goal; statement-deletion mutants.
- Checked `pure fn` (`src/purity.h`): no global/ref writes, no extern/I/O; pure calls stay
  uninterpreted functions in Z3 instead of forgetting state, and `--comptime-pure` restricts `#run`
  generators to `pure fn`s plus compiler hooks.
- `--contracts-prop`: seeded property tests generated from `requires`/`ensures`/`invariant` clauses
  (`src/propgen.h`, no Z3; measured against Z3 on 55 mutants in `bench/contracts_prop_vs_z3.py`:
  14 Z3 kills vs 14 prop kills + 11 aborts, 6 Z3-only on loop invariants, 6 prop-only on array
  contents).
- Exact finite-domain integer `match` exhaustiveness (`u8`/`i8`/`u16`/`i16`/`u32`/`i32`/`u64`/`i64`
  interval-union coverage lets exhaustive matches omit `_` and emits `else {` for the final arm),
  unreachable `_` warnings on fully covered non-generic integer and enum matches, `ensures`
  literal-return coercion (`return 255;` in `-> u8`), Z3 `MatchExpr` modeling with Elixir/Castagna
  first-match complement narrowing (for both integer and enum matches), implicit lossless integer
  widening in Z3, and preserved tail values across `-O1` `InlineBlock`s; verified by
  `test/contracts_match_laws.py` differential compiler-law tests.
- Extended `?` and `??` sugar for `(T, bool)` fallible returns, optional references `T?` (preserving
  `T&` lvalue references on `e?` and coalescing `T? ?? fallback`), and 2-variant `Ok`/`Err` and
  `Some`/`None` result/option enums (`ensures` verified on `?` early failure).
- `match` ergonomics (0 new reserved keywords): inclusive `..=` integer ranges, `if cond` arm
  guards (with exhaustiveness soundness and Z3 complement narrowing), and zero-copy string literal
  + `{capture}` slice patterns (`"GET {path} HTTP/{ver}"`) with compile-time provenance checking.
- Struct update syntax (`Point { x: 1, ..base }`): single-evaluation base binding, `const`/mutable
  reference borrowing without copying the whole struct, generic argument inference from `base`,
  `sealed` field protection, and `linear` move compatibility.
- Automatic `hash_fields<T>` fallback for struct keys in `hash(k)` (custom `fn hash` overloads
  still take priority).

**From Roc's playbook**
- `hash_fields<T>`: a key type's hash derived over its fields; `json::read<T>`/`write<T>` derived
  over fields and variants.
- `dust`: the DUST notation (reader, compact/pretty/JSON writers, lossless to JSON) and typed
  `dust::read<T>`/`write<T>` with no tree and no per-field allocation; errors name the path.
  `derive` holds the field and variant walks both formats share.
- `--audit` & `--audit-policy <file>`: reports reachable `extern`/`trusted` functions by file and
  enforces first-match-wins allow/deny policy rules (`stdlib`, `package`, `*`, path substrings).
- `stdlib/cap.goose`: sealed capability handles (`RootCap`, `Fs`, `Clock`, `Rng`, `Net`) with
  directory-jail & attenuation helpers pairing with `--audit-policy`.
- `#import_file "path" as name;` and `#import_dir "path";`: declare file and directory read
  capabilities for `#run` under `--comptime-strict` with cache invalidation on edit.
- Contextual top-level `expect <expr>;` & `@expect pure fn` (`--expects`), batched and content-cached
  in `GOOSE_HOME/expects/`.
- `goose sim [--seed N] [--steps N] [--trace out.jsonl] [--verify-tla Spec.tla]` + `stdlib/sim.goose`
  (deterministic baton scheduler, virtual clock, SplitMix64 PRNG, fault injection, V4 check fire
  counters `sim::verify_fired`, JSONL trace recorder) + internalized TLA+ model checker in
  `tools/tla/` (`ModelValue`, `Sequences`, `TLC :>/@@`, `CONSTRAINT`/`VIEW`, `--trace` validation).
- Shared `goose_core` CMake `OBJECT` library + PCH reuse across `goose` and `goose_lsp_test`
  (2x faster header rebuilds).
- Stage 1 lazy post-Purity flat SoA reflection tables (`CallEdgeRow`, `EffectRow`, `FnLocRow`,
  `BodyNodeRow` over `gs_ct_table`) + Stage 2 `#check #run` (`check_error`/`check_warn`/`check_note`,
  `ct_add_requires`/`ct_add_ensures` with bounded single re-check) + built-in `stdlib/checks.goose`
  (`must_use`, `forbid_effects`, `api_diff`).
- Roux-style compile-time `STRICT` SQLite checker (`stdlib/sql.goose`: parameterized `sql"""..."""`
  with `@const_check` injection guard + `sql::define_query` schema validator emitting typed Goose row
  structs) and `stdlib/build.goose` content-addressed DAG runner with cycle detection and manifest
  caching.

**Networking and worker mailboxes**
- `packages/tcp` (upstream PR 383's blocking TCP package) plus `tcp::watch(fd)` for waking idle
  `recv`/`accept` waits; fan-out benchmark (`bench/net/`, E1).
- Per-worker mailboxes (`mput`, `mput_all`, `mget`, `mpoll`, `os::worker_id`, `os::mail_fd`),
  modeled in TLA+ (`docs/design/addressed_queues.tla`) with 7 seeded faults killed.

**Fixes and tools**
- `goose format` on the compiler stack, JIT headers beside `-o`, the runtime I/O test on drives
  without file modes, the package-fetch test on local storage.
- Cross-platform: Windows JIT cleanup (aligned free) and Debug compiler stack, an ASan leak in
  `par for`, the tree-sitter and VS Code grammars for the fork's syntax.
- `bench/compile_cost.py` (compile-time cost per feature), `scripts/upstream_watch.py` (what
  upstream changed since the last check).
- Concurrency fixes: atomic `#run` cache publish with torn-entry rejection, git package update by
  swapping in a fresh checkout, documented queue-addressee pitfall.
- TLA+ checker (2026-12-09), found by checking external specs against TLC:
  - `SYMMETRY Permutations(A) ∪ Permutations(B)` reduced by the listed permutations only, not by their
    products as TLC does, so symmetric states stayed apart (8 distinct states where TLC finds 7). The
    group is now built once (`sym_load` in `engine.goose`, shared by `tlc` and generated checkers).
  - The orbit fingerprint was the least of n hashes, skewed small, and the seen set places a
    fingerprint by its top bits: every state probed from the first slots. It is remixed now, and the
    per-permutation value hashes are memoized. A symmetric 834k-state model: 550 s before, 17 s now
    (TLC 57 s).
  - `tla2goose` ignored `SYMMETRY` (a stub hook); it now compiles it through tier 1.
  - Tier-2 code for a set kept as a bit mask called `shape_escape`, which no module defined, so such
    checkers did not build; `rt2.goose` defines it (exit 4: rerun at tier 1).
  - Tests: `tla_examples_verify` 2d (union symmetry, interpreter), 7b (tier-2 set), 7c (compiled
    symmetry).
- TLA+ checker, second pass (2026-12-09), an external corpus of 94 cfgs run in both modes against
  TLC: 82 of 94 gave TLC's counts and verdict interpreted and 70 compiled; now 93 of 94 in both (the
  94th is PlusCal that needs translating first, which TLC refuses as well). Fixed:
  - `THEOREM`, `LEMMA`, `PROPOSITION`, `COROLLARY` (and their proofs) were refused; they are skipped.
  - A constant of an instanced module that the cfg gives no value (`INSTANCE M WITH C <- e`, or the
    same name in the instancing module) was refused; it is substituted as a variable is. Only the
    constant modules a module `EXTENDS` get a shared instance (one that is only instanced gets its
    `WITH`).
  - A refinement property `Abs!Spec` was refused: its `Init` is now asked of the initial states and its
    `[][Next]_v` of every step, worded as TLC words them (`Property CInit is violated by the initial
    state`, `Action property line L ... of module M is violated`), interpreted and compiled.
  - `ENABLED` inside a predicate `Init` (an induction check, `Init == TypeOK ∧ Inv`) read the state
    before it was assigned; the values assigned so far are the state it is asked about.
  - Compiled: a model value compared with a string failed ("comparing values of different kinds",
    which TLC and the interpreter allow), and `SUBSET` of a state-dependent set was not compiled.
  - Compile time of generated checkers, measured on the same corpus: every constant value was written
    as statements (31k values, 250k lines), now a data table decoded at startup (`rt_setup_table`);
    a predicate of `Init` such as `∧ Inv` and every `ENABLED A` were inlined at each use, now one
    function each; a step `(∃ a ∈ S : ∨ A1 ∨ ... ∨ An) ∧ B` was one 16-20k-line function, now one leaf
    per disjunct and per element of a small constant `S` when the conjuncts before it make no choice
    (same successors in the same order). The largest program went from 293k lines and a 351 s gcc
    build to 12k lines and 13 s; the largest build is 14 s.
  - Tests: `tla_examples_verify` 8a-8f (35/35, each case interpreted and compiled, results pinned to
    TLC).

**Phase 31 (Stages 31A–31D ✅ COMPLETE) — Strict `#`/`@`/`$` Sigils, Observable Unbounded Comptime, Beyond-Spock Engine, Native `@spec`, Verified GPU Exact BFS & 90/10 CLI Unification**
- Strict 4-sigil split (`#`/`#!` comptime/codegen, `@`/`@!` formal verification ONLY, `$` string/template control flow `$for`/`$if`/`$else`/`$do`/`${=raw}`, `const` immutability), full `lsp_protocol.py` / `format.py` / `tree-sitter` (47/47) parity, unbounded observable `#check` with stderr heartbeats + recursion/RSS guards + cached native `#comptime(native)`.
- `--exact` 0-collision BFS, Z3 Arrays/Sets/Records + Houdini k-ind + CTI + BMC + Spacer `tla2goose --prove`/`goose --tla-prove`, CTL/Büchi LTL/`@history`/`@deadline`/DTMC/POR/`--check-coverage`, compiled `--trace` v2, unified text/JSON/SARIF 2.1.0 verdicts.
- Native Goose `@spec` (`stdlib/spec.goose` sharing host `sealed struct invariant`, exact structural BFS, CTL/LeadsTo, zero-alloc in-memory `TraceMonitor<M>`, Stage 2/3 Z3 refinement injection & live `goose lsp` `inlayHint` badges), `tla2goose --lift` (`docs/design/io_ring.tla` 716k exact states in **965 ms = 12.3×** vs `tlc --exact`, bit-exact), thin `#check #run tla::check_file/check_inline`, and **Verified GPU-Resident Exact Frontier BFS** (`stdlib/gpu_bfs.goose`, PTX 6.0 64-bit atomics proved abortfree/race-free, exact out-of-core frontier-overflow-safe disk spill): **16.78M exact states in 176.8 ms kernel (`94.90 Mstates/s` = 50.5× CPU Win) / 179.6 ms (`93.42 Mstates/s` = 61.9× CPU WSL2)** on GTX 1050 Ti.
- **Stage 31D (90/10 CLI Unification & Agent Onboarding)**: `--audit --format=json` (reachable native C `c_sources`/`c_headers` + deterministic cross-OS `c_hash`), `--verdict` `surviving_traps` JSON/SARIF/text breakdown (`bounds`/`div`/`overflow`/`assert`/`abort` matching codegen 1:1), `--comptime-trace` RAII sorted duration + child/host peak RSS summary footer (`jit`/`native`/`cached`), `--profile <fast|default|checked|release>` (`checked` = `-O3` + `GS_DEBUG=1` + runtime contracts ON: **23.0× faster** than `--debug` on 200M signed-overflow loop), `stdlib/prof.goose` RFC 8259 JSON baseline save/compare + `--max-regress` CLI parser, `docs/agents.md`, `docs/llms.txt`, and living docs (`docs/gfork_cli_flags.md`, `docs/gfork_comptime.md`, `docs/gfork_verification_and_formal.md`) synced.

**Phase 32 / Stages 32A–32C (✅ DONE — 4-round `/ponytails` CONVERGED) — Parallel Multi-Assign, High-Speed Stdlib & Pure-Goose Agent CLI Suite (`ggrep`, `gfd`, `gdu`, `gjq`, `gawk`)**
- Parallel multi-assign `a, b = x, y` (`src/{parser,dump,typecheck_flow}.h`, `tree-sitter` **48/48**): N-RHS comma assignment with temp-first evaluation for sound swaps (`a, b = b, a`) and `Ident`/`Dot`/`Index` flexint target type hints (`lot.tag, lot.flags = 5, 1024`, narrowed optionals).
- `stdlib/regex.goose` (extended upstream in-place): zero-DFA exact-literal AVX2 `find_bytes` fast path, O(1) anchored-literal `lit_anchor` (`^lit`/`lit$`/`^lit$`), anchors/word-boundaries/multiline (`^`, `$`, `\A`, `\z`, `\b`, `\B`, `(?m)`/`(?-m)`), single-pass `O(N*M)` leftmost-first unanchored PikeVM (immune to ReDoS, exact lazy quantifiers), anchored captures, 100% upstream compat (`stdlib_regex` + `step6_features` 17/17).
- `stdlib/zstd.goose`: pure-Goose RFC 8878 Zstandard decoder (multi-frame/skippable, Raw/RLE/Compressed, 1- & 4-stream Huffman + 2-state FSE weights, FSE/RLE/Predefined/Repeat sequences, `min(Window_Size, 128 KiB)` block cap, `xxhash64` checksum — bit-exact vs `libzstd` on 210 KiB `-1`/`-3`/`-19`).
- Fast `d_type`-aware dir scanning (`os::read_dir_fast` via Linux `getdents64` / Win `FindFirstFileExW(FindExInfoBasic)`, `os::read_dir_du` with exact 32 B hardlink `(dev, ino, bytes, disk)` records), hierarchical `fs::GitIgnore` (`fs::ignore_load_from_raw` eliminating 2 failed `open()` syscalls/dir, `pack_gitignore`/`unpack_gitignore`), `fs::PathArena`, and `fs_par::walk_parallel`.
- **Pure-Goose Agent CLI Suite (`tools/cli/{ggrep,gfd,gdu,gjq,gawk}.goose`, `build.goose` `goose do cli-tools`, `bench/cli/`, 0 C deps, 0 `unsafe`, `--release --cpu=x86-64-v3 --lto=thin`, 0-diff parity vs fastest Rust/C/Go rivals on WSL2 ext4)**:
  - **`ggrep` (262 KiB ELF)**: AVX2 literal/DFA/PikeVM + in-process `.zst`/`.gz`/`.lz4` (`-z`) + `--json` — **`8.09 ms`** (**`1.26×` `rg`**, **`1.02×` `ugrep`**, **`2.62×` less RAM**, **`19.4×` smaller** than `rg`; `-z` 40-shard `.zst` **`3.74 ms` = `4.93×` `rg -z` / `2.30×` `ugrep -z`**).
  - **`gfd` (182 KiB ELF)**: fused inline-filtered parallel walk + multi-dot `-e`/smart-case/`--json` — **`6.65 ms`** (**`1.46×` `fd`**, **`4.30×` `bfs`**, **`2.45×` less RAM**, **`19.5×` smaller** than `fd`).
  - **`gdu` (78 KiB ELF)**: parallel `read_dir_du` + 128-bit `(dev, ino)` ancestor-propagated hardlink dedup + `--json` — **`15.08 ms`** (**`5.35×` `du`**, **`3.10×` `dust`**, **`2.61×` `dua`**, **`4.34–5.04×` less RAM**, **`68.6×` smaller** than `dua` / **`142×`** than `du`).
  - **`gjq` (250 KiB ELF)**: zero-DOM streaming RFC-8259 fast path + general jq AST/evaluator (`-r/-c/-S/-s/-n/-R/-e/-j/-f/--arg/--argjson`) — 25 MB NDJSON **`64.8–82.0 ms`** (**`6.69–8.05×` `jaq`**, **`9.0–9.4×` less RAM**, **`5.73–6.55×` `jq`**, **`11.0–13.9×` `gojq`**, **`17.6×` smaller** than `jaq`).
  - **`gawk` (350 KiB ELF)**: stack bytecode VM + superinstructions + lazy SIMD/SWAR field splitting + inline anchored prefilter + safe compacting `rt.strs` GC — 30 MB CSV **`24.5–84.6 ms`** (**`5.40–6.72×` GNU `gawk`**, **`1.83–1.93×` `mawk`**, **`2.29–4.87×` `goawk`**).
  - Verified via `phase32c_verify` (**4/4**), `phase32b_verify` (**4/4**), `phase32a_verify` (**4/4**), `stdlib_regex` (**100%**), `format.py` (**100%**), `lsp_protocol.py` (**100%**) on Win + WSL2; full ledger in [docs/benchmarks.md](benchmarks.md) §7.
- **Stage 32D (✅ DONE — 5-round `/ponytails` CONVERGED `0 P0, 0 P1, 0 P2`) — Unified Zero-Overhead Pattern Matching Core, 6-Site Destructuring / Case-Function Parity & `#match_expansion`**:
  - **O(1) `StrPat` Prefix-Trie + Inline `gs_pm_le64`/`32`/`16` & Typed Captures**: Length-switch + discriminating-byte trie + inline word compares + underflow-safe `gs_pm_parse_i64`/`u64`, `${name}`/`${_}`/`${id: i64}`/`${p: lo..=hi}`/`${ok: bool}`/`${pat: fn}`, `$${` escape, and compile-time shadowed-arm warnings (**18.9–20.7 ns/op** vs **48.4–57.3 ns/op** linear chain = **`2.55–2.91×` faster**, median **`2.56×`**, 0 allocs; dogfooded in `http::mime_for_ext` and `stdlib/platform/web.goose` retiring `stdlib/dispatch.goose` route codegen).
  - **Unified Recursive `RPat` AST, Multi-Scrutinee `match`, 6-Site Destructuring & Multi-Arg Case Functions**: Single `RPat` + `LowerRichMatch`/`PmEmitIrrefutable` across `match`, `is`/`guard`, `let`/`var`, `for`, `fn`/Case-Fn headers, and closures; unified 1D/ND Case-Function `TryDispatch`/`EmitDispatch` (-145 LOC duplication, full `varmode` `&` parity); O(1) 2-level Enum+`StrPat` specialization; full Optimizer/BCE/TRE/Codegen/Z3 (`EarlyBlock`, `Break::val`, `HasLoopBreak`, `Summarize`) wiring; `#extract`, `#bits`, and Stage-1 `#match_expansion` + `#body(i)`.
  - Verified via `test/phase32d_verify.goose` (**7/7** Win + WSL2 JIT+Z3/`checked`/`fast`), `contracts_match_laws` (**3/3**), `bench/fourneau/server.goose`, `format.py` (**100%**), `lsp_protocol.py` (**100%**), and `tree-sitter` (**49/49 = 100.00%**, generation 5.3× faster at 9.7s).

**Phase 33 (Stages 33A–33C ✅ COMPLETE — Multi-Round `/ponytails` CONVERGED) — General "Jepsen-at-Home" & TigerBeetle VOPR Storage Verification Framework**
- **Stage 33A (`stdlib/storage_sim.goose`, `packages/http_io/src/io_ring.c`, `stdlib/io_ring.goose`)**: Unified `BlockIo` over `DirectIoRing` (4096-aligned `rx_slab`, Linux `io_uring` `O_DIRECT` + `IORING_OP_READ`/`WRITE`/`FSYNC`/`FDATASYNC` + `O_CLOEXEC` + `EINTR`/short-I/O loops + `dir_fsync`, Windows overlapped `FILE_FLAG_NO_BUFFERING | FILE_FLAG_OVERLAPPED` IOCP, chunked >64 KiB I/O) and `SimBlockDev` (write-cache reordering, 512 B sector-granular torn writes of any size, bit-flips, LSE `-EIO` + overwrite heal, misdirected/dropped writes, stale reads, gray slowness, vanished unfsynced files, full-state deterministic `sim_dev_hash`, arbitrary-depth exhaustive crash-at-every-write-boundary replay), plus `SimNet` & `SimClock` (`phase33a_verify` **7/7 PASS** Win IOCP + WSL2 ext4 `io_uring` + fallback).
- **Stage 33B (`stdlib/linearize.goose`, `stdlib/elle.goose`)**: Porcupine-class 256-bit `Mask256` Wing–Gong/Lowe linearizability checker reusing pure `@spec` sequential models directly (`VisitKey` exact memoization, indeterminate/crashed op semantics, reverse-chronological 1-minimal counterexample shrinker, XML-escaped ns-precision ASCII/SVG timelines); Adya DSG cycle detector (iterative Tarjan SCC, prebuilt CSR G-single BFS, key-indexed active-write CSR, cycle-closure multi-append G1b, active `Indeterminate` tx DSG + `rt`, prefix-exact MR, anti-symmetric equal-ts session RYW/MR, rank/overwrite-aware crash durability) killing all **11/11** seeded anomalies plus clean List-Append & Conduit relational runs (`phase33b_verify` **8/8 PASS** Win + WSL2).
- **Stage 33C (`stdlib/sim.goose`, `stdlib/gpu.goose`, `stdlib/gpu_vopr.goose`, `stdlib/checks.goose`, `src/query.h`, `src/gpu_emit.h`, `src/par.h`, `src/main.cpp`)**: VOPR engine (`--check-coverage`, `sim::swarm_init`/`swarm`/`swarm_enabled`, `sim::fault` BUGGIFY constant-folded to `false` in `--release` via `BUILD_RELEASE`, `sim::shrink_ops`/`shrink_steps`, `--verify-determinism`, `goose sim --explore-schedules N --explore-depth D` + auto-shrink + `--replay-schedule 'CSV'`); `goose query validity <file> <Fn|*> <sources> <invalidators> [--format=text|json]` (pre-Optimizer intra-procedural forward dataflow over `AsCast` aliases, lowerings, `FlowScope` `EarlyBlock`/`Break`/`Continue`, and loop fixpoints); O(V+E) CSR `checks::stdlib_coverage`; and trap-safe branchless PTX 6.0 `setp`/`selp` `match` (unit enums with 1 B/2 B ABI + int ranges) + `#bits` + `gpu::warp_ballot` (`vote.sync.ballot.b32`) + 1-atomic/warp `gpu::warp_alloc_u32` (`shfl.sync.idx.b32`) powering `stdlib/gpu_vopr.goose` at **`39.5M` seeds/s (`5.06B` transitions/s)** on GTX 1050 Ti with `59/59` bit-exact GPU==CPU parity (`phase33c_verify` **7/7 PASS** Win + WSL2 + GPU).

**Phase 34 / Stage 34A1 (✅ DONE — 4-round `/ponytails` CONVERGED `0 P0, 0 P1, 0 P2`) — Core Bleed-Down Amplifiers (M1–M4), Pure-Goose AVX2 `stdlib/blake3.goose` & Single-Node Verified `stdlib/gfork_core.goose`**
- **M1–M4 Bleed-Down Amplifiers**: Stage-1.5 `#insert(whole_program) #run` (`src/{ast,passes,parser,main}.h/.cpp`, `src/tu_parser.cpp`, `tree-sitter` **49/49**) seeing all imported files' Stage-1 reflection tables with `propagate_emitted_imports` topological global init ordering and `#platform entry` re-drain; fail-closed O(V+E) CSR `checks::forbid_os_io_in_sim()` (`stdlib/checks.goose`); unified RFC 8259 JSONL + sanitized Mermaid `sequenceDiagram`/`flowchart LR` + XSS-safe `inspect_html` (`stdlib/trace_ir.goose`); and zero-C++ atomic `defaults < JSON < ENV < CLI` config lattice + collision-safe `@config` loaders (`stdlib/config.goose`).
- **`stdlib/blake3.goose`**: Pure-Goose scalar + 8-way AVX2 `simd fn compress_block_8x` BLAKE3-256 (`<= 1 KiB` fast path, exact 8 KiB AVX2 path, `Hasher`, `keyed_hash`, `derive_key`, `hash_pair`, constant-time `digest_eq`, 11/11 official BLAKE3 v1.0 vectors, **`778 MB/s`** WSL2 / **`481 MB/s`** Win on 64 KiB `--release --cpu=native`).
- **Single-Node `GforkCore` (`stdlib/gfork_core.goose`)**: Double-buffered 4 KiB A/B superblocks (`#bits` + 50-segment catalog + CRC32C), monomorphized `BlockIo` (`DirectIoRing` `O_DIRECT` + `dir_fsync` & `SimBlockDev`), per-worker lock-free SPSC rings + CRC32C hash-chained `#bits` WAL, FASTER/WiscKey 3-Zone Hybrid Log (`sealed struct HybridLogBounds`, Cold `O_DIRECT` BLAKE3 segments, never `mmap`), live-epoch MVCC reclamation + arena compaction, BLAKE3 content-addressed incremental snapshots + fail-closed PITR `restore_until`, reactive `CommitNotice` + `>16`-key overflow + wired `sealed struct SubRingState`, `_cursors/<group>` lag bounds, unpinned `snap_as_of(lsn)`, and verified `@spec` models **`gfork_hybrid_log`** (392 states) & **`gfork_watch`** (324 states) (`phase34a1_verify` **12/12 PASS** Win + WSL2, 0 warnings).

**Phase 34 / Stage 34A2 (✅ DONE — Multi-Round `/ponytails` CONVERGED `0 P0, 0 P1, 0 P2`) — Mechanical Sympathy Tier A-Core, Core Safety Bleed-Forwards, Opt-In `stdlib/merkle_log.goose` & Multi-VSR HA `stdlib/gfork_vsr.goose`**
- **Mechanical Sympathy Tier A-Core (`src/runtime/runtime*.h`, `src/build.h`, `src/codegen*.h`, `src/typecheck*.h`, `src/type_queries.h`, `src/z3prove.h`, `stdlib/{std,crc32,storage_sim,gfork_core}.goose`)**: 3-way SSE4.2 `crc32q` + `pclmulqdq` fold (`gs_crc32c_bytes`, race-free `gs_hw_ensure_init()`, ARM64 ACLE + slice-by-4 fallback) hitting **31.21 GB/s Win Clang (128–131×)**, **30.03 GB/s WSL2 GCC (239×)**, **31.80 GB/s Win JIT (765×)** over scalar and **0.075–0.084 ms** `GforkCore` 128-op WAL+Cold; 17 `runtime_ext.h` helpers upgraded to `static GS_INLINE`; `sse4.2,pclmul` in `GS_SIMD_TARGET1/2`; `-falign-functions=32` (+ GCC `-falign-loops=32`) under `--release`; 128 B-aligned `soa` `GS_ASSUME_ALIGNED(p, 128)`; `likely`/`unlikely`, borrow-preserving branchless `select` (`cmov`), `cpu_pause`, `prefetch(0..3)`, `#align(N)` (`1..4096`) + `std::CachePadded<T>` + acquire/release `std::AtomicSnap<T>`, and AVX2/SSE2 `mem::copy_nt`.
- **Core Safety Bleed-Forwards**: Nominal `stdlib/time.goose` (`MonoNs` vs `WallSec` + `SystemClock`/`SimClock` with sub-second carry) and transitive `holds_note<T, "name">` (`tree-sitter` **49/49**) auto-redacting `#secret`/`#pii` fields in `config::format_summary`.
- **Opt-In Tamper-Evident Ledger (`stdlib/merkle_log.goose`) & Multi-VSR HA (`stdlib/gfork_vsr.goose`)**: O(1)-indexed RFC 6962 BLAKE3-256 MMR + checkpoint-bound Dual Proof + 64B `Signer` seam + `.Compactable`/`.Forever` retention (**10/10** adversarial attacks rejected, `@spec gfork_merkle` **370 states / 1,064 trans**); 3–6 replica clock-independent VSR-lite (`match r.role, msg.kind`, `sealed struct VsrLogState`, lagging-primary DVC sync, stale-suffix rollback, VSR §4.2 step-5 `PrepareOk`, continuous scrubbing + LSE online repair + fail-closed `safe_halt`, crash-safe non-overlapping compaction, `version_fence` persisted in superblock bytes `4092..4096`, `@spec gfork_vsr` **7,742 states / 26,756 trans**). Verified via `test/phase34a2_verify.goose` (**8/8 PASS** Win + WSL2 + `prof` baseline).

**Phase 34 / Stage 34B (✅ DONE — 4-round `/ponytails` CONVERGED `0 P0, 0 P1, 0 P2`) — Tier A-Tooling, Tier C `@verify::shadow`, Share-Nothing `GforkKV`, Durable-Intent 2PC, Wire/RESP3, Real OS Jepsen Chaos & Dogfoods**
- **Tier A-Tooling & Tier C `@verify::shadow` (`src/runtime/runtime_{ext,os}.h`, `src/parser.h`, `src/comptime.h`, `src/build.h`, `src/main.cpp`, `stdlib/{os,prof,ilp,comptime,checks,crc32,std}.goose`)**: `prof::rdtscp()`, `linear prof::PmuHandle` (`perf_event_open` hardware IPC/brmiss/llcmiss + page faults), Muratori `prof::repeat_test`, `goose asm <file> <Fn> [--cpu=native] [--mca] [--opt-remarks]`, cache-bypassing `goose build --opt-remarks`, `os::pin_thread`, `linear os::HugeBuf`, `stdlib/ilp.goose` (`prefetch_pipeline`, `prefetch_gather_u64`, collision-safe `#align(128)` `SingleFlight`, fail-closed 2-gen `RollingSet`), and unified Stage-3 `@verify::shadow("pure_ref")` (active in `--profile checked`/`goose test`/JIT, 0 ns elided in `--release`, dogfooded on `crc32::crc32c_update`).
- **Share-Nothing `GforkKV`, Durable-Intent 2PC, Wire/RESP3 & Crash-Atomic WAL Rotation (`stdlib/{gfork_core,gfork_2pc,gfork_kv,gfork_wire,gfork_ckpt}.goose`, `stdlib/gpu_bfs.goose`)**: 1..60 `#align(128)` Virtual Shards, crash-atomic superblock-embedded durable cursors across `rotate_wal` (`SB_MAX_SEGS=48`, `group_len 1..64`) + `advance_lsn_floor`, atomic single-`commit_batch` cross-shard 2PC (`@spec gfork_2pc` **653 exact states / 1,100 trans**, 0 violations, 0 deadlocks, `LeadsTo NoIndefinitePreparedLocks`), Hot flat SwissTable + Cold `O_DIRECT` BLAKE3 + 8-in-flight MLP `kv_mget_indices` + optional `ordered = true` (`select`/cmov range scan), `StrPat` pattern pub/sub, `_cursors`/`_dlq`/`_idem`, witness-bound Total-Cluster-Annihilation PITR DR (`snap_hash` + BLAKE3 WAL chain), pipelined `#bits` `0x474B` wire + DoS-bounded RESP3, and crash-atomic versioned chunked `gfork_ckpt` wired into `stdlib/gpu_bfs.goose`.
- **Dogfoods, Real Multi-Process OS Chaos & Benchmarks (`tools/gfork_dash.goose`, `bench/gfork_kv/`, `test/phase34b_verify.goose`)**: `gfork_dash` 3-node VSR Chaos Mission Control (`--selftest` PASS), real OS `SIGKILL` 40-key WAL-rotation `jepsen_chaos` (`recovered_lsn=41 keys=41`, Elle + Linearize PASS), and `compare.goose` (`gfork_kv_hot_get` **25.8–27.3M Win [61.1–69.3× SQLite WAL]** / **15.6–21.0M WSL2 [39.7–47.8×]**, `mget_mlp` **42.5–62.2M [`ipc=3.29`]**, `range64` **1.62–1.99× SQLite B-Tree [`ipc=3.57, brmiss/Ki=0.0040`]**, `wire_bits_p16` **1.90–1.95× RESP3**, `cold_io` **8.5–19.3k ops/s**). Verified via `phase34b_verify` (**10/10 PASS** Win + WSL2).

**Phase 34 / Stage 34C (✅ DONE — Step 0 + Tracks 1–3, Multi-Round `/ponytails` CONVERGED `0 P0, 0 P1, 0 P2`) — Comptime/Dev Hardening, Native-Speed Codecs, Zero-SQL `GforkRecords` Conduit Showdown, Datastar Shared-Stream SSE & 5-Gate DX Checkpoint**
- **Step 0 — Core Foundation Hardening & 2-Tier Storage Split**: Fixed 8 compiler soundness/trust-boundary holes (`ast.wrap_uid++` in `InstrumentFnBody`, pre-cache `--comptime-strict`/`--comptime-pure` + BLAKE3 `ComptimeHash`, One-Way Phase Ratchet `Synthesize → Freeze → Verify` re-snapshotting `snap_tables`, macro `fileidx` origin tagging on `MayMutateSealed`, `--audit` `comptime_tcb`, closed-world `--verdict` buckets + `shadow_tested` vs `proved`), pre-parse source-graph warm-cache fast path (`<0.2 ms`), Stage-0 const `#note` evaluator (`<0.1 ms`), batched `#check #run`, `(file, line)` + `//#line` emission, `BUILD_MODE` + Level-1 `app::wire(...)` freezing `#platform web` as Level-0 sugar, `src/dev_daemon.h` `splitroots`/`knownrootparams` migration + `nativersps` unblocking `goose dev` with `io_ring`/`sqlite` linked (**`9.9 ms`** compile / **`187.7 ms`** w/ GNU `ld.bfd` = **`10.34×`** vs cold), LSP `comptime-generated/` read-only stale fallback (**0** cascading unknown symbols), deleted duplicate `linearizability.goose`/retired `dispatch.goose`, and split clustered/ledger modules (`gfork_{vsr,2pc,wire}`, `merkle_log`) into `packages/gfork_cluster/` + `stdlib/specs/`.
- **Track 1 — Native-Speed Pure-Goose Compression Core (`stdlib/{compress_core,gzip,zstd,brotli,crc32}.goose`, `tools/cli/ggrep.goose`)**: 4-way PCLMULQDQ IEEE `crc32` (**27.0 GB/s** Win L2 / **14.1 GB/s** WSL2 DRAM); shared 64-bit `BitWriter`, canonical Huffman, and LZ77 matcher; 10-bit flat Huffman LUT + 64-bit refill + `checkfree` 8 B wildcopy `gzip` (**`16.61 ms` = `1,165.8 MB/s` = `2.23×` C `zlib 1.3.1`**; `ggrep -z` `.gz` **`20.96 ms` = `1.64×` `ugrep -z` / `1.57×` `rg -z`**); 4-stream interleaved Huffman + branchless refill `zstd` (**`30.58 ms` = `633.3 MB/s` = `1.03×` C `libzstd 1.5.7`**); pure-Goose RFC 7932 encoder `stdlib/brotli.goose` (**`457.5 MB/s` = `2.67×` C `libbrotli` Q4**, 7% smaller than Q1, differential-verified vs `brotli -d`); 128 KiB streaming `ggrep -z`. Verified via `phase34c_track1_verify` (**6/6 PASS** Win + WSL2).
- **Track 2 — Zero-SQL `GforkRecords` & Official Conduit Showdown (`stdlib/gfork_records.goose`, `bench/fourneau/conduit_gfork.goose`)**: Stage-1.5 `#insert(whole_program)` via `app::wire` for `#record`/`#junction`/`#pk`/`#unique`/`#index`/`#reducer` + Hot/Cold `soa` slabs (`prefetch_read(NTA)`) + 1-byte tag `enum` ADTs + compile-time `#policy` RLS (≤3 residual classes + Z3 non-interference proof, fail-closed on `unknown`) + Z3-verified `#migrate` → `version_fence` + `--db-engine=shadow` 100% byte-exact parity vs SQLite. **WSL2 4w `io_ring` `oha` Showdown**: `GET /api/articles` **`178.4k req/s`** (**`6.73×` SQLite / `6.53×` Zig**, p99 **`6.29×`** lower), `GET /:slug` **`285.8k`** (**`2.89×` / `6.05×`**), `POST /favorite` **`114.8k`** (**`5.19×` / `9.09×`**, p99 **`31.0×`** lower), `POST /comments` **`119.4k`** (**`7.37×` / `11.70×`**, p99 **`69.7×`** lower). Verified via `phase34c_track2_verify` (**150/150 PASS** Win + WSL2).
- **Track 3 — Consolidated `search::scan_fast`, Datastar Shared-Stream SSE, Production Drain, Showcases #1–#2 & 5-Gate Empirical DX Checkpoint**: Unified all 5 stdlib byte scanners (`html`, `json`, `csv`, `http`, `url`) onto `#inline(always)` `search::scan_fast` (9 verified LUTs, CSV **17.0 GB/s**, 0 regressions); RFC 9110 3-tier `Accept-Encoding` (`zstd > br > gzip`), `Vary: Accept-Encoding`, `X-Gfork-LSN`, `/healthz`, `/readyz` (200/503), and live Linux `SIGTERM` graceful drain (`GOOSE_DRAIN_GRACE_MS`); `sse::SharedStream` (`sealed struct SubRing` + Z3 `SharedViewProof` + O(N/64) `live_bits`, heap-backed compressor windows cutting stack ~500 KiB → ~71 KiB); `conduit_kv.goose` (`GforkKV` JWT revocation + O(1) rate limiter + CRC32C WAL); `tools/gfork_dash.goose` `snap_as_of(lsn)` scrubber; `examples/live_auction.goose` (`app::wire` + Z3 `ProxyBid` proof + `_cursors`/`_dlq`/`_idem` + `--tui`/`--watch-jsonl`) & `examples/live_grid.goose` (**193.2× Zstd / 218.9× Brotli**, 10k tabs × 24 ticks in **`3.05 ms` Win / `3.22 ms` WSL2**, `326/334 KiB` binary). Verified via `phase34c_track3_verify` (**83/83 PASS** Win + WSL2) and all **5 Empirical DX Gates** (Gate 1 incremental `9.9 ms` compile / `10.34×`, Gate 2 `0` cascading LSP unknown symbols, Gate 3 blind AI agent **`9/10`** attempt-1 w/ `0` edits to `comptime-generated/`, Gate 4 `--comptime-trace` `0.00%` warm / `0.41–0.67%` cold `<15%`, Gate 5 `docs/agents.md` **95 lines** `<= 110`).

**Phase 35 (Stages 35A–35C ✅ COMPLETE — Multi-Round `/ponytails` CONVERGED `0 P0, 0 P1, 0 P2`) — Upstream 18-Commit Sync, `GforkColumns` + Parquet/Arrow IPC, VRAM `GpuColCache`, DBSP `#view`/`#query`, `io_ring` v2, CLI Wave 2 & `$12 Server`**
- **Stage 35A**: Synced 18 upstream commits (`a8de9df3..34cdaa04`); landed Tier B `stdlib/vsimd.goose` + `clmul64`/`pext`/`pdep` + Auto 4× `@monoid` ILP (**46.1–48.0 GB/s = 3.13–3.25×**) + `stdlib/sort_simd.goose` (`compact_u32` **12–18×**, `radix_sort` **1.54–1.62× `std::sort`**); landed flat-slab `stdlib/gfork_columns.goose` + Zero-ETL `stdlib/parquet.goose` (Parquet v2 ZSTD) & `stdlib/arrow_ipc.goose` (Arrow IPC V5) beating **DuckDB 2.0.1 by `2.19–2.60×`** on 10M-row Filter+GroupBy (**4.61 ms / 34.7 GB/s** Win) with 100% PyArrow 26.0.1 & DuckDB 2.0.1 bit-exact parity (`phase35a_track1_verify` **96/96**, `phase35a_track2_verify` **44/44**).
- **Stage 35B**: Hardened `packages/cuda_rt/` (64 MiB pinned staging pool + ABA guard, UMA probe, `>32`-arg launch), added `linear HostView<T>`, `Backend.CpuEmu`, Volta+ ITS `EmitWarpMaskClamp`, `stdlib/gpu_col.goose` (live GTX 1050 Ti **10M Filter+Sum `0.833 ms` / `96.0 GB/s`**, **10M Filter+GroupBy8 `1.398 ms` = `9.0–13.1×` DuckDB 2.0.1**); landed closed-algebra DBSP `#view` (`stdlib/gfork_views.goose`, **12/12 Z3-proved**), loop-free auto-reactive `#query` + relational `egraph` (`stdlib/{gfork_query,egraph}.goose`), and live CRC32C `#bits` VSR/Learner transport + `WalLearner` + `StaticShardRouter` (`packages/gfork_cluster/`, `phase35b_track1_verify` **16+28**, `phase35b_track2_verify` **27/27**).
- **Stage 35C**: `io_ring` v2 (`RECV_MULTISHOT`+`PBUF_RING`+4 MiB TX slab+`NO_SQARRAY`+`CQE_SKIP_SUCCESS`, `DirectIoRing` slab **36.6k** cold `O_DIRECT`), `HmacSha256Key`, `goose_thread_attach()` + `goose build --static-lib --header` + `packages/gfork_bridge/` (`fourneau-zig + libgfork` **`5.49–15.76×`** SQLite); CLI Wave 2 pure-Goose SIMD (`gjq` **`14.4–15.3× jaq`**, `gawk` **`2.48–3.15× mawk`**, `gdu` **`2.69× dua` / `4.86× du`** 82 KiB, `gfd` **`1.41× fd`**, `ggrep -z` **`.gz` `2.33× rg -z` / 40-shard `3.87× rg -z`**); quarantined `bench/twelve_dollar/` `$12 Server Challenge` (1-vCPU `k6` **`34,683 req/s` = `1.18×`** 310k-VU top-3 tie, `p99=27.78 ms`, **8.6 MiB** startup RSS, **1.83 MiB** bin); networked `GforkKV` vs `Valkey 9.0.6` (**`1.13× SET` / `1.27× GET`**); 16-bench Clang 21.1.8 refresh (0 regressions).

**Phase 36 / Stage 36A (✅ DONE — 3-round `/ponytails` CONVERGED `0 P0, 0 P1, 0 P2`) — Atomic BLAKE3-256 Semantic CAS Cache & Frontier Cold Comptime Slimming**
- **Unified Atomic BLAKE3-256 CAS (`src/cas.h`, `src/ast_hash.h`, `src/{build,z3prove,lsp_features,lsp_workspace,gpu_emit,audit,comptime,utils}.h`, `src/main.cpp`, `tools/tla/auto.goose`)**: Replaced all 6 legacy cache dirs (`build/obj`, `comptime`/`checkcache`/`checkbin`/`expects`/`constcheck`, `z3cache`/`verdicts`, `tla_cache`, `dev`/`scripts`, `checkckpt`) with one atomic-rename BLAKE3-256 CAS (`$GOOSE_HOME/cas/<aa>/<blake3>[.ext]`, override `GOOSE_CAS_DIR`, zero-lock `PublishFile` with 0 ms Windows concurrent-hit fast path + AV retry budget); added alpha-renamed, comment/whitespace/location-stripped, dependency-closed `AstSemanticHasher` (pre-TC↔post-TC invariant, `Ast::SnapshotPreOptFnHashes()` before `RunOptimizer` for `sf->body_borrowed` safety, synthetic contract `IfExpr::contract` raw-string stripping, concrete GPU `HashFnSpec` with transitive `FnSpec` worklist + `exprtype`/`constknown`/`SharedTile` typing), hardened SMT-LIB2 `CanonicalizeSmtForCas` (0 Z3 re-proofs across rename/reformat/move while preserving exact user variable names in refuted models), `<1 ms` LSP semantic CAS verdict badges surviving rename/reformat/move, GPU PTX/GLSL/SPIR-V/reduce CAS, and BLAKE3 `--audit` JSON persistence (`audit_hash`).
- **Frontier Cold Comptime Slimming & Link-Time `--comptime-pure` (`src/runtime_filter.h`, `src/stdlib_cache.h`, `src/{lexer,parser,codegen,jit,comptime}.h`, `src/main.cpp`)**: `StripCCommentsAndBlankLines` + `SlimRuntimeForJit` + `RuntimeExtIndex` (`usedexterns`-gated `runtime_ext.h` BFS transitive closure computed before `ExternProto`, slimming `134 KB → ~14–18 KB` with zero implicit-`int` 64-bit return truncation); thread-safe immutable `(bytes, blake3, CachedToken[], svals[])` `StdlibFileCache` with O(1) `Lexer` token replay; and fail-closed link-time `--comptime-pure` (`IsJitSymbolAllowedInPure` allowlist omitting all `gs_os_*`/FS/net/thread/foreign symbols from `tcc_add_symbol`, plus `@pure_linked` CAS provenance tag blocking post-CAS poisoning). Cold no-stdlib `#run` E2E delta **`5.99 ms`** (`0.1 ms` JIT exec, `0.0 ms` warm CAS hit). Verified via `test/phase36a_verify.goose` (**8/8 PASS** Win + WSL2), `phase35b_track1_verify` (**28/28** live CUDA Win + WSL2), `tools/tla/auto.goose`, `goose_lsp_test`, `format.py`, and `lsp_protocol.py` (100%).

**Phase 36 / Stage 36B (✅ DONE — Tracks 1–3, Multi-Round `/ponytails` CONVERGED `0 P0, 0 P1, 0 P2`) — Transitive `effects<F>()` (Axiom A3), Trap-Closure & Zero-Temp Stdlib, `goose query`/`explain`/`fix`, Compiler Soundness Waves 1–2, Dual-Use `packages/gfork_tla/` + `goose tla` & Smart CLI Defaults**
- **Track 1 — Transitive `effects<F>()`, Trap-Closure, Zero-Temp Stdlib, `goose query`/`explain`/`fix`, Smart CLI Defaults & Bridge Glue (`1c083b23`)**: Exposed full transitive effect bitmask (`Pure`, `Alloc`, `Blocking`, `OsTime`, `Fs`, `Net`, `Thread`, `Extern`, `Trusted`, `Abort`, `AsNarrow`, `Suspend`) via `effects<F>()` (`src/purity.h`, `src/audit.h`, `stdlib/checks.goose`), deleting string-matching effect checks; added `index_of`/`alloc_index` BCE facts, `#mono` 1-edge monotonic offset difference constraints (`src/bce.h`), Z3 `div`/`mod`/narrowing `AsCast` `nochk` discharge (`src/z3prove.h`), and `surviving_traps` → `Abort`/`AsNarrow` unification; shipped pure-Goose `stdlib/csr.goose` (`CsrBytes`/`CsrSlice<T>`), destination-fused `map_into`/`filter_into`/`filter_map_into`/`zip_each`/`zip_map_into` (`stdlib/std.goose`), and `linear binary::PatchScope` (`stdlib/binary.goose`); landed `goose query {validity,effects,cache}` (`src/query.h`), offline `goose explain <CODE>` + `goose fix --apply-proven|--apply-compiles` (`src/diagnostics.h`), smart zero-ceremony CLI defaults + `GOOSE_FORMAT` (`src/main.cpp`), and pure-Goose comptime foreign glue `packages/gfork_bridge/glue.goose` emitting `gfork.zig` & `Gfork.roc` (`test/phase36b_track1_verify.goose` PASS Win + WSL2).
- **Track 2 — Compiler Soundness Waves 1–2 (`6546b86c`)**: Upgraded `test/compiler_laws_fuzz.goose` to the 6-oracle differential soundness matrix (`#run`/JIT vs `--profile checked` vs `-O2 --no-bce` vs `--release` vs `--lto=thin` vs Z3 `--verdict`) with targeted bug-class generators (`#554` multi-return, cycle stores, `linear+defer`, `coro`, wrapping `u64`); added BLAKE3-deduped `tools/regression_watchdog.goose`; added 4 native compiler `@spec` models (`stdlib/specs/{linear_flow,lifetime_cycle,bce_domain,comptime_ratchet}_spec.goose`) wired into `test/tla_ci.goose` (`<5 ms`).
- **Track 3 — Dual-Use `packages/gfork_tla/` + `goose tla` CLI, P0 TLA+ Corpus Gaps & Sound DTMC `@prob` Interval Iteration**: Closed P0 TLA+ gaps (`tools/tla/{front,interp,engine,live,tla2goose,tlc,auto,audit_ops}.goose`: bare `\* @sometimes`, backslash aliases, tuple binders, unbounded sentinel `CHOOSE`, multi-arg `EXCEPT ![a,b]`, infix higher-order ops, sound `LOCAL` scoping, space-safe `TLA_LIBRARY`, `.cfg` non-CONSTANT `[Mod]` overrides, 16 `CommunityModules` builtins, exact `v' # v` `WF_v`/`SF_v` w/ 64-instance `u64` masks, lossless round-trippable JSON traces w/ real lines, `--override`/`--unfair`/`--max-states` exit `13`, `--workers auto` `hardware_threads()`, relocatable `DirOf(argv[0])` + exit-4 Tier-1 fallback, and sound two-sided DTMC `@prob` Interval Iteration failing closed with exit `2` `INCONCLUSIVE`); shipped dual-use `packages/gfork_tla/{core,audit,shrink,gfork_tla,cli}.goose` (`src/blessed.txt`, `goose tla <verb>` + `PrebuiltToolIsFresh` in `src/main.cpp`, plus 3 bonus compiler fixes: `fi.fromdefault` sealed-field re-check in `src/typecheck_nodes.h`, qualified-name/`RPat`/`ConstQuery` tracking in `MarkSingleRefSafe` in `src/typecheck.h`, and `case TY_VOID` in `CodeGen::RawMangle` in `src/codegen_types.h`): Fast Tier `<1 s` behavioral `audit`, `--deep` parallel `thread_spawn` subprocess AST `mutate` (5-way exit classification), zero-temp-file `--faults`/`--unfair` (deleting all 7 hand-rolled temp `.cfg` fault writers in `test/tla_ci.goose`!), `--trace` Reality Check (`cand_cap_hits`), `--base [ref|json]` PR diff via `git archive`, ≤40-line `--format=md`/JSON/SARIF, `shrink` (loop excision + lossless `--step-state` shortcutting + `--cfg` + `--core`), `eval`/`step`/`blame`/`reach`/`sweep`/`trace --check-history elle|linearize`/`diff-tlc`/`graph`/`lift` (`test/phase36b_track3_verify.goose` **40/40 PASS**, `test/tla_ci.goose` **18/18 PASS** Win + WSL2).

**Phases 37–42 (✅ 100% COMPLETE — Multi-Round `/ponytails` CONVERGED `0 P0, 0 P1, 0 P2` + 100% Layer-1 Mutant Gates)**
- **Phase 37 (Zero-Trust Auth, S3 CAS, Hardened WASM W0–W2 & Open Bridges)**: `packages/tls_crypto/` (zero-SDK TLS 1.3 + Ed25519/RS256/ES256), `stdlib/{secret,oidc,http_client,s3,pgwire}.goose`, `packages/gfork_cluster/{s3_dr,gfork_stream}.goose`, `tools/evidence_bundle.goose`, Keycloak 26 + MinIO Podman CI.
- **Phase 38 (5-Axiom Verification Closure)**: `Z3_solver_get_unsat_core` `--spec-audit`, proof-carrying `--verdict --claims`, unified `@law`, 3-tier `@scenario`, symbol-checked `#doc"""..."""` + `tools/doc_serve.goose`.
- **Phase 39 (Verified Domain Engines)**: Opt-in pure-Goose `packages/gfork_search/` (SPFresh+RaBitQ 1b/4b + `u16` BMW/BMP + `gpu_wgsl`), `packages/gfork_ledger/` (128 B double-entry ledger, `2.33M` durable `O_DIRECT` TPS, `10/10` `U128`/`U256` Z3), and `packages/gfork_opt/` (`qLogEI`, Schur rank-1, AVX2 `potrf`, `CVT-MAP-Elites`, `25/25` Z3).
- **Phase 40 & 40.5 (Anti-Slop, Quantitative PRISM, Bandits/CRC, `gfork_evolve` & `gfork_decide`)**: 3-tier `goose query unslop` (`src/unslop*.h` + `checks::anti_slop()`), `packages/gfork_prism/` (exact MDP + conformal IMDP), `packages/gfork_opt/{bandit,cascade}`, `packages/gfork_evolve/` (`SmoothE`, Pattern-RAG, `U10` deforest `5.21–5.93×`), & empirical ML pilots + Stage 40D `packages/gfork_decide/` (`14.4 ns` Tier-0, `195 ns` BLAKE3 hot cache, 100k-seed VOPR).
- **Phase 41 (98/2 Fused EDA, Durable VSR, $\delta$-CRDTs & Certified DR GameDay, `464005dd..94c92c13`)**: 1-LSN `SharedPage<u8>` fused Command→WAL→DBSP `#view`→SSE (`505–579k ops/s`, `p99=5.5–9.8 µs`), durable 3-node VSR (`49.7–63.9k TPS`, `2+2+1` Witness `RPO=0`), `gfork_stream` v2 (`16.0–34.2M ops/s`), `packages/gfork_crdt/` (`15/15` Z3 `@law` proofs, `48.8–52.7 GB/s` AVX2), & 3-tier Certified DR GameDay (`tools/dr_gameday.goose` IMDP RTO receipts + Ed25519/DICE*).
- **Phase 42 (TLA+ 9.5/10, 3-Cone `#sm::machine`, Flagship DX & 4 Tier-1 Fusions, `c71b7062..Stage 42D`, `0` C++ compiler LOC across 42A–42D, `0` new `stdlib/` files, `30/30` mutants killed)**:
  - **42A (`d5ec7774`)**: Checked 64-bit `i64` TLA+ (`--int32` parity), `LET RECURSIVE`, sharded multi-worker full traces, `--lift --lib`, `<=63b` `--lift-gpu`, `PtrHash` frontend, split `tla_graph1`/`tla_inv1` CAS (`39/39` Win11+WSL2).
  - **42B (`20404b2d`)**: Composable `web::p()` + `PtrHash` router + `VerifiedViewer` + `json`/`cli` `PtrHash` (`26/26` Win11+WSL2).
  - **42C (`25df3af1`)**: 3-Cone `#sm::machine` (`packages/gfork_sm/` + `packages/gfork_sm_web/` + `flow.goose` 7-Concern pruning & >60-step chained Saga + `gfork_prism::iv_mlp_bounds`, `27/27` Win11+WSL2).
  - **42D + Phase-42-Close**: Shared `comptime::PtrHash` kit (`-227` duplicated LOC), CALM Concern #8 `prune_vsr_consensus`/`commit_step_calm` (`1.09–1.19×` local before VSR RTT savings), static Z3 `#migrate` invariant proofs (`__z3_migrate_*`), Check 5 cross-boundary `#policy` anti-slop (`#secret` transitive exempt), `tla::emit_skeleton` `\E`/indexed/primed-RHS fix on 261-LOC `docs/design/gpu_stream.tla`, `tla_prove1` CAS (`10.8×` Win11 / `2.5×` WSL2), `examples/live_auction.goose` (246 formatted LOC, `--release --split 4` `0 B` strip), `bench/fourneau/conduit_dx.goose` (477 formatted LOC vs 944, `unslop: 0`, `+0.0%–+8.2%` `/plaintext` parity); `phase42d_dx_verify` **20/20** Win11+WSL2.

**Phases 43–45 (✅ 100% COMPLETE `d247ed0f..5bd8bb7e` — 12/12 Production Domain Core + MEVE, Verified Sub-Microsecond ML Economy & Offline `goose tune`, Active-Pair Parallel Proof-Producing E-Graph & Live Distributed 2% Bridges)**
- **Phase 43 (`Step 42-Ship` `d247ed0f`, `Step 43-0` `fc7a46c8`, `43A–43E` `fc12917b..c74ae111`, `0` C++ across `43A–43E`, `43/43` mutants killed)**: 12/12 domain matrix `✅`; `blake3.goose` (`85.3%→89.5%` official ASM), `12/12` live DuckDB 2.0.1 + PyArrow 26.0.1 parity, `6/6` live Postgres 18 TLS + SCRAM-SHA-256 + pipelined CDC; `SimdBTree16` (`11.9–17.0 M ops/s`), `GforkLedger` (`10.36 M` Win TPS), `1×`-write VSR (`62.4k` WSL2 TPS), `ALP` (`3.10–4.36 GB/s` dec)/`FSST`/FastCDC/`U128` PGM, `copy_from<T>`→`memmove`, true `.rodata`, RESP SWAR (`8.4–10.8 M ops/s`, 0 alloc), Futamura-2nd zero-copy projections (`bake_teddy` `8.76 GB/s`, HPACK `9.05 ns`), & **MEVE Core** (`packages/gfork_pack/`: `BitPackedSoA 10M` `5.75×` RAM cut / `19.0–21.9 B rows/s`, `EliasFano` `12.80×` RAM cut, `SplitSoA` `9.06–11.19×`, `tools/sympathy.goose`, USL $\beta$).
- **Phase 44 (`Step 44-0` `38b53e2a`, `44A–44D` `19a6e09f..37fa3ed1`, `28/28` mutants killed)**: MSVC `__iso_volatile_load64`, `99 ns` `<2 MiB` `SharedPage` slab, Coq `ZeroField` erasure, parallel `z3fn9` + COI/`@z3::decreases`, 1-CFA `secret_taint.h`, Agda `query goals` + `G0020`; bias-shifted `T-MAC` (`20.45 GB/s`), `D-LinUCB` (`149.2 ns`), TLA+ `--mode=hunt` (exit `13`) + `FalsifyCampaign`, `bits::BitSet<E>` + `app::sandbox_policy` (`-340`L toy `#tla"""`); strict 1-cone `packages/gfork_ml/` (`f16->f32` 65,536-input `#check #run`, SafeTensors/GGUF `8 KiB` RSS on 2 GiB bad GGUF, `egraph` ML op fusion, 4-slot `ModelSlotRing` `27.5–29.0 ns` acq / `0.93–1.09 ns` rollback), `gpu::open_best()` + portable 32-bit `run_exact_bfs_u32`; `examples/verified_claim_sm.goose` + real-game `P3` (`2.37 ms` 720p / `4.71 ms` 1080p, `0 MiB` VRAM, `496.4 KiB` WebP); `?` generalized (`-> bool` & `N>=3`) + lossless `U11` `goose fix`, `goose asm --mca --format=json`, TCC inline asm + 6 bulk AVX2 `GS_API` kernels, `blake3` (`68.0 ns` / `4.00 GB/s`), offline proof-carrying `tools/tune.goose` (`1.37–1.58×`), & compressed 4-bit GPU SMEM (`4.72–5.59×`) + `VK_KHR_shader_atomic_int64` + N-GPU `WorkDeque`.
- **Phase 45 (`45A` `3dfc8766` + `45B` `8e1de5a1` + Close `5bd8bb7e`, `0` C++ compiler LOC, `12/12` mutants killed)**: Flat SoA `ilp::ActivePairArena` (`141–189 Mpairs/s` 1T == 12T == GPU), dirty-worklist `egraph` + deterministic 2-phase `saturate_step_par` + opt-in `ProofForest`/`explain()` (`0.0%` tax when `PROVE=false`, `6/6` Z3 `@law`), live multi-node VSR `gfork_node` (`kv_applied_op` backup parity, `--tls-*`, `WIRE_FLAG_LZ4`, `need_sync`), `io_ring.c` async `goose_ior_connect`/kTLS + 64-way cache-aligned `tcp.c` lock striping, `HttpConnPool` (`80.58×` Win11, `199/200` hits) + `s3::get_ranges_par`, complete `0x474B` (`OP_STREAM_CLAIM/ACK/NACK`, 8-family `OP_CRDT_SYNC` `384–813 ns/op`, `OP_SCATTER_OP`, `WIRE_FLAG_EXT`/`MORE`), `ClusterClient` + `S3Lease`, Flight-lite H2 Arrow / Connect-JSON / Turbopuffer / Webhook / comptime OpenAPI 3.1, 0-Avro Hive/Delta + stateless NATS/MQTT/Pandaproxy/Yjs relays, 5 cluster recipes, 4 distributed demos, & `0.0%` H1 Dragrace tax (`301,944 req/s`).

**Phases 46–51 (✅ 100% COMPLETE `c532ee9f..f5503d0e` — Prod Replay/Upgrade, Polyglot SDKs & Browser OPFS, `.note.gfork.cert`/Superopt, `gfork_mem`/`gmem`, Upstream `6a4acbf2` + Silicon/GPU BFS v2/`gfork-tla-v1.0`, `Endive`/4-Law RSI/Potato A-B WAL/Polyglot Formal Oracle)**
- **Phase 46 (`Step 46-0` `c532ee9f` + `46A` `7ba89cc0` + `46B` `0ccfc32f`, `24/24` mutants)**: `#run` import isolation, `csr::CsrBytes` dedup, `S3RangePool`/`scatter_fold`, live 3-proc TLS failover; `tools/replay.goose` (`50k -> 1` op in `0.315–0.567 ms`, `0` `#pii`/`#secret` leaks); `tools/upgrade_check.goose` (`git archive`, Exact BFS, 3n/5n VOPR, 100%-quorum `version_fence`, live Z3 `#migrate`).
- **Phase 47 (`02ed0d2e..a3db7679`, `0.0%` native-exe tax)**: Hosted `--shared --flat-c-abi --symbol-prefix` (`H1–H6`), Vyukov MPSC, `goose bindgen` (6 pure-Goose SDK emitters: C#/.NET `12.95 ns`, JDK 22+ Panama, Python Arrow PyCapsule `10M` rows `16.78 ms`, TS/WASM/Bun `27.3 KiB`, Go `purego`, Rust/C11/Zig), 4 thin `0x474B` TCP/`AF_UNIX` clients, `goose store init`, `goose tla init|review`, zero-IDB browser `OpfsBlockDev` (`67.6 KiB` br, `30–167×` Chromium IndexedDB), & fair-`pipe()` CLI bench.
- **Phase 48 (`74e645a1..07d92dfc`, `32/32` mutants)**: Single-shot `.note.gfork.cert` + `--recheck-smt`, `tla_sts1` + 0-BFS equiv probes, raw POSIX/codecs, per-tenant DRR + Conformal IMDP SLA, Wave-0 CLI Pack, `--self-test`/`import_cone`, GPU divergence/32-bank/0-spill gate, `GOOSE_NO_HW=all` (`verify_hw_leaves`), `--fail-on-vec-missed`/`--fp-contract=off`, generic superopt (`superopt_core`, `examples/dmax_superopt/`), 7-lang `code_features`, & `.gfm` v2 + `visual_vopr`.
- **Phase 49 (`c83eaf9e..5a43da4f`, `26/26` mutants)**: `packages/gfork_mem/` (`WorkspaceIndex`, `Sketch256`, anti-poisoned `MemStore` 12/12 ASI06, CSR PPR firewall, DBSP `#view` taint, `"GWAL"`/`MVReg` sync), 8-verb `gmem` CLI/MCP/UDS (`93.2 µs`)/FFI + 6 staged CLI binaries, `claims.egraph`/`claims.superopt` (`10/10`), `goose query tables --format=jsonl|slab`, `--profile tla`, & O(1) 32B `TabuSet`.
- **Phase 50 (`d5f1ada7..9607a04a`, `gfork-tla-v1.0`)**: `50A-1` GPU Cross-ABI (`gpu_abi_layout`/`dp4a_s32`/`gfork.cert.v1`) + Metal/Deep Silicon (`pure` `copy_nt`/`vsimd`, `PCLMULQDQ`, `PREFETCHW`, `os::VirtualRing`, `metal_probe`, `--jcc-align`, Linux PGO+Ext-TSP) + `FuzzTLA`/`--mutant-batch`; `50A-Sync` upstream `6a4acbf2` SPMD `simd for` (`-1,580` C/C++); `50A-2` `types.goose`/`repl`/`dap`/`studio`/`lsp`/`gen-tests`/`imdp`/`QF_LRA`/`DT_CLAIM` + `par simd` `gfork_prism`; `50B` GPU BFS v2 (`Quotient32BTable` `5.69 B/st`, `GpuTreeDb2L`, `GpuBfsArena`, `TSTS2`) + `E2`/`E6a`/`E7` (`gpu_fuzz.py`/`bce_z3_fuzz.py`) + WASM 3.0 + `tla_playground.wasm`; `50C` `CP-198` DX scrub (`goose init`, `G0001..G0027`, LSP hover) + `FastLanes`/Barrett `rANS4`/`StreamVByte`/`ZipNN`/`Ribbon8` + `E1` scalar math + `vpshufb` FSM + `Minotaur-Lite` + `FlatCombiner` + `CROWN`/`SDP-CROWN`/`DtACI`/GEPA + `RIBLT` + Free Join + `ML-KEM-768` + `S3-CAS` + `SimPosixFs`/Dual-VOPR + upgraded `elle`/`linearize` + `io_ring` `RLIMIT_NOFILE`/lazy `tx_sp_q` + `MADV_HUGEPAGE` + SQLite bind dedup + `sympathy` `W1..W10` + `U12–U15` + `gfork-tla-v1.0` (`18/18` `.tla`, `45/45` checks) + `CP-201` 8 live fixes.
- **Phase 51 (`9c6a9489..f5503d0e`, `0` C++ compiler LOC across `51A–51D`)**: `51A` `Endive`/`Basilisk` unbounded-$N$ synthesis (`tla_ind1`), Semantic Merge (`5.49 µs`), Z3 I-Confluence/`EscrowCounter`, `TSTS2` e-graph, `TwoSum`/GP-MDL/RevAD/CBF; `51B+CP-202` 4-Law RSI (`MetalCaps`, `savi_audit_dispatch`, `ct_compact` `dudect`), `QD-Hunt` (`Max-PUCT`/`EFT`), `vopr_multiverse`, CROWN continual `.gfm` v2; `51C/CP-203` Potato durability (torn-WAL truncate, Cold-GC, `BinaryFuse16` Cold verify, `WORKER_RING_CAP=4096`, A/B WAL, `HdrHist`/`OpenLoopPacer`, `F1` fusion `1.75–2.21×`); `51D/CP-204` `code_index` `EF_*` fix, `web_rt` `32→2`/compact-RSS `64×4K`/`RxLease`, `trace_ir` flight-ring + FlameGraph, typed `WorkerRef<M>`/`linear ReplyRef<R>`/`SimWorkerQueue<M>`, & C-ABI `formal_oracle.goose`.

## Next

Phases 0 & 11–51 are **100% COMPLETE** on `fork` (`HEAD f5503d0e`, `0` commits behind upstream `origin/master` `6a4acbf2` as of `2026-12-24`, `0` new reserved keywords, `docs/agents.md` `101/110`). See:
- **[Phases 46–51+ Roadmap](design/future_plan_phases46_plus.md)** & **[Correction Plan](design/correction_plan.md)** (§3 lists 12 verified post-51 residual items `CP-177r..204r`)
- [Gfork Syntax & Live DX Gap Matrix](gfork_syntax_and_dx.md) · [Current-State Benchmark Ledger](benchmarks.md) · [Live 98/2 Capability Matrix](gfork_capability_matrix.md)
