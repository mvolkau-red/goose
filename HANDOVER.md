# Gfork — Agent Handover & Current State

**Gfork** is the official name of this Goose fork (`https://github.com/mvolkau-red/goose`, branch `fork`, [PR #1](https://github.com/mvolkau-red/goose/pull/1)), tracking upstream [aardappel/goose](https://github.com/aardappel/goose) `master` (currently synced to `a8de9df3`).

> **Start here for the next agent:**
> 1. Load and follow **[`.agents/skills/gfork/SKILL.md`](.agents/skills/gfork/SKILL.md)** and **[`.agents/skills/ponytails/SKILL.md`](.agents/skills/ponytails/SKILL.md)** before editing code.
> 2. **Continue implementation at [`docs/design/followup_plan_phases31_plus.md`](docs/design/followup_plan_phases31_plus.md) (Phases 31–36), starting with Phase 34 / Stage 34C** (Step 0 Core Comptime/Verification/Dev Hardening + Native-Speed `zstd`/`gzip`/`brotli` + Zero-SQL `GforkRecords` & Conduit Showdown + Datastar Shared-Stream SSE + Showcases #1–#2 — **Phases 31–33 & Stages 34A1–34B ✅ COMPLETE**).

---

## 1. Roadmap Status — Start Here (Phases 31–36)

### Active Next Roadmap (START HERE)
- **[`docs/design/followup_plan_phases31_plus.md`](docs/design/followup_plan_phases31_plus.md) — Phases 31–36 (IN PROGRESS)**:
  - **Phase 31 (✅ COMPLETE)**: **Stage 31A ✅ DONE** (Sigil Hygiene + LSP 100% + Unbounded Comptime + `#comptime(native)`) → **Stage 31B ✅ DONE** (`--exact` 0-collision BFS, Z3 `prove` Arrays/Sets/Records + Houdini k-ind + CTI + BMC + Spacer, CTL/Büchi LTL/`@history`/`@deadline`/DTMC/POR/`--coverage`, compiled `--trace` v2, unified JSON/SARIF) → **Stage 31C ✅ DONE** (Native Goose `@spec` in `stdlib/spec.goose` + live LSP inlay badges + `tla2goose --lift` **12.3×** vs `tlc --exact` on 716k-state `io_ring.tla` + Verified GPU-Resident Exact Frontier BFS **94.9 Mstates/s** kernel / **82.8 Mstates/s** E2E = **50.5–61.9×** vs CPU on GTX 1050 Ti) → **Stage 31D ✅ DONE** (`--audit --format=json` + reachable native C `c_sources`/`c_headers`/`c_hash`, `--verdict` `surviving_traps`, `--comptime-trace` RAII summary + child peak RSS, `--profile checked` **23.0×** faster than `--debug`, `prof.goose` RFC 8259 JSON baseline + `--max-regress`, `docs/agents.md`, `docs/llms.txt`, living docs 100% synced).
  - **Phase 32 (✅ COMPLETE)**: **Stage 32A ✅ DONE** (Parallel multi-assign `a, b = x, y` + `tree-sitter` 48/48, extended `stdlib/regex.goose`, pure-Goose RFC 8878 `stdlib/zstd.goose`, `os::read_dir_fast`/`read_dir_du`, `fs::GitIgnore` + `fs_par::walk_parallel`) → **Stage 32B ✅ DONE** (`tools/cli/{ggrep,gfd,gdu}.goose`, `fs::ignore_load_from_raw`, 128-bit ancestor hardlink dedup) → **Stage 32C ✅ DONE** (`tools/cli/{gjq,gawk}.goose`, `bench/cli/`, `goose do cli-tools`, 0 C deps / 0 `unsafe` / 0-diff vs fastest Rust/C/Go rivals on WSL2 ext4: `ggrep` **262 KiB** `1.26× rg` / `4.93× rg -z` 40-shard, `gfd` **182 KiB** `1.46× fd` / `4.30× bfs`, `gdu` **78 KiB** `5.35× du` / `2.61× dua` / `3.10× dust`, `gjq` **250 KiB** `6.69–8.05× jaq` / `9.0–9.4× less RAM` / `5.73–6.55× jq`, `gawk` **350 KiB** `5.40–6.72× GNU gawk` / `1.83–1.93× mawk` / `2.29–4.87× goawk`) → **Stage 32D ✅ DONE** (Unified recursive `RPat` pattern matching core, O(1) `StrPat` prefix-trie + `gs_pm_le64` **`2.55–2.91×`**, 6-site irrefutable destructuring, multi-scrutinee `match` + multi-arg Case Fns, `#extract`/`#bits`/`#match_expansion` + `#body(i)`, dogfooded in `http::mime_for_ext` & `stdlib/platform/web.goose`, full Z3 `EarlyBlock`/`HasLoopBreak`/`Summarize` parity, `tree-sitter` **49/49** with **5.3×** faster 9.7s generation).
  - **Phase 33 (✅ COMPLETE)**: **Stage 33A ✅ DONE** (`stdlib/storage_sim.goose`, `io_ring` `O_DIRECT` + `FILE_FLAG_NO_BUFFERING` + `dir_fsync`, `SimBlockDev` + exhaustive crash-boundary replay + `SimNet` + `SimClock`, `phase33a_verify` **7/7 PASS** Win IOCP + WSL2 ext4 `io_uring` + fallback, 2-round `/ponytails` CONVERGED) → **Stage 33B ✅ DONE** (`stdlib/linearize.goose` 256-bit Wing–Gong linearizability + indeterminate/crashed ops + reverse-chronological shrinker + XML-escaped ns-precision SVG/ASCII timeline, `stdlib/elle.goose` Adya DSG Tarjan SCC + CSR G-single + 11/11 anomaly suite + session RYW/MR + crash durability, `phase33b_verify` **8/8 PASS** Win + WSL2, 3-round `/ponytails` CONVERGED) → **Stage 33C ✅ DONE** (VOPR `--check-coverage`, `sim::swarm`/`sim::shrink`/`sim::fault` with `BUILD_RELEASE` constant fold, `--verify-determinism`, `goose sim --explore-schedules`/`--replay-schedule`, `goose query validity`, `checks::stdlib_coverage`, branchless PTX `setp`/`selp` `match`/`#bits` + `gpu::warp_ballot`/`warp_alloc_u32` + `stdlib/gpu_vopr.goose` **`39.5M` seeds/s** = **`5.06B` transitions/s** on GTX 1050 Ti with `59/59` bit-exact GPU==CPU parity, `phase33c_verify` **7/7 PASS** Win + WSL2 + GPU, 3–4-round `/ponytails` CONVERGED).
  - **Phase 34 (IN PROGRESS)**: **Stage 34A1 ✅ DONE** (M1 `#insert(whole_program) #run`, M2 `forbid_os_io_in_sim`, M3 `trace_ir`, M4 `@config` lattice, AVX2 `blake3`, single-node verified `gfork_core`, `phase34a1_verify` **12/12 PASS**) → **Stage 34A2 ✅ DONE** (Tier A-Core hardware 3-way SSE4.2+PCLMUL `crc32c` **31.2 GB/s Win / 30.0 GB/s WSL2 / 31.8 GB/s JIT**, `GforkCore` 128-op WAL+Cold **0.075–0.084 ms**, `static GS_INLINE`, `-falign-functions/loops=32`, 128 B `soa`, `likely`/`select`/`prefetch(0..3)`/`#align(N)`/`CachePadded`/`AtomicSnap`/`copy_nt`, `MonoNs`/`WallSec`, `holds_note<T>`, opt-in `merkle_log` + Multi-VSR HA `gfork_vsr`, `phase34a2_verify` **8/8 PASS**) → **Stage 34B ✅ DONE** (Tier A-Tooling `prof::rdtscp`/`linear PmuHandle`/`repeat_test`, `goose asm` + `--opt-remarks`, `pin_thread`/`linear HugeBuf`, `stdlib/ilp.goose` `prefetch_pipeline`/`SingleFlight`/`RollingSet`, Tier C `@verify::shadow`, share-nothing `GforkKV` + superblock-atomic WAL-rotation cursors + atomic-batch 2PC `@spec gfork_2pc` 653 states + witness-bound PITR DR + `#bits`/RESP3 wire + versioned `gfork_ckpt` + `tools/gfork_dash.goose` + real multi-process OS `SIGKILL` `jepsen_chaos` 41 keys + `compare.goose` **61–69× Win / 40–48× WSL2 vs SQLite WAL**, `phase34b_verify` **10/10 PASS**, 4-round `/ponytails` CONVERGED) → **Stage 34C (NEXT)** (Step 0 Core Comptime/Verification/Dev Hardening + Native-Speed `zstd`/`gzip`/`brotli` + Zero-SQL `GforkRecords` & Conduit Showdown + Datastar Shared-Stream SSE + Showcases #1–#2 + 5-Gate DX Checkpoint).
  - **Phase 35**: Zero-SQL `GforkColumns` (DuckDB + verified GPU `@monoid` analytics) + async WAL→Columnar CDC + Phase 30 carry-over polish (`io_ring` `CQE_SKIP`/`SEND_ZC`, `dispatch` in `http`/`cli`).
  - **Phase 36**: Blood/Unison BLAKE3-256 content-addressed codebase/proof store in `GforkKV` + `effects<F>()` hash-addressed distributed compute.
  - Primary research blueprints: [`research_beyond_spock_native_specs_and_unbounded_comptime.md`](docs/design/research_beyond_spock_native_specs_and_unbounded_comptime.md), [`research_gforkdb_verified_storage_and_jepsen_at_home.md`](docs/design/research_gforkdb_verified_storage_and_jepsen_at_home.md), [`research_blood_language.md`](docs/design/research_blood_language.md).

### Completed Roadmaps (All Verified Win + WSL2 + WASI, `/ponytails` Converged)
- [docs/design/next_horizon_plan.md](docs/design/next_horizon_plan.md) — **Phases 11–15**: ✅ DONE
- [docs/design/next_stage_plan_phases16_19.md](docs/design/next_stage_plan_phases16_19.md) — **Phases 16–21**: ✅ DONE
- [docs/design/followup_plan_phases22_plus.md](docs/design/followup_plan_phases22_plus.md) — **Phase 0 & Phases 22–30**: ✅ DONE (`53397031`)

### Headline Capabilities & Measured Performance (Baseline for Future Regressions)

| Subsystem | Key Implementations | Headline Measured Result (with `×` Factors) |
| --- | --- | --- |
| **HTTP / Web Stack (`#platform web` + `io_ring`)** | `stdlib/io_ring.goose`, `packages/http_io/src/io_ring.c` (Linux completion `io_uring` direct files/`PBUF_RING`/linked SQEs + Windows 4w IOCP + `kTLS 1.3`), `stdlib/dispatch.goose`, `bench/fourneau/` (78 LOC, 15 routes, official Conduit `schema.sql`, 6,873 B exact match) | WSL2 vs `fourneau-zig` (4w, 5s): **h2c `532k` (`1.27×`, p99 `1.90×` lower)**, **Catalog `146k` (`1.77×`)**, **SSE `239k` (`1.60×`)**, **Conduit `GET /:slug` `98.0k` (`2.08×`)**, **`POST /favorite` `24.5k` (`1.94×`)**, **`POST /comments` `17.0k` (`1.66×`)**, Plaintext/Echo/Churn/List `0.97–0.98×`, **TLS 1.3+H2+kTLS `455k`**, binary **2.2 vs 18 MiB (`8.18×` smaller)**. Win11 4w IOCP vs WSAPoll: **`1.58–3.13×`** across all 8 workloads. |
| **Compiler Speed & Resident Dev** | `src/dev_daemon.h`, parallel parse/CodeGen, 6-way COW `fork()` Linux + native Win PE32+ `libtcc`, single-ref zero-copy `sf->body` borrow, `--release`/`--cpu`/`--lto`/`--pgo`, `@hot`/`@cold`/`@inline` | **96k-LOC Resident Dev 1-fn edit**: **45.3 ms** WSL2 (**`21.03×`** vs cold / **`15.85×`** vs 27D warm) & **77.1 ms** Win (**`12.83×`**); **`tlc.goose` edit**: **32.9 ms** WSL2 (**`16.73×`**) / **34.2 ms** Win (**`9.11×`**). **96k-LOC warm `--fast`**: **633 ms** WSL2 (`152k LOC/s`, **264 MB RSS**) / **652 ms** Win (**237 MB RSS**, `1.29–1.36×` less RAM). |
| **Formal Verification & TLA+** | `src/z3prove.h` (k-induction, Spacer CHC loop synthesis, `sealed struct invariant`, `@monoid`), `goose --tla-prove`, `stdlib/spec.goose` (native `@spec` + live LSP badges), `tools/tla/` (`tlc.goose`, `tla2goose.goose` incl. `--lift`, `auto.goose`, `pcal.goose`, `tlc.wasm`) | **`test/tla_ci.goose`: 19/19 PASS**; **`phase31b_verify`: 33/33 PASS**; **`phase31c_verify`: 8/8 PASS** (Win + WSL2). `tla2goose --lift` on 716k-state `io_ring.tla`: **965 ms** (**`12.3×`** vs `tlc --exact`, bit-exact). External TLC corpus: **93/94 exact match**, **116.8×** compiled vs Java TLC (up to **814×** on 8w). |
| **Verified GPU Compute** | `packages/cuda_rt/` (zero-SDK `dlopen`/`LoadLibraryA`), `stdlib/gpu.goose` (0-byte witnesses, linear DMA, 64-bit atomics, `SharedTile`), `stdlib/gpu_bfs.goose`, `src/gpu_emit.h` (PTX 6.0 64-bit + GLSL 450/`cute_spirv`), Z3 `@monoid` reduce | Live GTX 1050 Ti (`sm_61`, 112 GB/s peak): **GPU Exact BFS 16.78M states `94.90 Mstates/s` Win / `93.42 Mstates/s` WSL2 kernel (`50.5–61.9×` vs CPU exact BFS; `82.84 / 70.79 Mstates/s` E2E = `44.1–46.9×`, 0 collisions)**; **SAXPY 8M `98.9 GB/s`** (**`3.90–3.93×`**); **Mandelbrot 1024² `44.3–46.9×`** kernel (**`9.20–12.45×`** E2E); **Z3 `@monoid(0)` Reduce 8M `83.2 GB/s`** (**`3.46–4.66×`**). |
| **SIMD / SWAR Stdlib** | `stdlib/search.goose` (32 B AVX2 + `< 16 B` inline SWAR), `stdlib/{swar,bits,json,csv,html,base64,http}.goose`, `gs_valid_utf8`, `gs_lut16` | `valid_utf8` **6.60 GB/s (`7.00×`)**, AVX2 `search.goose` HTML **12.0 GB/s** / JSON **16.0 GB/s** / CSV **13.5 GB/s** (Win Clang), `base64` **`3.55×`**, `parse_uint` **`2.53×`**, `radix_sort` **`4.0×` AOT / `6.3×` JIT**. |
| **Pure-Goose Agent CLI Suite** | `tools/cli/{ggrep,gfd,gdu,gjq,gawk}.goose` (`goose do cli-tools`, 0 C deps, 0 `unsafe`, `--release --cpu=x86-64-v3 --lto=thin`), `bench/cli/` | WSL2 ext4 vs fastest Rust/C/Go rivals (0-diff): **`ggrep`** (262 KiB) **`1.26× rg`**, **`4.93× rg -z`** 40-shard, `2.6×` less RAM; **`gfd`** (182 KiB) **`1.46× fd`**, **`4.30× bfs`**, `2.5×` less RAM; **`gdu`** (78 KiB) **`5.35× du`**, **`2.61× dua`**, **`3.10× dust`**, `4.3–5.0×` less RAM; **`gjq`** (250 KiB) **`6.69–8.05× jaq`** (**`9.0–9.4×` less RAM**), **`5.73–6.55× jq`**, **`11.0–13.9× gojq`**; **`gawk`** (350 KiB) **`5.40–6.72× GNU gawk`**, **`1.83–1.93× mawk`**, **`2.29–4.87× goawk`**. |
| **`GforkKV` Sharded Hybrid KV (Stage 34B)** | `stdlib/{gfork_core,gfork_2pc,gfork_kv,gfork_wire,gfork_ckpt,ilp}.goose`, `tools/gfork_dash.goose`, `bench/gfork_kv/` | **`hot_get`**: **25.8–27.3M ops/s Win (`61.1–69.3×` SQLite 3.49.1 WAL)** / **15.6–21.0M WSL2 (`39.7–47.8×`)**; **`mget_mlp`**: **42.5–62.2M ops/s (`ipc=3.29`)**; **`range64`**: **1.62–1.99× SQLite B-Tree (`ipc=3.57`, `brmiss/Ki=0.0040`)**; **`wire_bits_p16`**: **1.90–1.95× RESP3**; **`cold_io`**: **8.5–19.3k ops/s** (`O_DIRECT` + BLAKE3); real OS `SIGKILL` 41-key `jepsen_chaos` + `@spec gfork_2pc` **PASS**. |

---

## 2. Repository Map

- **Compiler (`src/`)**: 15 modular TUs (`src/tu_*.cpp`) + CMake PCH (`src/includes.h`) + unity build option (`-DGOOSE_UNITY_BUILD=ON`). Key fork files: `build.h`, `native.h`, `comptime.h`, `z3prove.h`, `par.h`, `gpu_emit.h`, `dev_daemon.h`, `codegen_emit.h`, `runtime/runtime*.h` (+ generated `runtime_inline.cpp`).
- **Native Packages (`packages/`)**: `http_io/` (`io_ring.c`, `http_io.c` + TLS/kTLS), `sqlite/` (vendored SQLite 3.49.1 + `sqlite_bridge.c` persistent stmt registry + WAL writer actor), `cuda_rt/` (zero-SDK CUDA driver loader).
- **Stdlib (`stdlib/`)**: `io_ring.goose`, `dispatch.goose`, `prof.goose`, `web_rt.goose`, `web_routes.goose`, `platform/{web,script,test,build}.goose`, `search.goose`, `http.goose`, `html.goose`, `template.goose`, `json.goose`, `csv.goose`, `swar.goose`, `bits.goose`, `gpu.goose`, `checks.goose`, `sim.goose`, `tla.goose`, `build.goose`, `egraph.goose`.
- **TLA+ Toolchain (`tools/tla/`)**: `tlc.goose`, `tla2goose.goose`, `auto.goose`, `pcal.goose`, `front.goose`, `interp.goose`, `vals.goose`.
- **Formal Specs (`docs/design/*.tla`)**: `io_ring.tla`, `gpu_stream.tla`, `fourneau_conn.tla`, `http2_conn.tla`, `sqlite_wal_actor.tla`, `cache_and_lsp.tla`, `par_pool.tla`, `tla_bfs_sharded.tla`, `addressed_queues.tla`.
- **Benchmarks (`bench/`)**: `bench/fourneau/` (dragrace server, Conduit, `competitor.json`, `run_fourneau_zig_wsl.sh`, `compare.goose`), `bench/gpu/` (live CUDA benchmarks), `bench/compile_cost.goose` (compiler telemetry).
- **Tests (`test/`)**: `phase0_verify.goose`..`phase30_verify.goose`, `step6..10_features.goose` (`#platform script;`), `tla_ci.goose` (19/19), `gpu_twins_verify.goose` (7/7), `format.py`, and `tree-sitter/` (`npx tree-sitter test`, 46/46).

---

## 3. Local Machine & Build Environment (Windows 11 + WSL2 Ubuntu 26.04)

- **Windows 11 host (`e:\Dev\goose`)**:
  - Build dir: `build_win/` (`cmake --build build_win --config Release -j 8` → `build_win\goose.exe`, `build_win\goose_lsp_test.exe`, Clang + Z3 4.15+).
  - Isolated test `GOOSE_HOME`: `$env:GOOSE_HOME = 'e:\Dev\goose\.work\goose_home_win'` (delete `.work/` before committing!).
  - GPU: NVIDIA GTX 1050 Ti (`sm_61`) via `nvcuda.dll`.
- **WSL2 Ubuntu 26.04 (`/mnt/e/Dev/goose`)**:
  - Build dir (native ext4, unity build): `/home/dadhi/goose_wsl_unity/` (`cmake --build /home/dadhi/goose_wsl_unity -j 8` → `/home/dadhi/goose_wsl_unity/goose`, Clang 21 + GCC 15.2 + Z3 4.13.3 + Zig 0.17.1).
  - Pre-built tools:
    - `/home/dadhi/tlc_27c` — compiled Goose TLA+ model checker used by `test/tla_ci.goose`.
    - `/home/dadhi/tools/oha` — `oha 1.16.0` HTTP load generator.
    - `/home/dadhi/bench_ref/fourneau-dragrace/` — reference dragrace repo (`competitors/fourneau-zig/zig-out/bin/fourneau-zig`, `workloads/{templates.html,sse.txt,conduit/schema.sql}`).
    - `/home/dadhi/fourneau_goose30` — latest Phase 30 `--release --cpu=x86-64-v3 --lto=thin` binary.
  - GPU: `/usr/lib/wsl/lib/libcuda.so.1` (GTX 1050 Ti `sm_61` passthrough).
  - Container runtime: Podman (`bench/fourneau/Containerfile`).

---

## 4. Known Quirks & Pre-Existing Upstream Notes

1. **`test/lsp_protocol.py`**: **100% GREEN** since Phase 31A (synced `eprint` + 4 GPU builtins in `docs/reference.md §25` / `docs/goose_spec.md §12` and restored Goose §7.1 untyped polymorphic parameters). Note: `lsp_protocol.py` writes temporary `test/buffer_imports/` and `test/rename_safety.goose` during runs — remove them if present before committing.
2. **Linux `TCC_OUTPUT_EXE` (`libtcc` direct link) runtime rule**: Never call `atexit(...)` inside `src/runtime/*.h` — glibc expands `atexit` to `__cxa_atexit(..., &__dso_handle)`, which TinyCC's direct ELF linker does not define. Use explicit `fflush(...)` / shutdown hooks instead.
2. **PR #1 body maintenance**: keep the canonical markdown in a clean UTF-8 file and verify `BAD_CHARS=0` (no U+FFFD / `0x80..0x9F`) before running `gh pr edit 1 --body-file ...`.
3. **Always clean before commit**: remove `.work/` and any `comptime-generated/` directories generated by `goose check`/`sim`/`build` tests.

---

## 5. Carry-Over & Parked Ledger

All carry-over items from Phases 0–30 are audited in **Section 1 of [`docs/design/followup_plan_phases31_plus.md`](docs/design/followup_plan_phases31_plus.md)**:
- **Scheduled in Phases 31–34**: `lsp_protocol.py` sync (**31A**), VRAM-resident GPU Exact BFS (**31C**), `io_ring` `CQE_SKIP`/`SEND_ZC` & `dispatch.goose` in `http`/`cli` (**34C**), zero-SQL `GforkRecords` Conduit showdown (**33C**).
- **Still consciously parked (trigger-gated)**: 16 B `NodeIdx` SoA AST + MIR → TPDE direct native backend, `freeze(pool)` / `local` views / linear coro `cancel(f)`, bounded `#syntax` DSL islands, and secondary web polish (Brotli/Zstd streaming, ACME HTTP-01, `goose dev` Tier 3 live `AppState` migration).
