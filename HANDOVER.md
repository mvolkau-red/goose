# Gfork — Agent Handover & Current State

**Gfork** is the official name of this Goose fork (`https://github.com/mvolkau-red/goose`, branch `fork`, [PR #1](https://github.com/mvolkau-red/goose/pull/1)), tracking upstream [aardappel/goose](https://github.com/aardappel/goose) `master` (currently synced to `53f6ea2a`).

> **Start here for every task:** load and follow the two repository skills before editing code:
> 1. **[`.agents/skills/gfork/SKILL.md`](.agents/skills/gfork/SKILL.md)** — the executable **Gfork** engineering loop (upstream sync, 0-keyword & general-mechanism rules, multi-round `/ponytails` + semantic compression convergence, quiet benchmarking with `×` factors, cross-platform verification gate, PR #1 hygiene).
> 2. **[`.agents/skills/ponytails/SKILL.md`](.agents/skills/ponytails/SKILL.md)** — lazy senior dev & mechanical sympathy principles ("smallest complete change", inline/reduce state/semantic compression, 3-round review loop).

---

## 1. Current Roadmap Status — All Planned Phases Complete

Every phase across all three roadmap documents is **100% implemented, verified (Windows 11 + WSL2 Ubuntu 26.04 + WASI), audited to `CONVERGED (0 P0, 0 P1, 0 P2)`, benchmarked, committed, and pushed**:

- [docs/design/next_horizon_plan.md](docs/design/next_horizon_plan.md) — **Phases 11–15**: DONE
- [docs/design/next_stage_plan_phases16_19.md](docs/design/next_stage_plan_phases16_19.md) — **Phases 16–21**: DONE
- [docs/design/followup_plan_phases22_plus.md](docs/design/followup_plan_phases22_plus.md) — **Phase 0 & Phases 22–30**: DONE (Phase 30 landed at `53397031`)

### Headline Capabilities & Measured Performance (Baseline for Future Regressions)

| Subsystem | Key Implementations | Headline Measured Result (with `×` Factors) |
| --- | --- | --- |
| **HTTP / Web Stack (`#platform web` + `io_ring`)** | `stdlib/io_ring.goose`, `packages/http_io/src/io_ring.c` (Linux completion `io_uring` direct files/`PBUF_RING`/linked SQEs + Windows 4w IOCP + `kTLS 1.3`), `stdlib/dispatch.goose`, `bench/fourneau/` (78 LOC, 15 routes, official Conduit `schema.sql`, 6,873 B exact match) | WSL2 vs `fourneau-zig` (4w, 5s): **h2c `532k` (`1.27×`, p99 `1.90×` lower)**, **Catalog `146k` (`1.77×`)**, **SSE `239k` (`1.60×`)**, **Conduit `GET /:slug` `98.0k` (`2.08×`)**, **`POST /favorite` `24.5k` (`1.94×`)**, **`POST /comments` `17.0k` (`1.66×`)**, Plaintext/Echo/Churn/List `0.97–0.98×`, **TLS 1.3+H2+kTLS `455k`**, binary **2.2 vs 18 MiB (`8.18×` smaller)**. Win11 4w IOCP vs WSAPoll: **`1.58–3.13×`** across all 8 workloads. |
| **Compiler Speed & Resident Dev** | `src/dev_daemon.h`, parallel parse/CodeGen, 6-way COW `fork()` Linux + native Win PE32+ `libtcc`, single-ref zero-copy `sf->body` borrow, `--release`/`--cpu`/`--lto`/`--pgo`, `@hot`/`@cold`/`@inline` | **96k-LOC Resident Dev 1-fn edit**: **45.3 ms** WSL2 (**`21.03×`** vs cold / **`15.85×`** vs 27D warm) & **77.1 ms** Win (**`12.83×`**); **`tlc.goose` edit**: **32.9 ms** WSL2 (**`16.73×`**) / **34.2 ms** Win (**`9.11×`**). **96k-LOC warm `--fast`**: **633 ms** WSL2 (`152k LOC/s`, **264 MB RSS**) / **652 ms** Win (**237 MB RSS**, `1.29–1.36×` less RAM). |
| **Formal Verification & TLA+** | `src/z3prove.h` (k-induction, Spacer CHC loop synthesis, `sealed struct invariant`, `@monoid`), `goose --z3-chc`, `tools/tla/` (`tlc.goose`, `tla2goose.goose`, `auto.goose`, `pcal.goose`, `tlc.wasm`) | **`test/tla_ci.goose`: 19/19 PASS** (incl. 716k-state `io_ring.tla`, 20k-state `gpu_stream.tla`, 163k-state `fourneau_conn.tla`, 7 seeded faults, `@sometimes`). External TLC corpus: **93/94 exact match**, **116.8×** compiled vs Java TLC (up to **814×** on 8w); Spacer proves unbounded specs in ms; `tlc.wasm` 3.0 MiB runs in Node v24 WASI (20 ms). |
| **Verified GPU Compute** | `packages/cuda_rt/` (zero-SDK `dlopen`/`LoadLibraryA`), `stdlib/gpu.goose` (0-byte witnesses, linear DMA, `TileView invariant`, `SharedTile`), `src/gpu_emit.h` (PTX 6.0 + GLSL 450/`cute_spirv`), Z3 `@monoid` reduce | Live GTX 1050 Ti (`sm_61`, 112 GB/s peak): **SAXPY 8M `98.9 GB/s`** (88.3% peak, **`3.90–3.93×`** vs CPU `par for`), **Mandelbrot 1024² `44.3–46.9×`** kernel (**`9.20–12.45×`** E2E w/ PCIe, 0 mismatches), **Z3 `@monoid(0)` Reduce 8M `83.2 GB/s`** (**`3.46–4.66×`** vs CPU `par for`, **`4.45×`** vs naive). |
| **SIMD / SWAR Stdlib** | `stdlib/search.goose` (32 B AVX2 + `< 16 B` inline SWAR), `stdlib/{swar,bits,json,csv,html,base64,http}.goose`, `gs_valid_utf8`, `gs_lut16` | `valid_utf8` **6.60 GB/s (`7.00×`)**, AVX2 `search.goose` HTML **12.0 GB/s** / JSON **16.0 GB/s** / CSV **13.5 GB/s** (Win Clang), `base64` **`3.55×`**, `parse_uint` **`2.53×`**, `radix_sort` **`4.0×` AOT / `6.3×` JIT**. |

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

1. **`test/lsp_protocol.py` (2 pre-existing upstream fixture mismatches)**: `reference.md §25` omits `eprint`, and `test/lsp/broken_decls.goose:17` (`fn apply(f, x: i64)`) is now valid grouped-param syntax since Phase 27C. All actual LSP tests and `test/format.py` pass cleanly.
2. **PR #1 body maintenance**: keep the canonical markdown in a clean UTF-8 file and verify `BAD_CHARS=0` (no U+FFFD / `0x80..0x9F`) before running `gh pr edit 1 --body-file ...`.
3. **Always clean before commit**: remove `.work/` and any `comptime-generated/` directories generated by `goose check`/`sim`/`build` tests.

---

## 5. Consciously Parked / Future Opportunities

These were evaluated empirically and intentionally left out of Phases 0–30; revisit only when profiled workloads or user goals warrant them:

1. **Multi-competitor dragrace expansion**: benchmark `bench/fourneau/competitor.json` against `axum`, `go`, and `roux` (in addition to `fourneau-zig`) and submit upstream to `fourneau-dragrace`.
2. **Conduit `GET /api/articles` (20-row list) micro-optimization**: currently `0.97×` (`0.90×` auth) vs `fourneau-zig` while single-article & write endpoints lead by `1.66–2.08×` — check SQLite correlated tag subquery vs single `LEFT JOIN` / cached row serialization if pushing list >1.1×.
3. **Linux `io_ring` RSS tuning**: `rx_bufs = 512 × 8 KiB` uses 33.9 MiB post-bench RSS across 4 workers (vs Zig's 19.7 MiB); dynamic/tiered PBUF_RING (`256 × 4 KiB` + large-body spillover) could drop RSS under 15 MiB without losing Echo 4 KiB throughput.
4. **Value-semantic extensions (deferred from Phase 26)**: `freeze(pool)`, `local` view structs, linear coroutine `cancel(f)` — only if profiled ergonomics/safety demand them.
5. **16 B SoA AST + MIR → TPDE direct native backend (parked after Phase 29B)**: resident `goose dev` already hits **32.9–45.3 ms** (`16.7–21.0×`) and cold `--fast` hits **104–152k LOC/s**; revisit only for >500k-LOC cold release builds.
6. **Bounded `#syntax` DSL islands (`#sql`/`#wire`/`#routes`)**: general `#syntax jai` was permanently parked after empirical audit; only consider bounded islands if `#platform` + typed `@!expr` notes + `#tag"""..."""` hit a concrete ceiling.
7. **GPU compute expansion**: Vulkan/SPIR-V host runtime adapter (PTX + GLSL→SPIR-V emitters already ship in Phase 28), multi-kernel fused pipelines to amortize PCIe, or GPU-resident workloads (GPU TLA+ frontier hashing remains parked based on SAXPY PCIe break-even measurements).
