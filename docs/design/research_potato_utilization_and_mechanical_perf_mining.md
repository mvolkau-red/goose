# Research & Design Note: Potato-Machine Universal Utilization Floors & Closed-Loop Mechanical Performance Mining (`CP-199`, Post-`50C-3`)

> **Date**: 2026-12-23 *(Spectre Trio + Live Hetzner €4.50/mo AMD EPYC-Rome Zen 2 / Linux 6.8 `perf stat` / `perf record` / `perf annotate` / `perf probe` Exp 9 `H1–H4` Empirical Proof @ `HEAD b170092d`; folded **strictly post-`50C-3`** into **`50C-4` / `50C`-close** in [`future_plan_phases46_plus.md`](future_plan_phases46_plus.md) & [`correction_plan.md`](correction_plan.md)!)*  
> **Anti-Benchmark-Maxxing Principle**: Zero per-benchmark peepholes; every change must either fix a universal runtime/package/build floor OR enter through a **3-Bar Anti-Overfit Generalization Gate** (`>=2` disjoint workload families `cosine_sim256 < 0.70`, `SaviTest W >= 20`, `0` canary regression).  
> **Guardrails**: **`0` hot-upstream compiler C++** (`codegen_*.h`/`typecheck*.h`/`bce.h` untouched — alignment/`GS_UNLIKELY`/`gs_rref __restrict` queued as clean upstream PRs to `aardappel/goose`!) · **`0` new `stdlib/` files** · **`0` new keywords** · **`+0` lines in [`docs/agents.md`](../agents.md)** (`101/110`).

---

## 1. Live Hetzner Zen 2 Silicon Proof Scorecard (`Exp 9 H1–H4`, 2 vCPU, 3.7 GiB RAM, 16 MiB L3, Linux 6.8)

| Exp | Universal Hypothesis Tested | Baseline (Zen 2) | Patched (Live Silicon) | Verdict |
| :---: | :--- | :--- | :--- | :---: |
| **`H1`** | `src/runtime/runtime_threads.h:1553-1565` `gs_pool_start` (`threads = cpus - 2 - cpus/16` → `0` on 2 vCPUs!) | `particles_par`: `0.996 CPUs`, `534.6 ms`; pure `par`: `0.997 CPUs`, `773.4 ms` | `particles_par`: **`1.890 CPUs`, `318.7 ms` (`1.68×`, beats C++ SoA `436 ms`!)**; pure `par`: **`1.944 CPUs`, `393.5 ms` (`1.97×`)** | **✅ PROVED** *(❌ Killed `spin=512`: `189` vs `18` ctx-sw; keep `10000` + tiny-`N` guard)* |
| **`H2`** | `src/runtime/runtime_impl.h:828` `MADV_HUGEPAGE` on `[align_up(p+2M,2M)..align_down(p+usable/2,2M))` + `GOOSE_NO_THP=1` (`6` C lines) | `tiny_rss`: `11,904 KiB`; `metal_probe` STLB: `+35.8c (3.55×)` / `62.8 ms`; `rand32m`: `2.48M` dTLB / `126.7 ns/q`; `tree`: `59.7k` dTLB / `101.7 ms`; `sexp`: `31.5k` faults / `845 ms` | `tiny_rss`: **`11,904 KiB` (`+0 KiB`!)**; `metal_probe`: **`+1.01c (1.10×)` / `32.9 ms` (`1.91×`)**; `rand32m`: **`-95.6%` dTLB / `-89.6%` faults / `114.2 ns/q` (`+12.5%`)**; `tree`: **`-89.1%` dTLB / `92.3 ms` (`+10.2%`, beats C++ arena `94.4 ms`!)**; `sexp`: **`-94.9%` faults / `806 ms`** | **✅ PROVED** |
| **`H3`** | `packages/sqlite/src/sqlite_bridge.c:155,180,299` `vdbeUnbind()` `expmask` re-prepare storm (`sqlite3.c:90829,92328`) — drop auto `clear_bindings` (expose explicit `sqlite::clear_bindings`) + 64-slot `(st,idx)->last_i64` TLS dedup cache invalidated on `bind_{text,double}`/`finalize` | `sqlite3RunParser` uprobes: **`100/100`** reqs; `GET /api/articles` (`6,686 B`, 1 vCPU, 64c): `7,656 req/s`, p50 `7.86 ms`, p99 `15.59 ms` | `sqlite3RunParser`: **`0/100` (`-100%`)**; `GET /api/articles` (byte-exact): **`14,902 req/s` (`1.95×`)**, p50 **`4.06 ms`**, **p99 `7.81 ms` (`2.00×` lower!)**, parser/planner/`malloc` vanished from `perf` | **✅ PROVED** *(❌ Killed `PRAGMA mmap_size` + byte-loop `col_text_json_raw`: `-7.4%` regression!)* |
| **`H4`** | `--release --cpu=native --lto=thin --pgo-use` on `tlc` (zero code edits, trained on `gpu_stream.tla`, verified on 2 **unseen** specs) | `tiny_rss`: `153.6 KiB`; `tlc`: `1.49 MiB`; train `gpu_stream`: `829.7 ms`; unseen `addressed_queues`: `1,361 ms`; unseen `http2_conn`: `12.75 ms` | `tiny_rss` (`--lto=thin`): **`14.5 KiB` (`10.6×` smaller!)**; `tlc`: **`1.04 MiB` (`-30.6%`)**; train: **`568.4 ms` (`1.46×`, `-61.6%` L1i)**; unseen `addressed_queues`: **`1,029 ms` (`1.32×`, `-41.2%` L1i)**; unseen `http2_conn`: **`9.17 ms` (`1.39×`, search `1.55×`)** | **✅ PROVED** *(2/2 unseen anti-overfit PASS)* |

---

## 2. Universal Utilization Floors to Land (`~80` C + `~180G`, Post-`50C-3`)

1. **Runtime 2-vCPU Scaling & Linux THP (`src/runtime/{runtime_threads.h:1555,runtime_impl.h:828,runtime.h:2102}`, `~18` C + `1×` `--gen-runtime-header`)**:
   - `gs_pool_start`: `threads = (cpus <= 1) ? 0 : (cpus <= 4 ? cpus - 1 : cpus - 2 - cpus / 16);` (keep `spin=10000`!).
   - `gs_os_reserve`: keep `[0..2 MiB)` `MADV_NOHUGEPAGE` + advise `MADV_HUGEPAGE` on `[align_up(p+2M,2M)..align_down(p+usable/2,2M))` (`GOOSE_NO_THP=1` opt-out; `0 B` RSS on small stacks, preserves top-down `gs_cols_place`!).
   - Add `GS_COLD` to `gs_grow_or_overflow` (`runtime.h:2102`) + lazy-track `gs_mbox_slots_hi` (`runtime_threads.h:369,1685`) + lazy CRC init (`runtime_impl.h:2610`).
2. **SQLite `expmask` Re-Prepare Elimination (`packages/sqlite/src/sqlite_bridge.c:155,180,299`, `~20` C + `~5G`)**:
   - Remove unconditional `sqlite3_clear_bindings` from `goose_sql_stmt_reset`/`goose_sql_get_stmt`, expose explicit `sqlite::clear_bindings(st)` for partial-bind callers, add TLS 64-slot `(st, idx) -> last_i64` dedup cache (invalidated on `bind_text`/`bind_double`/`clear_bindings`/`finalize`), & switch `SQLITE_THREADSAFE=2` (`sqlite.build:5`, matching `SQLITE_OPEN_NOMUTEX`).
3. **`io_ring` + `web_rt` Memory/L1i Floors (`packages/http_io/src/io_ring.c:2108,2558,3734`, `stdlib/web_rt.goose:2316`, `~42` C + `~75G`)**:
   - Move `tx_sp_q[8]` (`256 B`) out-of-line in `ior_posix_slot` (`360→96 B`, **`-20+ MiB` RSS** at 65k slots); replace $O(\text{max\_slots})$ rearm scan (`:3734-3749`) with $O(k)$ `rearm_list[]`; add `IORING_SETUP_SUBMIT_ALL` + `COOP_TASKRUN` fallback (`:2558-2581`); parse HTTP/1.1 zero-copy directly on `RxLease` when `rem_idx < 0` (`web_rt.goose:2316`) & factor `serve_worker_proactor` `<16 KiB` L1i (`adr_gcc_vs_clang_http_dragrace.md`).
4. **Build Pipeline & CPU `gfork_tla` Interpreter (`src/build.h:174-239`, `build.goose`, `tools/tla/interp.goose:44,355,965`, `~12` cold C++ + `~100G`)**:
   - Enable native `-ffunction-sections -fdata-sections -Wl,--gc-sections` on Linux `--release` + opt-in `--lto=thin` default when `lld` present (`10.6×` tiny binary cut) + PGO+Ext-TSP+ThinLTO build recipe for shipped tools (`goose`, `gmem`, `gfork_tla`, 5 CLIs: `1.32–1.46×` verified!).
   - `tools/tla/interp.goose`: flat-frame `env` indexing (`O(1)` vs linked-list `lookup`), `match nd.a` `B_*` jump table, & unboxed small-int tagged IDs `[-1024..65535]` (`2.0–3.5×` CPU TLA+!).

---

## 3. Closed-Loop Mechanical Utilization Engine (`~535G`, `0` C++, Post-`50C-3`)

1. **`tools/metal_probe.goose` (`gfork.metal_profile.v2`, `+95G`)**: add `vcpus`, real `/sys` L1/L2/L3 sizes, `thp_mode`, `rlimit_nofile`, `perf_event_paranoid`, 1-core vs all-core DRAM Roofline BW, SIMD peak GFLOP/s ridge, empirical `lfb_k`, & `par_fork_us` (calibrating minimum `par for` grain!). Calibrate `stdlib/prof.goose:782` `triage_bottleneck` peak BW from `metal_profile.json` (`+35G`, `0` `stdlib→packages` imports).
2. **`tools/sympathy.goose --profile-cmd="<bin args>"` (`+210G`)**: runs Linux `perf stat -x,` + `perf record`/`report` (or `prof::PmuGroup` + `/proc` fallback) with **zero manual `#hot` tags**, joins hot symbols with `DT_CLAIM` (`kept_check_cnt`), `goose asm --mca --format=json`, `--simd-report`, & `metal_profile.json`, and emits **`gfork.utilization.v1`** classifying **10 universal waste classes (`W1–W10`)**: Frontend/DSB/iTLB, Bad Spec, Dep-Chain ILP, Scalar-in-Hot-Loop SIMD, Kept-Trap/BCE, dTLB/STLB & LLC, DRAM/Layout/STLF, Alloc/Page-Fault/Spill, Syscall/Kernel/`nofile`/SQLite-reprepare, & Idle vCPU/Spin Contention.
3. **`tools/tune.goose` (`+110G`)**: kill hardcoded `32768` (`:519`), wire dead `gepa_propose_from_blame` (`:57`) to `W1–W10` blame tags, & add `--mode=build` (paired CRN `SaviTest` A/B over `--lto=thin`/`--pgo-use`/`--jcc-align` + `--verdict=full`).
4. **3-Bar Anti-Overfit Generalization Gate (`packages/gfork_mem/mem_store.goose:26,614`, `+85G`)**: free flag bit `MEM_FLAG_PERF_LESSON = 1 << 7` (`TrustTier.VerifierProved`). A discovered optimization stays local (`SessionDraft`) and can **ONLY** promote into a universal `perf_lesson1` rule (auto-loaded by `gmem wake` & `sympathy.goose`) when all 3 mechanical bars pass: **(1)** structural-only predicate (`W1..W10` + `metal_profile` + AST/MCA features; `0` file/symbol names), **(2)** `>=2` verified `gfork.superopt.v1` receipts with `code_features::cosine_sim256 < 0.70` (disjoint workload families), `SaviTest W >= 20` each, & `0` canary regressions (`>3%`), and **(3)** `verify_claims` determinism (`fp_contract_off`, `core_blake3`, `0` wall-ms in CAS keys).

---

## 4. Clean Principle #9 Upstream PR Queue & Explicitly KILLED Tarpits

- **Push Cleanly Upstream to `aardappel/goose` (NEVER fork hot `codegen_*.h`!)**: (1) natural struct alignment for non-wire structs (`codegen_types.h:599`, fixing `particles` `-20%` & `scene` `117 B` split-loads!) + `float3` 2+1 vectorization (`codegen_values.h:2095`); (2) `GS_UNLIKELY` on `gs_rf`, slice checks, `EmitRelRangeCheck`, & `GS_ULEB_READ` (`codegen_calls.h:856`, `codegen_values.h:2274`, `codegen_construct.h:128`); (3) `__restrict` on `gs_rref` (`codegen_frames.h:709`); plus upstream the tiny `runtime_threads.h:1555` & `runtime_impl.h:828` runtime fixes.
- **KILLED (Silicon-Falsified or Tarpits)**: **No** `GOOSE_SPIN=512` (falsified: `10.5×` ctx-sw regression on 2 vCPUs), **no** `PRAGMA mmap_size` on small WAL SQLite DBs or byte-by-byte `col_text_json_raw` (falsified: `-7.4%` regression!), **no** `IORING_SETUP_SQPOLL` (burns 50% of a 2-vCPU box), **no** `IORING_OP_SEND_ZC < 8 KiB`, **no** offset-0 `MADV_HUGEPAGE` (2 MiB RSS bomb), and **no** `particles`-specific compiler peepholes.
