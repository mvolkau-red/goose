# Research: Mechanical Sympathy Audit, Profiling/Instrumentation, `neuecc` (Cysharp) Translation, Zero-Bloat `goose bench` & Verification/ML Closed-Loop Wins

> **Status**: Completed 2-Pass Audit (Pass 1 Direct Scan + Pass 2 Independent 3-Agent Trio: *Frontier Explorer*, *Pragmatic Codebase & Runtime Auditor*, *Scrutinizer & Challenger*) — Judge-Synthesized & Materialized into [future_plan_phases37_plus.md](future_plan_phases37_plus.md).
> **Scope**: Live `e:\Dev\goose` (`fork` branch, Stage 37A active) across `stdlib/`, `packages/gfork_cluster/`, `packages/gfork_tla/`, `bench/`, `src/`, and `src/runtime/`.

---

## 0. Executive Verdict: Pass 1 vs. Fresh Trio Delta

Running an independent 3-agent trio over Pass 1 **changed the plan materially**: it **prevented 2 real bugs**, **cut 3 C#-style bloat/duplication items**, and uncovered **1 live PMU harness bug, 2 DSE security bugs, 10+ higher-impact live algorithmic/SIMD hotspots, and 4 uniquely Gfork frontier wins**.

| Topic | Pass 1 Proposal | Fresh Trio Judge Verdict | Exact Live Proof (`file:line`) |
|---|---|---|---|
| **`json::skip` → `skip_container_simd`** | Dispatch `json::skip` straight to `skip_container_simd`. | **REJECT swap → FIX as opt-in `skip_unchecked`** | `stdlib/json.goose:376-460` is structural-only (fails open on missing colons, bad escapes, `<0x20` raw controls, malformed numbers — breaks `test/stdlib/stdlib_json.goose:337`), hard-rejects valid JSON at `depth >= 64` (breaks 20k-nesting test `:199-204`), and has a live out-of-string `\` mask bug at `:403-410`. Keep `json::skip` RFC 8259 strict; fix & expose only opt-in `json::skip_unchecked` (and amend `future_plan_phases37_plus.md:62`). |
| **Live `[MemoryDiagnoser]` (`gs_stack_bytes_used`)** | ~12 LOC summing `s->top - s->base` before & after `b.run`. | **REJECT naive diff → 2-Tier Exact Fix** | `gs_stack` (`src/runtime/runtime.h:1013-1018`) holds only `{ uint8_t *top; }`; scope exits restore `stack->top = base` (`src/codegen.h:41-44`), so before/after diffs guarantee a **false `0 B/op`** even when a function allocates 50 MiB of scratch arrays! Also `gs_stks[i].top` is register-cached unless `readsalltops = true` (`src/parser.h:2637`). **Fix**: (1) free static zero-alloc badge via Axiom A3 `EF_ALLOC` (`src/ast.h:50`, `stdlib/comptime.goose:131`), plus (2) opt-in `-DGS_ALLOC_PROF=1` on `CodeGen::Bump()` (0 release instructions) reporting true `bump B/op`, `alloc_ops/op`, and `peak B`. |
| **`goose bench` Discovery & CLI** | ~150 LOC C++ verb mirroring `RunExpects` / `goose test`. | **UPGRADE → 0 C++ Parser/Codegen LOC** | `goose test` (`src/main.cpp:3709`) and `RunExpects` (`src/comptime.h:2742`) run **TinyCC `-O0` JIT** (unusable for benchmarks). Instead mirror `stdlib/platform/test.goose` (54 LOC): write **`stdlib/platform/bench.goose`** (~75 LOC pure Goose using existing `decl_notes_by(pool, "bench")` + `prof::repeat_test` + `prof::parse_baseline_args`) + **~25-LOC thin passthrough** in `src/main.cpp` (like `goose sim` at `:3745-3770`) building `--release --cpu=native`. |
| **`prof::black_box<T>`** | Write new inline-asm extern from scratch. | **SIMPLIFY (~10 LOC)** | `gs_ct_barrier_u64` (`src/runtime/runtime.h:1580-1588`) *already* implements `__asm__ __volatile__("" : "+r"(x))`. Extend directly to generic `prof::black_box<T>` + `clobber_memory()`. |
| **`neuecc` `MemoryPack` `is_blittable<T>`** | New user-facing comptime `is_blittable<T>` API. | **REPLACE → 3-LOC `VerifyFn` Fast Path** | Goose already ships `bytes_of`/`to_bytes`/`from_bytes` (`src/codegen_builtins.h:1775-1817`) and compiler-sound `!NeedsVerifyWalk(t)` (`src/codegen_types.h:1022-1035`, handling `bool`/enum/rel-ref/padding). A **3-line O(1) short-circuit** (`return n % sz == 0 ? n / sz : -1;`) in `VerifyFn` (`:1063-1073`) gives O(1) verified `from_bytes` even in debug/TCC with 0 unsafety. |
| **`neuecc` `ZLinq`/`SimdLinq` & `MasterMemory`** | Build SIMD iterator layer & `.rodata` `MasterTable<K,V>`. | **REJECT / DEFER (YAGNI)** | Goose has no heap-boxed `IEnumerable<T>`; `stdlib/std.goose:616-695,903-952` + Z3 `@monoid` 4x ILP + `soa struct` + `gfork_columns` + `let T = #run ...` (`bench/comptime_bake/baked_rec.goose`) already cover these. Keep **`ZLogger` v2 lazy `log::*_fmt`** instead. |
| **"Missing Reuse" Raw Import Counts** | Counted low direct imports of `vsimd`/`swar`/`metrics`/`prof`. | **REFRAME** | `vsimd`/`swar` are cleanly layered transitively via `search` (7 callers) and `sort_simd` (3 callers); `metrics`/`prof` are leaf app modules. Fix concrete hot-path omissions (§1) instead of chasing import counts. |
| **`gs_pmu_begin`/`end` Per-Iter Churn** | *(Missed in Pass 1)* | **NEW P0 BUG** | `src/runtime/runtime_os.h:3636-3705` executes `calloc()` + **4× `perf_event_open`** + `4× close()` + `free()` **on every single iteration** of `prof::repeat_test` (`stdlib/prof.goose:364-366`). |
| **DSE-Unsafe Key Zeroing** | *(Missed in Pass 1)* | **NEW SECURITY BUG** | `packages/gfork_cluster/s3_dr.goose:125-165` and `stdlib/pgwire.goose:318-321,401` zero encryption/SCRAM keys with plain loops instead of DSE-proof `secure_zero` (`runtime.h:1596`). |
| **Live Algorithmic / SIMD Cliffs** | Found `http_client`, `http`, `s3`, `egraph`, `elle`, `gfork_kv`. | **NEW +10 BIGGER HOTSPOTS** | `learner.goose` $O(N\cdot M)$ resync + double CRC, `s3_dr.goose` $O(C\cdot L)$ GC, `gfork_stream.goose` $O(N)$ `produce`/`claim`, `gfork_tla/shrink.goose` 10–60× `tlc` spawns, `ws.goose` scalar mask stores, `gfork_records.goose` `vsimd::count_byte` + `std::hash` + rehash copy, `gfork_views`/`gfork_core` multi-probe vs `with_entry`, `pgwire.goose` 2× copy + NUL scan, `gfork_ckpt.goose` per-3KiB fsync, `sort_simd.goose` small-$N$ `sort_f64` + `radix_sort_keyed`. |
| **Frontier Upgrades** | Perfetto export + SAVI. | **NEW +4 HIGH-ROI GEMS** | (1) `ilp::interleave_coros<C, W>` (VLDB AMAC coroutine-interleaved prefetching on stackless `coro fn`), (2) `Gungraun`-style deterministic CI (`PERF_COUNT_HW_INSTRUCTIONS` / `callgrind` `Ir`), (3) `prof::mca_begin/end` (`# LLVM-MCA-BEGIN/END` inner-loop scoping), (4) `#check #run checks::no_false_sharing()` + `GS_UNPREDICTABLE` GCC `cmov`/`csel` fallback. |

---

## 1. Vast Mechanical Sympathy & Live Performance-on-the-Floor Audit

### 1.1 Runtime & Compiler Micro-Bugs (Bucket A)
1. **Per-Iteration PMU Syscall + `calloc` Bug (`src/runtime/runtime_os.h:3636-3705`)**: `gs_pmu_begin()` allocates via `calloc` and opens 4 `perf_event_open` FDs, and `gs_pmu_end()` closes all 4 FDs and calls `free()` **inside every single iteration** of `prof::repeat_test` (`stdlib/prof.goose:364-366`). Replace with a reusable `PmuGroup` using Linux `PERF_FORMAT_GROUP` (leader FD + 3 sibling FDs opened once; `ioctl(PERF_EVENT_IOC_RESET/ENABLE/DISABLE)` + single atomic `read()` per sample; 0 `calloc`/FD churn).
2. **DSE-Unsafe Secret Zeroing (`packages/gfork_cluster/s3_dr.goose:125,135,150,165` & `stdlib/pgwire.goose:318-321,401`)**: Plain `for` zeroing loops over AEAD subkeys and SCRAM password buffers can be dead-store-eliminated by Clang `-O3`. Replace with existing barrier-hardened `secure_zero` (`src/runtime/runtime.h:1596`).
3. **`skip_container_simd` Latent Bugs (`stdlib/json.goose:376-460`)**: (a) `swar::odd_backslash_mask` (`:403-410`) runs across the entire 64B block including outside strings (`{\"a":1}` desyncs `in_str`), and (b) `depth >= 64` hard-returns `-1` (`:420,446`). Fix both and expose explicitly as `json::skip_unchecked(r)` for trusted/pre-validated inputs while keeping `json::skip(r)` strictly RFC 8259 compliant.
4. **`GS_UNPREDICTABLE` GCC/MSVC Degradation (`src/runtime/runtime.h:182-204`)**: Only uses `__builtin_unpredictable` on Clang; silently degrades to `(!!(x))` on GCC, letting GCC emit mispredicted branches for `select()`. Add a 4-line x86-64/ARM64 GCC `cmov`/`csel` inline-asm fallback.
5. **`CodeGen::VerifyFn` O(N) Loop on Blittable Slices (`src/codegen_types.h:1063-1073,1158-1165`)**: Emits `while (q < n) { q += sz; cnt++; }` even when `fixed && !NeedsVerifyWalk(elem)`. A 3-line short-circuit (`return n % sz == 0 ? n / sz : -1;`) guarantees O(1) verified `from_bytes` even in debug/TinyCC builds.

### 1.2 Live Algorithmic Cliffs & Hot-Path Reuse Omissions (Bucket B)
| Live Hotspot (`file:line`) | Root Cause Today | Concrete Fix (Existing Primitive Reused) | Expected Win |
|---|---|---|---|
| `packages/gfork_cluster/learner.goose:231-246` & `:81-135` | `learner_resync_from_core` linearly scans all `snap.recs` per live `kv.ents` entry ($O(N\cdot M)$), ignoring `snap.buckets` (`gfork_core.goose:738`); `learner_apply_wal_chunk` computes CRC32C twice & applies 1-by-1. | Reuse `gfork_core::arena_index_find(snap.buckets, ...)` ($O(N)$); single-pass CRC32C + batched apply. | 10–100× on large resyncs; ~2× WAL apply |
| `packages/gfork_cluster/s3_dr.goose:612-620` | `gc_unreferenced_chunks` runs nested `all_chunks × live_keys` scan ($O(C\cdot L)$). | Insert `live_keys` into `string_dictionary` / `set` ($O(C+L)$). | 10–100× on deep S3 histories |
| `packages/gfork_cluster/gfork_stream.goose:94-96,142-177` | Linear scan of `p.producers` on every `produce`; full scan of `p.msgs` twice on every `claim`. | `dictionary<u64, u64>` producer table + `first_active` cursor (or lease min-heap). | $O(N) \to$ amortized $O(1)$ |
| `packages/gfork_tla/shrink.goose:126-137` | Re-spawns `tlc --step-state` for identical `cur[i]` inside inner `j` loop. | Hoist `step_state(cur[i])` once per outer `i` and match all `j`. | **10–60×** faster trace shrinking |
| `stdlib/gfork_ckpt.goose:42-105` | Re-opens/closes `GforkKV` per call + separate WAL fsync per 3,072 B chunk; manual `':'` loop (`:28-32`). | Batch chunks in one WAL commit + handle reuse + `find_byte`. | 10–50× checkpoint throughput |
| `stdlib/ws.goose:74-97` | `mask_payload` XORs 8B via `load_le64` then writes **8 scalar bytes**. | `store_le64` / `vsimd::u8x32` 32B/iter XOR loop. | 4–8× WS frame masking |
| `stdlib/gfork_records.goose:106-114,130-137,147-320` | Scalar `adt_count_tag` loop; byte-wise FNV-1a `hash_bytes`; linear-probing `I64Idx`/`StrIdx` + `copy(ns)` double-copy rehash. | 1-line AVX2 `vsimd::count_byte(c.rows.tag, tag)` (`vsimd.goose:391`); `std::hash` (`std.goose:464`); real `match_byte16` SwissTable / move-assign on rehash. | **10–15×** tag count; 4–8× string hash |
| `stdlib/gfork_views.goose:117-134,167-178` & `stdlib/gfork_core.goose:486-520` | 2–3 hash probes per insert (`get` + `insert` / `arena_index_find` + `get` + `insert`); per-row `col_type`/`valid_off` branch in `col_group_apply_rg`. | Single-probe `dictionary::with_entry` (`dictionary.goose:217-229`); hoist type & null-bitmap dispatch outside row loop. | 1.5–2.5× DBSP/index throughput |
| `stdlib/pgwire.goose:22-27,131-137,152-171,468-515` | Scalar NUL scans; 2× copy compacting `c.rx`; 2× copy of every `DataRow` (`pl` → `res.arena`). | `find_byte(s, 0)`; in-place `move_from` + `resize`; stream `DataRow` directly into `res.arena`. | ~2× query decode, half memory bandwidth |
| `stdlib/http_client.goose:605-825`, `stdlib/http.goose:276-303,446,474,1518,1550`, `stdlib/s3.goose:204,490` | 8+ scalar byte-by-byte `\r\n` / `\n` / delimiter loops. | Reuse `find_byte` / `find_pair` / `search::scan_fast(search::LUT_CRLF, ...)`. | 4–16× header/chunk framing |
| `stdlib/sort_simd.goose:416-419,569-584` | `sort_f64` runs 8-pass radix even for $n \le 64$; `sort_kv` uses $O(N\log N)$ `stable_sort` + double-copy. | Small-$N$ crossover to `std::sort`; `radix_sort_keyed` (`std.goose:3258`) for numeric keys. | 2–5× small `f64` & numeric KV sorts |
| `stdlib/log.goose:147-168` | `log::debug(..., str("req ", id), ...)` evaluates `str(...)` eagerly even when `min_level == Info`. | `ZLogger`-style lazy trailing-block `log::debug_fmt`/`info_fmt` + `#cold` slow path. | **0 ns / 0 B** when level disabled |
| `stdlib/trace_ir.goose:97-110` | 12+ `out.append`/`format` calls per event; no Perfetto export. | Fuse literal fragments into 1–2 `format(out, ...)` calls + ~45-LOC `emit_chrome_trace` (Perfetto UI). | ~2× trace emit + live flamegraphs |

*(Already tracked in `future_plan_phases37_plus.md` — **no duplication**: Gap G1 `prof::summarize` `stddev`/`trimmed_mean` [`:194`], Gap G2 `egraph.goose:290` CSR [`:195`, 270× cliff], `elle.goose:714` sweep-line, `gfork_kv.goose` ordered-insert/tombstones, SAVI `safety_ctrl.goose` [39C]. Already well-tuned modules confirmed in audit: `csv.goose`, `url.goose`, `str_pool.goose`, `slot_pool.goose`, `slice_pool.goose`, `ring_buffer.goose`, `ct_sort.goose`.)*

---

## 2. Profiling & Instrumentation Story

### What Is Already Strong
- `stdlib/prof.goose` (552 LOC): Muratori `repeat_test<F>`, `rdtscp`, Linux `perf_event_open` HW counters (`cycles`, `instructions`, `branch_misses`, `cache_misses`, `minor_faults`, `major_faults`), `proc_peak_rss_kib`, `save_baseline`/`check_baseline`/`parse_baseline_args`, `dudect_t_stat`.
- `goose asm [--cpu=native] [--mca] [--opt-remarks] [--ct=strict|loop]` (`src/main.cpp:2350-2825`), `goose build --pgo-gen / --pgo-use`, `bench/compile_cost.goose --telemetry`.

### 5 Surgical Upgrades Closing Every Remaining Gap
1. **Reusable `PmuGroup` (`PERF_FORMAT_GROUP`)** fixing the per-iteration `calloc` + 4× syscall bug in `runtime_os.h:3636-3705`.
2. **`prof::black_box<T>` + `prof::clobber_memory()`** (~10 LOC extending existing `gs_ct_barrier_u64` at `runtime.h:1580-1588`) — eliminates manual `m_sink ^= ...` boilerplate (`bench/phase35a_columns_bench.goose:125`).
3. **2-Tier Zero-Alloc & Bump Diagnoser (Sound Replacement for Naive `gs_stack_bytes_used()`)**:
   - *Tier 1 (0 C LOC, compile-time sound)*: Axiom A3 `EF_ALLOC` (`src/ast.h:50`, `comptime.goose:131`) proves zero allocations statically across *all* paths (including cold branches never hit during a microbenchmark!), paired with already-live `PmuSample.minor_faults`/`major_faults`.
   - *Tier 2 (opt-in `--alloc` / `-DGS_ALLOC_PROF=1`, ~20 LOC in `CodeGen::Bump()`, **0 instructions in normal `--release`**)*: increments TLS `gs_alloc_bytes`, `gs_alloc_ops`, and per-stack `stk->hwm` (resettable via `gs_alloc_prof_reset()`/`read()`) so `goose bench --alloc` reports true `bump B/op`, `alloc_ops/op`, and `peak B` despite Goose's scope-exit stack unwinding!
4. **Loop-Scoped `prof::mca_begin()` / `prof::mca_end()` (~15 LOC)**: emits `# LLVM-MCA-BEGIN` / `# LLVM-MCA-END` comments so `goose asm --mca` (`src/main.cpp:2553`) models *only* the hot inner loop instead of function prologues and `#cold` error paths.
5. **Perfetto / Chrome Trace Export (`trace_ir::emit_chrome_trace`, ~45 LOC)** + **Deterministic CI Mode (`--deterministic`, `Gungraun`-style)**: gates CI on hardware `PERF_COUNT_HW_INSTRUCTIONS` (bare-metal Linux, ~0% jitter) or `valgrind --tool=callgrind --cache-sim=yes` `Ir` (`EstCycles = Ir + 10·L1m + 100·LLm`) on shared VMs where wall-clock `ns` fluctuates 5–25%.

---

## 3. `neuecc` (Yoshifumi Kawai / Cysharp — `.NET` & Unity) Translation Matrix

| `neuecc` Library / Technique | Gfork Status | Verdict | Action |
|---|---|---|---|
| `ZString` / `Utf8StringInterpolation` | Native UTF-8 `u8[:]` + zero-alloc `format(out, ...)` | Already beaten natively | Skip |
| `StructureOfArraysGenerator` | First-class compiler `soa struct` + 128B AVX2 + `SliceRestrict` + GPU dead-col pruning | Already beaten natively | Skip |
| `UniTask` / `R3` / `VitalRouter` | Stackless value-typed `coro fn`, monomorphized HOFs, `gfork_views` DBSP, `sse::SharedStream` | GC-boxing workarounds | Skip |
| **`ZLogger` v2** (level-gated zero-intermediate UTF-8 sink) | `stdlib/log.goose:147-168` eagerly evaluates `str(...)` at call site even when level is disabled | **ADOPT (~25 LOC)** | Add `log::debug_fmt`/`info_fmt` trailing-block sink + `#cold` slow path |
| **`MemoryPack`** (`IsBlittable` bulk `memcpy` fast path) | `bytes_of`/`to_bytes`/`from_bytes` + `!NeedsVerifyWalk(t)` already exist; `VerifyFn` still loops | **ADOPT (3-LOC compiler win)** | 3-line O(1) short-circuit in `CodeGen::VerifyFn` (`src/codegen_types.h:1063`) |
| **`BenchmarkDotNet` Discipline** (`ns/op` + `0 B/op` + baseline ratio + disasm in 1 command) | All pieces exist separately in `prof.goose` + `goose asm --mca` + `EF_ALLOC` | **ADOPT (`goose bench`)** | Unify in `stdlib/platform/bench.goose` + 25-LOC CLI passthrough |
| `ZLinq` / `SimdLinq` (`ValueEnumerable` + SIMD slice reductions) | Goose has no boxed `IEnumerable<T>`; `std.goose` combinators + `@monoid` 4x ILP + `vsimd` already exist | **REJECT (YAGNI)** | Fix specific unvectorized loops (`adt_count_tag` → `vsimd::count_byte`) via `--opt-remarks` |
| `MasterMemory` (`.rodata` multi-index DB + `#run` validator) | `let T = #run ...` (`bench/comptime_bake/`) + `eytzinger_lower_bound` (`std.goose:3220`) already exist | **DEFER (demand-gated)** | Build only when an actual catalog/game/routing consumer demands multi-index `.rodata` tables |

---

## 4. Zero-Bloat `goose bench` Architecture (~75 LOC Goose + ~25 LOC C++)

**Zero C++ parser/typechecker/codegen changes** — mirrors `stdlib/platform/test.goose` (54 LOC):

```goose
#platform bench; // or auto-injected by `goose bench`

@bench(zero_alloc = true)
fn bench_ws_mask(b: prof::Bench&) {
    b.bytes = buf.len;
    b.run {
        ws::mask_payload(buf[..], 0xDEADBEEF);
        prof::black_box(buf[0]);
    }
}
```

- **`stdlib/platform/bench.goose` (~75 LOC pure Goose)**:
  - Uses existing `comptime::decl_notes_by(pool, "bench")` (`stdlib/comptime.goose:108-115`) to discover every `@bench` function and synthesize `fn main()`.
  - Enforces `@bench(zero_alloc = true)` statically at compile time via Axiom A3 `!effects<F>().has(Alloc)` (compile error if any branch allocates!).
  - Drives `prof::repeat_test` + adaptive inner batching (targeting ≥100 µs epochs to eliminate timer quantization) + `prof::parse_baseline_args` (`--filter`, `--save-baseline`, `--baseline`, `--max-regress`, `--savi`) + side-by-side relative `%` / `×` comparison table (`name | min ns | p50 ns | p99 ns | GB/s | alloc | IPC | cyc/B`).
- **Thin `goose bench` CLI passthrough (~25 LOC in `src/main.cpp`, modeled on `goose sim` at `:3745-3770`)**:
  - Builds the target with `--release --cpu=native` (adding `-DGS_ALLOC_PROF=1` iff `--alloc` is passed) and execs the native binary forwarding all flags untouched.
  - `--deterministic`: runs under HW `PERF_COUNT_HW_INSTRUCTIONS` (Linux) or `valgrind --tool=callgrind --cache-sim=yes` (`Ir` / `EstCycles`) for 0%-jitter CI gating.
  - `--mca`: delegates the filtered `@bench` function straight into `goose asm --mca --opt-remarks` honoring `prof::mca_begin/end` loop markers.

---

## 5. Gfork-Native Frontier Additions (~100 LOC Pure Goose)

1. **Coroutine-Interleaved Prefetching (`ilp::interleave_coros<C, W>`, ~60 LOC in `stdlib/ilp.goose`) — VLDB AMAC on Stackless `coro fn`**:
   - Existing `ilp::prefetch_pipeline` only handles 1-level flat gathers. Multi-hop pointer chasing (B-trees, `csr` graphs, chained hash joins, `gfork_kv` / `GforkCore` lookups) normally requires ugly manual AMAC state machines.
   - Because Goose `coro fn` frames are stackless value types, a fixed stack ring `var ring: C[W]` (`W = 8..16`, 0 heap allocs, statically verified by `#check #run checks::max_coro_frame(64)`) lets any multi-hop lookup write `prefetch_read(next_node, 2); yield;` and saturate all 10–16 L1D line-fill buffers (MLP) for **2–4× speedups** on LLC/RAM-bound traversals!
2. **Static False-Sharing Audit (`#check #run checks::no_false_sharing()`, ~40 LOC in `stdlib/checks.goose`)**:
   - Inspects `decl_layouts()`, `decl_fields()`, and `decl_notes()` at compile time to flag any `@shared` / atomic / per-worker array struct whose stride `< 64B` (or `< 128B` for spatial-prefetcher safety), plus a ~15-LOC static lint flagging manual zeroing loops over `@secret` buffers without `secure_zero`.

---

## 6. Verification & ML Outer-Loop Closed-Loop Wins (Dogfooding Phases 37–40)

Rather than treating performance tuning, benchmarking, verification, and ML as separate silos, Gfork's verification and ML layers directly multiply Buckets A–D:

### 6.1 Verification Layer Multipliers (0 Runtime Cost)
| Optimization / Bug Class | Verification Primitive Used | Concrete Guarantee |
|---|---|---|
| **Scalar → SIMD / SWAR / Branchless Rewrites** (`ws::mask_payload`, `adt_count_tag`, `http_client`/`s3` scanners, `pgwire::has_nul`, `GS_UNPREDICTABLE` `cmov`) | Z3 `QF_BV` `requires`/`ensures` + `@verify::shadow` + boundary-length property fuzz (`0,1,7,8,15,16,31,32,63,64,65`) | Machine-checked bit-for-bit functional equivalence on every lane & tail length; zero silent SIMD regressions. |
| **Opt-in `json::skip_unchecked`** (fixed `skip_container_simd`) | Differential `@law` (`valid(x) => skip_unchecked(x).pos == skip(x).pos`, incl. `depth > 64` & escaped quotes) + taint/note boundary check | Proves exact parity on valid JSON and prevents untrusted inputs from reaching `skip_unchecked`. |
| **Zero-Alloc & Cache-Line Contracts** | Axiom A3 `EF_ALLOC` (`@bench(zero_alloc = true)`), `checks::no_false_sharing()`, `checks::max_coro_frame(64)`, `@secret` `secure_zero` lint | Compile-time proof (catches cold error-path allocations & false sharing that runtime benchmarks miss!). |
| **Constant-Time & Anti-DSE Verification** (`secure_zero`, GCC/Clang `GS_UNPREDICTABLE` `cmov`) | `goose asm --ct=strict` + `prof::dudect_t_stat` | Proves in emitted machine code (both Clang & GCC) that `select()` emits `cmov`/`csel` and `secure_zero` survives `-O3` DSE. |
| **Algorithmic Rewrites** (`learner` `snap.buckets`, `s3_dr` set GC, `gfork_stream` cursor, `gfork_ckpt` batching, `gfork_core` `with_entry`) | Deterministic `goose sim` VOPR + `StorageSim` crash-at-every-write + `elle` / `linearize` differential oracle | Proves crash-recovery & linearizability parity against the reference implementation across 100k seeds in ~5 ms. |

### 6.2 ML & Probabilistic Outer-Loop Multipliers (Phases 39C & 40B)
1. **Stage 39C `MF-MOBO` Multi-Fidelity Pareto Autotuning Over `goose bench`**:
   - **Low-Fidelity Oracle (ms, 0% noise)**: `goose asm --mca` (inner-loop `RThroughput`/port pressure via `prof::mca_begin/end`) + `goose bench --deterministic` (`PERF_COUNT_HW_INSTRUCTIONS` / `callgrind` `Ir`), guarded by 39C's mandatory Spearman $\hat{\rho} \ge 0.6$ lying-proxy check.
   - **High-Fidelity Oracle (real silicon)**: `goose bench --pmu --alloc` (reusable `PmuGroup` `ns/op`, `IPC`, `LLC-misses`, `branch-misses`, `bump B/op`, `peak B`).
   - **High-Value Real Knobs in Buckets B–D**:
     - `ilp::interleave_coros<C, W>` ring width `W ∈ [4..32]` & prefetch locality `0..3` (Pareto front: throughput vs L1D/stack footprint).
     - `sort_simd::sort_f64` / `sort_kv` small-$N$ crossover threshold (`N ∈ [16..512]`).
     - `gfork_columns` morsel size, `gfork_ckpt` WAL batch chunk count, `pgwire` `rx` compaction threshold, and `ilp::prefetch_pipeline` lookahead `D ∈ [4..32]`.
   - Outputs a multi-objective **Pareto surface** (e.g., L1-resident embedded config vs max-throughput server config) baked directly into `#run` target constants!
2. **Stage 39C `SAVI` E-Process as the `goose bench --baseline --savi` CI Gate**:
   - Feeds paired `(candidate - baseline)` samples into `safety_ctrl.goose`'s bounded-indicator / paired-sign sequential betting e-process — **stopping CI early in `<50 ms`** when clearly clean or clearly regressed, while mathematically bounding false alarms ($\le \alpha$) under heavy-tailed shared-VM jitter and continuous peeking.
3. **Stage 40B `egraph` (Gap G2 CSR) + `goose asm --mca` + Z3 Micro-Kernel Evolution (`gfork_evolve`)**:
   - Uses `egraph` equality saturation + `goose asm --mca` inner-loop cost model (soundness-locked by Z3 `QF_BV` equivalence & `--spec-lock`) to discover and verify faster branchless SWAR/SIMD/`cmov` kernels, scoring winners live via `goose bench --deterministic --pmu`.

---

## 7. Synthesized Plan Placement & Explicitly Pruned Traps

All 4 buckets (**A**: P0 PMU/DSE/`skip_container_simd`/`GS_UNPREDICTABLE`/`VerifyFn`, **B**: live algorithmic/SIMD/reuse sweep + `ZLogger` lazy `*_fmt` + Perfetto `emit_chrome_trace`, **C**: zero-C++ `stdlib/platform/bench.goose` + 25-LOC `goose bench` passthrough + `black_box` + `mca_begin/end` + `--alloc`/`--deterministic`, **D**: `ilp::interleave_coros` + `checks::no_false_sharing()`) land cleanly as **`Track 37C-Perf`** (~55–75 C/C++ LOC + ~450–540 pure Goose LOC, **0% release hot-path tax**), immediately accelerating Phases 38–40 and plugging straight into Stage 39C `MF-MOBO`/`SAVI` and Stage 40B `gfork_evolve`.

**Explicitly Pruned Traps (Do NOT Re-Introduce)**:
- ❌ Blind `json::skip` → `skip_container_simd` swap (breaks RFC 8259 & `depth >= 64`).
- ❌ Naive `top - base` `gs_stack_bytes_used()` `[MemoryDiagnoser]` (scope unwind yields false `0 B/op`; register top-caching requires `readsalltops`).
- ❌ ~150–250 LOC C++ `@bench` parser/codegen/flag duplication in `src/main.cpp` (subsumed by `#platform bench;` + 25-LOC passthrough).
- ❌ `ZLinq`/`SimdLinq` iterator framework, premature `MasterMemory` DB, user-facing unchecked `is_blittable<T>`, & import-count-chasing refactors.
