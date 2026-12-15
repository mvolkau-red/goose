# Gfork Mechanical Sympathy, Microarchitecture & Verified Low-Level Performance Guide

> **Status**: Authoritative living tracker & microarchitecture roadmap through **Stage 34B ✅ COMPLETE** (Tier A-Core, Tier A-Tooling & Tier C `@verify::shadow` landed & verified Win + WSL2; `HEAD` synced with upstream `aardappel/goose` `a8de9df3`).
> **Standing Maintenance Rule**: Whenever any phase adds, optimizes, or changes SIMD, SWAR, prefetch, memory/cache alignment, CPU FE/BE codegen hints, hardware intrinsics, GPU kernels, or profiling/disassembly tooling, this document **must** be updated in the same commit.
> **Companion Guides**: [Master Benchmarks](benchmarks.md) · [CLI Flags](gfork_cli_flags.md) · [Comptime](gfork_comptime.md) · [Pattern Matching](gfork_pattern_matching.md) · [Verification & Formal](gfork_verification_and_formal.md) · [Phases 31–36 Roadmap](design/followup_plan_phases31_plus.md) · [`sortforge/ttsort` & Oblivious Primitives Research](design/research_sortforge_ttsort_and_oblivious_primitives.md)

---

## 1. Ground-Truth Inventory: What Gfork Already Has vs. Where It Is Used

| Capability | Compiler / Runtime Implementation | Current Stdlib / Bench Adoption | Gap / Planned Status |
| --- | --- | --- | --- |
| **`soa struct` & Value/VarMode Layout** | `src/codegen_soa.h`, `src/codegen_types.h` (`PadAlign`) | `stdlib/dictionary.goose` (64 B cache-aligned `tag: u8` + `kv`), `bench/` (`records` 2.26× vs Rust on 3.98× less RAM) | **Active**; expands to Hot/Cold `GforkRecords` slabs (34C) & 2,048-row `GforkColumns` row-groups (35A) |
| **Multi-Version `simd fn` (`AVX2` + `AVX-512`)** | `src/codegen_emit.h` (`EmitSimdVersions`), `src/runtime/runtime.h` (`GS_SIMD_TARGET1/2` incl. `sse4.2,pclmul` + matching CPUID/`xgetbv`) | `stdlib/base64.goose`, `stdlib/std.goose` (`to_lower`/`to_upper`), `stdlib/math.goose`, `stdlib/blake3.goose` (8-way chunks) | **Stage 34A2 upgraded** (`sse4.2,pclmul` added + `static GS_INLINE` runtime helpers); Tier B explicit `u8x32`/`u32x8` vectors scheduled for 35A |
| **SWAR (64-bit Lane-Parallel) & Z3-Proved Bit Hacks** | `stdlib/swar.goose` (`eq8`, `ge8`, `in_range8`, `ascii_lower8`, `prefix_xor64`, `odd_backslash_mask`, `select64`, `add8_sat` `@monoid`) | `stdlib/json.goose`, `stdlib/csv.goose`, `stdlib/html.goose`, `stdlib/bits.goose`, `stdlib/std.goose` (`parse_dec_u64` 5.3 GB/s) | **Strong**; repeated 3-tier `>=32 B AVX2 -> >=8 B SWAR -> scalar` boilerplate across 5 stdlib modules can be compressed |
| **Comptime 2×16 B `pshufb` Nibble-LUT Scanners** | `stdlib/search.goose`, `src/runtime/runtime_impl.h` (`gs_nibble_find16`, `gs_scan_mask64_tables_avx2`) | `stdlib/html.goose` (12 GB/s), `stdlib/json.goose` (16 GB/s), `stdlib/csv.goose` (13.5 GB/s), `stdlib/http.goose` | **Strong**; reusable directly in Phase 35A `GforkColumns` string/predicate scans |
| **Software Prefetch (`prefetch_read` / `prefetch_write`) & MLP (`stdlib/ilp.goose`)** | `src/builtins.h`, `src/runtime/runtime.h` (`0=NTA..3=T0`), `stdlib/ilp.goose` (`prefetch_pipeline`, `prefetch_gather_u64`, `#align(128)` `SingleFlight`, O(1) 2-gen `RollingSet`) | `stdlib/std.goose`, `stdlib/gfork_kv.goose` (`kv_mget_indices`: **42.5–62.2M ops/s**, `ipc=3.29`) | **Stage 34B landed** (8-in-flight MLP gather/mget + collision-safe `SingleFlight` + fail-closed `RollingSet`) |
| **Hot/Cold/Inline & Branch Hints (`#hot`, `#cold`, `#inline`, `likely`/`unlikely`)** | `src/codegen.h` (`ParseFnHintNotes`), `src/builtins.h` (`likely`/`unlikely` → `GS_LIKELY`/`GS_UNLIKELY`) | `http.goose`, `search.goose`, `web_rt.goose`, `gfork_core.goose`, `gfork_vsr.goose` | **Stage 34A2 upgraded** (`likely(bool)`/`unlikely(bool)` + Z3 Bool modeling landed) |
| **Dependency-Chain Reassociation & Loop Shaping** | `src/optimize_reassoc.h` (`min`/`max` recurrence regrouping), `src/optimize_loops.h` (`stripk`, `sumred`, `countdown`) | Automatic across all functions | **Narrow**: `Reassociator` only matches integer `min`/`max`; general 4× `@monoid` CPU ILP unrolling scheduled for 35A |
| **Auto If-Conversion (`SpeculativeForm`), `#bits` & Branchless `select`** | `src/codegen_nodes.h`, Stage 32D `#bits`, Stage 34A2 `select(cond, a, b)` (`GS_UNPREDICTABLE` / `cmov` + borrow-provenance `MergeVals` + Z3 `ite`) | Automatic + `gfork_core.goose`, `gfork_vsr.goose`, `phase34a2_verify.goose` | **Stage 34A2 upgraded** (branchless `select` landed for fixed non-linear types without rel-refs) |
| **Aliasing (`__restrict`) & BCE / Z3 Proof-Erased Checks** | `src/codegen_frames.h` (`SliceRestrict`, `PtrAbi`), `src/codegen_soa.h` (`GS_ASSUME_ALIGNED(p, 128)`), `src/bce.h`, `src/z3prove.h`, `checkfree fn` | Automatic + `std.goose`, `base64.goose`, `bench/graph`, all `soa struct` columns | **Stage 34A2 upgraded** (`gs_cols_place` 128 B alignment + `GS_ASSUME_ALIGNED(p, 128)` on every `soa` column) |
| **128 B Alignment (`#align(N)`, `CachePadded<T>`, `AtomicSnap<T>`) & `io_ring`** | `src/type_queries.h`, `src/codegen_types.h`, `src/runtime/runtime.h` (`GS_ALIGN_PRE/POST`, `gs_aligned_calloc_n`), `stdlib/std.goose` (`CachePadded<T>`, `AtomicSnap<T>`), `stdlib/io_ring.goose` | `GforkCore` `w_heads`/`w_tails`, `gfork_vsr` counters, `AtomicSnap<T>` acquire/release swap, Fourneau HTTP | **Stage 34A2 upgraded** (`#align(1..4096)` power-of-two structs/arrays/globals/threads + `CachePadded<T>` + `AtomicSnap<T>`); `CQE_SKIP`/`SEND_ZC` scheduled for 35C |
| **Hardware Intrinsics & Tier C `@verify::shadow`** | `src/runtime/runtime_{ext,os}.h` (`gs_rdtscp`, `gs_pmu_begin`/`end`, `gs_os_pin_thread`, `gs_os_alloc_huge`), `src/parser.h` (`InjectShadowWrapper`), `src/comptime.h` (`SHADOW_CHECK`), `stdlib/checks.goose` (`verify_shadow_externs`) | `crc32.goose` (`@verify::shadow("crc32::crc32c_pure_ref")`), `os.goose` (`pin_thread`, `linear HugeBuf`), `prof.goose` (`rdtscp`, `linear PmuHandle`, `repeat_test`) | **Stage 34B landed** (0 ns elided in `--release`, active in `--profile checked`/`goose test`/JIT; `pext`/`pdep` in 35A) |
| **Verified GPU Kernels (`#gpu::kernel`, SMEM, Warp Primitives)** | `src/gpu_emit.h`, `src/par.h`, `stdlib/gpu.goose`, `stdlib/gpu_vopr.goose` | `gpu_bfs` (94.9 Mstates/s + `gfork_ckpt` spill), `gpu_vopr` (39.5M seeds/s = 5.06B trans/s), `@monoid` reduce (83.2 GB/s) | **Strong**; expands to VRAM `GpuColCache` + SMEM-DFA + warp compaction in 35B |
| **Build Profiles, `--cpu`, `--lto`, `--opt-remarks`, `goose asm`** | `src/build.h` (`--opt-remarks` cache-bypassing vectorization/inlining remarks), `src/main.cpp` (`goose asm <file> <Fn> [--cpu=native] [--mca] [--opt-remarks]`) | Fourneau, `GforkKV` hot-path audits (`gfork_kv::kv_find_slot`), CI | **Stage 34B landed** (`llvm-objdump`/`objdump` + optional `llvm-mca` + `ns::fn` matching + spill/trap summary) |
| **Benchmarking & Hardware PMU Profiling** | `stdlib/prof.goose` (`rdtscp`, `linear PmuHandle`, Linux `perf_event_open` IPC/branch-miss/LLC-miss + `getrusage`/Win32 `K32GetProcessMemoryInfo` faults, Muratori `repeat_test` + `--baseline`) | `bench/gfork_kv/compare.goose` (`GforkKV` vs SQLite 3.49.1 WAL + Wire P16 + Cold `O_DIRECT`) | **Stage 34B landed** (live hardware IPC/brmiss/llcmiss verified on WSL2 Linux + RDTSCP cycles on Win11) |

---

## 2. Under-the-Surface Performance Left on the Floor (Godbold / Muratori Lens)

Modern x86-64 / ARM64 cores are wide out-of-order superscalar machines (4–6 wide decode, 2–3 load ports, 1–2 store ports, 4 ALU ports, 32 B / 64 B decoded µop cache / DSB, 15–20 cycle branch mispredict penalty, 4c L1D → 12c L2 → 40c L3 → 250c DRAM).

```mermaid
flowchart LR
    FE["CPU Frontend\n(I-Cache, BTB, DSB 32B/64B\nLoop Stream Detector)"]
    DEC["Rename / ROB\n(uop Fusion, Zero Idioms\nRegister Pressure)"]
    EXE["Execution Ports\n(ILP, Multi-Acc Chains\nSIMD 256/512b, CRC32C/CLMUL)"]
    MEM["Memory / Cache\n(64B/128B Align, False Sharing\nStore-to-Load Fwd, Prefetch, NT Stores)"]

    FE -->|"Missing: -falign-loops=32\nlikely/unlikely, #cold"| DEC
    DEC -->|"Missing: GS_ALIGN1 splits,\nselect/cmov, reg-spill audit"| EXE
    EXE -->|"Missing: 4x accumulators,\ncrc32q/pclmul, explicit SIMD"| MEM
    MEM -->|"Missing: #align(64/128),\nprefetch locality, store_nt"| FE
```

### 2.1 Four Concrete Silent Pessimizations Found in the Current Repo

1. **Scalar bit-by-bit `crc32c_chain` (`stdlib/storage_sim.goose:38`) on `GforkCore`'s WAL/superblock hot path (~50 MB/s vs 25–40 GB/s)**:
   - Hardware SSE4.2 `crc32q` is already guaranteed by Gfork's default `-march=x86-64-v2`. Running **3 independent `crc32q` dependency chains** (hiding the 3-cycle latency across 1/cycle throughput) and recombining via `pclmulqdq` reaches **25–40 GB/s** (**~500× faster**). Even a 1-stream `crc32q` builtin is **~80× faster** (~4 GB/s) in ~15 LOC of C.
2. **Non-`GS_INLINE` helpers in `src/runtime/runtime_ext.h` & missing `sse4.2,pclmul` in `GS_SIMD_TARGET1` (`src/runtime/runtime.h:381`)**:
   - Single-instruction helpers (`gs_rotr32`, `gs_ctz`, `gs_popcount`, `gs_load_le64`, `gs_match_byte16`) are declared `static` rather than `static GS_INLINE`. Inside a `GS_SIMD_TARGET1` (`target("avx2")`) `simd fn`, GCC/Clang refuse to inline non-target-attributed `static` helpers, emitting a real `call` instruction inside the hot AVX2 loop (breaking auto-vectorization and spilling YMM registers).
   - `GS_SIMD_TARGET1` enables `avx2,fma,bmi,bmi2,lzcnt,popcnt` — omitting `sse4.2,pclmul`.
3. **Global `#pragma pack(1)` + `GS_ALIGN1` without opt-in `#align(64)` / `#align(128)` or `assume_aligned`**:
   - Compact packing is a huge RAM win (`records`/`sexp`), **but** attaching `aligned(1)` globally means: (a) hot per-core SPSC ring indices (`w_heads`/`w_tails`) and Phase 34B `GforkKV` shard headers cannot be isolated onto separate 64 B / 128 B cache lines (**MESI false sharing**); (b) `soa struct` columns (which `gs_aligned_calloc` already allocates 128 B aligned!) do not emit `__builtin_assume_aligned(p, 128)`, forcing unaligned vector prologues; (c) split loads across 64 B boundaries can stall Store-to-Load Forwarding (STLF).
4. **Under-used single-locality `prefetch_read` / `prefetch_write`**:
   - Hardcoded to `_MM_HINT_T0` (L1D) with only 1 call site in `stdlib/`. Streaming WAL/Cold scans need `NTA` (`0`, no L1/L2 pollution), while random SwissTable/ART/B-tree batch probes need `T1`/`T2` (`2`/`1`) pipelined 8–16 lookups ahead to saturate L1D Fill Buffers (MLP).

### 2.2 Microarchitecture Technique Checklist (FE / BE / Cache / Memory)

| Layer | Technique | Typical Gain | Gfork Target Design |
| --- | --- | --- | --- |
| **CPU Frontend** | Loop & function alignment (`-falign-loops=32`, `-falign-functions=32`) | 5–25% jitter removed (DSB µop-cache / JCC erratum) | Enable automatically under `--release` in `src/build.h` |
| **CPU Frontend** | Branch likelihood & cold outlining (`likely`, `unlikely`, `#cold`) | 5–15% in parsers/HTTP/KV (hot i-cache density) | Expose `likely(b)` / `unlikely(b)` lowering to `GS_LIKELY`/`GS_UNLIKELY` |
| **Branch Predictor** | Forced branchless `select(cond, a, b)` (`cmov`) | 2–4× on unpredictable 50/50 branches (binary/ART/B-tree search, RNG) | Builtin lowering to `__builtin_unpredictable` / `cmov` |
| **Backend ILP** | Breaking dependency chains (multi-accumulator unrolling) | 2–4× on `imul`/`crc32q`/`vaddpd`/`vpaddd` reductions | Generalize `src/optimize_reassoc.h` to auto-4×-unroll any Z3-proved `@monoid` / `@associative @commutative` loop + `#unroll(N)` |
| **Latency Hiding** | Software pipelining & group prefetching (MLP) | 4–8× on batch random lookups (`GforkKV` `mget`, SwissTable, BFS) | `prefetch_read(x, locality = 3)` (`0..3`) + `stdlib/ilp.goose` 8-in-flight pipeline |
| **Memory / Cache** | False-sharing prevention (`#align(64)` / `#align(128)`) | 5–20× on multi-core SPSC rings & thread-per-core shards | `#align(N)` on structs/fields + `std::CachePadded<T>` |
| **Memory / Cache** | Non-temporal streaming stores (`copy_nt`, `zero_nt`) | 1.5–2× write BW + preserves hot L1/L2 during Cold flushes | `_mm256_stream_si256` + `sfence` for `GforkCore` Cold segments & WAL staging |
| **Memory / TLB** | Huge pages (`2 MiB`) & core pinning | 15–30% on large `GforkKV` SwissTable / `GforkColumns` scans | `os::alloc_huge` (`MADV_HUGEPAGE` / `MEM_LARGE_PAGES`) & `os::pin_thread(core_id)` |
| **Spin / Sync** | CPU spin-wait hint | Eliminates ~100-cycle memory-order exit nuke | `cpu_pause()` (`_mm_pause` / `yield`) |
| **Data-Oblivious / Networks** | SIMD comparator networks ($N \le 32$), 4-way periodic merge ($\le 16\text{K}$), oblivious `compact`/`topk`/`median`, IEEE-754 `totalOrder` bit-bijection | Beats `vqsort`/`x86-simd-sort` $\le 16\text{K}$ (2,048-row `GforkColumns`), 0 branch/cache side-channels on `#secret`, $O(N)$ `radix_sort_f32`/`f64` | Pure Goose over Tier A `select` + Tier B SIMD (Phase 35A) & `stdlib/ct_sort.goose` + `goose asm --ct` + `prof::dudect_t_stat` (Phase 37A) — see [sortforge/ttsort Research](design/research_sortforge_ttsort_and_oblivious_primitives.md) |

---

## 3. Semantic Compression: Collapsing Repeated Low-Level Patterns

Five low-level patterns already repeat across `stdlib/` and should be compressed behind zero-overhead primitives (negative net LOC):

1. **Endianness & Framing (`rd32_le`/`wr32_le`/`put_u64_le`)**: Repeated across `blake3`, `gfork_core`, `binary`, `json`, `crypto`, `crc32`. Consolidate into inline `stdlib/binary.goose` primitives + Stage 32D `#bits` decode + symmetric `#bits_pack` encode.
2. **3-Tier Byte Scanner Skeleton (`>=32 B AVX2 -> >=8 B SWAR -> scalar`)**: Repeated across `html`, `json`, `csv`, `http`, `url`. Fold the 8..15 B SWAR path directly into `search::find_any` + add inline `search::scan_fast(lut, s, callback)`.
3. **Multi-Accumulator ILP Loops**: Repeated across `blake3`, `crc32c`, `GforkColumns`, `GforkKV`. Reuse existing Z3 `@monoid` / `@associative @commutative` annotations so one annotation unlocks **both** 83 GB/s GPU tree reductions **and** automatic 4-way CPU ILP unrolling!
4. **Hardware Checksums**: Unify `storage_sim::crc32c_chain` and `stdlib/crc32.goose` onto a hardware-accelerated 3-way `crc32q` + `pclmulqdq` implementation (portable fallback on TCC/WASM).
5. **Cache-Line-Padded SPSC Rings**: Provide `CachePadded<T>` (`#align(128)`) + `SpscRing<T>` with `cpu_pause()` backoff in `stdlib/ring_buffer.goose` for `GforkCore`, `GforkKV` virtual shards, and `SubRing`.

---

## 4. Instrumentation & Profiling Upgrades (Godbold + Muratori Workflow)

1. **Hardware Cycle & PMU Repetition Tester (`stdlib/prof.goose`)**:
   - Add `prof::rdtscp()` (serialized cycle counter; `cntvct_el0` on ARM64) + Linux `perf_event_open` (graceful fallback to `getrusage` page faults + `rdtscp` on WSL2/Windows).
   - Report Muratori-style repetition metrics: **min cycles, cycles/byte, GB/s, IPC, branch-misses/Kinst, L1D/LLC misses, minor/major page faults**, wired into `--save-baseline` / `--baseline` JSON regression gates.
2. **Built-In Disassembler & Pipeline Analyzer (`goose asm <file> <Fn> [--cpu=native] [--mca] [--opt-remarks]`)**:
   - Single-spec compile (reusing `ResidentDevSession`) → `llvm-objdump -d -M intel` + optional `llvm-mca` pipeline/port-pressure/critical-path summary.
   - Automatically highlights: (a) `simd fn` loops that failed auto-vectorization (`-Rpass-missed=loop-vectorize`), (b) stack spills (`[rsp+...]`) in `#hot` functions, (c) residual bounds-check traps (`gs_idxfail`) in `#hot`/`checkfree` loops.
3. **Binary Constant-Time Audit & Silicon Timing-Leak Gate (`goose asm --ct` & `prof::dudect_t_stat` — Phase 37A, inspired by [`sortforge/ttsort`](design/research_sortforge_ttsort_and_oblivious_primitives.md))**:
   - `goose asm --ct <file> <Fn>` inspects emitted machine code of `@constant_time` functions (`ct_sort`, `crypto::ct_eq`, `merkle_log`, `SecretBytes`) and fails CI if LLVM/GCC re-introduced secret-dependent `jcc` branches, `div`/`idiv`, or non-constant-offset loads.
   - `prof::dudect_t_stat` (~35 LOC over `prof::rdtscp()`) computes Welch's $t$-statistic between random vs. constant/sorted inputs to catch real silicon timing leaks in `goose test`.

---

## 5. Policy Decision: Why Gfork Rejects Raw `#asm("...")` (Security, Verification & Win/Cost)

> [!CAUTION]
> **Decision**: Gfork **deliberately rejects raw inline assembly (`#asm("...")`)** in user Goose code. Raw inline assembly punches a permanent hole in Gfork's memory safety, verification, sandboxing, and multi-backend portability guarantees for **<0.5%** incremental gain over structured alternatives.

### 5.1 Six Concrete Attack & Soundness Vectors of Raw `#asm`

1. **Bypasses Memory Safety, Linear Types, BCE & `sealed struct invariant`**: Raw assembly can read/write arbitrary stack/heap memory, forge or duplicate `linear` handles, and mutate `sealed` fields without checking their Z3 `invariant`. The compiler cannot statically prove what offsets an opaque asm string accesses.
2. **Silent ABI / Register-Clobber / Red-Zone UB (Undetectable by Fuzzing)**: Omitting one clobbered register (`r11`, `ymm*`, `cc`, `"memory"`), missing `vzeroupper`, or violating Windows x64 callee-saved XMM6–XMM15 passes unit tests and differential fuzzing — then silently corrupts callers under `-O3 --lto=thin`.
3. **Defeats Purity, Effect Tracking, VOPR Determinism & `--comptime-strict` Sandboxing**: Z3 (`src/z3prove.h`), Purity (`src/purity.h`), `checks::forbid_os_io_in_sim()`, and `--audit` cannot inspect arbitrary assembly strings. A dependency can smuggle `syscall`/`int 0x80`/`rdtsc`/`rdrand` inside `#asm`, breaking deterministic `goose sim` and escaping `--comptime-strict` inside `#run` JIT!
4. **Breaks Multi-Backend Portability**: MSVC `cl.exe` does **not support inline assembly on x86-64**; TinyCC (`--fast` / 45 ms Resident Dev), ARM64, and `wasm32-wasi` cannot execute x86 inline asm, forcing fragile multi-dialect strings into user libraries.
5. **Supply-Chain & Audit Opacity**: Opaque inline assembly is an ideal vehicle for hidden backdoors or speculative-execution gadgets in third-party packages.
6. **Optimizer Barrier (Often Slower Than Intrinsics)**: Inline `asm` is an opaque scheduling & register-allocation barrier to LLVM/GCC — frequently preventing constant folding, inlining, and instruction interleaving across surrounding code.

### 5.2 Win/Cost Matrix: Achieving 99.5%+ Bare-Metal Speed with Zero Verification Loss

| Escape Tier | Speedup Unlocked | Verification & Security Impact | Portability (Clang/GCC/MSVC/TCC/ARM64/WASM) | Implementation Cost | Decision |
| --- | --- | --- | --- | --- | --- |
| **Tier A — Compiler-Owned Microarch Primitives** (`crc32c`, `clmul`, `select`/`cmov`, `likely`/`unlikely`, `prefetch(loc)`, `#align(N)`, `copy_nt`, `cpu_pause`, `-falign-loops=32`, auto 4× `@monoid` ILP) | **95–98%** of real-world DB/HTTP/parser/codec wins | **Zero weakening**: 100% Z3-modeled, BCE-checked, deterministic, safe in `#run` & `goose sim` | **100% portable** | ~250 LOC C++ | **Adopt (High ROI)** |
| **Tier B — Typed Portable SIMD Vectors** (`u8x16`/`u8x32`, `u32x8`, `u64x4`, `f32x8`, `f64x4` + `pshufb`/`movemask`/`load_aligned`/`store_nt`) | **+2–4%** (guaranteed vectorization for BLAKE3, SwissTable, `GforkColumns`, UTF-8, JSON/CSV) | **Zero weakening**: type-safe values, slice-bounded memory safety, exact Z3 BV semantics | **100% portable** (GCC/Clang `vector_size`, MSVC intrinsics, scalar fallback on TCC/WASM) | ~350–450 LOC C++ | **Adopt (Follow-Up)** |
| **Tier C — Shadow-Verified `extern` C/Intrinsic Kernels** (reusing existing `trusted extern` + `EFFECT_EXTERN` + `--audit` + `--comptime-strict` refusal) | Remaining **~1%** niche ISA ops (AES-NI, SHA-NI, AVX-512 VPCONFLICT, `io_uring` C shims) | **Contained & Strengthened**: add `@verify::shadow("pure_ref")` Stage-3 check asserting bit-exact parity under `--profile checked` & `goose test` | Clean C `#ifdef` + mandatory pure Goose fallback | ~80 LOC | **Adopt (Strengthens existing FFI)** |
| **Tier D — Raw User `#asm("...")` Strings** | **<0.5%** beyond A+B+C | **Severe regression**: breaks memory safety, linear/sealed invariants, effects, `goose sim`, `--comptime-strict`, Z3 | Broken on MSVC x64, TCC `--fast`, ARM64, WASM | ~600+ LOC + permanent risk | **Reject** |

---

## 6. Direct Synergies with Phases 34–36 & Staged Rollout

| Target Phase | Primary Bottleneck | Mechanical-Sympathy Multiplier |
| --- | --- | --- |
| **Phase 34A1–34A2** (`GforkCore`, VSR, `merkle_log`) | WAL/superblock `crc32c_chain`; SPSC `w_heads`/`w_tails`; Cold segment flushes | Hardware 3-way `crc32c` (**100–500×**), `CachePadded<T>` SPSC rings, `copy_nt` Cold flushes |
| **Phase 34B** (`GforkKV` Sharded KV, SwissTable, ART/B-tree) | Cross-core false sharing; 10–30 ns hot lookups; pipelined `mget` (`memtier P16`); dTLB misses | `#align(128)` shards, `os::pin_thread`, `os::alloc_huge` (2 MiB), `select`/`cmov`, `ilp::prefetch_pipeline`, `likely`/`unlikely` |
| **Phase 34C** (`GforkRecords` Conduit, Shared-Zstd SSE) | Hot/Cold `soa` slab scan + JSON + 10k-socket fan-out | `-falign-loops=32`, `assume_aligned(128)` on `soa` columns, unified `search::scan_fast`, `prefetch_read(NTA)` |
| **Phase 35A–35B** (`GforkColumns` CPU + `GpuColCache`) | Bitpack/FOR/RLE decode; SIMD filter & compaction; 2,048-row sort/top-$K$; `@monoid` reductions | Auto 4× CPU ILP on `@monoid` + explicit `u32x8`/`u8x32` SIMD + `pext`/`pdep` + **SIMD comparator networks ($N \le 32$) / 4-way periodic merge + `compact`/`topk`/`median`/`sort_kv` + `totalOrder` `radix_sort_f32`/`f64`** + `goose asm --mca` |
| **Phase 35C** (16-Benchmark Refresh & `io_ring` Polish) | `calc`, `lru`, `graph`, Plaintext/Echo/Churn H1 | `-falign-loops=32 -falign-functions=32`, `GS_INLINE` runtime intrinsics, `likely`/`unlikely`, `select` (`cmov`) |
| **Phase 36A–36C** (Content-Addressed Codebase & Distributed Compute) | AST/chunk hashing & cache lookups | 8-way AVX2 `blake3` + hardware `crc32c` + huge-page `GforkKV` + `SingleFlight` build coalescing |
| **Phase 37–38** (Future Zero-Trust Auth, Confidential Ledgers & `#system` — [future_plan_phases37_plus.md](design/future_plan_phases37_plus.md)) | Hot BFF/API auth (`10–40 ns`), JWKS/DPoP caches, audited `tls_crypto` shims, `#secret` / confidential-ledger & ZK-witness sorting | Reuses Tier A `CachePadded` `AtomicSnap<JwksSnapshot>` + `RollingSet` + `#cold` deny paths + Tier C `@verify::shadow` on `tls_crypto` + **`stdlib/ct_sort.goose` (oblivious sort/compact/topk) + Z3 Zero-One Principle proof ($N \le 16$) + `goose asm --ct` + `prof::dudect_t_stat` + `checks::constant_time()` rejecting non-CT sorts on `#secret`** |

### Staged Implementation Priority ("Pit of Success" First — Synced with [Phases 31–36 Roadmap](design/followup_plan_phases31_plus.md))
1. **Stage 34A2 — Tier A-Core (✅ COMPLETE — Measured & Verified Win + WSL2)**: Hardware 3-way `crc32c` (`crc32q` + `pclmulqdq` / ARM64 ACLE / slice-by-4: **31.2 GB/s Win Clang = 128–131×**, **30.0 GB/s WSL2 GCC = 239×**, **29.6–31.8 GB/s Win TinyCC JIT = 690–765×** over scalar; `GforkCore` 128-op WAL+Cold **0.075–0.084 ms**), 17 `static GS_INLINE` `runtime_ext.h` helpers + `sse4.2,pclmul` in `GS_SIMD_TARGET1/2`, `-falign-functions=32` (+ GCC `-falign-loops=32`) under `--release`, auto `GS_ASSUME_ALIGNED(p, 128)` on 128 B-aligned `soa struct` columns, `likely`/`unlikely`, borrow-preserving branchless `select` (`cmov`), `cpu_pause`, `prefetch` locality (`0..3`), `#align(N)` + `std::CachePadded<T>` + genuine acquire/release `std::AtomicSnap<T>`, and `mem::copy_nt` (`_mm256_stream_si256` + `sfence`). Verified via `test/phase34a2_verify.goose` (**8/8 PASS** Win + WSL2) + `prof.goose --baseline` A/B check.
2. **Stage 34B — Tier A-Tooling + Tier C Shadow-Verified `extern` (✅ COMPLETE — Measured & Verified Win + WSL2, 4-round `/ponytails` CONVERGED)**: `prof.goose` Muratori `repeat_test` + `rdtscp` + `linear PmuHandle` (`perf_event_open` IPC/branch-miss/LLC-miss + page faults), `goose asm <file> <Fn> [--cpu=native] [--mca] [--opt-remarks]` + `goose build --opt-remarks`, `os::pin_thread` + `linear os::HugeBuf`, `stdlib/ilp.goose` (`prefetch_pipeline`, `prefetch_gather_u64`, collision-safe `#align(128)` `SingleFlight`, fail-closed 2-gen `RollingSet`), and unified Stage-3 `@verify::shadow("pure_ref")` (`InjectShadowWrapper` + `SHADOW_CHECK` + `checks::verify_shadow_externs()`, 0 ns in `--release`). Verified on `GforkKV` (`hot_get` **61–69×** Win / **40–48×** WSL2 vs SQLite WAL; `mget_mlp` **42.5–62.2M ops/s** at **`ipc=3.29`**; `range64` **1.62–1.99×** SQLite B-Tree at **`ipc=3.57, brmiss/Ki=0.0040`**).
3. **Stage 34C — Semantic Compression**: Unify 3-tier byte scanners (`search::scan_fast`) and endian codecs (`stdlib/binary.goose`/`#bits`), apply `assume_aligned(128)` + `prefetch_read(NTA)` on Hot/Cold `soa` slabs, and verify Conduit/Fourneau benchmarks.
4. **Stage 35A — Tier B Typed Portable SIMD Vectors, Auto 4× CPU ILP `@monoid` & Comparator-Network / Oblivious Primitives**: `u8x16`/`u8x32`, `u32x8`, `u64x4`, `f32x8`, `f64x4` with slice-bounded safety & Z3 BV semantics, `pext`/`pdep`, generalized `optimize_reassoc.h` 4× CPU ILP unrolling for Z3-proved `@monoid` reductions, plus **IEEE-754 `totalOrder` `radix_sort_f32`/`f64`**, **SIMD comparator networks ($N \le 32$) + 4-way periodic merge** (accelerating `sort_leaf` & 2,048-row `GforkColumns` groups, sharing `#comptime` network generation with Stage 35B GPU `SharedTile` sorts), and branchless `compact`/`topk`/`median`/`argsort`/`sort_kv`. Verified via scalar==SIMD parity, `goose asm --mca`, and `GforkColumns` + §6 SIMD baselines.
5. **Stage 35C — Full Cumulative Benchmark & Regression Gate**: One-shot `bench/run_bench.py` (16-benchmark `-O2` 0-regression check vs upstream `dbd15648` + `--release --cpu=native --lto=thin` vs C++/Rust) + Fourneau/SIMD/DB baseline refresh in `docs/benchmarks.md` & PR #1.
6. **Stage 37A — Constant-Time & Confidential-Ledger Verification**: `stdlib/ct_sort.goose` (data-oblivious sort/compact/topk over Tier A `select` + Tier B SIMD), Z3 Zero-One Principle proofs for $N \le 16$ base networks, `checks::constant_time()` rejecting non-CT `std::sort`/`radix_sort` on `#secret`-tainted slices, `goose asm --ct` binary side-channel audit, and `prof::dudect_t_stat` Welch $t$-test smoke gate. *(Optional Tier C escape hatch: quarantined `packages/ttsort/` C99 wrapper + `@verify::shadow` only if AVX-512/NEON `i128` CT sort is required before Phase 35A Tier B lands.)*
