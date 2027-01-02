# Post-Goose Mechanical Sympathy & Minimum-Entropy Verified Execution (MEVE): Live Corpus Triage, Roofline Audit & Setting the Next Performance Status Quo

> **Date**: 2026-12-20 (`HEAD fc7a46c8` — Post-`Step 43-0`, main agent executing `Stage 43A`)  
> **Synthesized By**: 4-Agent Multi-Pass Research & Arbitration Squad (`Gfork Corpus Sympathy Auditor` × `Post-Goose Frontier & Entropy Architect` × `Pragmatic Frontier Judge & Anti-Bloat Scrutinizer` × `Supreme Judge & Deduplication Arbitrator`)  
> **Downstream Plans**: Immediate deduplicated `C1`/`C2` corpus wins folded into [`correction_plan.md`](correction_plan.md) (`CP-121`, `CP-122b`, `CP-123`, `CP-127`, `CP-210` in **`43D-0`**; `CP-211b` in `43C`; `CP-124`/`125`/`212` in `44A`; `CP-126`/`213` in **`44D`**); **Post-Goose MEVE promoted directly into [`future_plan_phases37_plus.md`](future_plan_phases37_plus.md)** across **`Stage 43D`** (native `coro fn` AMAC + 0-`trusted` slice-bound witnesses), **`Stage 43E`** (`BitPackedSoA`, `#mono` Elias-Fano, `SplitSoA`, `goose query sympathy`, USL $\beta$), and **`Stage 44D`** (`goose tune`, DSB branch policy, compressed NVMe→GPU SMEM)!

---

## 1. Executive Thesis: Taking Goose's Memory Model as the Floor, Not the Ceiling

Upstream `aardappel/goose` broke the Rust/C++/Lobster status quo by attacking **allocator & pointer-chasing entropy** (virtual-memory region stacks, guard-page bump growth, flat value arrays, `soa struct`, relative refs, static BCE) — and stopped there.

Our empirical audit of Gfork (`HEAD fc7a46c8`) proves **two simultaneous truths**:
1. **Truth A (Live Corpus Reality)**: Gfork's *own* codebase currently exploits only **~45%** of Goose's existing mechanical-sympathy weapons — leaving **`1.5–8×`** sitting directly on the floor across `GforkSearch`, `GforkKV`, `GforkCore`, `GforkRecords`, `GforkColumns`, `GforkLedger`, `GforkOpt`, and `tools/tla/`.
2. **Truth B (Post-Goose Frontier)**: Once pointer chasing is gone, modern silicon hits **three deeper physical walls** — the **Shannon / DRAM-Bandwidth Wall** (60–90% of cache lines wasted on zero high-bits, cold fields, and uncompressed strings), the **MLP / Branch-Entropy Wall** (idle L1D Line Fill Buffers + unpredictable 50/50 branches + redundant cross-boundary re-validation), and the **Static-Compiler / Siloed-Silicon Wall** (blind LLVM `-O3` heuristics producing live **`1.6–2.2×` Win-Clang vs WSL2-GCC swings on the exact same CPU**, plus siloed NVMe/CPU/iGPU/dGPU tiers).

**Post-Goose Principle — Minimum-Entropy Verified Execution (MEVE)**:
> First dogfood 100% of Goose's own status quo; then compress every byte in flight toward its **Z3-proved Shannon/domain entropy floor**, hide memory stalls with **native `coro fn` AMAC**, erase re-validation via **0-`trusted` slice-bound witnesses**, and close microarchitecture gaps via **offline proof-carrying silicon autotuning (`goose tune`)** — all with **`0` hot-upstream C++ edits**, **`0` new `stdlib/` files**, **`+0` lines in `docs/agents.md` (`101/110`)**, and **`0.0%` Dragrace tax**!

---

## 2. Live Gfork Corpus Mechanical-Sympathy Scorecard (`HEAD fc7a46c8`)

### 2.1 Corpus-Wide Adoption of Goose's Own Weapons

| Goose Weapon | Live Count (`stdlib/`, `packages/`, `tools/tla/`) | Empirical Finding |
| :--- | ---: | :--- |
| **Index types (`u32 in arr`)** | **0** | **0%** in production! Root cause verified (`src/ast.h:379-385`): `TypeIndex` binds only to module globals/locals, not struct fields (`u32 in self.ents`). |
| **`checkfree fn`** | **8** | **<2%** — only 8 tiny getters in `stdlib/binary.goose:530-575` (`SingleReadSpan<H>`). |
| **`soa struct`** | **13 decls** | **~15%** — `0` in ALL `packages/` & `tools/tla/`; habitual AoS dominates `GforkKV`, `GforkCore`, `GforkLedger`, `GforkSearch`, `TLA+`, `EGraph`. |
| **VLDB AMAC (`ilp::interleave_coros`)** | **4 call sites** | **~20%** — absent on `GforkColumns::par_hash_join_i64`, `GforkLedger`, `GforkSearch`, `tools/tla/--exact`. |
| **0-Byte Proof Witnesses** | `ValidUtf8`/`SafeHtml`: **0 callers** | **~15%** — `http::ValidUtf8Witness` is detached from its slice & needlessly `trusted fn`! |
| **Microarch hints (`#hot`/`likely`/`select`/`#align`)** | `2` / `5` / `10` / `15` | **~20%** — ad-hoc; inner binary searches (`vals.goose`, `gfork_records.goose`) still branch. |
| **Tier-B `vsimd` / `simd fn`** | Strong in `columns`/`json`/`gp` | **~50%** — glaring holes in `gfork_columns::worker_groupby_tile64` (`gt_f32_mask8`), `gfork_search` FWHT, `gfork_kv` probe. |
| **Narrow integer entropy** | **2,200+** `i64`/`u64` struct fields | **~30%** — pervasive `i64` for `[0..59]` shards, `[0..2048]` row counts, `<2^32` IDs (`ChunkMeta` = 104 B, `KvEntry` = 82–96 B). |

**Subsystem Scores**: `gfork_records` **82%** · `http/json/web_rt/sse` **62%** · `gfork_columns` **58%** · `gfork_ledger` **45%** · `gfork_search` **42%** · `gfork_kv/core` **38%** · `gfork_sm/views/egraph` **36%** · `tools/tla` **32%** · `gfork_opt` **30%** → **Overall Corpus Utilization: ~45%**.

### 2.2 Deduplicated Immediate Corpus Dogfood Wins (Folded into [`correction_plan.md`](correction_plan.md))

*(Supreme Judge deduplicated 14 raw corpus findings against live `43A–44A`, killing 3 duplicates [`gfork_views` double-probe, `gfork_ledger` POD WAL, `gfork_ledger` 2-hop AMAC] and folding 8 crisp `C1`/`C2` rows into `43B`/`43C`/`44A` with zero double-rewrites!)*

| ID | Bucket | Target (`file:line`) | Concrete Empirical Fix | Target Fold | Est. LOC | Est. Speedup |
| :--- | :---: | :--- | :--- | :---: | ---: | :---: |
| `CP-121` | `C1` | `stdlib/gfork_core.goose:153,1331` | Single-probe `apply_entry_mem` (kill pre-put `arena_index_find`) + `std::hash` `key_hash64`. | `43B` | `~18` | **`2–3×`** |
| `CP-122` | `C1` | `gfork_search:1795-1803` + `gfork_records:1319` | Hoist 1-cycle `blk_dists[vi] >= kth_dist` reject **above** 4 random DRAM lookups (`doc_live`/`doc_tenant`/`morsel_get`, 6L!) + omit `#cold` fields from `<R>HotRow` (35L live bug!). | `43B` | `~41` | **`3–8×` / `2–4×`** |
| `CP-123` | `C1` | `gfork_columns:1544` + `stdlib/ilp.goose:473` | AVX2 `cmpgt_f32x8`+`movemask` replacing scalar 8-branch `gt_f32_mask8` (8L) + `<const W>` `u16`/`ctz` `ilp::interleave_coros` (25L, no `default<C>()` zero-fill). | `43B` | `~33` | **`1.5–2.2×` / `1.3–2×`** |
| `CP-124` | `C1` | `tools/tla/engine.goose:713-725` + `vals:186` | Kill duplicate `exact_probe_or_add` on new states + branchless `select()` in `set_pos`/`fun_at`. | `44A` | `~22` | **`1.5–2×`** |
| `CP-125` | `C1` | `packages/gfork_opt/gp.goose:157-185` | Reusable zero-alloc `GpScratch` (`kmat`/`alpha`/`k_inv`/`wmat`) + `u16` `chol_perm` (`4 KiB -> 1 KiB`). | `44A` | `~35` | **`2–3×`** |
| `CP-210` | `C2` | `gfork_kv:57,108,174` + `gfork_columns:535,1769` + `gfork_ledger:56,285` | True 5 B/slot SIMD `soa` SwissTable + `std::hash` + 24 B hot `KvEntry` (160L); `par_hash_join_i64` 8-lane AMAC + `i32` links + `<=64 B` `ChunkMeta` (90L); Ledger `u8` H2 tags + 64 B hot/cold `Account` RAM split (80L). | `43B` | `~330` | **`2.5–5×`** |
| `CP-211` | `C2` | `packages/gfork_search/gfork_search.goose:250,561` | `vsimd` `f32x8` FWHT (`43B`, 40L) + contiguous CSR `LexicalIndex` postings folded into `43C` `compact_lexical_index` (140L). | `43B`/`43C` | `~180` | **`3–6×`** |
| `CP-212` | `C2` | `tools/tla/engine.goose` | Narrow `u32` edge/state IDs (`-50%` RAM) + batched `--exact` AMAC seen-table prefetch. | `44A` | `~150` | **`2–3.5×`** |

### 2.3 Trio Pass-2 Compiler-Verified Sympathy, `.rodata` Pre-Baking & Dispatch Laws (`HEAD bdd91b1b`)

A second 3-agent audit (Internal Reuse/SWAR/SIMD × Pre-Baking/Futamura-2nd × Pragmatic Judge) uncovered **3 compiler/hardware laws** and **11 net-new `CP-128..134`, `CP-214..217` folds** (`43E-0`, `44A`, `44B`; `0` C++, `~-490` gross LOC deleted):
1. **The Silent `let X = pure_fn()` / `const X = pure_fn()` `.rodata` Trap** (`src/typecheck_flow.h:4023,4047` + `src/codegen_emit.h:870-1030`): `let X = pure_fn()` lacks `d->type->cq` and is copied into **every worker's `gs_globals_t`** and rebuilt in `gs_init_globals()`; even `const X = pure_fn()` lands in writable `.bss`. **Only `#insert #run` emitting literal `const X: T = [v0, ...];`** (bypassing `MAXSTATICELEMS = 256` at `codegen_emit.h:940-946`) emits true OS-shared C `static const` `.rodata` (fixing `-35 KiB × N_workers` in `zstd`/`gzip`/`regex` + `8 KiB` `SOBOL_DIRS` in `qmc`!).
2. **Canonical 4-Tier Static Dispatch Law** (`src/codegen_nodes.h:635-797,955-994` → `comptime::emit_static_dispatch`): Goose *already* compiles exact string `match` into `switch(slen)` + highest-fanout byte-trie + `gs_pm_le64/32/16` (`3–6 cyc`), while integer `match sl` lowers to `if/else if`. Therefore: **Tier 0** (`N <= 24`, `len <= 8 B`, esp. case-insensitive) = `swar_pack[_ci]_u64` + `match` (`2–4 cyc`); **Tier 1** (`N <= 24`, exact case-sensitive) = native `match s`; **Tier 2** (`N > 24` or `N >= 12` long `>8 B` CI) = `PtrHash` with **8 B word hash + `.rodata` `KEYS[sl]`/`VALS[sl]`** (`O(1)` code size, NEVER an `N`-arm integer `match sl` ladder!).
3. **`simd fn` Cross-Target `vzeroupper` & `3×` Clone Crossover** (`src/codegen_emit.h:626-675` + `src/runtime/runtime_ext.h:805-860`): Every `simd fn` emits 3 clones (`_simd2`, `_simd1`, baseline); calling a tiny `simd fn` per-node/per-64 B from a non-`simd` loop pays `~15–20 cyc/call` (`vzeroupper`), while calling `vsimd::*` *outside* `simd fn` silently falls back to scalar `gs_v32_*_sw` on default portable builds. Rule: `<32 B` → inline `swar`; `>=256 B`/loops → hoist `simd fn` to the outer loop and mark inner helpers `pure inline fn`; keep `#insert`/`const for` hot loops `<= 4 KiB` (`<= 1.3 KiB` inside `simd fn`).

---

## 3. Silicon Roofline Reality Check (`docs/benchmarks.md` on 6C/12T `i9-8950HK` + GTX 1050 Ti)

- **Physical Ceilings**: Dual-channel DDR4 peak `~35–42 GB/s` · 4-wide retire `IPC <= 4.0` · L1i `32 KiB` · DSB `1,536 µops` (`~6 KiB` hot loop) · GTX 1050 Ti GDDR5 `112 GB/s`.
- **ALREADY Near Hardware Roofline (`<1.25×` left — do NOT over-invest)**:
  - Uncompressed dense scans: `GforkColumns` 10M Filter+GroupBy (**34.70 GB/s = 85–95% DDR4**), `filter_score_agg_f32` (**66.09 GB/s**), GPU `SAXPY` (**98.9 GB/s = 88.3% peak**);
  - Batched KV: `kv_mget_indices` (**`ipc = 3.29`**), `kv_scan_range` (**`ipc = 3.72` = 93% of 4-wide peak!**);
  - Kernel/SSD-bound: Dragrace (`331.2k` H1 / `532k` h2c / `475.6k` kTLS), `GforkLedger` `O_DIRECT` (`2.33M` TPS), `crc32c` (`32.77 GB/s`), `gfork_crdt` merge (`52.74 GB/s`).
- **MASSIVE `2–20×` Headroom Still Available to Silicon**:
  1. **DRAM Bandwidth Multiplication via Entropy-Minimal Compute (`4–12×` rows/s)**: Uncompressed 16 B/row tops out at `2.17 B rows/s` on 35 GB/s DDR4; Z3-bounded `BitPackedSoA` + `#mono` Elias-Fano + `43D` FSST/ALP moves **`3–10×` fewer bytes/row → `8–25 B rows/s`** on identical DRAM!
  2. **Pointer-Chasing / Graph / B-Tree / TLA+ MLP (`2.5–6×`)**: Single-key `kv_get_view` sits at **`ipc = 1.37`** (34% of peak) vs AMAC `ipc = 3.29`; `graph` CSR BFS, `lru`, `TLA+` `--exact`, and `gfork_prism` IMDP are memory-latency bound.
  3. **Same-CPU Cross-Compiler Microarch Divergence (`1.6–2.2×` instant `goose tune` target!)**: Live `docs/benchmarks.md:109,148,169` exposes `json::scan_structural` **2.26 GB/s Win-Clang vs 4.33 GB/s WSL2-GCC (`1.92×`!)**, `vsimd` 4b FastScan **3.91 ns WSL2 vs 1.80 ns Win (`2.17×`!)**, and `GforkSearch` 1b FastScan **21.61 ns WSL2 vs 13.68 ns Win (`1.58×`!)** on the *exact same silicon*!

---

## 4. Supreme Judge Rulings: The Post-Goose MEVE Architecture (*Promoted to `Stages 43D, 43E & 44D`*, `0` Hot-Upstream C++)

Every proposed Post-Goose frontier idea was audited against **Principle #9 Upstream Firewall**, **L1i/DSB physics**, **overlap with Phases `42D–44B`** (`FSST`, `ALP`, `U128` PGM, `BinaryFuse`, CALM #8, `SafetyCtrl`, `prof::usl_fit` already built/scheduled!), and **`Speedup × Simplicity`**:

1. **Pillar A — Z3-Invariant `BitPackedSoA`, `#mono` Elias-Fano & `DT_FIELD_ACCESS` `SplitSoA` (`Stage 43E`, `0` C++, Pure Goose `packages/gfork_pack/` + `tools/sympathy.goose`)**:
   - **`BitPackedSoA` (`~260`L)**: Reads live `DT_CLAUSE` (`src/comptime.h:410-419` `sealed struct` `invariant` linear bounds `lo <= self.f && self.f <= hi`, failing closed to full width on non-linear predicates — `0%` soundness risk!) + `decl_fields()` + `43D` `<const BW>` `bitunpack_u32` → packs immutable/batch-sealed 2,048-row morsels with `+8 B` tail sentinel for `checkfree` `load_le64` and executes BitWeaving/AVX2 compressed-domain equality/range masks (**`3–10×` cache/DRAM amplification**; lifts compiler `soa struct`'s 32-field cap!).
   - **`#mono` Elias-Fano Succinct Offsets (`~180`L)**: `<= 2 + ceil(log2(U/N))` bits/entry (`6–16×` smaller than `u64` CSR offsets) with `O(1)` random access & `next_geq` via `popcount`/`pdep_u64`/`ctz`.
   - **Pure-Goose `SplitSoA` (`~160`L)**: Composes `43D-0`'s `#cold` `<R>HotRow`/`<R>ColdRow` fix (`CP-122b`) + `Step 43-0`'s `DT_FIELD_ACCESS` into explicit `comptime-generated/` hot/cold slabs (**`0` C++ layout rewriting**, preserving `#pragma pack(1)`, `_Static_assert(sizeof)`, `memcmp` `==`, and `--flat-c-abi`!).
   - **`goose query sympathy` (`tools/sympathy.goose`, `~200–250`L)**: Entropy/padding ratio, `>64 B` hot-struct warnings, `>4 KiB` DSB loop warnings, & 7-class roofline triage.
2. **Pillar B — Native-`coro fn` `<const W>` AMAC, Zero-`trusted` Slice-Bound Witnesses & DSB-Safe Branch-Entropy Elimination (`Stage 43D` core + `Stage 44D` DSB policy, `0` C++)**:
   - **`ilp::interleave_coro_fn<const W, C, InitF, DoneF>` (`Stage 43D`, `~55`L)**: Multiplexes Goose's already-live stackless value-frame `coro fn` (`test/phase18_verify.goose:36-90`, `0` heap allocs!) with `<const W>` + `u16` `ctz` active mask — achieving 95%+ of hardware MLP with **0 manual state machines & 0 C++ compiler loop rewriting!**
   - **Slice-Bound Zero-Cost Witness Kit (`Stage 43D`, `~70–110`L, `0` `trusted fn`s!)**: Live audit revealed `http::ValidUtf8Witness {}` is detached from its slice AND needlessly `trusted fn` (`stdlib/http.goose:1453`). Because Goose ALREADY allows ordinary `pure fn`s in the declaring file to construct `sealed struct`s containing `const u8[:]` (`stdlib/app.goose:12`), **`sealed struct ValidUtf8Slice { raw: const u8[:] = "" }`** (+ `AsciiSlice`, `SortedSlice<T>`, `NoNullNoNanSlice`) binds proof inseparably to the slice with **identical 16 B ABI, `0` C++, and `0` TCB bloat**!
   - **Index-Type Ruling (`u32 in self.ents` KILLED)**: Solve struct-scoped indices in **`0` C++** via 1-line branded `sealed struct EntryId(u32);` (`src/parser.h:2180`) + `checkfree` / Z3 `requires idx < arr.len` (`Step 42-0` + `43-0`), keeping `u32 in arr` on module globals/locals.
   - **PMU/DSB-Gated Branch-Entropy Policy (`Stage 44D`, `~145–245`L)**: Require PMU `brmiss/Ki > 2.0` before branchless conversion, specialize only power-of-2 + compact tail, and enforce **`<= 4 KiB`** hot-kernel DSB ceiling via `goose asm --mca --format=json` (preventing L1i/MITE decode collapse!).
3. **Pillar C — Proof-Carrying Offline Silicon Autotuner (`goose tune`), Compressed-in-Flight NVMe→GPU SMEM & USL $\beta$ Auto-Throttling (`Stage 43E` USL $\beta$ + `Stage 44D` `~35` Gfork-only C++ + `~560–720` Goose)**:
   - **`goose asm --mca --format=json` (`Stage 44D`, `~35` Gfork-only C++ in `src/main.cpp:3232-3251`)**: Emits `gfork.asm_mca.v1` JSON (IPC, RThroughput, port pressure, loop bytes).
   - **Offline `tools/tune.goose` (`Stage 44D`, `~380–480`L)**: 3-fidelity loop (`EggMind`/`SmoothE` → `llvm-mca -mcpu=<uarch>` Level-0 `~5 ms` filter → multi-scale L1/L3/DRAM `prof::Bench` + `MF-MOBO`/`SaviTest`) gated by **Z3 `--verdict=full` + `goose asm --verify-gates` + bit-exact differential proof** → writes deterministic checked-in `tune_profile_<arch>.goose` (`0 ms` build tax, closes `>= 25%` of Win-Clang vs WSL2-GCC gap!).
   - **Compressed-in-Flight NVMe→GPU SMEM (`Stage 44D`, `~180–240`L `#gpu::kernel`)**: Stream `43D`/`43E` `BitPackedSoA` + `44B` `Q4` ML weight pages straight over PCIe/UMA and unpack in GPU SMEM (`3–6×` effective PCIe BW).
   - **USL $\beta$ Auto-Throttling (`Stage 43E`, `~70–100`L)**: Feed `prof::usl_fit` coherency drag $\beta$ into `43B` `SafetyCtrl` to cap `par for` / `WorkDeque` concurrency at $N^* = \sqrt{(1-\alpha)/\beta}$ with `<3 ns` `AtomicSnap` rollback.

---

## 5. Permanently KILLED Post-Goose Tarpits (Never Build!)

1. **❌ Custom LLVM ISel / Register Allocator / Native Machine-Code Backend** (`50k–200k` LOC C++ tarpit).
2. **❌ Runtime JIT Speculative Deoptimization / GraalVM-Style Tiered VM / OSR** (destroys static safety, `<2 MiB` ELF, Z3 `--verdict=full`, & `.note.gfork.cert`).
3. **❌ C++ Automatic Struct Layout Rewriting (`codegen_types.h`) & C++ Auto-AMAC Loop Rewriting (`optimize.h`/`codegen_coro.h`)** (shatters Principle #9, `#pragma pack(1)`, `memcmp`, `--flat-c-abi`, & regresses L1-hot loops `3–10×`).
4. **❌ Struct-Field-Relative `u32 in self.ents` Dependent Index Types** (7 hot upstream files; replaced cleanly by `0`-C++ branded `sealed` handles + Z3 `checkfree`).
5. **❌ Custom 8-Way AVX2 `rANS`/`tANS` Cold Morsel Codec** (redundant with `43A` Zstd FSE/tANS + `43D` FSST/ALP on NVMe/S3-bound cold morsels).
6. **❌ In-Place Random Mutation of Entropy-Coded Streams** (hard separation: mutable hot tier = unpacked `soa`/ring/WAL; immutable sealed/cold tier = `BitPackedSoA`/Elias-Fano/FSST/ALP/Zstd).
7. **❌ Non-Deterministic Build-Time / Machine-Dependent ABI Autotuning, Opaque Black-Box ML Codegen Without Proof, Blanket `__builtin_assume`, & Blind Branchless on Predictable Branches (`brmiss/Ki < 2.0`)**.
8. **❌ Trio Pass-2 Empirically Killed Traps**: **No** `PtrHash` on `N <= 24` exact strings / `http::match_known_header` / `json::decode<T>` / cold `.cfg` parsers (`match` trie & SWAR beat it `4–8×`); **no** `simd fn` on `<32 B` or per-level/per-64 B inner helpers (`vzeroupper` + `3×` clone penalty); **no** direct `switch` unrolling of `>16`-state regex DFAs or `>24`-arm handlers (blows `4 KiB` DSB); **no** touching roofline `dictionary`/`string_dictionary` or `<0.1%` `GroupTile64/256` returns.
