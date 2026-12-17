# Research: `sortforge/ttsort` — Formally Verified Constant-Time SIMD Comparator Networks, Oblivious Primitives & Gfork Storage/Ledger Synergies

> **Date**: 2026-12-15  
> **Subject**: [`github.com/sortforge/ttsort`](https://github.com/sortforge/ttsort) & [`github.com/sortforge`](https://github.com/sortforge) (`sortforge` comparator-network lab, `sortforge.github.io`)  
> **Companion Guides**: [Gfork Mechanical Sympathy](../gfork_mechanical_sympathy.md) · [Sort Research (Hodgepodge / Fluxsort)](research_sort.md) · [Phases 31–36 Roadmap](followup_plan_phases31_plus.md) · [Phases 37–38+ Future Roadmap](future_plan_phases37_plus.md)

---

## 1. Executive Summary

`sortforge/ttsort` is a zero-dependency C99 and `no_std` Rust library providing **formally verified, constant-time (data-oblivious) SIMD sorting, selection, top-$k$, and stream compaction** across `i16..i128`, `u16..u128`, `f32`, and `f64` (strict IEEE-754 `totalOrder`), with runtime dispatch across AVX-512, AVX2, ARM64 NEON, and portable C99, plus heap-free enclave builds (`-DTTSORT_NO_MALLOC`). Its sibling repo `sortforge/sortforge` houses the combinatorics, size/depth bounds, and **Lean 4** proofs for comparator networks.

**Bottom-Line Verdict for Gfork**:
1. **Do NOT replace `std::sort`, `std::stable_sort` (hodgepodge/fluxsort), or `std::radix_sort`**: $O(N \log^2 N)$ sorting networks lose asymptotically to $O(N)$ radix sort and $O(N \log N)$ pdq/fluxsort at large $N$, cannot sort arbitrary structs/strings with user comparators, and cannot exploit pre-sorted runs (`sort_run` = $O(N)$). Furthermore, [`research_sort.md`](research_sort.md) already measured **scalar** sorting networks in Goose as slower than insertion sort, so public-speed sorting networks are **strictly Tier B SIMD (Stage 35A+)**; scalar networks are only for `#secret` constant-time use.
2. **DO steal five high-ROI core ideas & algorithms** that slot cleanly into **Stage 35A–35B** (Tier B SIMD, `GforkColumns` 2,048-row `soa` row-groups, GPU `SharedTile`) and **Stage 37A** (`#secret` / confidential-ledger / ZK-witness workloads) — **strictly after Stage 34C**.
3. **No Tier C C99 vendoring (`packages/ttsort/`) needed**: Because Stage 35A (Tier B portable SIMD) lands *before* Stage 37A (`#secret` / constant-time), pure memory-safe Goose over Tier A barrier-hardened `ct_cswap` + Tier B SIMD is already available when Stage 37A starts — zero C99 FFI perimeter needed.

---

## 2. Direct Evaluation: `sortforge/ttsort` vs. Gfork's Current Stack

| Dimension | `sortforge/ttsort` | Gfork Today (`stdlib/std.goose`) | Engineering Verdict |
| --- | --- | --- | --- |
| **Core Algorithm** | **4-way recursive periodic merge network** ($\approx 0.25 N \log^2 N - 0.39 N \log N$, beating `djbsort`'s 2-way Batcher merge at $0.25 N \log^2 N - 0.25 N \log N$) | Unstable pdq/branchless Lomuto (`sort`, `std.goose:1013`), Odin hodgepodge/`fluxsort`+`quadsort` (`stable_sort`, `std.goose:1275`), 8-bit LSD multi-histogram `radix_sort` (`std.goose:2932`), Eytzinger search (`std.goose:2907`) | **Strictly complementary.** |
| **Performance Envelope** | Matches/beats `djbsort` across AVX-512, AVX2, NEON; beats non-CT `vqsort`/`x86-simd-sort` up to **~16K on AVX-512**, or **~2K–4K vs AVX2 SIMD quicksort** and **~8K–16K vs scalar `radix_sort_u32`** on AVX2 (L1D-bound; AVX2 lacks `vpminuq`). | `radix_sort` wins $O(N)$ on large public ints; hodgepodge wins on nearly-sorted runs, structs, and custom comparators. Unstable `sort`'s 10-element scalar `sort_insertion` leaf (`std.goose:1016,1055`) leaves ~30–35× SIMD leaf speedup on the table. | Tier B SIMD periodic merge dominates **L1D-resident ($\le 2\text{K}$–$4\text{K}$) numeric blocks** (3.5–4.5× over current scalar radix at $N=2048$); radix + hodgepodge dominate **larger & generic data**. |
| **Constant-Time / Obliviousness** | **Zero secret-dependent branches, memory addresses, divisions, or masked loads.** Safe for crypto, enclaves, confidential ledgers, and ZK circuits. | **NOT constant-time**: `sort`/`stable_sort` branch on runs/pivots; `radix_sort` indexes `hist[byte]` by secret key bytes (**L1D cache-timing leak**); Tier A `select` (`GS_UNPREDICTABLE`) is plain `!!(x)` on GCC/MSVC/TCC and hint-only on Clang. | **Critical gap** — requires compiler-owned barrier-hardened `ct_mask`/`ct_select`/`ct_cswap` in `runtime_ext.h` (zero user `#asm`) + opt-in `stdlib/ct_sort.goose`. |
| **Non-Sort Primitives** | `argsort`, `sort_kv`, `select`, `median`, `topk`, `argtopk`, **oblivious stream compaction** | Only `sort`, `stable_sort`, `radix_sort_{u32,u64,i32,i64}`, `eytzinger_*` | Zero-`pext` AVX2 `compact`, `topk`, `select_kth`/`median`, `argsort`, `sort_kv` are **high-leverage missing primitives** for `GforkColumns`, `prof::summarize`, & GPU. |
| **Float Ordering** | Strict IEEE-754 `totalOrder` ($-\text{NaN} < -\infty < -0.0 < +0.0 < +\infty < +\text{NaN}$) via branchless bit bijection | `radix_sort` supports ints only; float `<` suffers NaN partial-order hazards (`binary::bits_of_f32`/`f64` already exist in `runtime_ext.h:67-86`!) | ~35 LOC Stage 35A quick win (0 C++) for single-scratch fused `radix_sort_f32`/`f64`, `GforkColumns` zone maps, & big-endian `GforkKV` float keys. |
| **Verification Pipeline** | **Lean 4** algorithmic proofs (Zero-One Principle) + **symbolic binary equivalence** + Valgrind taint (`make test-ct`) + `dudect` Welch $t$-test + guard-page tests | Z3 contracts + `#run` comptime + `@verify::shadow` (non-generic pure fns) + `goose asm --mca` + `prof::rdtscp` + Stage 38A `@law` | Directly transplantable onto Gfork's bit-parallel `#run` ($N \le 16$) + Z3 SAT/BV ($N = 32$) + `goose asm --ct` + cropped `prof::dudect_t_stat` with **zero Lean/Valgrind dependency**. |

---

## 3. Five High-ROI Core Ideas to Steal (Synergy & Dogfooding Plan)

### 3.1 SIMD Sorting Networks ($N \le 32$) + 4-Way Recursive Periodic Merge for L1D-Resident Blocks (Stage 35A Tier B)
- **Architectural Synergy**: `GforkColumns` immutable `soa struct` row-groups are **2,048 rows** (`8 KiB` `u32`/`f32`, `16 KiB` `u64`/`f64` — 100% L1D-resident!). At $N = 2048$ on AVX2, a 4-way periodic merge network takes **~3–4 cycles/elem** (`u32`/`f32`) / **~6–8 cycles/elem** (`u64`/`f64`) vs. **~13–16 / ~27–32 cycles/elem** for our current scalar 8-bit LSD `radix_sort` (**3.5–4.5× faster**!). *(Honest AVX2 crossover: ~2K–4K vs AVX2 SIMD quicksort and ~8K–16K vs scalar `radix_sort_u32`; scalar 4-way merge is 3–4× slower than `radix_sort` and used ONLY for `#secret` CT.)*
- **Dogfooding (Pay-for-Play opt-in `stdlib/sort_simd.goose`, keeping `stdlib/std.goose` lean)**:
  1. **Unstable `sort<T>` fast-path (NOT generic `sort_leaf`!)**: `sort_leaf` (`std.goose:1165`) is called only by `stable_sort` (`sort_flux`), and comparator networks are **unstable** — replacing generic `sort_leaf` would silently break `stable_sort` stability on structs/custom comparators (and reorder `-0.0`/`+0.0`). Instead, specialize **unstable `sort<T>`** (`std.goose:1013`, raising leaf threshold `10 → 32`) — and **primitive-integer `stable_sort<T>`** only — with a register-resident Tier B SIMD network (~30–35× leaf speedup, gated by `bench/research/sb.goose` & code-size checks per [`research_sort.md:89-101`](research_sort.md)).
  2. Apply Tier B SIMD 4-way periodic merge to **in-row-group `GforkColumns` sorting ($N \le 2048$)** and bounded `GforkKV` `ordered = true` batch index rebuilds (`stdlib/gfork_kv.goose:174, 283`) / confidential Merkle batches.
  3. **CPU ↔ GPU Dual-Use (Stage 35B — Honest Schedule Sharing)**: CPU Tier B SIMD (8 elements/YMM reg, lane shuffles) and GPU SIMT (1 element/thread, warp shuffles) have fundamentally different layouts, and `src/gpu_emit.h` does not yet emit `shfl.sync.bfly.b32` or `B_SELECT` (`selp`). Share ONE ~25-LOC `#comptime` **stage-schedule generator** (emitting partner strides/directions) feeding TWO ~30-LOC backends: CPU Tier B `u32x8` (35A) and GPU `warp_shfl_xor` + `selp` + `SharedTile` (35B).

### 3.2 Zero-`pext` Branchless & Oblivious `compact`, `topk`, `select_kth`/`median`, `argsort`, `sort_kv` (Stage 35A–35B)
These non-sort primitives deliver the **highest day-to-day ROI** across Gfork (even higher than full sorting):
- **`compact` (stream compaction — #1 ROI, ZERO `pext`!)**:
  - Unpredictable ~50%-selectivity filters crush branch predictors in `GforkColumns` (~8–10 c/el). **Do NOT use `pext`** on AVX2 (18-cycle microcoded cliff on AMD Zen 1/2!). Instead use **`vmovmskps` + 2 KiB L1D-resident LUT (256 × 8 B) + `vpmovzxbd` + `vpermd`** for `u32x8`/`f32x8` (256 B LUT for `u64x4`; `pshufb` LUT for `u8x16`) → **~0.25 cycles/elem (~12–16 GB/s/core = 30–40× speedup)** across Intel Haswell+ and AMD Zen 1–5!
  - Pair public SIMD `compact` with **oblivious butterfly compaction** ($\log_2 N$ compare-swap stages = ~5× cheaper than full `ct_sort`, 0 secret-dependent cache-line LUT lookups or popcount leaks) for `#secret` columns — one unified API matching Stage 35B's `gpu::warp_ballot` sparse compaction!
- **`topk` / `argtopk` & `select_kth` / `median`**:
  - Dogfood in `GforkColumns` (`ORDER BY x LIMIT K` without full sort), **`stdlib/prof.goose:85` (`summarize`)** (eliminating its $O(N \log N)$ full-copy `sort(tmp[..])` and NaN hazard!), `examples/live_auction.goose` *(planned Stage 34C)* top-$K$ orderbook bids, and `stdlib/metrics.goose` *(planned Stage 37A)* quantiles.
- **`sort_kv` / `argsort`**:
  - Multi-column `GforkColumns` `soa struct` `ORDER BY`: sort `(key_col, row_idx)` once, then gather payload columns via Stage 34B `ilp::prefetch_gather_u64` (`stdlib/ilp.goose:36`, 8-in-flight MLP).

### 3.3 Branchless IEEE-754 `totalOrder` Bit-Bijection (~35 LOC Stage 35A Quick Win, 0 C++)
- Reuses **existing** `static GS_INLINE` `gs_f32_to_bits`/`gs_f64_to_bits`/`gs_f32_from_bits`/`gs_f64_from_bits` (`src/runtime/runtime_ext.h:67-86`, already wrapped in `stdlib/binary.goose:28-31`) with **100% standard-defined unsigned arithmetic** (avoiding C implementation-defined signed `>> 63`) and the **non-symmetric inverse** (round-trip provable in Z3 BV in `<5 ms`):
  ```goose
  pure fn f64_to_sortable_u64(x: f64) -> u64 {
      let b = binary::bits_of_f64(x);
      let mask = (0 as u64) - (b >> 63); // all-1s if negative, 0 if positive (100% unsigned)
      return b ^ (mask | 0x8000_0000_0000_0000);
  }
  pure fn sortable_u64_to_f64(u: u64) -> f64 {
      let mask = ((u >> 63) - 1) | 0x8000_0000_0000_0000; // non-symmetric inverse!
      return binary::f64_of_bits(u ^ mask);
  }
  ```
- **Immediate Unlocks (Stage 35A)**:
  1. Adds $O(N)$ **`radix_sort_f32` / `radix_sort_f64`** to `stdlib/std.goose` with exact IEEE-754 `totalOrder` (`-NaN < -Inf < -0.0 < +0.0 < +Inf < +NaN`), AND **fuses the forward/inverse transform into single-scratch `radix_sort_uint` (`std.goose:2948`)** — eliminating 1 heap allocation + 2 full-array passes for BOTH `radix_sort_i32`/`i64` and `radix_sort_f32`/`f64`!
  2. Gives `GforkColumns` float zone maps branchless integer-SIMD `min`/`max` *(canonicalizing `-0.0 → +0.0` only when evaluating SQL `==`/`>=`/`<=` predicates since `totalOrder` orders `-0.0 < +0.0`)*, and gives `GforkKV` (`ordered = true`) big-endian byte-order-preserving float keys via `byte_swap(f64_to_sortable_u64(x))`.

### 3.4 Data-Oblivious `stdlib/ct_sort.goose` for Confidential Ledgers, ZK Witnesses & Stage 37A `#secret`
- **Why standard sorts — AND plain `select()` — break in confidential domains**:
  - `std::sort`/`stable_sort` branch on data; `radix_sort` leaks secret key bytes through `hist[byte]` L1D cache lines.
  - **Critical compiler catch**: Tier A `select(cond, a, b)` (`src/codegen_builtins.h:127`) emits `GS_UNPREDICTABLE(cond) ? va : vb`, which expands to plain `!!(x)` on GCC (WSL2), MSVC, and TinyCC (`runtime.h:178,187,195`) and is hint-only on Clang — so **`select` alone is NOT constant-time**!
- **Gfork-Native Sound Design (Zero User `#asm`, 100% Tier A Policy)**:
  - Add compiler-owned barrier-hardened `ct_mask(cond: bool) -> u64`, `ct_select_u64`, and `ct_cswap_u64` in `src/runtime/runtime_ext.h` (opaque `""` asm value barrier on GCC/Clang, `volatile` barrier on MSVC/TCC, bitwise `((a ^ b) & mask) ^ b`, modeled as `Z3_mk_ite` in `src/z3prove.h`) — immediately hardening existing `crypto::ct_eq` (`stdlib/crypto.goose:159`), `blake3::digest_eq` (`stdlib/blake3.goose:484`), and `merkle_log::sig64_eq` (`stdlib/merkle_log.goose:84`)!
  - Wire Stage 34A2's transitive **`holds_note<T, "secret">`** + Stage 37A's **`checks::constant_time()`** so calling `std::sort`, `std::stable_sort`, or `std::radix_sort` on any `#secret`-tainted slice is a **compile error**, guiding users to **explicit opt-in `stdlib/ct_sort.goose`** (`0%` compile/binary tax when unused, kept out of `std.goose` and `packages/gfork_auth_ext/`), built purely in Goose over barrier-hardened `ct_cswap` + Tier B SIMD `vmin`/`vmax`.

### 3.5 Stealing `sortforge`'s Formal + Binary Verification Pipeline (Zero Lean / Valgrind Deps)
Gfork already owns the compiler, `#run` evaluator, Z3 prover, disassembler, and cycle profiler needed to close the Formal Methods Auditor gap on Stage 37A's AST-only `checks::constant_time()`:
1. **Algorithmic Zero-One Principle Verification (Hybrid `#run` + Z3 SAT/BV + Stage 38A `@law`)**:
   - **$N \le 16$**: **Bit-parallel `#run` exhaustive 0–1 test** (64 boolean vectors packed per `u64` → $2^{16}/64 = 1{,}024$ iterations = **`<50 µs`**, zero Z3 solver trust, tests the actual generated network!).
   - **$N = 32$**: **Z3 SAT/BV** on a `#comptime`-unrolled straight-line boolean network (`x0..x31: bool`, zero `if`-forks, ~50–300 ms), plus Z3 BV proof of `sortable_u64_to_f64(f64_to_sortable_u64(b)) == b` (`<5 ms`).
   - **Differential parity**: Use Stage 34B `@verify::shadow` strictly on **non-generic pure fixed-array wrappers** (e.g. `pure fn sort16_u64_ref(in: u64[16]) -> u64[16]` — since `checks::verify_shadow_externs()` at `stdlib/checks.goose:567-728` intentionally rejects generic/overloaded/mutable-slice/void `std::stable_sort`), and use differential `goose test` + **Stage 38A `@law`** (`--contracts-prop` + 96-step shrinking) for arbitrary-$N$ in-place slices.
2. **Compiled Machine-Code Branch-Reintroduction Audit (`goose asm --ct=strict|loop <file> <Fn>`, ~60–80 LOC C++)**:
   - Tag constant-time functions with zero-codegen-side-effect **`@constant_time`** (`NoteKind::NK_VERIFY`, already reflected in `decl_notes()`, 100% 4-Sigil Rule compliant, complementing type-level `#secret`).
   - Extends Stage 34B's `goose asm` (`src/main.cpp:1978`) across x86-64 & ARM64 (following local `call <sym>` targets in the same `objdump`):
     - **`--ct=strict`**: Forbids ALL `jcc`/`b.<cond>`/`cbz`, `div`/`idiv`/`udiv`/`sdiv`/`fdiv`/`fsqrt`, indirect jumps/calls, and residual traps (`gs_idxfail`/`gs_abort`) — **0 false positives** on fixed-width `ct_sort_16`, `ct_cswap`, `ct_eq32`.
     - **`--ct=loop`**: Allows backward counted-loop `jcc`, entry length guards, and `__stack_chk_fail`; forbids forward diamond `jcc` inside loops, `div`, indirect jumps, and traps — audits variable-$N$ `crypto::ct_eq`, `blake3::digest_eq`, `merkle_log::sig64_eq`, `SecretBytes`, and `ct_sort`.
   - *Honest scope*: Catches compiler branch/division re-introduction in CI; not full dynamic memory-taint analysis (memory obliviousness is enforced statically by `checks::constant_time()` + `holds_note<T, "secret">`).
3. **Non-Flaky Silicon Timing-Leak Gate (`prof::dudect_t_stat`, ~60 LOC Goose)**:
   - Built atop Stage 34B's `prof::rdtscp()` + `os::pin_thread(0)` using canonical Reparaz `dudect`: randomly interleaved 1-by-1 fixed-vs-random trials, leading serialization, 10% warmup discard, **p90/p95 upper-tail cropping** (defeats Hyper-V/WSL2 VM-exit spikes!), CI hard-fail at $|t| > 10.0$ (warn $> 4.5$), plus a mandatory **negative control** (`std::sort` MUST fail with $|t| \gg 10$) so broken timers never silently pass.

---

## 4. Staged Roadmap Placement (Strictly After Stage 34C — Zero Scope Creep)

| Target Phase | Deliverable | Est. Cost | Verification & Dogfood Gate |
| --- | --- | --- | --- |
| **Phase 35A Quick Win** | IEEE-754 `totalOrder` unsigned bit-bijection (`binary::bits_of_f32`/`f64`, 0 C++) + fused single-scratch `radix_sort_{i32,i64,f32,f64}` | ~35–45 LOC Goose | Z3 BV round-trip proof (`<5 ms`), `stdlib/std.goose`, `GforkColumns` float zone maps, `GforkKV` big-endian float keys |
| **Phase 35A (Tier B SIMD)** | Zero-`pext` AVX2 `compact` (`movemask` + 2 KiB LUT + `vpmovzxbd`/`vpermd`), opt-in `stdlib/sort_simd.goose`: unstable `sort<T>` ($N \le 32$) SIMD leaf + 4-way periodic merge ($N \le 2048$) + `topk`/`argtopk`/`select_kth`/`median`/`argsort`/`sort_kv` | ~260–340 LOC Goose | `sb.goose` leaf gate, `GforkColumns` 2,048-row groups (3.5–4.5× sort, 30–40× `compact`), `prof::summarize` $O(N)$ median, `live_auction` top-$K$ |
| **Phase 35B (GPU Parity)** | Shared ~25-LOC `#comptime` comparator-network schedule + `gpu::warp_shfl_xor` (`shfl.sync.bfly.b32`) + `B_SELECT` (`selp`) in `src/gpu_emit.h` | ~55 LOC Goose + ~40 LOC C++ | GPU `SharedTile` sorts + `gpu::warp_ballot` compaction parity vs Stage 35A CPU |
| **Phase 37A (Zero-Trust / `#secret` / Confidential Ledger)** | Compiler-owned barrier-hardened `ct_mask`/`ct_select`/`ct_cswap` (`runtime_ext.h`), opt-in `stdlib/ct_sort.goose` (oblivious sort/butterfly-compact/topk), `checks::constant_time()` rejecting non-CT sorts on `#secret`, `goose asm --ct=strict\|loop`, `prof::dudect_t_stat` | ~240 LOC Goose + ~90 LOC C++ | Day-1 `@constant_time` audit on `crypto::ct_eq`, `blake3::digest_eq`, `merkle_log::sig64_eq`, `SecretBytes`, `ct_sort`; bit-parallel `#run` ($N \le 16$) + Z3 SAT/BV ($N = 32$) + cropped `dudect` w/ negative control |
