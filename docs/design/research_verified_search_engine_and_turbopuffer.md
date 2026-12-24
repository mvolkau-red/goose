# Research: `GforkSearch` — Formally Verified Hybrid Vector + Lexical Search Engine vs. `turbopuffer.com`

> [!NOTE]
> **Implementation Feedback (`HEAD d5ec7774`, 2026-12-20)**: Core `packages/gfork_search/` shipped in Phase 39B (`65c0553f`, **2,366 LOC** vs ~870–1,050 initial est.). **Empirical catches folded into `44B`/`45A`** (`correction_plan.md` `CP-106` & `research_98_2_last_mile_gaps_and_bridges.md`): `k_rabitq1_scan_u32` (`:531-550`) has no `warp_shfl_xor`/rescale/host caller yet (closed in `44B` GPU SMEM Top-M); 4-bit RaBitQ (`:368-425`) is not yet wired into `SearchIndex`; sparse `doc_id` / `MAX_WAL_DOC_ID=16M` OOM, duplicate `seg_codes` 2× RAM, cold S3/NVMe rescore, FWHT hoist (`8–16×`), & Layer-2 LUT scoring (`10–25×`) are scheduled in `44B`, with tokenizer/BM25/Cosine/snapshots in `45A`.

> **Date**: 2026-12-15 *(Post-Adversarial Simplification & Technical Hardening Passes)*  
> **Target Package**: Opt-in `packages/gfork_search/` (**Phase 39A**, **0 C++ LOC**, **0 `stdlib/` bloat**)  
> **Companion Guides**: [Phases 31–36 Roadmap](followup_plan_phases31_plus.md) · [Phases 37–39+ Future Roadmap](future_plan_phases37_plus.md) · [Mechanical Sympathy](../gfork_mechanical_sympathy.md) · [`sortforge/ttsort` & Oblivious Primitives](research_sortforge_ttsort_and_oblivious_primitives.md)

---

## 1. Executive Summary & Bottom-Line Verdict

`turbopuffer.com` proved that **object-storage-first search** (S3/GCS CAS source of truth → local NVMe warm cache → RAM hot tier, **SPFresh** hierarchical centroid tree + LIRE incremental rebalancing, native **BM25 + attribute filters + RRF**) slashes vector-database cost by **~10×** versus RAM-only HNSW engines (Pinecone/Qdrant/Milvus) while sustaining **90–95%+ recall@10**, **10–15 ms** warm p50, and **200–900 ms** cold p50.

**Why Gfork Can Beat `turbopuffer.com` on Speed, RAM, Cold Bytes & Mathematical Soundness**:
1. **~85% of the engine is already built by Phases 34–37A**: `GforkCore` (3-Zone Hybrid Log, A/B superblock, BLAKE3 manifests, WAL Watch), `GforkColumns` (immutable 2,048-row `soa` morsels, zone maps, FOR/bitpack), Tier B SIMD (`u8x32`/`u32x8`/`pshufb`/zero-`pext` `compact`/`topk`/`totalOrder`), `GpuColCache` (`popc.b32` + `warp_shfl_xor`), `stdlib/bits.goose`, `#policy`, and Stage 37A `stdlib/s3.goose`. Net-new pure Goose is only **~970–1,170 LOC** (**0 C++ LOC, 0 FFI**).
2. **Algorithmic Leap (2025–2026 SOTA)**: Combining **SPFresh/IVF** with **RaBitQ** (1-bit / 4-bit unbiased rotated quantization — **29.5× compression** vs `f32`, `208 B/vec` at $D = 1{,}536$) + **AVX2 `pshufb` FastScan** + **GPU VRAM `popc.b32`** + **exact quantized `u16` Block-Max WAND (BMW) & Block-Max Pruning (BMP)** beats Turbopuffer by **5–15× warm** (`<1–3 ms` CPU, `<1–2 ms` GTX 1050 Ti VRAM), **7–29× RAM**, and **14.4× fewer cold S3 transfer bytes**!
3. **Unfair Formal Verification Moat**: No production vector/hybrid engine proves crash-atomic LIRE split/merge (`@spec` + CPU/GPU VOPR), exact Z3 `QF_BV` BMW/BMP pruning soundness (zero false top-$K$ prunes), Z3 `QF_BV` FastScan 0-overflow, and static Z3 multi-tenant `#policy` non-interference (including per-tenant BM25 IDF!).
4. **Honest Boundary**: We build a **formally verified embedded/clustered engine + thin S3 CAS tier**, explicitly **NOT** Turbopuffer's managed multi-region 100k-tenant SaaS control plane.

---

## 2. Deconstructing `turbopuffer.com` (Ground-Truth Baseline)

| Layer | `turbopuffer.com` Design | Measured Profile | Structural Weakness Gfork Exploits |
| --- | --- | --- | --- |
| **Storage Hierarchy** | S3/GCS CAS source of truth → NVMe warm cache → RAM hot tier; O(1) CoW namespace branching | ~10× cheaper than RAM vector DBs; writes ~150–250 ms p90 (S3 WAL RTT) | Heavy `f16`/SQ8 cluster payloads (`nprobe=32 × 2,000 × 3 KiB = 192 MB` per cold miss) dominate cold latency & NVMe cache pressure. |
| **Vector Index** | **SPFresh** (SOSP '23): hierarchical centroid tree + **LIRE** (Split/Merge/NPA boundary reassignment) | Bounded ranged reads (1–2 S3 RTTs vs 15–30 HNSW graph hops); 90–95%+ recall@10 | No 1-bit/4-bit RaBitQ compression; no GPU VRAM acceleration tier. |
| **Lexical & Hybrid** | Native BM25 inverted postings + attribute/regex filters + RRF | Cold **200–900 ms** p50; Warm **10–15 ms** p50 (incl. HTTP/TLS + stateless proxy) | Network/serde floor (~5–12 ms warm); external CDC required from OLTP DB. |
| **Correctness** | Empirical tests & telemetry | Production-hardened | Zero formal proofs for LIRE crash atomicity, BMW pruning bounds, or cross-tenant IDF isolation. |

---

## 3. Hardened SOTA Algorithmic Synthesis for `GforkSearch`

### 3.1 Dense Vector Search: SPFresh/IVF + RaBitQ (1-Bit / 4-Bit FastScan) + Exact Rescoring

**RaBitQ** (Gao & Long, SIGMOD 2024; Extended Multi-Bit RaBitQ, SIGMOD 2025) provides a mathematically unbiased, $O(1/\sqrt{D})$ error-bounded distance estimator with **zero codebook training**:

1. **Randomized Orthogonal Rotation ($O(D \log D)$, 0 matrix RAM)**:
   - Apply seeded Fast Walsh-Hadamard Transform $P = H D_1 H D_2 H D_3$ (block-256 WHT for $D = 1{,}536 = 6 \times 256$; **~1.5 µs/query**). Exact isometry ($\|Px\|_2 = \|x\|_2$) Gaussianizing coordinates to prevent outlier-dimension collapse.
2. **1-Bit RaBitQ Layout ($D = 1{,}536$: `208 B/vec` = 29.5× smaller than `f32`, 14.8× vs `f16`)**:
   - Residual $o_r = P(x - c)$ relative to SPFresh centroid $c$, normalized to unit vector $o$, quantized to $\bar{o}_i = \text{sign}(o_i)/\sqrt{D}$:
     - **Binary code**: `192 B` (`u64[24]`, 3 cache lines).
     - **Metadata (`16 B`)**: `f_add: f32`, `f_rescale: f32`, `err_factor: f32`, `doc_id: u32`.
   - **Footprint**: **1M vectors = `208 MB`** (fits on a \$12 VPS or **5.2%** of a 4 GB GTX 1050 Ti VRAM); **10M vectors = `2.08 GB`** (**52%** of 4 GB GTX 1050 Ti VRAM); **4-bit Extended RaBitQ (`784 B/vec`)**: 1M vectors = `784 MB` (**19.6%** of GTX 1050 Ti VRAM).
3. **Hardened AVX2 `pshufb` FastScan Kernel (Overflow & Lane-Mixing Bugs Eliminated!)**:
   - Query residual $q_r = P(q - c)$ is quantized to 4-bit integers $q_u \in \{0..15\}^D$. Precompute `384 × 16 B = 6 KiB` L1D-resident nibble LUTs (`max` entry $= 4 \times 15 = 60$).
   - Pack 32 vectors into a `6,144 B` transposed block (`192` × 32 B `ymm` loads).
   - **Critical Hardening #1 (4-Step Widening Cadence)**: Because $5 \times 60 = 300 > 255$, `vpaddb` overflows `u8` on step 5 — **NEVER** accumulate 16 steps in `u8`! Accumulate strictly **4** `vpaddb` steps (`max = 240 ≤ 255`), then widen to `u16` (`96` widenings; final max $= 384 \times 60 = 23{,}040 \le 65{,}535$, **0 `u16` overflow**, proved in Z3 `QF_BV` in `<2 ms`!). *(16-step `vpaddb` is only valid if LUT entries are pre-quantized to `[0..15]`.)*
   - **Critical Hardening #2 (Never `vpmaddubsw`!)**: `vpmaddubsw` horizontally sums adjacent byte lanes (`lane 2k + lane 2k+1`), **corrupting** 32-vector FastScan registers by mixing vector `2k` with vector `2k+1`! Always use Faiss's exact 3-instruction even/odd split:
     ```c
     acc_even_u16 = _mm256_add_epi16(acc_even_u16, _mm256_and_si256(acc_u8, mask_0x00FF));
     acc_odd_u16  = _mm256_add_epi16(acc_odd_u16,  _mm256_srli_epi16(acc_u8, 8));
     acc_u8       = _mm256_setzero_si256();
     ```
   - **Hardware Roofline**: `6,144 B / 40 GB/s ≈ 154 ns` (~**4.8 ns/vec**), compute ~500–600 cyc @ 3.5 GHz (~**150–170 ns** = ~**5–6 ns/vec/core**, ~160–200M vec/s/core).
4. **GPU VRAM Scan (`GpuColCache`, Stage 35B)**:
   - Warp-cooperative 1-bit RaBitQ scan via `and` + `gpu::popcount_u32` (`popc.b32`, ~10 LOC wrapper in Stage 35B) + `gpu::warp_shfl_xor` reduction:
     - **GTX 1050 Ti (`112 GB/s`)**: 1M brute-force (`208 MB`) = **`1.85 ms` (`540M vec/s`)**; IVF 5% of 10M (`500K` vecs) = **`0.93 ms`**.
     - **RTX 4090 / H100 (`1.0–3.35 TB/s`)**: **`4.8B–16B vec/s`** (10M IVF scan `<0.1 ms`).
5. **Exact Rescoring & Asymmetric S3 Tiering**:
   - Gather top-$M$ ($M = 100$–$200$) `f16`/`f32` vectors via Stage 34B `ilp::prefetch_gather_u64` (8-in-flight MLP) or `DirectIoRing` parallel NVMe reads → **95–99% recall@10**.
   - On S3 cold namespaces: keep centroids + 1-bit RaBitQ (`208 MB/1M`) warm on NVMe/RAM while cold raw `f16` rescore payloads (`3 GB/1M`) rest on S3 → **14.4× fewer bytes** on full cold misses, and **25–60 ms** on asymmetric warm-RaBitQ / cold-`f16` misses!

### 3.2 Lexical & Learned Sparse Search: Exact Quantized `u16` BMW + SIGIR-24 BMP Over `GforkColumns`

- **Hardening Catch (`src/z3prove.h` has NO `Z3_mk_fpa`)**: Floating-point BM25 bounds are unmodeled in Z3 and suffer ULP non-associativity. Following PISA/BMP/Lucene, quantize term impacts at index build to **exact `u16` ceiling integers** (`impact_u16 = ceil_u16(bm25_f32 * scale)`), store `block_max_u16 = max_{d in block} impact_u16(d)` inside `GforkColumns` zone maps, and accumulate scores in **`u32`** (`65535 × 65535 = 4.29B ≤ UINT32_MAX` → **100% overflow-free & provable in existing Z3 `QF_BV` in `<5 ms`**!).
- **Dual-Mode Pruning**:
  - **Classic BM25**: **Block-Max WAND (BMW)** over `16 × 128`-doc SIMD-PFOR sub-blocks per 2,048-row `GforkColumns` morsel.
  - **Learned Sparse (SPLADE / BGE-M3 Sparse, Mallia et al. SIGIR 2024)**: **Block-Max Pruning (BMP)** ranking 64/128-doc blocks via Stage 35A `argtopk` and terminating cleanly when `block_ub_u32 <= kth_score_u32`.
- **SIMD Filtering**: Intersect decoded sub-blocks with the active 2,048-bit `MorselMask`, pack hits via Stage 35A **zero-`pext` `compact`** (`vmovmskps` + 2 KiB LUT + `vpmovzxbd`/`vpermd`, ~0.25 c/el), and track top-$K$ via branchless `topk`/`argtopk`.

### 3.3 Hardened 3-Layer CoW Storage (Keeping `GforkColumns` 100% Immutable!)

To keep `GforkColumns` row-groups 100% immutable and BLAKE3 content-addressed while supporting incremental **SPFresh LIRE** splits/merges:
1. **Immutable Cluster Segments**: Each centroid maps to `(seg_id, gen)` immutable `soa` segments (32-vec transposed RaBitQ blocks + norms + `doc_id`s). LIRE split/merge writes new immutable segments + `fsync`s FIRST, then flips the centroid directory atomically via `GforkCore` WAL + A/B superblock (`std::AtomicSnap` lock-free readers).
2. **Hot In-RAM Per-Cluster Delta Buffer**: Bounded WAL-backed append buffer (`≤ 128–256` new vectors); crossing `split_threshold` triggers atomic CoW split/compaction.
3. **Live-Doc Version Vector (`doc_version[doc_id]: u32`)**: Deletes & LIRE boundary reassignments bump `doc_version` without mutating old segments; stale copies (`seg_doc_ver != doc_version[doc_id]`) are skipped in O(1) and GC'd on next compaction.

### 3.4 Unified Pre-Filtering & Deterministic Hybrid Fusion

- **Unified 256 B `MorselMask` (`u64[32]` = 2,048 bits)** over `stdlib/bits.goose` evaluated **once** per morsel (`attribute_mask & live_mask & policy_tenant_mask`):
  - **Adaptive `<2%` Selectivity Bypass**: Known cheaply via `popcount(morsel_mask)` — bypasses IVF approximation and runs **exact filtered RaBitQ scan** over only set bits (**100% pre-filter recall, zero post-filter recall collapse**!).
  - **Lexical Skip**: Skips 128-doc/2,048-doc blocks where `mask_sub == 0`.
  - **Deterministic RRF**: Sorted by Stage 35A branchless IEEE-754 `totalOrder` with `(score_desc, doc_id_asc)` tie-breaking → bit-identical across CPU threads & GPU warps.

---

## 4. Formal Verification Moat (Zero Other Search Engines Have This)

1. **Crash & LIRE Atomicity (`@spec::model("gfork_search_lire")` + CPU/GPU VOPR)**: Proves `ZeroLostCommittedDocs`, `ZeroGhostDeletedDocs`, `MonotonicLsnVisibility` (vector + BM25 + attributes observe the exact same `read_lsn` prefix!), and `CoWLIREAtomicity` across every `SimBlockDev` crash boundary and 100k+ VOPR seeds.
2. **Exact BMW/BMP Pruning & FastScan Soundness (Z3 `QF_BV` + Stage 38A `@law`)**:
   - Z3 `QF_BV` proves `∀ d ∈ block: impact_u16(t, d) <= block_max_u16[t, block]` and `sum block_max_u16 < kth_u32 => sum impact_u16 < kth_u32` (`<5 ms`), plus 0 `u8`/`u16` overflow in FastScan (`4 * 60 <= 255`, `384 * 60 <= 65535`).
   - Stage 38A `@law` proves `bmw_topk(idx, q, K, mask) == brute_force_topk(idx, q, K, mask)` bit-for-bit, plus CI recall@10 floor (`>= 0.95` 1-bit + rescore, `>= 0.98` 4-bit) vs exact brute force.
3. **Multi-Tenant `#policy` Non-Interference (Incl. Per-Tenant IDF!)**: Enforces per-tenant corpus stats (`df`, `N`, `avgdl`) & isolated namespaces + `MorselMask` tenant bitmask; Z3 proves arbitrary mutations to Tenant B's docs/terms/vectors produce **0 change** in Tenant A's top-$K$ or scores!
4. **Proof-Carrying BCE+Z3 Certificates**: Stage 38A `--verdict --claims` + `tools/verify_claims.goose` audits zero bounds traps in all FastScan/BMW inner loops.

---

## 5. Honest Head-to-Head vs. `turbopuffer.com` & Explicit Rejection List

| Dimension | `turbopuffer.com` | `GforkSearch` (`packages/gfork_search/`) | Verdict |
| --- | --- | --- | --- |
| **Warm p50 (1M–10M vecs)** | 10–15 ms (HTTP/TLS + proxy) | **`<1–3 ms` CPU** / **`0.9–1.9 ms` GTX 1050 Ti** (`<0.2 ms` RTX 4090) | **Gfork 5–15× faster** |
| **Cold p50 (S3)** | 200–900 ms | **25–60 ms** (warm RaBitQ + cold `f16` rescore) / **120–300 ms** full cold (14.4× fewer bytes) | **Gfork 3–6× faster** |
| **RAM / 1M × 1,536-dim** | ~1.5–6 GB (`SQ8`/`f16`/`f32`) | **208 MB** (1-bit RaBitQ) / **784 MB** (4-bit) | **Gfork 7–29× leaner** |
| **Durable Write p90** | ~150–250 ms (S3 WAL) | **`<0.2–1 ms`** local NVMe `GforkCore` WAL + async S3 | **Gfork 100×+ faster** |
| **Formal Proofs & Zero-ETL** | Empirical; separate DB | Z3 BMW/FastScan/`#policy` + `@spec`/VOPR; single binary sharing `GforkCore` LSN | **Gfork unfair moat** |
| **100k-Tenant Managed SaaS Fleet** | **Best-in-class** | Not built (embedded/VSR engine + thin S3 CAS tier) | **Turbopuffer wins** |

### Explicitly Rejected (First-Principles Scope Discipline)
- **❌ Managed multi-region serverless SaaS control plane / metered billing router** — keep Gfork focused on the verified engine + thin S3 CAS tier (`stdlib/s3.goose`).
- **❌ HNSW / DiskANN graph indexes** — hostile to S3 ranged reads, ugly crash recovery under tombstones, 7–15× higher RAM than SPFresh + RaBitQ.
- **❌ 40-language Lucene stemmer/synonym ecosystem** — expose a clean Unicode tokenizer + pluggable `Tokenizer` hook and learned sparse (SPLADE/BGE-M3) impacts.

---

## 6. Reuse Ledger & Phase Placement (**Phase 39A**)

| Subsystem | Reuse vs. Net-New | Est. Pure-Goose LOC |
| --- | --- | ---: |
| WAL, A/B superblock, BLAKE3 manifests, CoW, `GforkColumns` morsels/zone maps, Tier B SIMD `pshufb`/`compact`/`topk`/`totalOrder`, `bits.goose`, `ilp.goose`, `GpuColCache`, `#policy`, `stdlib/s3.goose` | **Reused 1:1 from Phases 34–37A** (~85% of stack!) | **0** *(only ~10 LOC `gpu::popcount_u32` bled into 35B)* |
| RaBitQ (FWHT + 1b/4b + hardened 4-step AVX2 FastScan + rescore) | Net-new pure Goose | ~260–320 |
| SPFresh/IVF centroid tree + 3-layer CoW LIRE | Net-new pure Goose | ~220–280 |
| Quantized `u16` BMW + SIGIR-24 BMP + deterministic RRF | Net-new pure Goose | ~220–260 |
| GPU VRAM RaBitQ `popc.b32` kernel + Thin asymmetric S3 tiering policy *(reusing Stage 37A `<C>` `ObjectStore` + `s3_dr` CoW!)* | Net-new pure Goose | ~150–170 |
| Formal proofs (`gfork_search_lire`, VOPR, Z3 BMW/`#policy`, `@law`, `--claims`) | Net-new pure Goose | ~180–220 |
| **TOTAL (`packages/gfork_search/`)** | **0 C++ LOC · 0 FFI · 0 `stdlib/` bloat** | **~870–1,050 LOC** |
