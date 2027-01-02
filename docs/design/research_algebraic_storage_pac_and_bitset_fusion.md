# Research & Design Note: Algebraic Storage Fusion — `PAC` (Persistent Adaptive Container), `OP_DELTA`, Filtered `RaBitQ1` & `154×` Bit-Matrix Closure

> **Date**: `2026-12-23` · **Baseline**: Post-Phase 51 (`51D` @ `f5503d0e`) · **Hardware Proof**: Bare-metal Hetzner 2-vCPU AMD Zen 2 (`EPYC-Rome`, Linux 6.8, Clang 18, AVX2, real `/dev/sda1` `ext4` SSD, `32 KiB L1d / 32 KiB L1i / 512 KiB L2 / 16 MiB L3 / 14 GB/s DDR4`).
> **Governing Guardrails**: **`0` C++ · `0` C · `0` new `stdlib/` files · `0` new keywords · `+0` lines in [`docs/agents.md`](../agents.md) (`101/110`) · `0.0%` Dragrace tax**.

---

## 1. Executive Judge Verdict: Fuse Durability, Specialize Algebraic Representation

A 3-Spectre audit (*Storage & Bitset Physics*, *ACID/CAP & Algebraic Skeptic*, *Comptime/ML/Builds Fusion Architect*) plus **5 bare-metal Zen 2 experiments (`B1–B5`, `100%` exact parity on every cell, `0` `pdep`/`pext` verified via `objdump`)** settled the fused-vs-split storage question:

1. **Durability Physics FORBIDS a separate storage engine/WAL** for bitsets, arrays, tuples, or trees. Splitting WALs pays Hetzner `F1`'s `1.96×` 2-WAL `fdatasync` tax, destroys 0-2PC cross-model ACID atomicity, multiplies crash-recovery/VSR/DR TCB, and fractures 4 GB RAM across competing pools.
2. **Cache & Write-Amp Physics FORBIDS opaque `u8[:]` KV blobs (`OP_PUT`)** for mutable bitsets/containers. Flipping 1 bit in a `128 KiB` bitmap via `OP_PUT` causes `32×–512×` NVMe write amplification (`B3`), while ad-hoc dense structures burn `8×–680×` RAM (`GforkColumns` `Bool`, `GforkSearch` `TenantMorselNode`, `GforkStream` `StreamMsg`).
3. **The Forced Architecture**: Keep **ONE** physical `GforkCore` durability engine (`WAL + O_DIRECT Cold + VSR/S3-CAS + A/B Superblocks`), add **`OP_DELTA = 4`** (16–48 B physiological delta log + canonical `OP_PUT` Cold materialization), and unify **9 fragmented bitset/index/tile silos** behind **ONE canonical `PAC` (Persistent Adaptive Container) + `Tile32` + Cold-only `LOUDS`/`PEF128` algebra**.

---

## 2. Live Codebase Audit: 9 Fragmented Silos & 3 Critical `OP_DELTA` Landmines

### 2.1 Live Waste & Duplication Map
1. **5 incompatible bitset silos**: `stdlib/bits.goose` (`mask` dense-only heap + `BitSet<E>` 64-bit POD), exact 264 B copy-paste `gfork_columns::SelMask` (`:94-159`) == `gfork_search::MorselMask` (`:53-114`), cliff-edged `gfork_records::JunctionStore` (`:656-779`, drops from 64-bit word to 17 B/edge hash table with no set `AND`/`OR`), and `gfork_search::TenantMorselNode` (`:1444-1448`, allocates 272 B for a 1-doc tenant = **`136×–680×` bloat**).
2. **`GforkColumns` scalar waste**: `ColType.Bool` stores `u8[]` (`:701, 994`, **`8×` bloat**); `Codec.Dict` stores `u32[]` (`:1032`, **`4–8×` bloat**).
3. **`GforkStream` pinning & WA**: `StreamMsg` = `88 B/msg` (`88 MB`/1M, `:48-60`) vs 2-bit `PAC` status (`256 KiB` = **`343×` smaller**, L2-resident!) + RLE batch-ack `OP_DELTA` (`4 B` run vs `311 KiB`).
4. **Redundant Cold filters & ordered indexes**: `GforkCore` 128b Bloom + `12 B/rec` dir (`:175-181`), `GforkKV` `BinaryFuse8` (`:228`), unwired `Ribbon8`; plus `gfork_kv::ord_*`, `SimdBTree16`, `gfork_records::{DescOrderIdx,TupleRangeIdx}`.
5. **MVCC / CRDT / TLA+ / `gfork_mem` walls**: `gfork_views.goose:1127` probes `pk_idx` per row for liveness (replace with 1-bit MVCC visibility bitmask); `gfork_crdt::AWSet<K>` (`:664-738`) is $O(N)$ `contains` / $O(N^2)$ `len` (upgrade dense `u32` to **Dotted Roaring-AWSet**); `gpu_bfs.goose:1149` hard-caps `Tsts2Snapshot.level_act_mask` at **64 actions**; `ppr_graph.goose:389-430` runs `N×BFS` (`464 ms` vs `3.01 ms` AVX2 bit-matrix!); `FastLanes`/`RaBitQ1`/`int4_tl1` independently invented the same **32-lane transposed `Tile32`** layout.

### 2.2 Three Live Landmines When Adding `OP_DELTA = 4` to `GforkCore`
1. **Hot LWW overwrite (`gfork_core.goose:621-629`)**: `arena_index_put_status` overwrites `nodes[existing] = rec` — hot RAM MUST fold `OP_DELTA` into the live container (or chain deltas), never LWW-overwrite raw delta bytes.
2. **Cold compaction LWW collapse (`gfork_vsr.goose:2077-2094`)**: `compact_cold_deterministic` keeps only `latest = comp_recs[j-1]` — Cold flush/compaction MUST **materialize folded deltas into a single canonical `OP_PUT` container snapshot** (preserving LWW-safe compaction, O(1) Cold reads, and bounded WAL-tail recovery!).
3. **`snap_as_of` replay (`gfork_core.goose:2923-2983`)**: Must seed from the latest materialized Cold `OP_PUT` `<= target_lsn` and fold ascending `OP_DELTA` frames up to `target_lsn`.

---

## 3. Bare-Metal Zen 2 Proving Suite (`B1–B5`, `100%` Exact Parity, `0` `pdep`/`pext`)

| Exp | Workload (Zen 2 Sized) | Bare-Metal Measured Result | Parity | Verdict & Target Fold |
| :---: | :--- | :--- | :---: | :--- |
| **`B1`** | **Filtered `RaBitQ1` + Block-Aligned 32-Vec `PAC` Pre-Mask** (`106,496` vecs × `D=1536` = `20.45 MiB > L3`, `nprobe=32`) | **Uniform**: **`10.8×`** (`1%`: `320.3→29.6 µs`, `73.8%` skipped), **`6.5×`** (`2%`), **`3.5×`** (`5%`), **`2.7×`** (`10%`), **`3.7×`** (`25%`), **`3.5×`** (`50%`), **`2.7×`** (`100%` from killing random metadata probes!). **Clustered multi-tenant**: **`95.7×`** (`1%`: `277.4→2.9 µs`, `99.0%` skipped), **`32.2×`** (`5%`), **`19.2×`** (`10%`), **`8.85×`** (`25%`), **`4.86×`** (`50%`). **Falsified `Pop4Bypass`**: regressed at `5–10%` (`165.9` vs `118.5 µs`) due to strided scalar cache-line touches; **`PreMaskOnly` + `Pop1Bypass`** wins everywhere! | **EXACT** (14/14) | **PROVED → `CP-205` (`52A`)** |
| **`B2`** | **Full 256-bit AVX2 `BSI` vs Fused AVX2 `FastLanes`** (`16M` rows = `64 MiB > L3`, `k ∈ {4,8,12,16}`) | **1-col**: `k=4` BSI `1.19–1.36×` (`0.50 vs 0.68 ms`), `k=12` BSI `1.12–1.25×`, `k=8/16` FastLanes wins (`0.92–0.98×`). **3-col compound (`1%, 10%, 50%`)**: **`FastLanes` CRUSHES AVX2 `BSI` by `1.3×–3.1×`** (`k=8`: `2.20 vs 6.85 ms` = **`3.11×`**; `k=16`: `5.82 vs 17.83 ms` = **`3.06×`**) because `3×k` (`12–48`) bit-plane streams blow past Zen 2's HW prefetcher & require 2 passes! | **EXACT** (24/24) | **KILLED (`BSI` multi-col OLAP)** — Keep **Fused `FastLanes` + 1-bit `PAC`!** |
| **`B3`** | **Real `ext4` `O_DIRECT+fdatasync` `OP_DELTA` (16 B) + COW 64K `PAC` vs Full-Bitmap WAL + `kill -9`** | **Single `128 KiB` bitmap**: **`16×–32×` lower kernel `write_bytes` WA**, `1.06–1.21×` ops/s. **16-bitmap multi-key commit**: **`512.0×` WA cut** (`125.8 → 0.25 MB`) + **`2.86×` durable TPS** (`7,285 → 20,823/s`). **MVCC snapshot fork**: **`6.2 ns`** COW vs `3,487.7 ns` memcpy (**`560.9×`**!). **Real `SIGKILL` torn-tail**: `committed=50, recovered=50, torn_tail_truncated=1` (**`0` lost**). | **EXACT** | **PROVED → `CP-205` (`52A`)** |
| **`B4`** | **`LOUDS` 2b/node (`swar::select64`, `0` `pdep`) vs `32 B` Ptr vs `8 B` Compact** (`1M` nodes) | `OBJDUMP_PDEP_PEXT_COUNT=0` ✅. **RAM**: `Ptr32 = 32.0 MiB` → `Compact8 = 8.0 MiB` → **`LOUDS = 320.1 KiB` (`102.4×` smaller!)**. **Hot walk**: `1M` Leaf→Root `Compact8 = 85.1 ms` (`1.80×` < `Ptr32` `153.3 ms`) vs `LOUDS = 375.1 ms` (**`0.41×`**!); `200k` Root→Leaf `Compact8 = 18.0 ms` vs `LOUDS = 57.2 ms` (**`0.32×`**!). | **EXACT** | **SURGICAL SPLIT**: `Compact8` for hot RAM trees; **`LOUDS` strictly Cold/wire (`102×`) & `SuRF-lite`** (`CP-208`)! |
| **`B5`** | **AVX2 Bit-Matrix Closure vs `ppr_graph` Scalar `N×BFS`** (`4,856` fns, `14,584` edges, `21.4M` pairs) | **Whole-repo closure**: Scalar `N×BFS` `464.25 ms` → **AVX2 Bit-Matrix (`6` sweeps, `3.1 MiB` L3) = `3.01 ms`** (**`154.37×` FASTER!**). **Precomputed leak/dirty query**: **`20 ns`** (`0.020 µs` for 4,856-bit `AND`+`popcnt`!). **Incremental 1-edge update (`rev_reach`)**: **`25.44 µs`** (avg `1,508` ancestors). | **EXACT** (`23.58M` pairs) | **PROVED → `CP-205` (`52A`)** |

---

## 4. Algebraic Semantics: ACID, Honest CAP Tiering & DBSP $\Delta$-Bitsets

- **Canonical `PAC` Representation (1 Set ↔ 1 Exact BLAKE3 Digest)**: `Inline64` (8 B, `U<=64` or `|S|<=4`) → sorted 64K chunks (`hi = id >> 16`) with 4 canonical tags: `TAG_ARRAY` (`|S|<=4096`), `TAG_BITMAP` (`8 KiB` = 1/4 L1D), `TAG_RUN` (`4 B`/run), and `TAG_INV_ARRAY` (`|S|>=61440`, collapsing 99%-live validity masks to tiny exception lists) + unified `bits::Mask2048` (`264 B` SIMD currency).
- **Honest CAP Tiering (Close `flow.goose:802-870` ↔ `gfork_sm/verify.goose:978-1011` Seam!)**:
  - **Tier 3 — CALM / 0-RTT (Join-Semilattice)**: `G-Bitset (OR)`, `2P-Bitset`, `Dotted Roaring-AWSet`, `Bloom`/`Ribbon`/`HLL++`, immutable CAS Tuples/Merkle-DAGs; WAN sync via `RIBLT` on `(chunk_hi, blake3_u64)` in 1 RTT $O(d)$.
  - **Tier 2 — Escrow / 0-RTT Locally Funded**: `popcount(S) <= K` quota bitmaps / disjoint chunk leases (`EscrowCounter`, `400×` WAN win).
  - **Tier 1 — Strong `gfork_vsr` / `s3_log` CAS**: Mutual exclusion (`A & B == 0`), mutable FK (`child & ~parent == 0`), auth revocation (`!(revoked & u)`), mutable arrays/trees.
- **DBSP $\Delta$-Bitsets (`gfork_views.goose`)**: Over unique PK/row-ID domains, bitsets form the **Abelian group $(\mathbb{Z}_2^N, \oplus, 0)$** (`insert == delete == XOR`), so $\Delta(A \cap B) = (\Delta A \cap B) \oplus (A \cap \Delta B) \oplus (\Delta A \cap \Delta B)$ runs in **3 AVX2 ops over only mutated chunks** (non-unique bags strictly promote to Z-sets).
- **ACID Verification**: Verified end-to-end via existing `elle.goose` (`AppendList`/`PredRangeRead`) + `linearize::check_partitioned` + `SimPosixFs` + `SIGKILL`.

---

## 5. Permanently KILLED Tarpits (Silicon-Falsified on Zen 2)

1. **❌ Separate storage engine/WAL for bitsets/arrays/tuples/trees**: `1.96×` 2-WAL penalty (`P4a`), breaks 0-2PC cross-model ACID.
2. **❌ Multi-column `BSI` as an OLAP column format**: Falsified in `B2` (`FastLanes` beat full 256-bit AVX2 `BSI` by `1.3×–3.1×` across every 3-col query due to `3×k` stream-prefetcher exhaustion!).
3. **❌ Hot in-RAM `LOUDS` tree traversal**: Falsified in `B4` (`0.23×–0.41×` vs `Compact8`/`Ptr32` — restrict `LOUDS` strictly to Cold/wire `102×` compression & `SuRF-lite` Cold range skips!).
4. **❌ `Pop4Bypass` scalar lane loop in filtered `RaBitQ1`**: Falsified in `B1` (`165.9` vs `118.5 µs` at `5%` — keep `keep == 0` skip + optional `pop == 1` only!).
5. **❌ Mutable array/tree CRDTs (`RGA`/`Fugue`), Wavelet trees in hot Zen 2 paths, unsealed boolean CALM elision (`flow.goose:802`), and unbudgeted per-bitwidth codegen (`46.9×` L1i cliff).**
