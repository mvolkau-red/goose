# Research: `GforkCore` + Focused Verified Storage Engines (`GforkKV`, `GforkRecords`, `GforkColumns`) & "Jepsen-at-Home"

**Date**: 2026-12-13  
**Status**: Deep Research & Architectural Blueprint (companion to [research_beyond_spock_native_specs_and_unbounded_comptime.md](research_beyond_spock_native_specs_and_unbounded_comptime.md))  
**Goal**: Build a **general, reusable verified-storage & "Jepsen-at-home" framework** in `gfork` (TigerBeetle VOPR + FoundationDB Flow + Jepsen/Elle/Porcupine) designed so that engines built on it **pass real external Jepsen with green flags**, AND dogfood it end-to-end by building **one small, rock-solid verified storage substrate (`GforkCore`)** powering **focused, zero-compromise engines** — **`GforkKV`**, **`GforkRecords`** (Conduit OLTP showdown vs SQLite & `fourneau-zig`), and **`GforkColumns`** (DuckDB-class columnar + `#gpu::kernel` analytics) — avoiding kitchen-sink HTAP complexity unless an async WAL→Columnar bridge adds zero OLTP overhead.

---

## 1. Why Now? What Phase 30's Conduit Numbers Revealed

In Phase 30, `bench/fourneau/server.goose` + `conduit.goose` achieved 100% byte-for-byte parity with the official `fourneau-dragrace` RealWorld Conduit workload (`workloads/conduit/schema.sql`, **6,873 B exact JSON match**) and **beat `fourneau-zig` on 3 of 4 Conduit endpoints**:

| Official Conduit Endpoint (WSL2, 4w `io_ring`, `--release --cpu=x86-64-v3 --lto=thin`) | Goose + SQLite | `fourneau-zig` + SQLite | Ratio | Where the Remaining Cycles Go |
| --- | ---: | ---: | ---: | --- |
| `GET /api/articles/:slug` | **97,950 req/s** (`p99 1.38 ms`) | 47,200 req/s (`p99 3.04 ms`) | **2.08×** | SQLite B-tree index lookup + 2 correlated subqueries + `col_text` copies |
| `POST /api/articles/:slug/favorite` | **24,516 req/s** (`p99 8.53 ms`) | 12,633 req/s (`p99 19.2 ms`) | **1.94×** | SQLite WAL writer lock + `BEGIN IMMEDIATE` + `fsync` per single tx |
| `POST /api/articles/:slug/comments` | **16,979 req/s** (`p99 18.7 ms`) | 10,206 req/s (`p99 33.9 ms`) | **1.66×** | SQLite WAL serialization + `RETURNING` + `strftime()` |
| `GET /api/articles` (`LIMIT 20`, 6,873 B) | 26,614 req/s (`p99 5.44 ms`) | **27,315 req/s** (`p99 5.47 ms`) | **0.97×** | **90%+ inside SQLite**: 20× correlated `COUNT(*)` + 20× `group_concat(ORDER BY)` + `JOIN users` + `EXISTS(favorites)` + B-tree page copies + FFI boundary |

**The Punchline**: On `GET /api/articles`, HTTP + `io_ring` + JSON serialization takes `<10%` of CPU — **SQLite's generic row-oriented B-tree VM + correlated subqueries + single-writer WAL lock** is now the overwhelming bottleneck! Replacing SQLite with a **focused, formally verified, pure-Goose engine (`GforkRecords` over `GforkCore`)** is the ultimate real-world dogfood for `gfork`'s verification and mechanical-sympathy stack.

---

## 2. Part I — General "Jepsen-at-Home" & TigerBeetle VOPR Framework (`stdlib/`)

Rather than writing one-off tests for one database, we build **four general, composable stdlib modules** that *any* user writing a KV store, message queue, WAL, LSM, B-Tree, columnar store, or Raft/VSR cluster in Goose drops in on day 1 — engineered specifically so that **passing in-house VOPR + Elle predicts passing real external Jepsen with green flags**.

### 2.1 Deterministic Fault-Injecting Storage & Network Seam (`stdlib/storage_sim.goose`)
Following TigerBeetle's **VOPR** and FoundationDB's **Flow**, every storage engine talks to **one unified completion-shaped `BlockIo` interface** (using `io_ring::Op`) with two swappable backends:
1. **Production Backend (`DirectIoRing`)**: Linux `io_uring` (`O_DIRECT` + `IORING_OP_READ` / `IORING_OP_WRITE` / `IORING_OP_FSYNC` / `IORING_OP_FDATASYNC`) & Windows overlapped `CreateFileA(FILE_FLAG_NO_BUFFERING | FILE_FLAG_OVERLAPPED)` on IOCP — zero OS page-cache double-buffering, deterministic memory footprint.
2. **VOPR Fault-Injecting Simulation Backend (`SimBlockDev`)**: Runs in-process inside `goose sim` on one deterministic PRNG seed, modeling **real NVMe/SSD, kernel page-cache, and network pathologies**:

| Fault Class | Exact Physical Model in `SimBlockDev` | What Real-World / Jepsen Bugs It Kills |
| --- | --- | --- |
| **Write-Cache Reordering** | Unfsynced writes live in a pending volatile queue; `fsync` flushes them. On **crash**, an arbitrary subset of unfsynced sectors (even out of issue order) survives while others vanish. | Missing `fsync` before manifest flip; un-ordered WAL vs data page writes |
| **Sector-Granular Torn Writes** | A 4 KiB / 64 KiB write splits into 512 B sectors; on crash, any random prefix, suffix, or non-contiguous subset of 512 B sectors lands on disk while the rest retains old bytes. | Non-checksummed headers, partial WAL records mistaken for valid commits |
| **Silent Bit-Flips & Latent Sector Errors (LSE)** | Injects random bit-flips in stored sectors or returns `-EIO` on read of a specific LBA. | Missing CRC32C/BLAKE3 verification; unrecovered corruption in replicas |
| **Misdirected Writes & Stale/Phantom Reads** | Write lands at wrong LBA or silently drops (gray failure); read returns previous version of a sector. | Missing self-describing page headers `(magic, lba, epoch, schema_ver, hash_chain)` |
| **Gray Slowness, Asymmetric Partitions & Clock Skew** | Per-op latency spikes (`100×` delay), asymmetric network drops (`A → B` works while `B → A` drops), packet duplication/reordering, and wall-clock jumps (`±60s`). | Split-brain leader leases, livelocks, non-idempotent retries |
| **Crash-at-Every-Boundary Exhaustive Mode** | Records every write/fsync index in a short workload, then **exhaustively replays a crash after every single write `0..K`** and asserts recovery + linearizability! | Subtle off-by-one WAL tail truncation & double-superblock bugs |

### 2.2 Built-In Consistency Oracles (`stdlib/linearize.goose` & `stdlib/elle.goose`)
Bring **Porcupine** and **Jepsen/Elle** directly into pure Goose — usable both inside `goose sim` (millisecond feedback) AND against real multi-process/containerized clusters:

1. **`stdlib/linearize.goose` (Porcupine-Class Linearizability Checker)**:
   - Records concurrent client history `OpEvent { call_t, ret_t, client, op, arg, result }` including **indeterminate/crashed ops** (timed out or straddling a crash boundary — may or may not have taken effect).
   - Runs a fast bitmask **Wing–Gong / Lowe linearization search** directly against the **exact same pure `@spec` sequential model** (`fn step(s: Model&, op: Op) -> Res`) — zero duplicated model code.
   - Emits minimal conflicting history + text/SVG timeline + reproducible seed on failure.
2. **`stdlib/elle.goose` (Adya DSG Transactional Consistency Checker)**:
   - Drives list-append, register-rw, and **Conduit-shaped relational workloads** tracking write-read (`wr`), write-write (`ww`), read-write anti-dependency (`rw`), and real-time (`rt`) edges.
   - Runs Tarjan SCC cycle detection classifying every Adya anomaly: **G0** (Dirty Write), **G1a/b/c** (Aborted/Intermediate/Circular Read), **G-single** (breaks Snapshot Isolation), **G2-item / G2** (Write Skew / Phantoms — breaks Serializability), **Strict Serializability (`rt`)**, **Read-Your-Writes**, **Monotonic Reads**, and **Durability / Lost-Acked-Write** across simulated power loss.

### 2.3 Closing Remaining DST, VOPR & Real-Jepsen Gaps in `gfork`
1. **Runtime V4 Check-Fire Coverage (`--check-coverage`)**: 1-instruction counter per kept `assert`/`requires`/`ensures` check site under `goose sim`, reporting never-reached and reached-never-fired checks.
2. **Swarm Testing + Automatic Seed/Decision Shrinking (`sim::swarm`, `sim::shrink`)**: Per-seed random fault-subset masks + delta-shrinking failing runs down to a 5-step minimal reproducer.
3. **White-Box Pair Assertions + `BUGGIFY` (`sim::fault("wal_short_write")`)**: Compiled to constant `false` in `--release`; forces rare legal paths (1-sector partial writes, table resize, compaction mid-tx, epoch rollover) in `goose sim`.
4. **GPU-Parallel Multi-Seed VOPR Campaigns (`#gpu::kernel` Fuzzing)**:
   - Compile fixed-memory TigerStyle state machines + `SimBlockDev` + SplitMix64 PRNG into a **`#gpu::kernel`** running **2,048–16,384 independent seeds in parallel on GPU**; any thread hitting an invariant failure returns `(seed, step, fail_code)` for exact CPU replay & shrinking (**1M+ simulated storage hours/min** on a laptop GTX 1050 Ti!).
5. **Determinism Self-Check (`--verify-determinism`)**: Runs every seed twice and hashes full disk image + trace log — instantly catching hidden nondeterminism.
6. **Real External Jepsen / Podman Nemesis Gate (Beyond "At-Home" Only!)**:
   - In-house VOPR proves our model and code under simulated faults; to prove zero OS/kernel/filesystem blind spots (real `ext4`/`O_DIRECT`, real TCP, real `SIGKILL`, real `iptables` partitions, real `dm-flakey`/FUSE delays), ship a reproducible **Podman/WSL2 real-process Jepsen/Elle nemesis suite** running real `GforkKV` & `GforkRecords` binaries under live chaos and asserting **all-green Elle + Porcupine verdicts**!

---

## 3. Part II — Split Zero-Compromise Architecture: `GforkCore` + `GforkKV` / `GforkRecords` / `GforkColumns`

### 3.1 Why Split Engines Over One Verified Core Beat a Kitchen-Sink Hybrid

Every monolithic "HTAP hybrid" database pays a steep tax: OLTP writes stall behind columnar compression/delta-merges, OLAP scans trip over row-level lock/MVCC headers, and the combined state machine multiplies recovery corner cases (the #1 cause of Jepsen failures!).

Applying `/ponytails` + TigerBeetle mechanical sympathy: **keep the durability, recovery, MVCC, and replication kernel TINY, SHARED, AND FORMALLY PROVED (`GforkCore`), then build razor-sharp, zero-compromise engines on top of it — one per physical access pattern!**

```mermaid
flowchart TB
    subgraph Core["GforkCore — Shared Verified Substrate (~700 LOC, Proved by @spec + Z3 + VOPR + Real Jepsen)"]
        SB["Double-Buffered A/B Superblock (4KiB aligned, CRC32C, schema_ver, gen)"]
        WAL["Hash-Chained CRC32C Group-Commit WAL (io_ring O_DIRECT + fdatasync batch)"]
        MVCC["Lock-Free MVCC Epoch Reclamation (mmap snapshot header, zero-copy views)"]
        REPL["Version-Aware VSR-Lite / Raft Prepare Log (op_no, view, prev_crc, schema_ver)"]
    end

    Core --> KV["GforkKV<br/>Pure Key-Value (SwissTable + LSM/Log)<br/>Strict-Serializable Multi-Key Tx<br/>First Real-Jepsen Target!"]
    Core --> REC["GforkRecords<br/>Metal-Speed OLTP Structured Records<br/>Conduit Target (5-8x SQLite!)<br/>SwissTable + Bitmap Indexes + Zero SQL"]
    Core --> COL["GforkColumns<br/>DuckDB-Class Columnar + GPU OLAP<br/>2048-Row soa Morsels + Zone Maps<br/>AVX2 + VRAM #gpu::kernel @monoid (80-99 GB/s)"]

    REC -. "Optional Async WAL Tail / CDC<br/>(0% OLTP latency tax!)" .-> COL
```

### 3.2 `GforkCore` — The Shared Verified Storage & Replication Substrate
Everything hard about databases — crash safety, torn writes, durability, isolation, version-aware replication — lives **once** in `GforkCore` and is verified **before** any engine is built on top:
1. **Double-Buffered A/B Superblock** (LBA 0 & LBA 1, 4 KiB aligned): `(magic, format_ver, schema_ver, generation, checkpoint_lsn, root_seg_id, wal_head_lsn, crc32c)`. Checkpoint alternates A then `fsync`, next time B then `fsync` — a torn superblock write NEVER corrupts the previous valid generation.
2. **Hash-Chained CRC32C Group-Commit WAL over `io_ring`**:
   - Frame layout: `(lsn, epoch, view, schema_ver, prev_crc32c, payload_len, payload, frame_crc32c)` padded to 512 B/4 KiB alignment.
   - `prev_crc32c` hash-chains every frame (TigerBeetle VSR style): zero false positives on torn tails or uninitialized flash blocks!
   - **Share-nothing group-commit**: HTTP/client workers `mput` write batches to the single WAL actor (0 mutexes!); the actor drains all pending commits into **one contiguous `IORING_OP_WRITE` + `IORING_OP_FDATASYNC` chain** and wakes waiting workers via `io_ring::wake` (`eventfd`/IOCP) — 1 `fdatasync` commits 32–64 concurrent transactions at once!
3. **Lock-Free MVCC Epoch Snapshots**:
   - Cache-aligned 64 B atomic snapshot descriptor in shared mmap; readers pin an epoch with 1 acquire load, read immutable data with **zero locks and zero copies**, and release. Old segments reclaim only when `min_reader_epoch > retire_epoch` (formally verified in `gfork_core_mvcc.spec.goose`).
4. **Version-Aware Replication (VSR-Lite) & Deterministic Physical Compaction**:
   - Every prepare/WAL frame embeds `(format_ver, schema_ver, view, op_no, prev_crc)`.
   - Compaction is a deterministic pure function of `(seg_ids, lsn)` so primary and backup replicas converge to **bit-identical on-disk checksums**; `version_fence` frames enable safe rolling upgrades checked in mixed-version VOPR & real Jepsen!

### 3.3 The Three Focused Engines (Maximum Speed, Minimum Complexity)

#### Engine 1: `GforkKV` (Strict-Serializable Transactional KV — First Real-Jepsen Gate)
- **Use case**: Configuration stores, session/token stores, metadata catalogs, distributed locks, outboxes, queues.
- **Physical layout**: In-memory SwissTable (`stdlib/dictionary.goose`) or sorted memtable + immutable CRC32C SST segments + `GforkCore` group-commit WAL + multi-key OCC/SSI transaction commit.
- **Why first**: Tiny surface (`get`, `put`, `del`, `scan`, `tx_commit`) → fastest path to prove `GforkCore` passes **both in-house VOPR/Elle AND real external Jepsen (with partitions, `SIGKILL`, torn disks, clock skew) with 100% green flags!**

#### Engine 2: `GforkRecords` (Metal-Speed Typed OLTP Records — Conduit Showdown vs SQLite)
- **Use case**: High-throughput OLTP web backends, APIs, ledgers, RealWorld Conduit (`users`, `articles`, `tags`, `favorites`, `comments`).
- **Physical layout**:
  - Compile-time schema (`#record` struct definitions + `#pk` / `#unique` / `#index` comptime attributes → `#insert #run` generates zero-overhead typed accessors & secondary index maintenance!).
  - Compact `soa struct` record slabs + zero-copy string arena (`const u8[:]` views straight into `json::format_string(out, ...)` — **0 SQL parsing, 0 B-tree page copies, 0 FFI!**).
  - O(1) SwissTable unique indexes (`slug -> row_id`, `token -> user_id`), materialized roaring/bitmap junction sets (`favorites`, O(1) `fav_count` + O(1) `favorited` probe — **zero correlated subqueries!**), and pre-sorted reverse-chronological ring/index `(created_at DESC, id DESC)` for `LIMIT/OFFSET` listing!
  - Full ACID durability via `GforkCore`'s `io_ring` group-commit WAL + lock-free MVCC readers.

#### Engine 3: `GforkColumns` (DuckDB-Class Columnar + Verified GPU OLAP)
- **Use case**: Embedded analytics, time-series, log/telemetry aggregation, Parquet/CSV/Arrow-class scans, large joins & group-bys.
- **Physical layout**:
  - Immutable **2,048-row `soa struct` Row-Groups** (fits L1/L2 cache per CPU core!) with per-column **Zone Maps** (`min`, `max`, `null_count` — skip 95%+ of row-groups in O(1)).
  - Lightweight compression: Dictionary encoding (strings/tags), Frame-of-Reference (FOR) + bitpacking, RLE — decoded directly by AVX2/SWAR kernels (`stdlib/search.goose` + `stdlib/bits.goose`).
  - **Morsel-driven `par for` CPU execution** (for ≤ 256k rows or cold data) + **VRAM-Resident Column Cache (`GpuColCache`) with Sirius/Crystal-style `#gpu::kernel` + Z3 `@monoid` reductions** (for > 256k hot rows → **80–99 GB/s**, **4–45×** vs CPU `par for`, reading back only the tiny aggregated result over PCIe!).
  - **Optional Zero-Tax HTAP Bridge (`GforkRecords → WAL → GforkColumns`)**: When an application wants *both* blazing OLTP and real-time OLAP over the same data, a background consumer tails `GforkRecords`'s immutable `GforkCore` WAL into 2,048-row `GforkColumns` segments — **0% latency penalty and 0% code complexity added to `GforkRecords`'s OLTP hot path!**

---

## 4. Before / During / After Verification Pipeline

| Stage | Mechanism in `gfork` | What It Proves / Catches |
| --- | --- | --- |
| **BEFORE Code** (Design) | `@spec::model` (`gfork_wal`, `gfork_mvcc`, `gfork_vsr`, `gfork_records`) + Z3 Spacer/CTI/BMC + exact CPU/GPU BFS (`--exact`, POR) + CTL/Liveness + `@sometimes` | Proves crash durability, MVCC epoch safety, mixed-version replication safety, and no deadlocks **before writing storage I/O code**. |
| **DURING Code** (Compile Time) | `sealed struct ... invariant P` on `WalState`/`Superblock`/`RowGroup`/`TxHandle`; `linear Tx`/`RxLease`/`GpuBuf`; `@spec::refines` Z3 checks; BCE/Z3 0-bounds-check inner loops; observable unlimited `#check #run` | Eliminates double-commit, leaked tx, dangling pages, and DMA races at compile time; Z3 proves storage mutators refine `@spec` actions. |
| **AFTER Code** (Sim + Real Chaos) | 1. **In-house VOPR (`goose sim` + `SimBlockDev`)**: torn writes, write-cache reorder, bit-flips, LSE, gray slowness, exhaustive crash-at-every-write-boundary<br>2. **GPU 2,048-seed parallel VOPR fuzzing**<br>3. **In-memory `@spec` trace conformance** + **`stdlib/linearize.goose`** + **`stdlib/elle.goose`**<br>4. **Differential Shadow Mode (`Conduit+SQLite` vs `Conduit+GforkRecords`)**<br>5. **Real External Jepsen / Podman Nemesis** (real `SIGKILL`, `iptables` partitions, disk delays, real Elle green flags!) | Proves byte-exact SQLite Conduit parity AND real-OS/real-network **Jepsen green flags** with minimal shrunk seeds on any failure. |

---

## 5. Parallel Dogfooding & Benchmark Plan: `Conduit + SQLite` vs `Conduit + GforkRecords`

In `bench/fourneau/conduit.goose`, dispatch all 6 Conduit operations through `ConduitStore<const BACKEND: i64>`:
- `--db-engine=sqlite` — existing official `workloads/conduit/schema.sql` SQLite3 baseline (keeps 100% official `fourneau-dragrace` eligibility).
- `--db-engine=gfork` — `GforkRecords` over `GforkCore` (plus fast startup `gfork::import_sqlite(ROUX_DATABASE)` so it can load official dragrace `.db` files directly!).
- `--db-engine=shadow` — executes every HTTP request against **BOTH** SQLite and `GforkRecords`, asserting **100% byte-for-byte JSON + status parity** on every single request!

### Projected Head-to-Head Performance (WSL2 Linux, 4w `io_ring`, `--release --cpu=x86-64-v3 --lto=thin`)

| Workload | `fourneau-zig` (SQLite) | Goose + SQLite (P30 Measured) | **Projected Goose + `GforkRecords` / `GforkColumns`** | Projected Factor vs SQLite / Zig | Primary Mechanical Driver |
| --- | ---: | ---: | ---: | ---: | --- |
| **`GET /api/articles`** (6,873 B, 20 rows) | 27,315 req/s | 26,614 req/s | **150k – 220k req/s** (`GforkRecords`) | **5.6 – 8.3×** | Lock-free MVCC `soa` scan + O(1) `fav_count` + inline tag bitset + zero SQLite FFI/subqueries |
| **`GET /api/articles/:slug`** | 47,200 req/s | 97,950 req/s | **195k – 260k req/s** (`GforkRecords`) | **2.0 – 2.7×** vs SQLite (**4.1 – 5.5×** vs Zig) | 1-probe SwissTable `slug -> idx` + direct arena view → `json::format_string` |
| **`POST /:slug/favorite`** (`c=64` durable WAL) | 12,633 req/s | 24,516 req/s | **70k – 115k req/s** (`GforkRecords`) | **2.9 – 4.7×** vs SQLite (**5.5 – 9.1×** vs Zig) | `GforkCore` batched `io_ring` `O_DIRECT` group-commit WAL (1 `fdatasync` per 32–64 writes) |
| **`POST /:slug/comments`** (`c=64` durable WAL) | 10,206 req/s | 16,979 req/s | **55k – 90k req/s** (`GforkRecords`) | **3.2 – 5.3×** vs SQLite (**5.4 – 8.8×** vs Zig) | Zero-SQL append + group-commit WAL + atomic ID allocator |
| **OLAP 10M-row Filter+GroupBy** | N/A | SQLite ~850 ms | **CPU `par for` ~18 ms** / **GPU VRAM ~1.8 ms** (`GforkColumns`) | **47× CPU / 470× GPU** vs SQLite | 2048-row `soa` morsels + zone maps + AVX2 + VRAM-resident `#gpu::kernel` `@monoid` reduce |

---

## 6. Open Risks & Honest Engineering Tradeoffs (`/ponytails` Reality Check)

1. **Split > Hybrid Until Proven Otherwise**: Keeping `GforkKV`, `GforkRecords`, and `GforkColumns` separate over one verified `GforkCore` guarantees zero OLTP latency tax and dramatically smaller state spaces for Z3/BFS/Jepsen. Only the async WAL→Columnar CDC bridge couples them, and strictly off the critical write path.
2. **PCIe Break-Even**: GPU execution wins ONLY when columnar segments remain **VRAM-resident** (>256k hot rows) or GPU BFS seen-tables/frontiers stay in VRAM. Small OLTP queries stay strictly on CPU.
3. **Real Jepsen Discipline**: Passing in-house VOPR is necessary, not sufficient — real Linux `O_DIRECT` alignment, directory `fsync` on file creation/rename, and TCP half-open sockets must be validated in the real Podman/WSL2 Jepsen/Elle harness before claiming Jepsen green flags.

For phased execution, exit gates, and carry-over tracking from Phases 0–30, see **[followup_plan_phases31_plus.md](followup_plan_phases31_plus.md)**.
