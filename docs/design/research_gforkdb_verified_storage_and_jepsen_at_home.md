# Research: `GforkDB` & "Jepsen-at-Home" — Spec-First Verified Storage Framework, TigerBeetle-Grade DST, Hybrid OLTP/Columnar+GPU Execution & Conduit Dogfood

**Date**: 2026-12-13  
**Status**: Deep Research & Architectural Blueprint (companion to [research_beyond_spock_native_specs_and_unbounded_comptime.md](research_beyond_spock_native_specs_and_unbounded_comptime.md))  
**Goal**: Build a **general, reusable verified-storage & "Jepsen-at-home" framework** in `gfork` (applicable to *any* KV store, WAL/outbox, LSM, B-Tree, columnar analytics engine, or replicated state machine) AND dogfood it end-to-end by building **`GforkDB`** — a pure-Goose, metal-speed, hybrid OLTP + DuckDB-class columnar/GPU embedded database — developed **before, during, and after implementation** with `@spec`, Z3, exact CPU/GPU BFS, VOPR-grade deterministic simulation, and Elle/Porcupine linearizability/serializability checking, benchmarked head-to-head against **`Conduit + SQLite`** and **`fourneau-zig`**.

---

## 1. Why Now? What Phase 30's Conduit Numbers Revealed

In Phase 30, `bench/fourneau/server.goose` + `conduit.goose` achieved 100% byte-for-byte parity with the official `fourneau-dragrace` RealWorld Conduit workload (`workloads/conduit/schema.sql`, **6,873 B exact JSON match**) and **beat `fourneau-zig` on 3 of 4 Conduit endpoints**:

| Official Conduit Endpoint (WSL2, 4w `io_ring`, `--release --cpu=x86-64-v3 --lto=thin`) | Goose + SQLite | `fourneau-zig` + SQLite | Ratio | Where the Remaining Cycles Go |
| --- | ---: | ---: | ---: | --- |
| `GET /api/articles/:slug` | **97,950 req/s** (`p99 1.38 ms`) | 47,200 req/s (`p99 3.04 ms`) | **2.08×** | SQLite B-tree index lookup + 2 correlated subqueries + `col_text` copies |
| `POST /api/articles/:slug/favorite` | **24,516 req/s** (`p99 8.53 ms`) | 12,633 req/s (`p99 19.2 ms`) | **1.94×** | SQLite WAL writer lock + `BEGIN IMMEDIATE` + `fsync` per single tx |
| `POST /api/articles/:slug/comments` | **16,979 req/s** (`p99 18.7 ms`) | 10,206 req/s (`p99 33.9 ms`) | **1.66×** | SQLite WAL serialization + `RETURNING` + `strftime()` |
| `GET /api/articles` (`LIMIT 20`, 6,873 B) | 26,614 req/s (`p99 5.44 ms`) | **27,315 req/s** (`p99 5.47 ms`) | **0.97×** | **90%+ inside SQLite**: 20× correlated `COUNT(*)` + 20× `group_concat(ORDER BY)` + `JOIN users` + `EXISTS(favorites)` + B-tree page copies + FFI boundary |

**The Punchline**: On `GET /api/articles`, HTTP + `io_ring` + JSON serialization takes `<10%` of CPU — **SQLite's generic row-oriented B-tree VM + correlated subqueries + single-writer WAL lock** is now the overwhelming bottleneck! Replacing SQLite with a **pure-Goose, formally verified, `soa struct` columnar + SwissTable + `io_ring` group-commit WAL engine (`GforkDB`)** is the ultimate real-world dogfood for `gfork`'s entire verification and mechanical-sympathy stack.

---

## 2. Part I — General "Jepsen-at-Home" & TigerBeetle VOPR Framework (`stdlib/`)

Rather than building one-off tests for `GforkDB`, we build **four general, composable stdlib modules** that *any* user writing a KV store, message queue, WAL, LSM, B-Tree, columnar DB, or Raft/VSR cluster in Goose can drop in on day 1:

### 2.1 Deterministic Fault-Injecting Storage & Network Seam (`stdlib/storage_sim.goose`)
Following TigerBeetle's **VOPR** and FoundationDB's **Flow** philosophy, every storage engine talks to **one unified completion-shaped `BlockIo` interface** (using `io_ring::Op`!) with two swappable backends:
1. **Production Backend (`DirectIoRing`)**: Linux `io_uring` (`O_DIRECT` + `IORING_OP_READ` / `IORING_OP_WRITE` / `IORING_OP_FSYNC` / `IORING_OP_FDATASYNC`) & Windows overlapped `CreateFileA(FILE_FLAG_NO_BUFFERING | FILE_FLAG_OVERLAPPED)` on IOCP — zero OS page-cache double-buffering, deterministic memory footprint!
2. **VOPR Fault-Injecting Simulation Backend (`SimBlockDev`)**: Runs in-process inside `goose sim` on one deterministic PRNG seed, modeling **real NVMe/SSD & kernel page-cache pathologies**:

| Fault Class | Exact Physical Model in `SimBlockDev` | What Bugs It Kills |
| --- | --- | --- |
| **Write-Cache Reordering** | Unfsynced writes live in a pending volatile queue; `fsync` flushes them. On **crash**, an arbitrary subset of unfsynced sectors (even out of issue order!) survives while others vanish. | Missing `fsync` before manifest flip; un-ordered WAL vs data page writes |
| **Sector-Granular Torn Writes** | A 4 KiB or 64 KiB write splits into 512 B sectors; on crash, any random prefix, suffix, or non-contiguous subset of 512 B sectors lands on disk while the rest retains old bytes. | Non-checksummed headers, partial WAL records mistaken for valid commits |
| **Silent Bit-Flips & Latent Sector Errors (LSE)** | Injects random bit-flips in stored sectors or returns `-EIO` on read of a specific LBA. | Missing CRC32C/BLAKE3 verification; unrecovered corruption in replicas |
| **Misdirected Writes & Stale/Phantom Reads** | Write lands at wrong LBA or silently drops (gray failure); read returns previous version of a sector. | Missing self-describing page headers `(magic, lba, epoch, schema_ver, hash_chain)` |
| **Gray Slowness & Asymmetric Partitions** | Per-op latency spikes (`100×` delay) + asymmetric network drops (`A → B` works while `B → A` drops) + wall-clock jumps (`±60s`). | Split-brain leader leases, livelocks, non-idempotent retries |
| **Crash-at-Every-Boundary Exhaustive Mode** | Records every write/fsync index in a short workload, then **exhaustively replays a crash after every single write `0..K`** and asserts recovery + linearizability! | Subtle off-by-one WAL tail truncation & double-superblock bugs |

### 2.2 Built-In Consistency Oracles (`stdlib/linearize.goose` & `stdlib/elle.goose`)
Bring **Porcupine** and **Jepsen/Elle** directly into pure Goose — usable both inside `goose sim` (millisecond feedback!) AND against real multi-process/multi-node clusters:

1. **`stdlib/linearize.goose` (Porcupine-Class Linearizability Checker)**:
   - Records concurrent client history `OpEvent { call_t, ret_t, client, op, arg, result }` (including **indeterminate/crashed ops** that timed out or occurred across a crash boundary — may or may not have taken effect!).
   - Runs a fast bitmask **Wing–Gong / Lowe linearization search** against the **exact same pure `@spec` sequential model** (`fn step(s: Model&, op: Op) -> Res`) — zero duplicated model code!
   - On failure, emits the minimal conflicting history + SVG/text timeline + reproducible seed.
2. **`stdlib/elle.goose` (Adya DSG Transactional Consistency Checker)**:
   - Drives list-append, register-rw, and **Conduit-shaped relational workloads** (insert article + tags, concurrent favorite/unfavorite, add comment + read article list) tracking write-read (`wr`), write-write (`ww`), read-write anti-dependency (`rw`), and real-time (`rt`) edges.
   - Runs Tarjan SCC cycle detection to catch and classify every Adya anomaly:
     - **G0** (Dirty Write), **G1a** (Aborted Read), **G1b** (Intermediate Read), **G1c** (Circular Info Flow),
     - **G-single** (Single Anti-Dependency Cycle — breaks Snapshot Isolation!),
     - **G2-item / G2** (Write Skew / Predicate Phantoms — breaks Serializability!),
     - **Strict Serializability (`rt` edges)**, **Read-Your-Writes**, **Monotonic Reads**, and **Durability / Lost-Acked-Write** across simulated power loss!

### 2.3 Closing Remaining DST & Z3 Gaps in `gfork`
To reach full TigerBeetle VOPR parity + beyond, close 5 surgical gaps in `stdlib/sim.goose` & the compiler:

1. **Runtime-Level V4 Check-Fire Coverage (`--check-coverage`)**: Emit a 1-instruction counter per kept `assert`/`requires`/`ensures` check site under `goose sim`, reporting **never-reached** and **reached-never-fired** checks after a seed campaign (proving every defensive assertion actually triggers under faults!).
2. **Swarm Testing + Automatic Seed/Decision Shrinking (`sim::swarm`, `sim::shrink`)**: Each seed draws a random subset of fault classes & rates (so rare combinations like *torn write + slow compaction + asymmetric partition* aren't drowned out by constant crashes); on failure, delta-shrink the PRNG choice/fault sequence to a 5-step minimal reproducer!
3. **White-Box Pair Assertions + `BUGGIFY` (`sim::fault("wal_short_write")`)**: Inject legal edge-case paths (e.g., force 1-sector partial writes, force SwissTable resize, force compaction mid-tx, force epoch rollover) strictly in `goose sim` (compiled to constant `false` in `--release`!).
4. **GPU-Parallel Multi-Seed VOPR Campaigns (`@gpu::kernel` Fuzzing)**:
   - For fixed-memory TigerStyle engines (all buffers statically bounded, zero dynamic heap!), compile the deterministic state machine + `SimBlockDev` + SplitMix64 PRNG into a **`@gpu::kernel`** running **2,048–16,384 independent seeds simultaneously on the GPU**!
   - Each GPU thread executes 10,000 simulated ops + fault injections + inline invariants + incremental state checksums; any thread hitting an invariant failure writes `(seed, step, fail_code)` to a tiny `GpuBuf<FailRec>` read back to host, where the CPU immediately replays that exact seed with full trace logging & shrinking!
   - **Impact**: On a modest GTX 1050 Ti (768 CUDA cores), **1M+ simulated storage hours per minute** — turning a laptop GPU into a TigerBeetle FuzzFarm!
5. **Determinism Self-Check & Bit-Identical Physical Compaction**: `goose sim --verify-determinism` runs every seed twice and hashes the full disk image + trace log — catching any hidden nondeterminism (hash seed, pointer address, OS clock leak) immediately.

---

## 3. Part II — `GforkDB`: Metal-Speed Hybrid OLTP + Columnar/GPU Engine (Spec-First)

`GforkDB` is designed with two simultaneous goals:
1. **Drop-in replacement for SQLite on the official `fourneau-dragrace` Conduit workload** (100% byte-for-byte JSON parity, ACID durability, crash recovery, strict serializable/snapshot-isolated transactions), crushing SQLite by **3–8×** on reads and **2–4×** on writes.
2. **General in-process columnar OLAP + GPU analytics engine (DuckDB-class)** — built on Goose's native `soa struct`, AVX2 `search.goose`/SWAR, multi-core `par for` morsels, and Phase 28 verified `@gpu::kernel` + Z3 `@monoid` reductions — proving that **one clean verified core** serves both ultra-low-latency OLTP and high-bandwidth analytical queries!

### 3.1 Physical & Logical Architecture (Mechanical Sympathy First)

```mermaid
flowchart TB
    App["App / Conduit Handlers (Zero-SQL Typed API or Compiled #sql)"]
    App --> TxMgr["MVCC / Strict-Serializable Tx Manager (Epoch + Snapshot LSN)"]
    TxMgr --> WritePath["Group-Commit WAL Actor (io_ring O_DIRECT + CRC32C Hash-Chain)"]
    TxMgr --> ReadPath["Lock-Free Snapshot Readers (Zero-Copy Views into Arena/Mmap)"]

    subgraph Storage["Unified Hybrid Storage (100% Pure Goose + soa struct)"]
        RowIdx["OLTP Indexes: SwissTable (slug->id, token->id) + Sorted created_at Ring + Roaring/Bitmap Favorites"]
        ColStore["Columnar Row-Groups (2048-row soa struct Morsels: Dict/RLE/Bitpacked + Zone Maps min/max)"]
        Disk["Double-Buffered Superblock (A/B) + Hash-Chained WAL + Immutable 4KiB/64KiB Columnar Segments"]
    end

    WritePath --> Disk
    WritePath --> RowIdx
    WritePath --> ColStore
    ReadPath --> RowIdx
    ReadPath --> ColStore

    subgraph Exec["Vectorized CPU + Verified GPU Query Engine"]
        CPU["CPU Path: AVX2/SWAR Filter + par for Morsel Join/Agg (<= 256k rows)"]
        GPU["GPU Path: Verified @gpu::kernel PTX/SPIR-V + Z3 @monoid Reduce (VRAM-Resident Columns > 512k rows, 80-99 GB/s)"]
    end

    ColStore --> CPU
    ColStore --> GPU
```

### 3.2 Key Design Pillars (Why It Is Both Fast-to-the-Metal AND Provably Sound)

1. **Double-Buffered Superblock + Hash-Chained WAL (TigerBeetle Durability)**:
   - **Superblock A & B** (two 4 KiB aligned sectors at LBA 0 and LBA 1): each holds `(magic, format_ver, schema_ver, generation, checkpoint_lsn, root_segment_id, wal_head_lsn, crc32c)`. Checkpoint alternates writing A then `fsync`, next time B then `fsync` — so a torn write during checkpoint NEVER destroys the previous valid superblock!
   - **Hash-Chained WAL Frames**: Every frame carries `(lsn, epoch, prev_crc32c, payload_len, schema_ver, payload_bytes, frame_crc32c)` padded to 512 B/4 KiB alignment.
     - `prev_crc32c` forms a cryptographic/checksum chain (like TigerBeetle VSR prepares): **zero false positives on torn tails or uninitialized disk garbage**!
     - **Group-Commit over `io_ring`**: Multiple concurrent HTTP workers submit write operations via `mput` to the single WAL writer (no mutexes, share-nothing Goose!); the writer batches all pending commits in the mailbox into **one contiguous `IORING_OP_WRITE` + `IORING_OP_FDATASYNC` chain** and wakes all waiting workers via `io_ring::wake` (`eventfd` / IOCP). Under `c=64` Conduit `POST /favorite` or `/comments`, 1 `fdatasync` commits 32–64 transactions at once!
2. **Zero-Copy MVCC / Seqlock-Free Immutable Snapshots for OLTP Reads**:
   - In Goose's share-nothing architecture, how do 4 HTTP workers read at **200k+ req/s** with zero SQLite lock contention?
   - **Read-Only Shared Mmap Arena + Atomic Epoch/Version Table** (tiny 64-byte cache-aligned `GforkSnapshot` header in shared memory/mmap, updated strictly via release-store after new immutable version/delta pages are written; old versions reclaimed only once `min_reader_epoch > retire_epoch`, formally verified by `gforkdb_mvcc.spec.goose`!).
   - For **Conduit** specifically:
     - `users`: `soa struct` columnar slab + SwissTable `token_hash -> user_idx` (O(1), 1 cache miss, **zero SQL parsing, zero FFI**!).
     - `articles`: `soa struct` columnar slab + SwissTable `slug_hash -> article_idx` + **pre-maintained reverse-chronological index `(created_at, id)`** + **pre-maintained `fav_count: u32[N]`** + **inline packed tag bitset `u64` / small tag list**!
     - `favorites`: compact `(user_id, article_id)` hash set / roaring bitmap — **`favorited` check is 1 L1/L2 hash probe instead of a correlated SQL subquery!**
     - `GET /api/articles` (`LIMIT 20`): walks 20 contiguous indices, reads zero-copy `const u8[:]` string views directly from the string arena straight into `json::format_string(out, ...)` — **0 SQLite calls, 0 correlated subqueries, 0 `group_concat` sorts, 0 temp buffer copies!**
3. **DuckDB-Class Vectorized Columnar Execution + Verified GPU Offload**:
   - All tables store bulk/historical rows in **immutable 2,048-row `soa struct` Row-Groups** (DuckDB/Velox morsel size = fits comfortably in L1/L2 cache per thread!) with:
     - **Zone Maps (`min`/`max`/`null_count` per column per row-group)**: skip 95%+ of row-groups in O(1) before touching a single row!
     - **Lightweight Compression**: Dictionary encoding (strings/tags), Frame-of-Reference (FOR) + bitpacking (`i64`/`u32` IDs & timestamps), RLE — decoded directly by AVX2/SWAR kernels (`stdlib/search.goose` + `stdlib/bits.goose`).
     - **Morsel-Driven `par for` Execution**: Each CPU core pulls 2,048-row morsels, evaluates selection bitmasks (`u64[32]`) branchlessly, and merges thread-local hash-aggregates via associative monoids.
   - **Sirius/Crystal-Inspired GPU Acceleration (Phase 28 Synergy!)**:
     - Remember Phase 28's empirical GTX 1050 Ti law: **PCIe transfer kills single-pass 12 B/elem work, while GPU-resident data hits `98.9 GB/s` (`88.3%` peak GDDR5) and `4–47×` vs CPU `par for`!**
     - Therefore, `GforkDB` includes an **optional VRAM Column Cache** (`GpuColCache` using `stdlib/gpu.goose`'s linear `GpuBuf<T>` + `PendingUpload<T>` + `Synced` witnesses!):
       - Hot immutable columnar segments (`>256k` rows) stay **pinned in VRAM** (evicted via LRU when VRAM budget is reached).
       - Analytical filters (`@gpu::kernel` producing dense bitmasks), group-by aggregations, and reductions (`Z3 @monoid` tree reductions hitting **83+ GB/s**!) run directly on GPU-resident columns and read back ONLY the tiny aggregated result (4 B – 64 KB) over PCIe!
       - **Compile-time schema → GPU kernel specialization**: Using `#insert #run` + `fields<T>`, Goose generates fused filter+project+aggregate `@gpu::kernel`s specialized to the exact table schema — zero Volcano iterator overhead, zero bytecode VM, **100% statically proven abortfree & race-free by Z3!**
4. **Version-Aware Replication & Upgrade Safety (VSR-Lite / Raft-Ready)**:
   - Every WAL frame and superblock embeds `(format_ver: u16, schema_ver: u16, view: u32, op_no: u64, prev_crc: u32)` — identical in spirit to TigerBeetle VSR's version-aware prepare log!
   - **Deterministic Physical State**: Background compaction and segment merges are deterministic pure functions of `(segment_ids, lsn)`, so primary and backup replicas converge to **bit-identical on-disk checksums** (verified continuously by VOPR!).
   - **Rolling Schema/Version Upgrades**: A `version_fence` WAL record switches `schema_ver` atomically at an exact `op_no`; replicas running older/newer versions verify compatibility via `gforkdb_repl.spec.goose` (checked for mixed-version clusters in BFS & VOPR!).

---

## 4. Before / During / After Verification Pipeline for `GforkDB`

Every single component of `GforkDB` is proved **at all three lifecycle stages** using the unified `gfork` stack:

| Lifecycle Stage | Mechanism in `gfork` | What It Proves / Catches for `GforkDB` |
| --- | --- | --- |
| **BEFORE Implementation** (Design) | 1. `@spec::model` (`gforkdb_wal`, `gforkdb_mvcc`, `gforkdb_compaction`, `gforkdb_repl`)<br>2. Z3 Spacer CHC + k-Induction + CTI<br>3. Exact CPU/GPU BFS (`--exact`, POR) + CTL/Liveness + `@sometimes` | Proves durability under arbitrary torn writes & power loss, MVCC snapshot isolation & epoch-reclamation safety (no UAF), compaction equivalence, and mixed-version replication safety **before writing storage I/O code**. |
| **DURING Implementation** (Compile Time) | 1. `sealed struct ... invariant P` on `WalState`, `Superblock`, `RowGroup`, `TxHandle`, `PageRef`<br>2. `linear Tx` / `linear WalFrame` / `linear RxLease` / `linear GpuBuf`<br>3. `@spec::refines` Z3 contract checks + `extern fn` contracts + BCE/Z3 0-bounds-check proofs<br>4. `#check #run` (native `-O3`, observable, unlimited) | Eliminates double-commit/unclosed-tx/dangling-page/DMA-race bugs **at compile time**; Z3 proves every storage mutator preserves its `sealed` invariant and refines its `@spec` action; BCE/Z3 strips bounds checks from inner columnar scan loops. |
| **AFTER Implementation** (Runtime / CI / Fuzz) | 1. **VOPR DST (`goose sim` + `SimBlockDev`)**: torn writes, write-cache reorder, bit-flips, LSE, gray slowness, crash-at-every-write-boundary<br>2. **GPU 4,096-seed parallel VOPR campaign**<br>3. **In-memory `@spec` trace conformance** (white-box)<br>4. **`stdlib/linearize.goose` + `stdlib/elle.goose`** (black-box strict serializability & Adya DSG)<br>5. **Differential Shadow Mode (`Conduit+SQLite` vs `Conduit+GforkDB`)**<br>6. **V4 check-fire coverage + `sometimes` + liveness-after-heal** | Catches real-world I/O, recovery, serialization, concurrency, and SQL-semantics discrepancies; proves **100% byte-for-byte JSON parity** with SQLite on Conduit across 100k+ random & concurrent requests; shrinks any failure to a minimal deterministic seed! |

---

## 5. Parallel Dogfooding & Benchmark Plan: `Conduit + SQLite` vs `Conduit + GforkDB`

### 5.1 Zero-Friction Dual-Backend Switch in `bench/fourneau/`
In `bench/fourneau/conduit.goose`, isolate the 6 Conduit operations behind a tiny comptime-dispatched store interface (`ConduitStore<const BACKEND: i64>`):
- `--db-engine=sqlite` (baseline — existing `conduit.goose` over vendored SQLite3)
- `--db-engine=gforkdb` (new pure-Goose `GforkDB` over `io_ring` + `soa struct` + MVCC + group-commit WAL)
- `--db-engine=shadow` (**differential verification mode** — executes every request on BOTH engines, compares HTTP status + exact JSON bytes + `articlesCount` + `favoritesCount`, aborts immediately on a 1-byte mismatch!)

### 5.2 Projected Head-to-Head Performance (WSL2 Linux, 4w `io_ring`, `--release --cpu=x86-64-v3 --lto=thin`)

| Workload | `fourneau-zig` (SQLite) | Goose + SQLite (P30 Measured) | **Projected Goose + `GforkDB`** | Projected Factor vs SQLite / Zig | Primary Mechanical Driver |
| --- | ---: | ---: | ---: | ---: | --- |
| **`GET /api/articles`** (6,873 B, 20 rows) | 27,315 req/s | 26,614 req/s | **140k – 210k req/s** | **5.3 – 7.9×** | Lock-free MVCC `soa` scan + O(1) `fav_count` + inline tag bitset + zero SQLite FFI/subqueries |
| **`GET /api/articles/:slug`** | 47,200 req/s | 97,950 req/s | **190k – 250k req/s** | **2.0 – 2.6×** vs SQLite (**4.0 – 5.3×** vs Zig) | 1-probe SwissTable `slug -> idx` + direct arena view → `json::format_string` |
| **`POST /:slug/favorite`** (`c=64` durable WAL) | 12,633 req/s | 24,516 req/s | **65k – 110k req/s** | **2.7 – 4.5×** vs SQLite (**5.1 – 8.7×** vs Zig) | Batched `io_ring` `O_DIRECT` group-commit WAL (1 `fdatasync` per 32–64 writes!) |
| **`POST /:slug/comments`** (`c=64` durable WAL) | 10,206 req/s | 16,979 req/s | **50k – 85k req/s** | **2.9 – 5.0×** vs SQLite (**4.9 – 8.3×** vs Zig) | Zero-SQL append + group-commit WAL + atomic ID allocator |
| **OLAP 10M-row Filter+GroupBy (Columnar)** | N/A | SQLite ~850 ms | **CPU `par for` ~18 ms** / **GPU VRAM ~1.8 ms** | **47× CPU / 470× GPU** vs SQLite | 2048-row `soa` morsels + zone maps + AVX2 + VRAM-resident `@gpu::kernel` `@monoid` reduce |

*(Note: For official `fourneau-dragrace` submissions that mandate reading an external `ROUX_DATABASE` SQLite file directly, `GforkDB` either keeps `--db-engine=sqlite` as the official SQLite-file competitor OR adds a fast one-shot `gforkdb::import_sqlite(path)` loader at startup so `GforkDB` can ingest `workloads/conduit/schema.sql` databases directly!)*

---

## 6. Phased Implementation Roadmap (Tie-In to `followup_plan_phases22_plus.md`)

| Phase | Scope | Concrete Deliverables & Exit Gates |
| --- | --- | --- |
| **Phase 31 — Beyond Spock & Unbounded Observable Comptime** | Report 1 ([research_beyond_spock_native_specs_and_unbounded_comptime.md](research_beyond_spock_native_specs_and_unbounded_comptime.md)) | **31A (Unbounded Observable Comptime)**: Lift 60s CLI kill (`limit=0` CLI default, 2s LSP cap), live stderr progress heartbeats + `comptime::progress()`, cycle/recursion & RAM guardrails, native `-O3` + GPU `#check` tier + verdict caching.<br>**31B (Spock Parity + Beyond Engine)**: `--exact` 0-collision `engine.goose`, Z3 Arrays/CTI/BMC in `tla2goose --chc`/`prove`, CTL (`possible`/`inevitable`) + deadlines + history + action coverage in `live.goose`, partial-observation/action-labeled compiled `--trace` v2, static read/write POR, unified `--format=json\|sarif`.<br>**31C (Native Goose `@spec` + GPU Exact BFS + `--lift`)**: `stdlib/spec.goose` (`@spec::model`/`action`/`invariant`/`refines`), `tla2goose --lift` (`.tla` → `.goose` migrator), and verified `@gpu::kernel` VRAM-resident exact frontier BFS (`>50M states/s` on GTX 1050 Ti). |
| **Phase 32 — "Jepsen-at-Home" VOPR & Storage Verification Framework** | Report 2 Part I | **32A (`stdlib/storage_sim.goose`)**: Unified `BlockIo` over `io_ring` `O_DIRECT` + `SimBlockDev` (write-cache reorder, 512 B torn writes, bit-flips, LSE, gray slowness, crash-at-every-write-boundary).<br>**32B (`stdlib/linearize.goose` & `stdlib/elle.goose`)**: Porcupine-class linearizability checker + Adya DSG cycle detector (G0–G2, strict serializability, durability across crashes).<br>**32C (VOPR Upgrade + GPU Multi-Seed Fuzzing)**: V4 check-fire coverage (`--check-coverage`), swarm masks, automatic failing-seed delta shrinking, `sim::fault` (BUGGIFY), and `@gpu::kernel` parallel multi-seed VOPR campaign (`1,024+` seeds in parallel on GPU). |
| **Phase 33 — `GforkDB` (Hybrid OLTP + Columnar/GPU Engine) & Conduit Showdown** | Report 2 Part II | **33A (Spec-First Storage Core)**: `@spec::model` for double-buffered superblock, hash-chained `io_ring` group-commit WAL, and MVCC epoch reclamation — proved with Spacer + exact CPU/GPU BFS + VOPR crash-at-every-write + Elle **before** wiring HTTP.<br>**33B (Conduit OLTP Engine + Shadow Parity)**: `soa struct` tables + SwissTable indexes + bitmap favorites + zero-copy MVCC snapshots; `--db-engine=shadow` 100% byte-for-byte JSON parity vs SQLite; full WSL2 + Windows head-to-head benchmarks (`GET /api/articles` ≥ 4× vs SQLite/Zig, writes ≥ 2.5×).<br>**33C (DuckDB-Class Columnar + GPU Analytics + Version-Aware Replication)**: 2048-row `soa` morsels, zone maps, AVX2 dict/bitpack scans, VRAM-resident `@gpu::kernel` `@monoid` aggregations (**≥ 50 GB/s**), and version-aware VSR-lite replication log verified under asymmetric partitions & mixed-version VOPR + Elle! |

---

## 7. Open Risks & Honest Engineering Tradeoffs (`/ponytails` Reality Check)

1. **PCIe Break-Even for GPU DB Ops & GPU BFS**: GPU execution only wins when data stays **VRAM-resident** (columnar cache >256k rows; GPU BFS seen-table + frontiers in VRAM). Small OLTP queries (Conduit 20 rows) and tiny specs (<50k states) MUST stay on CPU — our `Portfolio` router selects automatically based on measured thresholds.
2. **SQLite File Compatibility in Official Dragrace**: Official `fourneau-dragrace` hands servers a pre-populated SQLite `.db` via `ROUX_DATABASE`. Keeping `--db-engine=sqlite` intact AND adding a fast startup SQLite→GforkDB importer preserves 100% dragrace eligibility while showcasing `GforkDB` cleanly in both native and imported modes.
3. **1-Trillion-State Comptime Realism**: Checking $10^{12}$ states on a single laptop requires out-of-core disk-backed seen sets + hours/days of GPU+NVMe runtime; lifting the compiler's artificial 60s kill + adding progress streaming + checkpoint/resume ensures the **toolchain never stands in the user's way** when running large overnight/CI verification campaigns, while keeping interactive `goose lsp` instant via cache-only/2s bounds.
