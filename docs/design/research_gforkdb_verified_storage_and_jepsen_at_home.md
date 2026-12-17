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
        MVCC["Lock-Free MVCC Epoch Reclamation (pinned Warm RAM ring, zero-copy views, never mmap cold files)"]
        REPL["Version-Aware VSR-Lite / Raft Prepare Log (op_no, view, prev_crc, schema_ver)"]
    end

    Core --> KV["GforkKV<br/>Pure Key-Value (SwissTable + LSM/Log)<br/>Strict-Serializable Multi-Key Tx<br/>First Real-Jepsen Target!"]
    Core --> REC["GforkRecords<br/>Metal-Speed OLTP Structured Records<br/>Conduit Target (5-8x SQLite!)<br/>SwissTable + Bitmap Indexes + Zero SQL"]
    Core --> COL["GforkColumns<br/>DuckDB-Class Columnar + GPU OLAP<br/>2048-Row soa Morsels + Zone Maps<br/>AVX2 + VRAM #gpu::kernel @monoid (80-99 GB/s)"]

    REC -. "Optional Async WAL Tail / CDC<br/>(0% OLTP latency tax!)" .-> COL
```

### 3.2 `GforkCore` — Durability, High Availability & Disaster Recovery (DR) From Day One

> **Non-Negotiable Rule**: *A storage engine without rock-solid Durability, High Availability, and Disaster Recovery is a toy cache, not a database.* Every mechanism below is specified in `@spec`, proved before coding, and chaos-tested in both VOPR and real external Jepsen from Stage 33A onward.

#### A. Durability (Zero Silent Data Loss & Bit-Rot Defense)
1. **Strict Physical Write Ordering**: `O_DIRECT` + `fdatasync` + **parent-directory `fsync`** on every file creation/rename (eliminating the classic real-Jepsen post-crash vanished-file failure!).
2. **Double-Buffered A/B Superblock** (LBA 0 & LBA 1, 4 KiB aligned): `(magic, format_ver, schema_ver, generation, checkpoint_lsn, root_seg_id, wal_head_lsn, crc32c)`. Checkpoint alternates writing A then `fsync`, next time B then `fsync` — a torn superblock write NEVER corrupts the previous valid generation.
3. **Hash-Chained CRC32C Group-Commit WAL over `io_ring`**:
   - Frame layout: `(lsn, epoch, view, schema_ver, prev_crc32c, payload_len, payload, frame_crc32c)` padded to 512 B/4 KiB alignment.
   - `prev_crc32c` hash-chains every frame (TigerBeetle VSR style): zero false positives on torn tails or uninitialized flash blocks.
   - **Share-nothing group-commit**: Each worker thread pushes write batches into its own **dedicated 64 B-aligned lock-free SPSC ring** (0 mutexes, 0 MPSC atomic CAS contention!); the single WAL actor drains all worker SPSC rings in one sweep into **one contiguous `IORING_OP_WRITE` + `IORING_OP_FDATASYNC` (`IO_LINK`) chain** (with adaptive `min_batch_us = 0..50`, 0 when idle) and wakes waiting workers via `io_ring::wake` (`eventfd`/IOCP) — 1 `fdatasync` commits 32–64 concurrent transactions at once.
4. **Continuous Background Checksum Scrubbing (TigerBeetle / ZFS Style)**: Idle I/O budget continuously scans immutable segments & superblocks, detecting silent bit-rot or Latent Sector Errors (LSE) and auto-healing from healthy replicas *before* multiple copies degrade. On permanent quorum/data loss, **safe halt** — never silently serve corrupted state.

#### B. High Availability (Zero-Downtime Quorum & Self-Healing)
1. **VSR-Lite / Raft 3–6 Replica Consensus (Clock-Independent!)**: Viewstamped Replication with explicit view changes — **zero reliance on synchronized wall clocks or clock-based leader leases** (immune to NTP jumps & VM pause split-brain!).
2. **Protocol-Aware Online Storage Repair**: A replica hitting an LSE or torn block requests the exact immutable chunk by `(lsn / BLAKE3 hash)` from healthy peers and repairs itself online without taking the node offline or rebuilding from scratch.
3. **Short-Lived Lock-Free MVCC Epoch Snapshots + Follower Read Scaling**: Cache-aligned 64 B atomic snapshot descriptor over pinned user-space Warm RAM slabs (NEVER `mmap` cold multi-GB data files; tiny fixed `shm` descriptor used only for Phase 36A multi-process daemon IPC). Live readers pin an epoch with 1 acquire load, read immutable Warm RAM with **zero locks and zero copies**, and release within microseconds (never held across network/SSE waits). Supports linearizable leader reads (ReadIndex quorum check) and optional bounded-staleness follower reads.
4. **Non-Blocking Checkpointing, Deterministic Compaction & Rolling Upgrades**: Compaction is a deterministic pure function of `(seg_ids, lsn)` so primary and backup replicas converge to **bit-identical on-disk checksums**; `version_fence` WAL frames switch `schema_ver` atomically at an exact `op_no` for zero-downtime rolling upgrades (verified in mixed-version VOPR & real Jepsen).

#### C. Disaster Recovery (DR — Full Cluster Annihilation Survival)
1. **Content-Addressed BLAKE3-256 Incremental Online Snapshots**: Consistent MVCC cut at an exact `checkpoint_lsn`; every immutable 64 KiB segment is addressed by its **BLAKE3-256 hash**, so incremental uploads to S3 / object storage / remote DR site transfer **only new/changed chunks with end-to-end cryptographic verification**.
2. **Continuous Hash-Chained WAL Archiving & Point-in-Time Recovery (PITR)**: Every sealed WAL segment streams asynchronously (or synchronously for `RPO = 0` cross-AZ DR) to archive storage. `gfork restore --snapshot <blake3> --wal-archive <uri> --until <lsn|timestamp>` validates the entire `prev_crc32c` chain from snapshot to target LSN (rejecting any gap or forgery) and recovers cleanly.
3. **Automated Total-Cluster-Annihilation DR Drills (VOPR + Real Jepsen)**: CI & Jepsen suites periodically **wipe every replica's local disk**, restore strictly from the content-addressed snapshot + archived WAL, resume concurrent traffic, and assert **0 lost acknowledged writes + 100% Elle strict serializability**!

#### D. Opt-In Tamper-Evident Cryptographic Ledger (immudb Audit & BLAKE3-256 RFC 6962 MMR + Dual Proof)

**Audit of [immudb](https://github.com/codenotary/immudb) (`codenotary/immudb`)**:
immudb is a Go-based immutable/tamper-evident KV & SQL database built around separated append-only logs (`txLog`, `vLog`, `cLog`), an RFC 6962 Append-Only Hash Tree (`AHTree` Merkle tree) producing $O(\log N)$ **inclusion** and **consistency** proofs, a **Linear Proof + Dual Proof** mechanism (stitching an indexed Merkle consistency proof with a linear hash-chain over the unindexed recent tail so clients can verify transitions immediately without waiting for async indexing), and a versioned append-only `TBtree`.

- **What Gfork explicitly skips (anti-bloat / `/ponytails`)**:
  - **No 4th database engine**: tamper-evidence is a tiny opt-in layer over `GforkCore`, not a separate store.
  - **No Go GC, `RWMutex`, buffered I/O, or SHA-256 on the hot path**: `GforkCore` stays share-nothing `io_ring` `O_DIRECT` + `CRC32C` (HW) + `BLAKE3-256` (AVX2).
  - **No mandatory append-only versioned B-tree (`TBtree`)**: immudb's biggest hidden tax is that keeping every historical value/index version forever causes **3–10× write amplification**, **2–5× slower indexed reads** (deeper trees, poor cache locality, no in-place deletes), and unbounded disk growth.
- **What Gfork adopts (90/10 opt-in `stdlib/merkle_log.goose`, ~180–250 LOC)**:
  Because `GforkCore` already runs batched group-commit WALs and already hashes immutable 64 KiB–4 MiB sealed segments with **BLAKE3-256** (for DR snapshots and online repair), adding cryptographic tamper-evidence on top costs almost nothing when decoupled from the mutable index:
  1. **Two-Level BLAKE3-256 RFC 6962 MMR + Dual Proof**:
     - *Batch level (fast path)*: compute one `prev_blake3` chain link per **group-commit batch** (not per individual KV op), giving instant **Linear Proof** continuity over the active WAL tail.
     - *Segment level (amortized)*: on every sealed 64 KiB–4 MiB segment, append its existing BLAKE3-256 root into a compact RFC 6962 Merkle Mountain Range (MMR), enabling $O(\log N)$ `verify_inclusion` and `verify_consistency` (**Dual Proof** = MMR consistency proof up to last sealed segment + short linear tail over active batches).
  2. **Signed / Witnessed Root Checkpoints**: Periodic `(lsn, merkle_root_blake3)` checkpoints signed or mirrored to an independent witness/DR store catch **both silent bit-rot AND malicious/compromised-server history rewrites** (rollback, truncation, fork, or silent post-hoc edits — attacks that `CRC32C` and single-chain WAL checksums alone cannot detect once an attacker can recompute local hashes).
  3. **Compaction-Safe Anchored Epochs + Opt-In Forever History**: Normal tables/buckets still compact and reclaim space freely by anchoring each new compaction epoch's snapshot root into the MMR (`prev_root -> compacted_state_root`). Full per-key overwrite history (`retention = .Forever`) is strictly opt-in per `#record` / KV bucket (for audit logs, financial ledgers, supply-chain/proof logs).
  4. **Formal & VOPR Verification**: Small TLA+/Z3 model (`gfork_merkle.tla`) proving prefix/consistency soundness + VOPR adversarial fault injection (forked root, truncated tail, reordered batch, forged proof rejection).

##### Performance Impact by Opt-In Tier (Zero-Tax Default Guarantee)

| Tier / Mode | Default Reads (`get` / scan) | Verified Read (`get_verified`) | Durable Writes (Group-Commit `fdatasync`) | Segment Seal / Disk Overhead | When to Use |
| --- | --- | --- | --- | --- | --- |
| **Tier 0: Default (`#tamper_evident` off)** | **0% overhead** (compile-time dead-eliminated) | N/A | **0% overhead** (HW `CRC32C` only) | **0 B** | Standard OLTP / `GforkRecords` / `GforkColumns` (Conduit dragrace stays 100% untouched) |
| **Tier 1: Opt-In `#tamper_evident` (BLAKE3 MMR + Batch Dual Proof)** | **0% overhead** (unverified fast reads unchanged) | **+1–3 µs CPU**, 0 extra IOPS, ~640 B–1.2 KB proof | **+0.5–1.5 µs / batch** (~1–2% max of 30–150 µs `fdatasync`; 0 extra IOPS) | **+2–3 µs / 64 KiB segment (<0.02% CPU)**; **~0.1% disk** (64 B / 64 KiB) | Audit-ready `GforkKV` / `GforkRecords`, DR PITR root pinning, untrusted WAL Learners, verifiable build/proof cache |
| **Tier 2: Opt-In `retention = .Forever` (Append-Only Key History)** | **+0–15%** (if latest index kept in-place; 2–5× only if querying deep history) | **+1–3 µs CPU** + historical value fetch | **+10–30% write I/O** (no compaction GC on archived values) | **Unbounded** (grows linearly with overwrites) | Strict compliance ledgers, financial journals, immutable artifact registries |

### 3.3 Zero-SQL Native Language Operations (End-to-End Language → Storage)

Traditional databases force SQL because the application language and storage engine do not share a compiler, type system, memory layout, or ABI — paying a brutal tax on every request:
`struct → format SQL/bind params → FFI → SQL parser/planner → Volcano/bytecode VM → B-tree page copy → FFI → deserialize row → struct`.

Drawing from **SpacetimeDB** (co-located typed reducers), **HyPer / Umbra** (queries compiled directly to native machine code), **Rama** (typed dataflow/PState path access), and **FoundationDB Record Layer** (schema-typed records + automatic secondary indexes), `gfork` owns the **entire vertical stack** — letting Goose language constructs compile **directly into native `-O3 --lto` machine code or Z3-proved `#gpu::kernel`s** with **zero SQL parsing, zero query VM, zero FFI, zero row serde, and zero SQL-injection surface by construction!**

```goose
// 1. SCHEMA = NATIVE GOOSE STRUCTS WITH `#` COMPTIME ATTRIBUTES
#record(table = "articles")
struct Article {
    #pk                   id:          i64,
    #unique               slug:        u8[],
                          title:       u8[],
                          description: u8[],
                          body:        u8[],
    #index                author_id:   i64,
    #index(order = .Desc) created_at:  u8[],
}

#junction(from = User, to = Article, count_on = Article)
struct Favorite { user_id: i64, article_id: i64 }

// 2. ZERO-SQL READS = COMPTIME-GENERATED ZERO-COPY INDEX + MVCC ACCESSORS
//    `#insert #run` compiles this straight into inline SwissTable probes + pinned Warm-RAM views!
fn conduit_list(snap: const ConduitSnap&, viewer_uid: i64, lim: i64, off: i64, out: u8[>..]&) {
    out.append("{\"articles\":[");
    var idx: i64 = 0;
    snap.articles.by_created_desc(lim, off) { a =>
        if idx > 0 { out.push(','); }
        let author = snap.users.by_id(a.author_id);           // O(1) slab index, 0 copies
        let favs   = snap.favorites.count_for(a.id);          // O(1) maintained u32, 0 subquery
        let is_fav = viewer_uid > 0 && snap.favorites.has(viewer_uid, a.id);
        write_article_json(out, a, author, favs, is_fav, snap.tags.for_article(a.id));
        idx += 1;
    };
    format(out, "],\"articlesCount\":", snap.articles.count(), "}");
}

// 3. ZERO-SQL WRITES = TYPED DETERMINISTIC REDUCERS (SPACETIMEDB / TIGERBEETLE STYLE)
//    Comptime generates: compact WAL frame codec, VSR-lite replication apply, Z3 refinement check!
@spec::refines(ConduitModel::act_favorite)
#reducer(db = ConduitDB)
fn add_favorite(tx: linear GforkTx&, user_id: i64, slug: const u8[:]) -> bool {
    let aid = tx.articles.by_slug(slug) ? return false;
    tx.favorites.put_if_absent(user_id, aid);
    return true;
}

// 4. ZERO-SQL ANALYTICS (`GforkColumns`) = COMPTIME-FUSED SIMD `par for` OR VRAM `#gpu::kernel`!
fn region_stats(cols: const EventColumns&, t0: i64) -> RegionAgg[>..] =
    cols.filter { e => e.ts >= t0 && e.status == 200 }
        .group_by { e => e.region }
        .reduce(.{ hits: col::count(), bytes: col::sum(e.len) });
```

*(External boundary interop only: `gfork::import_sqlite(path)` ingests existing SQLite files like `ROUX_DATABASE` at startup, and optional external SQL/JSON-RPC adapters can wrap typed reducers without ever touching the hot path.)*

#### A. Acadia & Stardust Synergy: Compile-Time `#policy` RLS, Verified `#migrate`, Native ADTs, Loop-Free `#query` & Temporal `snap_as_of`

Auditing **[Acadia](https://acadia.engineering/)** (Evan Czaplicki — strongly-typed functional DB programming) and **[Stardust](https://www.stardustdb.com/)** (embedded "microlith" temporal data engine by the creators of **Datastar**) reveals four high-leverage semantic compressions that drop straight into Gfork's existing Stage-1 `#insert #run` + `sealed struct` + `enum` ADT + Z3 + `GforkCore` pipeline with **0% hot-path tax when unused**:

- **What Gfork adopts (90/10 comptime compression)**:
  1. **Mandatory / Opt-In Compile-Time Row-Level Security (`#policy`) with Symbolic Evaluation + Z3 Isolation Proof *(Acadia)***:
     - Attach `#policy(read, insert, update, delete)` directly to `#record` parameterized by a typed capability (`enum Viewer { Anon, User(i64), Admin }`).
     - Stage-1 comptime partially evaluates the policy per concrete `Viewer` branch — **capped to the ≤2–3 distinct residual classes** (`AlwaysAllow`, `AlwaysDeny`, `RowPred(uid)` parameterized by runtime `uid`, preventing role×query code-size explosion!): `Admin` folds to `true` (**0 runtime checks**), denied `Anon` folds to `false` (**short-circuits before touching storage**), and `User(uid)` lowers to 1 register compare or direct index pushdown (`by_author(uid)`).
     - **Compile-Time Shared-View Gate**: Marking an SSE query `shared_view = true` (1-render + 1-shared-Zstd-stream broadcast to 10k sockets) is a **compile error** unless `#policy` symbolically simplifies to a **viewer-independent predicate** — structurally preventing cross-tenant broadcast leaks!
     - **Beyond Acadia**: **Z3 statically proves tenant non-interference** (`row.tenant_id != viewer.tenant_id ==> !visible(viewer, row)`), making IDOR / forgotten `WHERE tenant_id = ?` bugs unrepresentable across point reads, `#reducer`s, `#view`s, and Datastar SSE streams.
  2. **Native Algebraic Data Types (`enum` ADTs) & Lifecycle State Machines in `soa` Slabs *(Acadia + Stardust)***:
     - Store tagged `enum`s (`enum ArticleState { Draft, Published(i64), Archived(u8[:]) }`) directly in `GforkRecords` `soa struct` slabs as a **1-byte dense AVX2/GPU-scannable `tag: u8[]` column** + **compact fixed-width payload (≤16 B inline; >16 B or `u8[]` stored in the cold varlen arena via 8 B `(offset, len)` handle)** — zero padding bloat, zero JSON serde, zero sparse `NULL` columns, 1:1 Stage 32D exhaustive pattern matching, and compile-time Z3 lifecycle invariants replacing Stardust's dynamic runtime schema validation.
  3. **Compiler-Verified Schema Migrations (`#migrate(from = V1, to = V2)`) *(Acadia)***:
     - Statically type-checks every field/ADT change across schema versions, **proves invariant preservation via Z3** (`V1.inv(old) ==> V2.inv(migrate(old))`), and lowers straight into `GforkCore`'s `version_fence` rolling-upgrade frames + mixed-version `V1 ↔ V2` VOPR/Jepsen drills.
  4. **Pure Loop-Free `#query` → Auto-Reactive `db.subscribe(q)` + Temporal `db.snap_as_of(lsn_or_ts)` *(Acadia + Stardust)***:
     - Restricting declarative `#query` / Eve `#match_expansion` (Stage 35B) & `GforkColumns` pipelines to loop-free relational combinators (`filter`, `map`, `join`/`intersect`, `reduce`, enforced via `effects<F>()`) makes **1+N cold-NVMe/distributed fetches unrepresentable**, guarantees **polynomial termination**, and lets Stage-1 comptime statically derive the exact **read-set `(table_mask, field_mask, key_bloom_64)`** so every `#query` automatically exposes:
       - `db.run(q, viewer)` (zero-copy read with symbolically specialized `#policy`),
       - `db.subscribe(q, viewer)` (Stardust-style auto-reactive Datastar SSE with **0% runtime read-set tracking** & `#policy` enforced),
       - `db.snap_as_of(lsn_or_ts).run(q, viewer)` (Stardust-style temporal time-travel over retained MVCC/WAL or opt-in `retention = .Window(dur)` / `.Forever` segments — historical LSNs read immutable Cold segments / WAL replay into a bounded scratch arena and **NEVER pin Hot/Warm RAM MVCC epochs**, eliminating LMDB-style long-reader bloat!),
       - `db.run_verified(q, viewer)` (optional Stage 34A BLAKE3 MMR + Dual Proof).
- **What Gfork explicitly skips (`/ponytails`)**:
  - **No SQL string generation** (Acadia targets Postgres/SQLite; Gfork compiles directly to `-O3`/PTX).
  - **No whole-language Turing-completeness restriction** (keep full Goose for `#reducer`s & systems code; restrict only declarative `#query`/`#policy`/`#view`).
  - **No open-ontology schemaless attribute maps or embedded `DUST` Lisp interpreter / C-ABI SDK codegen** (Stardust's open ontology hurts `soa` cache locality & SIMD/GPU vectorization; keep typed `#record` + optional JSON/bytes blob column for the 10% dynamic-field case).
  - **No mandatory forever-history on every table** (keep `retention` strictly opt-in per table/bucket).

##### Performance & Complexity Summary

| Feature | Default Hot-Path Overhead | Active / Opt-In Cost | Estimated LOC |
| --- | --- | --- | --- |
| **Comptime `#policy` + symbolic eval + Z3 isolation** | **0%** (public/`Admin` folds to `true`) | **0–1 compare** or index pushdown (denied roles short-circuit before DB I/O) | ~180–250 LOC Stage-1 `#insert #run` + Z3 check |
| **Loop-free `#query` static read-set → `db.subscribe(q)`** | **0%** (read-set bitmask computed at compile time) | **1 bitwise `&`** on 64-bit `CommitNotice` per WAL commit | ~150–200 LOC pure-stdlib comptime |
| **Verified `#migrate(V1 -> V2)` + Z3 invariant proof** | **0%** (runs only on `version_fence` upgrade) | Linear segment upgrade / lazy online rewrite | ~150 LOC comptime + VOPR mixed-version hook |
| **Temporal `snap_as_of(lsn_or_ts)`** | **0%** (default tables GC normally; works within WAL window or opt-in `retention`) | Same MVCC read speed (or 1-IOPS cold segment lookup) | ~120 LOC over existing MVCC + WAL/MMR |

### 3.4 The Three Focused Engines (Maximum Speed, Minimum Complexity)

#### Engine 1: `GforkKV` (Strict-Serializable Transactional KV — First Real-Jepsen Gate)
- **Use case**: Configuration stores, session/token stores, metadata catalogs, distributed locks, outboxes, queues.
- **Physical layout**: In-memory SwissTable (`stdlib/dictionary.goose`) or sorted memtable + immutable CRC32C SST segments + `GforkCore` group-commit WAL + multi-key OCC/SSI transaction commit.
- **Why first**: Tiny surface (`get`, `put`, `del`, `scan`, `tx_commit`) → fastest path to prove `GforkCore` passes **both in-house VOPR/Elle AND real external Jepsen (with partitions, `SIGKILL`, torn disks, clock skew) with 100% green flags!**

#### Engine 2: `GforkRecords` (Metal-Speed Typed OLTP Records — Conduit Showdown vs SQLite)
- **Use case**: High-throughput OLTP web backends, APIs, ledgers, RealWorld Conduit (`users`, `articles`, `tags`, `favorites`, `comments`).
- **Physical layout**:
  - Compile-time schema (`#record` struct definitions + `#pk` / `#unique` / `#index` comptime attributes → `#insert #run` generates zero-overhead typed accessors & secondary index maintenance!).
  - **Hot/Cold `soa struct` record slabs** + separate **cold varlen blob arena** (keeps hot list columns like `slug`, `title`, `description`, `author_id`, `created_at`, `fav_count`, `tag_bits` tightly packed in L1/L2 while isolating multi-KB `body` blobs; zero-copy `const u8[:]` views straight into `json::format_string(out, ...)` — **0 SQL parsing, 0 B-tree page copies, 0 FFI!**).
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

## 5.5 Synergy & Dogfooding: Content-Addressed Goose Codebase in `GforkKV` (Blood + Unison Path → Distributed Computing)

Once `GforkKV` and `GforkRecords` exist, **the single highest-leverage dogfooding win is storing Goose's own semantic codebase, build cache, and proof artifacts inside `GforkKV`**, fusing **Blood**'s BLAKE3-256 content-addressed store + **Unison**'s distributed code-by-hash execution with `gfork`'s existing toolchain:

1. **One ACID Content-Addressed Store Replacing 6 Ad-Hoc Caches**:
   - Today `gfork` scatters artifacts across 6 filesystem directories (`build/obj/`, `checkcache/`, `z3cache/`, `tla_cache/`, `dev/`, `checkckpt/`).
   - Storing normalized, alpha-renamed AST definitions + dependency hashes (keyed by **BLAKE3-256**) + compiled shard `.o`/PTX binaries + Z3/Spacer/`@spec` verdicts inside **`GforkKV`** gives:
     - **Zero-cost refactoring**: renaming a local variable, reformatting, or moving a function across `.goose` files preserves its BLAKE3-256 hash → **0 recompiles, 0 Z3 re-proofs, 0 BFS re-runs!**
     - **Crash-safe, single-writer multi-process sharing**: `ResidentDevSession` owns all `O_DIRECT` writes and serves `goose build` / `goose lsp` via a lock-free read-only shared-memory Warm MVCC ring + UDS/named-pipe write RPC (with exclusive OS file-lock fallback for cold standalone CLI runs — zero dual-writer corruption and zero torn cache entries).
     - **Normal `.goose` files stay the git source of truth** (zero Unison-style git friction; `GforkKV` is the live semantic index & build/proof fabric!).
2. **Direct Launchpad into Distributed Computing (Unison + Rama Style)**:
   - Because `GforkCore` already has **content-addressed BLAKE3 chunks + VSR replication + `io_ring` networking**, AND `src/purity.h` already tracks exact side effects (`effects<F>()`), shipping any pure/effect-checked Goose computation across a cluster becomes trivial:
     - **Send a 32-byte BLAKE3 function hash + typed args** (zero serialization boilerplate, zero Docker image push!).
     - The remote worker looks up the hash in its local `GforkKV` store (fetching any missing transitive dependency hashes on demand in 1 round-trip), compiles/caches it natively (`--release` / PTX / WASI), and executes!
   - **Immediate Payoffs**:
     - **Distributed `#check` & Verification Farms**: Fan out trillion-state BFS partitions or 100k-seed VOPR campaigns across a LAN cluster of GPUs/CPUs by hash!
     - **Distributed `GforkColumns` Analytics**: Push fused filter+aggregate closures directly to the storage nodes holding the target 64 KiB BLAKE3 columnar segments (true compute-to-data co-location)!
     - **Distributed Shared Build/Proof Cache & Verifiable Transparency Ledger**: Team/CI machines replicate their `GforkKV` semantic cache seamlessly; enabling Stage 34A's opt-in `#tamper_evident` BLAKE3 MMR + Dual Proof turns the shared cache into a cryptographic **build & verification transparency log** — any CI runner or downstream consumer can verify in $O(\log N)$ (~1–3 µs, without re-running Z3) that a cached `.o`/PTX binary, `--verdict`, or `--audit` attestation came from an untampered append-only build history, while Acadia-style `#policy` enforces multi-tenant cache isolation (public stdlib proofs shared, private repo ASTs isolated) and Stardust-style `snap_as_of(lsn)` enables instant *"diff AST & Z3 proofs between builds `L1` and `L2`"*!

---

## 6. Open Risks & Honest Engineering Tradeoffs (`/ponytails` Reality Check)

1. **Split > Hybrid Until Proven Otherwise**: Keeping `GforkKV`, `GforkRecords`, and `GforkColumns` separate over one verified `GforkCore` guarantees zero OLTP latency tax and dramatically smaller state spaces for Z3/BFS/Jepsen. Only the async WAL→Columnar CDC bridge couples them, and strictly off the critical write path.
2. **PCIe Break-Even**: GPU execution wins ONLY when columnar segments remain **VRAM-resident** (>256k hot rows) or GPU BFS seen-tables/frontiers stay in VRAM. Small OLTP queries stay strictly on CPU.
3. **Real Jepsen Discipline**: Passing in-house VOPR is necessary, not sufficient — real Linux `O_DIRECT` alignment, directory `fsync` on file creation/rename, and TCP half-open sockets must be validated in the real Podman/WSL2 Jepsen/Elle harness before claiming Jepsen green flags.
4. **Tamper-Evident History vs. Compaction**: Keeping cryptographic tamper-evidence strictly opt-in (`#tamper_evident`) at the sealed-segment + group-commit-batch level preserves **0% default overhead** and **<1–2% opt-in write overhead**; forcing immudb-style mandatory append-only `TBtree` indexing for all tables would destroy OLTP throughput (3–10× write amp) and is explicitly rejected unless a table opts into `retention = .Forever`.
5. **Typed ADTs & Pure `#query` vs. Dynamic Ontologies / Whole-Language Restrictions**: Adopting Acadia's symbolically evaluated `#policy`, verified `#migrate`, and loop-free `#query` alongside Stardust's auto-reactive `db.subscribe(q)` and opt-in `snap_as_of` delivers zero-cost security, 1+N prevention, and time-travel without adopting Stardust's schemaless open-ontology map overhead or restricting general Goose systems code.

For phased execution, exit gates, and carry-over tracking from Phases 0–30, see **[followup_plan_phases31_plus.md](followup_plan_phases31_plus.md)**.
