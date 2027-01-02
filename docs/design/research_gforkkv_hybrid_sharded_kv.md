# Research: `GforkKV` — Formally Verified Share-Nothing Hybrid-Log Sharded KV Store (In-Memory ↔ NVMe, Multi-VSR HA/DR & Native Streaming Pub/Sub)

> **Date**: 2026-12-14  
> **Companion Blueprints**: [GforkCore & Verified Storage](research_gforkdb_verified_storage_and_jepsen_at_home.md) · [Reactive DB, Datastar CQRS & Unified WAL Streams](research_reactive_db_cqrs_and_wal_streams.md) · [Unified Zero-Overhead Pattern Matching](research_unified_zero_overhead_pattern_matching.md) · [Phases 31–36 Roadmap](followup_plan_phases31_plus.md)  
> **Performance Tracker**: [Master Benchmark Ledger](../benchmarks.md)

---

## 1. Objective: Marrying In-Memory Speed, NVMe Scale, Strict ACID/DR & Native Streaming

Most KV systems force an ugly choice between **blazing in-memory caches** (Garnet/FASTER, Dragonfly, Valkey — weak multi-key ACID & no formal proofs), **embedded NVMe stores** (LMDB/MDBX `mmap` stalls > RAM, RocksDB compaction tail spikes, LeanStore unverified pointer-swizzling complexity), **distributed ACID stores** (FoundationDB, TiKV — heavy multi-process ops), and **streaming brokers** (NATS JetStream — no multi-key ACID, lower raw KV throughput).

`GforkKV` fuses the **five highest-leverage architectural winners** directly onto `GforkCore` and Gfork's existing primitives (`io_ring`, 5–9 B/slot `soa` SwissTable, Stage 32D `#bits` + O(1) prefix-trie `StrPat`, Z3/BCE, `@spec` + GPU Exact BFS, VOPR + real Podman Jepsen/Elle):

1. **FASTER + WiscKey + Aerospike**: 3-zone **Hybrid Log** (Hot Mutable RAM → Warm Read-Only RAM → Cold `O_DIRECT` NVMe BLAKE3 segments) + compact `soa` SwissTable key index (**10–30 ns** hot embedded reads; **1-IOPS** cold NVMe reads; **5–10×** lower write amplification than LSM-trees; **zero `mmap` page-fault stalls**).
2. **Dragonfly + ScyllaDB**: **Share-nothing thread-per-core Virtual Shards** (`64–256` shards, each owning a dedicated `SINGLE_ISSUER` `io_ring`, 0 cross-core mutexes).
3. **TigerBeetle + FoundationDB**: **Multi-VSR clock-independent 3–5 replica consensus** per shard group, `O_DIRECT` + parent-dir `fsync`, continuous checksum scrubbing, **BLAKE3-256 online incremental snapshots + PITR DR**, strict serializability proved in VOPR & real external Jepsen/Elle.
4. **FoundationDB 8.0 CDC + NATS JetStream**: Unified WAL Watch (`kv.watch("orders/${region}/${id}", from_lsn)` via Stage 32D prefix-trie `StrPat`), durable named `_cursors/<group>` pinning GC retention (**0 dual-write bugs**), and non-voting **WAL Learner replicas** for horizontal read & SSE/pub-sub fan-out.
5. **Dual-Mode Interface**: **Zero-copy in-process MVCC views** (`const u8[:]`, 0 sockets/serde) AND **pipelined `#bits` binary wire protocol + thin optional RESP3 front-end** (enabling direct `memtier_benchmark` / `redis-benchmark` comparison against Valkey, Dragonfly, Garnet, and NATS JetStream!).

---

## 2. Competitive Landscape Matrix

| Engine | Memory ↔ Storage Marriage | Concurrency & I/O | Peak Speed (Ref.) | Durability / ACID / HA | Streaming / Pub-Sub | Formal Proof / Jepsen | Key Blind Spot |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **Microsoft Garnet (FASTER)** | 3-Zone Hybrid Log (RAM → NVMe) + cache-line hash index | Multi-threaded epoch reclamation | **20M+ ops/s** (P16 GET), ~3M P1 | Async AOF / checkpoint | Redis Pub/Sub | None | Weak multi-key ACID; .NET runtime/GC; not Jepsen strict-serializable |
| **Dragonfly** | DashTable (SwissTable-like) + forkless COW snapshots | Thread-per-core share-nothing + `io_uring` fibers | **9–15M ops/s** (P16), ~3M P1 | Snapshots / replication | Redis Pub/Sub / Streams | None | RAM-bound (no NVMe cold tier); no strict-serializable consensus |
| **Aerospike** | Hybrid Memory Arch (DRAM index + raw NVMe blocks) | Multi-threaded direct block I/O | Millions ops/s, <1 ms p99 NVMe | Sync partition replication | External CDC connector | Strong consistency mode | No general multi-key strict-serializable tx; complex ops |
| **LeanStore / Umbra** | Pointer-swizzled B-Tree / `vmcache` over `O_DIRECT` | Decentralized latch coupling | Near-RAM hot; saturates NVMe cold | Local ACID WAL | None | None | Complex eviction/unswizzling; single-node |
| **LMDB / MDBX** | CoW B+Tree over OS `mmap` | Zero-copy MVCC reads, 1 writer | **10M+ local reads/s** (≤ RAM) | Local ACID | None | None | OS page-fault & TLB shootdown stalls > RAM (*CIDR 2022*); single-node |
| **RocksDB / WiscKey** | LSM-Tree (+ WiscKey key/value separation) | Block cache + compaction threads | High sequential ingest | Local WAL + SSTs | External Debezium | None | Multi-level read amp & compaction p99 tail spikes |
| **TigerBeetle** | Static-RAM LSM forest + `O_DIRECT` `io_uring` | Deterministic single-thread/shard | **1M+ durable TPS** | **VSR**, scrub, strict serializable | CDC stream | **VOPR** | Financial ledger schema only |
| **FoundationDB (8.0)** | Range-sharded ordered KV | Flow simulation + Paxos/OCC | Hundreds of k–1M+ distributed ACID | **Strict serializability**, full DR | **Native CDC & Watches** | **Flow DST** | Heavy multi-process ops; hot-key OCC conflicts |
| **NATS JetStream KV** | Raft append-only log streams | Go goroutines | Hundreds of k ops/s | Raft per stream | **Native** pub/sub + watch | Jepsen tested | No multi-key ACID; lower raw KV speed |
| **`GforkKV`** | **3-Zone Hybrid Log** + **`soa` SwissTable / optional `#ordered` ART** + **1-IOPS `O_DIRECT` NVMe** | **Thread-per-core share-nothing `io_ring`** (`SINGLE_ISSUER`) + `mput`/`mget` | **10–30 ns embedded; 1–4M+ net ops/s (4–8c); 1-IOPS cold NVMe** | **Multi-VSR**, `O_DIRECT`, A/B SB, scrub, **BLAKE3 PITR DR**, strict serializable | **Native WAL Watch, `StrPat` Pub/Sub & Durable Cursors** | **`@spec` + Z3 Spacer + GPU Exact BFS + VOPR + Real Jepsen/Elle** | Durable `fdatasync` path trades peak volatile-RAM cache numbers for 0 data loss (opt-in `Volatile`/`AsyncWal` mode closes cache gap) |

---

## 3. Core Architecture & Formal Proofs

### 3.1 The 3-Zone Hybrid Log (Why Eviction Is Both Blazing Fast & Trivially Provable)
```text
[ Cold NVMe: Immutable 64 KiB–4 MiB BLAKE3 Segments (O_DIRECT, 1-IOPS read) ]
        ▲  async io_ring flush when RAM > budget
[ Warm RAM: Immutable Read-Only Ring (0-lock, 0-copy MVCC `const u8[:]`)   ]
        ▲  sealed deterministically at segment boundary
[ Hot RAM:  Mutable Tail + Group-Commit WAL (per-shard, 0 mutexes!)        ]
```
- **Hot index (`stdlib/dictionary.goose` `soa` SwissTable)**: 16-byte compact slot `(hash_tag, seg_id, offset, len)` points straight into Hot/Warm RAM or Cold NVMe. For billion-key datasets exceeding RAM index capacity, cold index entries spill to immutable sorted SST blocks guarded by 10-bit Ribbon/Bloom filters.
- **Optional `#ordered` range-scan index**: Compact ART/B-tree over keys pointing into the exact same Hybrid Log (zero value duplication!).
- **Formal Safety (`gfork_hybrid_log.tla`)**: Unlike pointer-swizzling trees, Hybrid Log eviction only advances 3 monotonic watermarks (`flushed_lsn <= head_lsn <= readonly_lsn <= tail_lsn`) gated by short-lived lock-free MVCC epoch pinning — proved safe against use-after-eviction and torn reads in milliseconds by Z3 `--tla-prove` + GPU Exact BFS (`--exact`), AND explicitly proves that historical `snap_as_of(old_lsn)` readers read immutable Cold segments without ever pinning Hot/Warm RAM epochs (preventing LMDB-style long-reader RAM bloat!).

### 3.2 Share-Nothing Virtual Shards, Multi-VSR, Durable-Intent 2PC & Durability Dials
- **Single-Group Default → Virtual Shards (`64–256` slots)**: Single-group databases (90% default: `GforkRecords`, Conduit, `gfork_dash`, compiler cache) use **1 scalar monotonic `lsn: u64`**. Scale-out `GforkKV` pins `64–256` Virtual Shards to dedicated CPU cores with private `SINGLE_ISSUER` `io_ring`s and per-shard `(shard_id, shard_lsn)` + monotone logical `commit_ts` (pure Lamport/HLC max-update on message receipt — zero wall-clock reliance for safety!).
- **Crash-Safe Cross-Shard ACID (`gfork_2pc.tla`)**: Cross-shard multi-key transactions use a **VSR-replicated 2PC Coordinator Intent Record** (`TxIntent(tx_id, participants, commit_ts)` durably committed to the coordinator shard's VSR group *before* preparing participants) so on coordinator crash any participant deterministically resolves commit/abort from the coordinator's VSR group — **zero indefinite prepared locks!**
- **Online Rebalancing & Learner Nodes**: Shard migration ships deduplicated immutable 64 KiB BLAKE3 segments + WAL tail; non-voting WAL Learner nodes scale reads & pub-sub/SSE horizontally with **0% write-quorum latency tax**.
- **90/10 Durability Dials**:
  - `Durability::QuorumSync` *(90% DB default)*: `O_DIRECT` + group-commit `fdatasync` + VSR-lite quorum ack (**0 lost acked writes**, Jepsen/Elle strict serializability).
  - `Durability::AsyncWal` / `Durability::Volatile` *(10% cache opt-in)*: Same engine & pub/sub API without sync wait — lets `GforkKV` compete head-to-head with Valkey/Dragonfly/Garnet on pure cache/session workloads!

---

## 4. Five Real, Non-Toy Dogfood Workloads (Zero Toy Demos!)

Every dogfood target below solves a real production/engineering problem *already inside Gfork* and stress-tests a different axis of `GforkKV`:

| # | Real Dogfood Workload | Already In Repo / Phase | What It Stress-Tests (No Toying!) | What It Replaces |
| --- | --- | --- | --- | --- |
| **1** | **Goose Compiler, LSP & Proof Semantic Store** | Phase 36A (`src/`, `goose lsp`, `ResidentDevSession`) | **Embedded 3-Zone Hybrid Log + In-Process WAL Watch**: Hot BLAKE3 ASTs & Z3 verdicts stay in RAM (`10–30 ns` for `<1 ms` LSP badges), cold `.o`/PTX binaries spill seamlessly to NVMe (1-IOPS read), and `goose lsp` / dev daemon subscribe live to AST changes — exercised on **every single compile**! | 6 ad-hoc filesystem cache dirs (`build/obj/`, `checkcache/`, `z3cache/`, `tla_cache/`, `dev/`, `checkckpt/`) |
| **2** | **Fourneau Auth/Sessions, Rate-Limiter, Edge Cache & Live SSE Outbox** | Phase 34B/C (`bench/fourneau/server.goose`, `examples/live_auction.goose`, `examples/live_grid.goose`) | **Dual Durability + Pattern Pub/Sub + Named Cursors**: `QuorumSync` for sessions, JWT revocation & `_cursors/settlement` transactional outbox; `Volatile`/`AsyncWal` for hot response caching & token-bucket rate limiting; `kv.watch` driving 10k+ Datastar fat-morph SSE tabs! | External Redis / Valkey + NATS JetStream + Debezium |
| **3** | **Out-of-Core Exact BFS & Multi-Hour VOPR Checkpoint Store** | Phase 34B (`stdlib/gpu_bfs.goose`, `tools/tla/`, `comptime::checkpoint_dir()`) | **Larger-Than-RAM Hybrid Log Spill + Crash-Resumable Checkpoints**: Replaces ad-hoc flat spill files in billion/trillion-state GPU/CPU exact model checking and overnight VOPR campaigns with checksummed, crash-safe NVMe spillover! | Ad-hoc flat spill files & unchecksummed checkpoint dirs |
| **4** | **Self-Hosted VOPR / Jepsen Chaos Mission Control** | Phase 34B (`tools/gfork_dash.goose`) | **Multi-VSR 3–5 Node HA, Live Failover & Total-Cluster-Annihilation PITR DR**: Runs on a real 3–5 node `GforkKV` cluster under live `SIGKILL`, `iptables` partitions, bit-flips, and full disk wipe + BLAKE3 restore while streaming live Elle/Porcupine verdicts via `Last-Event-ID`! | External dashboard/monitoring stack |
| **5** | **Head-to-Head Industry Benchmark Suite (`bench/gfork_kv/`)** | Phase 34B (`stdlib/prof.goose --baseline`) | **Two Brutal Real Comparisons**:<br>A. **Embedded YCSB-A/B/C/D** (working set ≤ RAM **and** 4× > RAM!) vs **LMDB/MDBX**, **RocksDB**, & **SQLite**.<br>B. **Networked `memtier_benchmark` (P1 & P16)** via `#bits` wire + thin RESP3 vs **Valkey**, **Dragonfly**, **Garnet**, & **NATS JetStream KV** (both `Volatile` cache and `QuorumSync` durable+watch!). | Proves concrete `×` win/loss factors published in [docs/benchmarks.md](../benchmarks.md) & PR #1 |

---

## 5. Phased Delivery & Wins / Cost Summary

| Stage | Addition to `GforkKV` | Wins | Cost |
| --- | --- | --- | --- |
| **Stage 34A** | `GforkCore` 3-Zone Hybrid Log (`flushed <= head <= ro <= tail`, `O_DIRECT` BLAKE3 segments, `gfork_hybrid_log.tla` proof) + Virtual Shard framing (`io_ring` `SINGLE_ISSUER`) | Seamless RAM↔NVMe without `mmap` page-fault stalls or pointer-swizzling complexity; 1-IOPS cold reads; 5–10× lower write amp than LSM | ~350 LOC in `GforkCore` + ~100-line `@spec` model |
| **Stage 34B** | Share-nothing `GforkKV` (`soa` SwissTable + optional `#ordered` index + `Durability::{QuorumSync,AsyncWal,Volatile}` + Multi-VSR sharding + `StrPat` WAL watch/cursors + thin RESP3 front-end + `bench/gfork_kv/` vs LMDB/RocksDB/Valkey/Dragonfly/NATS + real Podman Jepsen & PITR DR drills + `tools/gfork_dash.goose` + `gpu_bfs`/`comptime` checkpoint dogfood) | Beats LMDB > RAM & RocksDB on p99/read-amp; rivals Valkey/Dragonfly in cache mode while passing **real Jepsen/Elle green flags** & replacing NATS JetStream KV in 1 binary | ~700 LOC core + ~150 LOC RESP3 adapter + Podman benchmark harness |
| **Stage 35B / 36A** | Non-voting WAL Learner fan-out + `goose` compiler/LSP/proof store dogfooding embedded `GforkKV` Hybrid Log daily | Replaces 6 ad-hoc compiler caches with 1 crash-safe RAM↔NVMe reactive store (`10–30 ns` hot LSP lookups, 0 recompiles on rename/move) | ~180 LOC learner tailer + compiler cache wiring |
