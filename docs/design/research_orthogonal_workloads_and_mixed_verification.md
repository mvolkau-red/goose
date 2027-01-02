# Research & Design Note: Orthogonal Real-World Workloads, Mixed-Contention Architecture & Bare-Metal Zen 2 Proofs (`X1–X6`)

> **Date**: `2026-12-24` · **Baseline**: Post-Phase 51 (`HEAD f5503d0e`, post-consistency pass `future_plan_phases52_plus.md`) · **Hardware Proof**: Bare-metal Hetzner 2-vCPU AMD Zen 2 (`EPYC-Rome`, Linux 6.8, Clang 18, AVX2, real `/dev/sda1` `ext4` SSD, `100%` anti-DCE & exact parity verified).
> **Governing Guardrails**: **`0` C++ · `0` C (pure Goose `CP-207` / `53B`) · `0` new `stdlib/` files (`-4` planned in `53A`) · `0` new keywords (`45` total) · `+0` lines in [`docs/agents.md`](../agents.md) (`101/110`) · `0.0%` Dragrace tax**.

---

## 1. The Crux: Factoring 10 Industry Workloads into 5 Orthogonal Primitives (`P1–P5`)

Rather than building 10 Franken-DB vertical clones (Cassandra, MongoDB, InfluxDB, Neo4j, immudb, Kafka, Redis PubSub, CDN — permanently banned in [`docs/gfork_capability_matrix.md`](../gfork_capability_matrix.md) §4), a 3-Spectre line-verified audit of `stdlib/`, `packages/`, `examples/`, `bench/`, and `docs/` factored all 10 real-world workloads (CQRS, Read/Write Replication, Reactive Push Views, Wide-Column, Big JSON Updates, Time-Series, Property/Dynamic Graphs, immudb Tamper-Evidence, Video/Media Streaming, and 1M+ Event Flows) onto **5 orthogonal axes**:

| Axis | Orthogonal Primitive | Composable Core Mechanism |
| :---: | :--- | :--- |
| **`P1`** | **Linearizable Log + Tiered Extent Store** | ONE `GforkCore` WAL + `OP_DELTA=4` + `OP_RANGE_DEL=5` + sorted/temporal `O_DIRECT` Cold extents (`min_key`/`max_key`/`min_ts`/`max_ts`/`max_expire_ts`) + **decoupled out-of-band bulk blob extents (`>64 KiB`)**. |
| **`P2`** | **Deterministic SM + Single-Tail Fan-Out + DBSP** | `#sm::machine` + ONE `"GWAL"` `SharedPage<u8>` fan-out (`WalLearner` / S3 sequential tail) + delta-emitting DBSP `#view` (grouped/sliding/late-retract windows + durable checkpoints). |
| **`P3`** | **Physical Index & Codec Algebra** | `PAC` (`CP-205`) + **Binary JSONB + Dynamic Shredding (`<=64` cols/RG)** + **Hot Delta + Dual Fwd/Rev CSR** + **`FastLanes` + 64-bit DoD + `ALPrd f64`**. |
| **`P4`** | **Cryptographic & Multi-Tenant Envelope** | Universal opt-in **`CompactMmr` (`1,736 B` fixed RAM)** in `GforkCore` + Cold MMR extent + epoch `state_root` + `.note.gfork.cert` (**Proof-Carrying Verifiable DB**) + `#policy` + per-tenant `DrrScheduler` / per-slot `CreditWindow`. |
| **`P5`** | **Zero-Copy Streaming & Coalescing Transport** | **`KeyedDeltaRing`** (`SharedPage<u8>` keyframe+delta ring unifying CMAF live video, persistent Zstd/Brotli SSE, DBSP checkpoints & S3-DR) + **Z-Set additive backpressure coalescing** + streaming `206 Range` / `SharedPage` HTTP body. |

---

## 2. Line-Verified Live `C0` Seams & "Simulation Mirage" Holes Uncovered (`HEAD f5503d0e`)

1. **`stdlib/web_rt.goose` ("Island Primitives" + Global Starvation)**: `CONN_SSE=1`/`CONN_WS=2` (`:19-20`), `GforkReadReplica`, `gfork_writer_step`, and `ws_fanout_shared_page` (`:376-717`) are **never called** inside `serve_worker_proactor` (`:1804-2474`) or `serve_worker_tls` (`:2496-3181`); `EV_WAKE` is never drained; `ctx.pending_wr` polls `sqlite::WriteAck` only (`:2300,3056`); `push_credit=64` (`:1858,685`) is **global** across all subscribers on a core (1 slow tab starves every healthy tab!).
2. **`bench/gfork_kv/gfork_node.goose` (5 Live Walls — Deduped with `53B` `CP-203r`)**: `:1316` forces `workers=1` on disk/TLS/VSR while `:1126-1138` runs blocking `tcp::recv` VSR peer RPC inside the single `io_ring` loop; `:805-819` **never calls `vsr_read_index_ready`** (silent stale reads on partitioned primaries!); `:667` / `gfork_wire.goose:536` **skips `WIRE_FLAG_EXT`** (`min_lsn`, `tenant_id`); `:205-264` suffers a **VSR 2× write-amp / 3-fsync regression** (re-committing via `kv_batch_commit` after `_vsr/op`+`_vsr/meta`!); `:1191` hardcodes `tamper_evident: false` with 0 wire proof opcodes and unwired `DrrScheduler`.
3. **`packages/gfork_cluster/learner.goose:186-199` (Live LSN Divergence Bug)**: `learner_apply_kv_op` skips `tid>=61` and writes to local `kv.global_lsn` instead of mirroring `lr.applied_lsn` → `learner.lsn < primary.lsn` permanently, breaking `ClusterClient::cluster_read_hedged` RYW!
4. **`stdlib/gfork_kv.goose:3553-3604` (`kv_put_large` 3× Catastrophe)**: (a) 1 synchronous WAL `fdatasync` per 64 KiB chunk (50 MiB = 801 fsyncs!), (b) **leaks ALL old-generation `_blob/` chunks forever on overwrite**, (c) `kv_get_large` materializes the full blob in RAM (50 × 50 MiB = 2.5 GiB OOM!), while `web_rt` caps `TxBuf` at `256 KiB` with no HTTP `206 Range`.
5. **`stdlib/gfork_core.goose:946,1423`**: All workers append to **one shared `c.w_arena`** despite `#align(128)` ring pointers (kills lock-free multi-core ingestion!).
6. **`stdlib/gfork_views.goose:1067,723` & `docs/gfork_capability_matrix.md:21`**: Bans `window_ms + group_by`, hard-drops late events instead of emitting Z-set retractions, rejects non-`Codec.Plain` in `col_group_apply_rg`, and `matrix.md:21` claims `TDigest` (not implemented yet!).
7. **`packages/gfork_cluster/merkle_log.goose:209` & `stdlib/gfork_columns.goose:4237`**: `MerkleLog.nodes` + `kv.leaf_dig` leaks **`96 B/write` in RAM forever**, `gfork_columns` copy-pasted proof-less `RgCompactMmr` due to Cone-0→Cone-1 inversion, and `kv_get_verified` proves log inclusion only (not latest-state completeness).
8. **Verification Mirage**: `examples/` (`live_auction`, `live_grid`, `demo1..4`) run on single-threaded `SimBlockDev`/`SimS3`; `dual_vopr.goose:232` `RealOsEnv::env_maybe_restart` never kills any process (`restarts_cnt += 1`); `SimPosixFs` is unwired from `GforkCore`; zero `bench/` harnesses invoke `prof::OpenLoopPacer` + `hdr_record_co`.

---

## 3. Bare-Metal Hetzner Zen 2 Scorecard (`X1–X6`, Anti-DCE & `100%` Exact Parity Verified)

| Exp | Workload & Hardware Test | Bare-Metal Zen 2 Result | Parity | Verdict & Fold |
| :---: | :--- | :--- | :---: | :--- |
| **`X1`** | **1-Core Fused (`gfork_node:1316`) vs 2-Core Split (`Core 0` Proactor/25k Reads + `Core 1` `O_DIRECT` WAL 5k TPS)**, CO-corrected open-loop (`n=37,500`) | **1-Core Fused**: `p50=0.2 µs`, `p99=1,679.7 µs`, `p99.9=7,683.4 µs`, `max=9.14 ms`.<br>**2-Core Split**: `p50=0.1 µs`, **`p99=1.3 µs` (`1,283×` lower!)**, **`p99.9=60.1 µs` (`127.8×` lower!)**, `max=162 µs`. | **EXACT** | **PROVED → `53B` (`CP-203r` deduped!)** |
| **`X2`** | **Big JSON (`413–512 KiB`, `500` keys) — 3 Patterns**: (a) 2 random paths (`noinline` anti-DCE), (b) 1-field `ext4` `O_DIRECT` update, (c) `100k` drifting telemetry events | **(a) Read 2/500 paths**: RawText `114.33 µs` → **Binary JSONB `0.033 µs` (`3,450×` faster!)**.<br>**(b) 1-field `ext4` update**: Full `OP_PUT` `57.1 ms` (`21.0 MB`) → **`OP_DELTA` Patch `27.3 ms` (`0.16 MB` = `2.09×` faster, `128×` WA cut!)**.<br>**(c) Dynamic Shredding**: Raw NDJSON `7.81 ms` → **Shredded AVX2 `0.0247 ms` (`316.3×` faster!)**. | **EXACT** (3/3) | **PROVED → `52C` (`CP-207`)** |
| **`X3`** | **Media/Video**: (a) `16 MiB` clip on `ext4` `O_DIRECT` (`kv_put_large` 257 fsyncs vs OOB extent 2 fsyncs), (b) Linux 6.8 `io_uring` `64 KiB` CMAF `SEND` vs `SEND_ZC` (`512 MiB` loopback) | **(a) Persist**: `kv_put_large` `179.7 ms` (`89 MB/s`) → **OOB Extent `14.7 ms` (`1,086 MB/s` = `12.2×` faster!)**.<br>**(b) Egress (`QD=1` loopback)**: `IORING_OP_SEND = 3.40 GB/s` vs **`IORING_OP_SEND_ZC = 2.79 GB/s` (`0.82×`!)**. | **EXACT** | **SPLIT + CALIBRATED**: OOB Blob Extent → `52C`; gate `SEND_ZC` strictly to real NIC DMA + `QD>=8` (`>=64 KiB`) in `CP-208`! |
| **`X4`** | **Reactive DBSP Push Router** (`2,000` subs: `1,900` fast + `100` slow, `100k` Zipfian Z-set deltas) | **Global `push_credit=64` (`web_rt:1858`)**: **`60,524` healthy deliveries starved!**<br>**Per-slot + Evict (`sse:653`)**: `0` healthy starved, **`3,028` slow evictions**.<br>**Per-slot + Z-Set Coalescing**: **`0` starved, `0` evictions**, `99,853` deltas folded in `4.7 ms`! | **EXACT** (`100%`) | **PROVED → `52C` (`CP-207`)** |
| **`X5`** | **(a) Dynamic `Delta + Dual Fwd/Rev CSR` Graph (`100k` V, `1M` E)** + **(b) TS `4M` ns timestamps 64-bit DoD** | **(a1) 1-Edge Insert**: Full CSR rebuild `2,676.5 µs` → **Hot Delta+CSR `0.006 µs` (`425,254×`!)**.<br>**(a2) Reverse Caller**: `raw_edges` scan (`ppr_graph:367`) `388.2 µs` → **Dual Rev-CSR+Delta `0.007 µs` (`58,060×`!)**.<br>**(b) TS 64-bit DoD (`32 MB`)**: **`4.00 MB` (`8.00×`, `1.00 B/pt`), `4.77 GB/s` enc / `2.04 GB/s` dec!** | **EXACT** (3/3) | **PROVED → `52C` (`CP-207`)** |
| **`X6`** | **Universal `GforkCore` `CompactMmr` (`immudb`)** — warm interleaved `102.4k` durable ops (`batch=256`), anti-DCE 18-hop verify, 1-bit tamper mutant | **RAM**: **`1,736 B` FIXED** vs `19.2 MB` in-RAM `MerkleLog` (**`11,060×` RAM cut!**).<br>**18-hop Verify**: **`0.53 µs` (`530 ns`!)** · **1-bit Tamper**: **`100%` CAUGHT**.<br>**Silicon Catch**: Synchronous 2nd `O_DIRECT pwrite(fdM)` added **`+55.55%` tax** (`113.1 → 176.0 ms`) while CPU hashing itself was `<5%`! | **EXACT** | **PROVED + CRITICAL SPLIT → `52C`**: Flush MMR nodes ONLY on **Cold flush / same-WAL write** (ZERO 2nd sync `pwrite`!) |

---

## 4. Two Hidden Isomorphisms & Permanently KILLED Tarpits

- **Isomorphism 1 — `KeyedDeltaRing` (`SharedPage<u8>`)**: Live CMAF video (`init.mp4` + IDR + P-chunks), persistent Zstd/Brotli SSE late-joiner keyframes, DBSP `#view` checkpoints + WAL deltas, and S3-DR sequential WAL tailing are ALL `(EpochBaseKeyFrame, MonotonicDeltaSeq<SharedPage<u8>>, BoundedCursor -> ZSetCoalesce | ResyncToNextKeyFrame)`.
- **Isomorphism 2 — DBSP Z-Set Addition ≡ Loss-Free Backpressure Coalescing**: Because Gfork already Z3-proved Abelian group laws `(Z, +, 0, -)` (`gfork_views.goose:29-71`), conflating missed updates for slow mobile/SSE clients is literally Z-set addition (`Δ1 + Δ2`, self-cancelling `+1 + -1 = 0`).
- **Permanently KILLED**:
  1. ❌ Separate synchronous `O_DIRECT` MMR file write on the OLTP commit path (`X6`: `+55.55%` tax — flush MMR nodes on Cold flush / same-WAL only!).
  2. ❌ `IORING_OP_SEND_ZC` on loopback or `QD=1` (`X3b`: `0.82×` regression — gate strictly to real NIC DMA + pipelined `QD>=8` + `>=64 KiB`!).
  3. ❌ Bulk media/blobs (`>64 KiB`) inside the OLTP WAL (`X3a`: `12.2×` slower, `257–801` fsyncs, RAM OOM!).
  4. ❌ Global worker-wide `push_credit` (`X4`: `60,524` healthy subscriber drops — strictly per-slot `CreditWindow` + Z-set coalescing!).
  5. ❌ Unbounded dynamic JSON column promotion (hard-cap `<=64` shredded cols/RG + residual `ColType.Jsonb`), CQL/PromQL/Cypher/JSONPath query parsers, Cassandra gossip/hinted-handoff, full in-RAM `MerkleLog` (`96 B/write` leak), and Gorilla/Chimp replacing AVX2 `ALP`+`ALPrd`.
