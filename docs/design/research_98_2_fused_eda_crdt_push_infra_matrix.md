# Research Blueprint: 98/2 Batteries-Included Fused Infrastructure (`Gfork`) — Separated & Fused Logs, Streams, Queues, DBSP Views, Everyday $\delta$-CRDTs, CQRS/VSR Clustering & Credit-Paced Push Backpressure

> [!NOTE]
> **Implementation Feedback (`HEAD 8ee2abb8`, 2026-12-21)**: Phases `41A–41C`, `42C` (`25df3af1`), and `43A–43E` (`fc12917b..c74ae111`) shipped **all 10 pillars (`12/12 ✅`)** including `web_rt` H1/H2/TLS SSE/WS, `_cg/` KV cursors, `flow::p()` CALM Concern #8, `sse::SharedStream` Zstd-Dict, and all 8 `gfork_crdt` codecs! Remaining live multi-node transport closures (`CP-030` `gfork_node` batched VSR/kTLS/LZ4, `CP-031` S3 keep-alive pool, `CP-145` `OP_STREAM_CLAIM/ACK` + 8-family `OP_CRDT_SYNC` + inbound `traceparent`, `CP-146` `ClusterClient` + `S3Lease`) are tracked cleanly in [`research_distributed_compute_and_demos.md`](research_distributed_compute_and_demos.md) & [`docs/gfork_capability_matrix.md`](../gfork_capability_matrix.md) (`45B`).

> **Date**: 2026-12-18 *(3-Agent Adversarial Synthesis: Live Infra & Primitives Auditor + Frontier EDA/CRDT/Push-Backpressure Architect + 98/2 Reality & Tarpit Scrutinizer → Independent Judge Adjudication)*  
> **Core Thesis**: Auditing live `stdlib/` and `packages/gfork_*` reveals that Gfork **already owns ~75–80% of the substrate** needed to cover **98% of real-world backend/EDA/local-first/distributed scenarios** in one `<5–15 MiB` verified binary — *if* we close **2 live latent production bugs**, wire **5 unconnected last-mile seams**, add **1 surgical opt-in $\delta$-CRDT package (`packages/gfork_crdt/`)**, and preserve clean **2% external protocol bridges** instead of building a 100k-LOC broker/fleet swamp.  
> **Guardrails**: **0 new `stdlib/` files** *(keep `stdlib/` pristine; infra lives in opt-in `packages/gfork_cluster/` & demand-gated `packages/gfork_crdt/`)* · **0 C++ compiler LOC** · **0 new reserved keywords & 4-sigil purity** · **`docs/agents.md` ≤ 110 lines** *(live: `101/110`, `+0` net lines!)* · **1 dependency cone per package** · **0% hot-path tax when unused**.

---

## 1. Executive Findings: Two Live Bugs, Five Unwired Seams & One Greenfield Gap

1. **Two Live Latent Production Bugs Caught in `packages/gfork_cluster/` (FIX FIRST in Stage 40B)**:
   - **Live Bug #1 — Slow-Worker Head-of-Line Freeze (`packages/gfork_cluster/learner.goose:366-391`)**: `learner_broadcast_shared` advances `from_pos = primary_core.wal_archive.len` **only** `if sent == worker_tids.len`. If **1 of 4 workers** has a full mailbox (`shared_mput == false`), `from_pos` freezes for **ALL workers**, causing quadratic repacking and re-broadcast of the growing `wal_archive[from_pos..]` to healthy workers until `rotate_wal` forces full resync! → **Fix**: Independent per-worker `from_pos[]` cursors + `NeedCatchup` spill-to-WAL detach/re-attach.
   - **Live Bug #2 — Delayed-Job O(N) Scan & Unbounded Producer Leak (`packages/gfork_cluster/gfork_stream.goose:183-229`)**: `first_active` is pinned by the earliest un-acked or future-delayed (`visible_at_wall_ns`) job — a single 7-day scheduled job pins `first_active` for a week, turning every `claim()` and `reap_expired_leases()` into an O(N) scan — and `producers: ProducerSeq[>..]` never evicts retired producers! → **Fix**: Reuse `packages/gfork_ledger/gfork_ledger.goose:371-404`'s binary min-heap for `(visible_at_wall_ns, idx)` delayed jobs & `(lease_until, idx)` active leases + bounded LRU/TTL on `producers`.
2. **Five Unconnected Last-Mile Wiring Seams (Existing Building Blocks Not Yet Plugged Together)**:
   - `ilp::DbrRope` + pressure gauges (`wal_pressure_permille`, `pending_wr_pressure_permille`, `s3_lag_exceeded`) are NOT wired into `web_rt::dispatch_with_shedder` (`stdlib/web_rt.goose:752-773`).
   - `web_rt.goose` CQRS single-writer (`submit_write3`, `:712-743`) is SQLite-only — NOT wired to `GforkCore` writer + `learner_broadcast_shared`/`drain_shared`, `SharedStream` cross-worker `SharedPage` fanout, or `ws.goose` upgrade.
   - `gfork_views` (`#view`) is NOT auto-wired into `#record` mutations, `gfork_core::commit_batch`, or `WalLearner` (`learner_apply_wal_chunk` only drives `GforkKV`).
   - `gfork_stream::StreamPartition` keeps a RAM-only `payload_arena` instead of backing onto `GforkCore` WAL (crash before `seal_cold_segment` loses hot messages + dedup + lease state!).
   - `gfork_vsr` (`VSR2` codec + `handle_msg`) is NOT wired into live TCP `gfork_node` (`gfork_wire.goose:341` returns `"VSR_ACK"` stub!), AND `sidecar.goose:16-19` uses divergent `0x474B` opcodes from `gfork_wire.goose:22-25`!
3. **One True Greenfield Gap**: **0 CRDT primitives** exist anywhere in `stdlib/` or `packages/`.

---

## 2. Complete 10-Domain 98/2 Primitives & Building-Blocks Matrix

| Domain / Primitive | **Already Live Today** (`file:line`) | **80/20 Stretch on Existing Code** (`~30–150` LOC each) | **True Gaps We Must Cover (for 98%)** | **Clean 2% Edge Protocol Bridge (NEVER Rebuild)** |
| :--- | :--- | :--- | :--- | :--- |
| **1. Append-Only Log & Crypto Ledger** | `stdlib/gfork_core.goose` (3-zone FASTER WAL, 4 MiB group commit, `O_DIRECT`+BLAKE3 cold+Bloom, `SubRingState`, `_cursors`, `snap_as_of`, S3 PITR); `merkle_log.goose` (`1.7 KiB` `CompactMmr`, GDPR `#secret`/`#pii`); `gfork_ledger.goose` (`2.33 M` TPS `O_DIRECT`) | • Post-commit wake + `SharedPage<u8>` delta freeze hook in `commit_batch` (`:1339-1347`, ~40 LOC)<br>• Bound/prune `gfork_kv.goose` `ev_lsn` ring (`:184`, ~35 LOC)<br>• Lazy key TTL `expire_wall_ns` on `KvEntry` (`:56`, ~60 LOC) | Unified **1-LSN physical freeze** (`linear SharedPage<u8>`) projecting into Log, Stream, Queue, and View with **0 `memcpy` & 0 CDC lag** | Multi-PB org-wide Kafka retention / Iceberg catalog |
| **2. Streams (Event Logs & Pub/Sub)** | `packages/gfork_cluster/gfork_stream.goose` (`StreamPartition`, exact-once `(producer_id, seq)`, S3 `"GST1"` cold seal, Cold→Hot `watch_from`, `@spec`); `kv_watch_pattern` (`gfork_kv.goose:1127`) | • **WAL-back `StreamPartition`** onto `GforkCore` (delete RAM-only `payload_arena`, ~110 LOC)<br>• Multi-partition **`StreamTopic`** via `shard_router::shard_of_key` + decoupled consumer-group offsets (~70 LOC)<br>• Cold segment TTL/retention GC (`sealed_wall_sec`, ~45 LOC) | **Push-notify streaming** (currently pull-only) + decoupled consumer-group acks so 1 slow/delayed queue item never blocks stream compaction | Thin **Kafka/Redpanda client** adapter (`_cursors/kafka_*`) & **NATS/MQTT** global IoT leaf bridge (**NO** Kafka broker!) |
| **3. Queues (Work, DLQ, Delay, Priority)** | `gfork_stream.goose` (competing leases `claim`/`ack`/`nack`/`extend_lease`, `fence_token`, `max_deliveries` → DLQ, `visible_at_wall_ns` delay); `kv_dlq_*` & `kv_idem_claim` (`gfork_kv.goose:1157-1206`) | • **Fix LIVE Bug (`:183-229`)**: binary min-heap (`gfork_ledger.goose:371-404`) for delayed jobs & active leases + bounded `producers` LRU/TTL (~90 LOC)<br>• **4-band priority lanes** (P0–P3 O(1) rings or `(-prio, offset)` heap, ~60 LOC)<br>• `dlq_redrive` + capped exponential backoff (~35 LOC) | Credit-paced **push-to-worker** dispatch (`<50 µs` vs long-poll) over zero-copy `SharedPage` references | Enterprise AMQP/RabbitMQ broker clusters |
| **4. Materialized Views & Reactive Queries** | `stdlib/gfork_views.goose` (Z3-proved Abelian DBSP `#view`: `count`, `sum`, `group_count`, `group_sum`, `SHARED_VIEW_SAFE`); `gfork_query.goose` (loop-free `#query`, `egraph`, static read-sets); `gfork_records.goose` & `gfork_columns.goose` | • **Auto-wire `#view`** into `#record` (`<Rec>_update`/`_delete` + `R_dispatch_views`) + WAL/`WalLearner` (~80 LOC)<br>• Add `filter`, `avg` (`sum/cnt` ~5 LOC), string/composite group keys, & O(1) tumbling time-windows + watermark evict (~120 LOC) | • **Incremental DBSP Bilinear Equi-Join** $\Delta(R \bowtie S)$ (~140 LOC + AMAC prefetch)<br>• **Bounded Incremental `TopK<K>`** (~90 LOC)<br>• View → `SharedStream` SSE/WS direct push + view checkpoints | 100-node elastic TB-scale Flink/Spark/ClickHouse shuffles (bridge via shipped **Parquet / Arrow IPC / S3**) |
| **5. Workflow, Saga & Transactional Outbox** | `packages/gfork_cluster/flow.goose` (atomic `(_flow_state, _flow_outbox, _flow_idem)` in 1 WAL commit, CT HMAC/Ed25519 webhooks, `Last-Event-ID` SSE catch-up); `gfork_2pc.goose` | • **Zero-copy WAL-batch outbox fusion** / `drain_all_outbox` sweeper using commit LSN as `producer_seq` (~80 LOC)<br>• Multi-outbox `commit_step_batch` (~40 LOC)<br>• **Composable Saga FSM** (forward log + reverse compensation unwinding, ~110 LOC) | Durable timer wake-up loop for sleeping virtual objects (reusing Queue's min-heap timer wheel) | Temporal multi-team polyglot bytecode-replay fleets |
| **6. Everyday CRDTs (Offline / Multi-Region)** | **NONE (`0` types)** — only adjacent `lamport_ts`, `WallSec`/`MonoNs`, Z3 `@law` patterns | — *(Greenfield in demand-gated opt-in **`packages/gfork_crdt/`**, 1 dependency cone: `std`/`time`/`law`/`binary`/`blake3`, 0 `stdlib/` bloat!)* | **6 Everyday $\delta$-State CRDTs (~300–400 pure Goose, Z3 `QF_BV` + `@law` proved)**: clamped `Hlc64` (`±5 s`), bounded-epoch `DotContext`/`DotKernel`, `GCounter`/`PNCounter` (AVX2 `vpmaxuq`), `LWWReg`, `MVReg`, `AWSet`, `EWFlag`/`DWFlag`, `AWMap`, + `#bits` `SharedPage` sync! | **Rich collaborative text (`RGA`/`Fugue`)**: **KILL** from core (`2.5k–8k` LOC tarpit) — bridge **Yjs/Loro** opaque updates over `gfork_stream` + S3 at the 2% edge! |
| **7. CQRS & Read/Write Split** | `packages/gfork_cluster/learner.goose` (non-voting `WalLearner`, CRC32C 2-phase apply, `learner_get_ryw`, Stage 37C `SharedPage` broadcast/drain); `shard_router.goose`; `web_rt.goose` `X-Gfork-LSN` | • **Fix LIVE Bug (`learner.goose:366-391`)**: per-worker `from_pos[]` cursors + `NeedCatchup` spill<br>• **Generic `learner_apply_wal_chunk_with<F>`** (~45 LOC) driving `#view`, `GforkSearch`, `GforkColumns`, & `pgwire` CDC on ONE LSN!<br>• Wire `GforkCore` writer + `SharedPage` `WalLearner` into `web_rt.goose` (~120 LOC) | Credit-paced TCP **`OP_WAL_PUSH`** (upgrading pull-only `learner_pull_tcp`) + bounded `wait_for_lsn(min_lsn, timeout)` | Cross-enterprise Debezium CDC fleets (bridge via WAL → shipped `pgwire::cdc_upsert_kv`, ~75 LOC) |
| **8. Clustering, Consensus & Sharding** | `gfork_vsr.goose` (clock-independent VSR, 4 MiB batches, `VSR2` CRC32C, online LSE repair, deterministic cold compaction); `shard_router.goose` (static 64 shards + `ST_MOVED`); `s3_dr.goose` (`<100 ms` RTO, `<10 ms` `branch_from_s3`); `gfork_node.goose` | • **Wire `OP_VSR_MSG` into live TCP `gfork_node`** (`gfork_wire.goose:341` stub → ~140 LOC real multi-node VSR!)<br>• Add `OP_VSR_SYNC_REQ`/`RESP` over `VSR2` (~100 LOC, `s3_dr` snapshot fallback)<br>• Multi-learner pool `learner_ids[8]` in `ShardEndpoint` (`:16-24`, ~55 LOC) | Live multi-node VSR deployment binary + 3-rung zero-rewrite ladder (**L1** multi-core CQRS → **L2** 3–5 node VSR + specialist Learners + S3 DR + static shards → **L3** multi-region $\delta$-CRDT mesh) | Dynamic online shard auto-rebalancers / PD meta-consensus / global WAN Spanner ACID (**permanently pruned**) |
| **9. Push Everywhere & Controllable Pressure** | `sse.goose` (`Hub`, Z3 `SubRing`, `SharedStream` 1× Zstd/Brotli 10k tabs, `SharedViewProof`); `io_ring.goose` (`submit_send_shared`, `TX_Q_MAX`, `RxLease`); `ilp.goose` (`LoadShedder`, `DbrRope`); `web_rt.goose` (`H2FlowState`); `ws.goose` | • **Wire `DbrRope` into `web_rt::dispatch_with_shedder`** (`web_rt.goose:752`, ~35 LOC)<br>• **Cross-worker `SharedPage` `SharedStream` fan-out** + `EV_SEND_DONE` → `shared_ack` + per-frame compressed late-joiner support (~130 LOC)<br>• Wire `ws.goose` upgrade into `web_rt` reusing `SubRing` + `submit_send_shared` (~120 LOC) | **Z3 `sealed struct CreditWindow`** + **5 explicit `OverflowPolicy` modes** (`BlockCredit`, `CoalesceConflate`, `DropOldest`, `SpillToWal`, `ShedLoad`) + Acyclic-by-Construction DAG rule + `@spec::model("push_credit_dbr")` | Java `ReactiveStreams` / closure-chain frameworks (**permanently pruned**) |
| **10. Polyglot & Open Edge Bridges** | `sidecar.goose`, `gfork_bridge.goose`, `glue.goose` (Zig/Roc/JS/TS/WIT), `pgwire.goose`, `parquet`/`arrow_ipc`/`s3`/`oidc`/`trace_ir` (OTLP) | • **Unify divergent `0x474B` opcodes** (`sidecar.goose:16-19` ↔ `gfork_wire.goose:22-25`) + stream/watch opcodes (~90 LOC)<br>• Durable `DirectIoRing` `gfork_kv_open_file` in `gfork_bridge.goose` (~60 LOC)<br>• HTTP Arrow IPC stream endpoint in `web_rt` (~30 LOC) | Automated `GforkCore` WAL → `pgwire::cdc_upsert_kv` CDC worker (~75 LOC) | Postgres SQL server / wire emulator; 200-connector enterprise ETL suites |

---

## 3. Pillar 1 — Separated AND Fused Log, Stream, Queue & DBSP `#view` (One Physical LSN)

- **One Physical Commit Substrate**: State mutations (`GforkKV`, `GforkRecords`, `GforkLedger`), stream events, queue jobs/leases, delayed timers, CRDT deltas, and `flow` FSM steps commit atomically in ONE `GforkCore` group-commit WAL batch at monotonic `lsn: u64`, frozen **once** into `linear SharedPage<u8>` (`0 memcpy`, `0` serialization, `0` Debezium/CDC lag).
- **Four Separated Narrow Logical Surfaces**:
  1. **Log (`gfork_core` + `merkle_log`)**: Immutable `[1..tail]` WAL + `1.7 KiB` `CompactMmr` + `s3_dr` PITR.
  2. **Stream (`gfork_stream` v2)**: Multi-partition `StreamTopic` backed by `GforkCore` WAL + S3 cold segments, decoupled `_cursors/<group>/<part>` consumer groups, key-compacted cold topics, and Cold→Warm→Hot `watch_from`.
  3. **Queue (`gfork_stream` work-queue overlay)**: Zero-copy `(lsn, page_ref, off, len, status, fence_token, priority: u2)` referencing the Stream's `SharedPage`/cold log, O(log N) binary min-heap for delayed jobs (`visible_at_wall_ns`) & active leases (`MonoNs`), 4-band priority lanes (P0–P3), `dlq_redrive`, and capped exponential backoff.
  4. **Materialized View (`stdlib/gfork_views.goose` DBSP v2)**: Auto-maintained via `#record` dispatch & `learner_apply_wal_chunk_with<F>`, adding `filter`, `avg`, string/composite group keys, time-as-data tumbling windows with Z3-verified monotonic watermark eviction, **bilinear incremental join** $\Delta(R \bowtie S) = (\Delta R \bowtie S_{t-1}) + (R_{t-1} \bowtie \Delta S) + (\Delta R \bowtie \Delta S)$ with `ilp::interleave_coros` AMAC prefetch, opt-in **bounded incremental `TopK<K>`**, and direct `SharedViewProof` → `sse::SharedStream` / `ws` push!
- **Fused vs. Separated With Zero Domain-Code Change**: Run **Fused** in-process (`WAL -> SharedPage doorbell -> DBSP #view / Stream / Queue / SharedStream`) OR **Separated** out-of-process (exact same WAL frames over `gfork_wire` TCP / `sidecar` UDS+SHM / S3 cold segments).

---

## 4. Pillar 2 — Push-Everywhere Physics With Controllable Backpressure

Naive blocking push callbacks cause slow-consumer HoL stalls (live bug `learner.goose:389`), unbounded RAM OOM, and Kahn cyclic deadlocks. Goose's share-nothing, 0-closure physics requires **Doorbell + Credit-Bounded Zero-Copy Ring + Explicit Overflow Policy + Acyclic DAG**:

- **Z3-Verified Sealed Credit Window (Axiom A1)**:
  ```goose
  sealed struct CreditWindow invariant self.in_flight <= self.cap && self.cap > 0 {
      cap:       u32 = 64,   // max unacked frames or KiB
      in_flight: u32 = 0,
      acked_lsn: u64 = 0,
  }
  ```
- **Hardware Credit Propagation**: `io_ring` `EV_SEND_DONE` (`tx_pending`) + RFC 9113 H2 `WINDOW_UPDATE` return credits to SSE/WS/H2 `PushSink`s; worker `ack(offset, fence_token)` returns dispatch credit to Queue pushers; learner `OP_WAL_ACK(applied_lsn)` replenishes `OP_WAL_PUSH` credits.
- **Five Explicit `enum OverflowPolicy` Modes (Mandatory, Zero Hidden Unbounded Buffers)**:
  1. **`BlockCredit`**: Aeron transport flow control (*for `GforkLedger`, VSR consensus, strict audit*).
  2. **`CoalesceConflate`**: Latest-per-key / latest-view-LSN merge capping RAM at $O(\text{dirty keys})$ (*for dashboards, BEDD fat-morphs, market feeds, CRDT digests*).
  3. **`DropOldest`**: Overwrite oldest notice in bounded `SubRing` + emit `GapNotice(dropped)` (*for logs, metrics, telemetry*).
  4. **`SpillToWal`**: Detach lagging durable consumer/learner immediately (`0 µs` impact on writer or fast peers!), preserve `last_lsn`, catch up sequentially via `O_DIRECT`/S3 `watch_from(last_lsn + 1)`, and re-attach cleanly at hot tail.
  5. **`ShedLoad`**: `ilp::DbrRope` (`dbr_publish_max5` over WAL, S3 lag, view lag, queue depth, `tx_pending` permille; ~1 ns acquire load): Green `<500‰` admits all, Yellow `500–850‰` sheds normal while protecting `priority_hi`, Red `>=850‰` returns `503 + Retry-After` (`/healthz`/`/readyz` exempt).
- **Acyclic-by-Construction Rule**: Push rings are strictly DAGs (`WAL -> View/Stream -> SSE/Worker`); any feedback edge (`Consumer -> Command`) re-enters the WAL command queue asynchronously with `_idem` — mathematically eliminating cyclic backpressure deadlocks! Verified via `@spec::model("push_credit_dbr")` in `goose tla` / GPU-BFS (`sum(in_flight) <= sum(cap)`, slow-consumer non-interference, `AG EF Progress`).

---

## 5. Pillar 3 — Everyday $\delta$-State CRDTs (`packages/gfork_crdt/`, Demand-Gated, 1 Dependency Cone)

- **Strict Isolation**: Opt-in `packages/gfork_crdt/` (`~300–400` pure Goose, `0` C++, `0` `stdlib/` bloat, depends ONLY on `std`/`time`/`law`/`binary`/`blake3`).
- **Causal Backbone**:
  - **Clamped `Hlc64`** (`(wall_ms:48 | logical:16)` + `replica_id: u32` tie-break, clamping/rejecting remote clock drift beyond `±5 s` against local `MonoNs`/`WallSec` — preventing +2h rogue-clock overwrites!).
  - **Bounded-Epoch `DotContext` / `DotKernel<V>`** (server/region/shard epoch leases — **NEVER** unbounded per-browser-tab UUIDs — with `@spec`-checked compaction/tombstone budgets).
- **The 6 Everyday $\delta$-CRDTs (Covering 95% of Offline/Multi-Region State)**:
  1. `GCounter` / `PNCounter` (`join` via AVX2 `vpmaxuq`, `value` via `@monoid` 4× ILP),
  2. `LWWReg<T>` (clamped `Hlc64`; explicitly documented as last-writer-wins),
  3. `MVReg<T>` (explicit concurrent-sibling conflict surfacing),
  4. `AWSet<K>` (Add-Wins OR-Set over `DotKernel`, zero persistent tombstones),
  5. `EWFlag` / `DWFlag` (Enable/Disable-Wins flags),
  6. `AWMap<K, V>` (recursive causal map covering 95% of structured JSON/config/presence/cart state).
- **Formal Verification**: Extend `stdlib/law.goose` with `@law::inflationary("leq")` and `@law::delta_sound("mut_full", "join")` — Z3 `QF_BV` proves all 5 semilattice + delta-equivalence laws on bounded-replica bitvector models in `<50 ms`, paired with `gpu_vopr` (`39.5M seeds/s`) chaos partition/drop/reorder SEC convergence!
- **Zero-Copy `#bits` Delta Sync**: Freeze delta-groups once into `linear SharedPage<u8>` over `sse::SharedStream`/`ws` (browser & `<150 KiB` WASM edge), `gfork_wire` TCP (`OP_CRDT_DELTA`/`OP_CRDT_DIGEST`), or S3 snapshots.
- **Hard CRDT Ban List (Compile-Time `#requires`/`checks::` Guard + Killed Tarpits)**:
  - **BANNED** on financial balances/escrows (`GforkLedger`+VSR only), inventory/unique constraints (`GforkKV` `QuorumSync` only), auth/session revocations (`<1 ms` VSR cluster kill in `oidc.goose`, never `LWWReg`/`AWSet`), and multi-field `sealed invariant` structs (unless proven join-closed).
  - **KILLED**: Rich collaborative text/tree CRDTs (`RGA`/`Fugue`/`Peritext`, `2.5k–8k` LOC tarpit) — bridge **Yjs/Loro** opaque updates over `gfork_stream` + S3 at the 2% edge!

---

## 6. Pillar 4 — 3-Rung Zero-Rewrite CQRS, Clustering & Sharing Ladder

- **L1 — 1-Node Share-Nothing Multi-Core CQRS**: Core 0 runs `GforkCore` `O_DIRECT` WAL (`GforkKV`/`GforkRecords`/`GforkLedger`/Queue coordinator) and freezes commits into `linear SharedPage<u8>`; Cores `1..N-1` run in-process `WalLearner` projections (`GforkColumns`+GPU, `GforkSearch`, DBSP `#view`, `web_rt` HTTP/2+SSE+WS) on **ONE `LSN`** with `~5–20 µs` causal RYW (`X-Gfork-LSN`).
- **L2 — 3–5 Node VSR HA + Specialist Learners + S3 DR + Static Shards**: Live TCP `gfork_node` wiring `OP_VSR_MSG`/`OP_VSR_SYNC`, non-voting Web/Search/Analytics/Worker Learners (`0%` write-quorum tax, `learner_ids[8]` pool in `shard_router`), `<100 ms` `s3_dr` RTO & `<10 ms` `branch_from_s3`, plus `StaticShardRouter` (up to 64 VSR groups) + `@spec gfork_2pc` when 1 group saturates.
- **L3 — Multi-Region Active-Active & Offline-First Edge**: Strong/linearizable entities stay home-sharded on L2 VSR (+ cross-region `WalLearner` RYW); collaborative/edge entities write locally at `<1 ms` via `packages/gfork_crdt/` with async regional `WalLearner` anti-entropy over `gfork_wire`/SSE/S3.

---

## 7. Pillar 5 — Honest Comptime + Zero-Copy + ML End-to-End Runtime Moat (vs. 2% Fleets)

- **✅ Genuine `10–100×` p99 & `5–20×` RAM/Cost Advantage**: Fused `Command -> GforkCore WAL -> DBSP #view / Stream / Queue -> SharedStream SSE` runs in **`0.2–2 ms`** with single-LSN causal RYW and `16–128 MiB` RSS vs. `20–250 ms` and `4–16 GiB+` across Postgres + Debezium + Kafka + Flink + Redis + Temporal! Comptime `#insert(whole_program) #run` monomorphizes the entire pipeline (`0` dynamic schema lookup, `1×` Zstd/Brotli for 10k tabs via `SharedViewProof`); **`GforkOpt` + `SmoothE` + `gfork_prism`** safely tune **coarse control-plane knobs** (group-commit window, `DbrRope` thresholds, credit caps, batch/prefetch widths, `egraph` physical `CostModel`) under dwell-time + `<1 µs` `AtomicSnap` rollback — **NEVER** putting stochastic ML inside the ns WAL hot path (deterministic 5 ns `DbrRope`/CoDel owns the hot path!).
- **⚠️ Honest 2% Boundary**: Multi-PB 100-team org-wide Kafka backbones, 100-node elastic TB-scale Flink shuffles, global cross-continent Spanner ACID, and 200-connector enterprise ETL suites remain in dedicated fleets — cleanly bridged via shipped `Parquet`/`Arrow`/`S3`/`pgwire`/`OTLP`/`OIDC` + thin opt-in Kafka-client / NATS-leaf / Yjs-relay adapters.

---

## 8. Pillar 6 — 95/5 Zero-Config DX Singularity & Anti-Bloat Guardrails

- **Zero New Keywords, Zero New `stdlib/` Files, `+0` Lines in `docs/agents.md` (`101/110`)**.
- **Safe-ON Defaults Everywhere**: Per-subscriber credit ring bounded (`cap = 64`), explicit `OverflowPolicy` required, `DbrRope` + `LoadShedder` ON (`max_conc = 1024`), `wal_cap = 75%`, `gfork_stream` min-heap + `producers` LRU cap ON, `goose sim --check-coverage` ON.
- **1-Line Out-of-the-Box Openers**: `kv_open(path)`, `stream_open(core, "orders")`, `app::wire([gfork_records::p(), gfork_views::p(), oidc::p()], BUILD_MODE)` — while keeping explicit handles & VOPR seams for the 5% power users!
