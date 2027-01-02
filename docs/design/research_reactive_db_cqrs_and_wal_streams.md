# Research: Reactive Subscriptions, IVM, Datastar CQRS, Fat Morphing & Unified WAL Streams Over `GforkCore` (Replacing NATS JetStream 90/10)

> **Date**: 2026-12-13  
> **Companion Blueprints**: [GforkCore, Verified Storage & Jepsen-at-Home](research_gforkdb_verified_storage_and_jepsen_at_home.md) · [Beyond Spock & Native `@spec`](research_beyond_spock_native_specs_and_unbounded_comptime.md) · [Phases 31–36 Roadmap](followup_plan_phases31_plus.md)  
> **Coverage References**: [CLI Flags](../gfork_cli_flags.md) · [Comptime](../gfork_comptime.md) · [Verification & Formal Methods](../gfork_verification_and_formal.md)

---

## 1. Thesis: One Verified Log Replaces the Reactive Stack (90/10)

Modern reactive applications (Datastar hypermedia CQRS, real-time dashboards, collaborative workspaces, multiplayer games, local-first sync, live compiler/IDE servers) routinely stitch together **four separate stateful systems**:
1. A primary database (Postgres / SQLite) for ACID state,
2. A message broker / KV stream (NATS JetStream / Kafka / Redis Pub/Sub) for change fan-out and replay,
3. A CDC bridge / outbox poller (Debezium / custom workers) to work around dual-write bugs, and
4. A caching / view layer (Memcached / Redis / materialized views) to absorb read fan-out.

Because `GforkCore` **already** provides an immutable, hash-chained, VSR-replicated `io_ring` WAL + lock-free MVCC epoch snapshots + BLAKE3 incremental snapshots, and `gfork` **already** ships [stdlib/sse.goose](../../stdlib/sse.goose) (Datastar SSE helpers + bounded pub/sub hub), AVX2 `#html` templates (`12 GB/s`), `linear ChunkPort`, `stdlib/zstd.goose` (Phase 32A), and Z3 `@monoid` proofs, adding **WAL subscriptions, durable named cursors, read-set invalidation, and streaming SSE compression** unifies all four layers into **one formally verified binary** — eliminating NATS JetStream in the **90% case** while making Durability, High Availability, Disaster Recovery, and Reader Scalability *stronger* rather than more complex.

---

## 2. Survey of Landmark Papers & Modern Reactive Systems

| Family | Key Papers & Implementations | Core Mechanism | Direct Lesson for Gfork |
| --- | --- | --- | --- |
| **Incremental View Maintenance (IVM) & Streaming Algebra** | **DBSP** (*Budiu, Chajed, McSherry, Ryzhyk, Tannen — VLDB 2023 Best Paper* → **Feldera**, **Turso/SQLite IVM**); **Differential Dataflow** (*McSherry et al., CIDR 2013* → **Materialize**) | Models collections as **$\mathbb{Z}$-sets** (multisets with integer weights forming an abelian group) so relational queries compile to incremental circuits: $\Delta Q(\Delta D) = Q(D + \Delta D) - Q(D)$. | **Direct synergy with Gfork's Z3 `@monoid` prover!** Any `#view` aggregate over an abelian group/monoid (`count`, `sum`, group-by) can be maintained in $O(|\Delta|)$ per WAL batch and **proved equivalent** to full recomputation by Z3. |
| **Partially-Stateful Web Dataflow** | **Noria** (*Gjengset et al., MIT PDOS — OSDI 2018*) | Materialized dataflow for read-heavy web apps that **evicts cold view state** and reconstructs it on demand (replacing MySQL + Memcached). | Evictable per-tenant/per-page views backed by `GforkRecords` prevent unbounded RAM growth across millions of inactive users. |
| **Dynamic Read-Set Tracking & Memoization** | **Convex**; **Meta Skip**; **Rust Salsa**; **Adapton** | Pure query functions dynamically record every key/range read (**read-set**). On write commit, only subscribers whose read-set intersects the transaction's **write-set** re-run. | Goose's `pure fn` + read-only `const Snap&` makes read-set tracking near-zero-cost (64-bit bloom/table mask or explicit key watch). |
| **WAL-to-Shape & Offset Logs** | **ElectricSQL** (Postgres WAL → Shapes); **Zero (Rocicorp)** (`zero-cache` ZQL IVM) | Clients subscribe to declarative subsets ("Shapes") at monotonic log offsets (`?offset=<lsn>`). Shared shapes are HTTP/CDN-cacheable and resumable. | Standard SSE `Last-Event-ID: <LSN>` reconnect + shared-view pre-rendered buffers fanned out to 10k+ sockets with 1 render. |
| **Shared-Log & Native DB CDC** | **Corfu** (*Balakrishnan et al., NSDI 2012*); **FoundationDB Watches & FDB 8.0 Native CDC**; **Rama** (depots + PStates); **TigerBeetle CDC**; **SpacetimeDB** | One totally-ordered immutable log drives durability, replication, named resumable CDC streams, and consumer-group retention (`gc_floor = min(active_cursor_lsn)`). | `GforkCore`'s WAL *is* this log: durable cursors in `GforkKV` (`_cursors/<group>`) pin retention with zero external broker. |
| **Hypermedia CQRS + Fat Morph + Stream Compression** | **Datastar** (*Star Federation / Anders Murphy*): `POST` commands + long-lived SSE + Idiomorph DOM patching + streaming Brotli/Zstd | Server renders pure `UI = f(state)` fat HTML fragments over one persistent SSE stream; **sliding-window Zstd/Brotli compression** deduplicates repeated DOM boilerplate at **150:1–200:1** ratios! | Pairs `GforkRecords` MVCC + AVX2 `#html` + `linear ChunkPort` + `stdlib/zstd.goose` sliding window for SPA-grade responsiveness with near-zero client JS. |
| **Embedded Temporal Reactivity & Compile-Time Policy** | **Stardust** (`stardustdb.com`, Datastar creators): embedded microlith unifying state + `as-of` history + auto-generated `SubscribeTo<Query>` + `max_lag` backups; **Acadia** (`acadia.engineering`, Evan Czaplicki): mandatory symbolically-evaluated RLS + loop-free 1+N-impossible queries | Every `defquery` auto-becomes a reactive subscription; compile-time partial evaluation reduces RLS policies to minimal residual checks; loop-free queries statically expose exact read-sets. | Stage-1 comptime extracts `(table_mask, field_mask, key_bloom_64)` statically from pure loop-free `#query` (**0% runtime read-set tracking**), auto-generates `db.subscribe(q)` inheriting symbolically specialized `#policy` + `snap_as_of(lsn_or_ts)`, and bounds `_cursors/<group>` via explicit `max_lag_lsn`/`max_lag_ms`. |

---

## 3. Gfork's 90/10 Reactive Architecture Over `GforkCore`

Rather than building a heavyweight general-purpose SQL dataflow runtime first, Gfork splits reactivity cleanly into **two tiers** plus **non-web consumers**:

```mermaid
flowchart LR
    CMD["Commands (POST / RPC / In-Proc)<br/>#reducer (db = AppDB)"] --> WAL["GforkCore Hash-Chained WAL<br/>O_DIRECT + fdatasync + VSR-Lite Quorum<br/>Monotonic Global LSN = L"]
    WAL -->|"1. Apply to MVCC Snap L"| REC["GforkRecords / GforkKV<br/>Lock-Free MVCC Readers"]
    WAL -->|"2. Notify (lsn, table_mask, key_bloom_64)<br/>io_ring::wake (0 write-path lock)"| HUB["Reactive Watch / Shared-View Hub<br/>Tier 1: Read-Set Fat Morph + Stream Zstd<br/>Tier 2: DBSP-Lite @monoid #view"]
    WAL -->|"3. VSR-Lite / Learner Tail"| FOLLOWER["Follower & Non-Voting Learner Nodes<br/>Horizontal 100k+ SSE / Read Scaling"]
    WAL -->|"4. Named Durable Cursors (_cursors/*)"| WORKER["Zero-Dual-Write Workers / Webhooks /<br/>GforkColumns Async CDC / DR Archive"]
    HUB -->|"SSE id: L + X-Gfork-LSN RYW<br/>(or In-Proc TUI / LSP / Agent Stream)"| CLIENT["Browsers (Datastar Fat Morph),<br/>TUIs, LSP, Agents, Games"]
```

### 3.1 Tier 1 (90% Default): Read-Set Watch + Lock-Free MVCC Fat Morph + Streaming Compression
1. **Command (`POST`)**: Runs a deterministic `#reducer`, commits to `GforkCore`'s group-commit WAL at monotonic `LSN = L` (scalar `u64` for single-group DBs; `(shard_id, lsn)` or monotone logical `commit_ts` for multi-shard `GforkKV`), and returns `204 No Content` + `X-Gfork-LSN: L`.
2. **Zero-Lock Commit Notification + Two-Tier Overflow Filter**: Immediately *after* `fdatasync` / VSR-lite quorum commit, the WAL actor publishes a 64-byte `CommitNotice { shard_id, lsn, table_mask, key_bloom_64 }` into a lock-free ring and triggers `io_ring::wake` (`eventfd`/IOCP). For high-churn batches touching `>16` distinct keys in one table (where a 64-bit bloom would saturate), `CommitNotice` attaches a zero-copy slice of committed `(table_id, key_hash)` straight from the immutable Warm WAL batch so subscribers match exact key hashes with **0 false-positive wakeup storms and 0 extra allocations**.
3. **Causal Read-Your-Writes (RYW) Barrier**: A client's SSE stream (or follower read) carrying `min_lsn = L` waits until local `applied_lsn >= L` before rendering — **completely eliminating the classic CQRS race** where a follower pushes stale HTML right after a user's `POST`.
4. **Pure `UI = f(state)` Render + Sliding-Window Compression**:
   - Pin short-lived lock-free MVCC snapshot `snap` (`1` atomic acquire load, zero locks, zero copies; immediately unpinned right after rendering into the output buffer — never held across network sleeps!).
   - Run compiled `#html` template (`~5–15 µs` in Goose at `12 GB/s` AVX2 escaping).
   - Pipe through an optional **streaming Zstd/Deflate window** over `linear ChunkPort` (deduplicating repeated HTML structure at **100:1–200:1** — an 8 KB fat morph shrinks to ~60–150 bytes on the wire!).
   - Emit `id: <L>\nevent: datastar-patch-elements\n...`.
5. **Policy-Gated Shared-View + Single-Stream Zstd/Brotli Fan-Out (Noria-Lite × Acadia × Shared LZ Core)**: For public shared views (e.g., Conduit `/articles` public feed, `live_grid`, public auction lot boards) — **only permitted to compile when `#policy` symbolically simplifies to a viewer-independent predicate** — render once per LSN and compress through **at most two shared sliding-window streams (`1 ZstdStream` for Chrome 123+/Firefox 126+/Safari 26.3+ and `1 BrotliStream` [`stdlib/brotli.goose` fast encoder] for Safari 11–26.2 & older browsers)** into refcounted immutable buffers and submit `IORING_OP_SEND` across `10,000+` mixed sockets (**~160 KiB total compressor RAM instead of 320–640 MiB — >2,000× RAM & CPU reduction, with 150:1–200:1 wire ratio on every browser and Z3-proved zero cross-tenant leakage!**). Personalized private deltas stream separately via per-connection `.AutoWindow` (`zstd`→`br`→`gzip`) or zero-RAM static-dict frames.

### 3.2 Tier 2 (10% Specialized): DBSP-Lite `#view` via Z3-Proved `@monoid`
- When an app needs live aggregates over huge tables (`count`, `sum`, top-K, per-tag counts), declare a `#view` whose incremental combiner is a Z3-proved `@monoid` (abelian $\mathbb{Z}$-set group with inverse for deletes/updates).
- `GforkCore` applies WAL deltas `(key, +1/-1)` to the `#view` in $O(|\Delta|)$ time per batch, and Z3 statically proves `apply_delta(view(S), Δ) == view(apply(S, Δ))`.

### 3.3 Beyond the Web — The Exact Same Primitive Everywhere
Because subscriptions bind to `GforkCore` LSNs rather than HTTP:
- **Native TUIs, Desktop UIs & Game HUDs**: In-process `UI = f(snap)` subscribes directly to `GforkCore` LSN notifications with zero serialization or sockets (SpacetimeDB-style zero-serde reactivity).
- **Compiler & IDE (`Phase 36A` Dogfood)**: `goose lsp` and `ResidentDevSession` subscribe to `GforkKV` semantic BLAKE3 AST keys — turning `GforkKV` into a **crash-safe, multi-process Salsa incremental engine**.
- **Coding Agents, CI & VOPR Dashboards**: Agents and CLIs (`ggrep`/`gjq`) subscribe to structured binary/JSONL WAL streams with `Last-Event-ID` resume across disconnects.
- **Transactional Outbox, Sagas & Webhooks**: Durable named cursors (`_cursors/<group> = acked_lsn`) guarantee at-least-once (or idempotent exactly-once) delivery with **zero dual-write race** because state mutation and event log entry are the exact same WAL frame.

---

## 4. Can This Replace NATS JetStream (90/10)? — Honest Tradeoff Matrix

| Requirement | Traditional Stack (DB + NATS JetStream + Outbox) | Unified `GforkCore` WAL + Watch + Cursors | Verdict |
| --- | --- | --- | --- |
| **Datastar KV Watch (`KV.Put` / `KV.Watch`)** | NATS JetStream KV bucket | `GforkKV` / `GforkRecords` + `watch(readset, from_lsn)` | **100% replaced** (adds full ACID multi-key tx + relational indexes) |
| **Durable Streams & `Last-Event-ID` Replay** | JetStream Stream retention + replay | `GforkCore` hash-chained WAL + automatic full-snapshot fallback if compacted | **100% replaced** (0 extra storage engine) |
| **Work Queues / Consumer Groups / CDC** | JetStream Consumers + Debezium/Outbox | Named `_cursors/<group>` rows pinning WAL GC floor (FDB 8.0 CDC pattern) | **100% replaced** (0 dual-write bugs!) |
| **Multi-Node SSE Fan-Out & Reader Scale** | Stateless web nodes ↔ NATS cluster | **VSR-lite followers + non-voting WAL learner nodes** tail the exact WAL and fan out local SSE/reads horizontally | **100% replaced** for read/SSE-heavy apps (0 extra load on writer!) |
| **Durability, HA & Disaster Recovery** | Two separate clusters to back up & synchronize (DR split-brain risk!) | **One BLAKE3 snapshot + one hash-chained WAL archive** restores base tables, `#view`s, and cursors atomically | **Strictly simpler & safer DR** |
| **Ephemeral Global Million-Subject IoT/Edge Mesh** *(10%)* | NATS Core / Leaf Nodes (geo-routed, zero disk) | Not what an ACID WAL is optimized for | **Keep NATS Core** |
| **30-Team Polyglot Enterprise Event Bus** *(10%)* | Kafka / Redpanda / NATS | Inter-org decoupling boundary | **Keep Kafka / NATS** |

---

## 5. Durability, HA, DR & Reader Scalability Synergy

1. **Zero Phantom UI (Durability)**: Commit notices fire *strictly after* `GforkCore` `O_DIRECT` + `fdatasync` + VSR-lite quorum commit — browsers never flash uncommitted writes that vanish on leader crash.
2. **Failover-Safe Reconnect (Availability)**: Because VSR-lite `LSN` (`op_no`) is globally monotonic across leader view changes, a browser disconnected mid-failover reconnects to the new leader or any follower with `Last-Event-ID: <L>`:
   - `L` inside WAL retention window → coalesce/replay exact changes up to `current_lsn`.
   - `L` compacted past retention → emit one atomic fat-morph full snapshot at `current_lsn` and resume streaming.
3. **Non-Voting WAL Learner Nodes (Horizontal Reader Scalability)**: Learner nodes tail the hash-chained WAL asynchronously (zero impact on write quorum size or commit latency!) and terminate `100k+` concurrent `io_ring` SSE connections per node locally.
4. **Bit-Exact DR Recovery**: Because `#reducer`s and `#view`s are deterministic functions of the WAL, `gfork restore --snapshot <blake3> --wal-archive <uri> --until <lsn>` deterministically recovers tables, `#view`s, and `_cursors/*` together after Total Cluster Annihilation.

---

## 6. Six Formally Provable Properties (Beyond SpacetimeDB, Convex & NATS)

| Property | Formal Mechanism in `gfork` | Real-World Failure Prevented |
| --- | --- | --- |
| **P1 — Committed-Only Visibility (Safety)** | `@spec` (`gfork_watch.tla`) + Z3 `--tla-prove`: $\forall e \in \text{sent}: e.\text{lsn} \le \text{committed\_lsn}$ | Phantom UI flashes / downstream consumers acting on rolled-back writes across crashes. |
| **P2 — Eventual UI Convergence / Zero Lost Wakeups (Liveness)** | `@spec` `@deadline` + LTL `[]<>` + `--exact` BFS: if writes quiesce at $L$, every non-evicted subscriber renders `lsn == L` within bounded ticks | Subtle lost-wakeup races between MVCC commit, watch registration, and `io_ring::wake` (`eventfd`). |
| **P3 — Monotonic & Gap-Free / Snapshot-Safe Reconnect** | `@spec` + `SimBlockDev` VOPR (injected TCP drops + leader kills): every stream satisfies $e_i.\text{lsn} < e_{i+1}.\text{lsn}$, and `Last-Event-ID` either delivers contiguous deltas or an atomic full snapshot $\ge L$ | Silent missed DOM patches or out-of-order stale overwrites on reconnect/failover. |
| **P4 — Causal CQRS Read-Your-Writes (RYW)** | `POST` returns `X-Gfork-LSN: L`; follower/SSE waits for `applied_lsn >= L`; verified by `stdlib/elle.goose` RYW oracle | Classic CQRS/Datastar race where user saves a form and SSE immediately paints stale pre-save HTML. |
| **P5 — DBSP Incremental View Equivalence** | Z3 `@monoid` / abelian group proof (`ast.proved_monoids`): `apply_delta(view(S), Δ) == view(apply(S, Δ))` | Silent drift between live materialized `#view`s and ground-truth table state. |
| **P6 — Slow-Client Isolation & Zero Leak** | `linear ChunkPort` + `sealed struct SubRing invariant used <= cap` + `#assert sizeof<SubSlot> <= 64` | Slow 3G client causing OOM or stalling WAL group-commit / healthy subscribers (clean watermark eviction + reconnect resync). |
| **P7 — Compile-Time Policy Non-Interference on Streams *(Acadia + Z3)*** | Mandatory/opt-in `#policy` symbolically evaluated into `db.subscribe(q)` + Z3 non-interference proof (`row.tenant_id != viewer.tenant_id ==> !visible(viewer, row)`) + compile error if `shared_view = true` depends on `viewer` | Accidental cross-tenant data leaks in reactive SSE or 10k-socket shared-view fan-out (unlocks leak-proof single-Zstd-stream broadcast at 32 KiB total RAM). |

---

## 7. Native Goose Sketch (Strict 4-Sigil Discipline: `#`, `@`, `$`, `const`)

```goose
// 1. Reactive DBSP-lite view (combiner proved abelian/monoid by Z3!)
@monoid(0)
pure fn add_i64(a: i64, b: i64) -> i64 = a + b;

#view(db = ConduitDB, key = Article.id, combine = add_i64)
fn article_fav_count(f: const Favorite&) -> i64 = 1;

// 2. Datastar CQRS Command (POST) -> commits WAL, returns X-Gfork-LSN
#web::post("/articles/:slug/favorite")
fn post_fav(c: linear WebRes, db: ConduitDB&, slug: const u8[:]) {
    let lsn = db.exec(add_favorite, c.user_id(), slug) ? { c.status(404); return; }; // commits WAL + wakes watchers
    c.header_lsn("X-Gfork-LSN", lsn);
    c.status(204);
}

// 3. Datastar CQRS Live Fat-Morph Stream (GET SSE) -> UI = f(state) + Stream Zstd
#web::sse("/articles/stream", compress = .ZstdWindow(32768))
fn stream_articles(port: linear ChunkPort, db: ConduitDB&, last_lsn: u64, min_lsn: u64) {
    var watch = db.watch_from(last_lsn, min_lsn);           // RYW barrier + Last-Event-ID resume
    loop {
        let snap = watch.next_snap() ? break;               // wakes on WAL commit (0 polling!)
        let html = #html"""
            <div id="feed">
              $for a in snap.articles.by_created_desc(20, 0) {
                <article id="a-${a.id}">
                  <h2>${a.title}</h2>
                  <span>${snap.article_fav_count.get(a.id)}</span>
                </article>
              }
            </div>""";
        if !port.datastar_patch_elements(snap.lsn, html) { break; } // slow-client eviction safe
    }
}
```

---

## 8. Integration Plan & Wins / Cost Summary (Phases 34–36)

| Component | Phase | 90/10 Tier | Wins | Cost |
| --- | --- | --- | --- | --- |
| **WAL Commit-Notice Ring (`table_mask`, `key_bloom_64`), `watch_from(lsn, min_lsn)` & Durable Named `_cursors/<group>`** | **34A / 34B** | **90%** | Unifies WAL, CDC, pub/sub, outbox work queues, and failover-safe `Last-Event-ID` replay; replaces NATS JetStream in 90% of apps with **0 dual-write bugs**; verified by `gfork_watch.tla` + VOPR/Elle RYW. | ~250 LOC in `GforkCore` + ~120-line `@spec` model; WAL GC floor respects active durable cursors (configurable max lag / alert). |
| **Causal `X-Gfork-LSN`, Shared-View 1-Render Fan-Out & Streaming Zstd/Brotli (`stdlib/brotli.goose`) on `linear ChunkPort`** | **34C** | **90%** (fan-out + 3-tier `zstd`→`br`→`gzip`) / **10%** (per-conn window opt-in) | First-class Datastar CQRS fat-morph (`100:1–200:1` wire compression on Chrome, Firefox, and Safari 11+), zero stale-RYW races, shared `1 Zstd + 1 Brotli` streams (~160 KiB total RAM) serving 10k+ mixed SSE tabs over `io_ring`. | ~200 LOC in `stdlib/sse.goose` + ~350–400 LOC pure-Goose fast streaming `stdlib/brotli.goose` sharing 64-bit `BitWriter`, canonical Huffman & LZ77 primitives with `gzip`/`zstd` (0 external deps, 0 RAM when off). |
| **Non-Voting WAL Learner Nodes & DBSP-Lite `@monoid` `#view`** | **35B** | **10%** | Linear horizontal SSE/read scaling without expanding consensus quorum + $O(|\Delta|)$ Z3-proved live views feeding both web/TUI and `GforkColumns` CDC. | Learner tail client (~180 LOC reusing VSR-lite WAL stream); `#view` initially scoped to Z3-proved `@monoid` / $\mathbb{Z}$-set combiners (no sprawling general SQL optimizer). |
| **In-Process `GforkKV` Watch for `goose lsp` & `ResidentDevSession`** | **36A** | **90%** (compiler dogfood) | Turns `GforkKV` into a crash-safe, multi-process Salsa incremental engine notifying LSP/dev daemon immediately on semantic AST/proof changes. | Reuses Phase 34A `watch_from` directly (~50 LOC wiring in `dev_daemon.h`/`lsp.h`). |

---

## 9. Flagship Showcase Deliverables (3 End-to-End Demos, Zero NATS / Zero SQLite)

To prove and demonstrate every layer of this architecture on real workloads (both web and non-web), Phases 34–35 ship **three concrete showcase binaries**:

1. **`examples/live_auction.goose` — Live Real-Time Auction & Orderbook (~130 LOC, Phase 34C → upgraded with DBSP `#view` in 35B)**:
   - **What it showcases**: `sealed struct Lot invariant self.high_bid >= self.reserve`, strictly serializable `#reducer` (`place_bid`) proved via `@spec::refines` + Elle/VOPR, Acadia-style `#policy` Z3-proving bidders see their own max proxy bid and never rivals' hidden proxy bids over SSE, Z3-proved `@monoid` DBSP `#view` (`lot_bid_count`, total volume), causal `X-Gfork-LSN` RYW via 1-line `let lsn = db.exec(...) ? { c.status(409); return; }`, Noria-lite shared-view fat-morph SSE with `.ZstdWindow(32768)` (~80–150 B/frame), zero-dual-write `_cursors/settlement` outbox, live `kill -9` VSR-lite failover + `Last-Event-ID` seamless resume, **and** in-process non-web `--tui` + `--watch-jsonl` subscribers on the exact same WAL stream.
   - **Wins / Cost**: Single ~130-line showcase uniting ACID, DR, Z3 proofs, Datastar CQRS, and non-web consumers; ~0 compiler overhead (pure app code over Phase 34/35 stdlib).
2. **`examples/live_grid.goose` — 10,000-User Multiplayer Pixel / Conway Arena (~90 LOC, Phase 34C → optional `#gpu::kernel` tick in 35B)**:
   - **What it showcases**: Direct head-to-head stress test against Datastar's signature Go + NATS JetStream fat-morph demos — `150:1–200:1` sliding-window Zstd compression on full-grid HTML morphs at 30–60 FPS, `10,000+` concurrent `io_ring` SSE connections in one <3 MiB binary with flat RSS and `sealed struct SubRing` slow-client eviction, plus an optional Z3-verified `#gpu::kernel` Conway/fluid simulation tick committing directly into `GforkCore` → SSE fan-out.
   - **Wins / Cost**: Concrete, shareable throughput/bandwidth/RAM benchmark vs Go+NATS JetStream; ~90 LOC app + load-test script.
3. **`tools/gfork_dash.goose` — Self-Hosted Interactive `GforkCore` VOPR / Jepsen Chaos Mission Control (Phase 34B → 35B)**:
   - **What it showcases**: Ultimate self-hosting dogfood — a live Datastar CQRS control panel backed by `GforkCore` itself where users trigger **"Kill Leader (`SIGKILL`)"**, **"Partition Node"**, **"Inject Bit-Flip / LSE"**, and **"Wipe All Disks & Run PITR DR"** right from the browser, watching real-time LSN commits, VSR-lite view changes, `Last-Event-ID` zero-drop SSE recovery, and live Elle/Porcupine verdicts update via fat morph without page reloads — plus a Stardust-inspired **`snap_as_of(lsn)` time-travel scrubber** to inspect exact historical cluster/table state across any chaos fault!
   - **Wins / Cost**: Turns our VOPR/Podman Jepsen harness into an immediately visual, reproducible live demo and debugging console; ~250 LOC pure Goose reusing `stdlib/sse.goose` + `stdlib/elle.goose`.
