# Follow-Up Roadmap (Phases 31–35): Sigil Hygiene, Beyond-Spock Native `@spec`, Unbounded Comptime, Jepsen-at-Home VOPR, Verified Storage (`GforkCore`/`KV`/`Records`/`Columns`) & Content-Addressed Distributed Compute

**Date**: 2026-12-13  
**Branch**: `fork` (following **Phase 0 + Phases 11–30 ✅ COMPLETE** at `53397031`, synced with upstream `origin/master` `53f6ea2a`).  
**Predecessors**: [Phases 11–15](next_horizon_plan.md) | [Phases 16–21](next_stage_plan_phases16_19.md) | [Phase 0 + Phases 22–30 (COMPLETE)](followup_plan_phases22_plus.md)  
**Primary Research Blueprints**:
1. [Beyond Spock: Native Goose `@spec`, `#`/`@`/`$` Sigil Hygiene, GPU Exact BFS & Unbounded Observable Comptime](research_beyond_spock_native_specs_and_unbounded_comptime.md)
2. [`GforkCore` + Focused Verified Storage Engines (`GforkKV`, `GforkRecords`, `GforkColumns`), Zero-SQL, DR, Jepsen-at-Home & Blood/Unison Codebase Synergy](research_gforkdb_verified_storage_and_jepsen_at_home.md)
3. [Blood Programming Language — Architecture, Speed & Benchmarks](research_blood_language.md)

---

## 0. Standing Rules (Inherited & Tightened)

- **Strict 4-Sigil Clarity (ZERO Exceptions, 100% Grep-Exact for Humans & Agents)**:
  - **`#` / `#!`** = **Compile-Time & CodeGen** (`#if`, `#for`, `#assert`, `#requires`, `#run`, `#insert`, `#check`, `#import*`, `#platform`, `#html"""..."""`, and compile-time/codegen attributes `#hot`, `#cold`, `#inline`, `#gpu::kernel`, `#web::get`, `#!web::static_text`, `#init_db`, `#json`, `#record`, `#reducer`, `#pk`, `#unique`, `#index`, `#skip`, `#const_check`, `#comptime(native)`, `#budget(...)`).
  - **`@` / `@!`** = **Formal Methods, Verification & Proofs ONLY — ZERO EXCEPTIONS** (`@monoid`, `@associative`, `@commutative`, `@must_use`, `@expect`, `@sometimes`, `@spec::*`, `@vopr::*`) — zero runtime codegen side effects!
  - **`$`** *(inside strings & templates)* = **String Interpolation & Template Control Flow** (`"${x}"`, **`$for`**, **`$if`**, **`$else`**, **`$do { ... }`**, **`${=raw}`**, `$$` escape) — zero conflict with CSS `#fff`, URL `#anchors`, prices `$100`, or jQuery `$(...)`, eliminating the last non-verification `@` in the entire language!
  - **`const`** = **Immutability & Compile-Time Values** (`const X = 1`, `const u8[:]`, `<const N: i64>`, plus ~15-LOC legacy `const if`/`const for` parser alias kept strictly for conflict-free upstream merges).
- **Zero-SQL Native Storage & Split Over Hybrid**: Compile schema/query/reducer constructs directly in Goose (`-O3 --lto` / `#gpu::kernel`) with zero SQL parse/VM/serde tax; keep `GforkKV`, `GforkRecords`, and `GforkColumns` focused and zero-compromise over one proved `GforkCore` substrate.
- **Availability, Durability & Disaster Recovery (DR) From Day One**: No storage phase is done without `O_DIRECT` + parent-dir `fsync`, continuous checksum scrubbing, clock-independent VSR-lite quorum, content-addressed BLAKE3 online incremental snapshots, hash-chained WAL archiving + PITR, and Total-Cluster-Annihilation DR drills passing in VOPR & real Jepsen!
- **0 new reserved keywords**, **0 compiler warnings** (Win Clang + WSL2 GCC/Clang), **100% `tree-sitter` / `format.py` / `lsp_protocol.py` parity**, mandatory multi-round `/ponytails` convergence (`0 P0, 0 P1, 0 P2`) before every commit, and measured before/after benchmarks with exact `×` win/loss factors.

---

## 1. Carry-Over & Parked Ledger Audited from `followup_plan_phases22_plus.md` (Zero Details Lost)

Every deferred, parked, or incomplete secondary item across Phases 0–30 was audited so nothing falls through the cracks:

| Item (Origin in Phases 22–30 Plan) | Disposition in Phases 31–34 | Rationale |
| --- | --- | --- |
| **`test/lsp_protocol.py` sync gaps** (`eprint` missing from `docs/reference.md §25`; `test/lsp/broken_decls.goose:17` `fn apply(f, x: i64)` vs grouped params) | **Phase 31A (Immediate hygiene)** | Restore 100% green `lsp_protocol.py` without hacks |
| **Unmerged upstream PRs** (`rfc-par-for`, `#495`, `#426`, `#347`; `dispatch-enum` vs `#for variants<E>`) | **Track on every per-phase upstream sync** | Pull automatically when upstream merges or adopt selectively if needed |
| **Phase 30C remaining dogfood** (`stdlib/dispatch.goose` in `http::mime_for_ext` & `stdlib/cli.goose`; scoped `sqlite::with_row` zero-copy `col_text_view`) | **Phase 34C (Quick polish)** | High-ROI cleanup; `GforkRecords` supersedes SQLite on hot Conduit path |
| **Phase 30D last 2–3% Plaintext/Churn gap vs `fourneau-zig`** (`0.98×` / `0.97×`: `io_ring` `MSG_WAITALL` + `IOSQE_CQE_SKIP_SUCCESS` & optional `SEND_ZC`) | **Phase 34C (Quick perf closure)** | Flips all 6/6 core HTTP workloads strictly > 1.0× Zig |
| **GPU TLA+ frontier hashing** (parked in Phase 28 due to PCIe break-even on naive per-level copies) | **Revived properly in Phase 31C** | Solved via **VRAM-resident seen-table + double-buffered frontiers** (0 per-level PCIe state copies!) |
| **Full 16B `NodeIdx` SoA AST + MIR → TPDE direct native backend** (parked post-Phase 29B) | **Parked (trigger-gated)** | Resident `goose dev` hits `32.9–45.3 ms` (`16.7–21.0×`) & cold 96k LOC hits `104–152k LOC/s`; re-open only when 1M+ LOC cold builds need it |
| **Value-semantic deferred features** (`freeze(pool)`, `local` view structs, linear coro `cancel(f)`) | **Parked (demand-gated)** | Re-evaluate if `GforkCore`/`GforkRecords` MVCC snapshots show concrete ergonomic win for `freeze`/`local` |
| **Bounded `#syntax` DSL islands** (`#sql`, `#wire`, `#routes`) | **Parked (demand-gated)** | General `#syntax jai` permanently cut; `#record`/`#sql` may use existing `#tag"""..."""` + `#insert #run` with 0 parser bloat |
| **Optional web/dev/runtime secondary polish** (`goose dev` Tier 3 live `AppState` migration, streaming Brotli/Zstd, RFC 9842 dicts, ACME HTTP-01, fast float lexer without `strtod`, JIT `return ... from` w/ threads) | **Parked backlog (pick off as needed)** | Non-blocking for verification, storage, or dragrace goals |

---

## 2. Phase Dependency Map & Exit Gates

```mermaid
flowchart LR
    P30["Phase 30 (DONE):<br/>--release/--lto, io_ring, Conduit SQLite"]
    P31["Phase 31: Sigil Hygiene, Unbounded Comptime & Beyond Spock<br/>31A: # vs @ split + observable unlimited #check + LSP sync<br/>31B: --exact BFS, Z3 Arrays/CTI/BMC, CTL/LTL/POR, --trace v2<br/>31C: Native @spec locality, tla2goose --lift, GPU Exact BFS"]
    P32["Phase 32: General Jepsen-at-Home & TigerBeetle VOPR<br/>32A: BlockIo (io_ring O_DIRECT) + SimBlockDev fault engine<br/>32B: linearize.goose (Porcupine) + elle.goose (Adya DSG)<br/>32C: V4 --check-coverage, swarm/shrink, BUGGIFY, GPU VOPR"]
    P33["Phase 33: GforkCore (HA+DR) + GforkKV + GforkRecords & Real Jepsen<br/>33A: Spec-first GforkCore (A/B SB, WAL, Scrub, VSR-lite, Snapshots, PITR)<br/>33B: GforkKV + Real Podman/WSL2 Jepsen/Elle + Cluster-Wipe DR Drills<br/>33C: Zero-SQL GforkRecords + Conduit shadow parity & 5-8x SQLite showdown"]
    P34["Phase 34: GforkColumns (DuckDB+GPU), CDC & Carry-Over Polish<br/>34A: 2048-row soa morsels, zone maps, AVX2 codecs, par for<br/>34B: VRAM GpuColCache + #gpu::kernel @monoid (80+ GB/s) + WAL CDC<br/>34C: io_ring CQE_SKIP/SEND_ZC + dispatch in http/cli"]
    P35["Phase 35: Blood/Unison Content-Addressed Codebase & Distributed Compute<br/>35A: BLAKE3-256 semantic AST/proof/obj store in GforkKV (replaces 6 caches)<br/>35B: Compile-time effects&lt;F&gt;() + ship pure/GPU/spec tasks by 32B hash<br/>35C: Distributed GforkColumns + Distributed GPU BFS/VOPR cluster runner"]
    P30 --> P31 --> P32 --> P33 --> P34 --> P35
```

| Phase | Theme | Measured Exit Gates | Dogfood Gate |
| --- | --- | --- | --- |
| **31** | `#`/`@`/`$` Sigil Hygiene, Observable Unbounded Comptime & Beyond-Spock Engine | 0 mixed `#`/`@`/`$` notes/templates repo-wide; `lsp_protocol.py` + `format.py` + `tree-sitter` 100% green; CLI `#check` runs unbounded with live stderr heartbeats + recursion/RAM guards + cached native `-O3`/GPU tier; `--exact` 0-collision BFS; Z3 Arrays + CTI + BMC; CTL/LTL/deadlines/history/POR/coverage; compiled `--trace` v2; `tla2goose --lift` lifts `docs/design/*.tla` cleanly; GPU VRAM exact BFS **≥ 50M states/s** on GTX 1050 Ti | Migrate all stdlib/tests/Fourneau to `#`/`@`/`$` split (`$for`/`$if`/`$do` in `#html`); lift `io_ring.tla` & `gpu_stream.tla` to native `@spec` |
| **32** | General "Jepsen-at-Home" & TigerBeetle VOPR Framework | `SimBlockDev` kills seeded torn-write, missing-`fsync`, missing-dir-`fsync`, bit-flip, stale-read & asymmetric-partition bugs; `linearize.goose` & `elle.goose` catch seeded G0/G1/G-single/G2/RT/durability anomalies; V4 `--check-coverage` + swarm + seed shrinking + `sim::fault`; GPU VOPR runs **≥ 1,024 seeds in parallel** and reproduces failing seed bit-for-bit on CPU | Self-test harness against seeded broken KV/WAL mutants (100% kill rate) |
| **33** | `GforkCore` (Durability + HA + DR) + `GforkKV` + Zero-SQL `GforkRecords` & Real Jepsen | `GforkCore` specs proved unbounded/exact **before** code; `GforkKV` passes **100k VOPR seeds + exhaustive crash-at-every-write + Total-Cluster-Annihilation PITR DR drills + real Podman/WSL2 Jepsen/Elle green flags**; Zero-SQL `GforkRecords` (`#record`/`#reducer`) passes `--db-engine=shadow` **100% byte-for-byte JSON parity** vs SQLite; WSL2 Conduit: `GET /api/articles` **≥ 4.5×** SQLite/Zig, `GET /:slug` **≥ 2.0×**, `POST /favorite` & `/comments` **≥ 2.5×** | `bench/fourneau/conduit.goose` running `--db-engine=sqlite\|gfork\|shadow` with zero SQL on hot path |
| **34** | `GforkColumns` (DuckDB + GPU), Async WAL→Columnar CDC & Phase 30 Carry-Overs | Zero-SQL 10M-row Filter+GroupBy: CPU `par for` **≥ 30×** SQLite, VRAM `#gpu::kernel` `@monoid` **≥ 60 GB/s** (**≥ 200×** SQLite, 0 mismatches vs CPU); async WAL→Columnar CDC adds **0% OLTP latency regression** on `GforkRecords`; Plaintext/Echo/Churn H1 all **> 1.0×** `fourneau-zig` | `bench/gfork_columns/` OLAP suite + HTAP live analytics on Conduit WAL + `dispatch.goose` in `http`/`cli` |
| **35** | Blood/Unison Content-Addressed Codebase (`GforkKV`) & Distributed Compute | Semantic BLAKE3-256 AST store in `GforkKV` replaces 6 ad-hoc compiler cache dirs (**0 recompiles / 0 Z3 re-proofs** on var rename / reformat / file move); `effects<F>()` gates remote execution; 2-node LAN/Podman cluster executes distributed `GforkColumns` queries & sharded VOPR/BFS tasks strictly by 32-byte hash | `goose` compiler, `ResidentDevSession`, `z3cache`, and `tla_cache` all dogfooding `GforkKV` |

---

## 3. Detailed Phase Breakdown

### Phase 31 — Strict `#`/`@` Sigil Unification, Observable Unbounded Comptime & Beyond-Spock Engine
Grounded in [research_beyond_spock_native_specs_and_unbounded_comptime.md](research_beyond_spock_native_specs_and_unbounded_comptime.md):
1. **Stage 31A — Sigil Hygiene (`#` vs `@` vs `$`), LSP Sync & Observable Unbounded Comptime**:
   - **Sigil unification (`src/ast.h`, `src/parser.h`, `src/dump.h`, `src/format.h`, `src/codegen.h`, `src/optimize.h`, `src/gpu_emit.h`, `tree-sitter/*`, `stdlib/template.goose`, `stdlib/*`, `bench/*`, `test/*`)**: Parse `#note` / `#!note` into `Note` with `NoteKind::Comptime` vs `NoteKind::Verify` (`@`/`@!`); switch `stdlib/template.goose` control flow from `@for`/`@if`/`@else`/`@{...}`/`${@raw}` to **`$for`/`$if`/`$else`/`$do { ... }` / `${=raw}`** (`$$` escape) so `@` is **100% exclusively Formal Methods & Verification with zero exceptions**; migrate all existing fork files cleanly (0 legacy dual-sigil debt).
   - **LSP hygiene**: Reconcile `test/lsp_protocol.py` (`eprint` in `docs/reference.md §25` / `goose_spec.md` or fork-builtin sync + `broken_decls.goose:17` grouped-param interaction) so full `lsp_protocol.py` is 100% green.
   - **Observable, unbounded comptime (`src/main.cpp`, `src/comptime.h`, `src/runtime/*`)**: CLI default `--comptime-limit=0` (unlimited), `goose lsp` 2s cache-only bound; automatic stderr progress heartbeat past `1.5s` + `comptime::progress(label, done, total)` builtin; call-depth/cycle infinite-recursion detector, `--comptime-mem` cap, non-fatal zero-progress stall warning; cached native `-O3` + GPU `#comptime(native)` `#check` tier (`$GOOSE_HOME/checkbin/<hash>`) with clean `SIGINT` checkpoint/resume.
2. **Stage 31B — Full Spock Parity + Beyond Engine (`tools/tla/`, `src/tu_z3.cpp`)**:
   - `--exact` 0-collision state comparison in `tools/tla/engine.goose` (reusing already-packed `sts` rows).
   - Upgrade `tla2goose --chc` → `prove`: Z3 Arrays/Sets/Records, 1/k-induction **CTI** model extraction, and automated **SMT BMC** reachability triage.
   - Upgrade `tools/tla/live.goose`: CTL (`possible` `EF` / `inevitable` `AF` / `AG EF` in O(V+E) over CSR `g_off`/`g_dst`), general LTL Büchi tableau, past-time history & step-bounded deadlines, DTMC probabilistic checking, static read/write-set POR, and per-action/guard hit-count coverage (`--coverage`).
   - Production `--trace` v2 (interpreter + compiled Tier-2): partial state observations, action labels, multi-step stuttering, field-level diff against closest enabled `Next` transitions, and unified `--format=json|sarif` verdicts across `tlc`/`tla2goose`/`auto.goose`.
3. **Stage 31C — Native Goose `@spec` Locality, `tla2goose --lift` & Verified GPU Exact BFS**:
   - `stdlib/spec.goose`: `@spec::model`, `@spec::action`, `@spec::invariant`, `@spec::sometimes`, `@spec::temporal`, `@spec::refines(Model::act, view = ...)` sharing host `sealed struct invariant` types, synthesizing Z3 refinement checks + zero-JSON in-memory `goose sim` trace hooks, selective `#check #run spec::verify(Model, .{ select: .Only([...]) | .All, exact: true, gpu: .Auto })`, and LSP inline spec badges (`✓ proved unbounded`, `✓ 4.2M exact states`, `⚠ CTI`).
   - `tla2goose --lift`: automatic `.tla` + `.cfg` (+ PlusCal) → idiomatic typed Goose `@spec` migrator, plus thin `#check #run tla::check(...)` interop.
   - **Verified GPU-Resident Exact Frontier BFS**: VRAM-resident open-addressed exact hash table + double-buffered frontiers compiled through Phase 28's Z3-proved abortfree/race-free `#gpu::kernel` (PTX 6.0 / SPIR-V), with `io_ring` NVMe out-of-core spill for multi-billion/trillion-state checks.

### Phase 32 — General "Jepsen-at-Home" & TigerBeetle VOPR Storage Verification Framework
Grounded in [research_gforkdb_verified_storage_and_jepsen_at_home.md](research_gforkdb_verified_storage_and_jepsen_at_home.md) (Part I):
1. **Stage 32A (`stdlib/storage_sim.goose`)**: Unified `BlockIo` trait/interface backed by `DirectIoRing` (`io_ring` `O_DIRECT` + `IORING_OP_READ`/`WRITE`/`FSYNC`/`FDATASYNC` & Windows overlapped IOCP) and `SimBlockDev` (write-cache reordering across fsync barriers, 512 B sector-granular torn writes, silent bit-flips, LSE `-EIO`, misdirected/stale reads, gray slowness, asymmetric network partitions, clock skew, and exhaustive crash-at-every-write-boundary replay).
2. **Stage 32B (`stdlib/linearize.goose` & `stdlib/elle.goose`)**: Porcupine-class bitmask Wing–Gong/Lowe linearizability checker (reusing pure `@spec` sequential models directly, handling indeterminate/crashed ops) + Adya DSG cycle detector (G0, G1a/b/c, G-single, G2-item, G2, strict serializability `rt`, read-your-writes, monotonic reads, crash durability).
3. **Stage 32C (VOPR Engine & GPU Multi-Seed Fuzzing)**: Runtime V4 `--check-coverage` fire counters, swarm fault masks (`sim::swarm`), automatic failing-seed delta shrinking (`sim::shrink`), `sim::fault` (BUGGIFY), `--verify-determinism` double-run hash check, and `#gpu::kernel` parallel multi-seed VOPR campaigns (`1,024–16,384` seeds in parallel on GPU with exact CPU seed replay).

### Phase 33 — `GforkCore` (Durability + HA + DR) + `GforkKV` + Zero-SQL `GforkRecords` & Real Jepsen Gate
Grounded in [research_gforkdb_verified_storage_and_jepsen_at_home.md](research_gforkdb_verified_storage_and_jepsen_at_home.md) (Part II):
1. **Stage 33A — Spec-First `GforkCore` (`packages/gfork_store/` / `stdlib/gfork_core.goose`)**: Double-buffered 4 KiB A/B superblock + `O_DIRECT` + parent-dir `fsync` + CRC32C hash-chained `io_ring` group-commit WAL + continuous background checksum scrubbing + lock-free MVCC epoch reclamation + clock-independent VSR-lite 3–6 replica consensus (with protocol-aware LSE online repair & deterministic bit-identical compaction) + BLAKE3-256 content-addressed online incremental snapshots + continuous WAL archiving & PITR `restore --until` — proved **before/during/after** via `@spec` + Z3 Spacer/CTI + exact CPU/GPU BFS + `SimBlockDev` VOPR + Elle.
2. **Stage 33B — `GforkKV`, Real External Jepsen/Podman Gate & Cluster-Wipe DR Drills**: Clean strict-serializable transactional KV store over `GforkCore`; passes 100k VOPR seeds + exhaustive crash-at-every-write + **Total-Cluster-Annihilation PITR DR drills** (`rm -rf` all disks → restore from BLAKE3 snapshot + archived WAL → 0 lost acked writes) + **real multi-process Podman/WSL2 Jepsen/Elle nemesis** (`SIGKILL`, `iptables` partitions, disk latency/faults, clock skew) with **100% green flags**.
3. **Stage 33C — Zero-SQL `GforkRecords` & Official Conduit Showdown (`bench/fourneau/conduit.goose`)**: Native language schema & typed operations (`#record`/`#junction`/`#pk`/`#unique`/`#index`/`#reducer` → `#insert #run` compiles directly to `-O3 --lto` machine code with zero SQL parsing/VM/FFI/serde!), `soa struct` slabs, SwissTable unique indexes, bitmap favorites + O(1) `fav_count`, pre-sorted `created_at` ring, zero-copy MVCC views into `json::format_string`, startup `import_sqlite(ROUX_DATABASE)`; `--db-engine=shadow` asserting 100% byte-for-byte JSON parity vs SQLite; full WSL2 + Windows comparative benchmarks vs `Conduit+SQLite` and `fourneau-zig`.

### Phase 34 — Zero-SQL `GforkColumns` (DuckDB + Verified GPU), WAL→Columnar CDC & Carry-Over Polish
1. **Stage 34A — `GforkColumns` CPU Engine**: Immutable 2,048-row `soa struct` row-groups, per-column zone maps (`min`/`max`/`null_count`), Dict/FOR/RLE/bitpack codecs, AVX2/SWAR predicate filters (`stdlib/search.goose` + `stdlib/bits.goose`), and zero-SQL comptime-fused `par for` morsel joins/aggregations.
2. **Stage 34B — VRAM `GpuColCache` + `#gpu::kernel` `@monoid` Analytics & Async WAL→Columnar CDC**: GPU-resident columnar cache (`linear GpuBuf<T>` + `PendingUpload<T>` + `Synced`), comptime schema-specialized `#gpu::kernel` filter+project+`@monoid` tree reductions (**≥ 60–85 GB/s** on GTX 1050 Ti, 0 mismatches vs CPU), and zero-OLTP-tax async WAL tailing from `GforkRecords` → `GforkColumns`.
3. **Stage 34C — Carry-Over Perf & Ergonomics Closure**: Wire `stdlib/dispatch.goose` into `stdlib/http.goose` (`mime_for_ext`) & `stdlib/cli.goose`; enable `MSG_WAITALL` + `IOSQE_CQE_SKIP_SUCCESS` (and optional `SEND_ZC`) in `io_ring` to push Plaintext/Echo/Churn H1 strictly **> 1.0×** `fourneau-zig`; re-evaluate parked backlog (`freeze`/`local`, upstream PRs) with fresh benchmark data.

### Phase 35 — Blood/Unison Content-Addressed Codebase (`GforkKV` Dogfood) & Distributed Compute Path
Grounded in [research_blood_language.md](research_blood_language.md), [research_beyond_spock_native_specs_and_unbounded_comptime.md](research_beyond_spock_native_specs_and_unbounded_comptime.md) (§5.3) & [research_gforkdb_verified_storage_and_jepsen_at_home.md](research_gforkdb_verified_storage_and_jepsen_at_home.md) (§5.5):
1. **Stage 35A — Semantic BLAKE3-256 Codebase & Proof Store in `GforkKV`**: Normalize & alpha-rename Goose AST definitions, hash by BLAKE3-256 (including dependency hashes), and store ASTs, compiled shard `.o`/PTX artifacts, Z3 proofs, and `@spec` verdicts in one crash-safe MVCC `GforkKV` database — replacing 6 ad-hoc filesystem cache directories (`obj/`, `checkcache/`, `z3cache/`, `tla_cache/`, `dev/`, `checkckpt/`) while keeping normal `.goose` files in git. Rename/reformat/move = **0 recompiles & 0 re-proofs**!
2. **Stage 35B — Compile-Time Effect Queries (`effects<F>()`) & Hash-Addressed Remote Execution**: Expose `src/purity.h` effect bits (`IO`, `Fs`, `Net`, `Thread`, `Ffi`) to `#requires`; ship pure/effect-checked Goose closures across worker nodes by **32-byte BLAKE3 hash + typed args** (on-demand transitive dep fetch from `GforkKV`, cached native/PTX/WASI execution).
3. **Stage 35C — Distributed Compute Dogfood**: Run distributed `GforkColumns` analytical queries (pushing fused filter/agg hashes directly to storage nodes holding target 64 KiB BLAKE3 columnar chunks) AND distributed multi-node GPU/CPU BFS & VOPR verification campaigns!
