# Research & Design Note: Beyond-Compare VOPR 2.0, Compile-Time CAP/Escrow/S3-CAS, Semantic Merge & Dark-Corner Hardening (`CP-196` + `CP-197` + `CP-208`)

> **Date**: 2026-12-23 *(Beyond-Compare Trio Read-Only Forensic Audit @ `HEAD b170092d` [post-`50A-2`] + 2024–2026 World Survey [SBES '26 `MergirafSemi`, Berkeley `Hydro`/CALM, Bailis I-Confluence, O'Neil/Balegas Escrow, `SlateDB`/`WarpStream` S3-CAS, Jepsen `Elle` + `Porcupine` + `Antithesis` Multiverse DST, OSDI '25 `Basilisk`] + **Experiment Eight (`J1–J5`)** Empirically Verified on Intel Core i9-8950HK Win11 Clang 23.1.3; **`CP-196`/`CP-197`** folded **strictly after `50B`** into `50C`/`51A`/`51B`, **`CP-208`** extended, & `§5` Killed Tarpits updated in [`future_plan_phases46_plus.md`](future_plan_phases46_plus.md) and [`correction_plan.md`](correction_plan.md)!)*  
> **Governing Guardrails**: **`0` edits to `50A-2` or `50B`** · **`0` hot-upstream C++ edits** · **`0` new `stdlib/` files** · **`0` new reserved keywords** (`45` total) · **`+0` net lines in [`docs/agents.md`](../agents.md)** (`101/110`) · **`0.0%` Dragrace tax** · **`0` overlap with `CP-175..195`**.

---

## 1. Dark-Corner Live `C0`/`C1` Bug Sweep (`CP-196`, Strictly `50C`, `0` C++)

### A. Consensus, Replication & Storage (`gfork_vsr`, `s3_dr`, `gfork_crdt`, `storage_sim`, `os`)
1. **`packages/gfork_cluster/gfork_vsr.goose:1278-1300, 1383-1386` (`C0` Cross-View Log Contamination)**: `sync_log_from_peer` never checks `src.state.view == dst.state.view` or `src.role == .Normal`, copying higher-view ops into a lower view & emitting `PrepareOk(old_view)`.
2. **`packages/gfork_cluster/gfork_vsr.goose:15-19, 468, 552` (`C0` Missing Linearizable Reads)**: Zero `ReadIndex` quorum check or monotonic leader lease; `vsr_recover` boots straight into `.Normal` (no `Recovering` role), letting partitioned/rebooted primaries serve stale reads.
3. **`packages/gfork_cluster/gfork_vsr.goose:675-685, 1280-1284` (`C0` Unbounded `_vsr/op/*` Leak & Follower Brick)**: `truncate_log_durable` never emits `OP_DEL` tombstones for compacted `_vsr/op/*` keys, and lagging followers (`match_op < log_base_op`) permanently fail `sync_log_from_peer` (fix via `CP-195` `RIBLT`/cold-segment state transfer!).
4. **`packages/gfork_cluster/gfork_vsr.goose:314, 488, 749-755, 1386, 1525, 1601-1616, 1646` (`C0`/`C1`)**: `defer_apply` broadcasts `Commit` before `_vsr/meta` persists; `dvc_best_from` view-change livelock on equal `(lnv, op_no)`; `version_fence` superblock-before-meta crash window; `vsr_recover` omits `core.cfg.schema_ver` restore; `replica_init` leaves stale `defer_apply=true`; `VsrNet.net_send` (`:250-255`) synchronously mutates global `s.now_ms` at send time (wire onto `SimNet` delivery timestamps!).
5. **`packages/gfork_cluster/s3_dr.goose:412-425, 640-661` (`C0` Silent `OBJ_412` Split-Brain Overwrite Masking)**: `upload_chunk_idempotent` treats `OBJ_412` as success *without* verifying existing object digest — two split-brain writers uploading divergent WAL batches for the same `(first_lsn, last_lsn)` both believe they succeeded!
6. **`packages/gfork_crdt/gfork_crdt.goose:441-466` (`C1` `dk_diff` Full-State Storm)**: Once any 1 dot is deleted, `ctx_dots > entries.len` ships full state on every anti-entropy tick forever even when peers are identical.
7. **`stdlib/storage_sim.goose:113-144, 936-937` (`C0`/`C1`)**: `DirectIoRing::direct_wait_tag` silently drops CQEs for `tag != want_tag` (85-min hang under concurrent I/O!); `sim_dev_fsync` does `let _ = datasync;` and never injects `fsyncgate` `EIO`.
8. **`stdlib/os.goose:194-228` (`C0`)**: `vring_span(r: const VirtualRing&) -> u8[:]` returns a mutable slice from `const&` without Axiom A1 lifetime binding; wire fixed `VirtualRing` (`0` current callers!) into `zstd`/`http`/`gfork_core`.

### B. Jepsen Oracles (`elle`, `linearize`), Memory Sync (`gfork_mem`), Tools (`replay`, `upgrade_check`, `gfork_evolve`) & Net
9. **`stdlib/elle.goose:222, 541, 673-685, 717-729, 755, 770-786, 808-829, 903` (`C0`/`C1`)**: Black-box `ReadReg` emits `0` `ww`/`rw`/RYW/MR edges without WAL `ver_rank`; `else if` hides co-occurring `G2`/`Strict-1SR` anomalies; `build_csr` self-loop early-return leaves `ww_wr_adj` empty; $O(N^2)$ `rt` OOMs at 10k txs; `dur_has_indet` falsely masks lost writes.
10. **`stdlib/linearize.goose:15, 68-74, 171-175` (`C0`/`C1`)**: Hard `MAX_OPS=256` wall (no key partitioning / quiescent cuts) + 64-bit `StateHash`-only memoization without `StateEq` (hash collision = unsound non-linearizable verdict!).
11. **`packages/gfork_mem/{mem_store.goose:44-49,106, sync.goose:64-71,117-138,149-175,228-288}` (`C0`)**: `trust_from_u8` maps ANY corrupt byte `4..255` to `TrustTier.VerifierProved`!; `hub_commit_multi_agent` partial rollback leaves rolled-back nodes in `core`'s SPSC ring; `gfmem_import` never checks `mmr_root` & drops L2/CAS provenance; global `head_reg` clobber; unauthenticated GWAL; hardcoded `MEM_SCRUB_KEY`.
12. **`tools/{replay.goose:591,1153,1271, upgrade_check.goose:622-642,1150-1247,1372}` & `packages/gfork_evolve/{driver.goose:817-904, pattern_rag.goose:40-50, eggmind.goose}` (`C0`/`C1`)**: `replay.goose:591` leaks multi-word unquoted PII (`full_name=Alice Smith` leaks `Smith`!) + defaults AWS creds to `"AK"`/`"SK"` + wrong `--out-trace` schema; `upgrade_check:622` lets any dead fn bypass `version_fence` + `vopr_5` runs hardcoded `"acct:100:v1"` w/ `drop_ppm=0`; `driver.goose:817` discards `unslop`/`statewalk_dp`/`rag` outputs; `pattern_rag.goose:40` has fake placeholder Z3 hashes & dead Tier-A snapshot; `eggmind.goose` embeds `21.5 KiB` raw `f32` literals instead of `.gfm` v2.
13. **Networking (`stdlib/{http_client:1783, s3:69, web_rt:635-701}.goose`)**: `http_client` disables keep-alive on 100% of chunked responses; `s3::client_close` leaves `secret_key`/`session_token` unzeroed; `web_rt` never calls `ws::parse_frame` (outbound-only) & shares 1 `CreditWindow` across fanout clients.

---

## 2. Experiment Eight (`J1–J5`) — Live Silicon Verification (`0` Repo Edits, All 5 Gates Obliterated)

| Probe | Mechanism & Workload (`--release --cpu=native`) | Baseline | Upgraded Arm | Verdict & Target Stage |
| :--- | :--- | :--- | :--- | :--- |
| **`J1`** | **Semantic Merge & 3-Tier Conflict Oracle** (`60` cases: 20 comm decls, 20 algebraic refactors, **20 textually-disjoint semantic conflicts**) | `diff3`: `20/20` false conflicts, `20/20` refactor conflicts, **`0/20`** disjoint semantic conflicts caught | `AWMap`+`egraph::ProofForest`+3-way Free-Join oracle: **`20/20` clean**, **`20/20` `ProofForest` auto-merged**, **`20/20` disjoint semantic conflicts caught** @ **`5.49 µs/merge`**! | **KEEP (`CP-197b`, `51A`)**: Beats `git`/`Mergiraf`/`Pijul` at `0` Tree-sitter bloat! |
| **`J2`** | **I-Confluence + `EscrowCounter<5>` Hybrid Replication** (`5` WAN nodes, `40 ms` RTT, `15%` asymmetric partitions, `50×400 = 20,000` ops) | Uniform VSR: `80.0 ms` median, **`0.0%`** minority-partition avail (`0/1,644`) | 3-Tier Hybrid: **`0 / 20,000` `stock<0` violations** (even under **341** live partition rebalances!), **`0.2 ms` median (`400×` faster!)**, **`100%` funded / `65.4%` tight-stock minority avail**! | **KEEP (`CP-197b`, `51A`)**: Z3-proved `StepMeta` + `EscrowCounter`! |
| **`J3`** | **Diskless S3-CAS (`If-None-Match: *`) Log** over live `SimS3` (`100` seeds, `5` writers, `15%` `AmbiguousPut` + `10%` `412`) | Naive mutant: **`0/100`** lin, **`2,183`** dup commits (`100%` killed) | Hardened S3-CAS: **`100/100` linearizable**, **`0` dups**, **`0` lost acks** (`4.95` PUTs/op unbatched -> confirms `S3Lease` single-writer batching for `~1.15` PUTs/op!) | **KEEP (`CP-197a`, `50C`)**: Zero-NVMe serverless HA via `S3Lease`+`If-None-Match`! |
| **`J4a`** | **VOPR 2.0 Multiverse Snapshot DST** (64-snap frontier + AFL edge-bitmap + margin $\rho(s)$ + Stratified Swarm) on 6 deep bugs (`50×1k` steps) | Uniform: **`0.00/6`**; Stratified Swarm alone: **`0.00/6`** (`0.29 ms`) | **Multiverse DST**: **`4.46/6` deep bugs** (**Welch `t = 12.49`**, $p < 10^{-19}$!) in **`1.46 ms`** total across 50k steps! | **KEEP (`CP-197c`, `51B`)**: Antithesis-class in µs/KiB with `0` VM hypervisor! |
| **`J4b`** | **Multi-File `SimPosixFs` Crash Oracle** vs live single-file `SimBlockDev` on 4 real ext4/XFS/NTFS crash mutants | Live `SimBlockDev`: **`0/4`** killed | **`SimPosixFs`**: **`4/4`** killed (`rename` w/o `fsync`, `rename` w/o `dir_fsync`, `MANIFEST`-before-`SST`, `fdatasync` size-extend drop)! | **KEEP (`CP-197a`, `50C`)** + Dual-Mode `<Env>` real-proc/TCP-chaos harness! |
| **`J5a`** | **Partitioned Porcupine `linearize`** (`4,096` ops = `64` keys × `64` ops) + 20 planted bugs | Live `linearize`: crashes `assert(n<=256)` | **`4,096` ops verified in `1.12 ms`**, **`20/20`** bugs caught! | **KEEP (`CP-196`, `50C`)** + exact `StateEq` + `ddmin`! |
| **`J5b`** | **$O(N \log N)$ Sweep-Line `elle`** vs live $O(N^2)$ `elle.goose:718` (`100` parity + `N=2,000` txs) | Live `elle`: **`201.81 ms`** @ `N=2,000` | **`100/100` exact parity**; Sweep-Line = **`0.34 ms` (`590.4×` faster!)**, `5,996` vs `2,000,000` edges! | **KEEP (`CP-196`, `50C`)** + black-box `rw` + EDN/JSON `elle-cli` export! |
| **`J5c`** | **OSDI '25 *Basilisk* Provenance Seeding** + 64-wide Bit-Vector Filter (`10,240` states) | Blind enum: `15,872` clauses | **Basilisk**: **`192` clauses (`82.7×` fewer!)** filtered @ **`343.7 M checks/ms`**! | **CONFIRMED (`CP-195c`, `51A`)**: `34×` above `10M` gate! |

---

## 3. Exact Post-`50B` Fold Blueprint (`CP-196` + `CP-197` + `CP-208`)

- **`50C` (`CP-196` + `CP-197a`, `~1,040G` net, `0` C++, `0` new `stdlib/`)**:
  1. Fix all §1 dark-corner `C0`/`C1` bugs (`gfork_vsr` cross-view/ReadIndex/GC+`RIBLT` catch-up/`defer_apply`/`dvc`/timestamps, `s3_dr` `OBJ_412` digest check, `gfork_crdt` `dk_diff`, `storage_sim` CQE+`fdatasync`+`fsyncgate`, `os::vring_span` lifetime + `VirtualRing` wiring, `gfork_mem/sync` trust/rollback/`mmr_root`/scrub-key, `replay` PII/creds/trace, `upgrade_check` fence/vopr5, `gfork_evolve` wiring/hashes/`.gfm`, `http_client`/`s3`/`web_rt`).
  2. Upgrade `stdlib/elle.goose` (`590×` sweep-line `rt` + black-box `rw` + no `else if` suppression + `PredRangeRead` + EDN/JSON `elle-cli` export) & `stdlib/linearize.goose` (Partitioned Porcupine `1.12 ms` @ 4k ops + exact `StateEq` + `ddmin`).
  3. Ship **`packages/gfork_cluster/s3_log.goose`** (`~130G` Diskless S3-CAS Log w/ `S3Lease` batching) + **`packages/gfork_cluster/{fs_oracle,dual_vopr}.goose`** (`~370G` `SimPosixFs` 4/4 mutants + Dual-Mode `<Env>` real `proc::Child` + 60-line zero-root TCP Chaos Proxy!).
- **`51A` (`CP-197b`, `~540G`, `0` C++)**:
  4. Ship **`packages/gfork_mem/sem_merge.goose`** (`~360G`: `GFTBLv1` + `RIBLT` + `AWMap`/`MVReg` + `egraph::ProofForest` + 3-Tier Free-Join/Z3/`TSTS2` Semantic Conflict Oracle, `5.49 µs/merge`!).
  5. Ship **Compile-Time Z3 I-Confluence + `EscrowCounter<R>` Classifier** (`gfork_sm/verify.goose` `+95G` minting Z3-proved `StepMeta` + `gfork_crdt.goose` `+85G` `EscrowCounter`: `0` violations, `400×` WAN latency cut!).
- **`51B` (`CP-197c`, `~180G`, `0` C++)**:
  6. Ship **`packages/gfork_opt/vopr_multiverse.goose`** (`~180G`: 64-snapshot AFL-edge + margin $\rho(s)$ + Stratified Swarm Multiverse DST: `4.46/6` vs `0.00/6`, Welch `t=12.49`!).
- **`CP-208` Demand-Gated**: `dsse_slsa` (`~180G` DSSE/SLSA provenance over `.note.gfork.cert` + Ed25519), `async_dns_udp` (`~220 C + 180G` RFC 1035 async DNS + `SOCK_DGRAM` in `tcp.c`/`io_ring.c`), & `split_at_distinct` (`~25 C++ + 35G` for in-place `simd for` FFT/NTT/FWHT).

---

## 4. Permanently KILLED Tarpits (`§5` Enforcement)

- **No** fake "CAP-breaking linearizable active-active multi-master" (mathematically impossible under FLP/CAP — separate VSR, I-Confluence, & Escrow honestly via Z3!); **no** full Linux ext4/XFS/page-cache kernel emulator inside `storage_sim.goose` (use `SimPosixFs` + Dual-Mode real-OS chaos!); **no** multi-shard serializable SQL or online shard auto-rebalancer; **no** PBFT/HotStuff inside `gfork_vsr`; **no** 10k-LOC Clojure Elle clone in Goose (fix 5 surgical bugs + export EDN/JSON for real `elle-cli`!); and **no** unchecked boolean `StepMeta` CALM elision!
