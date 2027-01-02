# Research & Design Note: Horizon Soundness, `−3,150` LOC Supersession & 5 Meta-Unifications (`CP-194` + `CP-195` + `CP-208`)

> **Date**: 2026-12-23 *(Horizon Trio Read-Only Forensic Audit @ `HEAD cc94230d` [111 `stdlib/`, 111 `packages/`, 38 `tools/`] + 2024–2026 Systems-Venue Survey [OSDI '25 Best Paper **Basilisk**, OSDI '24 **State Embedding**, SIGCOMM '24 **RIBLT**, EuroSys '25 **Eg-Walker**, SIGMOD/VLDB **Free Join**, RocksDB **Ribbon Filter**, Ferragina **PGM-Index**, RFC 10024 / FIPS 203 **`X25519MLKEM768` / `ML-KEM-768`**] + **Experiment Seven (`H1–H5` + `H1b`)** Empirically Verified on Intel Core i9-8950HK Win11 Clang 23.1.3; **`CP-194`/`CP-195`** folded into `50B`/`50C`/`51A`, **`CP-208`** extended, & `§5` Killed Tarpits updated in [`future_plan_phases46_plus.md`](future_plan_phases46_plus.md) and [`correction_plan.md`](correction_plan.md)!)*  
> **Governing Guardrails**: **`0` hot-upstream C++ edits** · **`0` new `stdlib/` files** · **`0` new reserved keywords** (`45` total) · **`+0` net lines in [`docs/agents.md`](../agents.md)** (`101/110`) · **`0.0%` Dragrace tax** · **`0` overlap with `CP-175..193`**.

---

## 1. Wave 1 — 21 Line-Verified Live `C0`/`C1` Bugs & Soundness Cliffs (`CP-194a`)

### A. 16 Critical `C0` Bugs (Double-Spend, Crypto, Security, Data Loss, Deadlock)
1. **`packages/gfork_ledger/gfork_ledger.goose:1391,1402,1525-1606,1649`**: `ledger_open`/`replay_from_core_dev`/`replay_from_s3_dr` only recognize `BATCH_TAG_CKPT (3)` — multi-frame `BATCH_TAG_CKPT_PART (4)` (`>32k` accounts) permanently bricks recovery.
2. **`packages/gfork_ledger/gfork_ledger.goose:1489,2069`**: `apply_ledger_checkpoint` calls `ledger_init()`, wiping `xfr_ht` & `cold_xfr_descs` (`BinaryFuse16`) without persisting completed transfer IDs → **post-checkpoint replay = financial double-spend**.
3. **`packages/gfork_search/gfork_search.goose:876-885,3802-3824`**: `lex_ensure_slot` unconditionally sets `doc_lex_live[sl] = true` & `doc_lex_tenant[sl] = 0` before `lex_index_text` checks liveness → **BM25 `tenant_stats[0].doc_count` stuck at `1`**, and every Tenant `T != 0` insert decrements Tenant 0 to `0` (cross-tenant corruption + zeroed BM25).
4. **`packages/gfork_cluster/s3_dr.goose:630-654`**: `derive_wal_batch_subkey` omits `plain_digest` with fixed `nonce = [0; 12]` → **AES-256-GCM nonce reuse** on WAL microbatch rewrite/view-change (leaks plaintext XOR & GHASH key `H`).
5. **`packages/gfork_cluster/s3_dr.goose:740-774`**: `lazy_evict_lru_if_needed` deletes cached records in `[vmin..vmax]` without unmarking overlapping hydrated chunks → silent false `NotFound`.
6. **`packages/gfork_cluster/s3_dr.goose:525` & `stdlib/gfork_kv.goose:632`**: Discards `bf8_append_slab` failure → misaligned `chunk_fuses` / missing fail-open sentinel → silent false `NotFound`.
7. **`packages/gfork_cluster/s3_dr.goose:1541-1584`**: `pull_cow_replay_slice` never verifies detected interior WAL gaps were filled → silent missing LSNs.
8. **`packages/gfork_crdt/gfork_crdt.goose:13-14,275-293,611-638,724-751`**: `MAX_CLOUD_DOTS == MAX_REPLICAS == 64` → 64 concurrent writers overflow `tmp_dctx.cloud`, permanently deadlocking `MVReg`/`EWFlag`/`DWFlag`/`AWSet`/`AWMap`.
9. **`packages/tls_crypto/src/tls_crypto.c:302-308,783-795,869-892,1197-1208`** *(4 security bugs)*: (a) accepts `< 2048`-bit RSA JWTs (`RS256`/`PS256`); (b) empty `sni` skips `SSL_set1_host` even when `verify_peer==1` (hostname bypass); (c) `goose_tls_ctx_free` wipes `g_tc_alpn_slots` before refcounted `SSL_CTX_free`; (d) `goose_tls_keygen_pem` leaves private-key PEM unzeroed in heap.
10. **`stdlib/http.goose:1127-1134,1185-1222`**: HPACK OOM bomb (uncapped decoded headers/buf), mid-block dynamic table size update (RFC 7541 §4.2), & RFC 9113 §8.3 request smuggling (duplicate `:method`/`:path` overwrite, pseudo-headers after regular headers, uppercase header names).
11. **`packages/gfork_cluster/gfork_wire.goose:567-568,1737-1739`**: **NOP Auth Bypass** — binary `OP_AUTH` & RESP `AUTH` unconditionally return `ST_OK`/`+OK` with zero token verification.
12. **`packages/gfork_cluster/gfork_wire.goose:851-858`**: `OP_CRDT_SYNC` `0x03` CALM frame overwrites instead of merging (`merged.append(val)`).
13. **`packages/gfork_cluster/gfork_wire.goose:2165,2178`**: Persists monotonic `clock_ns()` uptime as durable wall-clock TTL (`_ttl/<key>` corrupt across reboot) + missing `safe_now_ms` clamp at `:1745,1761,1824,2071,2081`.
14. **`packages/gfork_cluster/gfork_stream.goose:658,996-1055,2069-2077`**: Producer dedup wiped on cold seal + reboot; `dlq_purge` RAM-only (resurrects on reboot); WAL frame budget `+32` B under-estimates `42` B max ULEB128.
15. **`stdlib/gfork_kv.goose:1061-1068,1730,3195-3277,3426`**: 2PC `kv_recover` doesn't restore `prep_tx` locks; `kv_scan_range_filter_agg` silently skips cold keys (`!e.is_cold`); OCC `kv_tx_get` never checks `tx.start_lsn` (read skew); `kv_get_large` `"GBLB"` 28 B magic collision + leaked old chunks.
16. **`packages/gfork_search/gfork_search.goose:1976-2006,2129-2137,3374,3461`**: Post-eviction `upsert_doc` doesn't write to cold tier → poisons every subsequent `search_dense_gated_cold` for that tenant; `split_cluster_cow` OOB after eviction.

### B. 5 Structural `C1` Cliffs + 1 Silicon-Caught Perf Cliff
- `stdlib/gfork_core.goose:1230` (`>20` cursors bricks superblock flush & `snap_as_of` empty after `rotate_wal`); `stdlib/arrow_ipc.goose:414,1078` (partial mutation on malformed batch, ignores compression method, `>2 GiB` offset truncation); `stdlib/parquet.goose:413` (`max` `-0.0 → +0.0` PARQUET-1222); `packages/gfork_query/gfork_views.goose:186,449` (zero-weight retracted nodes leak); `stdlib/gfork_kv.goose:3025` (`bt16_delete` never unlinks empty leaves); **`stdlib/bits.goose:266` (`bf8_build` `124.7 ms` 65k-key build cliff — `13.3×` slower than `Ribbon8` in `H1b`!)**.

---

## 2. Wave 2 — `~−3,150` LOC Verified Simplification & 5 Orphaned Zero-Caller Diamonds (`CP-194b`)

### A. `~−3,150` LOC Deletions / Supersessions (100% Disjoint from `CP-181`/`186`/`191`/`193`)
| Target | Superseding Mechanism | Net Delta |
| :--- | :--- | ---: |
| `stdlib/parquet_par.goose:1-533` (`0` non-test importers) + `stdlib/fs_par.goose` (`1` caller) | `50A-Sync` `par for` + `reduce var` | **`−520G`** |
| `packages/gfork_search/gfork_search.goose` (5 hand-rolled hash tables + 3 cold/slice dupes) | `dictionary<K,V>` + shared helper | **`−560G`** |
| Manual elementwise `vsimd::` loops (`gfork_search`, `gfork_opt/{linalg,gp,ad}`, `gfork_evolve`, `gfork_records`, `ws`) | `50A-Sync` `simd for` + `reduce var` | **`−350G`** |
| `stdlib/parquet.goose` (footer/page-decoder/RG-projector dupes + 4× varint/zigzag) | `binary.goose` + shared decoder | **`−320G`** |
| `packages/gfork_ledger/gfork_ledger.goose` (6× replay loops + 1-frame ckpt subsumed by multi-part) | Unified replay + multi-part ckpt | **`−260G`** |
| `gfork_stream` + 5× verbatim `*_ensure_wal_space` (`stream`/`vsr`/`ledger`/`search`) | Shared WAL-ensure helper | **`−250G`** |
| Repo-wide residual dupes: 12× `mix64`, 10× `json_escape`/`parse_json_*`, 6× `to_hex` | `std::mix64`, `json`, `std` | **`−250G`** |
| `gfork_crdt` (3× DotKernel codecs + `awset`/`awmap`), `stdlib/gfork_ckpt` (`100%` dup of `kv_put_large`), `storage_sim` (`direct_write_sync` 98% dup + 4× `direct_wait_tag`), `arrow_ipc` | Canonical single path | **`−535G`** |
| **7 Zero-Non-Test-Importer `stdlib/` Modules** (relocate/prune candidates) | Move `pgwire.goose` (1,152L) out of `stdlib/`; audit `parquet_par`, `ct_sort`, `metrics`, `cli`, `str_pool`, `ring_buffer` | **Hygiene** |

### B. 5 Orphaned Zero-Caller Diamonds Already Built + 1 Immediate Zero-Copy Fusion
1. `gfork_columns::PgmIndex128` (`stdlib/gfork_columns.goose:3807`) → wire into `ChunkMeta`/`parquet`/`gfork_kv`/`gfork_ledger` (+25L 2-level `RecPgm128` gated strictly on `lvl0.segs.len > 2048`!).
2. `gfork_pack::EliasFano` (`packages/gfork_pack/elias_fano.goose:12`) → wire into `gfork_search` postings (`:694-715`, killing 16 B linked-list pointer chasing!) & `csr`.
3. `sim::swarm_init` (`stdlib/sim.goose:180`) → upgrade with 12-line **Groce Stratified-Cardinality** sampling (`H5` `+84%` bugs, `t=9.70`) & wire into `storage_sim`/`gfork_vsr`/`gpu_vopr`.
4. `prof::dudect_t_stat` (`stdlib/prof.goose:588`) → wire into `tools/verify_hw_leaves.goose` & crypto CI (`H4` ML-KEM gate!).
5. `select_codec_with` / `order_predicates_with` (`stdlib/gfork_columns.goose:4013`) → feed via compact `HLL++` distinct sketch.
- **Zero-copy Arrow C Data fix**: `packages/gfork_bridge/arrow_c.goose:96-120` fails closed on ALL nullable & ALL non-`Plain` chunks (`~60G` unlocks zero-copy DuckDB/Polars/PyArrow over compressed tables!).

---

## 3. Experiment Seven (`H1–H5` + `H1b`) — Live Silicon Verification (`0` Repo Edits, All Gates Passed)

| Probe | Mechanism & Workload (`--release --cpu=native`) | Baseline | Upgraded Arm | Verdict |
| :--- | :--- | :--- | :--- | :--- |
| **`H1`** | `RecPgm128` vs `FlatPgm128` vs `EliasFano` vs `SimdBTree16` vs Branchless BSearch (`1M` keys × `100k` queries, `0` errs) | Uniform: `SimdBTree16` `47.8 MB` / `1,030 ns`; BSearch `453 ns`. HeavyTail: BSearch `679.5 ns`, `FlatPgm` `423.2 ns` | Uniform: `FlatPgm128` **`32 B`** (`1.49M×` < BTree!) / **`219.5 ns`** (`4.69×` < BTree); `EliasFano` **`892 KB`** (`9.0×` RAM cut!). HeavyTail (`9.5k` segs): **`RecPgm128` `351.6 ns`** (`1.93×` < BSearch, `20%` < Flat!) | **KEEP (`50C`)**: Gate 2-level `RecPgm128` strictly on `lvl0.segs.len > 2048` (L1 spill). |
| **`H1b`** | Bit-sliced `w=64` **`Ribbon8`** vs live `bits::BinaryFuse8` (`N=256..65536`, `0` FN, `~0.4%` FPR) | `BF8`: `11.25 b/k` @ `2048`; **`124.7 ms`** build @ `65k`; `10.6–12.5 ns` query | **`Ribbon8`**: **`8.50 b/k`** @ `2048` (**`24.4%` smaller**!); **`9.38 ms`** build @ `65k` (**`13.3×` faster**!); `32–35 ns` query | **SPLIT (`50B/50C`)**: `Ribbon8` for Parquet/S3 RGs (`gfork_pack`); `BF8` for hot RAM + fix `bf8_build` `65k` cliff! |
| **`H2`** | Pure-Goose **`RIBLT`** (SIGCOMM '24, ~170L) over `100k` keys, unknown $d \in \{10, 500, 10000\}$ | Full-state sync: `781.25 KB` (`25k` HEADs on S3!) | **`60/60` exact decodes, 1 RTT**: `d=10` **`0.42 KB` (`1,878×` smaller)**, `d=500` **`16.5 KB` (`47.2×`)**, `d=10k` **`318.5 KB` (`1.359×` asymptote!)** | **UNCONDITIONAL KEEP (`CP-195` `50C`)**: Cures `s3_dr` HEAD storm, `gfork_crdt`, `gfork_mem/sync`, & `gfork_vsr` repair! |
| **`H3`** | **`Leapfrog` WCOJ** (`csr::CsrSlice<u32>`) vs Naive/Streaming SwissTable HJ (`K3`, `K4`, Diamond) | `AGM-HubBlowup`: Naive HJ `3.66 ms` (`2.98 MB`), Stream HJ `2.66 ms`; `K4` `25.0 ms`. `ScaleFree`: Stream HJ `5.02 ms` (`K3`) | `AGM-HubBlowup`: **WCOJ `0.58 ms` (`6.28×` faster, `0 B` RAM!)**, `K4` **`6.47 ms` (`3.87×`, `0 B` RAM!)**. `ScaleFree`: unordered Leapfrog `7.43 ms` | **ADAPTIVE *FREE JOIN* (`CP-195` `50C`)**: WCOJ on skewed/cyclic joins; keep SwissTable HJ on low-skew probes! |
| **`H4`** | Pure-Goose FIPS 203 **`ML-KEM-768` 256-pt NTT** ($q=3329$) + `prof::dudect_t_stat` (`4,000` trials) | `ntt_simd_for` (copy-buffered due to §11.3): `3,632 ns` (`8` traps) | **KAT `200/200` bit-exact**; **`dudect` PASS (`max\|t\|=2.09`, `t_p95=1.83`)**; plain **`ntt_scalar` = `656 ns / 1,906 cyc` (`2.13 cyc/butterfly` AVX2!)** | **KEEP PURE-GOOSE `ML-KEM-768` (`50C`), KILL `vpmulhw` C INTRINSIC (`0` C lines!)**; track `simd for` split-slice ergonomics in `CP-208`! |
| **`H5`** | **Stratified-Card Swarm** vs live `sim::swarm_init` vs UCB1 vs No-Swarm (`24` feats, `10` bugs, `80×250`) | No-Swarm: `0.00/10`; live `sim::swarm_init` (`p=0.5`): `2.35/10` | **Stratified-Card**: **`4.33/10` (`+84%`, Welch `t=9.70`, $p<10^{-16}$!)**; UCB1: `4.41/10` (`t=10.55`) | **KEEP 12-LINE STRATIFIED (`50C`), KILL UCB1**: Zero-state stratification captures `98%` of bandit gain! |

---

## 4. 5 Meta-Unifications & Exact Fold Blueprint (`CP-194` + `CP-195` + `CP-208`)

1. **`50B` Piggybacks (`CP-194a-C` + `CP-195a`, `~45` C in `tls_crypto.c` + `~70` Py + `~25G`, `0` hot-upstream C++)**:
   - **OSDI '24 *State Embedding*** inside `CP-192b` `E7` `tools/bce_z3_fuzz.py`: embed concrete-state runtime assertions into generated programs so fuzzing directly catches static BCE/Z3 over-approximation bugs!
   - **`packages/tls_crypto/src/tls_crypto.c`**: fix all 4 live `C0` security bugs (`>=2048b` RSA JWT, `SSL_set1_host` when `verify_peer==1`, ALPN slot lifetime, `secure_zero` private-key PEM) + **15-line RFC 10024 `SSL_CTX_set1_groups_list("X25519MLKEM768:X25519:P-256")`** hybrid post-quantum TLS!
   - Audit & fix **`stdlib/bits.goose:266` `bf8_build`** `124.7 ms` 65k-key build cliff!
2. **`50C` Piggybacks (`CP-194a/b` + `CP-195b`, net `~−2,250G` after `−3,150G` deletions & `+900G` unifications, `0` C++)**:
   - **Wave 1 `C0`/`C1` Hardening**: fix remaining 15 `C0` + 5 `C1` bugs across `gfork_ledger` (multi-part ckpt + persist completed `xfr_ht`/`cold_xfr_descs`), `gfork_search` (BM25 `doc_lex_live` + post-eviction cold sync), `s3_dr` (include `plain_digest` in WAL subkey + LRU unmark + gap verify), `gfork_crdt` (lift 64-replica cap / growable dot cloud), `http` (HPACK caps + RFC 9113 strictness), `gfork_wire` (real `OP_AUTH` check + CALM merge + wall-clock TTL), `gfork_stream`, `gfork_kv`, `gfork_core`, `arrow_ipc`, `parquet`, `gfork_views`.
   - **Wave 2 `~−3,150G` Deletions + 5 Orphaned Diamonds + `arrow_c.goose:96` fix**: execute §2A deletions, relocate `pgwire.goose` out of `stdlib/`, wire `PgmIndex128`/`RecPgm128` (`>2048` segs), `EliasFano` postings, 12-line **Stratified `sim::swarm_init`**, `prof::dudect_t_stat` in `verify_hw_leaves.goose`, `HLL++` -> `select_codec_with`, `arrow_c.goose:96` compressed/nullable export, & **`Ribbon8`** in `packages/gfork_pack/`.
   - **3 Silicon-Proved Meta-Unifications (`~650G`)**: (a) **`UniSync` `RIBLT`** (`~170G` in `packages/gfork_cluster/`/`gfork_crdt/`/`gfork_mem/` — 1-RTT $O(d)$ sync replacing S3 25k-HEADs & full exports); (b) **`UniRel` Adaptive *Free Join* WCOJ** (`~200G` in `packages/gfork_query/` over `csr::CsrSlice` + DBSP $\Delta$, `6.3×` on cyclic/skewed joins, `0 B` RAM); (c) **`#ct_simd` Pure-Goose `ML-KEM-768` (FIPS 203)** (`~280G` under `checkfree`/`@constant_time("strict")`/`dudect`, `656 ns/NTT`, `0` C intrinsics!).
3. **`51A` Piggyback (`CP-195c`, `~140G`, `0` C++)**:
   - **OSDI '25 Best Paper *Basilisk* Provenance Invariants + Atomic Sharding** inside `Endive`/`DistAI` (`51A`): derive candidate inductive clauses structurally by linking each host state variable to the protocol action that produced it (`~10×` faster unbounded-$N$ invariant synthesis than blind predicate enumeration!).
4. **`CP-208` Demand-Gated**: EuroSys '25 **`Eg-Walker`** (`~400G`, curing `lakehouse_relays.goose:837` unbounded Yjs concat when collaborative text CRDT demand lands), BLAKE3 `XMSS/SLH-DSA` over `CompactMmr`, & `simd for` same-root disjoint-slice (`split_at_mut`) ergonomics (surfaced by `H4` §11.3).

---

## 5. Permanently KILLED Horizon Tarpits (`§5` Enforcement)

- **No** full SQL/Postgres/Datalog engine (do NOT expand `pgwire.goose` — relocate out of `stdlib/`); **no** pure-Goose X.509/ASN.1/PKI rewrite (keep BoringSSL/OpenSSL in `tls_crypto.c` with `X25519MLKEM768` + 4 `C0` fixes); **no** unverified learned indexes without exact `±ε` worst-case proof; **no** `vpmulhw` C/runtime SIMD intrinsic (falsified by `H4` — Clang 23 already hits `2.13 cyc/butterfly` on pure Goose `i16`!); **no** stateful UCB1 Bandit-Swarm in `stdlib/sim.goose` (falsified by `H5` — 12-line Stratified-Cardinality captures `98%` with `0` state!); **no** blind WCOJ replacement of low-skew SwissTable hash joins (falsified by `H3` — adaptive *Free Join* only!); **no** consensus rewrite (keep `gfork_vsr`); **no** new thread-pool/actor frameworks (superseded by `50A-Sync` `par for`); and **no** new hand-rolled hash tables, private `mix64`, or elementwise `vsimd` loops!
