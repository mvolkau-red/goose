# Research: Frontier Pillars — 18 Upstream Commits, Self-Host Compiler Soundness, CLI Wave 2, `$12 Server` Showdown, `GforkLedger` & Comptime Physics

> **Date**: 2026-12-15 *(Post-5-Pillar First-Principles Audit + 2 Adversarial Simplification & Technical Hardening Passes)*  
> **Guardrails**: **0 touches to Stages 34A1–34C** (completed/in-flight) · **0 new language keywords** · **Strict 4-Sigil Rule & 5-Axiom Core** · **`docs/agents.md ≤ 110 lines`** · **0% stdlib tax for opt-in packages**  
> **Companion Blueprints**: [Phases 31–36 Roadmap](followup_plan_phases31_plus.md) · [Phases 37–39+ Future Roadmap](future_plan_phases37_plus.md) · [`GforkSearch` vs. Turbopuffer](research_verified_search_engine_and_turbopuffer.md) · [Mechanical Sympathy](../gfork_mechanical_sympathy.md)

---

## 1. Triage of 18 New Upstream Commits (`a8de9df3..34cdaa04`) → Stage 35A Step 0

Audited against live `e:\Dev\goose` (`fork` at `b4dfd802`, `origin/master` at `34cdaa04`):

### 1.1 High-Synergy Adopt (6 Commits)
- **`0cb300fe`** (`random_bytes` fail-closed on Linux `getentropy` error, `#579`) → fixes `runtime_os.h:2627-2645` silent fallback and **eliminates redundant CSPRNG wrapping in Stage 37A `packages/tls_crypto/`**!
- **`52c0f076`** (accept `linear` types in `const query`/`const for` that only name them) + **`21c0eb4c`** (bind optional read type in `fields<T>`, `#562`) → unlocks `#for fields<T>` & `holds_note<T, "secret">` over structs containing `linear` `SecretBytes`/`File`/`GpuBuf` (`src/typecheck_expansion.h:315,561,587` — merge carefully with Gfork's `Q_HOLDS_NOTE`).
- **`62e1b86e`** (NUL-terminated byte strings in `stdlib/binary.goose`, `#565`) → direct acceleration for Stage 37A `stdlib/pgwire.goose` Postgres v3 wire parsing.
- **`de4ce577`** (`decode_utf8` with consumed byte count, `#544`) → streaming URL/OIDC/JSON/LSP cursor scans.
- **`34cdaa04`** (`lsp`: globals named by constants & types) → upgrades `src/lsp_analysis.h:312-339` for const-generic sizes and Stage 38C `#doc` resolution.

### 1.2 Merge-Conflict / Performance Overlap Watch (3 Commits — Reconcile Carefully!)
1. **`6ebe09d3` (AVX2 32B `find_any`/`find_pair`, `#570`)**: Adopt upstream AVX2 `gs_scan_any`/`gs_scan_pair` in `runtime_impl.h` (2× speedup for `stdlib/regex.goose`), **preserve** Gfork's `gs_scan_mask64_*_avx2` (`runtime_impl.h:1807-1862`) and 2-shuffle `gs_nibble_find32_avx2` (`stdlib/search.goose`), and regenerate `src/runtime_inline.cpp`.
2. **`ff77e3c9` (unpadded Base64URL, `#569`)**: Gfork already ships `simd fn encode_url`/`decode_url` with **RFC 4648 §3.5 canonical trailing-bit rejection** (`stdlib/base64.goose:115-209`, called 9× in `stdlib/crypto.goose`). Adopt upstream API naming as alias/unification while **preserving SIMD + §3.5 canonical bit checks** (required for Stage 37B JWT malleability defense).
3. **`2250d2f3` (large regular files directly into builders, `#547`)**: Take upstream's `fstat` large-file fast path in `runtime_os.h:160-199` while **preserving** Windows VEH guard-page commits and `gs_jit_hooks.readfile` comptime dependency tracking.

### 1.3 Pure Soundness & Hygiene Fixes (9 Commits — Clean Merge)
`5de72810` (**important multi-return miscompilation fix** `#554` in `src/clone.h:827-873`), `de31cdae` (coro frame layout `#533`), `30c3f254` (projected root fields shrink soundness `#560`), `54ae773c` (iOS `arc4random_buf` `#540`), `e0ec44ac` (package dylib validation `#542`), `122ce7f7` & `0f76e283` (I/O error reporting `#556`/`#561`), `cd78c772` (`cli_paths.py` `#513`), `7fc46325` (`goose_spec.md` `#559`).

---

## 2. Self-Host Compiler Verification & Soundness (Learning from Goose Forks)

### 2.1 Ground-Truth & Community Fork Lessons
- **Already Live in Gfork**: 3-stage fixed-point self-host bootstrap **`test/goose_in_goose/`** (~4.8K LOC, `stage2 == stage3` byte-identical C, `O0 == O2`, ASan/UBSan, JIT==native in `test/run_tests.py:1299-1460`) + 4-oracle `test/compiler_laws_fuzz.goose` (147 LOC).
- **Fork Lessons Adopted**:
  - **`VK675/goose` (`claims-certificate`)**: Proved the value of `goose claims` (recording why every bounds check was removed or kept in `src/bce.h`) — upgraded here with **exact Bellman-Ford Farkas witnesses + Z3 unsat cores + an independent pure-Goose verifier**.
  - **`ChrisX101010/goose` (`ci/regression-watchdog`)**: Bounded CI regression watchdog with deduplicated failure reports.
  - **`Roadbobek/goose`**: Soundness bug patterns on recursive call-cycle reference stores.

### 2.2 Three High-ROI Soundness Waves (Hardened Against Edge Cases)
1. **Wave 1 — 6-Oracle Differential Compiler Fuzzer & Watchdog (Stage 36B, ~550 LOC pure Goose, 0 C++)**:
   - Expand `test/compiler_laws_fuzz.goose` across **6 oracles**: (1) Comptime `#run`/TinyCC JIT, (2) `--profile checked`, (3) `-O2 --no-bce --contracts=runtime`, (4) `--release`, (5) `--release --lto=thin`, and (6) **Z3 `--verdict` cross-check** (`proved`/`nobc` + runtime abort in `checked` = instant P0 prover bug!).
   - Targeted generators covering real upstream bug classes (`#554` multi-return, recursive cycle stores, `linear+defer+take/replace`, `coro`+growing arrays, wrapping `u64` masks).
   - `tools/regression_watchdog.goose` (~120 LOC): `sim.goose` delta-shrinking + BLAKE3 deduplication + fixed CI time budget + 1-command `--replay <seed>`.
2. **Wave 2 — 4 Self-Dogfooded Compiler `@spec` Models (Stage 36B, ~440 LOC pure Goose, 0 C++)**:
   - `linear_flow_spec.goose` (`src/typecheck_linear.h`), `lifetime_cycle_spec.goose` (`src/typecheck_flow.h`), `bce_domain_spec.goose` (`src/bce.h` gen pinning + `SatAdd`), and `comptime_ratchet_spec.goose` (One-Way Phase Ratchet + Stage 36A CAS) — exhaustively verified in `<500 ms` inside `test/tla_ci.goose`.
3. **Wave 3 — Proof-Carrying BCE+Z3 Certificates (`--verdict --claims`, Stage 38A, ~270 LOC C++ + ~180 LOC pure Goose)**:
   - Fused with Stage 38A's single **`Z3_solver_get_unsat_core`** implementation (powering BOTH `--spec-audit` AND `--verdict --claims`!).
   - **Critical Hardening Applied (`src/bce.h:372-421,972-981` & `src/z3prove.h:3666-3719`)**:
     - **Dual Farkas Certificates**: Emit either `ShortestPath(edges)` OR `NegCycle(cycle_edges)` (on infeasible branches, naive `prev_edge[]` backtracking loops infinitely AND `SatAdd(-CCAP, w) == -CCAP` masks standard Bellman-Ford cycle detection!). Run round-$V$ cycle detection in **exact unclamped `__int128`**, record `l == r && c < 0` contradictions in `AddFactB`, always update `f.prov` on tightening, and cap backtracking with a `visited` bitset.
     - **Non-Magic Z3→BCE Handoff**: Under `--claims`, use `Z3_solver_assert_and_track` with deterministic `PremiseId`s, append `"|C"` to the `vc_cache` key (`z3prove.h:3677`), and tag Z3→BCE edges with `FS_Z3_LEMMA(z3_claim_id)`.
   - **Independent Checker (`tools/verify_claims.goose`, ~180 LOC)**: Verifies endpoint chaining, exact `__int128` weight sum, matching node generations, no circular justifications, and `--audit-policy` allowlisting of `EXTERN_ENSURES` — **zero trust in BCE optimizer complexity!**

### 2.3 Explicitly Rejected Compiler Verification Paths
- ❌ **Rewriting `src/*.h` in Goose**: Permanently severs conflict-free `aardappel/goose` upstream merges and duplicates ~70K LOC of C++/Z3/TCC/LSP plumbing; keeping `test/goose_in_goose/` 3-stage bootstrap + verified pure-Goose tools gets 95% of the benefit at 5% cost.
- ❌ **CompCert/Coq/Lean proof of `src/*.h` or Alive2 translation validation**: Multi-year maintenance wall on a moving target; 6-oracle fuzzing + proof-carrying `--verdict --claims` catches real miscompilations immediately.

---

## 3. CLI Frontier Wave 2 & Core Bleed-Down → Stage 35C

*(Note: `libdeflate`-class `gzip`/`zstd` + 128 KiB streaming `ggrep -z` is already in Stage 34C and excluded here to avoid duplication.)*

| Tool | Remaining Headroom | Frontier Algorithm & `stdlib/` Bleed-Down | Verification & Hardening Gate |
| --- | --- | --- | --- |
| **`ggrep`** | 15–30× multi-pattern `-e`/alternations; 3–4× large repos & `-n` | **SIMD Teddy / Fat-Teddy** (`vpshufb` 8/16-bucket multi-literal prefilter in `stdlib/search.goose` + `stdlib/regex.goose`, 10–15 GB/s) + AVX2 `count_byte` + work-stealing (`fs_par.goose`) | `@verify::shadow` vs 10-line reference loop + exhaustive `#run` table proofs |
| **`gjq`** | 16–25× NDJSON (`64.8 ms → 2.5–4 ms`), 5–10× wide objects | **Fused AVX2 + `clmul64` (`PCLMULQDQ`) Stage-1 JSON bitmap** (`stdlib/swar.goose` + `stdlib/json.goose`, ~15 LOC `clmul64` in 35A Tier B), O(1) depth-0 structural tape skip, SwissTable dup-key fix (`>16` keys), ordered parallel NDJSON | Z3 `QF_BV` proof `clmul64(w, ~0) == prefix_xor64(w)` + `@verify::shadow` vs scalar scanner |
| **`gfd` / `gdu`** | 2–4× deep trees & Windows; 3–4× skewed trees | **`openat` FD-chaining** + work-stealing `DirTask` deque (`stdlib/fs.goose`/`fs_par.goose`) + Windows **`NtQueryDirectoryFile`** (`FileIdBothDirectoryInformation`, `ntdll.dll` dynamic load, fixing Windows hardlink dedup!) | **Hardened**: `FILE_LIST_DIRECTORY \| SYNCHRONIZE`, 8B-aligned 64 KiB buf, `FileNameLength / 2` (NOT `-1` — non-NUL!), clean `FindFirstFileExW` fallback on non-NTFS `STATUS_INVALID_INFO_CLASS`. *(Linux `IORING_OP_STATX` deferred out of `runtime_os.h` to keep 78 KiB `gdu` zero-dep!)* |
| **`gawk`** | 8–13× single-core sum/groupby; 3–4× parallel | **64B `(sep \| '\n')` AVX2 bitmask** (`stdlib/csv.goose`, also 5–10× faster `GforkColumns` CSV load!) + chunk-level `find_bytes("\nprefix")` skip + `@monoid` parallel aggregation | **Hardened Miscompilation Guard**: forbid `NR`/`FNR`/`FILENAME`/`FS`-write/`getline`/`rand`/`OP_EXIT`/`OP_PRINT` in main rules; strict write-only monoid accumulators; workers start at identity **`0`** and fold `BEGIN` init **once**; exact int-only default (`|v| ≤ 2^52-1`); preserve POSIX `END` `$0`/`NF` on last chunk |

---

## 4. Beating the `$12 Server Challenge` (`benchmarks.arjaythedev.com/12-dollar-server`) → Stage 35C

### 4.1 Ground-Truth Rules & Why Top-3 Stall at 310,000 VUs
- **Box**: 1 vCPU Intel Xeon Platinum 8260 (**Cascade Lake @ 2.4 GHz, AVX2 + AVX-512, NO SHA-NI!**), **1,967 MiB RAM, NO SWAP**, Ubuntu 24.04 Linux 6.8, `LimitNOFILE=65535`.
- **Rules**: Fixed SQLite schema (`50k` users, `500k` posts, `2M` likes), **Rule 5: ZERO cross-request caching** (fresh SQLite read & fresh HS256 JWT verify every request!), **Rule 6: WAL `synchronous=NORMAL`+** (group commit allowed if every response waits for commit).
- **Top-3 Tie (310k VUs = 29,284 req/s, 22–25 µs/req, 72–83% CPU, 654–1,114 MiB RSS)**: ALL use `io_uring` + direct `mmap` SQLite B-tree reads, yet stall at 310k VUs because `300 MiB (kernel tcp_sock) + 450 MiB (SKBs) + 230 MiB (SQLite page cache) + 654–1,114 MiB (userspace RSS)` crosses **1,967 MiB** → `kswapd` evicts SQLite `.db` pages → major page-fault stalls + inline WAL checkpoint stalls blow **p99 > 800–1,000 ms**!

### 4.2 Hardened Gfork Architecture (Target: **350k–420k VUs**, **~25–50 MiB RSS**, **p99 < 150 ms**)
1. **`io_ring` v2 Core Bleed-Down (`packages/http_io/src/io_ring.c` + `stdlib/io_ring.goose`)**:
   - `IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN | IORING_SETUP_CQSIZE | IORING_SETUP_NO_SQARRAY` (4K SQ / 16K CQ; NO `SQPOLL` on 1 vCPU!).
   - **`IORING_OP_RECV_MULTISHOT` + `IORING_REGISTER_PBUF_RING`** (1,024 × 2 KiB = **2 MiB** RX) + **4 MiB pooled TX slab** (512 × 8 KiB, returned on `SEND` CQE — cuts our own `io_ring.c:2050` TX bloat from **480 MiB → 4 MiB**!) + **65,536 `soa` connection slots** (~2 MiB total!) + `IOSQE_CQE_SKIP_SUCCESS` + `SO_RCVBUF=4096`/`SO_SNDBUF=8192` + adaptive idle shedding >52k slots.
   - *(Drops `MSG_ZEROCOPY`/`SEND_ZC` on small HTTP/1.1 frames — 4 MiB pooled TX slab wins cleanly.)*
2. **Precomputed `HmacSha256Key` Midstate (`stdlib/crypto.goose`)**: Cuts HMAC-SHA256 from 5→2–3 SHA-256 blocks + stack `u8[64]` zero-alloc `jwt_verify_hs256` + 37B exact-header check (100% Rule-5 compliant; no SHA-NI assumed).
3. **Quarantined Verified `mmap` SQLite B-Tree + WAL Reader (`bench/twelve_dollar/` — kept OUT of `stdlib/`!)**:
   - Uses `#bits` declarative page headers + `checkfree` Z3 BCE (0 bounds checks!) + **`@verify::shadow` vs `sqlite3_step`** in `test/test.sh` & `--profile checked`.
   - **Mandatory Concurrency & Edge-Case Hardening**:
     - **2-Phase Quiescent Checkpoint (0 `fcntl` syscalls hot path, 0 ms p99 stall)**: `PRAGMA wal_autocheckpoint=0; PRAGMA journal_size_limit=16777216;`. Direct readers bump atomic `active_direct_readers`; when background `PASSIVE` checkpoint sets `ckpt_in_progress=1` (every ~2,048 frames), incoming readers seamlessly route to a pre-prepared read-only `sqlite3*` handle while checkpointer drains `active_direct_readers == 0` (`<10 µs`), checkpoints, refreshes `mmap` lengths/salts, and clears `ckpt_in_progress=0`.
     - **Defense-in-Depth Seqlock & `SIGBUS` Guard**: Re-verify `-wal` `salt1/salt2` & `.db` `schema_cookie` before+after reads; strictly bounds-check `off + page_size <= mapped_len` (falling back to `sqlite3*` + scheduling quiescent remap — **zero `SIGBUS`**!).
     - **Index/Tie-Break/Overflow Safety**: Startup `PRAGMA index_xinfo('posts_created_at_id_idx')` verifies strictly all-`DESC` (forward scan) or all-`ASC` (backward scan) avoiding the implicit `rowid ASC` tie-break trap; depth-4 interior parent stack crosses leaf boundaries; `GET /health` always runs real `SELECT 1`.
4. **Single-vCPU Inline Micro-Batch WAL Group Commit**: Queues `POST`s on the event-loop thread (0 thread context switches!) and flushes 1 `BEGIN IMMEDIATE ... COMMIT` every 32 writes or 1 ms timeout, responding only after `COMMIT` succeeds (100% Rule-6 compliant).
- **Direct Ecosystem Payoff**: `io_ring` v2 + `HmacSha256Key` immediately push **Fourneau Plaintext H1** strictly **>1.05–1.15×** Zig, slash Fourneau/BFF 10k-SSE RAM by 10–20×, and cut Conduit `POST` p99 by 3–5×!

---

## 5. TigerBeetle-Class Verified Financial Ledger (`packages/gfork_ledger/`) → Phase 39B

### 5.1 Honest Verification Comparison: Gfork vs. TigerBeetle
- **Where Gfork Beats TigerBeetle**: **GPU VOPR** (`39.5M seeds/s = 5.06B trans/s`, 59/59 GPU==CPU parity), compile-time **Z3 proofs** (`sealed invariant`, `requires`/`ensures`, `checkfree`), **GPU Exact BFS** (`94.9 Mstates/s`), **Porcupine `linearize` + Adya `elle`**, and built-in **BLAKE3 MMR tamper-evidence** (`merkle_log.goose` + Stage 37A Ed25519 `Signer`).
- **Where TigerBeetle Still Beats Gfork Today**: Upfront zero-allocation static memory across all layers, deterministic paced 64 KiB Grid LSM forest (for >RAM billion-account working sets), and native 8,190-batch wire/VSR pipelining.

### 5.2 Hardened Design, 7 Live Storage Ceilings Fixed & Honest TPS
- **128 B ABI**: `#align(64)` `Account` & `Transfer` (`#assert sizeof == 128`) over pure **`U128`** (~50 LOC in `stdlib/std.goose` bled into **Stage 35A**, Z3 BV64-provable, GPU PTX-safe, `@verify::shadow`-checked against existing `add_carry`/`sub_borrow`).
- **Hardened Accounting Proofs & Semantics**:
  1. **Inductive Delta Conservation (No False Global `U128` Overflow!)**: Z3 `QF_BV` (BV128) proves per-transfer `debit'.debits_posted - debit.debits_posted == credit'.credits_posted - credit.credits_posted` (and pending) with `debit_id != credit_id`; VOPR checks global ledger sum in **`U256`** (`u64[4]`).
  2. **Exact TigerBeetle Pending & Linked Rules**: Drain pending-expiry min-heap (`batch_ts >= created_ts + timeout_ns`) **before** applying batch (so `debits_must_not_exceed_credits` sees released pending!); `POST_PENDING` `amount == U128::MAX` posts full, `0 < amount < pending` posts partial & voids remainder, **`amount == 0` posts `0` & voids remainder**; unclosed trailing `FLAG_LINKED` fails with `linked_event_chain_open`; pre-allocated undo stack rolls back balances + pending + idempotency index atomically.
- **7 Live Code Ceilings Lifted in Generalized Core (`GforkCore` / `DirectIoRing` / `packages/gfork_cluster/`)**:
  1. `stdlib/gfork_core.goose:763` (4,044 B WAL record cap → multi-page 1–4 MiB batch frame).
  2. `stdlib/gfork_core.goose:23-24,904` (128 KiB default WAL / 512 KiB disk cap → configurable `≥64 MiB`).
  3. `stdlib/gfork_core.goose:25` & `gfork_vsr.goose:416` (`WORKER_RING_CAP = 64` → single batched WAL op per 8,190-transfer batch).
  4. `stdlib/gfork_core.goose:30,1162` (`SB_MAX_SEGS = 48` → lifted early in **Stage 37A** via indirect BLAKE3 manifest + proactive compaction for `s3_dr.goose`).
  5. `stdlib/storage_sim.goose:81` & `io_ring.c:405,885,1741` (64 KiB sync chunk + per-chunk alloc/memcpy → **Stage 35C** pre-registered ≥4 MiB aligned slab + multi-SQE `DirectIoRing`).
  6. `packages/gfork_cluster/gfork_wire.goose:17-19` (`MAX_WIRE_VAL = 64 KiB`, `MAX_RX_BUF = 1 MiB` leaving 0 B for header on `8,190 × 128 B = 1,048,320 B` → raise to `≥4 MiB`).
  7. `gfork_vsr.goose:237-239` & `gfork_core.goose:601` (unbounded `op_arena`/`wal_archive` → bounded ring truncation past `checkpoint_op`; live `#bits` TCP/`io_ring` VSR transport lifted early in **Stage 35B** alongside `learner.goose`!).
- **Honest Performance Target (Active Accounts in RAM — e.g. 10M Accounts = 1.28 GiB)**:
  - **Single-Node NVMe `O_DIRECT` + `fdatasync` (8,190-transfer batch)**: **2.9M–6.3M TPS** (~2.2M–2.9M TPS with BLAKE3 MMR on).
  - **3-Node VSR Quorum (10 Gbps LAN + PLP NVMe)**: **1.0M–2.0M TPS** sustained (`420k–450k TPS` on 1 Gbps LAN).
  - *(V2 Grid LSM for >RAM billion-account sets is explicitly demand-gated.)*

---

## 6. Frontier Physics: Why Interpreters Are Slow & Why Comptime Shouldn't Be → Stage 36A

### 6.1 The 6 Hardware Taxes & Live Gfork Autopsy
Interpreters lose **10–300×** to 6 hardware taxes: (1) AST pointer-chasing (~40–150 c/op), (2) boxed heap values (~20–80 c/op), (3) map/string env lookups (~30–100 c/op), (4) central `switch` BTB indirect mispredict (~15–25 c/op), (5) no regalloc/fusion (~5–15 c/op), and (6) redundant re-evaluation (∞× warm).

**Crucial Ground-Truth Discovery**: **`src/comptime.h` is ALREADY NOT an AST interpreter for `#run` / `#insert #run` / `#check #run`!** Gfork already compiles them straight to **native machine code via in-process TinyCC (`src/jit.h`)** + cached `-O3` `#comptime(native)` + BLAKE3 caching!
- **Why cold `#run` still takes 15–40 ms (100% Situative!)**: Every cold `#run` creates a fresh `Ast sub`, re-parses `stdlib/` from disk, and feeds **104,141 B** of C headers (`jit_c.h` 3.2 KB + `runtime.h` 69.8 KB + `runtime_ext.h` 31.1 KB, `src/main.cpp:1134-1153`) into `tcc_compile_string`.

### 6.2 Hardened 3-Tier Comptime Solution (~150–250 LOC C++ in Stage 36A — Zero Bloat!)
- **Tier A (`<0.05 ms`, 0 JIT)**: Existing `ConstIntValue` + Stage-0 `EvaluateComptimeNotes` (minor `SmallVector` cleanup replacing `std::map`).
- **Tier B (`~1.5–4 ms` cold — Slimmed In-Process TinyCC JIT)**:
  1. **Cached Comment Stripping + `cg.usedexterns`-Gated `runtime_ext.h` (104 KB → ~14–18 KB)**: Apply `StripBlockComments` (`src/main.cpp:1163`) once (~42 KB saved!), guard dead SIMD/thread/debug blocks in `runtime.h`, and **gate `runtime_ext.h` blocks directly by `cg.usedexterns`** (already populated at `comptime.h:873`!) passing the **exact emitted subset** to `CodeGen` — **preventing the `codegen.h:2657` implicit-`int` 32-bit return-truncation trap**!
  2. **Immutable Stdlib Bytes+Token Cache (Zero `Ast` Mutation Hazard!)**: Because `ResolveTypeNames`/`TypeCheck` mutate `Ast::BumpArena` in-place (`src/ast.h:3493`, `src/resolve.h:62`), NEVER share raw `Ast*` across `#run` calls — cache immutable `(shared_ptr<const string> bytes, blake3, shared_ptr<const vector<Token>>)` (plus optional frozen pre-resolve template clone if needed).
  3. **Link-Time Hardened `--comptime-pure`**: Omit all `gs_os_*`/FS/socket symbols from `tcc_add_symbol` (`src/jit.h:152`) so OS I/O is a hard link-time impossibility under `--comptime-pure`.
- **Tier C (`<0.2 ms` warm / `-O3`+GPU cold)**: Stage 36A unified `$GOOSE_HOME/cas/<blake3>` semantic CAS + `#comptime(native)`.

### 6.3 Explicitly Rejected Comptime Architectures (Deep First-Principles Reasons)
- **❌ Tier 1 Register Bytecode VM (~600–1,200 LOC)**: Permanent **second Goose semantic implementation** (every new feature like `#bits`/`select`/`#align`/linear types must be duplicated); slower than TinyCC native code on loops anyway.
- **❌ Tier 2 Copy-and-Patch JIT (~2,000–3,500 LOC + offline Clang stencil extractor)**: Multi-ISA/ABI stencil maintenance nightmare (Win64 SEH / SysV / ARM64 / macOS) that breaks whenever `runtime.h` layouts change, for `<2 ms` cold gain over slimmed TinyCC (`~1.5–4 ms`) + BLAKE3 CAS (`<0.2 ms` warm).

---

## 7. `nietras/Sep`, `SimdSharp` & `csFastFloat` Audit — Surgical Steals & Prunes (Post-34C)

Audited [`github.com/nietras/Sep`](https://github.com/nietras/Sep) (`SepParseMask.cs`, `SepParserAvx2PackCmpOrMoveMaskTzcnt.cs`, `SepFastFloat.cs`, `SepStringHashPool.cs`, `SepUnescape.cs`), Daniel Lemire's Zen 5 AVX2 vs. AVX-512 findings, and Niels Rasmussen's sibling repos (`SimdSharp`, `csFastFloat`, `Llm.cs`, `wassup`, `whenup`) against live `stdlib/csv.goose`, `stdlib/json.goose`, `stdlib/std.goose`, and `tools/cli/gawk.goose`.

### 7.1 Ground-Truth Duplication Catch & Explicit Rejection List
- **Already Shipped in `stdlib/std.goose`**: Gfork **already** implements pure-Goose 0-`strtod` Eisel-Lemire + Clinger + exact-bigint `f64` parsing (`parse_flt` `:1818-1921`, 8-digit SWAR `:1723`, `float_text::eisel_lemire` `:2349-2381`, `POW10_128: u64[1392]` `:2557-2905`) shared by `json.goose`, `gjq`, `gawk`, `config`, and `prof` — **do NOT rewrite `parse_f64`**. (Only the C++ compiler lexer `src/lexer.h:628,673` still calls `strtod`, parked as low-ROI.)
- **❌ Rejected (.NET / Out-of-Scope Noise)**: UTF-16 `PackUnsignedSaturate` + `Permute4x64` (Goose is natively UTF-8 → automatic ~1.5–2× structural edge over .NET `Sep`!), `ArrayPool`/`Span`/`ref struct`/`ThreadLocal`/`SkipLocalsInit`, `Llm.cs`, `wassup`/`whenup`, separate `csv_bench` bloat, and flaky raw-assembly text golden diffs (`disasm-tester.ps1`).

### 7.2 Four High-ROI Surgical Steals (Strictly Post-34C, ~290 LOC Pure Goose Total, 0 C++)
1. **Single-Rounding `parse_f32` + Pure-Bit `round_exact` + `gawk` 1-Pass Prefix (`stdlib/std.goose`, Stage 35A, ~95–110 LOC, 0 extra table bytes)**:
   - Add single-rounding **`std::parse_f32`** (reusing existing `POW10_128`, 0 extra ROM — fixes double-rounding from `parse_flt as f32` for `GforkColumns` `f32` & `GforkSearch` vectors!) + subnormal/underflow/overflow inside `eisel_lemire` (`@verify::shadow` against `"C"`-locale `strtof`/`strtod` in `goose test`).
   - Replace `extern fn frexp`/`ldexp` (`std.goose:2387-2388`) in `round_exact` with ~15 LOC pure bit ops (zero `libm` FFI → 100% deterministic in `#run`/WASM!).
   - Hoist `"inf"`/`"nan"` checks behind `digits == 0` (`std.goose:1827-1835`), delete the slow double-`divsd` bracket in `float_text::quick` (`:2289-2296`, saving ~12–18 cycles & `-10 LOC`), add 4-digit SWAR fraction path (`load_le32`), and expose **`parse_flt_prefix(s) -> (f64, i64, bool)`** so `gawk.goose:1482-1525` stops scanning floats twice (**1.5–1.8×** faster AWK floats).
2. **`Sep` 3-Tier Cascade + Stack `tmp[72]` Zero-`memset` + Shared Zero-`pext` `mask_to_indices_u32` + Branchless `unescape_in_place` + `SimdSharp` 64B `each_line` (Stage 35A primitive + Stage 35C consumers, ~145 LOC)**:
   - **Live bug caught in BOTH `stdlib/csv.goose:109` & `stdlib/json.goose:340`**: `col_ends.resize(w + cnt, 0)` emits **`memset(cur, 0, cnt * 4)` on every 64 B block** + non-BCE bounds checks inside `while d != 0`. Replace with stack-local **`var tmp: u32[72]`** (64 max hits + 8-lane SIMD overrun padding, L1-resident, 100% BCE-eliminated) + single `append(tmp[..cnt])` (0 `memset`!).
   - **Shared `mask_to_indices_u32` (Stage 35A, ~35 LOC)**: Sparse (`popcount < 6..8`) uses `tzcnt`/`blsr` (3–9 cyc); dense (`>= 6..8`) **reuses Stage 35A's exact zero-`pext` 2 KiB L1D LUT** + `vpmovzxbd` + `vpaddd` + unmasked `vmovdqu` into `tmp[72]` (~16 cyc flat for all 64 bits, 0 `pext`, 0 branch mispredicts) — **triple-reused** by `csv::scan_tape`, `json::scan_structural`/`gjq`, and `gawk`!
   - **3-Tier UTF-8 `u8x32` `csv::scan_tape` (Stage 35C)**: `special==0` skip → `sep-only` tight loop (0 `is_nl` check!) → `sep+nl` branchless bit-31 tag → `clmul64(qm, ~0)` quoted path (bit 30 = `has_quote` for `<1 GiB` O(1) unescape skip!) + 12-LOC branchless **`csv::unescape_in_place`** (`(qcnt & 1) | (q ^ 1)`) → **2.8–4.0× speedup** (`2.5–3.1 GB/s` → **9–14 GB/s** typical CSV, **20+ GB/s** wide CSV!). Plus `SimdSharp`-style persistent 64B bitmask in `std::each_line` (`std.goose:2072`, ~25 LOC, **2–3×** faster short-line scans).
3. **Adaptive Bounded Streaming Dictionary Pool (`GforkColumns` Dict Codec, Stage 35A, ~110–140 LOC)**:
   - Generalizes `SepStringHashPoolFixedCapacity`: 1-entry MRU `(last_hash, last_code)` (~3–5 ns on clustered categoricals, 80–99% hit rate) + bounded `(max_str_len = 32, max_cap = 4096, max_probe = 16)` preventing OOM & hash-collision DoS, with **automatic bailout to `RAW_VARLEN`** on high-cardinality columns (keeps low-cardinality columns in `u16` codes for 20–40 GB/s AVX2/GPU scans!).
4. **Lemire/Sep Zen 5 AVX2-vs-AVX-512 Codegen Rules & Zero-C++-LOC `goose asm` Summary CI Gate**:
   - Keep **256-bit (`u8x32`/`u32x8`)** primary in Stage 35A Tier B (avoids AVX-512 `k1–k7` mask-register round-trips & port contention that let AVX2 beat AVX-512 by ~10% on Zen 5), combine masks in vector regs and call `movemask` once on the fast path, never emit memory-operand `vpcompress` (Zen 4 microcode cliff — always reg-to-reg + padded store), and keep tape scanners non-rewinding across 64 B lines.
   - Assert CI invariants (`traps == 0`, `simd >= N`, `stack_mem <= K`) directly over Stage 34B's existing `; [goose asm summary]` line (`src/main.cpp:2189`) — **0 C++ LOC, 0 cross-compiler text flake**!
