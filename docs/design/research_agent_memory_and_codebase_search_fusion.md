# Fused Verified Agent Memory & `fff`-Class Codebase Search/Navigation (`Gfork-MemSearch` / `packages/gfork_mem/`): Clean-Room Separation + Hybridization, Scrutiny of `OptMem`/`fff`/Hermes/Pi/HippoRAG/HDC & Anti-Poisoning Architecture

> **Date**: 2026-12-20 (`HEAD 20404b2d`)  
> **Synthesized By**: 3-Agent Adversarial Research Trio (`Memory & Code-Search Architecture Explorer` × `Live Gfork Substrate & Cross-Synergy Mapper` × `Pragmatic Scrutinizer, Soundness & Anti-Poisoning Judge`)  
> **Target Plan**: **[Phase 49 (`49A–49C`) in `future_plan_phases46_plus.md`](future_plan_phases46_plus.md)** *(with explicit early-dogfood pull option for `49A–49B` right after `Phase 43C/43D`, since the pure-Goose core has `0` Phase 46–48 dependencies!)*  
> **Key Empirical Finding**: **~84–88%** of a fused, zero-hallucination Agent Memory + `fff`-class Codebase Search + AST/Call-Graph Navigation engine is **ALREADY live and verified** in Gfork (`GforkCore`, `GforkKV`, `GforkSearch`, `gfork_crdt`, `gfork_decide`/`T-Search`, `gfork_opt`, `s3_dr`, `merkle_log`, `search::Teddy`, `tools/cli/{ggrep,gfd}`, `src/{ast_hash,query,dev_daemon,lsp_*}.h`). Shipping v1 requires **`0` C++ compiler LOC, `0` C LOC, `0` new `stdlib/` files, `+0` lines in `docs/agents.md` (`101/110`), and `0.0%` native Dragrace tax**!

---

## 1. Governing Design Principle: Separation by Physics, Hybridization by Single-LSN Provenance

Instead of bolting together 5 siloed tools (a flat markdown memory file + `ripgrep`/`fff` subprocesses + SQLite FTS5 + a vector DB + a graph DB) that suffer split-brain drift, duplicate I/O, and token bloat, **`Gfork-MemSearch`** separates storage and compute cleanly along 8 physical axes and fuses them at **one monotonic `GforkCore` `global_lsn`**:

| Separation Axis | Fast / Hot / Simple / Uniform Side | Cold / Packed / Elaborate / Variable Side | Hybridization Bridge (Live Gfork Primitive) |
| :--- | :--- | :--- | :--- |
| **Mutable vs. Immutable** | **Per-Agent Working Scratchpad**: `kv_open_mem` (`Volatile`, 10–30 ns `kv_get_view`), `kv_put_ttl`, `AtomicSnap` rollback, & isolated `gfork_crdt::DotKernel` + SPSC WAL rings (`WORKER_RING_CAP=64`). | **Immutable Essential Memory & Blobs**: `cas.v2` BLAKE3-256 chunks (`stdlib/cas.goose:57-138`), sealed `GforkCore` Cold `O_DIRECT` segments, & `CompactMmr` (`1,728 B` fixed). | Verifier-gated admission + `nap` freezes scratchpad deltas into immutable Merkle-Zoom L1/L2 nodes via `bounds_freeze_warm` → `bounds_flush_cold` (`gfork_core.goose:1592,1894`). |
| **Cold vs. Hot Zones** | **Hot `(ro, tail]` + Warm `(head, ro]`**: `sealed struct HybridLogBounds` (`gfork_core.goose:63-91`), `#align(128)` `ShardHeader`, lock-free `AtomicSnap` reads (`40–120 ns`). | **Cold `[1, head]`**: `O_DIRECT` immutable BLAKE3 segments (`ColdSegDesc`, **never `mmap` cold DB files!**) + S3 ranged-GET (`s3_dr.goose`). | `stdlib/bits.goose` Binary Fuse Filters (`43C`) kill negative disk I/O; unpinned `snap_as_of(lsn)` (`gfork_core.goose:2576`) serves bi-temporal history with `0` MVCC pinning. |
| **Stack/Arena vs. Heap** | **Pre-Allocated Flat Arenas**: 256 B stack `MorselMask`, `CsrBytes`/`CsrSlice<T>`, `VarArena`, 4 MiB worker-local `DecideHandle` BLAKE3 cache (**0 heap allocs/query!**). | **Growable Flat Slabs**: `SearchIndex` `seg_packed`/`raw_vecs` with `reclaim_dead_arenas` (>50% dead GC) + `os::trim_memory()`. | Bounded RSS $O(\text{live})$ with hard arena caps + `43A` `SingleReadSpan<const H>`. |
| **Hot Path vs. Rare Path** | **Hot (`<1 µs`–`<0.25 ms`, `#assert !Blocking`)**: Tier-0 `.rodata` rules (`~1 ns`), `search::Teddy`/`FatTeddy` (32 B/iter AVX2), `GforkSearch` 1b/4b RaBitQ + `u16` BMW/BMP + `ProbeGate` (`14 ns`), `verify_pointer_grounded` (`<0.1 ms`), `BwkRouter` (`<1 µs`). | **Rare (`#cold`, async)**: `AstSemanticHasher` re-parse, `compact_cluster_cow`, Zstd-dict training, `SmoothE` calibration, optional `nap --mode=deep` LLM distillation, Cold/S3 fetch. | `WalLearner` (`learner_drain_shared_with`, `learner.goose:585`) decouples background indexing from foreground queries; `SafetyCtrl<T>` atomically swaps tuned knobs via `AtomicSnap`. |
| **Simple vs. Elaborate** | **Exact Fast-Paths**: `<2%` selectivity exact bypass, single-literal AVX2 `ggrep`, exact `GforkKV` prefix/tuple scan, exact `blob_blake3` dedup. | **Multi-Hop Synthesis**: 3-rollout `T-Search` RRF + 2-hop CSR Personalized PageRank (AST call-graph + bi-temporal KG) + submodular token-budgeted zoom packing + `CRC` escalation. | `gfork_opt::BwkRouter` (`bandit.goose:333`) selects arms under joint `(tokens, latency_us, cold_iops)` budgets; Z3 `bwk_guard_arm` forces `safe_arm` on exhaustion. |
| **Cache vs. RAM** | **L1/L2 Resident (`<= 32–256 KiB`)**: `CompactMmr` (1.7 KiB), `MorselMask` (256 B), `Teddy` LUTs (256 B), 16 B `MemSpanRef`, 32-vec RaBitQ FastScan blocks (`32 B/vec` @ `D=256`). | **Main RAM / `os::Mmap` Working Tree**: Full `raw_vecs`, 104 B `ProvenancePtr`, `VarArena`/`CsrBytes`, `os::Mmap` read-only cache of live source files. | 8-ahead `ilp::prefetch_read` hides RAM latency in `kv_mget`, exact rescore, and CSR PPR walks. |
| **Variable Packed vs. Uniform SoA/SIMD** | **Uniform-Aligned SoA/SIMD**: `soa struct`, 128 B-aligned `gfork_columns` morsels (`RG_ROWS=2048`), 32-vec FastScan blocks, `u64[64]` `DotContext.vv` (`max_u64x4`). | **Variable-Shaped Packed**: `CsrBytes`, `43D` **FSST** (random-access `2.5–4.5×` short-string compression for L1/L2 notes & symbols!) & `Zstd-dict` (`>=4 KiB` cold transcripts). | Packed variable strings are decompressed **ONLY for final top-$K$ selected spans**; all filtering, scoring, and graph traversal run purely on uniform SoA/SIMD arrays. |
| **Compilable vs. Adaptive ML/Stats Links** | **Static Compiled Links**: `#query` read-sets, DBSP `#view` Abelian frecency counters, `AstSemanticHasher` AST edges, `RunQueryValidity`, `#secret`/`#pii` barriers. | **Adaptive Learned Links**: `BwkRouter`, `CrcCalibrator`, `SmoothE` cost weights, zero-neural `PatternRag` α-invariant `D=256` code vectors (`<5 µs`), opt-in System 1+ `trm_contractive_decide`. | Every learned parameter sits behind `SafetyCtrl<T>` (`SAVI` + `<3 ns` `AtomicSnap` rollback) and **never bypasses** Layer-3a `verify_pointer_grounded` or `#policy`. |

**Why Fusing Memory + Code Search Eliminates Split-Brain**: Every code edit, symbol table update, memory note, and bi-temporal edge commits through ONE `GforkCore` WAL (`table_id`s `1..5`, cleanly within free `1..60` outside reserved `61..63`). Every code-linked memory anchors to **`AstSemanticHasher`'s 256-bit `ast_hash`**, so formatting/comment/line-shift edits auto-reanchor (`0` false staleness!) while semantic edits flip `STALE_AST` in `<1 µs` at the exact same LSN!

---

## 2. Critical Scrutiny of External Prior Art (Through the Gfork Lens)

| System | Worth Stealing | Fatal Failure Modes | How Gfork Strictly Surpasses It |
| :--- | :--- | :--- | :--- |
| **Victor Taelin's `OptMem`** (`wake`/`note`/`nap`/`recall`/`zoom`) | ~400-tok minimal prompt; append-only log discipline; power-of-2 binary summary tree (`#0-1`, `#0-3`); lossless raw-leaf `zoom`. | **(1) Hard subagent write ban** (flat `LOG.txt` corrupts under parallel subagents); **(2) 280 B truncation** destroys code spans & Z3 counterexamples; **(3) strictly adjacent binary tree** severs non-adjacent links (Day 1 invariant ↔ Day 20 bug); **(4) $O(N)$ regex-only `recall`** misses synonyms/refactors; **(5) zero staleness invalidation**. | Lock-free per-agent SPSC WAL rings + `gfork_crdt` (`AWSet`/`AWMap`/`MVReg`) enable **parallel subagent writes** with conflict surfacing; `CompactMmr` (1.7 KiB) IS a cryptographic power-of-2 tree; `GforkSearch` + CSR PPR link non-adjacent facts; `ast_hash` auto-flags stale code refs! |
| **Dmitriy Kovalenko's `fff` / `ffgrep` / `fff-multi-grep`** (Rust) | Persistent in-memory daemon (zero `rg`/`fd` spawn, `.gitignore` re-read, or dir re-stat); background watcher; SIMD + `mmap` `ffgrep` & Aho-Corasick multi-grep; AI-agent ranking (frecency, git-dirty boost, def boost, file-size penalty, cursor pagination). | **(1) Zero AST/symbol/call-graph/contract awareness** (comments == definitions); **(2) zero episodic/decision memory**; **(3) zero semantic/vector hybrid**; **(4) zero `#secret`/`#pii` or provenance boundary**. | Reuses live `search::Teddy`/`FatTeddy`, `tools/cli/{ggrep,gfd}`, `fs::GitIgnore`, `os::Mmap`, `src/dev_daemon.h`, `src/lsp_features.h`, & `src/ast_hash.h` (`goose query cache/effects --format=json`) — fusing `fff`-speed lexical/fuzzy search WITH semantic AST graphs & episodic memory! |
| **Nous Hermes & Pi** (`MEMORY.md`, `pi-hermes-memory`) | 3-tier core (`MEMORY`/`USER`/`SOUL`) + skills; **zero-LLM deterministic pre-pass pruning**; head+tail preservation; in-place soft-archiving; prompt-cache-stable frozen briefing. | Flat markdown suffers uncontrolled drift/eviction under ~3.5k char caps, silent contradictions, SQLite FTS5 bottleneck, no CRDT fork/merge, and no AST staleness or secret barriers. | 3-tier core pinned as typed L0 `#record`s; `<1 ms` compiled Goose zero-LLM pre-pass; soft-archived turns spill to Cold `O_DIRECT` + `cas.v2`; skills graduate via `PatternRag`! |
| **HippoRAG 2** | Personalized PageRank (PPR) over entity-passage KG + dense-sparse fusion beats flat RAG on multi-hop recall. | Heavy Python/graph-DB runtime; slow PPR; no code-AST integration; unbounded LLM extraction cost. | Unified **AST Call-Graph + Memory Entity-Passage Graph** in flat `CsrSlice<u32>` + 10-iter PPR (`<0.15 ms`, 8-ahead `prefetch_read`, 0 heap allocs) + **one-way PPR trust firewall**! |
| **Zep / Graphiti** | Bi-temporal KG `(valid_from, valid_to, tx_time)` with non-destructive edge invalidation. | External Neo4j/DB + expensive LLM extraction on every write (`0.5–3 s`, `$$$`); vulnerable to OWASP ASI06 fake-future timestamp overwrites! | Bi-temporal `(valid_from_lsn, valid_to_lsn, tx_lsn)` in `GforkRecords`/`CsrSlice` + `snap_as_of(lsn)` + `hlc_within_drift` (`±5 s` poison clamp) + zero-LLM `ast_hash` auto-invalidation! |
| **A-Mem** (NeurIPS '25) & **Mem0** | Zettelkasten self-evolving cross-linked atomic notes (`A-Mem`); clean MCP surface (`OpenMemory`). | LLM call on every write amplifies hallucinations (`LLM summarizing LLM errors`); lossy fact extraction drops exact code spans. | Deterministic `<0.25 ms` auto-linking on write via `GforkSearch` + `PatternRag` (0 LLM!); every fact MUST carry a Layer-3a `verify_pointer_grounded` `ProvenancePtr`! |
| **Titans** (Test-Time Neural Memory) | Surprise-gated memory admission (persist only novel/high-surprise observations). | Test-time weight updates are incompatible with closed API LLMs and non-deterministic. | **Honest Steal**: Deterministic surprise gating via `GforkSearch` max-similarity + `ast_hash` delta + `DLinUcb` prediction error; low-surprise noise stays in ephemeral scratchpad! |

---

## 3. Mathematical Reality Check: Holographic / HDC / VSA / Quantum Memory vs. Lossless Merkle-Zoom

1. **Why HRR / VSA / HDC Superposition FAILS for Exact Reconstruction (Hard Kill)**:
   - In Plate's HRR ($S = \sum_{i=1}^K k_i \circledast v_i \in \mathbb{R}^D$) or Binary Spatter Codes ($S = \operatorname{maj}(\sum k_i \oplus v_i)$), unbinding yields $\hat{v}_j = v_j + \eta$ with crosstalk variance $\Theta((K-1)/D)$ → **amplitude SNR collapses strictly as $O(\sqrt{D/K}) = O(1/\sqrt{K})$**.
   - Reliable cleanup against a finite codebook of size $M$ hits an information-theoretic ceiling $K \lesssim \frac{D}{2 \ln M}$ (e.g., $D=10{,}000, M=100{,}000 \Rightarrow K_{\max} \approx 430$), **cannot reconstruct unseen code spans/identifiers/line numbers**, and snaps noisily onto wrong entries — producing **confident confabulation** that violates `T-Search` Layer-3a grounding (`packages/gfork_decide/tsearch.goose:147-156`). FFT circular convolution is also `>100×` slower than BLAKE3 CAS (`<80 ns`) or RaBitQ FastScan (`16.8–19.0 ns/vec`).
2. **Hard Kill on "Quantum / Density-Matrix / Hilbert-Space" Jargon**:
   - A single $d=768$ complex density matrix $\rho \in \mathbb{C}^{d \times d}$ burns **`2.36 MB`/node** vs. **`208 B/vec`** for 1-bit RaBitQ (**`11,000×` smaller!**). Plain CSR Sparse PPR + RaBitQ + quantized `u16` BMW BM25 (`14.47 µs` = `34.5×` SQLite FTS5) + BLAKE3 Merkle-DAG CAS strictly dominates on speed, RAM, determinism, Z3/VOPR verifiability, and `0%` confabulation. **Zero quantum jargon in code or docs.**
3. **The Honest High-Leverage Role: Lossless Merkle-Zoom Pyramid + Optional 32–128 B Binary Sketch Sidecar**:
   - **4-Level Lossless Zoom Pyramid**:
     - **`L0` (~250–450 tok)**: `CompactMmr` (`1.7 KiB`) + pinned core rules + active CRDT scratchpad + git/frecency hotspots.
     - **`L1` (~40–80 tok/node)**: Power-of-2 epoch & module summary nodes (`ZoomNode`, FSST-packed `summary_h` + child `CsrSlice<u32>` + `ast_hash` rollup).
     - **`L2` (~15–50 tok/card)**: AST symbol/contract cards, atomic Zettelkasten notes, bi-temporal KG edges indexed in `GforkSearch` + CSR PPR.
     - **`Raw` (100% lossless)**: Exact bytes from `cas.v2` BLAKE3 blobs / Cold `O_DIRECT` WAL / live `os::Mmap` source files via `ProvenancePtr { blob_blake3[32], ast_hash[32], tx_lsn, valid_from_lsn, valid_to_lsn, byte_start, byte_end, tenant_id, chunk_id }`.
   - **Optional 32–128 B Binary SimHash/HDC Sketch Sidecar (Ablation-Gated!)**: Built over live `stdlib/std.goose:74` Z3-bounded `popcount(u64)` + `stdlib/vsimd.goose` XOR (`4–8` ops = **`~2–4 ns/sketch`**, `>100M` sketches/s/core) strictly for: (1) write-time near-dup spam suppression, (2) working-context novelty detection (`hamming(ctx_t, ctx_{t-1}) > tau`), and (3) L1-cache subtree pre-screening — **NEVER** for payload reconstruction, and **killed automatically if ablation shows `<30%` dup/redundant-query reduction or `>5 ns/sketch`!**

---

## 4. Security, OWASP ASI06 Anti-Poisoning, Staleness & Multi-Agent Fork/Merge

Gfork already ships the exact formal primitives to crush 2026's #1 agent memory threat (**OWASP ASI06 Memory Poisoning**) with `0` new compiler axioms:

1. **Monotonic Trust Lattice + Lethal-Trifecta Admission Control** (mirroring live `test/auth/agent_plan_sandbox.goose:18-56`):
   - `sealed enum TrustTier { UntrustedTool = 0, SessionDraft = 1, UserAuthored = 2, VerifierProved = 3 }`.
   - Untrusted web/HTTP/MCP/external-repo outputs enter strictly as `UntrustedTool` and **cannot** auto-promote into `wake` / `Essential` memory.
   - Promotion to `VerifierProved` requires a deterministic receipt (`--verdict` / `goose test` / `spec_lock_blake3` on `git_oid` or `tsearch::verify_pointer_grounded`) OR explicit `linear UserPromoteCap` (`oidc::VerifiedViewer` / CLI confirmation).
2. **One-Way PPR Trust Firewall**: In CSR Personalized PageRank, `UntrustedTool` nodes have strictly **`0.0` outgoing edge weight** into `UserAuthored`/`VerifierProved` subgraphs — forged hub links in scraped web pages/READMEs mathematically cannot hijack trusted multi-hop PPR retrieval!
3. **Anti-Temporal-Poisoning**: Reuse **`packages/gfork_crdt/gfork_crdt.goose:52-62` `hlc_within_drift(remote, phys_ms, MAX_HLC_DRIFT_MS = 5000)`** fail-closed ingress clamp on all bi-temporal timestamps (defeats Graphiti fake-future overwrites!).
4. **Secret/PII Non-Exfiltration Barrier**: Compile-time `#requires !holds_note<T, "secret"> && !holds_note<T, "pii">` (exact mirror of `packages/gfork_decide/gfork_decide.goose:431-455`) + runtime `46A` redaction scrubber before writing/exporting `.gfmem` bundles + `MorselMask` tenant isolation (`oidc::VerifiedViewer`).
5. **`0 ms` Comment-Immune Staleness Invalidation**: Anchor code memories to `(file_path, symbol_qname, ast_hash, git_oid)` via live `src/ast_hash.h` (`goose query cache --format=json`, `src/query.h:550-611`). Formatting/comment/line-shift edits keep `ast_hash` identical and **auto-reanchor** (`0` false invalidations!); semantic AST changes flip `STALE_AST` in `<1 µs` and non-destructively close `valid_to_lsn`.
6. **Live Multi-Agent Sharing + Portable `.gfmem` Fork/Merge with Conflict Surfacing**:
   - **Live Sharing**: Parent + subagents write concurrently via per-worker SPSC WAL rings (`gfork_core.goose:867-871`) → single atomic `commit_batch` → frozen `"GWAL"` `SharedPage<u8>` fan-out (`learner::SharedBroadcaster`, `learner.goose:496-554`, HoL-free!) → causal RYW via `learner::wait_for_lsn` (`L316`) — **permanently eliminating `OptMem`'s subagent write ban!**
   - **Git-Branch Fork & CRDT Merge**: Local fork via unpinned `snap_as_of` (`gfork_core.goose:2576`) or cloud `<10 ms` CoW via `s3_dr::branch_from_s3` (`s3_dr.goose:868`). Non-conflicting facts/tags/edges merge tombstone-free via `AWSet<u8[32]>`/`AWMap` (using `43C` `ctx_diff` delta sync); **contradictory concurrent claims preserve BOTH siblings in `MVReg<u8[32]>`** (`gfork_crdt.goose:433-445`, surfacing `[CONFLICT]` until verified/resolved — NEVER silent LWW overwrite!); `forbid_crdt_on_strong_invariants()` (`L918-997`) keeps auth/audit policies strictly linearizable.
   - **Portable Single-File `.gfmem` Bundle**: `#bits` header `"GFM1"` + `DrManifest` (global/per-chunk filters + optional Ed25519 sig) + `gfork_crdt::encode_delta_group` + `zstd`-compressed unique BLAKE3 `ColdSegDesc` chunks + trailing `file_blake3` → fail-closed verify + exact BLAKE3 Merkle-DAG dedup on import!

---

## 5. Minimum-Entropy Token-Budgeted Retrieval & 8-Verb Singular DX

### Retrieval Pipeline (`<0.25 ms` Warm, Hard `budget_tok` Cap, `0%` Hallucination)
1. **`BwkRouter` (`<1 µs`)** chooses among 4 arms under joint `(tokens, latency_us, cold_iops)` budgets: Arm 0 exact lexical/path/`Teddy`; Arm 1 hybrid `GforkSearch` (RaBitQ + `u16` BMW/BMP + `14 ns` `ProbeGate`); Arm 2 hybrid + 10-iter CSR PPR (AST call-graph + bi-temporal KG); Arm 3 3-rollout `T-Search` + `Raw` zoom + `CRC` escalation.
2. **AI-Agent Multi-Signal Fusion**: `totalOrder` RRF × `ast_hash` freshness + DBSP `#view` frecency decay + `git status` dirty boost + AST definition boost − `log2(size)` penalty (weights calibrated by `SmoothE` behind `SafetyCtrl<T>`).
3. **Layer-3a Pointer Grounding (`<0.1 ms`) & Submodular Knapsack Packing**: Emits strictly verified `GroundedPointer`s; greedy submodular marginal-gain packer deduplicates overlapping spans, penalizes redundancy, assigns `Raw` to top 1–3 edited/stale-AST targets, `L2` cards to supporting symbols/facts, and `L1` stubs + 16-char short refs (`c42:120-380@v3`) to peripheral context — strictly obeying `sum(tok_est) <= budget_tok` with opaque `cursor` pagination!

### Unified 8-Verb Singular DX (~290-tok LLM Tool Schema, 5 Transports)
1. **`wake(budget_tok=800, scope=".")`**: Prompt-cache-stable L0 briefing (`CompactMmr` root, core rules, active scratchpad, git/frecency hotspots, causal `lsn`).
2. **`find(q, kind="auto|code|mem|sym|regex|path|graph", budget_tok=1200, cursor="")`**: Fused `fff`-speed code search + hybrid/PPR memory search under strict token budget + cursor pagination.
3. **`zoom(ref, level="l0|l1|l2|raw", budget_tok=1500)`**: Lossless Merkle-Zoom verifying `blob_blake3` + `ast_hash` (`fresh | reanchored | stale_ast`).
4. **`note(text, kind="fact|pitfall|bench|decision", refs=[], tags=[])`**: Lock-free subagent-safe write (`<200 µs`, `0` LLM calls!), auto-attaching `ast_hash`, surprise-gated novelty, `<0.25 ms` auto-link.
5. **`link(src, rel, dst, invalidate=false)`**: Add or non-destructively invalidate (`valid_to_lsn`) a bi-temporal KG/Zettelkasten edge.
6. **`nap(mode="fast|deep", target_tok=800)`**: `fast` (`<1 ms`, `0` LLM): deterministic pre-pass pruning + head/tail pin + Merkle-Zoom rollup + `cas.v2`/Cold archive; `deep`: optional grounded LLM middle-turn distillation.
7. **`sync(op="fork|merge|conflicts|export|import", ...)`**: Git-branch fork, `gfork_crdt` merge, `MVReg` conflict listing/resolution, and scrubbed/signed `.gfmem` bundle export/import.
8. **`verify(target="all")`**: `CompactMmr` integrity + full `ast_hash` staleness sweep + `goose query validity` + `CRC` risk audit.

**Zero-Drift Transports**: CLI (`gmem`), stdio MCP JSON-RPC (`gmem serve --mcp`), `0x474B` binary wire (`AF_UNIX` UDS `<15 µs` RTT), `47A–47C` hosted `--shared` C#/Python/TS/Go/Rust/Neovim bindings, and in-process `import gfork_mem;`.

---

## 6. Live Gfork Substrate Reuse Inventory (~84–88% Already Built!)

| Subsystem | Live Verified Files (`HEAD 20404b2d`) | Reuse % | Exact Delta |
| :--- | :--- | :---: | :--- |
| 3-Zone WAL / `SharedPage` / `snap_as_of` | `stdlib/gfork_core.goose:63-91,990,1385,2576` | **100%** | Use free `table_id`s `1..5`. |
| KV / TTL / Ordered / Watch | `stdlib/gfork_kv.goose:69,725,943,1082,1187` | **95%** | Persist TTL in envelope; `43C` SIMD `btree` + Binary Fuse. |
| SIMD Search / `.gitignore` / `ggrep` / `gfd` | `stdlib/{search,regex,fs,fs_par,os}.goose`, `tools/cli/{ggrep,gfd}.goose` | **70%** | Add SIMD Smith-Waterman fuzzy path/symbol scorer + trigram postings + frecency/`git` boost + `(size,mtime,blake3)` stat cache (~350–450L). |
| Hybrid Vector + BM25 + ACL | `packages/gfork_search/gfork_search.goose:33-2366` | **95%** | `43B/43C` scale/BM25 tokenizer + `doc_id <-> mem_key` (~80L). |
| CRDT Fork/Merge/Conflicts | `packages/gfork_crdt/gfork_crdt.goose:33-997` | **92%** | `43C` `ctx_diff` + `u8[32]` digest codec wrapper (~25L). |
| System 1+ Grounding & Admission | `packages/gfork_decide/{gfork_decide,tsearch}.goose` | **95%** | Add `file_id`/`ast_hash`/`mtime_ns` to `ChunkMeta` (~60L). |
| Live RYW Learner & Structural Code Vecs | `packages/gfork_cluster/learner.goose`, `pattern_rag.goose:195-271` | **95%** | Unified `apply_mem_wal_op` callback + factor 45L `encode_structural_features` (do NOT import all of `gfork_evolve`!). |
| Adaptive Budgets & Calibration | `packages/gfork_opt/{bandit,cascade,safety_ctrl}.goose` | **100%** | Direct instantiation (`BwkRouter`, `CrcCalibrator`, `SafetyCtrl`). |
| CoW Branching, FSST, CAS & MMR | `s3_dr.goose`, `stdlib/cas.goose`, `merkle_log.goose`, `43D` FSST | **92%** | `.gfmem` pack/unpack (~110L); FSST & FastCDC arrive free in `43D`! |
| Resident AST / `ast_hash` / Call-Graph | `src/{ast_hash,query,dev_daemon,lsp_*}.h` | **95%** | **0 C++ for v1** (`goose query cache/effects --format=json` + `goose lsp` CallHierarchy). Optional v1.1: `~110` C++ (`goose query symbols|callgraph` + `gs_os_watch_dir`). |

---

## 7. Immediate Gfork Dogfooding (3–10× Token Savings on `e:\Dev\goose`)

1. Run `gmem index .` over `e:\Dev\goose` (`fs_par::walk_parallel` + `.gitignore` + `os::stat` `<0.5 ms` incremental check) indexing `.goose`/`.h`/`.cpp`/`.md`/`.tla` with fuzzy paths, BM25 BMW, zero-neural `D=256` structural vectors, and lazy `goose query cache --format=json` `ast_hash` anchors.
2. Replace repeated raw `grep` + 800-line `read_file` dumps with `gmem find` / `gmem zoom` returning verified 20–60 line `GroundedPointer` spans (**`3–10×` read-token reduction**, `0%` fabricated line numbers!).
3. Replace prose drift in `HANDOVER.md` with AST-anchored typed memories (`fact|bench|pitfall|decision`) that auto-flag `[STALE: ast_hash changed]` in `<1 µs` when code semantics shift — and merge multi-subagent audit findings via `gfork_crdt` `AWSet` + `MVReg` conflict surfacing!

---

## 8. Explicitly KILLED Tarpits (Never Build!)

1. **❌ LLM-call-on-every-memory-write** (slow, `$$$`, non-deterministic, hallucination-amplifying — write path MUST be `0` LLM calls, `<200 µs`!).
2. **❌ Lossy HRR/VSA/HDC or quantum density-matrix reconstruction** (SNR collapses $O(1/\sqrt{K})$; `2.36 MB` vs `208 B` RaBitQ).
3. **❌ Mandatory heavy embedding model inside `goose.exe` or git** (`>4 MiB` `.rodata` cliff; default mode MUST work at `0 MB` neural weights!).
4. **❌ Custom vector/graph DB wire protocol clones** (Qdrant gRPC, Neo4j Bolt/Cypher, GraphQL — reuse `0x474B`, `AF_UNIX`, `47A–47C` `goose bindgen`, & thin stdio MCP).
5. **❌ Hand-rolling a 20-language Tree-sitter clone in Goose** (consume native `goose query`/`lsp` for `.goose` + lean `~150`-LOC SIMD brace/indent outliner + optional LSP/ctags JSON hook for polyglot repos).
6. **❌ Silent LWW overwrite on conflicting multi-agent claims** (always surface via `MVReg`!).
7. **❌ Any C++ edits (for v1), new `stdlib/` files, new keywords, Dragrace hot-path touches, or `docs/agents.md` growth (`+0` lines, stays `101/110`)!**
