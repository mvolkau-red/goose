# Gfork Living Correction, Empirical Feedback & Double-Pass Distillation Plan

> **Last Pass-2 Distillation**: `2026-12-21` (**Phase 44 `Step 44-0` + `44A` + `44B` + `44C` + `44D` ✅ DONE** — `CP-032` Z3 `ctz`/`clz` `<64`-bit BV64 + UF sort coercion, `CP-150` `?` generalization (`-> bool` & `N>=3`) + 5 `@` notes + lossless `U11` `goose fix` + Stage-1 reflection `tools/sympathy.goose`, `CP-213` `gfork.asm_mca.v1` JSON, `CP-151` TCC inline asm + `GS_RESTRICT` + 6 bulk AVX2 `GS_API` kernels + Linux `--fast` `-O3` RT, `CP-152` `blake3` `<=64B`/parallel Merkle + `ggrep`/`gfd`/`gawk`/`gjq`, `CP-126` offline proof-carrying `tools/tune.goose`, PMU/DSB `BranchEntropyPolicy`, `CP-147a`/`CP-154b` CUDA P2P + Vulkan async transfer queue + optional `VK_KHR_shader_atomic_int64` + compressed-in-flight `k_bitpacked_filter_sum_u32` & N-GPU `WorkDeque`! Next up: **Phase-44-Close Gate** → **Phase 45 `45A–45B`**!)  
> **Steady-State Cap**: **`<= 120` lines soft / `<= 200` lines hard** (`0` code blocks, `1` row per item; prune `INTEGRATED(<stage>)` once `<stage>` commits `✅ DONE` and clear `Recently Pruned` at Phase-Close!)  
> **Buckets**: `C0` Soundness/Live Wall/Broken Precondition · `C1` Trivial Perf (`<=50`L, `>=2×`) · `C2` Cross-Phase Synergy/Dedup · `C3` Doc/Research Drift  
> **Lifecycle**: `CAPTURED` -> `PASS2_DISTILLED` -> `INTEGRATED(<stage>)` | `FIXED_IN_DOC(<sha>)` | `DEFERRED(<trigger>)` | `KILLED(<reason>)`

## 0. Automatic Double-Pass Protocol (Wired in `.agents/skills/gfork/SKILL.md` + `future_plan_phases37_plus.md` Principle #7)
- **Pass 1 (`<30 s` Capture, Never Derails Active Stage)**: During implementation, `/ponytails`, or Layer-1 Red-Team runs, append any out-of-scope `C0–C3` discovery (`file:line` required) as one `CAPTURED` row below. Fix immediately only if a `C0` blocks the active stage's own gate.
- **Pass 2 (Pre-Phase / Major-Stage Distillation)**: Before coding a new phase or major stage, verify every `CAPTURED` row against live `HEAD`, enforce `C1` (`<=50`L, `>=2×`), `20/80`, 1-cone/`0 stdlib->packages`, and Principle #9 firewall rules; fold surviving `C0`/`C1`/`C2` into the next natural file-touch stage (`INTEGRATED(<stage>)` — zero double-rewrites!), batch-patch `C3` drift (`FIXED_IN_DOC`), kill bloat (`KILLED(reason)`), and prune resolved items.

---

## 1. Active Queue (Pending Phases 45–48+)

| ID | Bucket | Status | Target (`file:line`) | Concrete Finding (Line-Verified @ `c74ae111`) | Target Fold | Est. LOC |
| :--- | :---: | :--- | :--- | :--- | :---: | ---: |
| `CP-014` | `C0` | `INTEGRATED(45A)` | `stdlib/egraph.goose:209` | `egraph::rebuild()` flatten (`45A`) *(lazy `mmap_open_shared_lazy` shipped in `Step 44-0`, `pure fn blake3::hash_pure` shipped in `44A`!)*. | `45A` | `~25` |
| `CP-021` | `C0` | `INTEGRATED(47A)` | `codegen_emit.h:1291`, `runtime_impl.h:59,365,573,2282`, `codegen_types.h:670`, `build.h:569`, `gfork_bridge.goose:16` | 6 P0/P1 hosted `--shared` dylib hazards (H1–H6: panic abort, SIGSEGV/VEH/stdio hijack, ThreadPool/thread-pinning, 3.8 TiB VA, packed `sl_u8`, symbol collision). | `47A` | `~210 C/C++` |
| `CP-030` | `C0` | `INTEGRATED(45B)` | `gfork_node.goose:168-253,482,504-529,779`, `gfork_wire:1873`, `io_ring.c` | Live multi-node VSR closure: async `goose_ior_connect`+kTLS, wire client writes to batched/pipelined `propose_batch_durable` (`15–35×`!), wire `need_sync` catch-up, fix `WIRE_FLAG_LZ4` reject, & enable `--tls-*`. | `45B` | `~220G+110C` |
| `CP-031` | `C0/C1` | `INTEGRATED(45B)` | `stdlib/{http_client:903,1009-1060, s3:450}`, `s3_dr:508,925` | `20–50×` S3 perf: replace `Connection: close` + per-req `SSL_CTX`/TLS1.3 handshake with `HttpConnPool` (keep-alive + shared `SSL_CTX`) + concurrent `s3::get_ranges_par` (`4.5 s -> 90–150 ms`). | `45B` | `~140G` |
| `CP-139` | `C1` | `INTEGRATED(47A)` | `runtime_threads.h:655`, `codegen_builtins.h:481`, `io_ring.c:1127`, `addressed_queues.tla` | TLA+-proved pin-safe inline `gs_mbox_slots[4096]` + Vyukov MPSC + `gs_qnode_free`/`gs_mget_into` (`5–15×` `mput`) + 4–8 slot pipelined `io_ring` TX `SharedPage` queue (1 pass w/ `47A` TLS teardown!). | `47A` | `~180 C/C++` |
| `CP-141` | `C2` | `INTEGRATED(48A)` | `tools/verify_claims.goose:208` | `verify_claims --recheck-smt` (`Bitwuzla`/`cvc5`/`SMTCoq` + demand-gated Lean 4 `--bv-decide` LRAT fallback on `code==2` in `48A`; `--dump-smt=<dir>` shipped in `Step 44-0`!). | `48A` | `~35G` |
| `CP-142` | `C1/C2` | `INTEGRATED(45A)` | `stdlib/egraph.goose:104-229,396` | Opt-in `egraph` `ProofForest` (`PROVE=false` `0%` tax) + 60-LOC `explain()` + per-rule `@law::equiv` + dirty-worklist `rebuild()` (`45A`; `44B` 1-pass Tarski OVI cert checker shipped!). | `45A` | `~200` |
| `CP-145` | `C1/C2` | `INTEGRATED(45B)` | `gfork_wire:15-78,562`, `stdlib/web_rt.goose`, `packages/tcp/src/tcp.c:24,51` | Complete `0x474B` (`OP_STREAM_CLAIM/ACK/NACK`, 8-family `OP_CRDT_SYNC`+CALM anti-entropy, `OP_SCATTER_OP`, `WIRE_FLAG_EXT` 40 B causal/tenant + `MORE` `>4 MiB`), `web_rt` inbound `traceparent`, & 64-way `tcp.c` lock striping. | `45B` | `~280G+40C` |
| `CP-146` | `C2` | `INTEGRATED(45B)` | `shard_router:17-63`, `web_rt:933`, `flow:707`, `examples/cluster_recipes/` | Turnkey `ClusterClient` (`host:port` pool, Rendezvous hash, static/DNS-SRV/S3 discovery, `ST_MOVED`+hedged reads+`scatter_fold<M>`), `S3Lease` stateless scatter-gather, Flight-lite H2 Arrow/Connect-JSON/Turbopuffer/Webhook ACLs, & 5 cluster recipes. | `45B` | `~380-480G` |
| `CP-147b` | `C1/C2` | `INTEGRATED(47A)` | `runtime_os.h:3820`, `bench/gfork_kv/gfork_node.goose` | `os::alloc_huge_numa` (`mbind`/`VirtualAllocExNuma`) + `SO_REUSEPORT` multi-worker `gfork_node` (`CP-147a` CUDA P2P / Vulkan async transfer queue / N-GPU `WorkDeque` shipped in `44D`!). | `47A` | `~80C+60G` |
| `CP-148` | `C2` | `INTEGRATED(45B)` | `examples/` (4 real-world dogfood & marketing demos, `<=250-400`L each) | #1 `$15–$36/mo` 3-Node Unkillable VSR Fintech Ledger+SSE; #2 `$0`-Idle 100M-Row S3 Parquet+Search→DuckDB/Polars; #3 Cut-the-Cable 3-Region CALM (VSR+δ-CRDT); #4 1-Binary CPU+GPU Job Farm / Potato Supercomputer (`>150M states/s` BFS). | `45B` | `~1,200G` |
| `CP-152b` | `C1/C2` | `INTEGRATED(45A)` | `stdlib/egraph.goose`, `packages/gfork_evolve/` | `Exp 3` `<25 KiB` `.rodata` zero-trust compiler loop + poisoned-weights mutant (`0` miscompilations) (`44D` `blake3`/CLI headroom shipped!). | `45A` | `~120G` |
| `CP-208` | `C2` | `DEFERRED(demand)` | `ui_raylib`, `wasm_frontier`, `principled_auth`, `bedd`, `roc_host` | Demand-gated frontier packs: `#c_abi` (`~60 C++`) + `emit_glsl300` (`~50 C`), WASM `W3`/`W4`, `gfork_auth_ext/` (Biscuit/DPoP/SPIFFE), `roc_host/host.zig`. | Post-45 | Tracked |

---

## 2. Recently Pruned (Max 5 Rows — Cleared Every Phase Close)

| ID | Bucket | Final State | Resolution Ref |
| :--- | :---: | :--- | :--- |
| `Phase 44 (Step 44-0 + 44A..44D)` | `C0/C1/C2` | `DONE(38b53e2a..37fa3ed1)` | Shipped & closed at Phase-44-Close (`28/28` mutants killed; Win11+WSL2 re-benchmarked; PR #1 updated). |
