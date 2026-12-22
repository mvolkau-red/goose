# Gfork Living Correction, Empirical Feedback & Double-Pass Distillation Plan

> **Last Pass-2 Distillation**: `2026-12-22` (**Phase 45 ✅ 100% COMPLETE `5bd8bb7e`** + Post-45 Full Doc/Roadmap Realignment Audit — `docs/design/future_plan_phases37_plus.md` Phases 37–45 are 100% DONE; `CP-155..157` folded into **`Step 46-0`** as first step of **[Phases 46–49+](future_plan_phases46_plus.md)**!)  
> **Steady-State Cap**: **`<= 120` lines soft / `<= 200` lines hard** (`0` code blocks, `1` row per item; prune `INTEGRATED(<stage>)` once `<stage>` commits `✅ DONE` and clear `Recently Pruned` at Phase-Close!)  
> **Buckets**: `C0` Soundness/Live Wall/Broken Precondition · `C1` Trivial Perf (`<=50`L, `>=2×`) · `C2` Cross-Phase Synergy/Dedup · `C3` Doc/Research Drift  
> **Lifecycle**: `CAPTURED` -> `PASS2_DISTILLED` -> `INTEGRATED(<stage>)` | `FIXED_IN_DOC(<sha>)` | `DEFERRED(<trigger>)` | `KILLED(<reason>)`

## 0. Automatic Double-Pass Protocol (Wired in `.agents/skills/gfork/SKILL.md` + `future_plan_phases37_plus.md` Principle #7)
- **Pass 1 (`<30 s` Capture, Never Derails Active Stage)**: During implementation, `/ponytails`, or Layer-1 Red-Team runs, append any out-of-scope `C0–C3` discovery (`file:line` required) as one `CAPTURED` row below. Fix immediately only if a `C0` blocks the active stage's own gate.
- **Pass 2 (Pre-Phase / Major-Stage Distillation)**: Before coding a new phase or major stage, verify every `CAPTURED` row against live `HEAD`, enforce `C1` (`<=50`L, `>=2×`), `20/80`, 1-cone/`0 stdlib->packages`, and Principle #9 firewall rules; fold surviving `C0`/`C1`/`C2` into the next natural file-touch stage (`INTEGRATED(<stage>)` — zero double-rewrites!), batch-patch `C3` drift (`FIXED_IN_DOC`), kill bloat (`KILLED(reason)`), and prune resolved items.

---

## 1. Active Queue (Pending Phases 46–49+)

| ID | Bucket | Status | Target (`file:line`) | Concrete Finding (Line-Verified @ `5bd8bb7e`) | Target Fold | Est. LOC |
| :--- | :---: | :--- | :--- | :--- | :---: | ---: |
| `CP-155` | `C0` | `INTEGRATED(46-0)` | `src/comptime.h`, `src/purity.h`, `src/blessed.txt`, `scripts/package_release.py:402`, `src/main.cpp:1355`, `.github/workflows/ci.yml:162` | `#run` import-closure isolation (fixes `phase43c_verify:40` under upstream `61579a0a`); suppress dead imported `thread_fn` mailbox warning; add `gfork_pack`/`lakehouse_relays` & drop `sidecar` in `blessed.txt`, add `gfork_tla` in `package_release.py`, sync `goose help` `U1–U11`, extend CI to Phases 43–45. | `46-0` | `~140 C++` |
| `CP-156` | `C2` | `INTEGRATED(46-0)` | `stdlib/csr.goose`, `packages/gfork_cluster/gfork_vsr.goose`, `packages/gfork_tla/core.goose:38`, `docs/design/` | Canonical `FlatBytes`/`SliceArena` deduplicating 5 `(arena,offs,lens)` sites; `gfork_vsr` `defer_apply` hook removing duplicate KV apply watermark; flip `CheckOpts.adaptive=true`; 2 principle-research ADRs (`[N]root struct` & GCC vs Clang H1 Dragrace). | `46-0` | `~110G` |
| `CP-157` | `C0/C1` | `INTEGRATED(46-0)` | `stdlib/{ilp,egraph,s3}.goose`, `packages/gfork_cluster/{shard_router,gfork_wire}.goose`, `packages/gfork_bridge/lakehouse_relays.goose:106` | Adaptive `par` crossover (`>=256K` pairs/`>=1024` e-nodes) + resident GPU `ActivePairArena`; persistent `S3RangePool` + parallel `scatter_fold`; Delta JSON whitespace/`\uXXXX` interop + `WAL_TAIL_MAX_CHUNK=65536` (fixes `phase35b_track2_verify:718`); live 3-proc `gfork_node` TLS+failover test. | `46-0` | `~210G` |
| `CP-021` | `C0` | `INTEGRATED(47A)` | `codegen_emit.h:1291`, `runtime_impl.h:59,365,573,2282`, `codegen_types.h:670`, `build.h:569`, `gfork_bridge.goose:16` | 6 P0/P1 hosted `--shared` dylib hazards (H1–H6: panic abort, SIGSEGV/VEH/stdio hijack, ThreadPool/thread-pinning, 3.8 TiB VA, packed `sl_u8`, symbol collision). | `47A` | `~210 C/C++` |
| `CP-139` | `C1` | `INTEGRATED(47A)` | `runtime_threads.h:655`, `codegen_builtins.h:481`, `io_ring.c:1127`, `addressed_queues.tla` | TLA+-proved pin-safe inline `gs_mbox_slots[4096]` + Vyukov MPSC + `gs_qnode_free`/`gs_mget_into` (`5–15×` `mput`) + 4–8 slot pipelined `io_ring` TX `SharedPage` queue (1 pass w/ `47A` TLS teardown!). | `47A` | `~180 C/C++` |
| `CP-141` | `C2` | `INTEGRATED(48A)` | `tools/verify_claims.goose:208` | `verify_claims --recheck-smt` (`Bitwuzla`/`cvc5`/`SMTCoq` + demand-gated Lean 4 `--bv-decide` LRAT fallback on `code==2` in `48A`; `--dump-smt=<dir>` shipped in `Step 44-0`!). | `48A` | `~35G` |
| `CP-147b` | `C1/C2` | `INTEGRATED(47A)` | `runtime_os.h:3820`, `bench/gfork_kv/gfork_node.goose` | `os::alloc_huge_numa` (`mbind`/`VirtualAllocExNuma`) + `SO_REUSEPORT` multi-worker `gfork_node` (`CP-147a` CUDA P2P / Vulkan async transfer queue / N-GPU `WorkDeque` shipped in `44D`!). | `47A` | `~80C+60G` |
| `CP-208` | `C2` | `DEFERRED(demand)` | `ui_raylib`, `wasm_frontier`, `principled_auth`, `bedd`, `roc_host` | Demand-gated frontier packs: `#c_abi` (`~60 C++`) + `emit_glsl300` (`~50 C`), WASM `W3`/`W4`, `gfork_auth_ext/` (Biscuit/DPoP/SPIFFE), `roc_host/host.zig`. | Post-45 | Tracked |

---

## 2. Recently Pruned (Max 5 Rows — Cleared Every Phase Close)

| ID | Bucket | Final State | Resolution Ref |
| :--- | :---: | :--- | :--- |
| *(cleared at Phase-45-Close)* | — | — | All Phase 37–45 rows resolved & archived in `future_plan_phases37_plus.md` (`3dfc8766..5bd8bb7e`). |
