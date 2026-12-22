# Gfork Living Correction, Empirical Feedback & Double-Pass Distillation Plan

> **Last Pass-2 Distillation**: `2026-12-22` (**Phase 45 ✅ 100% COMPLETE** — `45A` `3dfc8766` + `45B` `8e1de5a1` + Phase-45-Close COMPLETE! `docs/design/future_plan_phases37_plus.md` Phases 37–45 are 100% DONE; `Recently Pruned` cleared at Phase-Close; only Phases 46–49+ items remain in the Active Queue → **[Phases 46–49+](future_plan_phases46_plus.md)**!)  
> **Steady-State Cap**: **`<= 120` lines soft / `<= 200` lines hard** (`0` code blocks, `1` row per item; prune `INTEGRATED(<stage>)` once `<stage>` commits `✅ DONE` and clear `Recently Pruned` at Phase-Close!)  
> **Buckets**: `C0` Soundness/Live Wall/Broken Precondition · `C1` Trivial Perf (`<=50`L, `>=2×`) · `C2` Cross-Phase Synergy/Dedup · `C3` Doc/Research Drift  
> **Lifecycle**: `CAPTURED` -> `PASS2_DISTILLED` -> `INTEGRATED(<stage>)` | `FIXED_IN_DOC(<sha>)` | `DEFERRED(<trigger>)` | `KILLED(<reason>)`

## 0. Automatic Double-Pass Protocol (Wired in `.agents/skills/gfork/SKILL.md` + `future_plan_phases37_plus.md` Principle #7)
- **Pass 1 (`<30 s` Capture, Never Derails Active Stage)**: During implementation, `/ponytails`, or Layer-1 Red-Team runs, append any out-of-scope `C0–C3` discovery (`file:line` required) as one `CAPTURED` row below. Fix immediately only if a `C0` blocks the active stage's own gate.
- **Pass 2 (Pre-Phase / Major-Stage Distillation)**: Before coding a new phase or major stage, verify every `CAPTURED` row against live `HEAD`, enforce `C1` (`<=50`L, `>=2×`), `20/80`, 1-cone/`0 stdlib->packages`, and Principle #9 firewall rules; fold surviving `C0`/`C1`/`C2` into the next natural file-touch stage (`INTEGRATED(<stage>)` — zero double-rewrites!), batch-patch `C3` drift (`FIXED_IN_DOC`), kill bloat (`KILLED(reason)`), and prune resolved items.

---

## 1. Active Queue (Pending Phases 46–49+)

| ID | Bucket | Status | Target (`file:line`) | Concrete Finding (Line-Verified @ `c74ae111`) | Target Fold | Est. LOC |
| :--- | :---: | :--- | :--- | :--- | :---: | ---: |
| `CP-021` | `C0` | `INTEGRATED(47A)` | `codegen_emit.h:1291`, `runtime_impl.h:59,365,573,2282`, `codegen_types.h:670`, `build.h:569`, `gfork_bridge.goose:16` | 6 P0/P1 hosted `--shared` dylib hazards (H1–H6: panic abort, SIGSEGV/VEH/stdio hijack, ThreadPool/thread-pinning, 3.8 TiB VA, packed `sl_u8`, symbol collision). | `47A` | `~210 C/C++` |
| `CP-139` | `C1` | `INTEGRATED(47A)` | `runtime_threads.h:655`, `codegen_builtins.h:481`, `io_ring.c:1127`, `addressed_queues.tla` | TLA+-proved pin-safe inline `gs_mbox_slots[4096]` + Vyukov MPSC + `gs_qnode_free`/`gs_mget_into` (`5–15×` `mput`) + 4–8 slot pipelined `io_ring` TX `SharedPage` queue (1 pass w/ `47A` TLS teardown!). | `47A` | `~180 C/C++` |
| `CP-141` | `C2` | `INTEGRATED(48A)` | `tools/verify_claims.goose:208` | `verify_claims --recheck-smt` (`Bitwuzla`/`cvc5`/`SMTCoq` + demand-gated Lean 4 `--bv-decide` LRAT fallback on `code==2` in `48A`; `--dump-smt=<dir>` shipped in `Step 44-0`!). | `48A` | `~35G` |
| `CP-147b` | `C1/C2` | `INTEGRATED(47A)` | `runtime_os.h:3820`, `bench/gfork_kv/gfork_node.goose` | `os::alloc_huge_numa` (`mbind`/`VirtualAllocExNuma`) + `SO_REUSEPORT` multi-worker `gfork_node` (`CP-147a` CUDA P2P / Vulkan async transfer queue / N-GPU `WorkDeque` shipped in `44D`!). | `47A` | `~80C+60G` |
| `CP-208` | `C2` | `DEFERRED(demand)` | `ui_raylib`, `wasm_frontier`, `principled_auth`, `bedd`, `roc_host` | Demand-gated frontier packs: `#c_abi` (`~60 C++`) + `emit_glsl300` (`~50 C`), WASM `W3`/`W4`, `gfork_auth_ext/` (Biscuit/DPoP/SPIFFE), `roc_host/host.zig`. | Post-45 | Tracked |

---

## 2. Recently Pruned (Max 5 Rows — Cleared Every Phase Close)

| ID | Bucket | Final State | Resolution Ref |
| :--- | :---: | :--- | :--- |
| *(cleared at Phase-45-Close)* | — | — | All Phase 37–45 rows resolved & archived in `future_plan_phases37_plus.md` (`3dfc8766..8e1de5a1`). |
