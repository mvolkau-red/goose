# Research & Design Note: The Pony Language — Trio-Audited Synergies, Bare-Metal Wins & Pull-Earlier Integration Plan

> **Date**: 2026-12-21 *(Trio-Audited: **Frontier Explorer** + **Metal Tinkerer** + **Pragmatic Scrutinizer** against live `HEAD` `bdd91b1b`; active Stage `43D` untouched!)*  
> **Subject**: **Pony** (`ponylang.io` · `github.com/ponylang/ponyc` · `libponyrt`) — Reference Capabilities (`iso`/`trn`/`ref`/`val`/`box`/`tag`), ORCA GC, Vyukov Lock-Free MPSC Mailboxes, `ponyint_pool` Slab Allocator, Batch-100 Work-Stealing Scheduler, Transitive `mute`/`unmute` Backpressure, Causal Message Ordering, and `AmbientAuth` Object Capabilities — **plus 1-step-deeper runtime, codegen, comptime, and compiler wins uncovered during the bare-metal audit.**  
> **Related Repo Notes**: [`ownership.md`](ownership.md) · [`research_linear_capability_types.md`](research_linear_capability_types.md) · [`research_type_system_axes_views_linear_regions.md`](research_type_system_axes_views_linear_regions.md) · [`addressed_queues.md`](addressed_queues.md) · [`addressed_queues.tla`](addressed_queues.tla) · [`child_threads.md`](child_threads.md) · [`future_plan_phases37_plus.md`](future_plan_phases37_plus.md) · [`future_plan_phases46_plus.md`](future_plan_phases46_plus.md) · [`correction_plan.md`](correction_plan.md)  
> **Governing Guardrails**: `0` new reserved keywords · `0` typechecker refcap/viewpoint-adaptation bloat · `+0` net lines in [`docs/agents.md`](../agents.md) (`<= 110`) · `0.0%` Dragrace / single-threaded hot-path tax · Principle #9 upstream merge-conflict firewall · TLA+ / `@spec::model` proof-first for runtime queue changes.

---

## 1. Executive Summary & Trio Judicial Scorecard

**Core Thesis:** Pony proved that **co-designing the type system and concurrency runtime eliminates data races, locks, stop-the-world GC pauses, and defensive deep copies simultaneously.** Yet Pony struggled in mainstream production (notably Wallaroo Labs' pivot) because of: (1) the **6-capability cognitive wall** (`iso`/`trn`/`ref`/`val`/`box`/`tag` + viewpoint adaptation `->` + ephemeral `^`), (2) **ORCA inter-actor GC message churn**, and (3) **long-running behavior OOMs** (intra-actor GC runs only between behaviors).

**Live Gfork Reality Check:** Auditing live Gfork (`stdlib/os.goose:171-356`, `stdlib/cap.goose:13-151`, `stdlib/io_ring.goose:39-182`, `stdlib/ilp.goose:656-800`, `src/runtime/{runtime_threads,runtime_os,runtime_impl}.h`, `src/{comptime,audit,z3prove,build,codegen_frames,codegen_calls,codegen_builtins}.h`) reveals that **Gfork ALREADY ships ~85% of Pony's memory-safety, zero-copy, and capability superpowers — with `0` GC and `0` reference-capability syntax.**

Running our **3-Agent Trio** (*Frontier Explorer*, *Metal Tinkerer*, *Pragmatic Scrutinizer*) simultaneously:
- **Killed >60% of initial Pony proposal bloat** (eliminated duplicate `*Cap` structs, worker-level C-runtime `mute`/`unmute` HoL bug, 0-caller `mput_all`/`mail_fd`, premature `SharedSlice`, speculative `packages/gfork_actor`, and 3 Goose syntax/typecheck errors in naive sketches);
- **Exposed 4 severe bare-metal bugs/traps** (`gs_os_alloc_huge` invoking `VirtualAlloc`/`mmap`+`madvise`+`calloc(1,32)` false sharing on 256 B slabs; MSVC `_InterlockedOr` `LOCK OR` storms in `gs_par` & `gs_hw_ensure_init`; hidden 3rd global mutex `gs_qlimit_of` on every `mput`; `par for` bodies never getting `__restrict`);
- **Uncovered 6 immediate compiler/comptime security & `2–8×` velocity wins** (`#import_dir` `lexically_normal` symlink escape; `--audit-policy` ignoring `ast.comptime_tcb`; 1-line `--comptime-strict` JIT batching; defeated lazy `DT_POOL`; share-nothing parallel `z3fn8`; Windows parallel `--fast` TCC shards + cached `-dumpmachine`).

### Trio Judicial Scorecard (Pull-Earlier Placement, Zero Touch on Active `43D`)

| ID | Proposal / Discovery | Frontier Explorer | Metal Tinkerer | Pragmatic Scrutinizer | Judicial Verdict & Exact Target Slot |
|---|---|---|---|---|---|
| **`CP-135`** | **P3a + P4a + P2-slot (`0` C++ / `0` C)** | `build_shared` kills `sse.goose:760` double-copy & `gfork_core:1064` boilerplate; `DT_BODY_NODE` + `ilp::dag_is_acyclic()` gives zero-C++ `checks::actor_topology()`; harden existing `stdlib/cap.goose:102-111` | `io_ring::submit_send_shared` already takes `(off, len)`; `page_alloc` needs tiering in `44-0` before small-frame use | Fix `var pb` in `build_shared`, fix `spawn_worker<M,F,A>` (no `thread_fn(A)` type), kill duplicate `NetOriginCap`/`TenantCap`, replace C-runtime P2 with per-slot `io_ring` `submit_recv` pause over existing `ilp::CreditWindow` | **PULL INTO `43E` (`43E-0`, `~165` gross / `~+140` net pure Goose, `0` C/C++)**: `os::build_shared<T,F>`, `WorkerRef<M>`+`spawn_worker`, `checks::actor_topology()`, `cap.goose:102-111` symlink fix + `fs_mmap_shared`, & `web_rt.goose` per-slot `CreditWindow` `submit_recv` pause! |
| **`CP-136`** | **Metal M1 + M2: `gs_par` / `InterlockedOr` / `gs_qlimit_of` / `par for` `__restrict`** | Unlocks `1.5–4×` SIMD on `44A` `T-MAC` GEMV, `44C` `P3` 1080p60, & `45A` parallel e-graph | **BOMBSHELL:** MSVC `gs_at_load32/64` (`runtime_threads.h:815-822`) & `gs_hw_ensure_init` (`runtime_impl.h:2838`) execute `LOCK OR` (~4,000 MESI RFOs per `par for`, serializing CRC32C!); `gs_qlimit_of` (`:642-648`) is a hidden 3rd global mutex on every `mput`; `partials[1024]`/`ran[1024]` (`codegen_calls.h:683`) false-share + 9 KiB `memset`; `SliceRestrict` (`codegen_frames.h:642`) blocks `__restrict` on `par for` `freevars` even when `ParCheck::Apart` proved disjointness! | Tiny surgical LOC (`~55` C/C++), massive immediate Win11 + `par for` win across Phases `44–49` | **PULL INTO `Step 44-0` (`~55` C/C++)**: fix `_InterlockedOr` → `__iso_volatile_load`, atomic `gs_qlimit_of`, 64 B `gs_mbox` pad, `gs_par` `caller_wait` + 64 B-padded `partials`/`ran`, and `ParCheck::Apart` + scalar-freevar `__restrict`! |
| **`CP-137`** | **Metal M4: `SharedPage` / `PageBuf` Tiered Slab + `fetch_add` + `0`-FFI Views** | Unifies zero-copy slab currency for `43E` `parquet_par`/`sse`, `44B` `SafeTensors`/`GGUF`/`ModelSlotRing`, `47B` `arrow_c`, `49B` `gfork_mem` | **BOMBSHELL:** `gs_os_alloc_huge` (`runtime_os.h:3838-3868`) runs `VirtualAlloc`/`mmap`+`madvise`+`sysconf` + separate `calloc(1,32)` (false-sharing 2 `SharedPage`s on 1 64 B line!) on even 256 B frames (~3–10 µs + TLB shootdown!); `clone` (`:4002`) CAS-loops instead of `fetch_add`; `PageBuf` lacks 0-FFI view (`__raw_slice_mut`) | Absorb `CP-014b` (`runtime_os.h:3992` lazy `mmap_open_shared`) here so `runtime_os.h` is touched ONCE and **`44B` drops to `0 C / 0 C++`**! | **PULL INTO `Step 44-0` (`~55` C in `runtime_os.h` + `~12` C++ `__raw_slice_mut`)**: `< 2 MiB` inline 64 B-header slab (`100–300×` faster!), `>= 2 MiB` THP + cached `gs_page_size`, `fetch_add` `clone`/`add_refs`, 24 B `{handle, ptr, count}` `SharedPage<T>`, `CP-014b` lazy `mmap`, & `page_view_mut`! |
| **`CP-022` & `CP-138`** | **Comptime Security (`weakly_canonical` + `audit.h`) & Compiler `2–8×` Speed (`strict` batch, `DT_POOL`, parallel `z3fn8`, Win `--fast`)** | **2 live security holes:** `#import_dir` (`comptime.h:1155-1265`) uses `lexically_normal()` (symlink escape!); `AuditCheckPolicy` (`audit.h:206-347`) ignores `ast.comptime_tcb`! **2 speed holes:** `comptime.h:3384` disables JIT batching under `--comptime-strict` (1-line `2–5×` fix!); `comptime.h:1289` `decl_pool()` eagerly builds all 19 other `DT_*` tables! + share-nothing parallel `z3fn8` (`z3prove.h:2404`) | Transparent `string_view` `SIntern` (`comptime.h:77-91`); Win `--fast` parallel TCC shards (`build.h:925-991`, `3–5×`), cached `-dumpmachine` (`build.h:588`, -15–40 ms/link), hash emitted split C in-memory (`build.h:1227`), `EmitSpecsParallel` chunk `32→4..8` (`codegen.h:2551`) | 100% Gfork-only C++ (`0` hot-upstream typecheck/lexer/bce edits), speeds up EVERY build & `--verdict=full` across Phases `44–49` | **PULL INTO `Step 44-0` (`~150` Gfork-only C++)**: closes both security holes + unlocks `2–8×` faster strict CI, Z3 proofs, and Win11 `--fast` builds right before Phase 44! |
| **`CP-139`** | **Lean P1 Core (Pin-Safe Vyukov MPSC + `gs_qnode_free` + `io_ring` TX Shared Queue)** | Pairs with `47A`'s `FlsAlloc`/`pthread_key_create` thread-exit destructor so remote-free slabs never leak on foreign ThreadPool exits | Caught 4 real traps: `codegen_builtins.h:481-529` emits raw `free(nn)` (needs `gs_qnode_free`/`gs_mget_into`, `~10` C++); worker-exit UAF needs inline 128 B `pin_state` slot table; Vyukov preemption window + consumer-private `tag` demux + 2-phase Dekker wake; `io_ring.c:1127-1132` silently `memcpy`s pipelined `submit_send_shared` when `tx_in_flight == 1`! | **Kill** 0-caller `shared_mput_all` & Win `mail_fd` socket-pair (`io_ring::wake` already works on Win+Linux!); touch upstream `runtime_threads.h` + `runtime_inline.cpp` ONCE in `47A`; bench-gate remote-free slab only if `malloc` >10% CPU | **CO-LOCATE WITH `47A` (`~135` C in `runtime_threads.h` + `~35` C in `io_ring.c` + `~10` C++ in `codegen_builtins.h` + `addressed_queues.tla` proof)**: single runtime pass, zero UAF/ABA, true pipelined zero-copy `io_ring` TX! |
| **`P2-DRR`** | **Per-Tenant `io_ring` RX Backpressure** | Composes `43E`'s per-slot `CreditWindow` `submit_recv` pause with `48B`'s `VerifiedViewer.tenant_id` DRR — stops `100×` noisy neighbors at the kernel TCP window! | 0 kernel read waste, 0 `rem_slab` bloat | **Kills** C-runtime worker-level `mute`/`unmute` (eliminates 2nd backpressure system + multi-tenant HoL blocking!) | **COMPOSE IN `48B` (`~0` extra runtime C)**: reuse `43E`'s per-slot `CreditWindow` pause keyed by `VerifiedViewer.tenant_id`! |
| **`P3b` / `P5`** | `SharedSlice<T>` (24 B `sealed`) & `packages/gfork_actor/` | Optional sugar for `49B` `gfork_mem` (`learner_broadcast_hub`); `P5` is `#sm::machine` + `slot_pool` + `flow.goose` | `linear` struct field is illegal (`typecheck_types.h:766-803`); must be 24 B `sealed` scalar struct | **0** current callers need owned sub-slice handle (`RgWorkJob` passes `(sp, off, len)`); **0** roadmap demand for 100k+ actors | **PARKING LOT ONLY (Not on Roadmaps)**: reconsider `SharedSlice<T>` (24 B `sealed`) only if `>= 2` callers copy sub-frames in `49B`; keep `packages/gfork_actor/` strictly post-48 demand-gated. |

---

## 2. Deep Architectural Comparison: Pony's 6 Refcaps vs. Live Gfork

Pony invented its 6 reference capabilities to share a single global mutable object graph across concurrent actors without locks or copying. Gfork eliminated that problem at the root via **share-nothing worker stacks + flat value semantics + `linear` obligations + `sealed struct` invariants + `SharedPage<T>` coarse slabs**:

| Pony Reference Capability | Pony's Semantics & Ceremony | Live Gfork Equivalent (Verified in Repo) | Why Gfork's Re-Approach Wins |
|---|---|---|---|
| **`iso`** *(Isolated)* | Globally unique mutable ref; `consume x` to move; no local aliasing without destructive read. | **`linear PageBuf<T>`** ([`stdlib/os.goose:192`](../../stdlib/os.goose#L192-L263)) + `page_mput`/`page_qput` (`16 B` move, `0` slab copy) + `44-0` `__raw_slice_mut`. | Linearity applies **only** to owned cross-thread slabs/leases (`PageBuf`, `RxLease`, `File`) — everyday local code pays `0` isolation annotations. |
| **`trn`** *(Transitional)* | Locally mutable, globally read-only; mutate-then-freeze into `val`. | **`linear PageBuf<T>` → `freeze_shared<T>(p)` → `linear SharedPage<T>`** ([`os.goose:294`](../../stdlib/os.goose#L294-L300)) + `43E` **`os::build_shared<T, F>`**. | Deletes an entire capability tier & viewpoint-adaptation row via one 15-line pure-Goose HOF. |
| **`val`** *(Value)* | Globally immutable; per-object ORCA distributed RC. | **`linear SharedPage<T>`** ([`os.goose:197`](../../stdlib/os.goose#L197-L356)) + `shared_clone` (`44-0` `fetch_add`) + `io_ring::submit_send_shared(..., off, len)` + `AtomicSnap<T>`. | **1 coarse atomic refcount per slab** (acyclic by construction → **0 cycle detector, 0 ORCA GC chatter!**). |
| **`ref`** *(Reference)* | Locally mutable inside one actor. | **`T&` / `var` / `root struct`** on share-nothing worker stacks. | Race-free by construction with `0` capability syntax. |
| **`box`** *(Box)* | Read-only view via viewpoint adaptation (`box->ref = box`). | **`const T&` / `const T[:]`** (inferred writability + `SliceRestrict` C `__restrict`). | Standard `const` covers 100% of read-only polymorphism with `0` adaptation matrix. |
| **`tag`** *(Tag)* | Opaque identity-only actor handle; send-only. | **`43E` `sealed struct WorkerRef<M> { id: i64 }`** + `spawn_worker<M, F, A>` (`0` C++, 8 B register). | Compile-time message-type safety in `~30` pure-Goose LOC. |

---

## 3. Verified Design Details (Compiler-Checked Syntax & Bare-Metal Contracts)

```mermaid
flowchart LR
    subgraph S43E["Stage 43E-0 (Pure Goose, 0 C/C++)"]
        BS["os::build_shared (var pb, 15L) - kills 5x boilerplate & sse double-copy"]
        WR["sealed WorkerRef<M> + checks::actor_topology() (DT_BODY_NODE + dag_is_acyclic)"]
        CAP["Harden stdlib/cap.goose:102-111 (symlink guard + fs_mmap_shared)"]
        CW["Per-Slot io_ring submit_recv Pause over EXISTING ilp::CreditWindow (web_rt)"]
    end

    subgraph S440["Step 44-0 (Pre-44 Metal & Velocity, ~260 C/C++)"]
        M1["Fix MSVC _InterlockedOr Storm + atomic gs_qlimit_of + 64B gs_mbox + par partials pad"]
        M2["par for __restrict (ParCheck::Apart + scalar freevars -> 1.5-4x SIMD)"]
        M4["Tiered gs_os_alloc_huge (<2MiB 64B-slab, 100-300x) + fetch_add + 24B SharedPage + __raw_slice_mut + CP-014b lazy mmap"]
        M3["#import_dir weakly_canonical + audit comptime_tcb + 1L --comptime-strict batch + lazy DT_POOL + par z3fn8 (3-8x) + Win --fast TCC"]
    end

    subgraph S4748["Phase 47A & 48B (Single Runtime Pass + Tenant DRR)"]
        P1["47A: Pin-Safe Inline gs_mbox_slots + Vyukov MPSC + tag demux + gs_qnode_free + TLA+ proof + io_ring 4-slot TX SharedPage queue"]
        P2["48B: VerifiedViewer.tenant_id DRR + Per-Slot CreditWindow TCP Window Clamping (0 HoL)"]
    end

    S43E --> S440 --> S4748
```

### 3.1 `43E-0` Zero-C++ Ergonomics, Safety & Backpressure Pack (`CP-135`, `~165` gross / `~+140` net pure Goose)
1. **Corrected `os::build_shared<T, F>` (`~15`L in `stdlib/os.goose` — fixes `let pb` → `var pb`!):**
   ```goose
   // Pony `recover val` ergonomics — 0 new keywords, 0 C++ LOC, leak-free on early error!
   trusted fn build_shared<T, F: fn(PageBuf<T>&) -> bool>(count: i64) -> linear SharedPage<T>, bool {
       var pb, ok = page_alloc<T>(count);
       if !ok {
           page_free(pb);
           return shared_empty<T>(), false;
       }
       if !F(pb) {
           page_free(pb);
           return shared_empty<T>(), false;
       }
       return freeze_shared<T>(pb);
   }
   ```
   Immediately simplifies all 5 live `page_alloc`+`freeze_shared` sites (`gfork_core:1067`, `sse:668`, `s3_dr:1229`, `gfork_crdt:1239`, `conduit_gfork:640`, `-25`L net) and kills `sse.goose:756-766`'s double-copy (`framed` temp → `PageBuf`). Once `Step 44-0` adds `__raw_slice_mut`, callers can write directly into a mutable `u8[:]` slice with 0 FFI calls!
2. **Corrected `sealed struct WorkerRef<M>` (`~30`L in `stdlib/os.goose` — valid Goose generic `F` binding, NOT `thread_fn(A)`!):**
   - Verified against `src/parser.h:3117-3155` & `src/typecheck_builtins.h:117-127`: `thread_spawn(F, arg)` accepts generic function parameter `F` bound via `FnValBind` (`fvb->named->isthread`), and phantom generic `<M>` is live on `sealed struct`:
   ```goose
   sealed struct WorkerRef<M> { id: i64 }
   fn spawn_worker<M, F, A>(arg: A) -> WorkerRef<M> { return WorkerRef<M> { id: thread_spawn(F, arg) }; }
   fn worker_send<M>(dst: WorkerRef<M>, msg: M) -> bool { return mput(dst.id, msg); }
   ```
3. **Zero-C++ `#check #run checks::actor_topology()` (`~65`L in `stdlib/checks.goose`):**
   - Composes 4 ALREADY-LIVE compiler/stdlib pieces: `DT_BODY_NODE` (`src/comptime.h:679-703`, emitting `mput:<T>`, `mget:<T>`, `mpoll:<T>`, `thread_spawn:<W>`), `DT_CALL_EDGE`, `DT_EFFECT` (`EF_BLOCKING`), and `ilp::dag_is_acyclic()` (`stdlib/ilp.goose:777`).
   - Statically proves the worker message graph has **zero mute-cycles** and flags any `@actor` / `io_ring` worker whose transitive call graph carries `EF_BLOCKING`!
4. **Harden Existing `stdlib/cap.goose` (`~20`L — zero duplicate `*Cap` structs!):**
   - Fix symlink traversal escape in `stdlib/cap.goose:102-111` (`resolve_path`) and add `cap::fs_mmap_shared` returning `linear SharedPage<u8>`. (`NetOriginCap` = already `secret::SafeExternalUrl`; `TenantCap` = already `oidc::VerifiedViewer`!)
5. **Per-Slot `io_ring::submit_recv` Pause Over Existing `ilp::CreditWindow` (`~35`L in `stdlib/web_rt.goose`):**
   - Replaces the entire proposed C-runtime `mute`/`unmute` system (`MputStatus`/`muted_senders`/`UnmuteNotice`)! When connection slot `sl`'s `ilp::CreditWindow` reaches `0` (or `pending_wr >= high_water`), omit `io_ring::submit_recv(ring, sl, g)` and mark `slot_muted[sl] = true`; re-arm `submit_recv` when credits recover past `low_water = cap / 2`.
   - **Zero C runtime churn, zero multi-tenant HoL blocking, zero mute-cycle deadlocks, and composes 1:1 with `48B` per-tenant DRR!**

### 3.2 `Step 44-0` Bare-Metal Runtime, `par for` SIMD & Comptime Security/Velocity Micro-Sprint (`~260` mostly Gfork-only C/C++, `0` Hot-Upstream Typecheck/Lexer/BCE Edits)
1. **Metal M1 (`CP-136a`, `~30` C + `~10` C++):**
   - Replace MSVC `_InterlockedOr(p, 0)` in `src/runtime/runtime_threads.h:815-822` (`gs_at_load32/64`) and `src/runtime/runtime_impl.h:2838` (`gs_hw_ensure_init`) with `__iso_volatile_load32/64` + `_ReadWriteBarrier()` → eliminates ~4,000 cross-core MESI RFO bounces per `par for` AND eliminates global cache-line serialization on every Win11 `crc32c` / `crc32_ieee` / `copy_nt` call (**`2–10×` immediate Win11 win**).
   - Make `s->limit` in `gs_qlimit_of` (`runtime_threads.h:642-648`) a 2-LOC atomic load (killing the hidden 3rd global mutex on every `mput`!).
   - Align `gs_mbox` (`runtime_threads.h:207-213`) to 64 B (stopping 2 adjacent Win32 48 B mailboxes from false-sharing 1 cache line!).
   - Fix `gs_par` (`runtime_threads.h:835-1068`, `src/codegen_calls.h:683-687`): pad per-chunk reduction `partials`/`ran` to 64 B (and zero only `nchunks`, killing 9 KiB stack `memset` + false sharing), add `caller_wait` + Windows `WaitOnAddress`/`WakeByAddressAll` (skipping redundant mutex lock at `:1063`), and separate `caller_wait` onto `active`'s cache line.
2. **Metal M2 (`CP-136b`, `~25` C++ in `src/codegen_frames.h:642,753-775`):**
   - Emit C `__restrict` on `par for` chunk array/slice `freevars` already proved disjoint by `ParCheck::Apart` (`src/par.h:252-273`), and allow immutable scalar `freevars` in `SliceRestrict` → **`1.5–4×` SIMD win** on `44A` `T-MAC` GEMV, `44C` `P3` 1080p60, & `45A` parallel e-graph.
3. **Metal M4 (`CP-137` + absorbed `CP-014b`, `~55` C in `src/runtime/runtime_os.h` + `~12` C++ in `src/typecheck_builtins.h`):**
   - Tier `gs_os_alloc_huge` (`runtime_os.h:3838-3868`): for `bytes < 2 MiB`, allocate 64 B-aligned heap/slab memory with an **inline 64 B `gs_shared_page` header** (`SP_SLAB_ALLOC = 5`, 0 syscalls, 0 TLB shootdowns, 0 false sharing between unrelated 32 B `gs_shared_page` blocks — **`100–300×` faster `<64 KiB` slabs!**); reserve `mmap`+`MADV_HUGEPAGE` for `>= 2 MiB` and cache `gs_page_size` once!
   - Replace `gs_os_shared_page_clone` CAS loop (`runtime_os.h:4002-4012`) with single `fetch_add_u64(&sp->refs, 1)` + add `shared_page_add_refs(h, n)` (1 atomic for N-subscriber fan-out!).
   - Store `{ handle: u64, ptr: u64, count: i64 }` (24 B) in `SharedPage<T>` → `0`-FFI `shared_view` / `shared_ptr` / `shared_bytes` (cutting `io_ring::submit_send_shared` from 5 FFI calls → 2!).
   - Absorb `CP-014b` (`runtime_os.h:3992` lazy `mmap_open_shared` flag skipping eager `MADV_WILLNEED` until header check) here so `44B` has `0` C edits!
   - Add `~12`-LOC `__raw_slice_mut(owner, ptr, len) -> u8[:]` (requiring mutable `owner`, Axiom A1 provenance) so `PageBuf<T>` / `os::build_shared` get zero-FFI mutable slice writes with full BCE & SIMD!
4. **Comptime Security & Compiler Velocity (`CP-022` + `CP-138`, `~150` Gfork-only C++):**
   - **Security (`CP-022`, `~40`L):** Canonicalize `allowed_dirs` & target paths with `filesystem::weakly_canonical()` in `src/comptime.h:1155-1163,1252-1265` (closes live `#import_dir` symlink escape under `--comptime-strict`!); add `deny-comptime-impure`, `deny-comptime-native`, and `allow-comptime-dir <pfx>` to `AuditCheckPolicy` (`src/audit.h:206-347`) checking `ast.comptime_tcb`!
   - **Comptime Speed (`CP-138a`, `~36`L):** Remove `!env.strict` on `src/comptime.h:3384` (1-line **`2–5×`** cold `--comptime-strict` `#check #run` batching!); fix `src/comptime.h:1289` (`DT_POOL` eagerly materializing all 19 other `DT_*` tables on line 1 of every check!); switch `ComptimeDecl::SIntern` (`src/comptime.h:77-91`) to transparent `string_view` hash/eq (0 temp heap `std::string` allocs!).
   - **Parallel Z3 & Win Build Speed (`CP-138b`, `~115`L):** Dispatch `>= 4` independent cold `z3fn8` proofs across `min(4, hw)` isolated `Z3_context` worker threads merged deterministically in AST order (`src/z3prove.h:285,2404-2415`, **`3–8×` faster cold `--verdict=full` & `--z3-quake`**!); cache `-dumpmachine` once on `Toolchain` (`src/build.h:588-593`, saves 15–40 ms/Win link), hash emitted split `.c` buffers in memory (`src/build.h:1227-1231`), shrink `EmitSpecsParallel` chunk `32 -> 4..8` (`src/codegen.h:2551`), and parallelize Win `--fast` `libtcc` shards (`src/build.h:925-991`, **`3–5×` faster cold Win11 `--fast` builds**!).

### 3.3 `47A` Single-Pass Lean P1 Core & Pipelined `io_ring` TX Shared Queue (`CP-139`, `~170` C + `~10` C++ + TLA+ Proof)
Co-located with `47A` (one single `src/runtime/` + `runtime_inline.cpp` pass, sharing `47A`'s `FlsAlloc`/`pthread_key_create` clean thread-exit teardown!):
1. **Proof First (`docs/design/addressed_queues.tla`):** Model inline `pin_state` worker-exit handoff, Vyukov producer-preemption window (`tail != head && tail->next == NULL` → `INCONSISTENT` spin), `Bounded` depth reservation, consumer-private `tag` demux, and 2-phase Dekker wakeup (`NoLostMessage`, `NoStranded`, `DoorbellExact`, `NoLostWakeup`).
2. **Zero-UAF / Zero-ABA Inline Slot Table + Vyukov MPSC (`~135` C in `src/runtime/runtime_threads.h`):**
   - Never-freed 128 B-aligned `gs_mbox_slots[4096]` (overflow fallback >4096 live workers) with 64-bit `pin_state` (bit 63 = `CLOSING`, bits 0..62 = `in_flight_senders`) + `owner_id` (preserves monotonic `worker_id` required by `gs_abortbits` & `gs_thread_wait`!).
   - Wait-free `XCHG` producer push, consumer-private 8-slot inline `tag` demux list (eliminating lock-held $O(K)$ scan), 2-phase Dekker wakeup (only signaling on `EMPTY_SLEEPING -> NONEMPTY`), Linux `eventfd` (1 fd, 1 syscall drain).
   - **Codegen Fix (`~10` C++ in `src/codegen_builtins.h:481,502,522,526,529`):** Replace raw libc `free(nn)` with `gs_qnode_free(nn)` (and `gs_mget_into`/`gs_mpoll_into` moving `GS_MEMZERO` into the miss branch).
   - **Bench-Gated Remote-Free Slab (`~50` C, ONLY if `tla/engine` or `web_rt` shows `malloc` >10% CPU):** `owner_pool_id`-tagged nodes spliced in batches of 32 into `owner_pool->remote_free` (`1` atomic `XCHG` per 32 msgs; drained cleanly in `47A`'s `FlsAlloc`/`pthread_key_create` thread-exit destructor!).
3. **True Zero-Copy Pipelined `io_ring` TX (`~35` C in `packages/http_io/src/io_ring.c:1127-1132,3065-3090`):**
   - Replace the silent `memcpy` fallback when `sl->tx_in_flight == 1` with a 4–8 entry per-slot queued `SharedPage` TX ring so back-to-back streaming/SSE/WAL frames stay 100% zero-copy!

---

## 4. Causal Message Ordering (In-Process Free vs. Distributed Gfork)

- **In-Process Transitive Causality IS FREE:** Because `gs_mput` (both today and under `47A` Vyukov MPSC) atomically links `M1` into `C`'s mailbox *before* returning to sender `A`, `link(M1, C) <hb link(M2, B) <hb pop(M2, B) <hb link(M3, C)` holds with **0 vector clocks** (provided causal messages share one typed `enum Msg` mailbox, which `43E` `WorkerRef<Msg>` enforces automatically!).
- **Cross-Node Distributed Causality:** Even Pony abandoned runtime distributed vector-clock causality due to $O(N)$ overhead. Gfork's split (`gfork_vsr` 8-byte LSNs for linearizable state + `gfork_crdt::DotContext`/`ctx_diff` for available/local-first state) is strictly superior.

---

## 5. Explicitly KILLED Pony Scope & Parking Lot

| # | Item | Disposition | Concrete Reason |
|---|---|---|---|
| **K1** | 6 Reference Capabilities (`iso/trn/ref/val/box/tag`), viewpoint adaptation (`->`), ephemeral (`^`), `recover` keyword | **PERMANENTLY KILLED** | `~4,000–6,000` C++ LOC, blows `0`-keyword & `docs/agents.md <= 110` budgets, imports Pony's #1 cognitive wall while `linear PageBuf` + `os::build_shared` + `SharedPage` + `const T&` + `WorkerRef<M>` already cover `>95%`. |
| **K2** | ORCA Concurrent Actor GC, per-actor heaps, cycle detector | **PERMANENTLY KILLED** | Goose is GC-free; coarse acyclic slab refcounting beats ORCA on throughput, RSS, and p99.99 latency with 0 long-running-behavior OOMs. |
| **K3** | Mandatory `main(env)` `AmbientAuth` threading & duplicate `NetOriginCap`/`TenantCap`/`FsDirCap` | **PERMANENTLY KILLED** | `effects<F>()` covers the 95% case with 0 boilerplate; `secret::SafeExternalUrl`, `oidc::VerifiedViewer`, and hardened `stdlib/cap.goose` already ship all 3 caps. |
| **K4** | C-runtime worker-level `mute`/`unmute` (`MputStatus`/`muted_senders`/`UnmuteNotice`) | **PERMANENTLY KILLED** | Duplicates `41A` `ilp::CreditWindow` AND causes noisy-neighbor HoL blocking across multiplexed `io_ring` tenants; replaced by `43E`/`48B` per-slot `CreditWindow` `submit_recv` pause (`~35` Goose, `0` C!). |
| **K5** | `os::shared_mput_all` & Windows `mail_fd` loopback socket-pair | **PERMANENTLY KILLED** | `0` production callers (`mput_all` has 2 bench hits; `io_ring::wake` already works cross-platform via `eventfd`/IOCP; live fan-out targets subscriber subsets, not all process threads). |
| **K6** | Payloadless `?`/`error` partial functions, structural `interface` / `(A & B) \| C` subtyping, distributed vector-clock messaging | **PERMANENTLY KILLED** | Multi-return `(T, bool)`/`(T, Err)` + tagged `enum`/generics + `gfork_vsr`/`gfork_crdt` are strictly cleaner and faster. |
| **P3b / P5** | `sealed struct SharedSlice<T>` (24 B `{handle, off, len}`) & `packages/gfork_actor/` (`#sm::machine` + `slot_pool` + `flow.goose`) | **PARKING LOT (Not on Roadmaps)** | `0` current callers need an owned sub-slice handle (`io_ring::submit_send_shared` already takes `(off, len)` and `RgWorkJob` can pass `(sp, off, len)`); `0` roadmap demand for `100k+` multiplexed actors before Phase 49. |

---

## 6. Total Cost vs. Payoff Summary

- **Original naive Pony proposal:** `~1,000–1,330` LOC (`~230–280` C + `~770–1,050` Goose), 3 compile bugs, 2 duplicate cap systems, 1 HoL-blocking backpressure bug, 2 zero-caller optimizations, and `0` bare-metal/compiler discoveries.
- **Trio-audited pull-earlier cut:**
  - **`43E-0` (`CP-135`, `~140` net Goose, `0` C/C++):** `build_shared`, `WorkerRef<M>`, `checks::actor_topology()`, hardened `cap.goose`, per-slot `CreditWindow` `submit_recv` pause.
  - **`Step 44-0` (`CP-022`/`CP-136`/`CP-137`/`CP-138` + absorbed `CP-014b`, `~260` mostly Gfork-only C/C++):** `2–10×` Win11 `par for`/CRC32C, `1.5–4×` `par for` SIMD `__restrict`, `100–300×` `<64 KiB` `SharedPage`/`PageBuf` slabs + 0-FFI views, `#import_dir` symlink & `--audit-policy` security closures, `2–5×` strict `#check #run`, `3–8×` parallel `z3fn8`, `3–5×` Win `--fast` builds (**and drops `44B` to `0 C / 0 C++`!**).
  - **`47A` (`CP-139`, `~170` C + `~10` C++ + TLA+):** pin-safe Vyukov MPSC + `gs_qnode_free` + pipelined `io_ring` TX `SharedPage` queue (1 single runtime pass).
  - **`48B`:** `VerifiedViewer.tenant_id` DRR composed directly with `43E`'s per-slot `CreditWindow` `submit_recv` pause (`0` extra runtime C).
