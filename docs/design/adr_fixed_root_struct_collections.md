# ADR: Fixed Collections of `root struct` (`[N]GforkCore` / `[N]VsrReplica`)

- **Date**: 2026-12-22 (`Step 46-0`, `CP-156`)
- **Status**: **DECIDED — NO-GO on compiler `[N]root struct` relaxation; GO on zero-C++ `SlotIndex` / flat-owner patterns**
- **Context**: Multi-replica simulations (`examples/demo1_vsr_fintech_ledger.goose`, `examples/demo3_calm_3region_hybrid.goose`) and compound configs (`bench/gfork_kv/gfork_node.goose` embedding `csr::CsrBytes` or `s3::S3RangePool` embedding `S3Client`) currently cannot declare `root struct` arrays (`VsrReplica[3]`) or nest one `root struct` inside another (`nested root owners are not supported`, `src/typecheck_types.h:836`).

---

## 1. Compiler Root-Struct Invariants (Line-Verified)

Goose's `root struct` (`docs/design/root_structs.md`) is NOT merely a sugar annotation — it is a **stack-frame componentization ABI** woven across 30+ sites in the hottest upstream compiler files:

1. **Component Expansion (`src/typecheck_types.h:833-842`, `src/typecheck_flow.h:616`, `src/codegen_emit.h:971,1039`)**:
   - Every local or global `var x = RootStruct {}` is split into independent per-field data-stack owners (`v->components[fieldidx]`, `src/codegen_frames.h:41`) so each resizable field (`u8[>..]`, `T[>..]`) grows independently in its own stack slot without shifting sibling fields.
   - `src/codegen_emit.h:1039` and `src/codegen_stmts.h:1043` assert `sl->sinst->st->isroot` on direct `VarDef` owners — there is no indexed `components[i][fieldidx]` representation anywhere in `TypeCheck`, `BCE`, `Frames`, or `CodeGen`.
2. **Upstream Merge-Conflict Firewall (Principle #9)**:
   - Supporting `[N]RootStruct` (dynamic index `a[i]` into a fixed array of componentized owners) would require modifying:
     - `src/typecheck_types.h` (placement check `VT_LOCAL`/`VT_GLOBAL` + component layout),
     - `src/typecheck_exprs.h` (`Index` root tracking & dynamic borrow aliasing across `a[i]` vs `a[j]`),
     - `src/typecheck_flow.h` (multi-owner grow conflict analysis & `RootArg` provenance),
     - `src/codegen_frames.h` & `src/codegen_emit.h` (runtime pointer table or flattened `N * F` stack slots + dynamic field dispatch on `a[i].f`),
     - `src/z3prove.h` & `src/bce.h` (indexed component aliasing).
   - **Estimated compiler surface**: `~750–1,100` LOC across **6 of the hottest upstream files** — guaranteed recurring merge conflicts on every `aardappel/goose` sync!

---

## 2. Evaluated Alternatives

| Option | Compiler C++ Cost | Upstream Conflict Risk | Runtime Overhead | Ergonomics |
| :--- | ---: | :---: | :---: | :--- |
| **A. Compiler `[N]root struct` + nested `root struct`** | `~750–1,100` LOC (6 hot files) | **HIGH (violates Principle #9)** | Indirection / `N*F` stack slots | Native `reps[i]` |
| **B. Pure-Goose `SlotArray<T, N>` (fixed-capacity non-`root` struct or SoA)** | `0` C++ | **ZERO** | **0% (flat SoA / inline slabs)** | Clean for fixed-cap structs (`NodeAddr[128]`), cannot hold `[>..]` fields |
| **C. Comptime `#insert #run` macro / `dispatch(i, r0, r1, r2)` helper + flat `csr::CsrBytes` arenas** | `0` C++ | **ZERO** | **0% (static switch, 100% inlineable!)** | Concise for 3–5 replica sims; zero nested-root friction when arenas live beside config |

---

## 3. Decision (Go / No-Go)

- **NO-GO** on modifying `src/typecheck*.h` / `src/codegen*.h` for `[N]root struct` or nested `root struct` owners. The upstream merge-conflict cost (`~750–1,100` C++ LOC across 6 hottest upstream files) far outweighs the ~4 simulation files that instantiate 3 replicas (`r0/r1/r2`).
- **GO** on three zero-C++ patterns that solve 95% of real call sites cleanly:
  1. **Use `csr::CsrBytes` (single flat arena) at top-level/local scope** instead of nesting arenas inside config structs (demonstrated in `Step 46-0` across `web_routes`, `shard_router`, `lakehouse_relays`, `s3`, and `gfork_node`).
  2. **Use fixed-capacity POD structs inside arrays** (`NodeAddr[128]`, `ShardEndpoint[64]`, `S3Lease[>..]`) whenever per-element size is bounded.
  3. **Use multi-replica flat SoA or tiny `match idx { 0 => f(r0), 1 => f(r1), 2 => f(r2) }` dispatch** in 3–5 node VOPR/demo harnesses (`0` C++, `0` indirection, full alias-free borrow checking!).
- **Re-open Trigger**: Only revisit if upstream `aardappel/goose` itself introduces componentized `root struct` arrays or nested `root` ownership in `master`.
