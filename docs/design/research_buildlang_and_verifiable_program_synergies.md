# Research & Design Note: `HarperZ9/buildlang` & Wider Verifiable-Program / Cross-ABI / Relational-Code / Ozaki-II SOTA — Trio + Judge Council Synthesis

> **Date**: 2026-12-23 *(Trio + Judge Audited + Post-`49A` Live Re-Check against `HEAD 07d92dfc` + `Stage 49A` `WorkspaceIndex` mutant-gate-passed tree; `CP-183..185`, `CP-208` extensions & `§5` Killed bullet applied cleanly to `future_plan_phases46_plus.md` and `correction_plan.md`!)*  
> **Subject**: **[`HarperZ9/buildlang`](https://github.com/HarperZ9/buildlang)** (`buildc`, `BuildDB`/`BuildQL` `bql`, 5-backend Shader IR + cross-ABI struct layout proofs + `gpu-tv-cert/v1`, V5/V7 e-graph `superopt-cert/v1` + `verify-cert`, Ozaki-II CRT FP64, typed capability effects, Austral/Polonius linear ownership, Ring-1 Verilog RTL, `BuildOS`/`BuildWeb`) + **Wider SOTA** (2025–2026 **Ozaki Scheme II** CRT modular INT8/FP8/FP4 GEMM, **DuckDB `sitting_duck`** / **CodeQL** / **SCIP** code-as-relational-tables, **Alive2** / **egglog** proof-producing e-graph translation validation, **Naga** / **Tint** / **SPIRV-Cross** / **Slang** cross-ABI layout validators, **Roaring Bitmaps**).  
> **Related Repo Notes**: [`future_plan_phases46_plus.md`](future_plan_phases46_plus.md) · [`correction_plan.md`](correction_plan.md) · [`research_alien_and_frontier_ml_pl_synergies.md`](research_alien_and_frontier_ml_pl_synergies.md) · [`research_agent_memory_and_codebase_search_fusion.md`](research_agent_memory_and_codebase_search_fusion.md) · [`research_agent_cli_composition_token_economy_and_fusion.md`](research_agent_cli_composition_token_economy_and_fusion.md) · [`research_hillel_challenge_warpspec_gpu_and_oracle_free_vopr.md`](research_hillel_challenge_warpspec_gpu_and_oracle_free_vopr.md) · [`research_coq_rocq_synergies.md`](research_coq_rocq_synergies.md) · [`research_dx_singularity_and_jai_odin_roc.md`](research_dx_singularity_and_jai_odin_roc.md)  
> **Governing Guardrails**: `0` new reserved keywords (`45` total) · strict 4-sigil discipline (`#`/`@`/`$`/`const`) · `0` hot-upstream C++ edits (`typecheck*.h`/`lexer.h`/`bce.h`) · `0` new `stdlib/` files · `+0` net lines in [`docs/agents.md`](../agents.md) (`101/110`) · `0.0%` Dragrace / native-exe hot-path tax · **Singularity DX** (zero duplicate query languages, zero duplicate cert verifiers, zero duplicate binary parsers).

---

## 1. Executive Summary & Binding Judge Scorecard

**Core Thesis:** `HarperZ9/buildlang` shares Gfork's ambition across deterministic systems, multi-backend GPU shaders, e-graph superoptimization, proof-carrying certificates, and embedded code/data querying. Grounding every candidate against live `HEAD 7e638817` revealed two surprising truths:
1. **Gfork already ships ~75% of BuildLang's headline stack** — often at higher verification or performance depth (5-backend PTX/SPIR-V/WGSL/HLSL/MSL emitter + `CP-034` post-opt divergence/SMEM/spill gate, `CP-172` `--fp-contract=off` + `CP-035` `GOOSE_NO_HW` A/B leaf parity, Z3-proved Block-Max WAND + SIGIR-24 BMP + 8-lane AMAC, `.note.gfork.cert` ELF64/PE32+/Mach-O64 Ed25519+DICE* verifier in `cert_admit.goose`, and **21 already-built flat SoA compiler tables** in `src/comptime.h:780-859`).
2. **Auditing BuildLang's proof/table/ABI seams against live code exposed 3 concrete, high-leverage gaps** — including a **live P0 TCB soundness hole** (`tools/verify_claims.goose:337-355` `claims.egraph` stub!), a **net-negative C++ compiler simplification** (`goose query tables` replacing `49C v1.1`'s budgeted `query symbols|callgraph` for `−20..−35` C++ net while delivering `~1,000×` faster `<50 µs` AVX2 agent code queries!), and a **zero-C++ cross-ABI GPU struct layout prover** over Goose's `#pragma pack(1)` structs plus `.note.gfork.cert` GPU/0-ULP/HW-leaf binding!

> **Numbering Note**: Live `docs/design/correction_plan.md:50` already assigns `CP-182` (*TLA+ parser 5-bug + 4-$O(N^2)$ kill-pack*). The three promoted items below therefore claim the next free sequential IDs: **`CP-183`**, **`CP-184`**, and **`CP-185`** (plus demand-gated extensions to **`CP-208`** and **`§5` Killed Tarpits**).

| ID | Ruling | Core Scope & Emergent Gfork Fusion | Exact Slot | Honest Net LOC Delta | Guardrails |
| :---: | :---: | :--- | :---: | :---: | :--- |
| **`CP-183`** | **PROMOTE (P0 — Live TCB Hole)** | Close `tools/verify_claims.goose:337-355` `claims.egraph` stub by calling canonical `egraph::verify_proof` directly (zero duplicate chain verifier!) + `PROOF_SOUND_MASK` + congruence witness nodes (swapping `(lhs_node, rhs_node)` on `proof_reroot` edge reversal!); restore `<const PROVE: bool>` `ProofForest` in `stdlib/egraph.goose:1276` (`saturate_par_with_proved`, keeping `saturate_par_with` `PROVE=false` 0.0% tax!); unify `tools/tune.goose` + `50B` `QF_BV` superopt under ONE `claims.superopt` (`gfork.superopt.v1` hashed proof core split from non-hashed advisory timing, `diff_fuzz_exact` strictly restricted to `external_compact && seeds>=1000 && full_suite && api_audit`); expand `verify_claims --self-test` `5/5 -> 10/10` (`M-S1..M-S5`). Bound into `.note.gfork.cert` via existing `cert_admit.goose` (NO duplicate binary parser!). | **`49C`** *(before `48C` receipt persistence & `50B` reuse)* | **`0` C++** · `+115–140G` (`49C`) / **`−120G` saved** (`50B`) = **`~+5–20G` net** | `0` keywords · `0` new `stdlib/` · `0` new CLIs · `+0` `agents.md` · `0.0%` tax |
| **`CP-184`** | **PROMOTE (P0 — Net-Negative C++!)** | **Program-as-Typed-Tables (Zero-DSL `bql`/CodeQL/DuckDB-AST)**: (`49B`, `0` C++) **extend `49A`'s EXISTING flat SoA `WorkspaceIndex`** (`packages/gfork_mem/code_index.goose:45-90` — zero duplicate `CodeFn` table, `0.0%` tax on `49A` fuzzy/trigram/Teddy hot path!) + `ppr_graph.goose`'s EXISTING `CsrSlice<u32>` with full 13-bit Axiom A3 `sym_effects`, typed call/field/note columns, & ONE DBSP `#view` (`stdlib/gfork_views.goose`) for `O(Δ)` reactive architectural invariants (`<50 µs` AVX2 queries = `~1,000×` faster than Win11 `goose query` spawn!); (`49C v1.1`, `src/query.h`) ship mask-driven `goose query tables <file.goose> [--table=<csv\|all>] [--format=jsonl\|slab]` calling `EnsureDeclTables(..., todo)` **replacing** budgeted `~110` C++ `goose query symbols\|callgraph` AND accelerating `50C` `CP-181` parser deletion (`−520–600G`). | **`49B`** (`0` C++) + **`49C v1.1`** (`src/query.h`) | **`−20..−35` C++ net** *(`~75–90` C++ replacing `~110` C++!)* · `+140–180G` (`49B`) *(unlocks `−520–600G` in `50C`)* | `0` SQL/BQL parser · `0` duplicate SoA table · `0` hot-upstream C++ · `0` new `stdlib/` · `+0` `agents.md` · `0.0%` tax |
| **`CP-185`** | **PROMOTE (P1 — Single Cohesive GPU Pass)** | Consolidated cleanly into **`50A`** (zero GPU churn in `49B`/`49C`!): pure-Goose `#check #run checks::gpu_abi_layout(struct, abi)` in `stdlib/checks.goose` (`CUDA`/`std430`/`std140`/`WGSL`/`HLSL_cbuffer` 16B register-straddle/`MSL` `float3` vs `packed_float3` against Goose `#pragma pack(1)` joining `decl_field_layouts()` + `decl_fields()`, handling `ispad`/`#align`/fixed arrays!) + `claims.gpu` verification in `tools/verify_claims.goose` (`0` C++); piggybacked on `50A`'s single C++ pass: wire `gpu_kernels_{proved,total}`, `fp_contract`, & `hw_leaves_receipt_blake3` into `gfork.cert.v1` (`src/z3prove.h:7995`, `~30` C++) + `cert_admit.goose` (`~35G`, `+2` mutants) + portable `gpu::dp4a_s32` (`src/gpu_emit.h` `~15` C++ + `stdlib/gpu.goose` `~5G`: PTX `dp4a.s32.s32` / GLSL `dotPacked4x8EXT` / WGSL `dot4I8Packed`, unlocking `4×` GPU `Q8_0` ML!). | **`50A`** *(co-located w/ existing GPU pass)* | **`+45` Gfork-only C++** *(`~30` `z3prove.h` + `~15` `gpu_emit.h`)* · `+210–245G` | `0` standalone `gpu_cert` CLI · `0` hot-upstream C++ · `0` new `stdlib/` · `+0` `agents.md` · `0.0%` tax |
| **`CP-208`** *(Extend)* | **DEMAND-GATE** | (1) Verified AoS POD struct SSBO/UBO lowering (`src/gpu_emit.h:3210-3245`, `~150` C++) — gated behind `50B` `StateNW` SoA + `checks::gpu_abi_layout`; (2) **Ozaki-II CRT INT8 FP64** (`packages/gfork_math/ozaki_fp64.goose`, `~280G`, NEVER `stdlib/`); (3) **Roaring Bitmaps** (`packages/gfork_pack/roaring.goose`, `~240–320G`, NEVER `stdlib/`). | **Post-50 / Concrete Pull Only** | `0` LOC active | Strictly `packages/` (NEVER `stdlib/`) · strict unfreeze benchmarks |
| **`§5` Killed** | **PERMANENTLY KILLED** | Explicit `~Effect` signature syntax; Austral/Polonius linear-everything rewrite; Ring-1 Verilog RTL; `BuildOS` microkernel; `BuildDB`/`BuildQL` SQL parser / `bql` DSL; zero-Z3 6-engine custom prover; `--emit-lean` whole-compiler extraction; standalone `gpu_cert`/`superopt_cert` CLIs & duplicate `--verify-binary` ELF/PE `.text` check in `verify_claims.goose`; Ozaki-II CPU-AVX2 (`8–15×` loss), UHD 630 iGPU (`4–10×` loss), or GEMV (`2×` DRAM loss) throughput claims. | **Permanent (`§5`)** | **`0` LOC** | Protects 4-sigil rule, `agents.md`, & single verification spine |

**Aggregate Roadmap Impact**: **`+10..+25` net Gfork-only C++** across Phases 48–50 (`0` hot-upstream edits), **`~+420–490G` net** before accelerating `CP-181`'s `−520–600G` parser deletion, **`0` new keywords**, **`0` new `stdlib/` files**, **`docs/agents.md` locked at `101/110` (`+0` lines)**, and **`0.0%` Dragrace tax**.

---

## 2. Prior-Art & Live-Code Grounding (`HEAD 7e638817`)

| BuildLang / SOTA Capability | Verified Live Gfork Equivalent (`file:line`) | Remaining Concrete Gap |
| :--- | :--- | :--- |
| **5-Backend Shader IR + Uniformity** | `src/gpu_emit.h:610,2231,3514` (`PtxEmitter` + `GlslEmitter` → `cute_spirv` SPIR-V/MSL/HLSL/WGSL) + `CP-034` post-opt divergence taint, 32-bank SMEM check, & PTX `.local 0 B` (`src/gpu_emit.h:69-326`, `src/main.cpp:3296`). | Goose defaults to `#pragma pack(1)` (`src/type_queries.h:59-60,216-248`); zero compile-time cross-ABI struct layout prover (`std140`/`std430`/`hlsl_cbuffer`/`metal_packed`) and `.note.gfork.cert` (`src/z3prove.h:7995`) omits `gpu_kernels`, `fp_contract`, & `hw_leaves`. |
| **`-ffp-contract=off` 0-ULP Determinism** | `CP-172` `--fp-contract=off\|fast` defaulting `off` under `--verdict=full` (`src/build.h:41,265-271`, `src/main.cpp:4945`) + `CP-035` `tools/verify_hw_leaves.goose` (`GOOSE_NO_HW` A/B parity across 7 leaves). | `gfork.cert.v1` (`src/z3prove.h:7995-8007`) & `cert_admit.goose:26-51` do not yet bind `fp_contract` or `hw_leaves_receipt_blake3` into DICE* CDI attestation. |
| **Program-as-Tables + WAND + Bitsets** | `src/comptime.h:780-859` (`ComptimeDeclTables`: **21 flat SoA tables** already built in memory!) + `stdlib/comptime.goose:96-220`; `packages/gfork_search/gfork_search.goose:6-162,691-730` (Z3-proved quantized `u16` BMW + SIGIR-24 BMP + 8-lane AMAC); `stdlib/bits.goose` (`bits::mask`, `BinaryFuse8/16`, `BitSet<E>`) + `packages/gfork_pack/elias_fano.goose`. | Compiler SoA tables are ephemeral (`#check #run`-only) — not yet dumped by `goose query tables` or persisted in `49A/49B` `gfork_mem` (`GforkColumns` + DBSP `#view` + `CsrSlice<u32>`). |
| **E-Graph `superopt-cert` + Binary Proof** | `stdlib/egraph.goose:678-859` (`ProofForest`/`verify_proof`), `tools/verify_claims.goose` (1,101 LOC: BCE Farkas + `--recheck-smt` + 250-LOC LRAT + 5-fault `--self-test`), & `packages/gfork_cluster/cert_admit.goose:98-212,566-660,755-895` (complete ELF64/PE32+/Mach-O64 `.text` BLAKE3 + Ed25519 + DICE* CDI + 5-mutant self-test). | **LIVE P0 HOLE**: `tools/verify_claims.goose:337-355` (`claims.egraph`) only checks `lhs>=0 && rhs>=0 && rule>=0` (no chain continuity, no `PROOF_SOUND_MASK`, no congruence witness)! `stdlib/egraph.goose:1276` (`saturate_par_with`) dropped `ProofForest`; `tools/tune.goose` emits isolated `gfork.tune.v1`. |
| **Explicit `~Effects`, Austral/Polonius, RTL, BQL, `--emit-lean`** | Inferred 13-bit Axiom A3 `effects<F>()` (`src/purity.h`) + `stdlib/cap.goose` + `checks::sandbox_policy` + opt-in `linear` + `CP-023` `ZeroField` erasure + `--dump-smt`/`--recheck-smt`/LRAT (`CP-141`). | **Already surpassed or permanently killed in `§5`** — zero reason to add annotation tax or duplicate engines. |

---

## 3. Deep Technical Blueprints & Hardware Floor Physics

### 3.1. `CP-183` (`49C` -> `50B` Reuse): Closing Live `claims.egraph` Hole & Unified `<5 ms` `claims.superopt` (`0` C++, `~+5–20G` Net!)

**Live Defects Closed Immediately (Zero Duplication, `0.0%` Non-Proving Tax):**
1. **`tools/verify_claims.goose:337-355`**: Replace the shallow `lhs>=0 && rhs>=0 && rule>=0` stub by **directly calling canonical `egraph::verify_proof(src_root, dst_root, n_cls, steps, sound_mask)` (`stdlib/egraph.goose:846-860`)** — zero duplicate chain validator! Plus:
   - Enforce `PROOF_SOUND_MASK` (`0..11`) OR a bound `claims.z3` / `CP-141` `.smt2` `Bitwuzla`/LRAT equivalence hash for domain rewrites (`48C` `ir_egraph`/`tune.goose` and `50B` `QF_BV` GPU bit-op superopt);
   - Verify congruence witness nodes (`(lhs_node_op, lhs_node_imm) == (rhs_node_op, rhs_node_imm)` and child classes transitively proved equal).
2. **`stdlib/egraph.goose:731-756,1276`**: Add `saturate_par_with_proved<const PROVE: bool, MatchFn>` (keeping existing `saturate_par_with<MatchFn>` as a 2-line `PROVE = false` wrapper so non-proving callers compile `ProofForest` completely away at **`0.0%` perf tax!**) + optional `(lhs_node_idx, rhs_node_idx)` witness indices on `ProofForest` merges (`~40G`, **critically swapping `(lhs_node, rhs_node)` when `proof_reroot` reverses an edge at `:746-753`** so witness orientation always matches `(lhs_cls, rhs_cls)`!).
3. **Unified `claims.superopt` (`gfork.superopt.v1`) — Deterministic Proof Core vs. Advisory Sidecar**:
   - **Hashed Proof Core** *(enters `.gfork/cas` `opt_eval1` & `claims_receipt_blake3`)*: `{target, input_blake3, output_blake3, equiv_kind, proof_payload_hash, gates: {fp_contract_off, vec_missed_zero, ptx_local_spill_bytes, hw_leaf_parity_key}}`.
   - **Non-Hashed Advisory Sidecar** *(NEVER enters CAS keys, honoring `§5`)*: `{savi_wealth, median_ns, host_cpu}`.
   - **Strict Fail-Closed Oracle-Downgrade Firewall**: `equiv_kind ∈ {"egraph_proof_forest", "z3_qf_bv", "diff_fuzz_exact"}`, where `"diff_fuzz_exact"` is **ONLY** accepted when `anti_golf_policy == "external_compact" && corpus_seeds >= 1000 && full_suite_pass && api_contract_audit` — **FORBIDDEN** for native `.goose`, PTX/SPIR-V, or TLA+ targets!
   - **Singularity DX**: Zero new CLI verbs, and **NO duplicate `--verify-binary` ELF/PE parser** inside `verify_claims.goose` — `packages/gfork_cluster/cert_admit.goose` remains the ONE binary `.text` verifier, bound to `verify_claims.goose` via `claims_receipt_blake3` + `cas_merkle_root`.
4. **Replay Floor**: 100 superopt certificates (6,400 `ProofStep`s, ~220 KB JSON) replay in **`<1 ms`**, `<128 KB` RAM; total cold replay incl. GPU certs + `.text` BLAKE3 is **`1.5–3.0 ms`** (`<0.5 ms` warm CAS hit).
5. **Mandatory Layer-1 Mutants (`verify_claims --self-test` expanded `5/5 -> 10/10`)**:
   - `M-S1` *(Forged Witness / Disconnected Chain)*: broken `lhs->rhs` chain, out-of-mask `rule_id`, or congruence op mismatch -> MUST FAIL CLOSED.
   - `M-S2` *(Oracle Downgrade)*: native `.goose` / GPU kernel claiming `equiv_kind: "diff_fuzz_exact"` -> MUST FAIL CLOSED.
   - `M-S3` *(Gate Bypass)*: `fp_contract_off: false`, `ptx_local_spill_bytes: 16`, or `vec_missed_zero: false` -> MUST FAIL CLOSED.
   - `M-S4` *(Output Tamper)*: 1-byte flip in `output_blake3` vs receipt/CAS key -> MUST FAIL CLOSED.
   - `M-S5` *(Weak External Fuzz)*: `external_compact` with `corpus_seeds: 10` (`<1000`) or `savi_wealth < 20.0` on claimed speedup -> MUST FAIL CLOSED.

---

### 3.2. `CP-184` (`49B` + `49C v1.1`): Program-as-Typed-Tables × `WorkspaceIndex` × DBSP `#view` × `gfork_mem` (`−20..−35` C++ Net, `~1,000×` Query Speedup!)

**Why It Beats BuildQL/SQL/CodeQL on Both Singularity and Speed:**
- `src/comptime.h:780-859` (`EnsureDeclTables(ast, out, purity, todo)` / `ComptimeDeclTables`) **already builds 21 flat binary SoA tables on demand via bitmask `todo`** (`DT_POOL`..`DT_FIELD_ACCESS`: `fns`, `call_edges`, `effects`, `layouts`, `field_layouts`, `field_accesses`, `notes`, `body_nodes`)!
- **Zero New Query Language & Zero Duplicate Symbol Table**:
  - **`49B` (`0` C++, `~140–180G` in `packages/gfork_mem/`)**: **Extend `49A`'s EXISTING flat SoA `WorkspaceIndex`** (`packages/gfork_mem/code_index.goose:45-90`, which already stores `sym_*` & `ast_hashes` — do NOT build a second parallel `CodeFn` table, leaving `49A`'s hot fuzzy/trigram/Teddy scan at `0.0%` added cost!) + `ppr_graph.goose`'s EXISTING `CsrSlice<u32>` with full 13-bit Axiom A3 `sym_effects`, typed call/field-access/note side columns, and ONE **DBSP `#view`** (`stdlib/gfork_views.goose`) maintaining `O(Δ)` reactive architectural invariants (per-module effect budgets, cross-cone violations, transitive `#secret`/`#pii` reads, stale `ast_hash` fan-out) + `<50 µs` multi-hop CodeQL-class queries over `ppr_graph`'s CSR + `gfork_query::rel_equi_join_i64`!
  - **`49C v1.1` (`~75–90` Gfork-only C++ in `src/query.h` — REPLACING `~110` C++ `goose query symbols|callgraph` = net `−20..−35` C++!)**: Expose mask-driven `goose query tables <file.goose> [--table=<csv|all>] [--format=jsonl|slab]` passing ONLY the requested `DT_*` bitmask to `EnsureDeclTables`:
    - `--format=jsonl` *(default)* pipes directly into **`gjq` / `gawk`** (e.g., `goose query tables app.goose --table=fns,effects | gjq '...'`).
    - `--format=slab` dumps a compact length-prefixed flat binary SoA slab + BLAKE3 header (**32 B/fn, 16 B/edge, 20 B/field** ≈ **~320 KB** for 2,000 fns / 8,000 edges, written in **`<0.2 ms`**) directly into `gfork_mem` AND unlocks **`CP-181`'s `−520–600G` parser deletion** in `tools/{replay,upgrade_check}.goose`!
- **Floor Performance Math**:
  - Repeated Win11 `goose query` spawns: **37–82 ms/query** (~22 ms OS spawn + parse/check).
  - Cached 320 KB binary slab load into `GforkColumns` (`gfork_mem`): **~0.15 ms** once; AVX2 scan over 2,000 `u32` effect masks (`8 KB` L1D): **`~0.2 µs`** (`16 µs` at 100k fns); CSR 8,000-edge reachability BFS: **`15–40 µs`**.
  - **Net Speedup**: **`<50 µs` per relational query (`~1,000×` faster than Win11 spawns)** + 5–15× fewer agent grep+read turns!
- **Mandatory Layer-1 Mutants (`M-T1..M-T4`, `0` survivors)**:
  - `M-T1`: semantic edit changes transitive `EF_FS`/call edge without changing line count -> DBSP `#view` & `ast_hash` MUST flip stale in `<1 ms` (while comment-only edit yields `0` stale rows).
  - `M-T2`: truncated/corrupted binary slab or bad BLAKE3 header -> `gfork_mem` table loader MUST reject fail-closed.
  - `M-T3`: indirect cross-cone call (`a -> b -> forbidden`) -> CSR invariant MUST flag it.
  - `M-T4`: unknown `--table` name -> `goose query tables` MUST exit non-zero (never silently emit empty output) AND identical source under `./a.goose` vs `a.goose` MUST yield byte-identical BLAKE3 output.

---

### 3.3. `CP-185` (`50A` Single Cohesive GPU Pass): Cross-ABI GPU Struct Layout Proofs, `.note.gfork.cert` GPU/0-ULP/HW-Leaf Binding & Portable `gpu::dp4a_s32`

**The `#pragma pack(1)` GPU ABI Hazard (`src/type_queries.h:59-60,216-248`):**
Goose host structs default to `align = 1` unless explicit `pad` or `#align(N)` is declared, whereas GPU ABIs silently diverge across 5 classic traps:

| Construct | Goose Host (`pack(1)`) | CUDA C ABI | `std430` / WGSL `storage` | `std140` / WGSL `uniform` | HLSL `cbuffer` | MSL (`float3` / `packed`) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `{ u8 a; f32 b; }` | `b@1`, sz `5` | `b@4`, sz `8` | `b@4`, sz `8` | `b@4`, sz `16` | `b@4`, sz `16` | `b@4`, sz `8` |
| `vec3` / `[3]f32` | `12 B` | **`12 B`** (align 4) | **`16 B`** (align 16) | **`16 B`** | **`16 B`** | **`16 B`** / `12 B` |
| `[4]f32` in UBO | `16 B` (stride 4) | `16 B` (stride 4) | `16 B` (stride 4) | **`64 B` (stride 16!)** | **`64 B` (stride 16!)** | `16 B` (stride 4) |
| `{ f32 a; vec2 b; vec2 c; }` | `b@4, c@12` | `b@8, c@16` | `b@8, c@16` | `b@8, c@16` | **`b@4, c@16`** *(16B straddle!)* | `b@8, c@16` |
| Nested struct align | `1` (or `#align`) | `max(field)` | `max(field)` | **`max(16, max)`** | **`16`** | `max(field)` |

**Single Cohesive `50A` Pass (Zero GPU Churn in `49B`/`49C`; Piggybacked on `50A`'s Existing C++ Pass):**
1. **Pure-Goose Compile-Time & Cert Layer (`~210G`, `0` C++)**:
   - Add pure-Goose `#check #run checks::gpu_abi_layout("MyStruct", "cuda,std430,std140,wgsl,hlsl_cbuffer,metal")` inside `stdlib/checks.goose` (right next to `checks::assert_layout` at `:333`, joining existing `decl_field_layouts()` [note `:828` skips `ispad` while preserving exact offsets!] with `decl_fields()` type strings for `T[N]`/`vec3`/nested PODs — **`0` C++ edits to `src/comptime.h`!**) emitting exact per-field offset/straddle diagnostics and a canonical BLAKE3-256 `abi_layout_hash`.
   - Add `claims.gpu` verification inside existing `tools/verify_claims.goose` (binding `CP-034` divergence/SMEM/PTX `.local == 0 B` + `CP-172` `fp_contract == "off"` + `CP-035` `hw_leaves_receipt_blake3` + `abi_layout_hash` into `claims_receipt_blake3`, ZERO new CLI!).
2. **Piggybacked `50A` Gfork-Only C++ Layer (`+45` C++ + `~40G`, `0.0%` Native-Exe Tax)**:
   - Forward `gpu_kernels_{proved,total}`, `fp_contract`, and `hw_leaves_receipt_blake3` directly into `gfork.cert.v1` (`src/z3prove.h:7995`, `~30` C++) + enforce them in `packages/gfork_cluster/cert_admit.goose` (`~35G`, DICE* CDI + 2 new mutants in `self_test_cert_admit`).
   - Add portable `gpu::dp4a_s32(a: u32, b: u32, c: i32) -> i32` (`~15` C++ in `src/gpu_emit.h` + `~5G` in `stdlib/gpu.goose`: PTX `dp4a.s32.s32` on `sm_61+`, GLSL `dotPacked4x8EXT`, WGSL `dot4I8Packed`) — immediately unlocks **`4×` GPU `Q8_0` ML** on GTX 1050 Ti AND provides the exact hardware primitive if Ozaki-II ever unfreezes!
3. **Mandatory Layer-1 Mutants (`M-G1..M-G4`, `0` survivors)**:
   - `M-G1`: `hlsl_cbuffer` 16B register-straddle (`{a:f32, b:f32, c:f32, d:[2]f32}`) -> compile-fail.
   - `M-G2`: `std140` scalar-array 16B stride / `vec3` alignment mismatch -> compile-fail.
   - `M-G3`: `metal` non-packed `float3` (`sizeof 16` vs Goose `12`) -> compile-fail.
   - `M-G4`: tampered `ptx_local_spill_bytes: 0 -> 8`, `fp_contract: "fast"`, or `hw_leaves_receipt_blake3` mismatch -> `verify_claims` & `cert_admit` MUST FAIL CLOSED.

---

### 3.4. Demand-Gated `CP-208` Hardware Reality Checks (Why We Wait for Concrete Pull)

1. **Ozaki-II CRT Modular INT8 FP64 Emulation (`packages/gfork_math/ozaki_fp64.goose`, `~280G`, NEVER `stdlib/`)**:
   - **Silicon Math**: Full 53-bit IEEE-754 `f64` reconstruction for inner dimension $K \le 1024\text{--}4096$ requires $M = \prod_{s=1}^S m_s > 2 K \cdot 2^{106} \implies \mathbf{S = 15\text{--}17}$ coprime `i8` moduli (`16 B/elem = 2×` native `f64` DRAM traffic!).
   - **Honest Hardware Matrix**:
     | Target | Native `f64` | INT8 Peak | Ozaki-II ($S=16$) Reality | Verdict |
     | :--- | :---: | :---: | :--- | :---: |
     | **Win11 Intel CPU AVX2** | 16 FLOPs/cyc (`2× vfmadd231pd`) | ~24–32 ops/cyc | **LOSES `8×–15×`** (even AVX-512 VNNI loses `~4×`) | **KILL for throughput** |
     | **Intel UHD 630 iGPU** | ~110 GFLOP/s (1:4) | No HW `dp4a` | **LOSES `4×–10×`** | **KILL** |
     | **Any GPU GEMV ($N=1$)** | DRAM-bound | DRAM-bound | **LOSES `~2×`** (2× DRAM bytes) | **KILL** |
     | **GTX 1050 Ti (`sm_61`, `dp4a`)** | 66.8 GFLOP/s (1:32) | 8.54 TOP/s (128×) | **WINS `3.5×–4.5×`** (~200–260 GFLOP/s) at square GEMM $M,N,K \ge 1024$ | **Demand-gate (`CP-208`)** |
     | **RTX 4090/5090 (Tensor Cores)** | 1.29 TFLOP/s (1:64) | 660 TOP/s (512×) | **WINS `12×–25×`** at $M,N,K \ge 512$ | **Demand-gate (`CP-208`)** |
     | **WebGPU / WGSL / Metal** | **0 (No native `f64`!)** | `dot4I8Packed` | **Capability unlock (`∞×`)** + bit-exact 0-ULP cross-OS/GPU parity (fuses w/ `gfork_prism` Krawczyk!) | **Demand-gate (`CP-208`)** |
   - **Unfreeze Gate**: Pull into `packages/gfork_math/ozaki_fp64.goose` (with `#check #run` exhaustive coprimality & Garner LUT proofs, zero C++) **iff** a concrete workload demands `M,N,K >= 512` GPU FP64 GEMM (`>= 3×` win), `f64`-less WGSL/Metal FP64, or bit-exact 0-ULP cross-OS/GPU Krawczyk/`gfork_prism` residuals.
2. **Verified AoS POD Struct SSBO/UBO Lowering (`src/gpu_emit.h:3210-3245`, `~150` C++)**: `50B` `--lift-gpu` v2 already uses coalesced `soa struct StateNW` (natively supported by `src/gpu_emit.h:3210-3224`). Unfreeze AoS POD lowering only when a concrete GPU workload needs non-SoA POD buffers AND requires `checks::gpu_abi_layout(...)`.
3. **Roaring Bitmaps (`packages/gfork_pack/roaring.goose`, `~240–320G`, NEVER `stdlib/`)**: `stdlib/bits.goose` (`bits::mask`, `BinaryFuse8/16`, `BitSet<E>`) + `packages/gfork_pack/elias_fano.goose` cover current workloads. Unfreeze `{Array16, Bitmap8KB, Run16}` containers only when a `GforkColumns` or `49A` `GforkSearch` posting-list benchmark proves `>= 2×` boolean-intersection latency OR `>= 2×` RAM win at `>= 100k–1M` rows.

---

## 4. Applied Roadmap & `correction_plan.md` Insertions *(Post-`49A` Realigned)*

### 4.1. `docs/design/correction_plan.md` (3 rows after `CP-182` + `CP-208` extension)

```markdown
| `CP-183` | `C0/C2` | `INTEGRATED(49C/50B)` | `tools/{verify_claims,tune}.goose`, `stdlib/egraph.goose:731,1276` | **Close Live `claims.egraph` TCB Stub + Unified `claims.superopt` (`0` C++, `0` new CLIs)**: Replace `verify_claims.goose:337-355` stub by calling canonical `egraph::verify_proof` directly + `PROOF_SOUND_MASK` + congruence witness nodes (swapping `(lhs_node,rhs_node)` on `proof_reroot` edge reversal!) & add `egraph::saturate_par_with_proved<const PROVE: bool>` (`saturate_par_with` keeps `PROVE=false` `0.0%` tax!); emit `claims.superopt` (`gfork.superopt.v1` hashed proof core `{target,input_blake3,output_blake3,equiv_kind,gates}` split from non-hashed advisory `{savi_wealth,median_ns}`; `diff_fuzz_exact` strictly gated to `external_compact && seeds>=1000 && full_suite && api_audit`) from `tune.goose` -> `.gfork/cas` (bound to `.note.gfork.cert` via `cert_admit.goose` — NO duplicate binary parser!); expand `verify_claims --self-test` `5->10` (`M-S1..M-S5`); reused free by `50B` `QF_BV` superopt (`−120G` saved!). | `49C` *(-> `50B`)* | `~125G` *(net `+5G` after `50B` reuse)* |
| `CP-184` | `C1/C2` | `INTEGRATED(49B/49C)` | `src/query.h`, `src/comptime.h:780-859`, `packages/gfork_mem/` | **Program-as-Typed-Tables (`goose query tables` + DBSP `#view` Invariants — Net `−20..−35` C++!)**: (`49B`, `0` C++) Extend `49A`'s EXISTING flat SoA `WorkspaceIndex` (`code_index.goose:45-90` — zero duplicate table, `0.0%` hot-path tax!) + `ppr_graph.goose` `CsrSlice<u32>` with full 13-bit Axiom A3 `sym_effects`, typed call/field/note columns, & ONE DBSP `#view` (`stdlib/gfork_views.goose`) for `O(Δ)` architectural invariants (`<50 µs` AVX2 queries = `~1,000×` faster than Win11 spawn, `0` SQL/BQL DSL, 4 mutants `M-T1..M-T4`); (`49C v1.1`, `~75–90` Gfork-only C++ in `src/query.h` **replacing** `~110` C++ `symbols\|callgraph`!) add mask-driven `goose query tables <file> [--table=...] [--format=jsonl\|slab]` calling `EnsureDeclTables(..., todo)` (`jsonl` default for `gjq`, compact binary `slab` for `<0.2 ms` `gfork_mem` load & accelerating `50C` `CP-181` `−520–600G` parser deletion!). | `49B` + `49C v1.1` | `−20..−35 C++ net + ~160G` |
| `CP-185` | `C0/C2` | `INTEGRATED(50A)` | `stdlib/{checks,gpu}.goose`, `tools/verify_claims.goose`, `src/{z3prove,gpu_emit}.h`, `packages/gfork_cluster/cert_admit.goose` | **Cross-ABI GPU Layout Proofs, `claims.gpu`, `.note.gfork.cert` GPU/0-ULP/HW-Leaf Binding & `gpu::dp4a_s32`**: Consolidated into `50A`'s single GPU pass: pure-Goose `#check #run checks::gpu_abi_layout(struct, abi)` (`CUDA`/`std430`/`std140`/`WGSL`/`HLSL_cbuffer` 16B straddle/`MSL` `float3` vs Goose `#pragma pack(1)` joining `decl_field_layouts`+`decl_fields`) + `claims.gpu` verification in `verify_claims.goose` (`0` C++); piggybacked on `50A` C++: wire `gpu_kernels_{proved,total}`, `fp_contract`, & `hw_leaves_receipt_blake3` into `gfork.cert.v1` (`z3prove.h:7995`, `~30` C++) + `cert_admit.goose` (`~35G`, `+2` mutants) + portable `gpu::dp4a_s32` (`gpu_emit.h` `~15` C++ + `gpu.goose` `~5G`: PTX `dp4a.s32.s32`/GLSL `dotPacked4x8EXT`/WGSL `dot4I8Packed`, `4×` GPU `Q8_0` ML!). | `50A` | `~45 C++ + ~230G` |
```

- **Extend `CP-208`**: add `gpu_aos_pod` (`~150` C++), `packages/gfork_math/ozaki_fp64.goose` (`~280G`), and `packages/gfork_pack/roaring.goose` (`~240–320G`) with the exact unfreeze gates from §3.4.

### 4.2. `docs/design/future_plan_phases46_plus.md` (4 targeted edits)
1. **Stage `49B` + `49C`**: Fold `CP-184` (`49B` extend existing `WorkspaceIndex` + `ppr_graph` CSR + DBSP `#view` `0` C++; `49C v1.1` `goose query tables --format=jsonl|slab` replacing `~110` C++ `symbols|callgraph` for net `−20..−35` C++) and `CP-183` (`49C` close `claims.egraph` stub via `egraph::verify_proof` + `saturate_par_with_proved` + unified `claims.superopt` + `verify_claims --self-test` `5->10`, `0` C++).
2. **Stage `50A` + `50B`**: Fold `CP-185` (`50A` single cohesive GPU pass: pure-Goose `#check #run checks::gpu_abi_layout` + `claims.gpu` + `+45` Gfork-only C++ for `gfork.cert.v1` GPU/0-ULP/HW-leaf binding & `gpu::dp4a_s32`); note `50B` reuses `49C` `CP-183` `claims.superopt` saving `~120G`.
3. **`§5` Explicitly KILLED Scope**: Add one concise `Buildlang & Wider-SOTA Tarpits` bullet locking out `~Effect`, Austral/Polonius, Verilog RTL, `BuildOS`, `BuildDB`/`BuildQL` SQL parser, zero-Z3 6-engine prover, `--emit-lean`, standalone `gpu_cert`/`superopt_cert` CLIs, duplicate ELF/PE `.text` verification in `verify_claims.goose`, and Ozaki-II CPU-AVX2 / UHD 630 / GEMV throughput claims.
4. **`§6` Master Complexity Table**: Sync Phase 49 (`−20..−35` C++ net in v1.1) and Phase 50 (`~195` Gfork-only C++ incl. `CP-185`).
