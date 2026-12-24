# TLA+ 98/2 QoL, Auto-`TypeOK`, Bidirectional Migration, `<5 ms` GPU/CPU Arena CAS & Beyond-Threshold Frontiers

> **Date**: 2026-12-23 · **Status**: Trio-Audited @ `HEAD 7e638817` (Stage `48C` in progress) & Folded into **[Phases 46–51+ Roadmap](future_plan_phases46_plus.md)** (`49B`, `50A–50C`, `51A–51B`) & **[Correction Plan](correction_plan.md)** (`CP-175..179`)  
> **Companion Note**: Builds directly on **[Hillel Challenge × `warpspec` GPU × Oracle-Free VOPR](research_hillel_challenge_warpspec_gpu_and_oracle_free_vopr.md)**, **[TLA+ Hardening & Universal CAS](research_tla_hardening_and_universal_cas.md)**, & **[Verified Program Superoptimization Recipe](../recipes/verified_program_superopt.md)**.

---

## 1. Seven Live Bugs & Stubs Verified in `e:\Dev\goose` (Ordered First in `50A`)

| # | Bucket | Exact `file:line` | Live Finding | Surgical Fix (`CP-178`) |
| :-: | :---: | :--- | :--- | :--- |
| **B1** | `C0` | `tools/tla/auto.goose:1221` | Tier-3 GPU calls `cas::base_dir(gcas_root)` instead of `cas_root` discovered at `:798`, breaking external `.gfork/store.v1` CAS for GPU builds. | Reuse `cas_root` from `:798`. |
| **B2** | `C0` | `tools/tla/pcal.goose:450,364,740` | Silently discards PlusCal per-label strong fairness (`lbl+:`) & unfair (`lbl-:`) modifiers; defaults uninit vars to string `"defaultInitValue"` instead of a model value. | Track `PAction.fair`, emit `SF_vars`/exclude `-`, intern `mk_mval("defaultInitValue")` (`~60G`). |
| **B3** | `C0` | `tools/tla/engine.goose:2468,2687` | `validate_trace_v2` silently truncates at `4,096` candidates (`trace_cand_cap_hits > 0`) and still exits `0` (`trace ok`). | Fail closed (`INCONCLUSIVE`, exit `3`) when `trace_cand_cap_hits > 0`. |
| **B4** | `C0/DX` | `tools/tla/front.goose:2888,2985` | Silently skips `"TLCExt"` as built-in with `0` ops implemented (`pcal.goose:1615`); `.cfg` built-in overrides (`Nat <- MyNat`, `Seq <- BoundedSeq`) fail. | Implement core `TLCExt`/`BagsExt`/`FiniteSetsExt`/`SequencesExt` ops + `.cfg` override hooks on `N_NAT`/`N_INTSET`/`N_SEQSET` (`~155G`). |
| **B5** | `DX` | `tools/tla/engine.goose:850` & `packages/gfork_tla/audit.goose:196-212,445-454` | Fails at line `0` on 1st unassigned var (no action name or `UNCHANGED` suggestion); `audit.goose` calls `json::skip(r)` throwing away exact `{action, var, line}` from `audit_ops.goose:955`. | Collect all missing vars + emit copy-paste `UNCHANGED <<v1, v2>>`; surface exact `{action, var, line}` in text/md/SARIF (`~95G`). |
| **B6** | `DX` | `packages/gfork_sm/core.goose:681-699` | `#sm::machine` TLA+ export is a no-op stub emitting `cmd == phase' = phase` (drops struct fields, `TypeOK`, `.cfg`, `neuro_mask`). | Emit all struct fields, `TypeOK`, `@type:`, `.cfg`, and `neuro_mask` disjuncts (`~180G`). |
| **B7** | `Perf/Doc` | `packages/gfork_tla/core.goose:688`, `engine.goose:2424`, `docs/gfork_tla_adoption_guide.md:371` | `goose tla trace` hardcodes interpreted Tier-1 `tlc` instead of CAS-cached Tier-2 binary; doc says `"$fn"` while code uses `"$fun"`. | Reuse CAS-cached Tier-2 binary (`<50 ms` for 10k events!), fix doc + accept `"$fn"` alias. |

---

## 2. 98/2 Day-1 QoL, Unified 3-Stage Auto-`TypeOK`, Dialect Bridge & `<50 ms` Trace Validation (`50A` `CP-178`)

- **Day-1 Friction Killers (`0` C++ TLA, `+0` `docs/agents.md`, `+0` lines in `tla-review/SKILL.md`)**:
  1. **Diff-Only + Action-Labeled + Mermaid Counterexamples (`~150G`)**: Print only changed `var: old -> new` per step by default (`--full-trace` opt-out) + cold-path 1-step action recovery (`0 B` hot BFS tax) + `--trace-format=mermaid` (incl. liveness lasso back-edges) -> `3–8×` fewer agent trace tokens.
  2. **Persistent `goose tla repl` (`~170G`)**: Single-process TTY + `--jsonl` stepper (`init`, `step`, `back`, `eval`, `blame`, `diff`, `mermaid`) reusing `audit_ops.goose:55-230` at `<1 ms/step`.
  3. **Pure-Goose `goose tla lsp` (`~240G`, `0` C++ in `src/lsp*.h`)**: Debounced `tlc --audit-json` diagnostics + 1-click `textDocument/codeAction` quick-fixes (`Add UNCHANGED <<...>>`, `Prime var'`, `Add to .cfg INVARIANT`).
  4. **Load-Time Typo & Caret Errors (`~85G`)**: Levenshtein "did you mean" for unknown identifiers/modules + 2-line source+caret excerpt on `fail()`.
- **Unified 3-Stage Automatic `TypeOK` & Apalache Snowcat `@type:` Synthesizer (`tools/tla/types.goose`, `~450G`, runs BEFORE `50B` `--lift-gpu`!)**:
  - **Pass 1 (HM + Row-Polymorphism Unification)**: Unifies `Init` <-> `Next` (resolving `{}`/`<<>>` from write/read sites) and emits Apalache Snowcat `\* @type:` + `@typeAlias:`.
  - **Pass 2 (Symbolic Domain Lattice)**: Widens unbounded counters to `Nat`/`Int` or inverse-maps `.cfg` bounds to `CONSTANT` names (`0..MaxTerm`, preventing `.cfg` over-fitting); partitions heterogeneous `N_REC` messages by discriminant field into **tagged unions (`\cup`)** (never merging disjoint schemas into false Cartesian products!); emits `\E D \in SUBSET U : f \in [D -> R]` for dynamic-domain functions.
  - **Pass 3 (`tla_sts1` Grounding + Z3 1-Induction)**: `<5 ms` `tla_sts1` check + `src/tu_z3.cpp:563` unbounded 1-induction labeling every predicate `PROVED_INDUCTIVE` vs `REACHABLE_IN_CFG`. Feeds `smt_init_types`, `--lift`, AND `50B` `--lift-gpu` (`tla2goose.goose:6869`)!
- **Zero-Parser Quint/Apalache Bridge & Two-Way `#sm::machine` <-> TLA+**:
  - Supporting Snowcat `\* @type:`/`@typeAlias:` + 7 `Apalache.tla` aliases (`ApaFoldSet`, `ApaFoldSeqLeft`, `MkSeq`, `SetAsFun`, `Guess`, `Skolem`/`Expand`/`ConstCardinality`) + `.cfg` `Nat`/`Int`/`Seq` overrides runs **100% of `quint compile --target tlc` output natively** with `0` `.qnt`/`.fizz`/`.p` parser bloat.
  - Real `#sm::machine -> .tla` (`50A`, `B6`) pairs with `tla2goose --lift-sm` (`50C`, emitting `#sm::machine` + `enum Cmd` + `@spec::refines`) for verified round-trip migration.
- **`<50 ms` Markus Kuppe Trace Validation × `46A` `goose replay` (`~160G`)**:
  - Add `goose replay --out-trace <scrubbed.jsonl>` strictly post-`audit_scrubbed_values` & `audit_zero_leaks`; run `goose tla trace` via CAS-cached Tier-2 binary with action-coverage ratios + fail-closed `cand_cap_hits > 0`; wire `"traces"` into `goose tla review` cached under `tla_trace1` (`<2 ms` warm!). **Invariant**: NEVER use small-`.cfg` `tla_sts1` as a negative oracle to reject production traces!
- **TLA+ -> Certified Outward-Rounded IMDP (`~150G`, `0` C++ — 90% Already Built!)**:
  - Wire `front.goose:295` (`@prob_range Action lo hi`) + `live.goose:1053` + existing `packages/gfork_prism/{bridge.goose:8,imdp.goose:69,263}` + `46A` `goose replay` empirical fault counts -> certified worst-case adversary×nature `[p_lo, p_hi]` bounds!

---

## 3. Program -> Data -> GPU/CPU Arena CAS (`<5 ms` Warm) & `TSTS2` Incremental Reuse (`50B` `CP-176`)

- **3-Layer Instant GPU Launch (`2.7–4.5 ms` warm on 100K-state specs; `436 -> ~122 ms` on 11.78M `EWD998`)**:
  1. **`tla_ptx1` CAS**: Direct in-process PTX/SPIR-V (`8.98 s -> 15–30 ms` cold / `<0.5 ms` warm).
  2. **`tla_cubin1` Driver L2 CAS**: `cuLinkComplete` / `vkGetPipelineCacheData` keyed by `(ptx_blake3, sm_arch, driver_ver)` (`15–40 ms` JIT -> `0.8–2 ms` load).
  3. **Resident `AF_UNIX` `GpuBfsArena` + `run_epoch` Reset**: Pinned `CU_MEMHOSTREGISTER_DEVICEMAP` `h_meta` + 4/8-bit `run_epoch` in 32B-bucket headers resets `256 MB` VRAM in **`0.0 ms`**!
- **`TSTS2` Action-Hash & BFS-Level Merkle Incremental Reuse (`~180G`, 100% Sound)**:
  - Append `level_off[]` + `level_act_mask[]` + `H(A_j)` to `tla_sts1`:
    1. *Invariant edit only*: **GPU-resident inv-only scan straight over `d_seen` in `<2 ms` for 12M states!**
    2. *Monotone action add (`Next' >= Next`)*: **100% sound Delta-BFS (`10–50×`)** — fire ONLY `A_new` on `R(M)`, resume full BFS from delta frontier `F_1` (safety only; disabled when `live_checks > 0`).
    3. *Non-monotone action edit*: **100% sound First-Divergence Level Prefix Reuse (`0..d*`, `1.5–5×` on late-phase/failover edits)**.
- **Tiered VRAM State Table (Cherry-Picking GPUexplore 3.0 Without Cuckoo Livelocks)**:
  - `<= 64b`: Live-proved **Arm E1 Lossless Quotiented 32B-Bucket (`5.69 B/st`, 1 DRAM hop, 0 collisions)**.
  - `> 64b` default: Bucketed 64b FP (`~5.5 B/st`).
  - `> 64b && --exact`: **2-Level Quotiented GPU TreeDB** (`root = (hi_id: u32, lo_id: u32)` in Arm E1's 32B-sector table -> **`3–6 B/st` lossless** for `128–512b` states in strictly 2 DRAM hops, `0` Cuckoo evictions!).

---

## 4. Beyond-Explicit-BFS Crown Jewels & Deterministic Continuous Learning (`49B` & `Phase 51`, `CP-179`)

1. **Data-Driven `Endive`/`DistAI` Unbounded-`N` Inductive Invariant Synthesis (`~700G`, `0` C++, `∞×` over finite BFS)**:
   - Mine atomic predicates over `48A` `tla_sts1` ($R_2, R_3$) via `vsimd` truth bit-vectors (`10M` checks/ms, killing 99.99% false clauses in `<100 ms`), emit uninterpreted `(declare-sort Node)` via `tla2goose --prove-param`, run existing `src/tu_z3.cpp:598` Sound Houdini mutual 1-induction + `z3_cegis.goose:250` CTI elimination + `Z3ExtractUnsatCore` -> prove safety for **ALL $N \ge 1$ in `1–15 s`**!
2. **QD-Hunt (`--mode=qd-hunt`, `~200G`)**: Upgrade `engine.goose:2297`'s naive scalar `--mode=hunt` with `48C` `QdArchive` + `BwkRouter`/`Exp3Hedge` + `RffSurrogate` LCB + quantitative invariant margin $\rho(s)$ (`10–100×` faster bug hunting on `>10^{10}`-state specs, fail-closed exit `13`!).
3. **Gated Pure-Goose CPU Saturation MDD (`~500G`, `0` C++) & `\* @threshold` ByMC Cutoffs (`~350G`)**: Auto-routed strictly when locality (`mean span <= 0.35 N`) / threshold invariants statically hold (`10^3–10^{10}×` on high-locality async rings / threshold consensus).
4. **Deterministic `49B` `gfork_mem` Continuous Learning (`~120G`)**: Persist ONLY `TrustTier.VerifierProved` artifacts (`tla_ind1` proved sub-lemmas -> `<100 ms` incremental unbounded-$N$ re-proof; `tla_bug1` bug action traces -> `<1 ms` pre-BFS regression replay; `TypeOK`/MDD order hints). **NEVER** persist wall-clock `ms`, stateful bandit floats, or unverified LLM prose in CAS!

---

## 5. Ruthlessly Pruned Tarpits (Zero LOC Spent)
- **No** native `.qnt` / `.fizz` / `.p` surface parsers (5k+ LOC moving targets; `quint --target tlc` + Snowcat `@type:` + JSONL traces cover 98%).
- **No** deep GPUexplore Cuckoo eviction loops on `<=64b` states (`3–5×` slower than live-proved `5.69 B/st` 1-hop Arm E1).
- **No** C++ `CUDD`/`Sylvan` ports or GPU-side BDD engines (5k–10k LOC GC/unique-table contention tarpit).
- **No** `O(|E|)` DDlog incremental edge-retraction BFS (`10–50×` RAM blowup; slower than `118 ms` full GPU re-BFS).
- **No** neural/GNN inference inside inner BFS (`1,000–5,000×` slower than `10 ns` GPU transitions).
- **No** unconstrained `ByMC`, `tla_sts1`-only over-fitted `TypeOK`, `tla_sts1` negative prod-trace rejection, Java `.class`/TLAPS syntax, or non-deterministic wall-`ms`/bandit floats in CAS.
