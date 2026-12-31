# Gfork Live Multi-Axis Verification & Dogfooding Gap Matrix

> **Audit Baseline**: `HEAD 6539c48c` (branch `fork`, post-`53A Wave 4B+4C`, pre-`53A Wave 5` `CP-210b` / `53B` / `53C`) · **Date**: `2026-12-25`
> **Standing Maintenance Rule**: The `<!-- gfork:vgap:start -->` ... `<!-- gfork:vgap:end -->` ratchet block below is **machine-audited** by `goose sdlc verify --audit-matrix` (wired into `.github/workflows/ci.yml`). Any regression below a committed floor OR stale overclaim above live repo counts fails closed (`rc != 0`).
> **Companion Docs**: [Verification & Formal Methods](../gfork_verification_and_formal.md) · [Capability Matrix](../gfork_capability_matrix.md) · [Active Roadmap (`52–54+`)](future_plan_phases52_plus.md) · [Correction Plan](correction_plan.md) · [Agent Guide](../agents.md) (`101/110` lines) · `stdlib/` tracked: `106` files · `45` keywords · `4` skills.

---

## 1. Machine-Audited Live Ratchet Counters

<!-- gfork:vgap:start v1 -->
| Metric Key | Baseline (`6539c48c`) | `53A Wave 5` Floor | `53C` Live Floor | Live Recomputation Rule (`goose sdlc verify --audit-matrix`) |
| :--- | :---: | :---: | :---: | :--- |
| `checks_prod_ratio` | `5 / 34` real (`7 / 34` raw) | `>= 14 / 34` | `>= 3` prod files | Non-vacuous `checks::<fn>` prod callers (excl. `test/`, comments, `stdlib/checks.goose`) |
| `shadow_hot_kernels` | `3` | `>= 11` | `>= 11` | `@verify::shadow` annotations across `stdlib/` + `packages/` |
| `examples_annotated` | `4 / 16` (`25%`) | `>= 6 / 16` | `>= 15 / 23` (`22 / 23` live) | `examples/**/*.goose` (excl. `comptime-generated/`) with real verification (`#check`/`#policy`/`@spec`/`@law`/`@verify`/`requires`/`ensures`/`invariant`/`linear`/`sealed`/`elle::`/`linearize::`) |
| `examples_with_scenario` | `0 / 16` | `>= 4` | `>= 8 / 23` (`9 / 23` live) | `examples/**/*.goose` (excl. `comptime-generated/`) with live `@spec::scenario` contracts |
| `receipt_v1_verifiers` | `4 / 12` (`33%`) | `11 / 11` (`100%`) | `11 / 11` (`100%`) | `tools/*.goose` verifiers calling `cas::put_receipt` (`gfork.receipt.v1`) |
| `ci_tool_selftests` | `2 / 12` direct (`verify_claims`, `tune`) | `11 / 11` (`--axis=selftest`) | `12 / 12` (`100%`, incl. `goose_wright`) | `.github/workflows/ci.yml` runs `goose sdlc verify --axis=selftest` covering all live verification tools + `goose_wright --offline-check` |
| `stdlib_specs_in_ci` | `4 / 8` (`50%`) | `8 / 8` (`100%`) | `8 / 8` (`100%`) | `stdlib/specs/*.goose` `@spec` models imported and checked in `test/tla_ci.goose` |
| `orphan_phase_suites` | `68 / 132` (`51.5%`) | `<= 68` (no new orphans) | `0` *(triaged in CI)* | `regression_watchdog --audit-hygiene --fail-on-orphan` |
<!-- gfork:vgap:end -->

---

## 2. Six-Axis Verification Scorecard (`HEAD 6539c48c`)

**Legend**: `✅` Wired, Verified & Dogfooded · `🟡` Engine Strong, Coordination / CI / Dogfooding Gap · `🔴` Live Soundness / False-Green Crack

| Axis | Primary Engines & Entry Points | Receipt Envelope (`gfork.receipt.v1`) | CI Status (`.github/workflows/ci.yml`) | Measured Win11 Latency (Cold → Warm) | Dogfooding & Robustness Status | Status |
| :--- | :--- | :---: | :---: | :--- | :--- | :---: |
| **1. Static Types, Contracts, Effects & `checks::*`** | `goose check --verdict=full\|claims`, `goose query {validity,effects,unslop,tables}`, `stdlib/{checks,law}.goose` (`2,767L`), `tools/verify_claims.goose` (`1,528L`) | Partial (`verify_claims:1515` only; stdout drops `egraph`/`gpu` counts) | `contracts_match_laws.py`, `verify_claims --self-test`; `--unslop` on **2** files only | `query tables`: `47 ms`; `unslop`: `51 ms`; `verdict=full`: `111 ms`; `verify_claims --self-test`: `63.7 s → 58.7 s` (recompile cliff!); `check stdlib/gfork_columns`: `624 ms rc=1` | **🔴 5 real dormant stdlib compile bugs** exposed by `goose check` library-mode `StdlibFile()` aliasing (`src/main.cpp:200`); **only 5/34 real prod callers** in `checks.goose`; `O(F×N)` scans | **🔴** |
| **2. Model Checking, TLA+ & `#sm::machine`** | `goose tla {audit,review,prove,imdp,trace}`, `tools/tla/*` (`28kL`), `packages/gfork_tla/` (`1,114L`), `packages/gfork_sm/verify.goose` (`1,011L`), `docs/design/*.tla` (`19` specs), `stdlib/specs/*.goose` (`8` specs) | No (`review.goose` uses 5 bespoke CAS keys; `audit.goose:636` schema-less; `review.v1` rejected by `53A-FASTCHECK` `mem_store:654`!) | `test/tla_ci.goose` runs all **19/19** `docs/design/*.tla`, but only **4/8** `stdlib/specs/*.goose` | `gfork_tla` prebuilt via `PrebuiltToolIsFresh` (`52A`) | **🟡 Strongest axis** (`52A` Fortress), but `4/8` `stdlib/specs/*.goose` (`gfork_2pc`, `gfork_core`, `gfork_vsr`, `merkle_log`) are **orphan**; `list_dir` unsorted; `53B-VERIF-UNIFY` owns `gfork_sm`/`imdp` debloat (`-282G`) | **🟡** |
| **3. Differential, Shadow, E-Graph & Hardware Metal** | `@verify::shadow`, `stdlib/egraph.goose`, `tools/verify_hw_leaves.goose` (`531L`), `tools/sympathy.goose` (`837L`), `tools/tune.goose` (`1,012L`), `tools/metal_probe.goose` (`416L`), `stdlib/prof.goose` (`dudect`, PMU), `tools/{gpu_fuzz,bce_z3_fuzz}.py` | Partial (`verify_hw_leaves:512` writes but never reads CAS; `tune` writes; `sympathy`/`metal_probe` none) | `tune --self-test` ONLY; **`0` runs** of `verify_hw_leaves`, `sympathy`, `metal_probe` | `verify_hw_leaves --self-test`: `54.6 s → 67 ms` (`815×`); `sympathy`: `97–121 ms` warm | **🔴 `verify_hw_leaves:16-17` `#check #run` are 100% vacuous** (0 matching fns); `dudect`+4-Law run only in `--self-test` with tautological `20 vs 10` SAVI (`:359-370`), loose `\|t\|<20.0`, core-0 pin, KVM wall-clock fallback; **`sympathy` double-spawns `check --simd-report`** (`:308,:541,:666`); only **3** `@verify::shadow` kernels | **🔴** |
| **4. Deterministic Sim, Chaos & Transaction Oracles** | `goose sim`, `stdlib/{sim,storage_sim,elle,linearize,trace_ir,gpu_vopr}.goose`, `packages/gfork_cluster/{fs_oracle,dual_vopr}.goose`, `packages/gfork_opt/vopr_multiverse.goose`, `packages/gfork_bridge/formal_oracle.goose`, `tools/dr_gameday.goose` (`478L`) | No (`dr_gameday` emits bespoke `gfork.dr_receipt.v2`, no `cas::put_receipt`) | `0` runs of `dr_gameday`, `dual_vopr`, `formal_oracle`, `vopr_multiverse` in `ci.yml`; **`0/16` examples** run `elle`/`linearize` | — (`53B-VERIF-UNIFY` brings `163×` `linearize` ctz speedup) | **🟡 `5/6` storage demos use `SimBlockDev`-only**; `dual_vopr` real `SIGKILL` tracked in `53B`; `formal_oracle` wired in `53A Wave 4C` (orphan test until `53C`); no automatic `trace_ir` ↔ `gfork_tla` counterexample loop | **🟡** |
| **5. Replay, Upgrade, Compliance & Admission** | `tools/evidence_bundle.goose` (`1,153L`), `tools/replay.goose` (`1,372L`), `tools/upgrade_check.goose` (`1,698L`), `tools/regression_watchdog.goose` (`773L`), `packages/gfork_cluster/cert_admit.goose` (`1,016L`), `tools/store.goose` | Partial (`upgrade_check` only; `evidence_bundle`/`replay`/`watchdog` none; `store verify:250` ignores digests!) | **`0` runs** of `evidence_bundle`, `replay`, `upgrade_check`, `regression_watchdog`, `cert_admit` | `regression_watchdog --audit-hygiene`: `11 s` (and recompiles `compiler_laws_fuzz` on every `ddmin` step!) | **🔴 `evidence_bundle --emit` aliases `verdict_ok` for `audit_*`** (`:634-635`), **fail-open skips `verify_claims`** (`:527-538`), uses newline CDI v1 (`:105`) vs `cert_admit` length-prefixed CDI v2 (`:297`); `replay`/`upgrade_check` still lack `GftblSlab` | **🔴** |
| **6. Agentic SDLC, Supply Chain, Mutants & CI Perimeter** | `packages/gfork_mem/sdlc.goose`, `tools/conformance_scan.goose` (`333L`), `tools/sdlc_verify.goose` (*pending `53A Wave 5` `CP-210b`*), `tools/slop_corpus.goose` (`104L`), `test/own_mutants.py`, `.github/workflows/ci.yml` | No (`conformance_scan:255` schema-less, no CAS) | `0` runs of `conformance_scan`; **68/132 `phase*_verify.goose` orphan**; serial debug loop in `ci.yml:155-165` | `conformance_scan`: `27.0 s → 98 ms` (`275×`); monolith `phase53a_verify.goose` (`74.8 KB`, 50+ imports): **8–11 min** compile cliff | **🟡 `conformance_scan:222` silently drops failed files in dir scans** & has `fn_map` hash overwrite (`:91-97`); `slop_corpus.goose` is a dead in-memory demo; `watchdog --audit-hygiene` gives 8 false-positive `UNWIRED_TLA`; `cert_admit:723,728` tracked in `CP-210b` | **🟡** |

---

## 3. Tool Surface & Schema Fragmentation Matrix (All 12 `tools/*.goose` Verifiers)

Measured directly across `tools/*.goose` on `HEAD 6539c48c`: **13+ JSON formats**, **4 incompatible flag dialects**, only **4/12** emitting `gfork.receipt.v1`:

| Tool (`tools/*.goose`) | LOC | `--self-test` / `--selftest` | `--format=json` / `--json` | `cas::put_receipt` | Emitted Schemas | Action Required |
| :--- | ---: | :---: | :---: | :---: | :--- | :--- |
| `conformance_scan.goose` | 333 | ❌ / ❌ | ✅ / ✅ | ❌ | *(schema-less)* | Add `--self-test`, `cas::put_receipt`, fail-closed dir scan (`:222`), full `(name,file)` key (`:91`) |
| `dr_gameday.goose` | 478 | ❌ / ✅ | ❌ / ❌ | ❌ | `gfork.dr_receipt.v2` | Add `--self-test` alias, `--format=json`, `cas::put_receipt` |
| `evidence_bundle.goose` | 1,153 | ✅ / ✅ | ✅ / ✅ | ❌ | `gfork.evidence.v2`, `gfork.asm_gates.v1` | Fix aliased `audit_*` (`:634`), fail-closed `verify_claims` (`:527`), CDI v2 (`:105`), `cas::put_receipt`, prebuilt `verify_claims` |
| `metal_probe.goose` | 416 | ❌ / ❌ | ✅ / ✅ | ❌ | `gfork.metal_profile.v2` | Add `cas::put_receipt` (optional `--self-test` smoke) |
| `regression_watchdog.goose` | 773 | ❌ / ✅ | ❌ / ❌ | ❌ | *(schema-less)* | Add `--self-test` alias, `--format=json`, `cas::put_receipt`, prebuilt `compiler_laws_fuzz`, fix `--audit-hygiene` (`:725`) |
| `replay.goose` | 1,372 | ✅ / ✅ | ✅ / ✅ | ❌ | *(schema-less)* | Add `cas::put_receipt`, migrate hand lexer onto `GftblSlab`, wire `trace_ir` ↔ `goose tla trace` (`53B`) |
| `slop_corpus.goose` | 104 | ❌ / ❌ | ❌ / ❌ | ❌ | *(none — dead demo)* | **DELETE (`−104L`)** after migrating `test/phase40c_evolve_verify.goose:732` |
| `sympathy.goose` | 837 | ❌ / ❌ | ✅ / ❌ | ❌ | `gfork.asm_mca.v1`, `gfork.utilization.v1` | Add `--self-test`, `--json` alias, `cas::put_receipt`, kill dup `--simd-report` (`:308/:541`), `json::reader` for MCA, fix `O(N^2)` (`:173`) |
| `tune.goose` | 1,012 | ✅ / ✅ | ✅ / ✅ | ✅ | `gfork.{asm_gates,asm_mca,superopt,tune}.v1` | Covered by `53A-FASTCHECK` (`:79,:239,:700,:748`) + shared `GFTBLv1` slab cache |
| `upgrade_check.goose` | 1,698 | ✅ / ✅ | ✅ / ✅ | ✅ | `gfork.receipt.v1` | Migrate hand lexer onto `GftblSlab` |
| `verify_claims.goose` | 1,528 | ✅ / ✅ | ✅ / ✅ | ✅ | `gfork.{receipt,superopt}.v1` | Emit full claim counts in stdout JSON (`:1495`), unify `hardened_spec_lock_blake3` (`:308`), prebuilt bin cache |
| `verify_hw_leaves.goose` | 531 | ✅ / ❌ | ✅ / ❌ | ✅ *(write only)* | `gfork.{hw_leaves,receipt}.v1` | Add `--selftest`/`--json` aliases, `cas::get_receipt` short-circuit (`:471`), de-vacuate `:16-17`, run `dudect`/4-Law in normal mode, fix `\|t\|`/core-0/PMU |

*Cross-tool schema breaks outside `tools/`*:
- **`packages/gfork_mem/mem_store.goose:654`** *(live regression risk in active `53A-FASTCHECK`)*: `!is_v1 && !cas::is_valid_hex64(key_hex)` rejects `gfork.review.v1` (`packages/gfork_tla/review.goose:833`) and `gfork.asm_gates.v1` (`src/main.cpp:2934`) because neither emits `key_hex`/`digest`. Fix by wrapping them in `gfork.receipt.v1` AND ensuring `mem_ingest_receipt` accepts canonical `gfork.receipt.v1` wrappers for every axis.
- **`tools/store.goose:250-265`**: `goose store verify` checks only `"key"` presence and never calls `cas::verify_receipt`, missing tampered payloads/digests.
- **`src/z3prove.h:8131` (`VerdictManifest`)**: `verify_claims:308` checks only `spec_lock_blake3`, `evidence_bundle:412` checks only `hardened_spec_lock_blake3`, `cert_admit:267-268` checks both → standardize on checking both when present (`hardened_spec_lock_blake3` mandatory for certified emission).

---

## 4. `stdlib/checks.goose` (`2,767L`) Complete Dogfooding, Auto-Activation & Pruning Matrix

On `HEAD 6539c48c`, only **5** exported checks have real non-vacuous production callers (`must_use`, `forbid_blocking_in_handlers`, `assert_layout`, `audit_coverage`, `sandbox_policy`, `import_cone`). Two (`no_alloc_hot`, `audit_dormant_verified`) are vacuous in `verify_hw_leaves.goose:16-17`.

| Category | Functions (`stdlib/checks.goose:line`) | Current Prod Callers | Disposition & Target Wiring | Net LOC |
| :--- | :--- | :---: | :--- | ---: |
| **Keep Live (Already Dogfooded)** | `must_use` (`:42`), `forbid_blocking_in_handlers` (`:252`), `assert_layout` (`:334`), `audit_coverage` (`:1236`), `sandbox_policy` (`:2172`), `import_cone` (`:2340`) | 1–5 each | Keep; add 4× `import_cone` ratchets (`gfork_pack`, `gfork_tla`, `gfork_mem`, `gfork_crdt`) and auto-dispatch via `checks::suite()` | `+15G` |
| **Auto-Activate & Dogfood Now (High-ROI Dormant)** | `forbid_stdlib_to_packages` (`:2370`, **0/0!**), `verify_shadow_externs` (`:687`), `gpu_abi_layout` (`:427`), `export_distinct_audit` (`:2381`), `cap_budget_module` (`:2711`, **0/0!**), `noabort_strict_module` (`:2750`, **0/0!**), `forbid_os_io_in_sim` (`:637`), `no_false_sharing` (`:1397`), `no_alloc_hot` (`:2481`), `audit_dormant_verified` (`:2513`), `wasm_safe` (`:1080`), `claim_ratchet` (`:2449`) | `0` real | Add **`checks::suite(profile)` (`~35L`)** inspecting live `decl_notes`/`decl_layouts`/`decl_claims` (rewiring `checks::p()` & `app::preset_fullstack()`). Attach `@verify::shadow` to **8 existing `*_ref` kernels** (`vsimd.goose:43,50,62,358,363`, `gfork_opt/{linalg:17,ad:104}`, `gfork_ml/kernels:163,304`). Dogfood `forbid_stdlib_to_packages`, `export_distinct_audit` (`formal_oracle`, `gmem_ffi`), `gpu_abi_layout` (`gpu_bfs`, `gpu_col`), `cap_budget_module`+`noabort_strict_module` (`blake3`, `vsimd`, `pac`), `no_false_sharing(64)` (`gfork_node`, `gfork_ledger`). | `+75G` |
| **Fuse into `53A-SEC-TAINT`** | `constant_time` (`:974`), `secret_zero_check` (`:1437`), `no_untrusted_unchecked_skip` (`:1528`) | `0` | Compose directly inside `53A-SEC-TAINT`'s `checks::sec_hygiene()` (10L composer, zero duplication) and dogfood on `stdlib/{oidc,crypto,web_rt}.goose` + `packages/tls_crypto/` | `+10G` |
| **Prune / Consolidate (Superseded)** | `stdlib_coverage` (`:564`, `-73L` → `conformance_scan`), `spec_lock_digest`+`spec_diff` (`:1572`, `-72L` → C++ `--verdict --spec-lock`), `anti_slop` duplicates (`:1718`, `-220L` → `unslop`+`sympathy`+`no_alloc_hot`, keeping unique 2-rule bool-bag/pure check), `format_api_snapshot` (`:90`, `-34L`, **0/0!**), `vocab` (`:1644`, `-46L`), `trace_noted` (`:284`, `-21L`), `fn_coverage` (`:305`, `-15L`), `forbid_effects` (`:70`, `-16L` → thin wrapper over `cap_budget_module`) | `0` | Migrate 1–2 legacy test assertions to superseding engines and **prune** (`53C`, keeping `stdlib/checks.goose` lean and eliminating `O(F×N)` deadweight) | **`−497G`** *(incl. `−104L` `slop_corpus.goose` = `−601G` total prune!)* |
| **Park / Conditional** | `max_coro_frame` (`:124`), `api_diff` (`:137`), `domain_mutant` (`:320`), `must_use_queues` (`:156`), `mailbox_types` (`:175`), `actor_topology` (`:2015`), `claim_ledger_digest` (`:2425`) | `0` | Keep opt-in for user apps (`must_use_queues` / `actor_topology` evaluate pruning in `54+` once `51D` typed `WorkerInbox<M>` completes migration) | `0` |

---

## 5. `examples/` (`16` Files) & `docs/design/*.tla` / `stdlib/specs/*.goose` Coverage Matrix

### A. `examples/` Dogfooding Status (`4 / 16` Annotated Today → `15 / 19` Target in `53C`)

| Example (`examples/*.goose`) | Live Verification Surface (`6539c48c`) | Storage / Runtime Mode | Target Rollout (`53B` / `53C`) |
| :--- | :--- | :--- | :--- |
| `live_auction.goose` | `#policy`, `@law`, `@spec`, `checks::`, `requires`/`ensures`, `linear` | `SimBlockDev` mirage | `53B` Pack 4: real 2-core TCP+`O_DIRECT` + `checks::suite()` |
| `live_grid.goose` | `#policy`, `sealed` | `SimBlockDev` mirage | `53B` Pack 4: real 2-core TCP+`O_DIRECT` + `checks::suite()` |
| `verified_claim_sm.goose` | `requires`/`ensures`, `invariant`, `sealed` | Pure SM | Already annotated; add `checks::suite()` |
| `wasm_edge_policy/policy.goose` | `#policy`, `requires`/`ensures` | WASM | Add `checks::wasm_safe()` |
| `demo1_vsr_fintech_ledger.goose` | **None** | `SimBlockDev` | `53C`: conservation `requires`/`ensures` + `no_false_sharing(64)` + `elle::check` |
| `demo2_s3_parquet_search_scatter.goose` | **None** | Local/S3 | `53C`: `checks::suite()` + `cap_budget_module` |
| `demo3_calm_3region_hybrid.goose` | **None** | `SimBlockDev` | `53C`: `@law::idempotent`/`commutative` + CRDT invariant check |
| `demo4_hetero_cpu_gpu_job_farm.goose` | **None** | `SimBlockDev` | `53C`: `checks::gpu_abi_layout` + `linear` job lease |
| `demo6_doc_graph_search.goose` | **None** | Real `O_DIRECT` + TCP | `53C`: `checks::suite()` + `sealed invariant` |
| `dmax_superopt/dmax_superopt.goose` | **None** | Pure | `53C`: `@law::equiv` / `@verify::shadow` |
| `local_first_todo_sync/todo_engine.goose` | **None** | Local/WASM | `53C`: `checks::wasm_safe()` + `@law::idempotent` |
| `cluster_recipes/01..05` (`5` files) | **None** (`05` uses `SimBlockDev`) | Mixed | `53C`: `checks::must_use()` + boundary `requires`/`ensures` (`~3L` each) |
| *Pending `53B`*: `demo5_verifiable_immu_ledger`, `demo7_stream_ts_media` | *(Day-1 annotated)* | Real `O_DIRECT` + TCP | `53B`: `elle` + `linearize` + `ImmuAuditor` + `sealed invariant` + 10× `SIGKILL` |

### B. Formal Specs Coverage (`19/19` `docs/design/*.tla` in CI · `4/8` `stdlib/specs/*.goose` UNWIRED)
- **`docs/design/*.tla` (`19` specs, auto-discovered by `test/tla_ci.goose:44`)**: `addressed_queues`, `addressed_queues_mpsc`, `cache_and_lsp`, `cert_admission_quorum`, `fourneau_conn`, `gfork_mem_trust_sync`, `gfork_sdlc`, `gpu_hybrid`, `gpu_stream`, `hosted_dylib_epoch`, `http2_conn`, `io_ring`, `mixed_version_fence`, `oidc_bff_flow`, `par_gpu_uniformity`, `par_pool`, `sector09_p3_pipeline`, `sqlite_wal_actor`, `tla_bfs_sharded`. *(Note: `list_dir` order is OS-dependent — sort deterministically; `53C-SEC-VERIFY` adds `web_tenant_isolation.tla`.)*
- **`stdlib/specs/*.goose` (`8` specs — 4 ORPHAN!)**:
  - Wired in `tla_ci.goose:19-22`: `linear_flow_spec`, `lifetime_cycle_spec`, `bce_domain_spec`, `comptime_ratchet_spec`.
  - **UNWIRED from CI (`[NEW GAP]`)**: `gfork_2pc_spec.goose`, `gfork_core_spec.goose`, `gfork_vsr_spec.goose`, `merkle_log_spec.goose` (only imported by orphan `phase34a1/34a2/34b/41a_verify.goose`!).

---

## 6. Verification Flow Performance & Robustness Bottlenecks

| Bottleneck / Crack | File:Line | Measured Impact | Root Cause | Fix & Placement |
| :--- | :--- | :--- | :--- | :--- |
| **Library-mode `goose check` fails on `stdlib/*.goose`** | `src/main.cpp:200`, `src/typecheck.h:4018`, `stdlib/{gfork_columns:1909,4405,4412,vsimd:994,json:1530,os:571}.goose` | `rc=1` (`624 ms`), breaks `sympathy`/`tune` on all stdlib files | `ast.packages[0].stdlib=false` exposes 5 real dormant stdlib bugs + 1 `__require_static` false positive in `CheckUnreached` | Fix `StdlibFile()` aliasing + `__require_static` guard + all 5 real dormant stdlib bugs (`53A Wave 5`) |
| **Monolith `test/phase*_verify.goose` TU cliff** | `test/phase53a_verify.goose:11-14` (`74.8 KB`, 50+ imports), `ci.yml:155-165` | `8–11 min` compile cliff; serial Debug loop over 55+ suites | 50+ stdlib/pkg modules + Z3 + `#check #run` merged into 1 C++ TU | Enforce `<= 12` pkg imports/suite; split future `53A`/`53B` suites by cone (`53A Wave 5`+) |
| **Cold/re-compile tax on verifier invocations** | `tools/evidence_bundle.goose:531`, `tools/regression_watchdog.goose:87,612`, `tools/verify_claims.goose` | `27–58.7 s` per tool run; up to `64×` recompiles in `ddmin` shrink! | `goose run` recompiles verifier tools / `compiler_laws_fuzz` instead of using `.gfork/local/bin/` | Extend `52A` `PrebuiltToolIsFresh` cache to core verifiers + `compiler_laws_fuzz` (`53A Wave 5`) |
| **Duplicate compiler spawns & 0 CAS short-circuit** | `tools/sympathy.goose:308,541,666`, `tools/verify_hw_leaves.goose:471`, `tools/conformance_scan.goose:179`, `tools/tune.goose:276-330` | `2×` `--simd-report` spawns; redundant `--release` rebuilds; `N` serial `query tables` | No shared `GFTBLv1` `StatMemo` cache; `verify_hw_leaves` writes CAS but never reads it | Shared `GFTBLv1` `StatMemo` cache (`<0.5 ms` warm); kill dup `--simd-report`; add `cas::get_receipt` short-circuits (`53A Wave 5`) |
| **`O(F×N)` reflection scans** | `stdlib/checks.goose:42,205,908,1214,1840,2112,2488`, `tools/sympathy.goose:173-220` | Superlinear comptime lag on large suites | Nested linear loops over `decl_notes × decl_fns` & `layouts × fields` | Build 1-pass hash/CSR index over reflection tables (`53A Wave 5`) |
| **Win11/CI `dudect` & PMU timing fragility** | `tools/verify_hw_leaves.goose:89-92,359-370`, `stdlib/prof.goose:589,652,1409` | Loose `\|t\|<20.0`, IRQ-heavy core `0` pin, silent KVM `clock_ns` fallback | Tautological SAVI (`20 vs 10`), 1k trials, hardcoded core `0`, no explicit `pmu_unavailable` status | Real micro-kernel SAVI + negative control, `\|t\|<6.0` (5k trials), avoid core `0`, explicit `hw_pmu_ok` reporting (`53A Wave 5`) |

---

## 7. Emergent Cross-Axis Coordination & 95/5 DX Singularity Architecture

No Meta-Verification IR, no new C++ top-level verb, no 5th skill, and zero domain JSON schema rewrites:

```text
  Human / AI Agent / CI  (100% Parity — 1 Command!)
         │
         ▼
  goose sdlc verify   (already dispatched at src/main.cpp:4601 -> tools/sdlc_verify.goose, +0 C++!)
    ├─ 95% Default (Diff-Aware Fast-Fail Pyramid):
    │    Tier 0 (<250 ms): Bidi Trojan-Source + format --verify + conformance_scan + query unslop
    │    Tier 1 (<2 s):    Path-routed verdict/verify_claims | tla audit | verify_hw_leaves+sympathy | upgrade_check
    │    Tier 2 (--tier=2): Pre-planted mutants + verdict=full + deep TLA+
    ├─ 5% Explicit Unblock:
    │    --axis=static|tla|metal|sim|ops|selftest[,...]   --audit-matrix   --format=text|json|agent (<=2 KB)
    │
    ▼  Shared Zero-Copy Spine (ALL 6 Axes)
    ├─ 1. Single-Slab `GFTBLv1\0` StatMemo Cache (stdlib/comptime.goose:892)
    │       └─ Free Cross-Axis Joins: Hot-Path Proof Blindspot (#hot + kept_checks/simd_miss)
    │                                 & Dormant Proof Rot (@spec/@law/@verify::shadow w/ prod_callers==0)
    ├─ 2. Universal `gfork.receipt.v1` BLAKE3 Envelope (stdlib/cas.goose:474 + 53A-FASTCHECK digest)
    │       └─ Wraps all 9 existing domain schemas intact -> verified by `store verify` & `mem_ingest_receipt`
    └─ 3. Bidirectional CEX Flywheel (53B):
            elle/linearize/SIGKILL `gfork.trace.v1` -> `goose tla trace` (Impl Bug vs Spec Bug)
            + BLAKE3-deduped failure -> `.gfork/mem/inbox/` `FRICTION`
```

---

## 8. Gap-to-Phase Roadmap Alignment (Zero Overlap with Active Tickets)

| Ticket / Slice | Target Phase | Disjoint Scope & Synergy | Est. Net Delta |
| :--- | :---: | :--- | ---: |
| **`53A-FASTCHECK`** *(already in-progress)* | `53A Wave 5` | `cas.goose` `gfork.receipt.v1` digest, `egraph:1570`, `tune`, `mem_store` ASI06 *(fix live `:654` rejection of `review.v1`/`asm_gates.v1`!)* | *(already tracked)* |
| **`53A-VERIF-COORDINATOR`** *(Proposal #1)* | `53A Wave 5` *(fuses into `CP-210b`)* | `goose sdlc verify` 95/5 funnel (`--axis`, `--tier`, `--audit-matrix`, `--format=agent`), 2-flag + `cas::put_receipt` ironing across 11 tools, `store verify` digest check, `verify_claims:1495` JSON counts | `~+165G`, `0` C++ |
| **`53A-VERIF-SOUNDNESS`** *(Proposal #2)* | `53A Wave 5` | `StdlibFile()` library-mode check fix + 5 dormant stdlib bugs; `evidence_bundle` 3 false-green fixes; `verify_hw_leaves` de-vacuate + `dudect`/PMU hardening; `conformance_scan` fail-closed dir scan; `tla_ci` 4 missing `stdlib/specs` + `watchdog` hygiene fix | `~+110G`, `~+15` cold C++ |
| **`53A-VERIF-FLOW-PERF`** *(Proposal #3)* | `53A Wave 5` | Single-slab `GFTBLv1` `StatMemo` cache, kill dup `--simd-report`, CAS short-circuits, prebuilt verifier bin cache (`.gfork/local/bin/`), `O(F×N)` check indexing, `<=12`-import suite cap | `~+120G`, `0` C++ |
| **`53A-CHECKS-HYGIENE`** *(Proposal #4)* | `53A Wave 5` *(wire)* → `53C` *(prune)* | `checks::suite()`, dogfood 9 checks + 8 `@verify::shadow` kernels, fuse CT/secret checks into `53A-SEC-TAINT` `sec_hygiene()`, prune superseded `checks::*` + delete `tools/slop_corpus.goose` | **`~−375G` net**, `0` C++ |
| **`53B-VERIF-UNIFY`** *(already contracted)* | `53B` | `linearize` `163×`, `falsify`/`imdp`/`gfork_sm` debloat, sever `gpu.goose` drag | `~−450G` *(already tracked)* |
| **`53B-CEX-FLYWHEEL`** *(Proposal #6)* | `53B` | `trace_ir` ↔ `goose tla trace` Impl-vs-Spec classifier + Cross-Axis Anomaly Joins + auto-`FRICTION` | `~+95G`, `0` C++ |
| **`53C-VERIF-CI-DOGFOOD`** *(Proposal #5)* | `53C` *(fuses into `53C`)* | `ci.yml` 1-line `--axis=selftest` + `--audit-matrix`, triage 68 orphan suites to `0`, `examples/` rollout (`4/16 → 15/19`), `replay`/`upgrade_check` onto `GftblSlab` | `~−85G` net + `~10L` YAML |
| **Grand Total (Proposals #1–#6)** | **`53A–53C`** | **Closes all 6 axes, 100% receipt/CI parity, live machine-audited gap matrix** | **`~+30G` net** *(or **`~−420G` net** combined w/ `53B-VERIF-UNIFY`)*, **`+15` cold C++**, **`0` `stdlib/`**, **`0` keywords** |
