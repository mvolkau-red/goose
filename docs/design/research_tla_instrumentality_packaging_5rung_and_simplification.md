# 1000× TLA+ Instrumentality, One Crisp Standalone Package, 5-Rung Upgrade Ladder & Whole-Gfork Simplification

> **Date**: 2026-12-23 · **Status**: Trio-Audited @ `HEAD 7e638817` & Folded into **[Capability & Gap Matrix](../gfork_capability_matrix.md)** (§1.5), **[Correction Plan](correction_plan.md)** (`CP-180..181`), & **[Phases 46–51+ Roadmap](future_plan_phases46_plus.md)** (`49C`, `50A–50C`, `51A–51B`)  
> **Grounded In**: Publications & tooling of Hillel Wayne, Markus Kuppe (DAP Debugger, Trace Explorer, SVG Animator, Profiler, Trace Validation), Will Schultz (`tlaplus_animation`/Spectacle, Endive), Jack Vanlightly (swimlane sequence diagrams, simulation histograms), Marc Brooker (*"Formal Methods Only Solve Half My Problems"* — quantitative/probabilistic gap), Murat Demirbas (abstraction-to-implementation gap), Andrew Helwer, Igor Konnov/Stephan Merz (Apalache Snowcat/MBT), Quint, FizzBee, & Alloy/Sterling.

---

## 1. One Crisp Zero-JVM Deliverable (`gfork-tla --profile tla`) & 5 Packaging Bug Fixes (`CP-180a`)

### Five Live Packaging & Onboarding Bugs Caught in `e:\Dev\goose`
1. **`.github/workflows/release.yml:118-126`**: Builds `tlc`, `tla2goose`, `tla-auto` — **omits `build/gfork_tla$EXT` and the 5 CLIs**, causing `scripts/package_release.py:404` to silently skip `gfork_tla`!
2. **`src/main.cpp:2095`**: `PrebuiltToolIsFresh()` hardcodes only 5 files (`core`, `audit`, `shrink`, `gfork_tla`, `cli`), **missing `init.goose`, `review.goose`, and new verb files** -> silently executes stale prebuilt `gfork_tla`. (**Fix `+4/-2` C++**: scan all `*.goose` in `packages/gfork_tla/` + `tools/tla/`.)
3. **`packages/gfork_tla/init.goose:74-100`**: Emitted GitHub/GitLab CI runs `goose tla review --format=md` **without installing `gfork-tla`/`goose`**, causing immediate `command not found` in external repos.
4. **`src/main.cpp:1528-1546`**: `goose help tla` still lists 14 verbs (**missing `init` & `review`**).
5. **`init.goose:3,248` & `cli.goose:12`**: Advertises `48-line` skill while `.agents/skills/tla-review/SKILL.md` is **44 lines**.

### Standalone Headless Bundle (`--profile tla`, `+25` Py in `package_release.py`, `+35` YAML in `release.yml`)
Built WITHOUT `-DGOOSE_BUILTIN_LIBS=all` (`0` SDL3/X11/Box3D), WITH `libz3` (`$ORIGIN`/`@loader_path` + Win32 `/DELAYLOAD`), `tcclib/`, `stdlib/`, `tools/tla/`, and the **unified multi-call `gfork_tla` binary** (`~12–18 MiB` compressed; `0` JVM, `0` Node, `0` Python, `0` CUDA SDK; `scripts/package_wheel.py` wraps it into a `uvx gfork-tla` wheel for free!).

- **60-Second Onboarding**: Unpack -> `goose tla init` (`.gfork/store.v1`, `.gfork/tla.json`, **working self-installing 10-line CI with pinned SHA256**, 44-line `.agents/skills/tla-review/SKILL.md`, opt `--hook pre-push`, opt `--starter` 15-line `Counter.tla`) -> `goose tla review` (`<50 ms` warm) -> `goose tla studio Spec` / `goose tla dap` / `goose tla lsp`.

---

## 2. The 1000× TLA+ Instrumentality Suite (`CP-180b` — 85% Already Built in `tools/tla/`!)

### Shared Prerequisite Engine Seam (`~95` LOC in `tools/tla/{vals,front,engine}.goose`)
1. `load_buf(label, raw)` + `load_model_mem(spec_name, spec_src, cfg_src)` + `session_reset()` (`front.goose:2783-2930`) for hot-reload in DAP/Studio & zero-FS WASM.
2. `no_exit_mode` + `verdict_json_out` (`vals.goose:23-30`, `engine.goose:1479-1539`) for recoverable errors in DAP/Studio/WASM.
3. Per-state `parent_act: i32[>..]`, per-action `act_time_ns: i64[>..]`, `act_first_state[a]`, & `sometimes_witness_idx[64]` (`engine.goose:80-82,1040-1046,1908-1928`) powering action-labeled traces, hotspot profiler, and 100% BFS action-cover MBT.

### Four Cohesive Tools Backed by ONE Shared `packages/gfork_tla/session.goose` (`~160G`, `0` C++!)
1. **`goose tla dap` (`tools/tla/dap.goose`, `~320G`)**: In-process stdio JSON-RPC DAP (`stdlib/os.goose:445-450`, `0` JVM, `0` C++) for VS Code, Neovim (`nvim-dap`), and Zed — line/action/conditional breakpoints, `next` (action step), `stepIn` (guard conjunct walk via `audit_ops.goose:164-181`), **O(1) `stepBack` reverse stepping (`<1 µs`, leapfrogging TLC!)**, 4 lazy variable scopes (Vars, Invariant & Guard Blame, Enabled Actions w/ diff summary, Constants/ALIAS), live watch/hover `evaluate`, AND failing production JSONL trace replay!
2. **`goose tla studio` (`tools/tla/studio.goose`, `~480–560G`, `0` Node/npm/React/Electron/CDN!)**: Single-binary loopback (`127.0.0.1`) HTTP/SSE workbench (reusing `tools/gfork_dash.goose:365` & `tools/doc_serve.goose:276` + static `dm-style` accessible OKLCH `light-dark()` CSS + `dmax` hypermedia SSE) unifying:
   - **Kuppe Trace Explorer**: `<1 ms` ad-hoc TLA+ expression evaluation across every trace state + O(1) hash-consed `u32` value-ID diff highlights + 1-click Blame & Shrink;
   - **Vanlightly Swimlanes + Radius-2/3 Ego-Graph + Schultz `AnimView` SVG Animator**: Inline `<svg>` swimlanes + `trace_ir::emit_mermaid_seq` export + strict-allowlisted `SVG.tla` / `AnimView` live scrubbing;
   - **Kuppe Action Hotspot/Explosion Profiler + Vanlightly Simulation Histograms**: Branching factor, explosion ratio, `act_time_ns`, leave-one-out variable explosion (`audit_ops.goose:608`), & 20-bin `--hist-expr` distribution histograms (`~50G` in `engine.goose:2726`);
   - **Hillel/Alloy/Sterling Interactive "Next Witness" Finder**: Wraps `audit_ops.goose:230` (`reach`) + `@sometimes` with fingerprint exclusion so every click yields a genuinely new trace/state!
3. **`tla_playground.wasm` (`tools/tla/wasm_api.goose`, `~85G` + `60L` `worker.mjs`)**: `engine.goose` ALREADY `#if TARGET_OS != "wasi"`-guards all threading (`:821,1154,1630,1681,1762,1931`)! Adding `#if TARGET_OS != "wasi"` around `zstd` snapshot I/O compiles the exact same engine via `--target wasm32-wasi --shared --flat-c-abi` to **`~190–240 KiB` raw / `~55–75 KiB` Brotli-11** — **50×+ faster than Spectacle's JS interpreter** with 8 flat C-ABI exports (`tla_load`, `tla_check`, `tla_eval`, `tla_step`, `tla_blame`, `tla_reach`, `tla_anim_svg`, `tla_simulate`)!
4. **`goose tla gen-tests` (`packages/gfork_tla/gen_tests.goose`, `~340G` net)**: Harvests shrunk counterexamples + `@sometimes`/`reach` witnesses + **100% reachable-action shortest-BFS cover** (`act_first_state[a]`) into canonical `gfork.tla_traces.v1` JSON IR -> emits **7 idiomatic test suites**: Goose `@spec::scenario` (auto-rendering living Mermaid docs in `doc_serve.goose`!) + `47C` polyglot drivers (`C# xUnit`, `Java 22 JUnit 5`, `Python pytest`, `TS node:test/vitest`, `Go t.Run`, `Rust #[test]`) with optional `--emit-jsonl` back-checking into `goose tla trace`!

---

## 3. Seamless 5-Rung Zero-Rewrite Upgrade Ladder (`Pure TLA+` -> `Full 5-Axiom Gfork Singularity`)

Every rung is a strict superset over ONE store (`.gfork/`), ONE schema spine (`tools/tla/types.goose`), ONE trace envelope (`gfork.trace.v1`), and ONE Merkle receipt (`gfork.receipt.v1` -> `.note.gfork.cert`):

| Rung | User Entry | Concrete Capabilities (Zero Spec Rewrite) |
| :-: | :--- | :--- |
| **0** | **Minute 0: Pure TLA+ Drop-In** (`0` Goose needed) | `gfork-tla` standalone bundle -> `goose tla init` -> `review` / `check` / `infer-types` / `repl` / `dap` / `lsp` / `studio` + `50B` `<5 ms` GPU & `TSTS2` + 100% `quint --target tlc` & Apalache Snowcat `@type:` compat. |
| **1** | **Day 2: Real-Code Validation & Quantitative SLAs** *(Solves BOTH halves of Marc Brooker's thesis!)* | `goose tla trace prod.jsonl` (CAS-cached Tier-2, `<50 ms`) + `goose tla gen-tests` (7-lang MBT) + `46A` `goose replay --out-trace` + **Certified TLA+ IMDP** (`\* @prob_range` + `gfork_prism` + Conformal fault calibration). |
| **2** | **Week 1: Beyond-TLC Formal Power** | Hillel/Helwer frontier (`\EE`, `-+->`, `[]ENABLED([Next]_v^+ /\ P')`, `Reals` Z3, Monotonic/Ordinal, Sym+Liveness) + `51A` **Unbounded-`N` Synthesis** (`1–15 s`) + `51B` **QD-Hunt** & CPU Saturation MDD. |
| **3** | **Week 2: 1-Command Lift to Production** *(Closes Murat Demirbas's abstraction-to-code gap!)* | `goose tla lift --sm` -> pure Axiom-A3 `#sm::machine` + `@spec::refines` + `@spec::scenario` -> `goose build --shared` + `goose bindgen` (`47A–47C` C# `13 ns` / Python PyCapsule / TS+WASM `27 KiB` / Go / Rust in-process!). |
| **4** | **Full 5-Axiom Gfork Singularity** | `goose build --verdict=full --spec-lock` (Z3 `requires`/`ensures` + BCE `checkfree` + `#pii`/`#secret` + `#migrate` `V_n<->V_{n+1}` + `.note.gfork.cert` cluster admission + `48C` verified superopt + `49B` `gfork_mem` AST-anchored proof memory!). |

---

## 4. Whole-Gfork Supersede, Consolidation & Dogfooding Ledger (`CP-181`, **~2,000–2,350 LOC Deleted!**)

| # | Brittle Hack / Duplication to Delete | Exact `file:line` Targets | Single Source of Truth Replacing It | Est. Net Savings |
| :-: | :--- | :--- | :--- | ---: |
| **1** | Hand-rolled byte-level TLA+ text parser + toy `<Mod>_TraceMonitor` | `stdlib/tla.goose:159-333,376-574,650-653` | `gfork_tla --skeleton-json` over real `front.goose` AST + `spec::TraceMonitor<M>` | **−310G** |
| **2** | 4 fragmented TLA+ binaries (`tlc`/`tla2goose`/`tla-auto`/`gfork_tla`) + 3× binary discovery + 3-hop spawn tax | `scripts/package_release.py:402-406`, `packages/gfork_tla/core.goose:112-200`, `tools/tla/auto.goose:541,688`, `stdlib/tla.goose:23-82` | **ONE unified multi-call `gfork_tla` binary** (0-spawn in-process fast paths + `argv[0] __worker` OS-isolated self-exec for mutants/faults/timeouts!) | **−180G + 4→1 bins** |
| **3** | 5× comment strippers, 3× `EXTENDS`/`INSTANCE` walkers (live hash drift!), 4× `.cfg` parsers | `stdlib/tla.goose:376`, `auto.goose:23,133,378`, `core.goose:268,485`, `review.goose:208,354,691`, `shrink.goose:170,215` | ONE shared `tools/tla/tla_text.goose` (~160L) | **−450 to −520G** |
| **4** | 3× type walkers inside 7,666-LOC `tools/tla/tla2goose.goose` + legacy v1 `--lift-gpu` | `tla2goose.goose:3506-3715,4790-5126,6530-6588,6831-6930` | ONE `tools/tla/types.goose` + split cohesive backends (`compile_bfs`/`emit_smt`/`emit_lift`/`emit_gpu`) | **−620 to −700G** |
| **5** | 2× hand-rolled Goose source parsers (`replay.goose` 205L, `upgrade_check.goose` 465L) + external `tar -xf` in `audit.goose` | `tools/replay.goose:134-338`, `tools/upgrade_check.goose:213-678`, `packages/gfork_tla/audit.goose:379-393` | Stage-1 reflection (`ct_emit_replay_scrub_rules` / `goose query decls --format=json`) + shared pure-Goose `tools/tar_util.goose` | **−520 to −600G** |
| **6** | Duplicated hash/BFS (`gfork_sm/verify.goose` vs `stdlib/spec.goose`), 4× `json_esc_into`, `MutantMeta`, 4× git helpers, `cli.goose` flags, legacy Makefile | `gfork_sm/verify.goose:358-481`, `cli.goose:154-615`, `audit.goose:36,255`, `review.goose:60,143`, `adoption_guide.md:169-351` | `spec::hash_state` (+`is_enum<T>`), `json::format_string`, `core.goose` shared helpers, `parse_common_flag()`, `goose tla init` | **−420G + −185 md** |

### Whole-Gfork Dogfooding Closures
- **Close live CI blind spot (`test/tla_ci.goose:22-55`, `test/phase37b_oidc_verify.goose:216-225`)**: Replace hardcoded 10-spec list with `gfork_tla::discover_all_targets("docs/design")` + `exact: true`, wiring ALL 12 existing `docs/design/*.tla` specs (incl. currently grep-only `oidc_bff_flow.tla` and omitted `addressed_queues_mpsc.tla`!).
- **Author & Dogfood 4 Flagship Specs**: `46B` `docs/design/mixed_version_fence.tla`, `47A` `docs/design/hosted_dylib_epoch.tla`, `48A` `docs/design/cert_admission_quorum.tla`, `49B` `docs/design/gfork_mem_trust_sync.tla` — plus round-trip dogfood `tools/tla/auto_plan_sm.goose` (`AutoPlanState` `#sm::machine -> .tla -> goose tla audit`)!
