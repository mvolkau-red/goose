# Research & Design Note: Agda & 6 Peer PL Families (Idris 2 QTT, Lean 4 `bv_decide`, Verus/Dafny, SPARK Ada, Wuffs, Flix/Koka/Odin/Halide-Futhark) — Trio-Audited Live Bug Closures, Zero-Keyword Upgrades & Anti-Tarpit Cut

> **Date**: 2026-12-21 *(Trio-Audited: **Frontier Explorer** + **Metal Tinkerer** + **Pragmatic Scrutinizer** against live `HEAD baead99c`; active Stage `43D` completely untouched!)*  
> **Scope**: Unexplored peer PL families not covered in prior deep-dives (explicitly excluding already-audited Pony, Coq/Rocq, F\*/Low\*/EverParse, Blood, Elixir, Eshkol, Bend2, Roc, Jai, Zig, Mojo, Hylo/Val, Austral/Vale/Rust/Clean/ATS, Rattle/AnTT).  
> **Related Repo Notes**: [`future_plan_phases37_plus.md`](future_plan_phases37_plus.md) · [`future_plan_phases46_plus.md`](future_plan_phases46_plus.md) · [`correction_plan.md`](correction_plan.md) · [`research_coq_rocq_synergies.md`](research_coq_rocq_synergies.md) · [`research_pony_language_synergies.md`](research_pony_language_synergies.md) · [`research_fstar_lowstar_everparse_synergies.md`](research_fstar_lowstar_everparse_synergies.md) · [`research_contracts_roadmap.md`](research_contracts_roadmap.md) · [`research_type_system_axes_views_linear_regions.md`](research_type_system_axes_views_linear_regions.md) · [`research_value_semantic_languages.md`](research_value_semantic_languages.md) · [`research_gpu_portability_hybrid_and_scale.md`](research_gpu_portability_hybrid_and_scale.md)  
> **Governing Guardrails**: `0` new reserved keywords · `+0` net lines in [`docs/agents.md`](../agents.md) (`101/110`) · `0.0%` Dragrace / `--release` hot-path tax · Principle #9 upstream `aardappel/goose` merge-conflict firewall · `0` edits to active `Stage 43D`.

---

## 1. Executive Summary & Trio Judicial Scorecard

**Core Finding:** Gfork already ships or schedules **~85–95%** of the practical systems payoff of **Idris 2 QTT** (`linear` + `CP-023` `ZeroField` erasure), **Lean 4 `bv_decide`** (`CP-141` `--dump-smt` + `48A` `--recheck-smt`), and **Halide / Futhark schedule separation** (`44D` `tools/tune.goose` + `@law::equiv`). Importing dependent pattern matching, cubical/sized types, QTT syntax, Lean elaborators, broadcast quantifier triggers, Wuffs range-type grammar, or Odin implicit TLS `context` would add **4k–50k C++ LOC** of tarpits across hot upstream files.

**However**, auditing live Gfork (`HEAD baead99c`) through these 7 PL lenses uncovered **5 concrete live compiler/runtime/security bugs** (`CP-026..029`) plus **2 surgical, zero-keyword upgrades** (**Verus/Dafny Z3 scaling & total termination `CP-143`** and **Agda/Idris 2 typed holes + `C-c C-c` case-split `CP-144`**), alongside **3 zero-C++ compositions** that fold directly into already-planned work:

| ID | PL Lens & Finding | Verified `file:line` (`HEAD baead99c`) | Judicial Ruling & Exact Target Slot | Est. LOC |
| :--- | :--- | :--- | :--- | ---: |
| **`CP-026`** | **C0/C1: `FindSplitRootParams` Uncapped Win64 ABI Explosion + `z3prove.h` Global `ufs` Poisoning & `TryBvToModInt` Context Churn** | `src/codegen_frames.h:212-285,301-320,709-729`; `src/z3prove.h:164,3119,5793-5980,5993,6092,6184` | **FIX IN `Step 44-0`:** (a) **~5 LOC** cap `splitroots` to flattened C param count `<= 8` (kills `57–76` param single-root / `~233`-param `~1.86 KiB` Win64 stack pushes on `GforkKV`/`GforkCore`/`SimBlockDev`/`Sim`!); (b) **~25 LOC** track `st.has_uf` per-`State` (fixing global `ufs` never cleared, which permanently disables `QF_BV` & `TryBvToModInt` for unrelated `U128` fns) + 5-LOC `HasWideBv` guard before `Z3_mk_context` (**`2–10×` Z3 speedup**). | `~30` C++ |
| **`CP-027`** | **C0/C1 (Wuffs Lens): `bce.h` Sets `nochk = true` ZERO Times Across 5,615 Lines + `u64`/`|`/`<<` Blackout** | `src/bce.h:1016-1091,4614-4658` *(backend honors `nochk` at `codegen_values.h:631`, `codegen_nodes.h:436`, `purity.h:20`, `gpu_emit.h:108`)*; 5 stdlib codecs (`358` `as!` casts, `0` `checkfree`) | **FIX IN `Step 44-0` (Principle #9 firewall: tiny hook in `bce.h` delegating to Gfork-only `src/bce_claims.h`!):** Set `nochk = true` on BCE-proved arithmetic/div/narrowing casts (~90 LOC, discharges 60–85% of traps in µs before Z3, removes ~250+ `as!` casts) + optional ~90 LOC `u64` / `T_BITOR` / bounded-count `T_SHL` interval rules (unbreaking `binary::range_ok` at `stdlib/binary.goose:9-18`!). | `~90–180` C++ |
| **`CP-028`** | **C0 (Flix Lens): Dead `ConstQuery::resolved_spec` Breaks Generic `effects<F>()`** | `src/ast.h:1879-1880`, `src/typecheck_expansion.h:205-214`, `src/purity.h:146-160,656-692` | **FIX IN `Step 44-0`:** `q->resolved_spec` is NEVER assigned anywhere; `EffectsOfFn(sf)` bitwise-ORs effects across *all* specializations of a generic `helper<T>` (an unrelated allocating instantiation falsely contaminates a pure call site!). Bind `resolved_spec` for instantiated `FnSpec`s + add `~` (`T_BITNOT`) & `.subset_of(...)` in `purity.h`. | `~35` C++ |
| **`CP-029`** | **C0 (SPARK `Depends` Lens): 5 Live `#secret` Taint / Constant-Time Bypasses** | `src/typecheck_builtins.h:1343-1370`, `src/main.cpp:2582-3018` (`run_ct_check`, `isnested`) | **FIX IN `Step 44-0` (100% Gfork-only pass alongside `src/purity.h`):** Monomorphized `FnSpec`-level forward taint pass closing all 5 live bypasses: (1) field projection stripping taint (`let w = secret.word; print(w)`), (2) missing cache-timing check on `sbox[secret_byte]` (`Index::idx`/`SliceExpr`), (3) unspecialized AST check skipping generic `fn leak<T>`, (4) skipped `isnested`/local/global `#secret`, (5) explicit `secret::declassify` flow. | `~160` Gfork-only C++ |
| **`CP-143`** | **C1/C2 (Verus / Dafny Lens): COI `st.pc` Slicing, Opt-In `@z3::decreases`, & Per-Clause Unused-Assumption Notes** | `src/z3prove.h:215,800,1140,6093-6105,6233-6407` | **FOLD INTO `Step 44-0` (100% Gfork-only `src/z3prove.h`):** (a) COI connected-component slicing of `st.pc` (`~55`L, **`2–8×` smaller Z3 queries** + stable SMT-CAS keys); (b) opt-in `@z3::decreases(x)` / `@z3::decreases(hi - lo)` (`~60–80`L, upgrades `CP-024`'s `partial_recursive_fns` into **total-correctness proofs** with `0` parser edits, superseding `research_contracts_roadmap.md:80,214`!); (c) per-clause `"goose/z3/unused-assumption"` notes from already-computed unsat cores (`~35–50`L, `0` extra Z3 calls, feeds `44A` CEGIS). | `~150–185` Gfork-only C++ |
| **`CP-144`** | **C2 (Agda / Idris 2 Lens): Typed Holes & `C-c C-c` Case-Split** | `src/lsp_editing.h:482-610`, `src/lsp_features.h:2530`, `src/query.h`, `src/typecheck_flow.h:2582`, `src/typecheck_pat.h:657`, `src/typecheck_calls.h:1053` | **FOLD INTO `Step 44-0`:** Immediate 10× cut (**~65–85L** in low-churn `lsp_editing.h`): quick-fix `"Add missing match arm(s)"` parsing existing `G0020` diagnostics; full Agda Hole Oracle (**+~170L** Gfork-only `lsp_features.h` + `query.h` + `~25`L bare `todo()` return-infer): LSP hover + `goose query goals <file> --format=json` emitting goal type, locals, active `requires`/`ensures`, & unconsumed `linear` bindings in `<1 ms` (huge boost for humans & AI agents). | `~65–85` / `+170` C++ |
| **Folded `CP-023`** | **Idris 2 QTT (`0`/`1`/`ω`) Composition** | `stdlib/cap.goose:13-188` (`17` `CAP_TOKEN` lines / `10` runtime asserts) | **0 EXTRA C++ (folded into `Step 44-0` `CP-023`):** `linear` (`1`) + `CP-023` `ZeroField` erasure (`0`) + normal values (`ω`) already deliver ~95% of QTT; standardize `linear` + 0-byte `sealed struct` typestates & delete `cap.goose`'s 10 runtime `CAP_TOKEN` asserts! | `-20` Goose |
| **Folded `CP-141` (`48A`)** | **Lean 4 `bv_decide` Fallback Composition** | `src/z3prove.h:6193` (`code == 2` rlimit), `tools/verify_claims.goose` | **0 EXTRA C++ (folded into `48A` alongside `CP-141` `--dump-smt`):** Demand-gate optional `--bv-decide` Bitwuzla/CaDiCaL+LRAT fallback on Z3 `rlimit` (`code == 2`) + ~250-LOC pure-Goose LRAT checker inside `48A`. | Demand-gated (`48A`) |
| **Folded `44D`** | **Halide / Futhark Schedule Separation** | `tools/tune.goose` (`Stage 44D`), `stdlib/law.goose` | **0 C++ (folded into `44D`):** Formalize `struct Schedule` + `@law::equiv("ref_kernel")` inside `44D` `tools/tune.goose`. | `0` extra LOC |
| **K1–K8** | Agda Cubical/HITs/sized types, Idris 2 QTT checker, Lean 4 MetaM/bundled CaDiCaL, Verus broadcast quantifiers/ghost keywords, SPARK keywords, Wuffs range syntax, Odin TLS `context`, Flix Datalog / Koka multi-shot / Halide C++ scheduler | — | **PERMANENTLY KILLED** (see §6). | `0` |

---

## 2. De-Dup & Overlap Audit (What Gfork Already Ships or Plans)

| Peer PL Concept | Already Live / Scheduled in Gfork (`file:line`) | Delta Needed |
| :--- | :--- | :--- |
| **Idris 2 QTT (`0`/`1`/`ω`)** | `linear` (`1`) + `Step 44-0` `CP-023` true `ZeroField` `Prop` erasure (`0`) + normal values (`ω`) — ~95% covered! | Standardize `linear` + 0-byte `sealed struct` typestates; delete `stdlib/cap.goose`'s 10 runtime `CAP_TOKEN` asserts. |
| **Lean 4 `bv_decide` (Bit-Blast + External SAT/LRAT)** | `Step 44-0` `CP-141` (`--dump-smt=<dir>` at `z3prove.h:6103`) + `48A` `verify_claims.goose --recheck-smt`. | Demand-gate `--bv-decide` fallback on Z3 `rlimit` (`code == 2` at `:6193`) + ~250-LOC pure-Goose LRAT checker in `48A`. |
| **Verus / Dafny Modular Contracts + `old()` + Opaque + Fuel + Rlimit + Quake** | Already shipped in `Track 39B-F*` & `Step 42-0` (`@z3::opaque`, `@z3::fuel(N)`, `HashFnSpecModular`, `z3fn8`, `--z3-stats`, `--z3-quake`, `old()`, `bce.effects`). | Fix global `ufs` + `TryBvToModInt` churn (`CP-026`) + add COI slicing, `@z3::decreases`, & unused-assumption notes (`CP-143`). |
| **Wuffs Check-Free Arithmetic & Codec Safety** | Backend ALREADY honors `nochk = true` (`codegen_values.h:631`, `codegen_nodes.h:436`, `purity.h:20`, `gpu_emit.h:108`) + `bce.h` ALREADY computes `BoundsOf`/`FitsType`/`NoWrap`/`CastTerm`! | Wire `nochk = true` from `bce.h` (delegated to `bce_claims.h`) + `u64`/`|`/`<<` rules (`CP-027`). |
| **SPARK Bronze/Silver Flow, CT & Non-Interference** | `stdlib/secret.goose`, `SecretU64`, `ct_sort.goose`, `goose asm --verify-gates` (`Step 43-0`), `holds_note<T, "secret">`. | Close all 5 live `#secret` taint/CT bypasses in a monomorphized `FnSpec` pass (`CP-029`). *(Optional pure-Goose `@law::cases` / `@law::non_interfering` ~105L kept demand-gated.)* |
| **Flix Polymorphic Effect Discipline** | Axiom A3 `effects<F>()` (`src/purity.h`) + `ConstQuery::resolved_spec` field (`src/ast.h:1880`). | Fix dead `q->resolved_spec` assignment + add `~` / `.subset_of(...)` (`CP-028`). |
| **Agda / Idris 2 Interactive Editing (`C-c C-c`, Holes)** | Exhaustiveness `G0020` (`typecheck_flow.h:2582`, `typecheck_pat.h:657`), `CodeActions` (`lsp_editing.h:482`), `ScopeCompletions` (`lsp_features.h:2530`), `todo<T>()` (`Track 40A-Unslop-2`). | Add `"Add missing match arm(s)"` quick-fix + Agda Hole Oracle (`lsp_features.h` hover + `goose query goals --format=json` + bare `todo()` infer, `CP-144`). |
| **Halide / Futhark Schedule Separation** | `44D` `tools/tune.goose` (`EggMind`+`SmoothE` → `llvm-mca` → `GforkOpt` gated by `--verdict=full` + `@law::equiv`) + `44B` `egraph` ML op fusion + `35B` `egraph` `#query`. | Formalize `struct Schedule` + `@law::equiv("ref_kernel")` inside `44D` `tools/tune.goose` (`0` C++). |
| **Odin Explicit Context / Zero-Hidden-Alloc** | Goose already passes explicit root/workspace handles (`GforkCore`, `KvCtx<D>`, `WireScratch`) and enforces `!effects<F>().has(Alloc)` statically! | Keep explicit `KvCtx<D>` idiom (`0` C++); **reject** Odin implicit TLS `context` (breaks Axiom A3 & BCE aliasing!). |
| **Koka Perceus / FBIP** | Already rejected in `research_value_semantic_languages.md:136` & `research_linear_capability_types.md:48` (Goose is stack-allocated with zero RC/GC). | Zero action; permanently closed. |

---

## 3. Architecture of the `Step 44-0` Closures & Upgrades

```mermaid
flowchart LR
    subgraph Bugs["5 Live C0/C1 Closures in Step 44-0 (CP-026..029)"]
        ABI["CP-026a: FindSplitRootParams cap <= 8 C params (~5L, kills 233-param Win64 stack pushes)"]
        Z3B["CP-026b: z3prove per-State has_uf + HasWideBv guard (~25L, 2-10x Z3 speedup)"]
        WUF["CP-027: bce.h -> bce_claims.h nochk=true + u64/|/<< (~90-180L, kills ~250+ codec as!)"]
        FLX["CP-028: Bind ConstQuery::resolved_spec + ~/subset_of (~35L, fixes generic effects<F>)"]
        SPK["CP-029: Monomorphized FnSpec #secret taint/CT pass (~160L, closes 5 live bypasses)"]
    end

    subgraph Upgrades["2 Zero-Keyword PL Upgrades in Step 44-0 (CP-143..144)"]
        VER["CP-143: Verus/Dafny Z3 Pack (COI st.pc slicing + @z3::decreases + unused-assumption notes)"]
        AGD["CP-144: Agda/Idris2 Holes (G0020 match case-split + LSP hover + goose query goals --format=json)"]
    end

    subgraph Reuse["Zero-C++ Compositions (Already Scheduled)"]
        QTT["CP-023: Idris 2 QTT (linear + ZeroField erasure; -17 CAP_TOKEN lines in cap.goose)"]
        BVD["48A CP-141: Optional --bv-decide Bitwuzla/CaDiCaL+LRAT fallback on rlimit code==2"]
        HAL["44D: Halide struct Schedule + @law::equiv inside tools/tune.goose"]
    end

    Bugs --> Upgrades --> Reuse
```

---

## 4. Deep Technical Breakdown of the 5 Live Bugs (`CP-026..029`)

### 4.1 `CP-026` — Uncapped `FindSplitRootParams` ABI Explosion & Two `z3prove.h` Perf Bugs (`~30` C++)
1. **`src/codegen_frames.h:212-285, 301-320, 709-729` (`~5` LOC):**
   - `FindSplitRootParams()` explodes *every* non-global, non-captured `root struct` ref parameter into `1` C param per scalar field + `2` C params (`gs_rhdr*`, `gs_stack*`) per `T[>..]` field with **zero upper bound**.
   - Measured live counts: `GforkKV` = **57 C params**, `GforkCore` = **76**, `SimBlockDev` = **51**, `Sim` = **43**. A single non-inlined `(kv, core, dev, s)` call pushes **~233 C arguments (~1.86 KiB)** onto the Win64 stack and reassembles 227-field descriptors on entry!
   - **Fix:** Add a flattened C-parameter count check at `src/codegen_frames.h:221-224` capping `splitroots` eligibility to `<= 8` C params (preserves the register win for small 2–4 field roots like `KvBatch`, immediately eliminates 57–233 param ABI explosions repo-wide).
2. **`src/z3prove.h:164, 3119, 5793-5980, 5993, 6092, 6184` (`~25` LOC, `2–10×` Z3 speedup):**
   - **Global `ufs` poisoning:** `map<FnSpec *, Z3_func_decl> ufs;` (`:164`) lives on `ContractProver` and is **never cleared** between functions. Once *any* pure function creates 1 UF (`:3119`), `bool use_qfbv = st.arrs.empty() && st.farrs.empty() && ufs.empty();` (`:5993`, `:6092`) flips `false` for **every remaining function in the entire compilation unit** — downgrading `QF_BV` → `QF_AUFBV` AND permanently disabling `TryBvToModInt` (`QF_LIA`, `:6184`) for unrelated `U128` functions! **Fix (~20 LOC):** track `st.has_uf` per-`State` (set when a query actually emits a UF app into `st.pc` or `ng`).
   - **Per-64-bit-query `Z3_mk_context` churn:** `TryBvToModInt` (`:5793-5980`) unconditionally constructs a brand-new `Z3_context`, translates every AST in `st.pc` and `ng`, and only checks `if (!tng || !has_wide_bv) { Z3_del_context(mc); return 2; }` at `:5960`! **Fix (~5 LOC):** run a cheap recursive `HasWideBv(st.pc, ng)` check *before* calling `Z3_mk_context`.

### 4.2 `CP-027` — Wuffs Lens: `bce.h` `nochk = true` 0-Call Gap (`~90–180` C++, Principle #9 Isolated)
- **Live Ground Truth (`HEAD baead99c`):**
  - The backend ALREADY honors `nochk = true` to elide overflow/div/narrowing traps (`src/codegen_values.h:631`, `src/codegen_nodes.h:436`, `src/purity.h:20`, `src/gpu_emit.h:108`), AND `src/bce.h` ALREADY computes `BoundsOf`, `FitsType`, `NoWrap`, and `CastTerm` (`:1016-1091, 4614-4658`), yet `grep 'nochk\s*=\s*true' src/bce.h` returns **`0`**!
  - Consequence across the 5 stdlib codecs (`zstd`, `arrow_ipc`, `parquet`, `gzip`, `lz4`): **358 unchecked `as!` casts (`EF_AS_NARROW`)** and **`0` `checkfree` functions** (`zstd` 130, `arrow_ipc` 78, `parquet` 66, `gzip` 58, `lz4` 26)!
  - Furthermore, `bce.h:1046-1048` skips `u64` interval tracking (breaking `binary::range_ok` at `stdlib/binary.goose:9-18`) and lacks `T_BITOR` and bounded-count `T_SHL` interval rules (`lz4:139`, `gzip:75`, `parquet:263`).
- **Firewall-Safe Fix (`Step 44-0`):** Respect Principle #9 (`bce.h` is an upstream-hot file with 9 recent upstream commits!): insert a `<= 5`-line call hook in `src/bce.h` delegating to a new helper inside **100% Gfork-only `src/bce_claims.h`** (~90 LOC) that marks proven arithmetic/div/narrowing `AsCast` nodes `nochk = true` in µs before Z3 (discharging 60–85% of traps and letting codecs drop ~250+ `as!` casts!), plus an optional ~90 LOC `u64` / `|` / bounded `<<` interval extension.

### 4.3 `CP-028` — Flix Lens: Dead `ConstQuery::resolved_spec` Breaking Generic `effects<F>()` (`~35` C++)
- **Live Ground Truth (`HEAD baead99c`):**
  - `src/purity.h:656` checks `if (q->resolved_spec)`, falling through to `EffectsOfFn(q->resolved_sf)` (`:669`) when null.
  - Across the entire compiler (`src/`), `q->resolved_spec` (`src/ast.h:1880`) is **NEVER assigned** — `src/typecheck_expansion.h:205,214` only assigns `q->resolved_sf`.
  - Result: `EffectsOfFn(sf)` bitwise-ORs effects across *every* specialization of a generic function `helper<T>`. Calling `helper<PureFn>()` in a `#requires !effects<caller>().has(Alloc)` context fails falsely whenever an unrelated `helper<AllocFn>()` exists anywhere in the program!
- **Fix (`~35` LOC):** Resolve and assign `q->resolved_spec` when `effects<F>()` names an instantiated generic `FnSpec` (preserving fail-closed `EffectsOfFn` when uninstantiated), and add `~` (`T_BITNOT`) + `.subset_of(...)` set combinators in `src/purity.h:675-692`.

### 4.4 `CP-029` — SPARK `Depends` Lens: 5 Live `#secret` Taint / CT Bypasses (`~160` Gfork-only C++)
- **Live Ground Truth (`HEAD baead99c`):**
  1. **Field projection strips taint:** `let w = secret_struct.word; print(w);` compiles silently because `#secret` checks inspect only the immediate variable's type note (`src/typecheck_builtins.h:1343-1370`), not transitive field projections.
  2. **No secret-indexed memory load (cache-timing) check:** `run_ct_check` (`src/main.cpp:2772-3018`) inspects branches, `div`, and indirect jumps, but has **0 check** for secret-indexed table lookups (`sbox[secret_byte]`).
  3. **Generic functions completely skipped:** `verify-gates` inspects unspecialized AST and substring-matches `TypeExpr::Dump`, so `fn leak<T>(x: T)` instantiated with `#secret` is skipped.
  4. **Nested / local / global `#secret` skipped:** `src/main.cpp:2620` skips `sf->isnested` and non-param local/global `#secret` bindings.
  5. **No explicit `secret::declassify` flow tracking:** Audit tools cannot distinguish intentional declassification from accidental leakage.
- **Fix (`~160` Gfork-only C++ alongside `src/purity.h`):** Add a monomorphized `FnSpec`-level forward taint pass seeded from `#secret` params, locals, globals, and transitive `holds_note<T, "secret">` field projections, blocking secret flow into branch conditions, `Index::idx` / `SliceExpr` bounds, `/` / `%`, `print`/`format`, or non-`#secret` returns/outputs unless routed through explicit `secret::declassify` (which is logged in `--verdict` / `goose query effects --assumptions`).

---

## 5. Deep Technical Breakdown of the 2 Zero-Keyword PL Upgrades (`CP-143`, `CP-144`)

### 5.1 `CP-143` — Verus / Dafny Z3 Scaling & Total-Termination Pack (`~150–185` Gfork-only C++ in `src/z3prove.h`)
1. **Cone-of-Influence (COI) `st.pc` Slicing (`~55` LOC, `src/z3prove.h:6093-6105`):**
   - Before asserting `st.pc` into a Z3 solver, collect symbol roots reachable from `ng` (negated goal) via a fast union-find / BFS over `st.pc` AST symbol IDs and drop disconnected path-condition clauses.
   - **Payoff:** **`2–8×` smaller Z3 queries** on large functions (`gfork_ledger`, `gfork_kv`, `gfork_columns`) AND prevents unrelated earlier `assert`s from perturbing SMT-CAS keys!
2. **Opt-In `@z3::decreases(x)` / `@z3::decreases(hi - lo)` Total Termination (`~60–80` LOC, `src/z3prove.h:215, 800, 1140`):**
   - Reads existing `sf->notes` (`0` parser/lexer/AST edits — exact same mechanism as `@z3::opaque`/`@z3::fuel(N)`!).
   - Supports a scalar non-negative variant `v` (or difference `hi - lo`) checked strictly decreasing (`0 <= v_rec < v_entry`) at every self-recursive call (`selfcalls > 0`).
   - **Payoff:** Directly upgrades `CP-024`'s `partial_recursive_fns` into **total-correctness proofs** (removing annotated recursive functions from `partial_recursive_fns` in `spec_audit`!). **Supersedes** the 2026-11-30 `"decreases: Skip / Not planned"` note in `research_contracts_roadmap.md:80,214`.
3. **Per-Clause Dead-Assumption Reporting (`~35–50` LOC, `src/z3prove.h:6233-6407`):**
   - When `Z3ExtractUnsatCore` already computes minimized cores for a function's `ensures` clauses, flag any `requires` clause that appears in **zero** unsat cores across the function's proof obligations as a `"goose/z3/unused-assumption"` diagnostic note (`0` extra Z3 calls; directly feeds `44A` offline CEGIS!).

### 5.2 `CP-144` — Agda / Idris 2 Typed Holes & `C-c C-c` Case-Split (`~65–85` immediate / `+~170` full C++)
1. **Immediate 10× Cut — `C-c C-c` Exhaustive Match Case-Split (`~65–85` LOC in low-churn `src/lsp_editing.h:482-610`):**
   - Parse live `G0020` diagnostics (`"match does not cover variant <Enum>.<Var>"`, `src/typecheck_flow.h:2582`, `src/typecheck_pat.h:657`) inside `CodeActions` (`lsp_editing.h:493`) and emit a preferred quick-fix `"Add missing match arm(s)"` inserting `.Var { f1, f2 } => todo(),` for every uncovered variant (including payload field binders).
2. **Full Agda Hole Oracle (`+~145` Gfork-only LOC in `src/lsp_features.h` + `src/query.h`, plus `~25`L bare `todo()` return-type infer in `src/typecheck_calls.h:1053`):**
   - Allow bare `todo()` to infer its type from the enclosing expected return/let/arm type (avoiding `todo<LongReturnType>()` boilerplate);
   - On hover over `todo()` (LSP `textDocument/hover`) AND via `goose query goals <file> --format=json` (`<1 ms` CLI for AI agents!), emit:
     1. Exact instantiated **goal type** (and expected return/branch type),
     2. **In-scope locals & types** (reusing `ScopeCompletions` at `src/lsp_features.h:2530`),
     3. Active enclosing **`requires` / `ensures` / `sealed invariant`** clauses,
     4. **Unconsumed `linear` bindings** that must be discharged before exit.

---

## 6. Permanently KILLED Tarpits (Unanimous Trio Verdict)

| # | Peer PL Feature | Est. Bloat | Concrete Reason Permanently Killed |
| :---: | :--- | ---: | :--- |
| **K1** | **Agda Cubical / HITs / Sized Types / Dependent Pattern Matching** | `+15k–30k` C++ | Hits the hottest Principle #9 upstream conflict zone (`typecheck*.h`); violates `0`-keyword & `docs/agents.md <= 110`. |
| **K2** | **Idris 2 Full QTT Graded Typechecker** | `+3.5k–6k` C++ | Churns `lexer.h`/`parser.h`/`typecheck*.h`; `linear` (`1`) + `CP-023` `ZeroField` erasure (`0`) + normal (`ω`) already delivers ~95% at `0` syntax cost. |
| **K3** | **Lean 4 Elaborator / `MetaM` / Bundled CaDiCaL+LRAT C++ Runtime** | `+25k–50k` C++ | Massive compiler/TCB bloat; external `--dump-smt` / `--bv-decide` fallback + tiny pure-Goose LRAT checker achieves the same soundness outside `goose.exe`. |
| **K4** | **Verus Broadcast-Lemma Quantifier Triggers & `spec`/`proof`/`tracked` Keywords** | `+4k–8k` C++ | Re-introduces E-matching quantifier flakiness when Gfork intentionally stays quantifier-free `QF_BV` + bounded `@z3::fuel(N)`. |
| **K5** | **SPARK Ada `Contract_Cases` / `Depends` Grammar Keywords** | `+1.2k–2.5k` C++ | Unnecessary grammar churn; monomorphized `#secret` taint pass (`CP-029`) + optional pure-Goose `@law::cases` cover it with `0` keywords. |
| **K6** | **Wuffs Integer-Refinement Subtyping (`u32[0..1024]`)** | `+2.5k–4.5k` C++ | Churns `typecheck_types.h`/`lexer.h`; fixing `bce.h` `nochk = true` (`CP-027`) captures the codec speed & `as!`-removal win directly. |
| **K7** | **Odin Implicit Dynamic `context` TLS Pointer** | `+800–1,500` C++ | **Actively breaks Axiom A3 `effects<F>()` and BCE aliasing!** Keep explicit zero-overhead `KvCtx<D>` / workspace handles. |
| **K8** | **Flix Embedded Datalog / Koka Multi-Shot Handlers / Halide C++ Polyhedral Auto-Scheduler** | `+4k–15k` C++ | Zero fit with Gfork's zero-GC deterministic systems core; Koka Perceus/FBIP already rejected (`research_value_semantic_languages.md:136`), Halide schedule separation already covered by `44D` `tools/tune.goose`. |

---

## 7. Superseding & Design-Doc Hygiene Ledger (Synced 2026-12-21)

- **[`research_contracts_roadmap.md`](research_contracts_roadmap.md)**: Updated top feedback note — marks `Step 43-0` (`fc7a46c8`) ✅ DONE, records `CP-027` Wuffs `bce.h` `nochk` gap, and **supersedes** lines `38, 80, 214` (`decreases: Skip / Not planned`) with opt-in zero-parser `@z3::decreases(x | hi - lo)` (`CP-143`, `Step 44-0`).
- **[`research_fstar_lowstar_everparse_synergies.md`](research_fstar_lowstar_everparse_synergies.md)**: Appended live follow-up note flagging newly exposed `evidence_bundle` (`CP-025`), `#secret` CT/taint (`CP-029`), and `z3prove.h` global `ufs` (`CP-026`) bypasses so the `39B-F*` ship note is not misread as airtight closure.
- **[`research_coq_rocq_synergies.md`](research_coq_rocq_synergies.md)**: Cross-linked Idris 2 QTT into `CP-023`, Verus/Dafny `@z3::decreases` (`CP-143`) + `CP-026` Z3 fixes into `CP-024`, and Lean 4 `--bv-decide` LRAT fallback into `CP-141` (`48A`).
- **[`research_type_system_axes_views_linear_regions.md`](research_type_system_axes_views_linear_regions.md)**: Added live feedback note recording `CP-027` (`bce.h` 0-call `nochk = true` gap) and `CP-026` (`FindSplitRootParams` uncapped Win64 ABI).
- **[`research_gpu_portability_hybrid_and_scale.md`](research_gpu_portability_hybrid_and_scale.md)**: Cross-linked Halide/Futhark `struct Schedule` + `@law::equiv` into `Stage 44D` `tools/tune.goose` (`0` C++).
