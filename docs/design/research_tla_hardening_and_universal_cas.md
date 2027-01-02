# Research & Frontier Design Note: TLA+ `RECURSIVE` Hardening, Cross-Phase Perf Harvest & Universal BLAKE3 CAS Store (`goose store init`)

> **Date**: 2026-12-22 *(3-Agent Panel: Explorer/Disruptor · Meta-Thinker/Formal Architect · Pragmatist/Perf Engineer — folded into `CP-165..167` across Stages `47B`, `48A`, `48C`, & `49A/49B` of [`future_plan_phases46_plus.md`](future_plan_phases46_plus.md)!)*  
> **Guardrails**: `0` new keywords, `0` new `stdlib/` files, `+0` lines in `docs/agents.md`, `0.0%` Dragrace tax, `~40` Gfork-only C++ LOC (`src/cas.h` + `src/main.cpp` thin passthrough; `0` hot upstream edits).

---

## 1. Exact Forensics & Fix: `RECURSIVE Joined` Overflow in `tla-auto` (`CP-165`)

### Root-Cause Chain (Line-Verified)
1. **Top-level `RECURSIVE` discarded at parse time** (`tools/tla/front.goose:1523-1535`, `:679`, `:801`): `parse_module()` skips `RECURSIVE Op(_, _)` without recording `is_rec`, lacks balanced-paren scanning for higher-order `RECURSIVE F(_(_))` (`:1529`), and checks `LOCAL` *after* `RECURSIVE` (`:1537`, rejecting `LOCAL RECURSIVE`). Only `LET RECURSIVE` lambda-lifting (`:2001`) ever sets `Def.is_rec = true`.
2. **Unbounded value-mode inlining** (`tools/tla/tla2goose.goose:479-486`, `:745-757`): Because `d.is_rec == false`, `apply_ok()` returns `false` whenever a recursive op has `!has_loop(body)` (pure `IF`/`CASE` recursion like `Joined`), `> 3` args, or is called in `Init`/`ENABLED`/primed context → `gxcore` expands `gx(d.body, e)` infinitely → stack overflow.
3. **Unconditional inlining even when `is_rec == true`** (`tla2goose.goose:2767-2779`, `:5707-5726`, `:6387-6412`, `:3893`, `:668`): Action-mode `ga()` intercepts `N_DEF`/`N_APPLY` before value-mode fallback `gx(n, env)` (`:2871`) with zero cycle guard; `--lift`/`--lift-gpu` (`lift_emit_expr`/`lift_emit_act_seq`), Phase 0 `--prove` (`sexpr`), `gxl` (`:668`), and ~10 `N_DEF` walkers (`outline_ok`, `shape_of_set`, `scan_types`, `closed_func`, `choice_free`, `top_leaves`, `cexpr`, `uses_prime_var`, `lift_strip`, `front.goose:2589` `has_temporal_top`) all chase `N_DEF`/`N_APPLY` without cycle guards.
4. **Hidden mutual-recursion mask soundness bug** (`front.goose:2469-2513`): `read_mask`/`prime_mask` memoize `vm_zero()` on recursive back-edges, under-approximating variable masks for `F <-> G` (unsound for POR & `ga()` guard classification).
5. **Missing fallback & runtime depth cap** (`auto.goose:862-864,1102,1160-1167`, `interp.goose:331-339`, `tlc.goose:89-97`): `auto.goose` only falls back on `gcode == 4` (not crash codes or Tier-2 runtime `rcode == 4` `shape_escape`), caches non-clean `--prove` failures inconsistently, and `interp`/`tlc` lack `MAX_EVAL_DEPTH`.

### Minimal Rock-Solid Fix (`~110` Pure Goose LOC, `0` C++)
- **`tools/tla/front.goose`**: Balanced `pdep` parens + `LOCAL RECURSIVE` in `parse_module()`; single post-resolution **Tarjan/DFS SCC pass `mark_recursive_defs()`** over `defs[]` (`N_DEF`/`N_APPLY`) marking `Def.is_rec = true` on every direct, mutual, `INSTANCE`, or `LET` cycle; 2-pass SCC fixpoint for `read_mask`/`prime_mask`; guard `has_temporal_top()`.
- **`tools/tla/tla2goose.goose`**: `goutline_apply()` (`:488-565`) already emits `recursive fn ap<f>` for direct & mutual recursion once `is_rec == true`; in `ga()` (`:2767-2779`), fall through to `gx(n, env)` (`:2871`) for pure recursive state guards (`!vm_any(prime_mask(d.body))` and all read vars assigned in `Init`), else `fail_unsupported(..., exit 4)`; add `MAX_INLINE_DEPTH = 48` + active-def stack across `gxcore`/`ga`/`lift_emit_*`/`sexpr`/`cexpr` and a cycle-safe `deref_def(n)` helper replacing raw `N_DEF` loops.
- **`tools/tla/{auto,interp,tlc}.goose`**: Clean fallback to `tlc` on `gcode == 4`, compiler crash, or Tier-2 runtime `rcode == 4`; never cache crashes in `tla_prove1`; add `MAX_EVAL_DEPTH = 1024` clean error in `interp`/`tlc`.

---

## 2. 5-Pillar TLA+ Hardening (`CP-165` VOPR + `CP-167` Verification/`#sm`/`--unslop`)

- **4-Way Differential VOPR Fuzzer (`test/tla_vopr_fuzz.goose`, `CP-165` in `47B`)**: Swarm-gated grammar generator (`stdlib/sim.goose`) over 10 corporate feature bits (`RECURSIVE` direct/mutual/guard/4-arg, `LET RECURSIVE`, `CHOOSE`, `INSTANCE WITH`, `LAMBDA`/HO, `SYMMETRY`+`VIEW`, `EXCEPT @`, `i64`/`--int32`, `ENABLED`/`WF`/`SF`), asserting `tlc --exact` === `tla2goose --tier 1` === `tla2goose --tier 2` === `tla-auto` (cold & warm CAS) + zero overflows + `sim::sometimes` coverage + `sim::shrink_ops_ddmin` 5-line auto-reproducers.
- **`#sm::machine` Strictly on `AutoPlanState` (`CP-167` in `48A`)**: Model `auto.goose`'s 18-flag tier-escalation & cache-publish planner as a pure Axiom A3 `#sm::machine` verified exhaustively via `sm::flow_harness_bfs` (proving strict acyclicity/termination, zero unsound cache writes on timeout/crash/truncation, and GPU exit-12 preservation). **Never** force `#sm::machine` onto `vals.goose`/`engine.goose`/`front.goose`/`tla2goose.goose` hot loops.
- **Z3/BCE Contracts & `--unslop` Gate (`CP-167` in `48A`)**: `requires`/`ensures` on `vals.goose` (`rt_*`, `VMask`, `set_pos`/`fun_at`) + `sealed struct PackLayout invariant` & `shard_pack_par` bijectivity in `engine.goose` + `@verify_only` post-resolution SCC check in `front.goose`; deduplicate `json_escape_into`/`find_sub`/raw BLAKE3 framing (`auto.goose:931,1033`) and gate `tools/tla/` + `packages/gfork_tla/` under `goose check --unslop`.

---

## 3. High-ROI Performance Harvest (`CP-165` TLA+ & `CP-166` Phases 43–46, `0` C++)

| Target (`file:line`) | Root Bottleneck | Fix & Expected Gain | Fold |
| :--- | :--- | :--- | :---: |
| `tools/tla/auto.goose:357-405,693-731` | Whole-dir `.tla` scan (10 MB+ on corporate dirs!) + scalar `find_sub` + re-hashing 190 KiB runtime on every hit | BFS-only `EXTENDS`/`INSTANCE` closure + `find_bytes` + local stat-memo (`10–200×` warm hits!) | `47B` |
| `tools/tla/auto.goose:895-920`, `packages/gfork_tla/core.goose:335-387` | Burns 2,000 ms `tlc` budget before checking warm `tla_bin`; 3-hop spawn before CAS hit | Check `tla_verdict1` -> warm `tla_bin` first; 0-hop CAS check in `gfork_tla/core.goose` (`<2 ms` hit!) | `47B` |
| `tools/tla/engine.goose:282-313` | `SYMMETRY` memo disables at `5! = 120 >= 32`; calls `fun_at` on non-`V_MVAL` nodes | Guard `vk(v) == V_MVAL` + 64K direct-mapped `(v, pi) -> u64` cache (`3–10×` 5-node specs!) | `47B` |
| `tools/tla/engine.goose:637-685,408-420,542-553` | `--exact` AMAC double-packs/double-probes; seen-table resize allocates `old` copy (3.25× RSS) | Single-probe AMAC returning `out_slot[bi]` (`1.35–1.7×`) + 1-pass `t -> nt` rehash (`-35%` RSS) | `47B` |
| `tools/tla/vals.goose:166-184,238-372`, `front.goose:473-482` | `mk_fun` $O(N^2)$ sort; branchy `fun_with`; word-by-word copies; $O(N^2)$ `name_id` scan | Branchless `select()`, bulk `words.append`, `n > 32` sort fallback (`1.2–2.5×`), hash-indexed `name_id` | `47B` |
| `tools/replay.goose:276-282,314,576-608` | Unbounded duplicate `seen_raw` → $O(N_{\text{ops}} \times \text{Buf})$ leak audit; linear `classify_field` | `dictionary<u64, u8>` `seen_raw` dedup + 64-bit first-byte rule bloom mask (`10–100×` PII-dense replays!) | `47B` |
| `stdlib/sim.goose:254-266,292-296` | Linear `probe_intern` scan + `str()` alloc in `fault_loc` on every VOPR step | Open-addressed probe hash + direct `(file, line)` hash (`3–8×` VOPR speedup!) | `47B` |
| `packages/gfork_sm/verify.goose:32-124,493-588` | $O(S \times F \times N)$ scan over all `decl_notes()` during `#run` | 1-pass `#secret`/`#pii` prefilter (`10–30×` faster `#run` comptime!) | `47B` |
| `tools/upgrade_check.goose:345-351,1308-1314`, `stdlib/cas.goose:105-127` | $O(N^2)$ `snap_find`; uncached Z3 `#migrate`; double NTFS syscall in `cas::get`/`put` | Dict `snap_find` + CAS `upg_mig1` (`5–100×`); 1-syscall `read_file` + lazy `make_dirs` (`1.4–2×` NTFS!) | `47B` |

---

## 4. Universal BLAKE3 CAS Store (`goose store init` — `CP-166` in `47B`, Frontier in `48A`/`48C`/`49B`)

### Five Soundness & Portability Holes Fixed by Construction
1. **`TLA_LIBRARY` omission** (`auto.goose:696-705` vs `front.goose:2657`) → fixed via exact BFS closure over `spec_dir` → `--lib` → `TLA_LIBRARY`.
2. **`PATH`-resolved `"BIN:goose\0"` & `mtime_ns`/path poisoning** (`auto.goose:332-347,724-752`) → fixed via pure **content BLAKE3** of tools/inputs accelerated locally by an unhashed `(size, mtime_ns) -> blake3` stat-memo (`local/stat.idx`, `<5 µs` warm).
3. **Whole-dir carpet-bombing** → fixed by hashing ONLY transitive referenced modules sorted by logical module name (never filesystem path!).
4. **Uncached `FAIL`/override/audit/non-TLA+ runs** → fixed via canonical **`gfork.receipt.v1`** JSON caching both `PASS` & `FAIL` (plus counterexample trace, stats, coverage), re-rendering `text`/`json`/`sarif`/`md` on hit in `<1 ms`.
5. **No explicit workspace/external-corpus store** → fixed via `goose store init` + upward `.gfork/store.v1` auto-discovery.

### Unified `.gfork/` Store Layout & Discovery (100% Byte-Compatible `cas.v2`)
```
<root>/.gfork/
├── store.v1                # {"schema":"gfork.store.v1","hash":"blake3-256",...}
├── .gitignore              # "*\n" (zero pollution of external corporate git repos!)
├── cas/<aa>/<hex>[.<ext>]  # Flat 256-sharded immutable BLAKE3-256 blobs (1 syscall, 100% lock-free parallel CI!)
├── local/stat.idx          # Unhashed local (size, mtime_ns) -> content_blake3 accelerator
├── tmp/                    # Atomic staging + materialized `tla_rt/<rt_hex>/`
└── mem/                    # (Phase 49 opt-in ONLY: GforkCore agent memory & codebase search DB)
```
- **Discovery Order** (shared 20-line helper in `src/cas.h` + `stdlib/cas.goose`, `<50 µs` NTFS / `<5 µs` ext4, zero error/pollution if absent): `GFORK_STORE` → `GOOSE_CAS_DIR` → nearest ancestor `.gfork/store.v1` walking up from `dir(target_file)` (supporting external corporate specs anywhere on disk!) then `cwd` → `$GOOSE_HOME/cas` → `~/.goose/cas`.
- **CLI (`tools/store.goose` via `~15` C++ LOC passthrough in `src/main.cpp`)**: `goose store init [dir] [--global]`, `goose store status [--json]`, `goose store verify [--fix]`, `goose store gc [--max-bytes 2G] [--max-age-days 30]`.
- **Cross-Pillar Frontier Compounding**:
  - **`47B`**: Instant `<1–5 ms` incremental hits for `tla-auto` / `goose tla`, `goose check --verdict/--unslop`, `upgrade-check` (`upg_mig1`/`upg_chk1`), `verify_claims` (`claims_ok1`), and `replay` scrub-rule tables (`replay_rules1` — **NEVER** raw unscrubbed PII/WAL!).
  - **`48A` (`CP-167`)**: **`.note.gfork.cert`** signs the BLAKE3 Merkle root over Tier-2 `gfork.receipt.v1` entries (TLA+ + BCE/Z3 + VOPR + `upgrade_check`), AND **`tla_sts1`** caches Zstd-compressed packed `sts` + `vh` (`<= 256 MiB` cap) keyed by `H_graph` so adding/editing 1 invariant on a 5M-state corporate spec runs a `<100 ms` parallel scan with **0 BFS re-exploration**!
  - **`48C`**: `evolve_loop` / `tools/tune.goose` memoizes deterministic external-oracle & `--verdict=full` candidate evaluations under `opt_eval1` for free!
  - **`49A/49B`**: `gfork_mem` mounts its `GforkCore` DB directly at `.gfork/mem/core.gfc` (one dotdir!) and reads Tier-1/Tier-2 `.gfork/cas/` `gfork.receipt.v1` entries as `TrustTier.VerifierProved` nodes (`<1 µs` proof lookup, zero agent hallucination!).

---

## 5. 98/2 Deterministic TLA+ Review, Day-0 Onboarding & Minimal Cross-Agent Skill (`CP-168a` in `47B` + `CP-168b` in `48A`)

*Distilled from the 38.3 KB `tla-review-before-push` corporate review skill (`mvolkau-red/af6b5e06f5d3b3e87c6e52fa50e9a021`): moves ~85–90% of checks (~98% of compute/tokens) into deterministic Gfork tooling for BOTH internal specs (`docs/design/*.tla`) and external corporate repos, leaving a ~48-line (`~2.1 KB`, `16–18×` smaller) cross-agent skill for irreducible Tier-C prose semantics!*

### Live Blind Spots Closed
1. **Disconnected Goldmine (`src/tu_z3.cpp:657-714,806-822`)**: Already proves Z3 `tautology`, pairwise `subsumed_by`, and `init_unsat_core`, yet `packages/gfork_tla/audit.goose` never calls `prove_spec` (`core.goose:527`)! Wire into `review`/`audit` (`47B`) and extend `:700-715` to full-conjunction subsumption $\bigwedge_{j \neq k} I_j \implies I_k$ (`~15` C++ in `48A`).
2. **Oracle-vs-Model Mutation Blindness (`tools/tla/audit_ops.goose:1066-1164`)**: `mark_protected_defs()` shields every operator referenced by invariants and mutates only `act_nodes` with 4 mutators + a 32-mutant sample cap. Separate **oracle roots** (`invariants[]`/`props[]`/`sometimes_defs[]`) from **model operators** (actions, `Init`, guards, derived/result ops) and expand to a complete 8–10 op **Rule × Operator Grid** (`DropConjunct`, `ConstTrue`/`ConstFalse`, `ShiftBound`, `NegateRel`, `NegateLit`, `DropIfBranch`, `DropSetOp`, `SwapSameTypeVar`, `UpdateToUnchanged`, `PartialActionRetain`, `UnchangedHavoc` over exact `sts`) with `0` silently skipped cells.
3. **Quantified Vacuity Blind Spot (`audit_ops.goose:466-495`)**: `collect_implications_and_foralls_rec()` stops at `N_FORALL`; recurse through `N_AND`/`N_FORALL`/`N_IMPLIES`/`N_IF` to emit exact negated-premise witness $\exists \Gamma : \Pi \land A$ in 1 BFS pass.
4. **Multi-`.cfg`, Fail-Open & Zero-CAS Gaps (`core.goose:250-279`, `audit.goose:893-919`)**: Replace 1:1 `<stem>.tla`↔`<stem>.cfg` with recursive multi-`.cfg` discovery + transitive `EXTENDS` impact closure + **Mandatory `FULL_CFG` Escalation** (whenever any invariant/property/constraint is removed/edited/weakened or a constant shrinks); fail closed on non-equiv survivors/regressions (`mutants_survived` in `--base`!); cache per-cell mutant receipts in `.gfork/cas` (`tla_mut1`).

### 98/2 Two-Command DX + Minimal Skill Contract
- **`goose tla init [--ci auto|github|gitlab|none] [--skill auto|antigravity|cursor|both|none] [--hook pre-push]`**: Bootstraps `.gfork/store.v1` (`CP-166`), discovers nested multi-`.cfg` specs & `lib` dirs, emits a **10-line CI job** (replacing the 190-line Makefile in `docs/gfork_tla_adoption_guide.md`), scaffolds canonical **~48-line `.agents/skills/tla-review/SKILL.md`** (+ `.cursor/skills/` pointer + 2-line `AGENTS.md` hook), and optionally wires `.git/hooks/pre-push` + optional `.gfork/tla.json` for external repo hooks (`trace_doc`, `fault_manifest_globs`, `state_files`, `forbidden_paths`, `generated_hashes`).
- **`goose tla review [base-ref|target...]`** *(0 flags = fail-closed 98/2 default; `<50 ms` warm CAS / `0.5–2.5 s` edited hunk)*:
  - **Wave A (`CP-168a`, `47B`, `~1,020G / 0 C++`)**: Auto target/shared-branch no-op check, multi-`.cfg` BFS + Z3 `prove_spec` tautology/subsumption, diff-scoped 8-op Rule×Op mutation grid (`tla_mut1` CAS) + `FULL_CFG` escalation, quantified vacuity, CRLF/LF flips, stale/0-consumer symbols, forbidden caches, CI/Makefile gate-bypass static scan (`exit 0`, `|| true`, `allow_failure`, `when: manual`, empty `.cfg` globs), `gfork.review.v1` JSON + `<=4 KB` `--format=agent` `semantic_packet`, and **`--finalize <findings.json> [--verify-patch <fix.diff>]`** (hard `HEAD` Pointer Check + Look-Ahead scratch fix verification + canonical copyable GitLab/GitHub 3/4-backtick blocks + fixed 7-tag `Counts:`). Update `docs/gfork_tla_adoption_guide.md` §1–§3 and refresh `docs/agents.md:62` in place (`+0` net lines!).
  - **Wave B (`CP-168b`, `48A`, `~280G / ~15 C++`)**: `<50–100 ms` **zero-BFS Survivor Equivalence Probes** over `CP-167` `tla_sts1` (pure state/param 4-step sound domain inference: `\* @domain` → static call-site binders → `TypeOK`/`.cfg` → fail-closed `PROBE_INCONCLUSIVE`; action step-relation equality $S_{\text{orig}}(s)=S_{\text{mut}}(s)$; `Init` set equality; honest `EQUIVALENT_IN_CFG` vs Z3 `EQUIVALENT_UNBOUNDED`); **Leave-One-Out Invariant Redundancy** guarded by unique-variable coverage $U(I_k)$ with auto-synthesized `PartialActionRetain` mutants; **Size-1 → Size-2 Bound Escalation** + `\* @mutex`; Z3 full-conjunction subsumption (`src/tu_z3.cpp:700-715`).
  - **Minimal Cross-Agent Skill (`.agents/skills/tla-review/SKILL.md`, `~48` lines)**: Step 1 unconditionally runs `goose tla review --format=agent`; Step 2 applies `/ponytails` strictly to Tier-C prose (`semantic_packet` RFC/ADR/Tech-Design fidelity, qualifiers `'established'`/`'committed'`/`'once'`, evidence counts, MR dedup); Step 3 runs `goose tla review --finalize findings.json [--verify-patch fix.diff] --format=review-md` (≤ 3 Look-Ahead passes) and returns verified output verbatim!
