---
name: tla-review
description: 98/2 deterministic TLA+ pre-push & MR review workflow backed by `goose tla review`. Always run the deterministic engine first, review only irreducible Tier-C prose/spec semantics, then finalize with hard HEAD pointer & scratch patch verification.
---

# TLA+ Pre-Push & MR Review (98/2 Deterministic Skill)

- **Use when**: reviewing, auditing, or gating `.tla`/`.cfg` specs prior to push or merge via `goose tla review`.
- **Do NOT use when**: editing non-TLA+ application code or writing initial exploratory sketches before any `.tla` spec exists.

Move 98% of verification compute into deterministic Gfork tooling (`goose tla review`); spend agent tokens **only** on irreducible Tier-C prose and design semantics.

## Step 1 — Run the Deterministic Engine First (Unconditional)

Run immediately (zero extra flags needed for fail-closed default):

```bash
goose tla review --format=agent
```

This single command deterministically handles:
- Merge-base resolution & shared-branch/merge-only no-op skip (`SKIP_NOOP`).
- Recursive multi-`.cfg` discovery, transitive `EXTENDS` impact closure, and mandatory `FULL_CFG` escalation (when invariants/properties/constraints weaken or constants shrink).
- Exact BFS, dead-action & `@sometimes` reachability, quantified vacuity ($\exists \Gamma : \Pi \land A$), and unbounded Z3 `prove_spec` (`tautology`/`subsumed_by`/`init_unsat_core`).
- Diff-scoped 8-op Rule×Op AST mutation grid cached per cell in `.gfork/cas` (`tla_mut1`, `<50 ms` warm, `0` silently skipped cells).
- Diff & CI-gate hygiene: CRLF/LF flips, stale/0-consumer symbols, forbidden committed caches, and CI/Makefile gate bypasses (`exit 0`, `|| true`, `allow_failure`, `when: manual`, empty `.cfg` globs).

**Rule**: Do **not** manually re-run `tlc` or re-derive checks already reported in the `<=4 KB` `semantic_packet`. If `verdict` is `SKIP_NOOP`, report the skip and stop.

## Step 2 — Tier-C Prose & Design Semantics (Apply `/ponytails` to the 2%)

Using `semantic_packet` (and only the linked RFC/ADR/Tech-Design/MR docs if present):
1. **Spec-to-Prose Fidelity**: Check whether changed actions/invariants faithfully model the documented protocol/ADR rather than silently weakening it.
2. **Qualifier Precision**: Flag overstated prose or comment qualifiers (`"established"`, `"committed"`, `"once"`, `"atomic"`, `"linearizable"`) unsupported by the formal guards/invariants.
3. **Evidence & MR Dedup**: Confirm any claimed state/mutant/evidence counts match `semantic_packet` and avoid duplicating already-open MR review comments.
4. Emit `findings.json` (`[{"severity":"BLOCKER|HIGH|MED|LOW|NIT|INFO","tag":"...","file":"path","line":12,"sha7":"<head_sha7>","title":"...","detail":"..."}]`) merging deterministic findings + Tier-C findings, and an optional `fix.diff` if proposing concrete fixes.

## Step 3 — Fail-Closed Finalize & Look-Ahead Verification (Max 3 Passes)

```bash
goose tla review --finalize findings.json --format=review-md
# With a concrete fix patch:
goose tla review --finalize findings.json --verify-patch fix.diff --format=review-md
```

- `--finalize` enforces the hard **`HEAD` Pointer Check** (`file:line (sha7)` must exist at live `HEAD`), verifies `fix.diff` in an isolated scratch copy (`0` regressions), and formats copyable 3/4-backtick GitLab/GitHub blocks with fixed 7-tag `Counts:`.
- If `--finalize` exits non-zero, correct invalid pointers or patch regressions and re-run (**at most 3 passes**). Return the verified `--format=review-md` output verbatim.
