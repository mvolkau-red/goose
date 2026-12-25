# `examples/dmax_superopt` — Living External-Target Superoptimization Check

A continuously evolvable real-world external-target showcase for Gfork's **`CP-159`/`CP-160`/`CP-158`/`CP-166`/`CP-173`/`CP-218`** verified superoptimization stack ([Verified Program Superoptimization Recipe](../../docs/recipes/verified_program_superopt.md) · [Stage 48C Synergy Handoff](../../docs/design/stage48c_synergy_handoff.md)).

## What It Proves (Live Verified on [`dadhi/dmax` PR #212](https://github.com/dadhi/dmax/pull/212))

| Metric (`dadhi/dmax` `e6d26cb` -> PR #212 `f621a5e`) | Baseline | Superoptimized | Verified Delta |
| :--- | ---: | ---: | ---: |
| `dmax.js` source (lines / LF bytes) | `1,933 L` / `119,835 B` | `1,929 L` / `119,004 B` | **`-4 L` / `-831 B`** |
| `dist/dmax.min.js` (raw / `.gz` / `.br`) | `57,946` / `23,842` / `21,602 B` | `57,167` / `23,745` / `21,474 B` | **`-779` / `-97` / `-128 B` br11** (`-295 B` across all 3 dist bundles) |
| V8 Heap allocs (`SaviTest` $\alpha=0.01, n=24$ CRN) | `38.35 MB` | `19.23 MB` | **`-49.84%`** (`24/24` wins, $W=16,834.1$) |
| Chrome 159 `cold-boot-1000` / `signals-fanout-200` | `112.40 ms` / `3.40 ms` | `91.70 ms` / `2.90 ms` | **`-18.4%`** / **`-14.7%`** |
| Correctness bugs caught & fixed | `ROOTS.trig` min crash + `500` `_subs` leak | **`0` crashes, `0` leaked buckets** | Caught by `diff_fuzz.mjs` (`2,400` exprs + leak check) |

## Architecture (2-Stage Noise-Free Search -> Paired CRN `SaviTest`)
1. **Self-Testing Pre-Flight (`CP-218`)**: `gfork_opt::superopt_self_test()` (5 planted faults) + `gfork_evolve::ratchet_self_test()` (6 planted faults).
2. **Noise-Free Deterministic Inner Search (`CP-159`/`166`)**: Pure-Goose `QdArchive` (`csr::CsrBytes`) + `RffSurrogate` + `Exp3Hedge` + `AnnealState` + `TabuSet` + `.gfork/cas` `opt_eval1` receipt memoization over deterministic `br11 × gz9 × alloc_b` objectives via `CP-158` timeout-safe `proc::spawn_ex` / `read_line_timeout` / `kill_tree`.
3. **Paired CRN Certification + Differential Fuzzing**: Alternating paired CRN `SaviTest` ($\alpha=0.01, n=24$) + `CP-160` JS structural cosine & Myers line diff + `diff_fuzz.mjs` (`2,400` randomized `tryFastFn` evaluations, `_subs` leak check, null-prototype safety, `500` `toName` checks).

## Running

```powershell
# 1. Fast self-contained CI check (<100 ms, no Node or dmax checkout required):
goose run examples/dmax_superopt/dmax_superopt.goose -- --offline-check

# 2. Live evolution campaign against a local `dadhi/dmax` checkout:
goose run examples/dmax_superopt/dmax_superopt.goose -- --dmax-root=/path/to/dmax --steps=48

# 3. Standalone differential fuzzer & retained-heap leak oracle against a candidate `dmax`:
node examples/dmax_superopt/diff_fuzz.mjs --dmax-root=/path/to/dmax --base-ref=origin/main
```

> **Evolution Roadmap (`Stage 48C` → `Phase 49`)**: Keep this example green as a living real-world regression & evolution check as `tools/tune.goose --mode=rewrite`, `egraph::saturate_par_with`, `visual_vopr.goose` (for unseen `dm-style.js` Blind-OOD `Task Set B`), and `49B` `gfork_mem` `opt_eval1` receipts evolve!
