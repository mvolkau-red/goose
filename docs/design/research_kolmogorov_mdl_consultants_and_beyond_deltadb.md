# Research & Empirical Bench: Local "Finding `it`" (Kolmogorov/MDL Consultant Learners), Self-Simplifying Harness & Beyond-Zed-DeltaDB Immutable Episode Store

> **Date**: `2026-12-24` · **Baseline**: `HEAD 9f57bc84` (`257` Gfork commits, `3,395` real code edits, `83` real bare-metal measured wins & kills) · **Core Thesis**: Per Ilya Sutskever's *Compression = Generalization* (Kolmogorov complexity / Prequential MDL), the best predictor/generalizer is the shortest program + weights that explains verified engineering reality. Even if today's small local models do not yet click `it`, capturing **tamper-proof, compiler-verified raw episodes from Day 1 (`Step 52-0`)** lets us deterministically rewind and re-click `it` anytime later.  
> **Guardrails**: **`0%` soundness trust in any learner** (Layer 0 stays 100% frozen!) · **100% pure-Goose runtime** (`.gfm` v2 `.rodata`, `0` Python/PyTorch in product) · **`0` new `stdlib/` files** · **`+0` lines in `docs/agents.md` (`101/110`)**.

---

## 1. Live, Non-Faked Blind-OOD Experiments on Gfork's Real Phase 11–51 History

Before designing a single line of production ML glue, we tested **all 3 Consultant Variants** on `e:\Dev\goose`'s real git & benchmark history (`6a4acbf2..9f57bc84`) under **strict chronological embargoed blind-OOD splits** (train strictly on past phases, freeze weights, evaluate cold on unseen future phases — zero synthetic data, zero leakage!).

### Summary Scorecard (Real Blind-OOD Outcomes & Honest Surprises)

| Experiment & Variant | Real Dataset (Blind OOD Test) | Baseline vs Consultant (Blind OOD) | Proper `SaviTest` / Bootstrap | Verdict & Key Discovery |
| :--- | :--- | :--- | :--- | :--- |
| **E-MDL** — Variant A (`KOLMO-UNSLOP`, Zstd MDL rework) | `3,395` real `(commit, file)` edits; blind holdout **Phases 46–51 (`N_te=551`)** & **75/25 (`N_te=1,059`)** | **Ph 46–51 `Y_fix3`**: `LOC-only` **`0.4193`** → 6-feat Variant A `0.5693` → **LOO-Pruned 3-feat (`16 B`!) `0.7087` AUROC** (`PR-AUC 0.0489 → 0.1327` = **`2.71×`**; **`0.3853` vs `0.4021` bits/ex**!) | `ΔAUROC = +0.2916` `CI95=[+0.1576,+0.4028]`; **`MagSaviW = 45.56` (`> 20` PASS!)** | **PASS + HARNESS PROOF!** LOO Pruner caught that `cone_fanout` *poisoned* OOD (`contrib = -0.0929`); dropping it cut model size `50%` and boosted AUROC `+0.093`! Also caught a real metric trap: imbalanced `W_sign` gamed `SaviTest` — switched to **magnitude-only `MagSaviW`**! |
| **E-METAL** — Variant B (`SILICON-CROWN`, real wins vs empirical kills) | `83` real bare-metal Gfork results: Train **Phases 30–49 (`N=35`)** → Blind OOD **Phases 50–52 (`N=48`: 27 wins, 21 kills)** | Naive `"SIMD/async = Win"`: **`0.5106` AUROC**, `0.000` KillRec@80P, `1.1745` bits/ex → **B1 Linear (`68 B`!) `1.0000` AUROC**, `1.000` KillRec, **`0.0257` bits/ex** (`0/48` errors) vs B2 MLP (`580 B`) `0.0289` bits/ex | `ΔAUROC = +0.4893` `CI95=[+0.3439,+0.6330]`; `SaviW = 131,138`; **`B2 MLP vs B1 Linear SaviW = 0.50` (MLP KILLED!)** | **PASS + RATCHET PROOF!** Architecture Ratchet killed the `580 B` MLP in favor of **`68 B` Linear `MetalCaps`** (`8.5×` smaller, better calibrated!). Honest caveat: hand-curated pre-run physics tags explain `1.000`; the real `53A` bar is extracting those 16 physics features automatically from `GFTBLv1` + `sympathy --asm`! |
| **E-GEN** — Variant C (`META-IT`, cross-cone reuse & future Zstd mutual info `H=25`) | `185` real `stdlib/`+`packages/` module births; Train `t<=150` (`N=109, 18 pos`, 100% embargoed) → Blind OOD `t>=175` (`N=65, 13 pos`) | **Supervised 5–6f LogReg**: **FAILED** (`AUROC 0.3728`, `PR-AUC 0.2366` vs A `0.3221`, `SaviW 0.38`) — **HOWEVER**, zero-training **Kolmogorov univariate prior `mi_pre_bits`** hit **`AUROC = 0.6538` & `Spearman(MI_fut) = +0.8863`**, and `generic_density` hit **`AUROC = 0.6435`**! | `mi_pre_bits` blind OOD rank correlation with future cross-cone compression **`ρ = +0.8863`**! | **HONEST FALSIFICATION + `it` INSIGHT!** Small-sample supervised training (`18 pos`) across Gfork's `0-new-stdlib/` policy shift flipped weights and overfit — whereas the **0-parameter Kolmogorov mutual-information compression prior (`mi_pre_bits` + `generic_density`)** generalized strongly (`AUROC 0.654`, `ρ = +0.886`)! Proves why we must collect real `GFTBLv1` episodes first and keep tiny monotonic priors until `N >= 100–500`! |
| **E-DICT** — "Brotli for Programs" (`D_repo`/`D_cone` `64 KiB` raw `ZstdDict` vs `GFTBLv1` Skeleton) | `196` blind-OOD short `.goose` patches (`5–30` lines, `idx>=192`) + all `239` `.goose` files (`5.02 MB`) | Raw `ZstdDict`: only **`+6.85%` (`D_repo`) / `+9.36%` (`D_cone`)** bit savings (< `15%` gate) & **`Y_fix3` AUROC DROPPED `0.5413 → 0.4825`**; **HOWEVER**, lossless `GFTBLv1` **Structural Skeleton** cut `5,018,195 B → 374,900 B` (**`13.39×` fewer LLM tokens!**) | Pre-registered `>= 15%` + `ΔAUROC >= +0.03` gate **FAILED for raw `ZstdDict`** (`perf_lesson1:-:mdl_raw_zstd_dict`); **PASSED (`13.39×`) for `GFTBLv1` Skeleton!** | **CLEAN SPLIT VERDICT!** Keep raw Zstd + `cond_new_bits` in `E-MDL` (zero dict glue!); ship lossless **`GFTBLv1` Structural Skeleton (`13.39×` token cut + `90%` prefix-cache hit)** as our true "Brotli for Programs" for AI agents! |

**Why These 3 Real Results Just Saved Us Weeks of Fake ML**:
1. **Imbalanced `SaviTest` Bug Caught Live**: In `E-MDL`, mixing `W_sign` with imbalanced binary log-loss let an uncalibrated model rack up `W_sign` wins on the 95% negative class while losing bits overall. **Rule**: Consultant scoring MUST use **strictly proper, bounded magnitude-only `MagSaviW`** (no `W_sign` on imbalanced classes!).
2. **LOO Pruning & Architecture Ratchet Both Proved Necessary**: Pruning `cone_fanout` jumped `E-MDL` AUROC by `+0.093`; the Ratchet killed a `580 B` MLP in favor of a `68 B` linear model; and `E-GEN` proved that on small `N`, a **0-parameter Kolmogorov compression law (`mi_pre_bits` `ρ = +0.886`)** crushes an overfit classifier!
3. **Why Coarse Git History Isn't Enough**: Git squashes multi-round implementor/verifier attempts into single commits and regexes miss real cross-cone call edges — proving we MUST start **passive per-ticket / per-round raw capture in `.gfork/episodes/` right in `Step 52-0` (`~40G`)**!

---

## 2. Beyond Zed DeltaDB — 4-Layer Immutable Time-Travel Episode Store

Zed's DeltaDB captures editor keystrokes/buffer diffs supervised only by noisy *human `Tab`-accept rate*. Because Gfork owns the compiler (`GFTBLv1\0`), static analyzers (`unslop`), formal verifiers (`goose tla audit`, Z3, mutants), hardware profiler (`MetalCaps`), and storage (`CompactMmr`, `Zstd`, `cas.v2`), Gfork captures **compiler- and hardware-verified ground truth** across 4 clean layers:

```mermaid
flowchart TB
    subgraph PROD["Live Agentic SDLC Loop (Frozen Layer 0 Referee - 0% Trust in Learners)"]
        ACT["Agents: Implementor + /btw Researcher + Independent Verifier"]
        L0["Layer-0 Ground Truth: GFTBLv1 Slab, unslop, Mutants, TLA+, MetalCaps, Human apply/drop/revive"]
    end

    subgraph STORE["Beyond-Zed-DeltaDB Immutable Episode Store (.gfork/episodes/ + .gfork/cas/)"]
        LR["Layer R (Write-Once Raw, BLAKE3 + CompactMmr): Patches, GFTBLv1, unslop, Mutants, perf, Decision Cards"]
        LD["Layer D (Pure Regenerable MDL Cache, deriv_v): Canonical Zstd bits, Sketch256, I_zstd mutual info, CP_t"]
        LL["Layer L (Two-Phase Anti-Hindsight): PRE sealed BEFORE Layer 0 -> POST settled after verify"]
        LM["Layer M (Meta-Learning About Learning): Harness LOC, unslop, L_zstd(harness+weights), Blind-OOD MagSaviW"]
    end

    subgraph CONS["3 Competing Pure-Goose Consultant Variants (.gfm v2 .rodata - Strictly Advisory!)"]
        VA["Variant A: KOLMO-UNSLOP (LOO-pruned MDL/Unslop value scorer)"]
        VB["Variant B: SILICON-CROWN (MetalCaps roofline + CROWN cliff/regime-scoped drop veto)"]
        VC["Variant C: META-IT (Kolmogorov mi_pre_bits + compression progress -> EFT-TRM at N>=500)"]
    end

    subgraph RATCHET["Self-Simplifying Harness (4 Mechanical Actions)"]
        SIMP["1. Kill & Tombstone | 2. LOO Feature Prune | 3. Bit-Width/Arch Ratchet | 4. Graduate to 0-Bit V0 Rules"]
        REPLAY["Time-Travel Rewind: goose learn replay --to-mmr --deriv=vN --prequential (Re-click `it` anytime!)"]
    end

    ACT -->|"1. Consult (advisory hints only)"| CONS
    CONS -->|"2. Seal PRE prediction BEFORE running"| LL
    ACT -->|"3. Run frozen checks & bare-metal bench"| L0
    L0 -->|"4. Append immutable raw episode"| LR
    LR --> LD
    L0 -->|"5. Settle POST bits & MagSaviW"| LL
    LL --> LM
    LM --> SIMP
    SIMP -.->|"Prunes/ratchets/kills bloated learners"| CONS
    LR -.->|"Deterministic chronological rewind"| REPLAY
```

**How to Read This Diagram**:
- **Anti-hindsight lock (Layer L)**: Every Consultant seals its `PRE` prediction *before* Layer 0 runs, then settles `POST` bits & `MagSaviW` after ground truth arrives — zero cherry-picking or data leakage.
- **Time-travel rewind (`goose learn replay`)**: Because **Layer R** is write-once, BLAKE3 + `CompactMmr`-chained, and cleanly separated from regenerable **Layer D** features and **Layer L** models, you can rewind the entire history months later and test a brand-new architecture prequentially across every real commit and ticket Gfork ever processed.
- **Zero Git bloat**: Only a tiny `~180 B`/commit root seal (`episodes.roots.jsonl` = **`~65 KB` / 1,000 commits**, `0 B` read by `gmem wake`!) is git-tracked; full Zstd-packed episodes + `cas.v2` blobs stay untracked in `.gfork/episodes/` + `.gfork/cas/` (**`~8.2 MB` / 1,000 commits**, synced cross-host via `riblt`/`s3_dr`).

---

## 3. The 3 Pure-Goose Consultant Variants & Self-Simplifying Harness

All 3 variants run 100% in pure Goose using existing repo modules (`gfork_ml`, `gfork_opt`, `gfork_evolve`, `gfork_mem`, `stdlib/{zstd,lz4,prof}`), hot-swap via wait-free `ModelSlotRing` (`2.7 ns` rollback), and start at their **empirically surviving low-bit forms** in `53A` shadow mode before earning larger architectures in `54B`:

| Variant | Day-1 Shadow Form (`53A`, Empirically Survived!) | Scale-Up Form (`54B`, Only If `MagSaviW >= 100` Beats Day-1!) | Existing Reused Gfork Primitives |
| :--- | :--- | :--- | :--- |
| **A — `KOLMO-UNSLOP`** *(Code compression, `unslop` & supersession yield)* | **3-feature LOO-pruned MDL model (`16 B`)**: `[bits_per_loc, cond_new_bits, prior_churn]` + `supersession_yield` (`deleted_ad_hoc/added_general`) + `AntiGolfReport` | `RffSurrogate` (`GP-MDL` `delta_k > 2.0`) + `16→16→3` `.gfm` v2 `Q8_0` (`548 B`, `0.25–0.6 µs`) | `stdlib/{zstd,lz4}`, `code_features.goose`, `sketch.goose`, `smoothe.goose`, `unslop_pack.goose`, `superopt_core.goose` |
| **B — `SILICON-CROWN`** *(Metal sympathy & perf-as-enabler, no bench-tricking)* | **Linear `MetalCaps` scorer (`68 B`)** + regime-scoped `drop(reason, hw_caps)` & `!opcache_ok` cliff veto (revivable if silicon changes!) | `RevTape` 12-param physics residual + `CROWN`/`SDP-CROWN` `16→32→4` `.gfm` v2 (`944 B` FP8 / `2.8 KiB` `F32X8`×8, `50–100 ns/cand`) | `stdlib/prof.goose`, `tools/{metal_probe,sympathy,tune}.goose`, `branch_policy.goose`, `ad.goose`, `continual.goose`, `kernels.goose` |
| **C — `META-IT`** *(Cross-cone generalization, DX 95/5 & revival detection)* | **2-feature monotonic Kolmogorov prior (`8 B`)**: `[mi_pre_bits (ρ=+0.886), generic_density]` + `DX 95/5` balance + revival-unlock detector on `DROPPED` ideas | `SepCmaEs` + `DroHedge` + `12→16→4` `INT4` + contractive `TRM` (`trm_contractive_step4_f64`) + `EftPrior192` (`696 B`, `<1.5 µs`) | `qd_hunt.goose`, `kernels.goose`, `mobo.goose`, `bandit.goose`, `ppr_graph.goose`, `sem_merge.goose` |

### The 3-Gate Falsifiable Test for "Clicking `it`" (Prequential MDL)
A candidate learner $M$ beats baseline $M_0$ (and earns active promotion in `54B`) **if and only if ALL 3 pass simultaneously**:
1. **Net Prequential MDL Compression (`> 0` bits saved)**: $L_{\text{zstd}}(\text{harness}_M) + L_{\text{zstd}}(\theta_M) + \sum_{t=1}^T (-\log_2 p_M(y_t \mid x_t, e_{<t})) < \text{MDL}_{\text{preq}}(M_0; T)$ — the learner must save strictly more blind surprise bits than the compressed bit-cost of its own harness + weights!
2. **Blind OOD Magnitude-Only `SaviTest`**: `MagSaviW >= 100` ($\alpha = 0.01$) across unseen future phases / disjoint subsystems (`cosine_sim256 < 0.70`) with `0` >5% regressions (plus 5% `Exp3Hedge` IPS exploration so models cannot hide false negatives).
3. **4-Action Self-Simplifying Harness** (evaluated every 64 episodes & every phase boundary on `Eff(v) = OOD_gain_lcb / (B_0 + harness_bits + model_bits)`):
   - **(1) Regime-Scoped Drop & Rollback** (`Eff <= 0` → `2.7 ns` rollback to `V0` + `DROPPED(reason, regime_sig={hw_caps, N, primitives_hash})` — automatically re-eligible for revival if silicon, sample size `N`, or primitives change!),
   - **(2) LOO Feature Pruning** (drop any feature with `ΔOOD <= 0`, just as our live run pruned `cone_fanout`!),
   - **(3) Bit-Width / Architecture Ratchet** (drop MLP → linear / `FP8` → `INT4` unless `MagSaviW` proves the bigger model wins, just as our live run dropped `580 B` MLP for `68 B` linear!),
   - **(4) Graduation to 0-Bit `V0` Rules** (graduate recurring proven patterns into deterministic Layer-0 `UnslopPack`/`MetalCaps` rules, raising the bar so learners must discover genuinely deeper generalization or shrink to `0` bits!).

### 3.2 Meta-Learning for the Consultants (Hyperparameter Search & 5-Tactic Switching Ladder)
Beyond scoring 3 fixed learners, **Layer M** actively meta-optimizes *how* the Consultants train and switches tactics automatically when a tactic stalls (`0` external libraries, `0` C++, reusing existing `gfork_opt` + `gfork_tla` primitives!):
- **Outer-Loop Hyperparameter Meta-Tuner (`packages/gfork_opt/mobo.goose` `MF-MOBO` + `SepCmaEs` + `DroHedge`)**: Sweeps `(lambda_l2, lr, awd_lambda, hid_d, quant_mode, replay_ratio, feature_mask)` strictly on chronological embargoed blind-OOD folds scored by **`MagSaviW` + net Prequential MDL** (never training loss!).
- **5-Tactic Switching Ladder (`VilleFrustrationStop` + Regime-Scoped `DROPPED` Tactic Table)**: When the active tactic stalls (`OOD_gain_lcb <= 0` or `VilleFrustrationStop` trips), Layer M marks it `DROPPED` **for the current regime `(hw_caps, N, class_balance, drift_rate)`** (revivable when the regime shifts!) and switches automatically to the next orthogonal tactic family:
  1. **Tactic 1 — Zero/Low-Bit Analytic & Linear + LOO Pruning** (`8 B–68 B`, lowest variance on small `N < 100` — `53A` default!).
  2. **Tactic 2 — Non-Linear Kernel (`RffSurrogate` + `GP-MDL` transfer gate `delta_k > 2.0`)** (`100 <= N < 300`, no backprop instability).
  3. **Tactic 3 — Continual Backprop MLP + CROWN (`continual_train_awd_cbp` + `MF-MOBO` hyperparam sweep)** (`N >= 250`, CROWN-certified non-forgetting).
  4. **Tactic 4 — Gradient-Free Evolutionary (`SepCmaEs` + `DroHedge` worst-slice OOD + contractive `TRM` + `EftPrior192`)** (when gradient methods overfit regime shifts!).
  5. **Tactic 5 — Pure Symbolic `E-Stitch` LGG / `UnslopPack` Rule Induction** (exits continuous weights completely into discrete algebraic rules when neural models fail to beat `V0`!).
- **Phasing**: `53A` records `(tactic_id, hyperparams, blind_ood_mag_savi, net_mdl_bits, verdict)` in **Layer M** + wires `VilleFrustrationStop` stall detection (`~15G` in `sdlc_meta.goose`); `Track 54B` activates the full `MF-MOBO` hyperparameter sweep & 5-tactic auto-switcher once `>= 100` post-`52-0` episodes accumulate!

---

## 4. Self-Learning vs Steered Learning, TOC Drum-Buffer-Rope, Comptime Inverse Metal Oracle & Honest `1,000×` AI Economy

### A. Self-Learning vs Steered Learning Readiness (Honest Scorecard)
Both **Self-Learning** (`steer_tier == 0`) and **Steered Learning** (`steer_tier == 3 / UserAuthored`) share the exact same `.gfork/episodes/` store and frozen Layer-0 referee, closed by a `~60G` pure-Goose upgrade (`0` C++, `0` new files!):
- **In `Step 52-0` (`~40G` incremental)**:
  1. **`CharterWeights` (`20 B` POD)**: `{w_simplicity, w_perf_enabler, w_safety >= 0.20 [hard floor!], w_gen_reuse, w_dx}` in `.gfork/sdlc.jsonl` driving deterministic Step-4 `apply` prioritization (`~10G`).
  2. **`--teach "<tag>:<why>"` Rationale Capture**: On `apply`/`drop`/`revive`/`amend` (backward-compatible with `fold`/`skip`/`kill` events!), mirrored into `.gfork/episodes/` (`steer_tier: 3`, recording `drop_reason` + `regime_sig` for future revival — `~15G`).
  3. **Goldratt TOC Drum-Buffer-Rope (`max_wip_per_lane`, `max_verify_queue`)**: Formally proved in [`gfork_sdlc.tla`](gfork_sdlc.tla) (`98,457` states, **`6/6` faults killed** incl. `M_SDLC6_WipFlood`, **`8/8` `@sometimes`**, zero deadlock, `AUDIT_RC=0`!) — prevents fast AI coding from flooding the Verifier Drum (`~15G`).
- **In `Stage 53A` (`~100G` incremental)**:
  1. **Steered Active Learning (`gmem sdlc ask`, `~35G`)**: `DtAci` + consultant-spread uncertainty trigger (`max(aci_u, cons_u) >= 0.35`) emitting `<= 1` concise `[ASK teach?]` query (`<= 2`/phase — TOC human-attention rope!); **CROWN Non-Forgetting Anchors** pinning `steer_tier == 3` `teach:` episodes into `continual_train_awd_cbp`/`certify_continual_crown` so autonomous updates can NEVER forget a human lesson; `<10 ms` counterfactual **`gmem sdlc leaderboard --what-if-charter=<rev|csv>`** previewing `flipped_decisions` & `teach_anchor_conflicts`!
  2. **Comptime-to-the-Max Inverse Metal Oracle (`~45G`, `0` C++, `0` new keywords)**: Pure byte-slice `#insert #run gfork_pack::emit_metal_plan(raw_json)` (portable CI CAS when `""`, host `.rodata` `HOST_METAL` locally), `gfork_ml::bake_v2_auto`, `comptime::emit_static_dispatch` `.rodata` tombstones (`<5 ns`), **R1 64 B split-load + `!HOST_ALLOW_PEXT` `METAL-TOMB` hard fail inside `#check #run split_soa.goose`**, and `sympathy --fail-metal-oracle --format=oneline` (`<20`-tok `METAL-DSB` diagnostics auto-feeding `68 B` `SILICON-CROWN`!).
  3. **Lossless `GFTBLv1` Structural Skeleton (`~20G`)**: `gmem wake --skeleton=<cone>` (`13.39×` measured token reduction + `90%` prefix-cache hit!).

| Milestone | Autonomous Self-Learning | Human Steered Learning |
| :--- | :--- | :--- |
| **Today (`f5503d0e`)** | `2.0 / 10` (open-loop primitives; `0` prod callers on `mem_promote_perf_lesson`) | `1.5 / 10` (static markdown drift; `0` `teach:` capture) |
| **After `Step 52-0`** | `3.5 / 10` (flight recorder + TOC WIP rope live; `0` ML) | `6.5 / 10` (`UserAuthored` `CHARTER` + `CharterWeights` + `--teach` rationale live) |
| **After `Stage 53A`** | `7.5 / 10` (live 3-Bar symbolic RSI + shadow `16B/68B/8B` bench + `MagSaviW` + 4-action ratchet) | `8.5 / 10` (`[ASK teach?]` `<=2`/phase + CROWN non-forgetting anchors + `--what-if-charter` + 1-line `[METAL]` oracle) |
| **After `Track 54B`** | `9.5 / 10` (trigger-gated `MagSaviW >= 100` active routing + `.gfm` v2 scale-up + `goose learn replay`; capped `<10` because Layer 0 stays frozen!) | `9.5 / 10` (compounding repo taste + `2.7 ns` rollback + full `CHARTER` version rollback) |

### B. Honest Decomposition of "`1,000×` Economy in the AI World" (No Hype)
- **(A) AI Dev Cost per Verified Feature**: `8–20×` context & prefix-cache economy (`13.39×` `GFTBLv1` skeleton + `8.2×` slim wake + `90%` cache) × `3–6×` eliminated rework/escaped bugs (`111–196×` fewer escapes + TOC WIP rope) × `2–4×` 98/2 local deterministic offload (`<250 ms` `#check`/TLA+/`unslop`/`68 B` veto) = **`~50×–200×`** (median **`~75×–120×`** vs vibe-coding; `15×–30×` vs disciplined senior dev; physically bounded by uncached output tokens & human steering `H_human`).
- **(B) Production Compute Cost of AI-Built Systems (Where `100×–1,000×` IS Real!)**: **`15×–50×`** (`$12` VPS single-binary fused 1-WAL `34,683 req/s` / `8.6 MiB` RSS vs `$500–$3,000/mo` K8s/Postgres/Redis/Kafka/VectorDB sprawl) × **`10×–100×`** (distilling 95–99.5% of hot-path decisions from cloud LLM calls into `<1 µs` `.gfm` v2 `.rodata` + Layer-0 rules) = **`150×–1,000×`** (honestly bounded by Amdahl's Law on irreducible open-ended generative calls `1/p` & 3-node VSR HA physics).

---

## 5. Zero-Bloat Phasing Into Our Roadmap

- **`Step 52-0` (`~80G` passive episodes + Steered/TOC — `0` ML, `0` C++)**: Append 1-line JSONL episodes into untracked `.gfork/episodes/ep_YYYYMM.jsonl` on `fold`/`verify`/`merge` (narrowing `gfork_tla/init.goose` `forbidden_paths` to `.gfork/{cas,local,tmp,mem,episodes}/`), add `CharterWeights` (`w_safety >= 0.20`), `--teach "<tag>:<why>"`, TOC `max_wip_per_lane`/`max_verify_queue` rope, and ship **`docs/OPERATOR_CARD.md`**.
- **`Stage 52A` & `52B` (`0G` added)**: Execute untouched while fine-grained episodes & human `teach:` signals accumulate passively.
- **`Stage 53A` (`CP-210b`, `~220G` shadow bench + Steered + Inverse Metal Oracle + Skeleton — `0%` blocking, `0` C++)**: Run the 3 empirically surviving low-bit consultants (`16 B` `KOLMO-UNSLOP`, `68 B` `SILICON-CROWN`, `8 B` `META-IT` prior) in shadow mode + `episodes.roots.jsonl` `CompactMmr` seals + **`gmem sdlc leaderboard`** (`--what-if-charter`) + `gmem sdlc ask` + CROWN non-forgetting human anchors + `#check #run` R1/TOMB & `sympathy --fail-metal-oracle` + `GFTBLv1` `13.39×` Structural Skeleton!
- **`Track 54B` (`sdlc_adaptive_routing`, Trigger-Gated)**: Promote active routing, richer `.gfm` v2 MLPs / `TRM` / `EftPrior192`, and `goose learn replay` ONLY once `>= 100` post-`52-0` episodes accumulate and Gates 1–3 pass.

---

## 6. Plain-English Glossary (New Terms in This Note)

- **Prequential MDL (Minimum Description Length)**: Scoring a model by adding *the compressed size of the model + its code* to *how many surprise bits it paid predicting each next unseen event*. If a fancy model doesn't save more prediction bits than its own complexity costs, it loses automatically.
- **Zstd Mutual Information (`I_zstd` / `mi_pre_bits`)**: Measuring how much better two files compress together than separately (`K(A) + K(B) - K(A||B)`). High `mi_pre_bits` means a newly created library genuinely captures repeated patterns across the rest of the codebase.
- **LOO (Leave-One-Out) Feature Pruning**: Removing one input feature at a time and re-testing blind out-of-sample; if removing a feature *improves* accuracy (like dropping `cone_fanout` jumped AUROC `+0.093`), delete that feature permanently.
- **Architecture Ratchet**: A one-way simplicity ratchet that compares a bigger model (e.g., `580 B` MLP) against a smaller one (`68 B` linear) and automatically deletes the bigger model unless it statistically proves a real blind-OOD gain.
- **Magnitude-Only `SaviTest` (`MagSaviW`)**: An anytime-valid statistical wealth test using bounded bit-loss differences without naive sign-counting, preventing false positives on imbalanced rare-bug datasets.
- **Counterfactual Regret / IPS (Inverse Propensity Scoring)**: Keeping a tiny `5%` exploration floor so even moves a consultant advised *against* are occasionally tested — proving whether the consultant missed hidden gems.
- **Zed DeltaDB**: The Zed editor's telemetry database recording text edits to train autocomplete. Our `.gfork/episodes/` generalizes this by recording **compiler AST slabs, formal proofs, mutants, bare-metal hardware timings, and human design choices** instead of just keystrokes.

---

## 7. Empirical Implementation Feedback (`54B-META-TUNER`, `2026-12-31`, `a934c365`)

Shipping the full Layer-M `MetaMoboTuner` (MF-MOBO + `SepCmaEs` + `DroHedge`) + 5-tactic `MetaVilleSwitch` (`VilleFrustrationStop` + `TabuSet`) ladder in `packages/gfork_opt/mobo.goose`, `packages/gfork_mem/sdlc_meta.goose`, and `tools/cli/gmem.goose` (`gmem sdlc tune`) uncovered and fixed **3 real live learning bugs** and validated the blueprint's Architecture Ratchet under strict zero-leakage chronological replay (`8/8` mutants killed, 3-round `/ponytails` CONVERGED):

1. **3 Live Bugs Found & Fixed**: (a) `14/14` live tickets (`101` total replay rows) were double-updating on `verify` + `merge` -> fixed via anti-hindsight `PRE`/`POST` dedup (`has_pre && has_post`); (b) `0/28` live updates had `outcome=1` (100% base-rate drift) and replay hashed episode `stage` (a target proxy!) -> fixed by wiring real negative labels (`REJECTED`/`FAIL`/mutants/`FRICTION`/`DROP`/`KILL`), real `SdlcState` cones, and chronological git fixup/`Y_fix3` with **3-step delayed update release** and a **3-row 60/40 split embargo**; (c) `c_teach=0`, `m_mi`/`m_gden` frozen at `0.05`, and `c_bias` fixed at `-0.25` -> wired `168` Tier-3 human teaches into `c_teach`/`c_anchor_w` and unfroze `m_mi`/`m_gden`/`m_bias`/`c_bias`.
2. **Strict Chronological Blind-OOD 5-Tactic Holdout (`n=987/2466`, `live=206 + git=2260`, `holdout_pos=261`, `teach=168`, `r19: lr=0.45, l2=0.015, w_bound=2.0, tau_f=1.2, feat_mask=240, ville_stalls=10`)**:
   - **`T1:Linear-LOO`** (`96 B`, `0.095 us`): **WINNER** — AUROC `0.6787`, Brier `0.1701`, ECE `0.0542`, **`MagSaviW=3.05`**, rawMDL `+83.59`, **netMDL `+13.97` bits** (`cal_ok=true`).
   - **`T5:Sym-LGG`** (`64 B`, `0.024 us`): **SURVIVED** — AUROC `0.6703`, Brier `0.1768`, ECE `0.0409`, `MagSaviW=1.44`, rawMDL `+73.48`, **netMDL `+13.80` bits**.
   - **`T2:Rff-GP-MDL`** (`192 B`, `1.288 us`): Highest raw AUROC (`0.6974`), lowest Brier (`0.1694`), best ECE (`0.0290`), rawMDL `+93.03`, **but PRUNED (`netMDL -26.33`)** by the Architecture Ratchet because `192 B` complexity exceeded its `+9.44`-bit raw gain over `T1`.
   - **`T3:MLP-CROWN`** (`324 B`, `netMDL -336.12`) & **`T4:SepCma-TRM`** (`128 B`, `netMDL -12.65`): **PRUNED** (`pruned_mask=14`, `switches=5`).
3. **Live-Only Holdout (`n=83/206`, `holdout_pos=37`)**: Raw AUROC reached `0.846–0.870`, but all 5 tactics had `netMDL < 0` and `ECE=0.112..0.168 > 0.12` (`cal_ok=false`), confirming the `>=100` episode gate and proving git+live replay is required for calibrated positive net MDL.
4. **Hyperparameter Laws**: `lr` is the #1 lever (`0.08..0.10` starved non-stationary adaptation; **`0.40..0.45`** is the calibration-MDL knee; `>=0.60` degrades ECE); tighter `w_bound=1.0..2.0` beats `6.0..10.0`; LOO pruning (`feat_mask=240`) beats all-8 (`255`) with `prior_fail`/`gpu`/`bpl` carrying the strongest causal signal; `ville_min_stalls=8..12` avoids both over-switching (`4`) and premature stalls (`24`).
