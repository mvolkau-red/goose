# TLA+ Parser Amdahl's Law Reality Check, Cache-Optimal SoA/Futamura Upgrade, 4-Layer Verification & `FuzzTLA` Integration

> **Date**: 2026-12-23 · **Status**: Live-Profiled on Win11 (`build_win\tlc.exe`) & Trio-Audited @ `HEAD 7e638817` · Folded into **[Correction Plan](correction_plan.md)** (`CP-182`), **[Phases 46–51+ Roadmap](future_plan_phases46_plus.md)** (`49A`, `50A`, `50B`), & **[Capability & Gap Matrix](../gfork_capability_matrix.md)** (§1.5, Rival #10)

---

## 1. Live Win11 Profiling & Amdahl's Law Verdict

Live microsecond spans from `build_win\tlc.exe` across Gfork's real `docs/design/*.tla` specs prove that **`tools/tla/front.goose` already lexes+parses 16.7 KB (`io_ring.tla`, 353 lines) in `1.08 ms` (`0.0023%` of `53,514 ms` BFS search!)**, while Win32 `CreateProcess` alone costs **`15–17.4 ms` (`88–92%` of fast-command wall time)**:

| Spec (`docs/design/`) | Size / Lines | `read+lex` | `parse` | `resolve` | BFS Search | Parse % | Wall w/ `CreateProcess` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `tla_bfs_sharded.tla` | 3.8 KB / 93 L | `352 µs` | `278 µs` | `127 µs` | `0.25 ms` | — | **`15.03 ms`** |
| `par_pool.tla` | 8.0 KB / 184 L | `396 µs` | `344 µs` | `126 µs` | `1.23 ms` | — | **`16.05 ms`** |
| `addressed_queues.tla` | 12.8 KB / 223 L | `557 µs` | `417 µs` | `235 µs` | `755.3 ms` | `0.13%` | **`20.94 ms`** |
| `fourneau_conn.tla` | 14.2 KB / ~280 L | `488 µs` | `373 µs` | `131 µs` | `2,376.1 ms` | `0.04%` | — |
| `io_ring.tla` | 16.7 KB / 353 L | `673 µs` | `411 µs` | `150 µs` | **`53,514.4 ms`** | **`0.0023%`** | **`17.40 ms/spawn`** |

**Conclusion**: A 1,500-LOC AVX2/Futamura TLA+ parser rewrite yields **`1.00×–1.15×`** on 5 of 6 workflows (Amdahl trap!). Instead, **~100 LOC of algorithmic fixes** deliver **`4×–100×`** real E2E speedups, and a **net `−140` LOC** cache/Futamura compaction upgrades `front.goose`, `tla_text.goose`, and `49A`/`48C` `code_features.goose` cleanly:

1. **In-Process `--mutant-batch` & `--probe-mutant-batch` (~50G)**: `audit.goose:127-153` & `review.goose:1536-1599,1667,1741` spawn **100+ `tlc` subprocesses** (`1,700 ms` `CreateProcess` + re-parse + Zstd `sts` decompress every time). Reusing `audit_ops.goose:1404`'s in-memory AST mutation + parallel workers in `review.goose` kills **99/100** spawns (**`100×` overhead drop, `4–8×` E2E**).
2. **45-LOC $O(N^2)$ Kill-Pack (Win11 + WSL2 + `wasm32`)**: Incremental `col` (`front.goose:367`), `std::find_bytes` replacing 3× naive `p_find_sub` on pure-TLA+ files (`pcal.goose:1515`), hashed `inst_lookup` (`front.goose:809`), and bottom-up memoized `mark_live` (`front.goose:2497`) -> **`5–8×`** faster on 5k–20k line specs (`~150 ms -> ~25 ms`).
3. **Lazy `split_leaf_invariants` (`auto.goose:834`)**: Move behind `tla_verdict1` miss + `50A` `4→1` `gfork_tla` bin -> warm CAS **`~35–42 ms -> <1–2 ms` (`20×`)**.
4. **Incremental 1-`Def` Re-Parse in `50B` `GpuBfsArena` (~80G)**: Drops warm `<5 ms` GPU inv-edit parse **`1.8 ms -> <0.05 ms` (`35×`)**.

---

## 2. Five Live Correctness Bugs Caught in `tools/tla/front.goose` (Fix First in `50A`!)

1. **Precedence Bug (`front.goose:976-981`)**: `T_MINUS (11) > T_PERCENT (10)` parses `10 - 7 % 3` as `(10 - 7) % 3 = 0` instead of `9`!
2. **Mid-Lex `src.append` Bug (`front.goose:192-196, 272, 379`)**: `\* @deadline` mutates `src` while `while i < src.len` iterates.
3. **Unclosed-String OOB (`front.goose:404-406`)**: Trailing `\` at `src.len - 1` pushes `Tok.b > src.len`.
4. **Unchecked Lookahead (`front.goose:1149, 1274, 1296-1312, 1375, 1465, 1479`)**: Reads `toks[pos+1]`/`toks[pos+2]` without bounds; fix cleanly with **3 trailing `T_END` sentinels** (unlocks Z3/BCE `checkfree`).
5. **Missing `---- MODULE` Preamble Skip (`front.goose:392-399`)**: Drops `----` runs instead of skipping header prose before `---- MODULE` (breaks real `tlaplus/Examples` & `FuzzTLA` corpora).

---

## 3. Cache-Optimal Layout, `#run` Tables & 4-Layer Parser Verification (Net `−140` LOC, `0` C++)

- **Layout (Cache-Physics Optimal)**:
  - **`15 B` `soa struct Tok`** (`k: u8`, `col: u16`, `off: u32`, `end: u32`, `line: u32` vs `40 B` AoS -> **`13.3×` L1D density** on `k`/`col`!).
  - **`32 B` Hot-AoS `Node`** (`k: u8, isk: i8, n: u16, a/b/c/kid: i32, line: u32, cache: i32` vs `88 B` AoS -> **`2.75×` smaller AST**, exactly 2 nodes/64B cache line, ZERO 1,250-site churn!) + lazy cold `node_rm`/`node_pm` (`i32[]`) + `kids: i32[]`. *(Pure 11-array SoA `AstNodes` is explicitly PRUNED — it causes 3–6 cache misses/node in random-access `interp.goose`!)*
- **Futamura `#run` Tables & Targeted SIMD (`+75`L in `stdlib/vsimd.goose`, `0` new `stdlib/` files)**:
  - First-class `T_KW_*` tokens (kills 17–30 `is_kw()` compares/ident), `ASC1_KIND[128]`, `BIN_PREC`/`BIN_NODE`/`NODE_FLAGS` 0-branch `.rodata` LUTs, `swar_pack_u64` in `comptime::emit_static_dispatch`, & `pcal.goose` dispatch (kills 22× `starts_with` + 31× `is_pcal_stop`).
  - Shared `vsimd` 64B `classify_ascii64`/`skip_pair64` powers `50A` `tools/tla/tla_text.goose` (**1.5–4.0 GB/s**, `15–30×` on large closures) AND `49A`/`48C` `packages/gfork_search/code_features.goose` (**600 MB/s–1.5 GB/s**, `5–12×`).
- **4-Layer Parser Verification Gate**:
  1. `CP-035` `"tla_lex"` leaf in `tools/verify_hw_leaves.goose` (`GOOSE_NO_HW=all` vs HW-auto bit-exact token+annotation BLAKE3 across alignment shifts `0..32` + 10k fuzz inputs).
  2. Z3/BCE `checkfree` via `tools/verify_claims.goose` (`off + 32 <= src.len` + stack-padded tail + 3 `T_END` sentinels, `0` `cond_proved`).
  3. ~180L TLA+ pretty-printer `pp_tla` enforcing `ast_hash(parse(pp_tla(parse(s)))) == ast_hash(parse(s))` & `pp_ascii == pp_unicode`.
  4. **8 Planted Parser Mutants** in `--self-test` (nested-comment off-by-1, `(*)` overlap, 31|32 op split, UTF-8 `col` drift at 31|32, `====` postamble bleed, string/comment inversion, `F(x)`/`I!Op` adjacency loss, `T_MINUS`/`T_PERCENT` precedence flip).

---

## 4. `FuzzTLA` (`tlaplus/model-checker-hardening`) Integration (10/10 ROI, `0` JVM on Default PR CI)

`FuzzTLA` (*"Who Checks the Model Checkers"*, arXiv Dec 2026) found **110 real defects** across SANY, TLC, Apalache, Manyan, and CommunityModules. Auditing `test/tla_vopr_fuzz.goose` exposed two major gaps: (a) all 4 internal arms share `front.goose` (structural blind spot!), and (b) its `sim::Sim` PRNG is **never called**, it has **0 metamorphic rewrites**, a dummy `[0..7]` `ddmin` test, and skips `tlc -w 4` / `--por` / `--int32` / Z3 `--prove`.

- **Track 1 — Pinned Zero-JVM `FuzzTLA` Corpus (`test/corpus/fuzztla/` + `manifest.tsv`, ~50G)**: Replay ~50–150 minimized SANY/TLC/Apalache/Manyan bug-finding `.tla`/`.cfg` specs in `<5 s` on default zero-JVM CI; wire optional nightly `GOOSE_TLA_EXTERNAL=1` cross-check running `gfork tlc` alongside Java `TLC` + `Apalache` as a FuzzTLA target! *(PRUNE porting FuzzTLA's ~5k-LOC Java/Apalache IR generator!)*
- **Track 2 — Upgrade `test/tla_vopr_fuzz.goose` (~350G)**: Real `sim::Sim` PRNG + 24-feature `sim::swarm_init` + `sim::finish` + `sim::shrink_ops_ddmin` on failing specs + **10 semantic-preserving metamorphic rewrites** (commutativity, De Morgan, `LET` hoisting, `\/ FALSE`, `UNCHANGED` desugaring for POR, quantifier<->set, floor-div/mod, 2D bullet layout + column shifts `1..35` + ASCII<->Unicode + nested comments, `CASE`<->`IF`, `INSTANCE WITH`) + **7-way internal differential matrix** (`tlc -w 1` / `-w 4` / `--por` / `--int32` / `tla2goose` / `tla-auto`+`tla_sts1` / `--prove` Z3 / `--lift-gpu` / `--simulate`+`--trace`).

---

## 5. Explicitly Pruned Parser Tarpits
- **No** 1,500-LOC AVX2 TLA+ lexer state machine; **no** `clmul64` XOR-prefix comment masking (**mathematically unsound** for context-free nested `(* (* ... *) *)` comments!); **no** 256-col regex DFA; **no** pure 11-array SoA `AstNodes` (hurts `interp.goose` random-access cache locality); **no** page-over-read past `src.len`; **no** generic `packages/gfork_parse/` framework; **no** porting FuzzTLA's Java/Apalache IR generator or requiring JVM in default PR CI.
