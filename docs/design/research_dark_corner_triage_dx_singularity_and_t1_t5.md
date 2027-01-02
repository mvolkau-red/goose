# Research & Triage Note: Post-Phase-51 Dark-Corner Audit, Semantic Compression, DX Singularity & Bare-Metal Confirmation Suite (`T1–T5`)

> **Date**: `2026-12-24` · **Baseline**: `HEAD f5503d0e` (Post-Phase-51 consistency pass) · **Hardware Proof**: Bare-metal Hetzner 2-vCPU AMD Zen 2 (`EPYC-Rome`, Linux 6.8, Clang 18, AVX2, real `ext4` SSD, `100%` exact parity verified, `HETZNER_T_CLEAN=OK`).
> **Governing Guardrails**: **`0` hot-upstream C++ · `−4` `stdlib/` files · `0` new keywords (`45` total) · `+0` lines in [`docs/agents.md`](../agents.md) (`101/110`) · `0.0%` Dragrace tax**.

---

## 1. Bare-Metal Confirmation Experiments (`T1–T5` — Settling Every Branch Before Coding)

| ID | Suspected Trap / Synergy | Bare-Metal Zen 2 Result | Parity | Locked Architectural Decision |
| :---: | :--- | :--- | :---: | :--- |
| **`T1`** | **Trap #2 (`zstd.goose:2469` 64 KiB dict re-hash per SSE frame)** vs Pre-Hashed `init_htab` vs Epoch `KeyedDeltaRing` (`K=64`) on 2,000 × `2 KiB` Datastar ticks | **(A) Current `zstd:2469`**: `40.78 µs/tick`, `697.16 KB` (`5.7×`).<br>**(B) Pre-hashed `init_htab`**: **`2.13 µs/tick` (`19.1×` faster)**, `697.16 KB` (`5.7×`).<br>**(C) Epoch `KeyedDeltaRing` (`K=64`)**: **`2.35 µs/tick` (`17.4×` faster)**, **`127.25 KB` (`31.4×` ratio = `5.48×` tighter wire than B!)**. | **EXACT** | **PROVED**: Fix `ZstdDict.init_htab` in `zstd.goose:2469` AND use **Epoch `KeyedDeltaRing` (`K=64`)** in `53A`! |
| **`T2`** | **Trap #5 (`gfork_search:741` `ext_ht_*` OA 50%)** vs **`dictionary` SwissTable (SSE2 76%)** on 500k 50/50 probes | `ext_ht_*` (OA): `17.5 ns/get`, `4.00 MiB` RAM.<br>**SwissTable `dictionary`**: **`13.8 ns/get` (`1.27×` faster!)**, **`2.12 MiB` (`0.53×` RAM = `47%` less!)**. | **EXACT** | **PROVED**: Mark `dictionary::{dict_probe,get,contains}` `pure fn` and **delete `ext_ht_*`/`ht_*` (`-150G`)** in `52B`! |
| **`T3`** | **Trap #1 (`gfork_core:2947` global `max_cold_lsn` `snap_as_of` bug)** + **Cold-Flush-Only `CompactMmr`** (`102.4k` warm ext4 ops) | **`snap_as_of(lsn=11)` on `K1`**: Buggy global `max_cold_lsn` returned **`0x01` (DATA LOSS REPRODUCED!)** vs per-key `cold_lsn` **`0x03` (`EXACT`)**.<br>**Cold-Flush-Only `CompactMmr` (`0` 2nd sync `pwrite`)**: `121.2` vs `125.0 ms` = **`+3.08%` true tax** (down from **`+55.55%`** w/ 2nd sync `pwrite`!). | **EXACT** | **PROVED**: Ship per-key `cold_lsn` `snap_as_of` + `KvRec.is_delta` folding + Cold-flush-only `blake3::CompactMmr` in `52B`! |
| **`T4`** | **Trap #3 (`4→1` vs `2→1` `gfork_tla` Clang-18 `-O2` TU compile time)** | Current `gfork_tla` (`~7k` LOC): **`1.47 s`**.<br>**`2→1` (`cli+tlc+auto`, `~15k` LOC)**: **`3.35 s`** (`2.28×`).<br>**`4→1` incl. `tla2goose` (`~28k` LOC)**: **`6.40 s` (`4.35×` — BREACHES `2.5×` KILL GATE!)**. | **N/A** | **KILL GATE FIRED**: Ship **`2→1` `gfork_tla` (`cli+tlc+auto` + `argv[0] __worker`)**, keeping 8k-LOC `tla2goose` separate! Fix `PrebuiltToolIsFresh` (`main.cpp:2200`) + `RunVerifyTlaTrace` (`:2212`) in `52A`! |
| **`T5`** | **U2 (`PAC` powering `52A` `\EE` antichain, `|A|=4096`)** + **Trap #4 (Sparse Per-RG `ShredColDir` vs Rectangular `Table`)** | **(A) `\EE` Antichain (`5k` probes)**: Linear `u64[64]` `23.90 ms` → **`PAC` Digest+Sparse `0.68 ms` (`35.0×` faster!)**.<br>**(B) Sparse JSON Shredding (`100` RGs, `212` keys)**: Rectangular `6.47 MiB` → **`ShredColDir` `0.75 MiB` (`8.6×` RAM cut, `0` prior-RG `chunk_at`/`rg_mmr` corruption!)**. | **EXACT** | **PROVED**: Land canonical `PAC` cone-foundation FIRST in `52A` to power `\EE` (`-90G`), then consume in `52B` Storage alongside sparse per-RG `ShredColDir` (NEVER mutate rectangular `Table.schema`!) |

---

## 2. Live Dark-Corner `C0` Bugs & Plan-Loss Gaps Caught (`HEAD f5503d0e`)

1. **Plan-Loss & Doc Drift Caught**:
   - `future_plan_phases46_plus.md` §4.7 had dropped `Stage 52B` (`CP-206`, Spock v0.20 Fortress) even though `correction_plan.md:19`, `HANDOVER.md:3`, and `future_plan_phases52_plus.md:3` referenced it.
   - `packages/gfork_cluster/riblt.goose` was mis-cited as `packages/gfork_pack/riblt.goose` (wiring it from `gfork_cluster` into `gfork_crdt`/`gfork_mem` would violate the 1-cone DAG); `tools/tar_util.goose` was omitted from `package_release.py:402 --profile tla` AND lacks ustar/PAX/GNU LongName support (unlike `upgrade_check.goose:15-160`). **Fix**: move both into `packages/gfork_pack/`, promote `upgrade_check`'s full ustar/PAX reader into `tar_util.goose`, and add `packages/gfork_pack` to `--profile tla`.
   - `future_plan_phases52_plus.md:78` had shifted `docs/benchmarks.md` section numbers (5 flagged sections: `§1.1, §1.2, §1.4, §1.6, §1.8`, plus `§1.5, §1.9` to refresh); `docs/gfork_capability_matrix.md:21` listed nonexistent `TDigest`; `README.md:617`/`docs/index.md:21`/`HANDOVER.md:102` reported `112` `stdlib/` files instead of tracked `110`; `docs/llms.txt` still said `10-Rival`; `CP-208` `eg_walker` contradicted `gfork_capability_matrix.md:90` Non-Goal #5 (removed/reconciled as external opaque relay only!).
   - Hidden `53A` `stdlib/` deletion callers caught: `stdlib/gpu_bfs.goose:13,124` imports `gfork_ckpt`; `build.goose:106` lists `fs_par` (while omitting `packages/gfork_mem/*.goose` so `gmem` edits don't rebuild `gmem`!); `test/phase37a,41b,43e` import `pgwire`.
2. **10 New Live `C0` Dark-Corner Bugs**:
   - `stdlib/gfork_core.goose:2504-2520`: A/B WAL `recover()` peeks only `4096 B` → frames `>4096 B` truncate & invert zone order!
   - `stdlib/gfork_core.goose:2947,2972`: global `max_cold_lsn` causes `snap_as_of` silent key/delta loss (`T3` reproduced!).
   - `stdlib/os.goose:440-447`: `freeze_shared<T>` leaks the `mmap`/`VirtualAlloc` slab when `shared_page_new_raw` fails.
   - `stdlib/trace_ir.goose:90-99,154-203`: "0-alloc" flight ring interns dynamic strings into `log.pool` forever (unbounded OOM!).
   - `packages/gfork_mem/code_index.goose:26-43,732-740`: ORs `DT_EFFECT` without clearing `EFF_PURE`, drops `EF_DEBUG`, and cross-pollutes bare `fname` across files.
   - `packages/gfork_mem/sem_merge.goose:255-257`: `proof_digest` hashes only 4 summary counts.
   - `packages/gfork_cluster/s3_log.goose:128,143-174`: treats `obj_get() == false` (500/timeout) as clean EOF; `S3Lease` never checked on append.
   - `packages/gfork_bridge/formal_oracle.goose:18,46,68`: 1-op sessions prevent `RYW`/`MR` from ever firing; void writes return `op.val`; `multiverse_hunt` runs only a hardcoded 10-line toy struct.
   - `stdlib/os.goose:388,418-424`: `worker_call` blocks forever with no timeout/req-ID correlation; `worker_from_tid` stays public.
   - **4 Uncaptured TLA+ Stubs**: `tlc.goose:815` `qd_hunt_mode` dead write-only bool (`--mode=qd-hunt` silently runs scalar `hunt`!), `gpu_arena.goose:199` hardcoded 3-state dummy `[1,2,3]`, `tla2goose.goose:6934` discarded bitfield superopt self-check, `endive.goose:571` bypasses BV mining on arbitrary user `.tla` specs.

---

## 3. DX Singularity Pack (`CP-209`) & Whole-Repo Semantic Compression (`~−4,500G` Net Across `52A–53C`)

- **CLI & Help Singularity (`src/main.cpp`, `tools/cli/`, `tools/init.goose`)**:
  - Route `--help` directly to delegated Goose tools (`src/main.cpp:4457-4464`, **deleting `~60L` of drifting C++ help text** that caused an infinite loop on `goose store --help` and advertised phantom `store put|get|ls` & `bindgen cpp|swift|kotlin|dart`!); sync `HelpText("query"|"dev"|"build"|"run")`; add `--stdlib`/`--flag=val` + extra-arg check to `RunDev`; accept `-h` & `--format=json` in `tools/cli/{ggrep,gfd,gdu,gjq,gawk}.goose`; fix `docs/gfork_cli_suite.md:9` (`find|zoom|note|link|nap|verify|ping`) & remove `/home/dadhi/...` from `.agents/skills/gfork-cli/SKILL.md:9`; upgrade `tools/init.goose` (`lib.goose` + multi-test `goose test` discovery) + `README.md` 5-min quickstart.
- **App/Macro & Editor Singularity**:
  - `flow::CommitOpts`/`CommitRes` (replacing 13 positional args at `examples/live_auction.goose:154`), `app::preset_fullstack()`/`preset_web()` in `stdlib/app.goose`, default `oidc_extract_viewer` in `stdlib/oidc.goose`, auto-wired `<Rec>_dispatch_views_update` in `stdlib/gfork_views.goose`, standardize `#doc"""` & drop stale `from "../packages/..."` in `examples/`; VS Code `build_win`/`RelWithDebInfo` probe + `test`/`dev`/`fix`/`verdict` commands + Gfork snippets + LSP `source.fixAll` Tier-1 `unslop` parity (`src/lsp_editing.h:678`).
- **Extra Semantic Compression (`~−650G` beyond `CP-181r/194r`)**:
  - Unify 11× FNV-1a → `std::fnv1a_64`, 4× SplitMix64 → `std::mix64`, 5× JSON escape → `json::write_escaped`, ONE shared `GftblSlab` reader in `stdlib/comptime.goose` (preventing 4× copy-paste), `cli.goose` `parse_common_flag`, `build.goose` `csr::CsrBytes`, and delete stale files (`docs/design/stage48c_synergy_handoff.md`, `docs/design/addressed_queues_check.sh`, dead `trace_ir:138`, dead `s3_log:10`, fix/delete `scripts/upstream_watch.goose`).
- **Stage Compression (Zero Double-Rewrites!)**:
  - Eliminated a separate `52C` AND collapsed `53A–53D` (4 stages) into **Robustness-First Phase 52 (`52A` TLA+ Fortress + `PAC` Cone Foundation + `2→1` `gfork_tla` + 4 Stubs + Early `ci.yml` → `52B` Storage/Data-Shape/Witness verified by `52A` Fortress!)** + **Phase 53 (`53A` Whole-Repo Diet + Live Reactive `web_rt` + Cross-Pillar + DX Singularity + `53B` 2-Core `gfork_node` + 10× `SIGKILL` + `53C` CI/Release/Quiet Re-Bench)** — touching every core file **ONCE**!
