# Agent CLI Composition, Token Economy, Polyglot Workflows & Bidirectional Executable↔Library Fusion (`tools/cli/` × `packages/` × Phase 49 `gmem`)

> **Date**: 2026-12-22 (`HEAD a3db7679` — post-Phase-47-Close + `CP-169a` fair-`pipe()` CLI bench refresh; `48A` active in working tree)  
> **Synthesized By**: 3-Agent Adversarial Research Trio (`Beyond Explorer & Status Quo Shaker` × `Metal Tinkerer` × `Pragmatist /ponytails`)  
> **Target Plan**: **[`CP-170` (Wave-0 Agent Flags + Hybrid Skill/Doc + Release Bundling → `48B`) & `CP-171` (Bidirectional Primitive Fusion, Polyglot Power Flags & `bench/agent_cli/` Dual-Corpus Dogfood Gate → `49A/49C`) in `future_plan_phases46_plus.md`](future_plan_phases46_plus.md)** & **[`correction_plan.md`](correction_plan.md)**  
> **Baseline Reality (`HEAD a3db7679`, Fair Drained-`pipe()` WSL2 ext4, `0`-Diff Parity)**: All 5 pure-Goose CLI binaries (`ggrep` `450 KiB`, `gfd` `270 KiB`, `gdu` `90 KiB`, `gjq` `338 KiB`, `gawk` `534 KiB` — **`1.64 MiB` total**, `0` C deps, `0` `unsafe`, vs `21.6 MiB` for `rg+fd+dua+jaq+goawk`) already crush rivals on 4.5/5 domains (`ggrep -z` **`2.36×` faster `ugrep -z`** / `2.05×` `rg -z` on `.gz`, `gfd` **`1.32×` `fd`**, `gdu -s` **`4.46×` GNU `du`**, `gjq` **`20.4–29.0×` `jaq`** / `9.4–13.2×` `jq`, `gawk` **`8.3–14.9×` GNU `gawk`** / `2.5–5.4×` `mawk` at `23 MiB` RSS), with `CP-169b` closing `ggrep` plaintext/codecs in `48A`.

---

## 1. Core Thesis: From "Faster Unix Clones" to Lossless, Budget-Bounded, Zero-Spawn Agent Intelligence

On a 5-second LLM turn, saving `30 ms` of raw tool CPU cuts wall time by `0.6%`, whereas **eliminating 1 retry turn or 3,000 noisy tokens cuts total cost & latency by `25–75%`**. Live code inspection of `tools/cli/{ggrep,gfd,gdu,gjq,gawk}.goose` plus i9-8950HK Win11/WSL2 hardware measurements uncovered **five high-leverage structural inversions**:

1. **`--json` Is Currently a `2.2–3.5×` Token Tax, & Context Landmines Are Unguarded**:
   - `tools/cli/ggrep.goose:154-166` (`--json`) and `tools/cli/gfd.goose:119-127` (`--json`) repeat full paths + JSON keys on every single hit (`2.2–3.5×` more tokens than plain text!).
   - `ggrep.goose:1054-1078` lacks **`-A`/`-B`/`-C`** context lines (forcing extra `read_file` turns), lacks **`--max-columns`** (one hit in a minified `.js`/`.json`/`.svg`/lockfile dumps 15,000+ tokens!), and lacks global **`--max-total`/`--max-bytes`** (`-m 5` is per-file only — across 200 files it still emits 1,000 lines!).
   - `gjq.goose:2589,2749` gates chunked streaming `run_fast_ndjson` behind `f != "-"`, buffering multi-GB stdin pipes into RAM; `gfd.goose:519-536` lacks `-E/--exclude` & `--max-results`; `gdu.goose:610-625` lacks `--top N`.
2. **Win11 Process Spawn Dwarfs Kernel Speed by `3–10×` (Live Measured on i9-8950HK)**:
   | Execution Model | Measured Median Latency | Source / Evidence | 50-Call Agent Turn Overhead |
   | :--- | ---: | :--- | ---: |
   | **Win11 `CreateProcessW` + PE/Defender** | **`22.04 ms`** (`679 KiB` exe) · **`26.84 ms`** (`goose.exe`) *(PS shell: `150–400 ms`)* | Live `[Diagnostics.Process]::Start` (`N=15`) | **`1,102 – 1,342 ms`** *(PS: `7.5–20 s`)* |
   | **WSL2 `vfork/exec` + ELF load** | **`0.93 – 1.67 ms`** (`gdu`..`gawk`) *(`rg`: `1.84`, `ugrep`: `3.56 ms`)* | Live `subprocess.run([bin, "--help"])` (`N=30`) | **`46 – 84 ms`** |
   | **Persistent `AF_UNIX` UDS (`47B-1` `0x474B`)** | **`76 – 85 µs`** full RTT (`<15–20 µs` ping) | `packages/tcp/src/tcp.c:700-778`, `docs/benchmarks.md:252` | **`0.75 – 4.25 ms`** (**`260–1,400×`** vs Win11!) |
   | **Persistent Stdio MCP JSON-RPC (`49C`)** | **`~20 – 45 µs`** (pipe + `gjq` zero-DOM parse) | Kernel pipe, 0 Defender re-scan, warm RAM index | **`1.0 – 2.25 ms`** |
   | **In-Process `--shared` Dylib (`47A–47C`)** | **`12.95 – 17.71 ns/call`** (`0 B` Gen0 allocs) | `packages/gfork_bridge/emit_csharp.goose:207` | **`0.00065 ms`** (**`1.7M×`** vs Win11!) |
3. **Leapfrogging Lossy `rtk`/`tokf` with Lossless `.gfork/cas` Spill**:
   - External CLI compressors (`rtk`, `tokf`) cut raw terminal tokens `60–90%`, **but** lossy filtering causes misdiagnosis and extra retry turns (often raising cost-per-solved-task).
   - Gfork already ships upward-discovered `.gfork/cas` (`stdlib/cas.goose:21-62`, `~10 µs` ext4 / `0.08 ms` NTFS). On truncation, spilling 100% lossless output to `.gfork/cas` and emitting a 1-line footer (`[shown=40/418 cas=a9f3e2b1 | zoom cas:a9f3e2b1:L140-180]`) achieves `70–90%` upfront token reduction with **`0%` irreversible information loss and `0` command re-runs**.
4. **Zero-Leak LLM Context Firewall (`--scrub`)**:
   - `tools/replay.goose:92-120` already ships a 64-bit bloom-masked scrubber redacting secrets (`<REDACTED_SECRET>`) and **deterministically pseudonymizing PII via keyed BLAKE3 (`pii_<16hex>`)**. Wiring `--scrub` into `ggrep`/`gjq`/`gawk` lets an agent correlate `pii_4a91c0e2` across logs, NDJSON, and CSVs **without ever sending real emails, API keys, or tokens to LLM APIs** — a capability **zero rivals** (`rg`, `jq`, `awk`, `fff`, `rtk`, `repomix`) offer.
5. **One-Pass `FatTeddy` 64-Symbol Impact Matrix (`ggrep --matrix`)**:
   - `stdlib/search.goose:181-292` already ships verified AVX2 16-bucket `FatTeddy` (up to 64 patterns at 32 B/iter), yet `ggrep` only hits `Teddy` indirectly via `regex::compile` (dropping on `-i`/`-w` and discarding which pattern matched). Exposing per-symbol hit matrices collapses 20–64 serial agent grep turns into **1 single `~15 ms` / `<400`-token call** on any polyglot repo!

---

## 2. Bidirectional Executable ↔ Library Fusion & Duplication Inventory

### 2A. Cross-Tool Duplication & Binary Footprint (`nm -S` / `size` on `~/cli_bench/bin/*.stripped`)

- **Measured Footprint**: The 5 stripped ELFs total **`1,683.8 KiB`** (`1,606.3 KiB` `.text`), with **`218.3 KiB` (`15.6%`) duplicated `.text`** (`main_*`/walk glue `109.2 KiB`, `search_build*` `28.2 KiB`, `regex_build*` `25.7 KiB`, `gs_scan*` `25.2 KiB`, runtime `~45 KiB`) and **`2.54 MiB` `.bss` per binary** (`gs_mbox_slots[4096]` → `12.71 MiB` VA across 5 processes vs `1×` `2.55 MiB` inside a persistent `gmem` UDS/MCP daemon).
- **Line-Verified Code Duplication (`~1,330` LOC)**:
  | Duplicated Mechanism | Exact Locations | Duplicated LOC / Fix |
  | :--- | :--- | :--- |
  | `openat` FD-chaining (`open_fds < 48`) + `.gitignore` DFS walk | `stdlib/fs.goose:713-875`, `ggrep.goose:588-731`, `gfd.goose:147-297`, `gdu.goose:143-272` | **~430 LOC** — unify via monomorphized `fs::walk_subtree_with<OnEntry>` (`0` runtime overhead!) |
  | Adaptive 1→2-level seed expansion + worker pool | `stdlib/fs_par.goose:64-250`, `ggrep.goose:845-1052`, `gfd.goose:355-517`, `gdu.goose:445-600` | **~450 LOC** — also upgrades `gfd` from static stride (`:476-485`) to pull-stealing |
  | POSIX short+long flag loops | `ggrep.goose:1121`, `gfd.goose:553`, `gdu.goose:632`, `gjq.goose:2440`, `gawk.goose:3493` | **~360 LOC** |
  | LE int helpers, `SAFE_INT_MAX`, newline chunk-splitter | `gjq.goose:36-84,2629-2651`, `gawk.goose:23-67,2862-2888,3250-3270`, `gdu.goose:115-122` | **~130 LOC** — reuse `stdlib/binary.goose` / `load_le32`/`load_le64` |

### 2B. Reverse Harvest: Trapped CLI Engines → Core Gfork Subsystems

| Trapped Engine Inside `tools/cli/` | Exact Location | Core Gfork Consumers Unlocked |
| :--- | :--- | :--- |
| **`gdu` parallel `getdents64`/`fstatat` + 128-bit `(dev,ino)` `InodeSet`** | `tools/cli/gdu.goose:56-272,404-427` | **`tools/store.goose:140-160`** (`goose store status\|gc` is currently single-threaded `fs::walk_dir` — **`5–15×` faster!**) + `49A` `gmem` repo size budgets |
| **`gjq` Zero-DOM `FastPlan` Raw-Slice JSON Engine** (`20–56×` `jaq`/`gojq`) | `tools/cli/gjq.goose:1770-2288` | `lakehouse_relays.goose` Delta `_delta_log/*.json`, `goose sim --trace`, `tla/tlc` JSONL, **`49C` `gmem` MCP JSON-RPC** |
| **`ggrep` 128 KiB L2-Hot Streaming Compressed Scanner** (`2.36×` `ugrep -z`) | `tools/cli/ggrep.goose:374-501` | `s3_dr`/`replay` scanning Zstd Cold `O_DIRECT` WAL & **`49B` Cold Zstd-dict transcripts** without 256 MB DRAM materialization |
| **`gawk` `@monoid` Auto-Parallelizer + `mmap_open_shared` `\n`-Chunker** | `tools/cli/gawk.goose:2890-3450` | `gfork_columns` parallel CSV/JSONL bulk ingest & **`49A` parallel corpus indexing** |
| **`gfd` `ExtList` + Pre-`fs::join` `entry_matches`** | `tools/cli/gfd.goose:36-117,250-253` | `49A` `gmem` discovery, `upgrade_check`, & `tla review` recursive `.cfg` discovery |

### 2C. On-Shelf Gfork Primitives Not Yet Leveraged by `tools/cli/`

- **`stdlib/json.goose:372-564` (`skip_container_simd`, `2.26–4.33 GB/s` `clmul64`)**: `gjq.goose:195-287` currently skips nested containers scalar — wiring `skip_container_simd` eliminates scalar skips in nested JSON!
- **`stdlib/cas.goose` (`cas.v2` + `StatMemo`)**: Powers `--cas-spill` lossless handles and `<5 µs` unchanged-file skipping.
- **`stdlib/search.goose` (`FatTeddy` + `NibbleLut`)**: Powers `ggrep --matrix` (64-sym 1-pass) and SIMD log-template clustering.
- **`stdlib/bits.goose` (`BinaryFuse8`, `0.39%` FPR)**: Negative trigram file filter in `49A` `gmem` skipping `>98%` of non-matching files with `0` `open()`/`read()` syscalls.
- **`47A–47C` hosted `--shared` dylib + `AF_UNIX` UDS + `goose bindgen`**: Zero-spawn embedding into Bun/TS, Python, C#, Go, and Rust agent harnesses (`~13 ns` dylib / `<85 µs` UDS vs `22 ms` Win11 spawn!).

---

## 3. Setup-by-Setup Playbook (Goose & Polyglot / Non-Goose Codebases)

| Setup | Recommended Composition & Flags | Why It Wins Token Economy & Speed |
| :--- | :--- | :--- |
| **A. Goose Monorepo (`e:\Dev\goose`)** | **98/2 + 3-Tier Funnel**: `gfd -e goose -e h <stem>` → `ggrep -l`/`-c` → `ggrep -n -C 2 --max-columns 160 --max-total 40` → `goose query {effects,validity,unslop}` / `goose tla review --format=agent` → exact `read_file` | Never grep semantics the compiler/TLA+ already proves; context + column/total caps cut follow-up reads ~50% and prevent minified-line blowups. |
| **B. Polyglot / Non-Goose Repo** (`.ts`/`.js`/`.py`/`.cs`/`.rs`/`.md`, `0` Goose compiler) | Drop-in **`1.64 MiB` static 5-tool bundle** (bundled via `scripts/package_release.py`): `gfd -d 3 -E dist -E '*.min.js' --max-results 100` + `gdu --top 15 -h` → `ggrep -n -C 2 -g '*.ts' --max-columns 160` → `gjq -c` on lockfiles/SARIF/JSON. Bridges straight into `49A/49C` `gmem` (polyglot SIMD outliner + trigram + fuzzy + LSP/ctags hook!). | `13×` smaller than `rg+fd+dua+jaq+goawk`; identical Win/Linux/macOS flags; standard Unix flag priors (`-F -i -n -l -c -z -g`) transfer 0-shot from LLM weights. |
| **C. High-Volume Log / Data / CI Triage** (`.gz`/`.zst`, NDJSON, CSV) | `ggrep -z -F '"status":500' logs/*.zst \| gjq -c '{ts,svc,err}'` (`2.36×` `ugrep -z` on `.gz`, `20–29×` `jaq`, chunked streaming stdin), `gawk -F,` (`8.3–14.9×` GNU `gawk`), `gdu --top 20 -h` (`4.46×` GNU `du`). | Zero `zcat`/`zstdcat` forks, constant-RAM streaming pipes, and `--scrub` (`CP-171`) for zero-leak prod log triage. |
| **D. Long-Session Multi-Agent → Phase 49 `gmem` + `47C`** | **Clean stateful vs. stateless split**: `49C` `gmem` (`wake`/`find`/`zoom`/`note`/`sync` over `.gfork/mem/core.gfc` + `.gfork/cas` `VerifierProved` receipts + stdio MCP / `AF_UNIX` UDS / `47C` `--shared` SDKs) owns stateful code nav & memory; the 5 stateless CLIs own `.zst`/`.gz` logs, 50 MB CSV/NDJSON, CI artifacts, and disk bloat. | Eliminates split-brain & Win11 `22 ms` spawn tax; zero throwaway daemon before Phase 49! |

---

## 4. Entry Skill vs. Onboarding Doc vs. Hybrid (Token Economics & Recall Verdict)

| Option | Idle Tax / Session | On-Demand Tax | Agent Recall | `docs/agents.md` (`101/110`) | Verdict |
| :--- | :---: | :---: | :--- | :---: | :---: |
| **Root `AGENTS.md` expansion** | `400–1,500` tok/turn | N/A | Medium (flag drift) | **Violates `+0` line cap** | **KILL** for Gfork *(<=2-line hook only in external Setup-B repos)* |
| **45-Line Entry Skill** (`.agents/skills/gfork-cli/SKILL.md`, twin of `tla-review/SKILL.md`) | `~30` tok (frontmatter) | `~450` tok | High in Antigravity/Codex/Cursor *(+1-line `CLAUDE.md` hook for plain Claude Code)* | **`+0` lines** | **BUILD (`CP-170`)** |
| **Human + Setup-B Doc** (`docs/gfork_cli_suite.md`, `<=130` lines, linked from `docs/index.md` & `docs/llms.txt`) | **`0` tok** | `~1.5k` tok | Low unprompted · **High for humans** *(closes 0-doc gap!)* | **`+0` lines** | **BUILD (`CP-170`)** |
| **Self-Teaching Truncation Footer + Crisp `--help`** | **`0` tok** | `~20–150` tok | **~98–100%** at point of use (`[shown=40/418 \| next: -l \| --max-total 100]`) | **`+0` lines** | **BUILD footer; KILL duplicate `--help-agent`** |

---

## 5. Dual-Corpus Agent Token & Timing Dogfood Benchmark Blueprint (`bench/agent_cli/`, `49C`)

Measures **what actually governs agent cost** — NEVER raw ms alone, and NEVER `/dev/null` stdout:

- **Dual Corpora**:
  - **Corpus A (`e:\Dev\goose`)**: Live Goose + C++ + `.md` + `.tla` monorepo (`4,243` `.goose`, `235` `.h`/`.cpp`, `621` `.md`, `538` `.json`).
  - **Corpus B (Polyglot Non-Goose)**: Mixed `.ts`/`.tsx` + `.py` + `.cs` (~10k files with realistic `node_modules`/`.venv` `.gitignore` traps) + `25 MB` NDJSON + `30 MB` CSV + 40× `.log.zst`/`.gz` shards.
- **6 Realistic Multi-Step Tasks**: `T1` Symbol Def+Callers+Contract Triage (A) · `T2` 6–12 Pattern Multi-Grep Audit (A+B) · `T3` Compressed `.zst`/`.gz` + NDJSON Incident Triage (B) · `T4` Cold Workspace Orientation within `4,096 B` (~1,024 tok) (A+B) · `T5` 30 MB CSV + 500 JSON Manifest Anomaly Slice (B) · `T6` 20-Query Interactive Burst Loop on Win11 + WSL2 (A+B).
- **4 Fair Arms**:
  1. **Raw Unix Baseline**: `rg` + `fd` + `jq`/`jaq` + `gawk`/`mawk` + `du`/`dua` + `cat`.
  2. **Bounded Gfork CLI (`CP-170`/`171`)**: `ggrep`/`gfd`/`gdu`/`gjq`/`gawk` with `-C`/`--max-columns`/`--max-total`/`--max-bytes`/`--matrix`/`--cas-spill`/`--schema`.
  3. **Specialist Rivals**: `fff` (fuzzy + multi-grep), `ast-grep` (`sg`), `rtk`-style post-hoc stdout compressor, `repomix`, `duckdb` CLI.
  4. **Persistent `gmem` Daemon (`49C`) + `47C` Hosted Dylib**: Warm `AF_UNIX` UDS / stdio MCP (`0` spawn, `BinaryFuse8` + `Teddy` + `mmap` + `ast_hash`).
- **4 Mandatory KPIs**: (1) **Cold/Warm/p95 Wall ms** (drained `pipe()` on WSL2 + `CreateProcessW`/`PeakWorkingSetSize` on Win11); (2) **Exact BPE Tokens** (`tiktoken` `o200k_base` + tool-schema overhead); (3) **Recall@Budget (`100%` ground-truth oracle gate — blocks cheating by over-truncation!)**; (4) **Tokens per Verified Fact & Cost-Per-Solved-Task** (proving lossless `--cas-spill` beats lossy `rtk` without retry loops!).

---

## 6. Phased Scheduling & Explicitly KILLED Scope

| Wave / CP | Roadmap Slot | Scope & Exact Footprint |
| :--- | :---: | :--- |
| **Wave 0 (`CP-170`)** | **`48B`** *(does NOT disrupt active `48A`!)* | `ggrep -A/-B/-C/--max-columns/--max-total/--max-bytes` (+ 1-line truncation footer, gated off non-context hot paths!), `gfd -E/--max-results`, `gdu --top N`, `gjq` 4 MiB chunked streaming stdin + `json::skip_container_simd`, `scripts/package_release.py` CLI binary copy (`~10` Py), 45-line `.agents/skills/gfork-cli/SKILL.md`, 125-line `docs/gfork_cli_suite.md` + `docs/{index.md,llms.txt}` links. **`~175`G + `10`Py + `175` md · `0` C++ · `0` `stdlib/` · `+0` `docs/agents.md` (`101/110`)**. |
| **Wave 1 (`CP-169b`)** | **`48A`** *(already in progress!)* | Raw POSIX `openat`+`read` (`runtime_os.h`), `GS_PAIR_LOOP_W` 2×32B, `gzip`/`zstd` codec speedups (`tla_sts1` + Parquet + `ggrep -z`). |
| **Wave 2 (`CP-171`)** | **`49A` / `49C`** | `49A`: `fs::walk_subtree_with<OnEntry>` dedup (`-430` LOC!), `gdu` parallel walker → `tools/store.goose` (`5–15×`), extract `gjq` `FastPlan` / `ggrep` `StreamSearch` / `gawk` `mmap` chunker for `gmem`/`replay`/`lakehouse_relays`, add `ggrep --matrix` (64-sym `FatTeddy`), `--cas-spill` (`.gfork/cas` lossless zoom), `--scrub` (`46A` keyed-BLAKE3), `gjq --schema`, `gfd --map` (reusing `49A` SIMD outliner + CSR PPR). `49C`: update `gfork-cli` skill (`<=50`L), `gmem init`, opt `47C` `--shared` `libgfork_cli`/`gmem` zero-spawn SDK, and `bench/agent_cli/` dual-corpus 4-arm dogfood gate! **`~320` net Goose (after `-430` dedup!) · `0` C++ · `+0` `docs/agents.md`**. |

**Explicitly KILLED Scope (Never Build)**:
- **No** GNU coreutils clones (`gcat`, `gsed`, `gcut`, `gsort`, `ghead`, `gwc`, `gtree`, `gdiff`).
- **No** standalone `gslice`/`gread` binary (redundant with host `read_file` + `ggrep -C` + `49C` `gmem zoom`).
- **No** premature `packages/gfork_cli/` wrapper just for small flags (keep `tools/cli/` `stdlib/`-only in Wave 0; fuse shared engines directly into `stdlib/fs.goose` / `49A` `gfork_mem`/`gfork_search`!).
- **No** BusyBox multicall replacing the tiny standalone ELFs (`gdu` `90 KiB` / `2.18 MiB` RSS stays crisp; zero-spawn belongs in persistent `49C` `gmem` UDS/MCP & `47C` `--shared` dylibs!).
- **No** duplicate `--help-agent` or parallel `--format=agent` JSON schema across the 5 stateless tools (use `--max-bytes`/`--max-columns`/`--max-total` + 1-line truncation footer + crisp `--help`!).
- **No** second background daemon or dotdir competing with `.gfork/cas` (`47B`) and `.gfork/mem/` (`49B`), and **no** 20-language Tree-sitter clone.
