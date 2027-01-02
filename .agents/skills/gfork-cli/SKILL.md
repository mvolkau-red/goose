---
name: gfork-cli
description: Portable Gfork Agent Toolkit — zero-overwrite `gmem` memory & SDLC ledger (`wake`, `sdlc`, `charter`, `fold`), token-economical bulk discovery via the 5 pure-Goose CLIs (`ggrep`, `gfd`, `gdu`, `gjq`, `gawk`), and 98/2 compiler-proved `goose` checks.
---

# Gfork Portable Agent Toolkit (`gmem` + 5 CLIs + 98/2 `goose`)

- **Use when**: waking a session, querying/updating `.gfork/sdlc.jsonl` or `MemStore`, bulk searching/analyzing files with `ggrep`/`gfd`/`gdu`/`gjq`/`gawk`, or running 98/2 `goose` checks/tests/mutations.
- **Do NOT use when**: editing Gfork maintainer PR/release/benchmark playbooks (use `gfork`) or running standalone TLA+ pre-push review (use `tla-review`).

Use staged native binaries (`gmem`, `ggrep`, `gfd`, `gdu`, `gjq`, `gawk` on `PATH` or local build dir) instead of unbounded `Select-String`/`Get-ChildItem`/`grep`/`find`. Keep output bounded, lossless, and token-cheap; prefer plain compact output over `--json` unless downstream code parses JSON.

## 1. Session Wake, Verified Memory & SDLC Ledger (`gmem`)

- **Wake (first command in any session or after `/compact`)**:
  ```bash
  gmem wake --role=implementor --next   # auto-injects CHARTER (<=195 tok) + next top-priority ticket
  gmem wake --role=researcher           # loads CHARTER + 3-Spectre Trio + Dropped-For-Now list (pair with `gmem sdlc status`)
  gmem wake --role=verifier             # loads CHARTER + independent verification queue
  ```
- **Memory & Search**:
  - `gmem init` — initialize portable `.gfork/store.v1` (`store_id`) + `.gfork/mem/store.gfmem`.
  - `gmem find '<query>' --top 8 [--mode=all|files|grep|mem]` — fuzzy file + multi-grep + memory recall.
  - `gmem zoom <id> --level=0|1|2|3` — Merkle-Zoom progressive read.
  - `gmem note <title> <summary> [--tier=user|draft|untrusted] [--essential] [--supersedes <id>] [--ast-file <f>]` — OWASP ASI06 scrubbed bi-temporal write.
  - `gmem link <src> <dst> [--kind=call|field|import|rel]` — PPR-firewalled edge.
  - `gmem nap` · `gmem sync <fork|merge|conflicts|export|import>` · `gmem verify [--file <f.goose>]`.
- **Zero-Loss SDLC Ledger (`gmem sdlc`, worktree-shared `.gfork/` via `sdlc_resolve_state_root` + kernel dir mutex)**:
  ```bash
  gmem sdlc status [--next=3 [--lane=goose|cpp|gpu]]        # live board + top-K disjoint MIS picks
  gmem sdlc stats [--velocity]                              # queue, shadow leaderboard & parallel swarm velocity
  gmem sdlc add --kind=REQ --id <id> --stage <s> --cone <c> --title "<t>" --summary "<desc>"
  gmem sdlc claim <id>|--auto [--lane=L] [--actor <me>]     # atomic lock + disjoint cone + dep-DAG + lane cap + gfork_worker.json
  gmem sdlc submit <id> [--actor <me>]                      # enforces verify-queue TOC rope (reads gfork_worker.json)
  gmem sdlc verify <id> --pass|--reject --actor <verifier> --mutants 0
  gmem sdlc land [<id>] [--onto=REF] [--no-push] [--sync-pr --pr-body=F]  # serialized rebase + fenced docs + push-before-ledger + MERGED
  gmem sdlc merge <id>                                      # low-level ledger-only merge (prefer `land` for K>1)
  gmem sdlc friction <id> "<blocker>"                       # non-blocking feedback to Researcher
  gmem sdlc conflicts                                       # list MVReg sibling conflicts (never LWW!)
  gmem sdlc resolve <id> --summary "<merged>"
  ```
- **Editable Project `CHARTER` (`UserAuthored` `--by human` barrier, `w_safety >= 0.20`)**:
  ```bash
  gmem sdlc charter show
  gmem sdlc charter amend --by human "<override>" [--weights 0.25,0.25,0.25,0.15,0.10]
  gmem sdlc charter history
  gmem sdlc charter rollback --by human <rev>
  ```
- **7-Step Deterministic Apply/Drop Auto-Fold & Plan Verification** *(human says `apply` or `apply 1, 3; drop 2`)*:
  ```bash
  gmem sdlc fold --accept id1,id2 --skip id3 --kill id4 --by human --teach "<tag>:<why>"   # maps human `apply`/`drop` onto ledger (`apply`/`drop`/`revive` aliases supported)
  gmem sdlc plan render [--out <file>]
  gmem sdlc plan check                                      # enforces 0 drift, 0 CRLF, 0 mojibake
  ```
- **Zero-Spawn Servers (9-verb MCP / `0x474B` UDS)**:
  - `gmem serve --mcp` (stdio JSON-RPC 2.0) or `gmem serve --uds <sock>` + `gmem ping --uds <sock>`.

## 2. 3-Tier Bulk Discovery Funnel (5 CLIs — Never Dump Unbounded Output)

1. **Orient first (`gfd` / `gdu` — default `.gitignore` strips UTF-8 BOM & walks ancestors; `gfd . <dir>` works cleanly!)**:
   ```bash
   gfd -d 3 -E dist -E node_modules -E '*.min.js' --max-results=80
   gfd . packages/
   gfd --map src/
   gdu --top 15 -h -d 2 .
   ```
2. **Count / matrix / locate before reading (`ggrep` respects BOM + ancestor `.gitignore` by default; supports `-r/-R`, `--flag=val`, and `--tracked` for `.git/index` DIRC speed)**:
   ```bash
   ggrep -l -F 'needle' src/
   ggrep --matrix -e foo -e bar -e baz src/
   ```
3. **Pull bounded lossless context in 1 turn (`ggrep -n -C` + `--cas-spill` + `--scrub`)**:
   ```bash
   ggrep -n -C 2 --max-columns=160 --max-total=40 --max-bytes=12000 --cas-spill --scrub 'pattern' .
   ```
   - Always pass `--max-columns 160` on polyglot repos; use `--cas-spill` for lossless `.gfork/cas` handles.

## 3. High-Volume Logs, Archives, NDJSON & CSV

- **Compressed logs (`.zst`/`.gz`/`.lz4`, zero forks)**: `ggrep -z -F '"status":500' --max-total=50 logs/*.zst | gjq -c '{ts,svc,err}'`
- **Streaming NDJSON / schema (`gjq` — supports PowerShell 5.1 non-interpolating `'...'` literals & `O(1)` `--schema`)**: `gjq --schema < events.ndjson` or `gjq -c "select(.level=='error') | {ts,msg}" < events.ndjson`
- **CSV / tabular aggregation (`gawk` `@monoid`)**: `gawk -F, 'NR>1 { sum[$2] += $4 } END { for (k in sum) print k, sum[k] }' metrics.csv`

## 4. 98/2 Compiler-Proved Queries & Fast Sound Inner Loop (`goose`)

- **Fast Sound Inner Loop (Consumer 95/5 Build / Test / RSS Matrix)**:
  | Workload | 95% Default | Peak RSS / Tradeoff | 5% Escape Hatch |
  | :--- | :--- | :--- | :--- |
  | Shallow logic / unit test | `goose run -O0 --no-z3 --no-bce <f>` | `~362 MB` (`2.05×` less RAM; **UNSAFE** on deep tail-recursion `tailloops=0`, `checkfree`, or benches) | `goose run <f>` (`-O2`) |
  | Multi-file pure-runtime tests | `goose test --no-z3 --no-bce f1 f2 ...` | `~685 MB`/worker (`-O2` tail-calls + runtime bounds/contracts ON; keep full Z3+BCE on 5 proof classes below) | `goose test f1 f2 ...` |
  | Proof / contract check | `goose check <f>` | `~700 MB` (fast `-O0` + sound post-TC escalation; **NEVER** pass `--no-z3 --no-bce` to `goose check`) | `goose check --verdict=full <f>` |
  | Dev CLI binary | `goose build -O2 --no-z3 --no-bce` | `~744 MB` (**NEVER** ship `--fast` TCC `-O0` CLIs/hooks: `9.4×` slower runtime & `2.9×` larger) | `goose build --release` |
  | Shipping CLIs / hooks / benches | `goose build --release` | `~808 MB` ThinLTO (cap concurrent `-O2`/`--release` builds so `N × 800 MB` does not page-thrash) | `--pgo-use` (Linux) |
  - **Preflight**: Query `goose doc <mod>` or `gmem find '<sym>' --top 8` before writing unfamiliar stdlib/package calls to avoid compile-retry churn.
  - **5 Proof-Sensitive Classes (always keep full Z3+BCE ON)**: (1) proof/refutation (`--verdict`, `--contracts=prove|test|mutate`, `--bce-test`, `*z3_proofs*`, `checkfree`/`abortfree`/`promise`); (2) live `#gpu::kernel`; (3) `#secret` contracts/asserts; (4) `effects<F>()` denying `Abort`; (5) `@monoid`/`@associative`/`@commutative`. Serialize GPU tests; never pass duplicate files.
  - **Built-in fast-fail, overlay & mutation gates**: `goose sdlc verify --diff-base=HEAD [--diff-tests] [--format=agent]` · `goose sdlc mutate --spec=<json> --jobs=4` (auto-uses single-file `--overlay REL=PATH` for zero-copy stdlib/package mutations) · `goose tla review --format=agent` (see `tla-review` skill).
  - **Worktrees & compiler mutations**: Never copy `goose.exe` into a worktree (misses `libz3.dll`/CRT/`tcclib/`); invoke the original binary with `GOOSE_STDLIB="<wt>/stdlib"`, `GOOSE_BIN`, and `GOOSE_HOME="<wt>/.work/goose_home"`. Pass `GOOSE_NO_Z3_CACHE=1 --no-cache` when testing uncommitted compiler mutations.
- **Compiler-proved read-only queries** (never grep semantics when `goose` computes them deterministically):
  - `goose query tables <file> --table=fns,effects,call_edges --format=jsonl|slab`
  - `goose query effects <file>` · `goose query validity <file> <fn|*> <src> <inv>`
  - `goose query unslop <f1> [f2 ...] --diff-base=HEAD --fail-on-proven --format=json` (`goose check --unslop` for single-file)
  - *(Gfork repo tools)* `goose run tools/conformance_scan.goose -- <dir_or_file> --sim-mirage` (dead/stub/`SimBlockDev` scan) · `goose run tools/tune.goose -- --oracle-cmd="<worker>" [--mode=thresholds] [--batch-k=K] [--fixtures=f1,f2]` (persistent `gfork.oracle.v1` superopt/threshold engine; see `docs/recipes/verified_program_superopt.md`)
