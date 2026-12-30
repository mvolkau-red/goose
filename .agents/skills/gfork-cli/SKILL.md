---
name: gfork-cli
description: Portable Gfork Agent Toolkit — zero-overwrite `gmem` memory & SDLC ledger (`wake`, `sdlc`, `charter`, `fold`), token-economical bulk discovery via the 5 pure-Goose CLIs (`ggrep`, `gfd`, `gdu`, `gjq`, `gawk`), and 98/2 compiler-proved `goose` checks.
---

# Gfork Portable Agent Toolkit (`gmem` + 5 CLIs + 98/2 `goose`)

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
  - `gmem note <title> <summary> [--tier=user|draft|untrusted] [--essential] [--ast-file <f>]` — OWASP ASI06 scrubbed write.
  - `gmem link <src> <dst> [--kind=call|field|import|rel]` — PPR-firewalled edge.
  - `gmem nap` · `gmem sync <fork|merge|conflicts|export|import>` · `gmem verify [--file <f.goose>]`.
- **Zero-Loss SDLC Ledger (`gmem sdlc`, atomic `.gfork/mem/inbox/` -> `.gfork/sdlc.jsonl`)**:
  ```bash
  gmem sdlc status                                          # 15-line live board + TOC WIP + next ticket
  gmem sdlc add --kind=REQ --id <id> --stage <s> --cone <c> --title "<t>" --summary "<desc>"
  gmem sdlc claim <id> --actor <me>                         # enforces TOC WIP rope + disjoint cones
  gmem sdlc submit <id> --actor <me>                        # enforces verify-queue TOC rope
  gmem sdlc verify <id> --pass|--reject --actor <verifier> --mutants 0
  gmem sdlc merge <id>                                      # requires independent VERIFIED + 0 mutants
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
  gmem sdlc fold --accept id1,id2 --skip id3 --kill id4 --by human --teach "<tag>:<why>"   # maps human `apply`/`drop` onto ledger (`53A` adds `apply`/`drop`/`revive` aliases)
  gmem sdlc plan render [--out <file>]
  gmem sdlc plan check                                      # enforces 0 drift, 0 CRLF, 0 mojibake
  ```
- **Zero-Spawn Servers (9-verb MCP / `0x474B` UDS)**:
  - `gmem serve --mcp` (stdio JSON-RPC 2.0) or `gmem serve --uds <sock>` + `gmem ping --uds <sock>`.

## 2. 3-Tier Bulk Discovery Funnel (5 CLIs — Never Dump Unbounded Output)

1. **Orient first (`gfd` / `gdu`)**:
   ```bash
   gfd -d 3 -E dist -E node_modules -E '*.min.js' --max-results 80
   gfd --map src/
   gdu --top 15 -h -d 2 .
   ```
2. **Count / matrix / locate before reading (`ggrep -l` / `-c` / `--matrix`)**:
   ```bash
   ggrep -l -F 'needle' src/
   ggrep --matrix -e foo -e bar -e baz src/
   ```
3. **Pull bounded lossless context in 1 turn (`ggrep -n -C` + `--cas-spill` + `--scrub`)**:
   ```bash
   ggrep -n -C 2 --max-columns 160 --max-total 40 --max-bytes 12000 --cas-spill --scrub 'pattern' .
   ```
   - Always pass `--max-columns 160` on polyglot repos; use `--cas-spill` for lossless `.gfork/cas` handles.

## 3. High-Volume Logs, Archives, NDJSON & CSV

- **Compressed logs (`.zst`/`.gz`/`.lz4`, zero forks)**: `ggrep -z -F '"status":500' --max-total 50 logs/*.zst | gjq -c '{ts,svc,err}'`
- **Streaming NDJSON / schema (`gjq`)**: `gjq --schema < events.ndjson` or `gjq -c 'select(.level=="error") | {ts,msg}' < events.ndjson`
- **CSV / tabular aggregation (`gawk` `@monoid`)**: `gawk -F, 'NR>1 { sum[$2] += $4 } END { for (k in sum) print k, sum[k] }' metrics.csv`

## 4. 98/2 Compiler-Proved Queries (`goose`)

- Never grep compiler-proved semantics when `goose` computes them deterministically:
  - `goose query tables <file> --table=fns,effects,call_edges --format=jsonl|slab`
  - `goose query effects <file>` · `goose query validity <file> <fn|*> <src> <inv>`
  - `goose check --unslop --fail-on-proven --format=json <file>`
  - `goose run tools/conformance_scan.goose -- <dir_or_file> --sim-mirage` (0-caller dead / test-only islands / stubs / `SimBlockDev` mirages)
  - `goose run tools/tune.goose -- --oracle-cmd="<worker>" [--mode=thresholds] [--batch-k=K] [--fixtures=f1,f2]` (universal persistent NDJSON `gfork.oracle.v1` superopt/threshold engine with B-C-B cold judge & frozen `judge_manifest_blake3`; see `docs/recipes/verified_program_superopt.md`)
  - `goose tla review --format=agent` (see `tla-review` skill)
