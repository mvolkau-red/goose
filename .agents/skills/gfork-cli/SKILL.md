---
name: gfork-cli
description: Token-economical workspace search, verified agent memory, log/JSON/CSV triage, and disk analysis using Gfork's pure-Goose CLIs (`gmem`, `ggrep`, `gfd`, `gdu`, `gjq`, `gawk`). Route stateful navigation & memory to `gmem` and bulk files/logs/JSON/CSV to the 5 CLIs.
---

# Gfork Agent CLI & Memory Workflow (`gmem` + 5 CLIs)

**Local Staged Binaries** (prefer over `Select-String`/`Get-ChildItem`/`grep`/`find`; fallback to `PATH`):
- **Win11**: `build_win/{gmem,ggrep,gfd,gdu,gjq,gawk}.exe`
- **WSL2**: `/home/dadhi/goose_wsl_mod/{gmem,ggrep,gfd,gdu,gjq,gawk}`

Keep search output bounded, lossless, and cheap in LLM tokens. Prefer plain compact output over `--json` unless downstream code parses NDJSON.

## Stateful Navigation & Verified Memory (`gmem`)

- **Init / Wake / Recall**: `gmem init`, `gmem wake --budget 512`, `gmem find '<query>' --top 8`, `gmem zoom <id> --level=2`.
- **Persist / Compact / Sync**: `gmem note <title> <summary> [--ast-file <f>]`, `gmem link <src> <dst>`, `gmem nap`, `gmem sync <fork|merge|conflicts|export|import>`, `gmem verify`.
- **Zero-spawn servers**: `gmem serve --mcp` (stdio JSON-RPC) or `gmem serve --uds <sock>` (`0x474B` persistent daemon).

## 3-Tier Bulk Discovery Funnel (5 CLIs — Never Dump Unbounded Output)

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
   - Always pass `--max-columns 160` on web/polyglot repos; use `--cas-spill` for lossless `.gfork/cas` zoom handles instead of lossy truncation.

## High-Volume Logs, Archives, NDJSON & CSV

- **Compressed logs (`.zst`/`.gz`/`.lz4`, zero forks)**: `ggrep -z -F '"status":500' --max-total 50 logs/*.zst | gjq -c '{ts,svc,err}'`
- **Streaming NDJSON / schema (`gjq`)**: `gjq --schema < events.ndjson` or `gjq -c 'select(.level=="error") | {ts,msg}' < events.ndjson`
- **CSV / tabular aggregation (`gawk` `@monoid`)**: `gawk -F, 'NR>1 { sum[$2] += $4 } END { for (k in sum) print k, sum[k] }' metrics.csv`

## Goose Monorepo Rule (98/2)

- Do **not** grep compiler-proved semantics: use `goose query tables <file> --table=fns,effects,call_edges`, `goose query effects|validity`, `goose check --unslop`, or `goose tla review --format=agent` directly, then `read_file` exact line ranges.
