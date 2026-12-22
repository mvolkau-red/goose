---
name: gfork-cli
description: Token-economical workspace search, log/JSON/CSV triage, and disk analysis using Gfork's 5 pure-Goose CLI binaries (`ggrep`, `gfd`, `gdu`, `gjq`, `gawk`). Use on both Goose and polyglot repos to avoid minified-line blowups, redundant read turns, and unnecessary `--json` token bloat.
---

# Gfork Agent CLI Workflow (`ggrep` / `gfd` / `gdu` / `gjq` / `gawk`)

Keep search output bounded, lossless, and cheap in LLM tokens. Prefer plain compact output over `--json` (which adds a `2.2–3.5×` key-repetition tax) unless downstream code parses NDJSON.

## 3-Tier Discovery Funnel (Never Dump Unbounded Output)

1. **Orient first (`gfd` / `gdu`)**:
   ```bash
   gfd -d 3 -E dist -E node_modules -E '*.min.js' --max-results 80
   gdu --top 15 -h -d 2 .
   ```
2. **Count/locate before reading (`ggrep -l` / `-c`)**:
   ```bash
   ggrep -l -F 'needle' src/
   ggrep -c -g '*.ts' 'pattern' .
   ```
3. **Pull bounded context in 1 turn (`ggrep -n -C` + column/total/byte caps)**:
   ```bash
   ggrep -n -C 2 --max-columns 160 --max-total 40 --max-bytes 12000 'pattern' .
   ```
   - Always pass `--max-columns 160` on polyglot/web repos to neutralize minified `.js`/`.json`/`.svg`/lockfile lines.
   - Respect the 1-line truncation footer (`[shown=X/Y | next: ...]`) to narrow with `-g`/`-l` instead of re-running blindly.

## High-Volume Logs, Archives, NDJSON & CSV

- **Compressed logs (`.zst`/`.gz`/`.lz4`, zero `zcat`/`zstdcat` forks)**:
  ```bash
  ggrep -z -F '"status":500' --max-total 50 logs/*.zst | gjq -c '{ts,svc,err}'
  ```
- **Streaming NDJSON / large JSON (`gjq` 4 MiB chunked stdin, `20–30×` faster than `jaq`)**:
  ```bash
  gjq -c 'select(.level=="error") | {ts,msg}' < events.ndjson
  ```
- **CSV / tabular aggregation (`gawk` auto-parallel `@monoid`, `8–15×` faster than GNU `gawk`)**:
  ```bash
  gawk -F, 'NR>1 { sum[$2] += $4 } END { for (k in sum) print k, sum[k] }' metrics.csv
  ```

## Goose Monorepo Rule (98/2)

- Do **not** grep compiler-proved semantics: use `goose query effects|validity`, `goose check --unslop`, or `goose tla review --format=agent` directly, then `read_file` exact line ranges.
