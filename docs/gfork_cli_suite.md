# Gfork Agent CLI Suite (`ggrep`, `gfd`, `gdu`, `gjq`, `gawk`)

Gfork ships five standalone, zero-C-dependency pure-Goose CLI binaries (`tools/cli/*.goose`, **`~1.64 MiB` total stripped** vs. `21.6 MiB` for `rg + fd + dua + jaq + goawk`), bundled automatically in release archives (`scripts/package_release.py`) for drop-in use on both Goose and polyglot (`.ts`/`.py`/`.cs`/`.rs`/`.go`) repositories.

## Quick Reference

| Binary | Role | Key Agent-Economy Flags | Highlighted Performance (Fair Drained-`pipe()` WSL2) |
| :--- | :--- | :--- | :--- |
| **`ggrep`** | Parallel AVX2 literal/regex + `.zst`/`.gz`/`.lz4` search | `-A`/`-B`/`-C N`, `--max-columns N`, `--max-total N`, `--max-bytes N`, `-z`, `-g GLOB`, `-l`, `-c`, `-F`, `-n` | `2.17×` `rg -z` / `2.20×` `ugrep -z` on `.gz` (`4.6 MiB` RSS); `1.32×` `ugrep -z` on `.zst` |
| **`gfd`** | Parallel `d_type` + `.gitignore` file finder | `-E`/`--exclude GLOB`, `--max-results N`, `-e EXT`, `-t f\|d\|l`, `-d N` | `1.30×` `fd` / `4.20×` `bfs` (`7.7 ms`) |
| **`gdu`** | Parallel `getdents64`/`fstatat` + 128-bit inode disk usage | `--top N` (implies `--sort`), `-h`, `-d N`, `-s`, `-a`, `-c` | `4.46×` GNU `du` (`2.2 MiB` RSS) |
| **`gjq`** | Zero-DOM `FastPlan` + streaming 4 MiB chunked JSON/NDJSON | `-c`, `-r`, `-e`, `-s`, `-n`, `--arg`, streaming stdin (`-`) | `22–30×` `jaq` / `10–13×` `jq` / `30–60×` `gojq` |
| **`gawk`** | Bytecode VM + auto-parallel `@monoid` CSV/text processor | `-F SEP`, `-v k=v`, `-f prog` | `8.2–14.7×` GNU `gawk` / `2.4–5.5×` `mawk` (`23 MiB` RSS) |

## Building Standalone Binaries

```bash
goose build --release -o ggrep tools/cli/ggrep.goose
goose build --release -o gfd   tools/cli/gfd.goose
goose build --release -o gdu   tools/cli/gdu.goose
goose build --release -o gjq   tools/cli/gjq.goose
goose build --release -o gawk  tools/cli/gawk.goose
```

## Token-Economy & Polyglot Playbook

### 1. Cold Workspace Orientation (`gfd` + `gdu`)
```bash
# Map project structure while excluding build artifacts & minified bundles:
gfd -d 3 -E dist -E build -E node_modules -E '*.min.js' --max-results 100

# Identify the largest directories/artifacts first:
gdu --top 15 -h -d 2 .
```

### 2. Bounded Search with Context (`ggrep`)
- **`-A N` / `-B N` / `-C N`** emit matching lines with surrounding context (`-` separator for context lines, `--` between disjoint hunks), avoiding follow-up file reads. When `-A`/`-B`/`-C` are unused (`0`), non-context hot paths run at `0.0%` overhead.
- **`--max-columns N`** truncates any single emitted line beyond `N` bytes with `...[+K B]`, preventing a single hit in a minified `.js`/`.json`/lockfile from flooding context windows.
- **`--max-total N` & `--max-bytes N`** bound total matches and total output bytes globally across all files/workers and append a 1-line self-teaching truncation footer (`[shown=40/418 | next: -l | --max-total 100]`).
- **Avoid `--json` for plain LLM reading**: plain `path:line:text` uses `2.2–3.5×` fewer tokens than repeated JSON keys.

```bash
# Tier 1: locate matching files
ggrep -l -g '*.ts' 'createSession' src/

# Tier 2: bounded matches with 2 lines of context & minified-line guard
ggrep -n -C 2 --max-columns 160 --max-total 40 --max-bytes 12000 'createSession' src/
```

### 3. Compressed Logs, Streaming NDJSON & CSV Pipes
```bash
# Search .zst/.gz/.lz4 directly (0 zcat/zstdcat forks) -> 4 MiB chunked streaming gjq:
ggrep -z -F '"status":500' --max-total 50 logs/*.zst | gjq -c '{ts,svc,err}'

# Parallel monoid aggregation over multi-MB CSVs:
gawk -F, 'NR>1 { tot[$2] += $3 } END { for (k in tot) print k, tot[k] }' sales.csv
```

## Agent Skill Integration

For AI coding agents (Antigravity, Codex, Cursor), load [`.agents/skills/gfork-cli/SKILL.md`](../.agents/skills/gfork-cli/SKILL.md) (45 lines, ~30-token idle frontmatter tax) to enforce the 3-tier funnel automatically.
