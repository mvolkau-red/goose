# Gfork Agent CLI & Verified Memory Suite (`gmem`, `ggrep`, `gfd`, `gdu`, `gjq`, `gawk`)

Gfork ships **six** standalone, zero-C-dependency pure-Goose CLI binaries (`tools/cli/*.goose`, built in one command via `goose do cli-tools` and bundled in release archives by `scripts/package_release.py`) for drop-in use on both Goose and polyglot (`.ts`/`.py`/`.cs`/`.rs`/`.go`) repositories: **5 core scan/triage binaries (`~1.64–1.77 MiB` total stripped** vs. `21.6 MiB` for `rg + fd + dua + jaq + goawk`) plus **`gmem`**, a verified OWASP-ASI06 anti-poisoned agent memory, `fff`-class workspace index, MCP server, `0x474B` `AF_UNIX` UDS daemon, and `--shared --symbol-prefix=gmem_` C-ABI library.

## Quick Reference

| Binary | Role | Key Agent-Economy Flags | Highlighted Performance (Fair Drained-`pipe()` WSL2 & Phase 49C) |
| :--- | :--- | :--- | :--- |
| **`gmem`** | Verified Merkle-Zoom agent memory, zero-loss SDLC ledger, `fff`-class code index, MCP & `0x474B` UDS daemon | `init`, `wake`, `find`, `zoom`, `note`, `link`, `nap`, `sync`, `verify`, `sdlc`, `serve` (`--uds`, `--mcp`) | WAL write **`7.0–15.1 µs`** (`3.1–6.6×` SQLite FTS5); SIMD recall **`21.8–40.3 µs`**; UDS RTT **`93.2 µs`** (`19.2×` WSL2 spawn); CSR PPR **`9.2–44 µs`** (`0%` hijack, 12/12 ASI06 blocked) |
| **`ggrep`** | Parallel AVX2 literal/regex + `.zst`/`.gz`/`.lz4` search | `-A`/`-B`/`-C N`, `--max-columns N`, `--max-total N`, `--max-bytes N`, `--matrix`, `--cas-spill`, `--scrub`, `-z`, `-g GLOB`, `-l`, `-c`, `-F`, `-n` | `2.18×` `rg -z` / `2.52×` `ugrep -z` on `.gz` (`4.67 MiB` RSS); `1.03×` `rg -z` / `1.14×` `ugrep -z` on `.zst`; `--matrix` `13.4×` & `--cas-spill` `210.1×` token cuts at `100%` recall |
| **`gfd`** | Parallel `d_type` + `.gitignore` file finder | `--map`, `-E`/`--exclude GLOB`, `--max-results N`, `-e EXT`, `-t f\|d\|l`, `-d N` | `1.10×` `fd` / `3.66×` `bfs` (`9.00 ms`, `2.50×` less RAM) |
| **`gdu`** | Parallel `getdents64`/`fstatat` + 128-bit inode disk usage | `--top N` (implies `--sort`), `-h`, `-d N`, `-s`, `-a`, `-c` | `4.30×` GNU `du` / `2.60×` `dua` / `2.12×` `dust` (`2.18 MiB` RSS, `90 KiB` ELF) |
| **`gjq`** | Zero-DOM `FastPlan` + streaming 4 MiB chunked JSON/NDJSON | `--schema`, `-c`, `-r`, `-e`, `-s`, `-n`, `--arg`, streaming stdin (`-`) | `23.6–30.2×` `jaq` / `11.0–12.2×` `jq` / `31.0–60.7×` `gojq`; `--schema` `39.7×` token cut |
| **`gawk`** | Bytecode VM + auto-parallel `@monoid` CSV/text processor | `-F SEP`, `-v k=v`, `-f prog` | `9.5–16.3×` GNU `gawk` / `2.5–6.1×` `mawk` (`23 MiB` RSS, `0-diff`) |

## Building Standalone Binaries

```bash
# Build & stage all 6 binaries via build.goose:
goose do cli-tools

# Or build individually:
goose build --release -o gmem  tools/cli/gmem.goose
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

For AI coding agents (Antigravity, Codex, Cursor), load [`.agents/skills/gfork-cli/SKILL.md`](../.agents/skills/gfork-cli/SKILL.md) (85 lines, portable Agent Toolkit) to enforce `gmem` wake/SDLC, the 3-tier CLI funnel, and 98/2 `goose` queries automatically.
