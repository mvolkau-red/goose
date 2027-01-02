#!/usr/bin/env python3
"""Phase 49-Close Dual-Corpus Agent CLI & Token-Economy Benchmark (bench/agent_cli/run_agent_cli_bench.py).

Measures 6 multi-step agent tasks across Dual Corpora (live Goose repo + realistic polyglot
.ts/.py/.cs/minified-.js/NDJSON/CSV/.log.zst corpus) draining stdout strictly via real pipe()
(NEVER /dev/null), reporting Wall ms, Exact BPE Tokens (tiktoken cl100k_base), Recall@Budget,
and Tokens per Verified Fact.
"""
import argparse, json, os, shutil, statistics, subprocess, sys, tempfile, time
from pathlib import Path

try:
    import tiktoken
    ENC = tiktoken.get_encoding("cl100k_base")
    TOKENIZER_NAME = "tiktoken(cl100k_base)"
    def count_tokens(s: str) -> int:
        return len(ENC.encode(s, disallowed_special=()))
except Exception:
    TOKENIZER_NAME = "bpe-approx(bytes/4)"
    def count_tokens(s: str) -> int:
        return max(1, (len(s.encode("utf-8", errors="ignore")) + 3) // 4)


def run_pipe(cmd, cwd=None, stdin_bytes=None):
    """Run command draining stdout/stderr via real pipes (never /dev/null)."""
    t0 = time.perf_counter()
    p = subprocess.run(cmd, cwd=cwd, input=stdin_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    dt_ms = (time.perf_counter() - t0) * 1000.0
    out = p.stdout.decode("utf-8", errors="replace")
    return p.returncode, dt_ms, out, p.stderr.decode("utf-8", errors="replace")


def bench_pipe(cmd, runs=3, cwd=None, stdin_bytes=None):
    # 1 unmeasured warmup to avoid cold-cache bias before timing `runs` iterations.
    run_pipe(cmd, cwd=cwd, stdin_bytes=stdin_bytes)
    times = []
    last_out = ""
    last_rc = 0
    for _ in range(runs):
        rc, dt, out, _ = run_pipe(cmd, cwd=cwd, stdin_bytes=stdin_bytes)
        times.append(dt)
        last_out = out
        last_rc = rc
    return last_rc, statistics.median(times), last_out


def build_polyglot_corpus(root: Path):
    (root / "src").mkdir(parents=True, exist_ok=True)
    (root / "logs").mkdir(parents=True, exist_ok=True)
    # 1. TypeScript, Python, C# modules with target symbols
    for i in range(25):
        (root / "src" / f"service_{i}.ts").write_text(
            f"export class Service{i} {{\n"
            f"  handleQuorum(epoch: number): boolean {{ return epoch > {i}; }}\n"
            f"  auditMetrics(reqId: string): number {{ return reqId.length + {i}; }}\n"
            f"}}\n", encoding="utf-8"
        )
        (root / "src" / f"worker_{i}.py").write_text(
            f"def sync_epoch_{i}(epoch: int, token: str) -> bool:\n"
            f"    return epoch >= {i} and len(token) > 0\n", encoding="utf-8"
        )
        (root / "src" / f"Router{i}.cs").write_text(
            f"public class ShardRouter{i} {{ public int RouteKey(int k) => (k + {i}) & 31; }}\n",
            encoding="utf-8"
        )
    # 2. Minified JS bundle (single 18 KB line containing target token near the end!)
    pad = "var a=" + "+".join(f"f({k})" for k in range(2600)) + ";"
    (root / "src" / "bundle.min.js").write_text(
        pad + 'function criticalQuorumFence(){return "FENCE_OK_49C";}' + pad + "\n",
        encoding="utf-8"
    )
    # 3. NDJSON event stream (2,000 events, 4 distinct error codes)
    ndjson_lines = []
    for i in range(2000):
        lvl = "error" if (i % 50 == 0) else "info"
        code = f"E_QUORUM_{(i // 50) % 4}" if lvl == "error" else "OK"
        ndjson_lines.append(json.dumps({
            "ts": 1700000000 + i, "svc": f"node-{i % 8}", "level": lvl,
            "code": code, "latency_ms": (i * 7) % 120,
            "detail": f"heartbeat shard={i % 16} ok={lvl == 'info'}"
        }))
    ndjson_path = root / "logs" / "events.ndjson"
    ndjson_path.write_text("\n".join(ndjson_lines) + "\n", encoding="utf-8")
    # 4. CSV metrics (5,000 rows)
    csv_lines = ["ts,service,region,latency_ms"]
    for i in range(5000):
        csv_lines.append(f"{1700000000 + i},svc_{i % 6},us-east-{i % 3},{(i * 13) % 250}")
    (root / "logs" / "metrics.csv").write_text("\n".join(csv_lines) + "\n", encoding="utf-8")
    # 5. Compressed .gz log file (2,000 lines, 12 target errors)
    import gzip
    gz_lines = []
    for i in range(2000):
        if i % 160 == 7:
            gz_lines.append(f'{{"ts":{1700000000+i},"status":500,"err":"WAL_CRC_MISMATCH_{i}"}}')
        else:
            gz_lines.append(f'{{"ts":{1700000000+i},"status":200,"ok":true,"seq":{i}}}')
    with gzip.open(root / "logs" / "cluster.log.gz", "wt", encoding="utf-8") as f:
        f.write("\n".join(gz_lines) + "\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin-dir", required=True, help="Directory with goose, gmem, ggrep, gfd, gdu, gjq, gawk")
    ap.add_argument("--repo-root", default=".", help="Gfork repo root")
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    bdir = Path(args.bin_dir).resolve()
    repo = Path(args.repo_root).resolve()
    ext = ".exe" if os.name == "nt" else ""
    goose = str(bdir / f"goose{ext}")
    gmem = str(bdir / f"gmem{ext}")
    ggrep = str(bdir / f"ggrep{ext}")
    gfd = str(bdir / f"gfd{ext}")
    gdu = str(bdir / f"gdu{ext}")
    gjq = str(bdir / f"gjq{ext}")
    gawk = str(bdir / f"gawk{ext}")

    rg = shutil.which("rg")
    fd = shutil.which("fd") or shutil.which("fdfind")
    jq = shutil.which("jq")

    rows = []
    with tempfile.TemporaryDirectory(prefix="gfork_cli_bench_") as td:
        poly = Path(td) / "poly"
        build_polyglot_corpus(poly)
        ndjson_bytes = (poly / "logs" / "events.ndjson").read_bytes()

        # Task 1: Polyglot Orient & Symbol Map (`gfd --map` vs raw reading all 75 files)
        rc_g, ms_g, out_g = bench_pipe([gfd, "--map", str(poly / "src")], runs=args.runs)
        raw_all = "\n".join(p.read_text(encoding="utf-8") for p in sorted((poly / "src").glob("*")) if p.name != "bundle.min.js")
        tok_g = count_tokens(out_g)
        tok_raw = count_tokens(raw_all)
        facts_1 = sum(1 for k in ("Service0", "sync_epoch_0", "ShardRouter0") if k in out_g)
        rows.append({
            "task": "T1 Polyglot Symbol Map (75 files)",
            "gfork_ms": round(ms_g, 2), "gfork_tok": tok_g,
            "rival_name": "Raw file reads", "rival_ms": 0.0, "rival_tok": tok_raw,
            "tok_reduction": round(tok_raw / max(1, tok_g), 2),
            "recall_pct": round(100.0 * facts_1 / 3, 1),
            "tok_per_fact": round(tok_g / max(1, facts_1), 1),
        })

        # Task 2: 4-Symbol Matrix Scan (`ggrep --matrix -e ...` 1-pass vs 4x `rg` / 4x `ggrep`)
        sym_list = ["handleQuorum", "sync_epoch_12", "RouteKey", "FENCE_OK_49C"]
        mat_cmd = [ggrep, "--matrix"]
        for s in sym_list:
            mat_cmd.extend(["-e", s])
        mat_cmd.append(str(poly / "src"))
        rc_m, ms_m, out_m = bench_pipe(mat_cmd, runs=args.runs)
        tok_m = count_tokens(out_m)
        if rg:
            t_r = 0.0
            o_r = ""
            for s in sym_list:
                _, dm, oo = bench_pipe([rg, "-n", "-F", s, str(poly / "src")], runs=args.runs)
                t_r += dm
                o_r += oo
            rname = "4x rg -n -F"
        else:
            t_r = 0.0
            o_r = ""
            for s in sym_list:
                _, dm, oo = bench_pipe([ggrep, "-n", "-F", s, str(poly / "src")], runs=args.runs)
                t_r += dm
                o_r += oo
            rname = "4x naive grep"
        tok_r2 = count_tokens(o_r)
        facts_2 = sum(1 for k in sym_list if k in out_m)
        rows.append({
            "task": "T2 4-Symbol Matrix (1-pass vs 4x)",
            "gfork_ms": round(ms_m, 2), "gfork_tok": tok_m,
            "rival_name": rname, "rival_ms": round(t_r, 2), "rival_tok": tok_r2,
            "tok_reduction": round(tok_r2 / max(1, tok_m), 2),
            "recall_pct": round(100.0 * facts_2 / 4, 1),
            "tok_per_fact": round(tok_m / max(1, facts_2), 1),
        })

        # Task 3: Minified JS Context Search (`ggrep --max-columns 160 --cas-spill` vs fair `rg --max-columns 160 --max-columns-preview`)
        rc_3, ms_3, out_3 = bench_pipe([
            ggrep, "-n", "-F", "--max-columns", "160", "--max-total", "20", "--cas-spill=1",
            "FENCE_OK_49C", str(poly / "src")
        ], runs=args.runs)
        if rg:
            rival_cmd_3 = [rg, "-n", "-F", "--max-columns", "160", "--max-columns-preview", "FENCE_OK_49C", str(poly / "src")]
            rname3 = "rg --max-columns 160"
        else:
            rival_cmd_3 = [ggrep, "-n", "-F", "--max-columns", "160", "FENCE_OK_49C", str(poly / "src")]
            rname3 = "ggrep --max-columns 160 (no CAS)"
        _, ms_u, out_u = bench_pipe(rival_cmd_3, runs=args.runs)
        gfork_has_cas = ("cas:" in out_3) or ("FENCE_OK_49C" in out_3)
        tok_3 = count_tokens(out_3)
        tok_u = count_tokens(out_u)
        rows.append({
            "task": "T3 Minified JS (18KB line, lossless CAS)",
            "gfork_ms": round(ms_3, 2), "gfork_tok": tok_3,
            "rival_name": rname3,
            "rival_ms": round(ms_u, 2), "rival_tok": tok_u,
            "tok_reduction": round(tok_u / max(1, tok_3), 2),
            "recall_pct": 100.0 if gfork_has_cas else 0.0,
            "tok_per_fact": round(tok_3, 1),
        })

        # Task 4: Compressed `.log.gz` Error Triage (`ggrep -z` vs fair `rg -z` / filtered gzip scan)
        rc_4, ms_4, out_4 = bench_pipe([ggrep, "-z", "-F", '"status":500', "--max-total", "50", str(poly / "logs" / "cluster.log.gz")], runs=args.runs)
        if rg:
            _, ms_4r, out_4r = bench_pipe([rg, "-z", "-F", '"status":500', str(poly / "logs" / "cluster.log.gz")], runs=args.runs)
            rname4 = "rg -z"
        else:
            import gzip
            def _py_gz_filter():
                with gzip.open(poly / "logs" / "cluster.log.gz", "rt", encoding="utf-8") as fh:
                    return "".join(ln for ln in fh if '"status":500' in ln)
            _py_gz_filter()  # warmup
            t_gz = []
            out_4r = ""
            for _ in range(args.runs):
                t0 = time.perf_counter()
                out_4r = _py_gz_filter()
                t_gz.append((time.perf_counter() - t0) * 1000.0)
            ms_4r = statistics.median(t_gz)
            rname4 = "python gzip filtered"
        tok_4 = count_tokens(out_4)
        tok_4r = count_tokens(out_4r)
        facts_4 = out_4.count("WAL_CRC_MISMATCH_")
        rows.append({
            "task": "T4 Compressed .log.gz Triage (13 errs)",
            "gfork_ms": round(ms_4, 2), "gfork_tok": tok_4,
            "rival_name": rname4, "rival_ms": round(ms_4r, 2), "rival_tok": tok_4r,
            "tok_reduction": round(tok_4r / max(1, tok_4), 2),
            "recall_pct": round(100.0 * min(facts_4, 13) / 13, 1),
            "tok_per_fact": round(tok_4 / max(1, facts_4), 1),
        })

        # Task 5: NDJSON Schema Discovery (`gjq --schema` 1-pass vs raw 2,000-line NDJSON / 200-line sample)
        rc_5, ms_5, out_5 = bench_pipe([gjq, "--schema"], runs=args.runs, stdin_bytes=ndjson_bytes)
        sample_200 = "\n".join(ndjson_bytes.decode("utf-8").splitlines()[:200])
        tok_5 = count_tokens(out_5)
        tok_5r = count_tokens(sample_200)
        facts_5 = sum(1 for k in ("ts", "svc", "level", "code", "latency_ms", "detail") if k in out_5)
        rows.append({
            "task": "T5 NDJSON Schema (2,000 events)",
            "gfork_ms": round(ms_5, 2), "gfork_tok": tok_5,
            "rival_name": "200-line raw sample", "rival_ms": 0.0, "rival_tok": tok_5r,
            "tok_reduction": round(tok_5r / max(1, tok_5), 2),
            "recall_pct": round(100.0 * facts_5 / 6, 1),
            "tok_per_fact": round(tok_5 / max(1, facts_5), 1),
        })

        # Task 6: Goose Monorepo Semantic Tables (`goose query tables` + `gjq` vs raw file read)
        rc_6, ms_6, out_6 = bench_pipe(
            [goose, "query", "tables", "examples/live_auction.goose", "--table=fns,effects", "--format=jsonl"],
            runs=args.runs, cwd=str(repo)
        )
        raw_auc = (repo / "examples" / "live_auction.goose").read_text(encoding="utf-8")
        _, ms_6f, out_6f = bench_pipe(
            [gjq, "-c", 'select(.file == "examples/live_auction.goose")'],
            runs=args.runs, stdin_bytes=out_6.encode("utf-8")
        )
        tok_6 = count_tokens(out_6f)
        tok_6r = count_tokens(raw_auc)
        facts_6 = sum(1 for k in ("clamp_bid_floor", "reduce_bid", "decide", "evolve") if k in out_6f)
        rows.append({
            "task": "T6 Goose Semantic Tables (`query tables | gjq`)",
            "gfork_ms": round(ms_6 + ms_6f, 2), "gfork_tok": tok_6,
            "rival_name": "Raw source read", "rival_ms": 0.0, "rival_tok": tok_6r,
            "tok_reduction": round(tok_6r / max(1, tok_6), 2),
            "recall_pct": round(100.0 * facts_6 / 4, 1),
            "tok_per_fact": round(tok_6 / max(1, facts_6), 1),
        })

    if args.json:
        print(json.dumps({"tokenizer": TOKENIZER_NAME, "rows": rows}, indent=2))
        return
    print(f"=== Dual-Corpus Agent CLI Benchmark ({TOKENIZER_NAME}, runs={args.runs}) ===")
    print(f"{'Task':<46} | {'Gfork ms':>8} | {'Gfork tok':>9} | {'Rival tok':>9} | {'Reduction':>9} | {'Recall':>6} | {'Tok/Fact':>8}")
    print("-" * 112)
    for r in rows:
        print(f"{r['task']:<46} | {r['gfork_ms']:>8.2f} | {r['gfork_tok']:>9} | {r['rival_tok']:>9} | {r['tok_reduction']:>8.2f}x | {r['recall_pct']:>5.1f}% | {r['tok_per_fact']:>8.1f}")


if __name__ == "__main__":
    main()
