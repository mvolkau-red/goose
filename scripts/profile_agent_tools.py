#!/usr/bin/env python3
"""Post-hoc Antigravity agent tool-call profiler (Phase 39 Step 0).

Reads an Antigravity `transcript.jsonl` log and summarizes tool call counts,
total wall-clock time, p50/p95/max durations, and slowest commands grouped by
bucket (win_build, wsl_build, goose_cli, subagents, file_ops, git_other).

Usage:
    python3 scripts/profile_agent_tools.py <path/to/transcript.jsonl> [--top 12]
"""
import argparse
import datetime as dt
import json
import re
import statistics
import sys
from collections import defaultdict

TS_CREATED_RE = re.compile(r"^Created At:\s*(.+)$", re.MULTILINE)
TS_COMPLETED_RE = re.compile(r"^Completed At:\s*(.+)$", re.MULTILINE)


def parse_ts(raw):
    if not raw or not isinstance(raw, str):
        return None
    try:
        return dt.datetime.fromisoformat(raw.strip().replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def classify(tool_name, args):
    if tool_name in ("invoke_subagent", "send_message", "manage_subagents"):
        return "subagents"
    if tool_name in ("read_file", "write_file", "edit_file"):
        return "file_ops"
    if tool_name == "run_command":
        cmd = str(args.get("CommandLine", "")) if isinstance(args, dict) else ""
        low = cmd.lower()
        if "wsl" in low and ("cmake" in low or "ninja" in low or "setup_wsl" in low):
            return "wsl_build"
        if "cmake" in low or "ninja" in low:
            return "win_build"
        if "goose" in low:
            return "goose_cli"
        if "git " in low:
            return "git_other"
        return "shell_other"
    return "meta_other"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("transcript", help="Path to transcript.jsonl")
    ap.add_argument("--top", type=int, default=12, help="Top slowest tool calls to print")
    opts = ap.parse_args()

    buckets = defaultdict(list)
    events = []
    pending_calls = []

    with open(opts.transcript, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            rtype = rec.get("type") or ""
            if rtype == "PLANNER_RESPONSE" and isinstance(rec.get("tool_calls"), list):
                for tc in rec["tool_calls"]:
                    name = tc.get("name") or ""
                    args = tc.get("arguments") or tc.get("args") or {}
                    if isinstance(args, str):
                        try:
                            args = json.loads(args)
                        except json.JSONDecodeError:
                            args = {}
                    pending_calls.append((name, args))
            elif rtype == "GENERIC" and pending_calls:
                name, args = pending_calls.pop(0)
                content = str(rec.get("content") or "")
                m0 = TS_CREATED_RE.search(content)
                m1 = TS_COMPLETED_RE.search(content)
                t0 = parse_ts(m0.group(1)) if m0 else None
                t1 = parse_ts(m1.group(1)) if m1 else None
                dur_s = max(0.0, t1 - t0) if (t0 is not None and t1 is not None) else 0.0
                bucket = classify(name, args)
                buckets[bucket].append(dur_s)
                lbl = (
                    args.get("toolSummary")
                    or args.get("Role")
                    or args.get("Path")
                    or name
                    if isinstance(args, dict)
                    else name
                )
                events.append((dur_s, bucket, name, str(lbl)[:72]))

    total_calls = sum(len(v) for v in buckets.values())
    total_s = sum(sum(v) for v in buckets.values())
    print(f"Transcript: {opts.transcript}  (calls={total_calls}, measured_wall={total_s:.1f}s)\n")
    print(f"{'Bucket':<14} {'Calls':>6} {'Total(s)':>10} {'p50(s)':>8} {'p95(s)':>8} {'Max(s)':>8}")
    print("-" * 60)
    for b, vals in sorted(buckets.items(), key=lambda kv: -sum(kv[1])):
        sv = sorted(vals)
        p50 = statistics.median(sv) if sv else 0.0
        p95 = sv[min(len(sv) - 1, int(len(sv) * 0.95))] if sv else 0.0
        print(f"{b:<14} {len(sv):>6} {sum(sv):>10.1f} {p50:>8.2f} {p95:>8.2f} {max(sv):>8.2f}")

    events.sort(key=lambda e: -e[0])
    if events and events[0][0] > 0:
        print(f"\nTop {min(opts.top, len(events))} slowest calls:")
        for val, b, tool, lbl in events[: opts.top]:
            if val <= 0:
                break
            print(f"  {val:7.2f}s  [{b:<11}] {tool}: {lbl}")


if __name__ == "__main__":
    sys.exit(main())
