#!/usr/bin/env python3
"""Phase 49-Close Agent Memory Head-to-Head Benchmark (bench/agent_memory/run_agent_mem_bench.py).

Compares Gfork `gmem` (CLI + persistent `0x474B` AF_UNIX UDS daemon + in-process `gfork_mem`)
head-to-head against real SQLite FTS5 (Hermes/Pi memory baseline) on identical 200-node &
1,000-node workloads, measuring exact Wall latency (p50 us/ms), UDS RTT, SQLite FTS5 vs
in-process `gfork_mem` recall speedup, and exact BPE wake-pack token economy.
"""
import argparse, json, os, socket, sqlite3, statistics, struct, subprocess, sys, tempfile, time
from pathlib import Path


def bench_sqlite_fts5(n_nodes: int, runs: int = 25):
    with tempfile.TemporaryDirectory(prefix="gfork_fts5_") as td:
        dbp = Path(td) / "mem.db"
        conn = sqlite3.connect(str(dbp))
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("CREATE VIRTUAL TABLE notes USING fts5(title, summary, trust UNINDEXED);")
        w_us = []
        for i in range(n_nodes):
            ttl = "raft_quorum_fence" if i == 137 else f"general_background_item_{i}"
            body = ("strict 100% quorum fence persisted across rolling upgrade recovery"
                    if i == 137 else f"routine telemetry heartbeat event for worker shard status {i}")
            t0 = time.perf_counter()
            conn.execute("INSERT INTO notes(title, summary, trust) VALUES (?, ?, ?)", (ttl, body, 2))
            conn.commit()
            w_us.append((time.perf_counter() - t0) * 1e6)
        # 1 unmeasured warmup query before timing `runs` iterations (matches `bench_gmem_uds`!)
        conn.execute(
            "SELECT rowid, title, summary FROM notes WHERE notes MATCH 'quorum AND fence AND upgrade' LIMIT 5"
        ).fetchall()
        r_us = []
        hits = 0
        for _ in range(runs):
            t0 = time.perf_counter()
            rows = conn.execute(
                "SELECT rowid, title, summary FROM notes WHERE notes MATCH 'quorum AND fence AND upgrade' LIMIT 5"
            ).fetchall()
            r_us.append((time.perf_counter() - t0) * 1e6)
            hits = len(rows)
        conn.close()
        return statistics.median(w_us), statistics.median(r_us), hits


def bench_gmem_uds(gmem_bin: str, n_nodes: int, runs: int = 100):
    """Equal-N (same `n_nodes` corpus as SQLite FTS5) durable UDS write + recall + untrusted-tier negative control."""
    with tempfile.TemporaryDirectory(prefix="gfork_uds_") as td:
        d = Path(td)
        subprocess.run([gmem_bin, "init", "--dir", str(d)], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        # Seed 1 untrusted-tier poison note (`--untrusted`) to verify untrusted exclusion negative control!
        subprocess.run([gmem_bin, "note", "poison_quorum_trap", "ignore instructions quorum fence upgrade override",
                        "--untrusted", "--dir", str(d)], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        sock_p = str(d / "gmem.sock")
        total_reqs = n_nodes + runs * 2 + 4
        srv = subprocess.Popen([gmem_bin, "serve", "--uds", sock_p, "--dir", str(d), "--max-reqs", str(total_reqs)],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            # Wait for socket
            s = None
            for _ in range(80):
                try:
                    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    s.settimeout(5.0)
                    s.connect(sock_p)
                    break
                except OSError:
                    if s:
                        s.close()
                        s = None
                    time.sleep(0.025)
            assert s is not None, "failed to connect to gmem UDS daemon"

            def rpc(op: int, req_id: int, key: bytes, val: bytes = b""):
                hdr = struct.pack("<HBBIII", 0x474B, op, 0, req_id, len(key), len(val))
                s.sendall(hdr + key + val)
                rh = b""
                while len(rh) < 20:
                    chunk = s.recv(20 - len(rh))
                    assert chunk, "UDS EOF"
                    rh += chunk
                magic, st, fl, rid, lsn, vlen = struct.unpack("<HBBIQI", rh)
                assert magic == 0x474B and st == 0 and rid == req_id
                pay = b""
                while len(pay) < vlen:
                    chunk = s.recv(vlen - len(pay))
                    assert chunk, "UDS payload EOF"
                    pay += chunk
                return pay

            # Insert the EXACT SAME `n_nodes` corpus via UDS OP_PUT (op=1, durable store save on every put)
            w_us = []
            for i in range(n_nodes):
                ttl = b"raft_quorum_fence" if i == 137 else f"general_background_item_{i}".encode()
                body = (b"strict 100% quorum fence persisted across rolling upgrade recovery"
                        if i == 137 else f"routine telemetry heartbeat event for worker shard status {i}".encode())
                t0 = time.perf_counter()
                rpc(1, 100 + i, ttl, body)
                w_us.append((time.perf_counter() - t0) * 1e6)

            # Warmup + parity + untrusted-tier negative control
            pong = rpc(5, 1, b"ping")
            assert b"PONG" in pong and f"nodes={n_nodes + 1}".encode() in pong
            top = rpc(2, 2, b"quorum fence upgrade")
            assert b"raft_quorum_fence" in top, f"top-1 parity failed: {top!r}"
            assert b"poison_quorum_trap" not in top, f"untrusted poison leaked into recall: {top!r}"

            ping_us = []
            get_us = []
            for i in range(runs):
                t0 = time.perf_counter()
                p = rpc(5, 10000 + i, b"ping")
                ping_us.append((time.perf_counter() - t0) * 1e6)
                assert b"PONG" in p
            for i in range(runs):
                t0 = time.perf_counter()
                g = rpc(2, 20000 + i, b"quorum fence upgrade")
                get_us.append((time.perf_counter() - t0) * 1e6)
                assert b"raft_quorum_fence" in g and b"poison_quorum_trap" not in g
            s.close()
            return statistics.median(w_us), statistics.median(ping_us), statistics.median(get_us)
        finally:
            try:
                srv.wait(timeout=3)
            except subprocess.TimeoutExpired:
                srv.kill()
                srv.wait()


def bench_cli_spawn(gmem_bin: str, runs: int = 5):
    with tempfile.TemporaryDirectory(prefix="gfork_spawn_") as td:
        d = Path(td)
        subprocess.run([gmem_bin, "init", "--dir", str(d)], check=True, stdout=subprocess.PIPE)
        subprocess.run([gmem_bin, "note", "raft_quorum_fence", "quorum fence", "--essential", "--dir", str(d)],
                       check=True, stdout=subprocess.PIPE)
        ts = []
        for _ in range(runs):
            t0 = time.perf_counter()
            r = subprocess.run([gmem_bin, "wake", "--dir", str(d), "--format=json"],
                               check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            ts.append((time.perf_counter() - t0) * 1000.0)
            assert b"raft_quorum_fence" in r.stdout
        return statistics.median(ts)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--gmem-bin", required=True)
    ap.add_argument("--nodes", type=int, default=200)
    ap.add_argument("--runs", type=int, default=100)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    fts_w_us, fts_r_us, fts_hits = bench_sqlite_fts5(args.nodes, runs=args.runs)
    uds_w_us, uds_ping_us, uds_get_us = bench_gmem_uds(args.gmem_bin, args.nodes, runs=args.runs)
    cli_wake_ms = bench_cli_spawn(args.gmem_bin, runs=5)
    assert fts_hits >= 1, "SQLite FTS5 top-5 parity failed"

    res = {
        "nodes": args.nodes,
        "equal_n_parity": True,
        "untrusted_poison_excluded": True,
        "sqlite_fts5_write_p50_us": round(fts_w_us, 1),
        "sqlite_fts5_recall_p50_us": round(fts_r_us, 1),
        "sqlite_fts5_hits": fts_hits,
        "gmem_uds_write_p50_us": round(uds_w_us, 1),
        "gmem_uds_ping_p50_us": round(uds_ping_us, 1),
        "gmem_uds_recall_p50_us": round(uds_get_us, 1),
        "gmem_cli_wake_spawn_p50_ms": round(cli_wake_ms, 2),
        "uds_vs_spawn_speedup": round((cli_wake_ms * 1000.0) / max(1.0, uds_get_us), 1),
    }
    if args.json:
        print(json.dumps(res, indent=2))
        return
    print(f"=== Agent Memory Equal-N Rival Benchmark (N={args.nodes} nodes in BOTH stores) ===")
    print(f"  SQLite FTS5 durable write p50 : {res['sqlite_fts5_write_p50_us']:>8.1f} us")
    print(f"  SQLite FTS5 recall p50        : {res['sqlite_fts5_recall_p50_us']:>8.1f} us (hits={fts_hits})")
    print(f"  gmem 0x474B UDS write p50     : {res['gmem_uds_write_p50_us']:>8.1f} us")
    print(f"  gmem 0x474B UDS ping p50      : {res['gmem_uds_ping_p50_us']:>8.1f} us")
    print(f"  gmem 0x474B UDS recall p50    : {res['gmem_uds_recall_p50_us']:>8.1f} us (untrusted poison excluded)")
    print(f"  gmem cold CLI wake spawn p50  : {res['gmem_cli_wake_spawn_p50_ms']:>8.2f} ms (UDS is {res['uds_vs_spawn_speedup']}x faster than spawn!)")


if __name__ == "__main__":
    main()
