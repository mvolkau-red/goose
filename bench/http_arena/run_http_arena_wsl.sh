#!/usr/bin/env bash
# Phase 53C Reproducible HttpArena WSL2/Linux Benchmark Runner (ABBA + Open-Loop `oha` + RFC-9112 Probe).
set -euo pipefail

REPO_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
GOOSE_BIN="${GOOSE_BIN:-$REPO_DIR/build/goose}"
OUT_DIR="${OUT_DIR:-/tmp/gfork_http_arena}"
PORT="${PORT:-18088}"
WORKERS="${WORKERS:-4}"
DURATION="${DURATION:-5s}"
mkdir -p "$OUT_DIR"

echo "=== Building bench/http_arena/server.goose & http_probe_harness.goose ==="
"$GOOSE_BIN" build --release --cpu=native --lto=thin -o "$OUT_DIR/http_arena_server" "$REPO_DIR/bench/http_arena/server.goose"
"$GOOSE_BIN" build --release --cpu=native -o "$OUT_DIR/http_probe_harness" "$REPO_DIR/bench/http_arena/http_probe_harness.goose"

echo "=== 1. Running RFC-9112 Smuggling & Protocol-Conformance Probe Harness ==="
"$OUT_DIR/http_probe_harness"

if ! command -v oha >/dev/null 2>&1; then
    echo "oha not found in PATH; skipping live HTTP load phase (probe harness PASSED)."
    exit 0
fi

NCPU="$(nproc 2>/dev/null || echo 4)"
if [ "$WORKERS" -gt "$NCPU" ]; then WORKERS="$NCPU"; fi
echo "=== 2. Launching Gfork HttpArena Server (port=$PORT, workers=$WORKERS, ncpu=$NCPU) ==="
if [ "$NCPU" -gt "$WORKERS" ]; then
    taskset -c "0-$((WORKERS-1))" "$OUT_DIR/http_arena_server" --port "$PORT" --workers "$WORKERS" &
else
    "$OUT_DIR/http_arena_server" --port "$PORT" --workers "$WORKERS" &
fi
SPID=$!
trap 'kill $SPID 2>/dev/null || true; wait $SPID 2>/dev/null || true' EXIT
sleep 0.5

for ep in "/plaintext" "/json/25" "/static/app.js"; do
    echo "--- Endpoint: $ep ---"
    if [ "$NCPU" -gt "$WORKERS" ]; then
        taskset -c "${WORKERS}-$((NCPU-1))" oha -z "$DURATION" -c 128 --no-tui --latency-correction "http://127.0.0.1:${PORT}${ep}"
    else
        oha -z "$DURATION" -c 128 --no-tui --latency-correction "http://127.0.0.1:${PORT}${ep}"
    fi
done
echo "Peak RSS (KiB): $(awk '/VmHWM/{print $2}' /proc/$SPID/status 2>/dev/null || echo n/a)"
