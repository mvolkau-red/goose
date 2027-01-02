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

USE_OHA=1
if ! command -v oha >/dev/null 2>&1; then
    USE_OHA=0
    echo "oha not found in PATH; falling back to zero-C io_ring bench/fourneau/compare.goose."
    (cd "$REPO_DIR" && "$GOOSE_BIN" build --release --cpu=native -o "$OUT_DIR/fourneau_compare" bench/fourneau/compare.goose)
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
    if [ "$USE_OHA" -eq 1 ]; then
        if [ "$NCPU" -gt "$WORKERS" ]; then
            taskset -c "${WORKERS}-$((NCPU-1))" oha -z "$DURATION" -c 128 --no-tui --latency-correction "http://127.0.0.1:${PORT}${ep}"
        else
            oha -z "$DURATION" -c 128 --no-tui --latency-correction "http://127.0.0.1:${PORT}${ep}"
        fi
    else
        if [ "$NCPU" -gt "$WORKERS" ]; then
            taskset -c "${WORKERS}-$((NCPU-1))" "$OUT_DIR/fourneau_compare" --port "$PORT" --name "HttpArena $ep" \
                --mode=p1 --conns 64 --workers 4 --duration "$DURATION" --path "$ep" --bench-card
        else
            "$OUT_DIR/fourneau_compare" --port "$PORT" --name "HttpArena $ep" \
                --mode=p1 --conns 64 --workers 4 --duration "$DURATION" --path "$ep" --bench-card
        fi
    fi
done
echo "Peak RSS (KiB): $(awk '/VmHWM/{print $2}' /proc/$SPID/status 2>/dev/null || echo n/a)"
