#!/usr/bin/env bash
# Stage 34B: WSL2/Linux Head-to-Head Benchmark & `goose asm` Mechanical-Sympathy Audit
set -euo pipefail

GOOSE_BIN="${GOOSE_BIN:-./build/goose}"
WORK_DIR="${WORK_DIR:-/tmp/bench_gfork_kv}"
mkdir -p "$WORK_DIR"

echo "=== [1/3] Building & Running GforkKV vs SQLite 3.49.1 WAL + Wire P16 ==="
"$GOOSE_BIN" build --release --cpu=native -o "$WORK_DIR/compare" bench/gfork_kv/compare.goose
"$WORK_DIR/compare" --work-dir "$WORK_DIR" --save-baseline "$WORK_DIR/baseline.json"
"$WORK_DIR/compare" --work-dir "$WORK_DIR" --baseline "$WORK_DIR/baseline.json" --max-regress 15

echo "=== [2/3] Running goose asm Mechanical-Sympathy Audit on Hot GforkKV Lookup ==="
"$GOOSE_BIN" asm --cpu=native bench/gfork_kv/compare.goose gfork_kv::kv_find_slot || true

echo "=== [3/3] Optional External Rivals (memtier_benchmark / valkey-server) ==="
if command -v memtier_benchmark >/dev/null 2>&1; then
    "$GOOSE_BIN" build --release --cpu=native -o "$WORK_DIR/gfork_node" bench/gfork_kv/gfork_node.goose
    "$WORK_DIR/gfork_node" --port 19379 --durability volatile > "$WORK_DIR/node.log" 2>&1 &
    NPID=$!
    sleep 1
    memtier_benchmark -s 127.0.0.1 -p 19379 -P redis --pipeline=16 -t 1 -c 8 -n 5000 --ratio=1:10 || true
    kill -9 "$NPID" >/dev/null 2>&1 || true
else
    echo "note: memtier_benchmark not installed in WSL2; embedded SQLite WAL + internal P16 wire/RESP3 benchmarks completed."
fi
