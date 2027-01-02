#!/usr/bin/env bash
# Reproducible 1-vCPU `$12 Server Challenge` k6 benchmark (WSL2 / Linux).
# Pins server to 1 vCPU (`taskset -c 0`) and k6 loader to cores 4-11 (`taskset -c 4-11`).
set -euo pipefail

export PATH="$HOME/.local/bin:$HOME/tools/bin:$PATH"
REPO_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
GOOSE_BIN="${GOOSE_BIN:-/home/dadhi/goose_wsl_unity/goose}"
WORK_DIR="${WORK_DIR:-/tmp/twelve_dollar_bench}"
PORT="${PORT:-18090}"
N_USERS="${N_USERS:-50000}"
N_POSTS="${N_POSTS:-500000}"
VUS="${VUS:-256}"
DURATION="${DURATION:-10s}"

mkdir -p "$WORK_DIR"
export GOOSE_HOME="${GOOSE_HOME:-/tmp/gfork_wsl_gh}"
mkdir -p "$GOOSE_HOME"

echo "=== [1/4] Building bench/twelve_dollar/server.goose (--release --cpu=native --lto=thin) ==="
"$GOOSE_BIN" build --release --cpu=native --lto=thin "$REPO_DIR/bench/twelve_dollar/server.goose" -o "$WORK_DIR/twelve_dollar"
cp "$WORK_DIR/twelve_dollar" "$WORK_DIR/twelve_dollar.stripped"
strip "$WORK_DIR/twelve_dollar.stripped"
echo "Binary size (stripped): $(stat -c%s "$WORK_DIR/twelve_dollar.stripped") bytes"

echo "=== [2/4] Running --selftest (base DB + WAL overlay + quiescent ckpt + HS256 JWT parity) ==="
"$WORK_DIR/twelve_dollar" --selftest --db "$WORK_DIR/selftest.db"

JWT="$("$WORK_DIR/twelve_dollar" --print-jwt)"
DB="$WORK_DIR/challenge.db"
rm -f "$DB" "${DB}-wal" "${DB}-shm"

echo "=== [3/4] Starting 1-vCPU server (taskset -c 0, users=$N_USERS, posts=$N_POSTS) ==="
taskset -c 0 "$WORK_DIR/twelve_dollar" --db "$DB" --port "$PORT" --users "$N_USERS" --posts "$N_POSTS" > "$WORK_DIR/server.log" 2>&1 &
SPID=$!
cleanup() {
    kill "$SPID" 2>/dev/null || true
    wait "$SPID" 2>/dev/null || true
}
trap cleanup EXIT

READY=0
for _ in $(seq 1 120); do
    if ! kill -0 "$SPID" 2>/dev/null; then
        echo "ERROR: server exited early!" >&2
        cat "$WORK_DIR/server.log" >&2
        exit 1
    fi
    if python3 -c "import socket; s=socket.create_connection(('127.0.0.1',$PORT),0.2); s.close()" 2>/dev/null; then
        READY=1
        break
    fi
    sleep 0.25
done
if [ "$READY" != "1" ]; then
    echo "ERROR: server did not listen on $PORT within timeout!" >&2
    cat "$WORK_DIR/server.log" >&2
    exit 1
fi
head -n 5 "$WORK_DIR/server.log"
RSS0="$(awk '/^VmRSS:/ { printf "%.1f", $2/1024 }' "/proc/$SPID/status" 2>/dev/null || echo 0)"
echo "Startup RSS (after seeding ${N_USERS} users / ${N_POSTS} posts): ${RSS0} MiB"

echo "=== [4/4] Running k6 (VUs=$VUS, duration=$DURATION, loader pinned cores 4-11) ==="
taskset -c 4-11 k6 run \
    -e "BASE_URL=http://127.0.0.1:$PORT" \
    -e "JWT_TOKEN=$JWT" \
    -e "N_USERS=$N_USERS" \
    -e "N_POSTS=$N_POSTS" \
    -e "VUS=$VUS" \
    -e "DURATION=$DURATION" \
    "$REPO_DIR/bench/twelve_dollar/k6_load.js"

RSS1="$(awk '/^VmRSS:/ { printf "%.1f", $2/1024 }' "/proc/$SPID/status" 2>/dev/null || echo 0)"
HWM="$(awk '/^VmHWM:/ { printf "%.1f", $2/1024 }' "/proc/$SPID/status" 2>/dev/null || echo 0)"
echo "Post-load RSS: ${RSS1} MiB | Peak VmHWM: ${HWM} MiB"
