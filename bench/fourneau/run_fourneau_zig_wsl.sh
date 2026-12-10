#!/usr/bin/env bash
# Reproducible WSL2/Linux head-to-head baseline:
#   fourneau-zig (io_uring, 4 shards) vs Goose Fourneau (epoll + SO_REUSEPORT, 4 workers)
# Uses exact dragrace loader (oha 1.16.0) with strict CPU pinning:
#   Server: cores 0-3 (taskset -c 0-3)
#   Loader: cores 4-11 (taskset -c 4-11)
set -euo pipefail

ZIG_BIN="${ZIG_BIN:-$HOME/bench_ref/fourneau-dragrace/competitors/fourneau-zig/zig-out/bin/fourneau-zig}"
GOOSE_BIN="${GOOSE_BIN:-$HOME/fourneau_goose}"
OHA="${OHA:-$HOME/tools/oha}"
WARMUP="${WARMUP:-2s}"
DURATION="${DURATION:-5s}"
PORT_ZIG="${PORT_ZIG:-18080}"
PORT_GOOSE="${PORT_GOOSE:-18081}"

for b in "$ZIG_BIN" "$GOOSE_BIN" "$OHA"; do
  if [[ ! -x "$b" ]]; then
    echo "ERROR: missing executable $b" >&2
    exit 1
  fi
done

ECHO_FILE="$(mktemp)"
python3 -c 'import sys; sys.stdout.buffer.write(b"a" * 4096)' > "$ECHO_FILE"
PID_SERVER=""
cleanup() {
  if [[ -n "${PID_SERVER:-}" ]]; then
    kill "$PID_SERVER" 2>/dev/null || true
    wait "$PID_SERVER" 2>/dev/null || true
  fi
  rm -f "$ECHO_FILE"
}
trap cleanup EXIT

rss_mib() {
  local pid="$1"
  awk '/^VmRSS:/ { printf "%.1f", $2/1024 }' "/proc/$pid/status" 2>/dev/null || echo "0.0"
}

wait_port() {
  local port="$1"
  for _ in $(seq 1 50); do
    if python3 -c "import socket; s=socket.create_connection(('127.0.0.1',$port),0.1); s.close()" 2>/dev/null; then
      return 0
    fi
    sleep 0.1
  done
  echo "ERROR: server did not listen on $port" >&2
  return 1
}

run_oha() {
  local label="$1"
  shift
  # Warmup
  taskset -c 4-11 "$OHA" --no-tui -z "$WARMUP" "$@" >/dev/null 2>&1 || true
  # Measured run
  local out
  out="$(taskset -c 4-11 "$OHA" --no-tui --output-format json -z "$DURATION" "$@")"
  python3 - "$label" "$out" <<'PY'
import json, sys
label = sys.argv[1]
d = json.loads(sys.argv[2])
s = d["summary"]
p = d.get("latencyPercentiles", {})
rps = s.get("requestsPerSec", 0.0)
ok = s.get("successRate", 0.0) * 100.0
p50 = p.get("p50", 0.0) * 1e6
p99 = p.get("p99", 0.0) * 1e6
status = d.get("statusCodeDistribution", {})
print(f"{label:<24s} | {rps:10.0f} req/s | p50 {p50:6.0f} us | p99 {p99:7.0f} us | ok {ok:5.1f}% | codes {status}")
PY
}

bench_server() {
  local name="$1"
  local port="$2"
  local tpl_path="$3"
  local sse_path="$4"
  shift 4

  echo ""
  echo "=== $name (pinned cores 0-3, loader cores 4-11, warmup=$WARMUP, dur=$DURATION) ==="
  taskset -c 0-3 "$@" >/tmp/bench_srv.log 2>&1 &
  PID_SERVER=$!
  wait_port "$port"
  local rss0
  rss0="$(rss_mib "$PID_SERVER")"

  run_oha "Plaintext H1 (256c)"      -c 256 "http://127.0.0.1:$port/plaintext"
  run_oha "Plaintext h2c (32c x 8s)" --http2 -c 32 -p 8 "http://127.0.0.1:$port/plaintext"
  run_oha "Echo 4KiB H1 (256c)"      -c 256 -m POST -T application/octet-stream -D "$ECHO_FILE" "http://127.0.0.1:$port/echo"
  run_oha "Templates H1 (256c)"      -c 256 "http://127.0.0.1:$port$tpl_path"
  run_oha "SSE Datastar H1 (128c)"   -c 128 "http://127.0.0.1:$port$sse_path"
  run_oha "Churn close H1 (64c)"     -c 64 --disable-keepalive "http://127.0.0.1:$port/plaintext"

  local rss1
  rss1="$(rss_mib "$PID_SERVER")"
  echo "RSS: startup=${rss0} MiB, post-bench=${rss1} MiB"

  kill "$PID_SERVER" 2>/dev/null || true
  wait "$PID_SERVER" 2>/dev/null || true
  PID_SERVER=""
}

echo "Kernel: $(uname -r) | CPU: $(nproc) cores | oha: $($OHA --version)"
echo "Binary sizes: fourneau-zig=$(du -h "$ZIG_BIN" | cut -f1), Goose Fourneau=$(du -h "$GOOSE_BIN" | cut -f1)"

bench_server "fourneau-zig (io_uring, 4 shards)" "$PORT_ZIG" "/catalog" "/sse?datastar=%7B%22count%22%3A41%7D" \
  env ROUX_ADDRESS=127.0.0.1 ROUX_PORT="$PORT_ZIG" "$ZIG_BIN"

bench_server "Goose Fourneau (epoll, 4 workers)" "$PORT_GOOSE" "/templates" "/sse/datastar" \
  "$GOOSE_BIN" --port "$PORT_GOOSE" --workers 4
