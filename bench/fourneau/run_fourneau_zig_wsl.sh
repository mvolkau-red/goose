#!/usr/bin/env bash
# Reproducible WSL2/Linux head-to-head dragrace benchmark:
#   fourneau-zig (io_uring, 4 shards) vs Goose Fourneau (io_uring + kTLS + #platform web, 4 workers)
# Uses exact dragrace loader (oha 1.16.0) with strict CPU pinning:
#   Server: cores 0-3 (taskset -c 0-3)
#   Loader: cores 4-11 (taskset -c 4-11)
# Also verifies byte-for-byte SHA-256 parity on `/catalog` (workloads/templates.html) and
# `/sse?datastar=%7B%22count%22%3A41%7D` (workloads/sse.txt), plus Conduit & optional H2+TLS!
set -euo pipefail
ulimit -n 65536 2>/dev/null || true

REPO_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
GOOSE_COMPILER="${GOOSE_COMPILER:-$REPO_DIR/build/goose}"
ZIG_BIN="${ZIG_BIN:-$HOME/bench_ref/fourneau-dragrace/competitors/fourneau-zig/zig-out/bin/fourneau-zig}"
GOOSE_BIN="${GOOSE_BIN:-$HOME/fourneau_goose}"
COMPARE_BIN="${COMPARE_BIN:-/tmp/fourneau_compare}"
WORKLOADS="${WORKLOADS:-$HOME/bench_ref/fourneau-dragrace/workloads}"
OHA="${OHA:-$HOME/tools/oha}"
WARMUP="${WARMUP:-2s}"
DURATION="${DURATION:-5s}"
PORT_ZIG="${PORT_ZIG:-18080}"
PORT_GOOSE="${PORT_GOOSE:-18081}"
PORT_TLS="${PORT_TLS:-18443}"

if [[ "${P16_BENCH:-0}" == "1" || "${CON10K_BENCH:-0}" == "1" ]]; then
  if [[ ! -x "$COMPARE_BIN" || "$REPO_DIR/bench/fourneau/compare.goose" -nt "$COMPARE_BIN" ]]; then
    if [[ ! -x "$GOOSE_COMPILER" ]]; then
      echo "ERROR: missing $COMPARE_BIN and $GOOSE_COMPILER to build bench/fourneau/compare.goose" >&2
      exit 1
    fi
    (cd "$REPO_DIR" && "$GOOSE_COMPILER" build --release --cpu=native -o "$COMPARE_BIN" bench/fourneau/compare.goose)
  fi
fi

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
  rm -f "$ECHO_FILE" /tmp/fourneau_tls.crt /tmp/fourneau_tls.key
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
  taskset -c 4-11 "$OHA" --no-tui -z "$WARMUP" "$@" >/dev/null 2>&1 || true
  local out
  out="$(taskset -c 4-11 "$OHA" --no-tui --output-format json -z "$DURATION" "$@")"
  python3 - "$label" "$out" <<'PY'
import json, sys
label = sys.argv[1]
d = json.loads(sys.argv[2])
s = d["summary"]
p = d.get("latencyPercentiles", {})
rps = s.get("requestsPerSec") or 0.0
ok = (s.get("successRate") or 0.0) * 100.0
p50 = (p.get("p50") or 0.0) * 1e6
p99 = (p.get("p99") or 0.0) * 1e6
p999 = (p.get("p99.9") or 0.0) * 1e6
p9999 = (p.get("p99.99") or 0.0) * 1e6
status = d.get("statusCodeDistribution", {})
print(f"{label:<26s} | {rps:10.0f} req/s | p50 {p50:6.0f} us | p99 {p99:7.0f} us | p99.9 {p999:7.0f} us | p99.99 {p9999:7.0f} us | ok {ok:5.1f}% | codes {status}")
PY
}

verify_parity() {
  local port="$1"
  if [[ -f "$WORKLOADS/templates.html" ]]; then
    curl -sS "http://127.0.0.1:$port/catalog" > /tmp/got_catalog.html
    diff -u "$WORKLOADS/templates.html" /tmp/got_catalog.html >/dev/null
    echo "PARITY OK: /catalog matches workloads/templates.html byte-for-byte ($(wc -c < /tmp/got_catalog.html) bytes)"
  fi
  if [[ -f "$WORKLOADS/sse.txt" ]]; then
    curl -sS "http://127.0.0.1:$port/sse?datastar=%7B%22count%22%3A41%7D" > /tmp/got_sse.txt
    diff -u "$WORKLOADS/sse.txt" /tmp/got_sse.txt >/dev/null
    echo "PARITY OK: /sse?datastar matches workloads/sse.txt byte-for-byte ($(wc -c < /tmp/got_sse.txt) bytes)"
  fi
}

bench_server() {
  local name="$1"
  local port="$2"
  local do_conduit="$3"
  shift 3

  echo ""
  echo "=== $name (pinned cores 0-3, loader cores 4-11, warmup=$WARMUP, dur=$DURATION) ==="
  taskset -c 0-3 "$@" >/tmp/bench_srv.log 2>&1 &
  PID_SERVER=$!
  wait_port "$port"
  head -n 3 /tmp/bench_srv.log
  verify_parity "$port"
  local rss0
  rss0="$(rss_mib "$PID_SERVER")"

  run_oha "Plaintext H1 (256c)"        -c 256 "http://127.0.0.1:$port/plaintext"
  if [[ "${P16_BENCH:-0}" == "1" ]]; then
    # Zero-C `io_ring` + `SharedPage` depth-16 HTTP/1.1 pipelining (supersedes inline Python).
    taskset -c 4-11 "$COMPARE_BIN" --port "$port" --name "Plaintext H1 P16" \
      --mode=p16 --conns 32 --workers 4 --pipeline 16 --warmup "$WARMUP" --duration "$DURATION" --path /plaintext
  fi
  if [[ "${CON10K_BENCH:-0}" == "1" ]]; then
    # Zero-C `io_ring` CON-10K concurrent connection + VmRSS delta probe (supersedes inline Python).
    taskset -c 4-11 "$COMPARE_BIN" --port "$port" --mode=con10k --conns 10000 --workers 1 \
      --hold-ms 200 --server-pid "$PID_SERVER" --path /plaintext
  fi
  if [[ -n "${OPEN_QPS:-}" ]]; then
    run_oha "Plaintext OPEN ($OPEN_QPS qps)" -c 64 -q "$OPEN_QPS" --latency-correction "http://127.0.0.1:$port/plaintext"
  fi
  run_oha "Plaintext h2c (32c x 8s)"   --http2 -c 32 -p 8 "http://127.0.0.1:$port/plaintext"
  run_oha "Echo 4KiB H1 (256c)"        -c 256 -m POST -T application/octet-stream -D "$ECHO_FILE" "http://127.0.0.1:$port/echo"
  run_oha "Catalog H1 (256c, 8.7KB)"   -c 256 "http://127.0.0.1:$port/catalog"
  run_oha "SSE Datastar H1 (128c)"     -c 128 "http://127.0.0.1:$port/sse?datastar=%7B%22count%22%3A41%7D"
  run_oha "Churn close H1 (64c)"       -c 64 --disable-keepalive "http://127.0.0.1:$port/plaintext"
  if [[ "$do_conduit" == "1" ]]; then
    run_oha "Conduit JSON H1 (128c)"   -c 128 "http://127.0.0.1:$port/api/articles"
    run_oha "Conduit SSR H1 (128c)"    -c 128 "http://127.0.0.1:$port/articles"
    run_oha "Conduit Auth H1 (64c)"    -c 64 -m POST "http://127.0.0.1:$port/api/users"
  fi

  local rss1
  rss1="$(rss_mib "$PID_SERVER")"
  echo "RSS: startup=${rss0} MiB, post-bench=${rss1} MiB"

  kill "$PID_SERVER" 2>/dev/null || true
  wait "$PID_SERVER" 2>/dev/null || true
  PID_SERVER=""
}

echo "Kernel: $(uname -r) | CPU: $(nproc) cores | oha: $($OHA --version)"
echo "Binary sizes: fourneau-zig=$(du -h "$ZIG_BIN" | cut -f1), Goose Fourneau=$(du -h "$GOOSE_BIN" | cut -f1)"

bench_server "fourneau-zig (io_uring, 4 shards)" "$PORT_ZIG" 0 \
  env ROUX_ADDRESS=127.0.0.1 ROUX_PORT="$PORT_ZIG" "$ZIG_BIN"

bench_server "Goose Fourneau (io_uring + #platform web, 4 workers)" "$PORT_GOOSE" 1 \
  "$GOOSE_BIN" --port "$PORT_GOOSE" --workers 4

# Optional TLS 1.3 + ALPN h2 + kTLS benchmark when openssl CLI is available.
if command -v openssl >/dev/null 2>&1; then
  openssl req -x509 -newkey rsa:2048 -keyout /tmp/fourneau_tls.key -out /tmp/fourneau_tls.crt \
    -days 1 -nodes -subj "/CN=127.0.0.1" >/dev/null 2>&1
  echo ""
  echo "=== Goose Fourneau TLS 1.3 + kTLS (4 workers) ==="
  taskset -c 0-3 "$GOOSE_BIN" --port "$PORT_TLS" --workers 4 \
    --tls-cert /tmp/fourneau_tls.crt --tls-key /tmp/fourneau_tls.key >/tmp/bench_srv.log 2>&1 &
  PID_SERVER=$!
  wait_port "$PORT_TLS"
  head -n 3 /tmp/bench_srv.log
  run_oha "Plaintext H2+TLS (32c x 8s)" --insecure --http2 -c 32 -p 8 "https://127.0.0.1:$PORT_TLS/plaintext"
  run_oha "Catalog H2+TLS (32c x 8s)"   --insecure --http2 -c 32 -p 8 "https://127.0.0.1:$PORT_TLS/catalog"
  kill "$PID_SERVER" 2>/dev/null || true
  wait "$PID_SERVER" 2>/dev/null || true
  PID_SERVER=""
fi
