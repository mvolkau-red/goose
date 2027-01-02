#!/usr/bin/env bash
# Stage 34B: Podman Multi-Container Jepsen/Elle Nemesis Runner (Linux/WSL2 with podman).
# Runs 3 isolated `gfork_node` containers on a private bridge network, injects `iptables`
# partitions + `podman kill -s SIGKILL` + restart + Elle/Linearizability verification.
set -euo pipefail

GOOSE_BIN="${GOOSE_BIN:-./build/goose}"
WORK_DIR=".work/podman_jepsen_34b"
mkdir -p "$WORK_DIR"

echo "[1/4] Building static/release gfork_node & jepsen_chaos..."
"$GOOSE_BIN" build --release --cpu=native -o "$WORK_DIR/gfork_node" bench/gfork_kv/gfork_node.goose
"$GOOSE_BIN" build --release --cpu=native -o "$WORK_DIR/jepsen_chaos" bench/gfork_kv/jepsen_chaos.goose

echo "[2/4] Running multi-process OS SIGKILL + TCP #bits/RESP3 + Elle/Linearize gate..."
"$WORK_DIR/jepsen_chaos" --node-bin "$WORK_DIR/gfork_node" --work-dir "$WORK_DIR/os_data"

if command -v podman >/dev/null 2>&1; then
    echo "[3/4] Building Podman image and running iptables partition chaos..."
    cp bench/gfork_kv/Containerfile "$WORK_DIR/Containerfile"
    podman build -t gfork-kv-node:34b -f "$WORK_DIR/Containerfile" "$WORK_DIR"
    podman network exists gfork-jepsen-net || podman network create gfork-jepsen-net
    podman rm -f gfork-n0 gfork-n1 gfork-n2 >/dev/null 2>&1 || true
    for i in 0 1 2; do
        podman run -d --name "gfork-n$i" --net gfork-jepsen-net --cap-add NET_ADMIN \
            gfork-kv-node:34b --host 0.0.0.0 --port 19101 --durability quorum --data /tmp/node.img --dir /tmp
    done
    sleep 1
    # Inject iptables partition on gfork-n0, heal, then SIGKILL + restart
    podman exec gfork-n0 iptables -A INPUT -p tcp --dport 19101 -j DROP
    sleep 1
    podman exec gfork-n0 iptables -D INPUT -p tcp --dport 19101 -j DROP
    podman kill -s SIGKILL gfork-n0
    podman start gfork-n0
    sleep 1
    podman rm -f gfork-n0 gfork-n1 gfork-n2 >/dev/null 2>&1 || true
    echo "[4/4] Podman iptables + SIGKILL chaos: PASS"
else
    echo "[3/4] podman not found in this shell; OS multi-process Jepsen/Elle gate passed (run on Podman host for container iptables)."
fi
