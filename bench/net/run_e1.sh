#!/usr/bin/env bash
# E1 on Linux: builds the client and the three servers, runs each for N in "100 1000 10000".
# usage: bench/net/run_e1.sh /path/to/goose [reps] [updates] [sizes]
#   GOOSE_HOME is set to a cache of its own; servers run as built executables (the PID measured is the server's).
# Prints one line per run: "<server> <client line>". Servers are started and killed by PID only.
set -u
GOOSE=${1:?path to the goose compiler}
REPS=${2:-3}
UPDATES=${3:-50}
SIZES=${4:-"100 1000 10000"}
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${E1_OUT:-$HOME/e1-bin}
mkdir -p "$OUT"
export GOOSE_HOME=${GOOSE_HOME:-$HOME/goose-home-e1}
ulimit -n "$(ulimit -Hn)"

gcc -O2 -Wall -o "$OUT/e1_client" "$HERE/e1_client.c"
gcc -O2 -Wall -o "$OUT/e1_epoll" "$HERE/e1_epoll_server.c"
"$GOOSE" build "$HERE/hub.goose" --offline -o "$OUT/e1_hub" >/dev/null
"$GOOSE" build "$HERE/perstream.goose" --offline -o "$OUT/e1_per" >/dev/null
[ -f "$HERE/hub_n.goose" ] && "$GOOSE" build "$HERE/hub_n.goose" --offline -o "$OUT/e1_hubn" >/dev/null

port=19000
run() {   # name binary [server args...]; N from $n
    local name=$1 bin=$2; shift 2
    port=$((port + 1))
    "$bin" "$port" 100 "$@" >"$OUT/server.log" 2>&1 &
    local pid=$!
    sleep 1
    local line
    line=$(timeout 600 "$OUT/e1_client" 127.0.0.1 "$port" "$n" "$UPDATES" "$pid" 2>&1 | tail -1)
    echo "$name $line"
    kill "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null
}

for n in $SIZES; do
    for rep in $(seq "$REPS"); do
        run epoll "$OUT/e1_epoll"
        run hub "$OUT/e1_hub"
        run perstream "$OUT/e1_per"
        if [ -x "$OUT/e1_hubn" ]; then for w in 2 4 8; do run "hub_w$w" "$OUT/e1_hubn" "$w"; done; fi
    done
done
