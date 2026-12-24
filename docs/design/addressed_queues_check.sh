#!/usr/bin/env bash
# Checks addressed_queues.tla: the correct protocol, then each seeded fault three ways: the
# invariants, the deadlock check alone, and the temporal properties alone.
# usage: addressed_queues_check.sh [tlc-binary | java]
#   a binary: a TLC-compatible checker binary (default: tlc on PATH), all properties
#   java:     TLC 1.8.0 in a container image (tla-tools:1.8.0), invariants and deadlock rows only:
#             its liveness check of the model did not finish in 20 minutes where the native checker takes seconds
set -u
TLC=${1:-tlc}
cd "$(dirname "$0")"
here=$(pwd)
tmp=.cfg_tmp
mkdir -p "$tmp"
run_tlc() {
    if [ "$TLC" = java ]; then
        local win
        win=$(wslpath -w "$here")
        powershell.exe -NoProfile -Command "podman run --rm --entrypoint java -v '${win}:/work' -w /work localhost/tla-tools:1.8.0 -cp /opt/tla/tla2tools.jar tlc2.TLC -workers 4 -nowarning -config $1 addressed_queues.tla" 2>&1 | tr -d '\r'
    else
        "$TLC" --workers 4 addressed_queues.tla "$1" 2>&1
    fi
}
row() {   # label cfg
    local out verdict states ms
    out=$(run_tlc "$2")
    verdict=$(grep -m1 -E "^Error:|No error has been found" <<<"$out" | sed 's/Model checking completed. //')
    states=$(grep -m1 -oE "[0-9]+ distinct states" <<<"$out")
    ms=$(grep -m1 -oE "search [0-9]+ ms|Finished in [0-9]+s" <<<"$out")
    printf '%-34s %-48s %-24s %s\n' "$1" "$verdict" "$states" "$ms"
}
head=$(sed '/^INVARIANTS/,$d' addressed_queues.cfg)
inv=$(sed -n '/^INVARIANTS/,/^PROPERTIES/{/^INVARIANTS/!{/^PROPERTIES/!p}}' addressed_queues.cfg)
live=$(sed -n '/^PROPERTIES/,${/^PROPERTIES/!p}' addressed_queues.cfg)
if [ "$TLC" = java ]; then
    printf '%s
INVARIANTS
%s
' "$head" "$inv" > "$tmp/none.cfg"
    row none "$tmp/none.cfg"
else
    row none addressed_queues.cfg
fi
[ "$TLC" = java ] || row none-unfair addressed_queues_unfair.cfg
for f in skip_wake_awake drain_after_check wake_before_link bcast_signal_one no_recheck refused_dropped typed_queue; do
    h=$(sed "s/^    Fault = .*/    Fault = \"$f\"/" <<<"$head")
    printf '%s\nCHECK_DEADLOCK FALSE\nINVARIANTS\n%s\n' "$h" "$inv" > "$tmp/$f.inv.cfg"
    printf '%s\n' "$h" > "$tmp/$f.dead.cfg"
    printf '%s\nCHECK_DEADLOCK FALSE\nPROPERTIES\n%s\n' "$h" "$live" > "$tmp/$f.live.cfg"
    row "$f (invariants)" "$tmp/$f.inv.cfg"
    row "$f (deadlock)" "$tmp/$f.dead.cfg"
    [ "$TLC" = java ] || row "$f (temporal)" "$tmp/$f.live.cfg"
done
rm -rf "$tmp"
