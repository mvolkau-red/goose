#!/bin/bash
# Builds and runs one Goose fixture with gcc, at GOOSE_THREADS 1, 4 and the default, and under the JIT:
#   bench/par/fixture.sh ~/goose-build-simd/goose test/codegen/par_for.goose
exe=${1/#\~/$HOME}
src=$2
tmp=$(mktemp -d)
"$exe" -O2 --standalone -o "$tmp/x.c" "$src" || exit 1
gcc -O2 -w -DGS_STACK_RESERVE=2147483648ull "$tmp/x.c" -o "$tmp/x" -lm -lpthread || exit 1
for n in 1 4 ""; do
    echo "== GOOSE_THREADS=${n:-default}"
    GOOSE_THREADS=$n "$tmp/x"
    echo "exit $?"
done
echo "== JIT"
"$exe" run "$src"
echo "exit $?"
rm -rf "$tmp"
