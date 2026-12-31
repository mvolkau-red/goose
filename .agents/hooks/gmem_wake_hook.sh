#!/usr/bin/env sh
# Thin fail-open forwarder to pure-Goose `gmem sdlc hook`
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)"
GMEM=""
if [ -x "$ROOT/build/gmem" ]; then GMEM="$ROOT/build/gmem"
elif [ -x "$ROOT/build_wsl/gmem" ]; then GMEM="$ROOT/build_wsl/gmem"
elif command -v gmem >/dev/null 2>&1; then GMEM="gmem"
fi
if [ -z "$GMEM" ]; then printf '{}\n'; exit 0; fi
OUT="$("$GMEM" sdlc hook 2>/dev/null)" || { printf '{}\n'; exit 0; }
if [ -z "$OUT" ]; then printf '{}\n'; else printf '%s\n' "$OUT"; fi
exit 0
