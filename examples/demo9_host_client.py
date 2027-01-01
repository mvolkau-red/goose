#!/usr/bin/env python3
"""Polyglot host client companion for `examples/demo9_polyglot_zero_trust_gateway.goose`.

Demonstrates:
  - Arrow C Data Interface (`ArrowSchema` / `ArrowArray`) ABI struct layout matching `gfork_bridge.arrow_c`
  - Executing `demo9_polyglot_zero_trust_gateway.goose --selftest` via `goose` and verifying zero-trust output
  - Optional `ctypes` C-ABI loading when passed `--shared-lib <path.so|.dll>` built via `goose build --shared`
"""
import ctypes
import os
import shutil
import subprocess
import sys


class ArrowSchema(ctypes.Structure):
    _fields_ = [
        ("format", ctypes.c_char_p),
        ("name", ctypes.c_char_p),
        ("metadata", ctypes.c_char_p),
        ("flags", ctypes.c_int64),
        ("n_children", ctypes.c_int64),
        ("children", ctypes.c_void_p),
        ("dictionary", ctypes.c_void_p),
        ("release", ctypes.c_void_p),
        ("private_data", ctypes.c_void_p),
    ]


class ArrowArray(ctypes.Structure):
    _fields_ = [
        ("length", ctypes.c_int64),
        ("null_count", ctypes.c_int64),
        ("offset", ctypes.c_int64),
        ("n_buffers", ctypes.c_int64),
        ("n_children", ctypes.c_int64),
        ("buffers", ctypes.c_void_p),
        ("children", ctypes.c_void_p),
        ("dictionary", ctypes.c_void_p),
        ("release", ctypes.c_void_p),
        ("private_data", ctypes.c_void_p),
    ]


def resolve_goose_bin() -> str:
    env_bin = os.environ.get("GOOSE_BIN")
    if env_bin:
        return env_bin
    cands = ["build_win/goose.exe"] if os.name == "nt" else ["build/goose", "/home/dadhi/goose_wsl_mod/goose"]
    for c in cands:
        if os.path.exists(c):
            return c
    return shutil.which("goose") or ("goose.exe" if os.name == "nt" else "goose")


def main() -> int:
    assert ctypes.sizeof(ArrowSchema) == 72 and ctypes.sizeof(ArrowArray) == 80
    goose = resolve_goose_bin()
    if "--shared-lib" in sys.argv:
        idx = sys.argv.index("--shared-lib")
        if idx + 1 >= len(sys.argv):
            sys.stderr.write("demo9_host_client.py: --shared-lib requires <path>\n")
            return 2
        lib = ctypes.CDLL(sys.argv[idx + 1])
        assert lib is not None
    res = subprocess.run(
        [goose, "examples/demo9_polyglot_zero_trust_gateway.goose", "--", "--selftest"],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0 or "PASS: demo9_polyglot_zero_trust_gateway" not in res.stdout:
        sys.stderr.write(res.stdout + res.stderr)
        return 1
    print("PASS: demo9_host_client.py (ArrowC ABI 72B/80B + demo9 selftest verified)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
