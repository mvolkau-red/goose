"""Mutants of own programs: delete each line that releases something and the
checker must refuse the result. A release the checker does not need is one it
cannot be said to check (docs/design/ownership.md, "Fork changes").

    python test/own_mutants.py --exe build/goose [file.goose ...]

Without files, runs on samples/33_linear_handles.goose. Prints each line whose
deletion still compiles (a survivor) and exits nonzero if there is one that
is not listed in EQUIVALENT."""
import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# Deleting these leaves a program that is correct: a release of a handle the
# code goes on to pass elsewhere, or a line that is the rest of a statement.
EQUIVALENT = set()


def releases(line):
    s = line.strip()
    return not s.startswith(("//", "fn ", "trusted fn ")) and ("release" in s or "close(" in s)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--exe", required=True)
    ap.add_argument("files", nargs="*")
    a = ap.parse_args()
    files = [Path(f) for f in a.files] or [ROOT / "samples/33_linear_handles.goose"]
    bad = 0
    for f in files:
        lines = f.read_text().splitlines(keepends=True)
        killed = 0
        for i, line in enumerate(lines):
            if not releases(line):
                continue
            # Beside the original, so its relative imports resolve.
            m = f.parent / f".mutant_{f.name}"
            m.write_text("".join(lines[:i] + ["\n"] + lines[i + 1:]))
            try:
                r = subprocess.run([a.exe, "check", str(m)], capture_output=True, text=True, cwd=f.parent)
            finally:
                m.unlink()
            if r.returncode != 0:
                killed += 1
            elif (f.name, i + 1) not in EQUIVALENT:
                bad += 1
                print(f"survivor: {f.name}:{i + 1}: {line.strip()}")
        print(f"{f.name}: {killed} mutants killed")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
