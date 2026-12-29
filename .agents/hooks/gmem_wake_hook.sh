#!/usr/bin/env sh
# Portable POSIX Antigravity / Claude Code Lifecycle Hook (`SessionStart` + `PreInvocation` / `PostCompact`)
# Auto-injects `gmem wake` on session start, compaction checkpoint, or CHARTER rev bump. Fail-open (`{}`).
set -eu
RAW=$(cat || true)
[ -n "$RAW" ] || { printf '{}\n'; exit 0; }

# Fast check: skip non-zero PreInvocation turns
case "$RAW" in
  *'"hookEventName":"PreInvocation"'*)
    case "$RAW" in
      *'"invocationNum":0'* ) ;;
      *'"invocationNum":'*  ) printf '{}\n'; exit 0 ;;
    esac
    ;;
esac

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)
[ -f "$REPO_ROOT/.gfork/sdlc.jsonl" ] || { printf '{}\n'; exit 0; }

GMEM=""
if [ -x "$REPO_ROOT/build_wsl/gmem" ]; then GMEM="$REPO_ROOT/build_wsl/gmem"
elif command -v gmem >/dev/null 2>&1; then GMEM=$(command -v gmem)
else printf '{}\n'; exit 0; fi

# Delegate JSON parsing + checkpoint state check to python3 if present; fail-open otherwise
if command -v python3 >/dev/null 2>&1; then
  printf '%s' "$RAW" | python3 - "$REPO_ROOT" "$GMEM" <<'PY'
import sys, os, re, json, subprocess
repo, gmem = sys.argv[1], sys.argv[2]
try:
    inp = json.loads(sys.stdin.read())
except Exception:
    print("{}"); sys.exit(0)
ev = str(inp.get("hookEventName", ""))
if ev == "PreInvocation" and int(inp.get("invocationNum", 0) or 0) > 0:
    print("{}"); sys.exit(0)
cwd = inp.get("cwd") or repo
if os.path.isdir(cwd) and os.path.isfile(os.path.join(cwd, ".gfork", "sdlc.jsonl")):
    repo = cwd
tp = inp.get("transcriptPath") or ""
ckpt = 0
if tp and os.path.isfile(tp):
    try:
        ckpt = len(re.findall(r'"type"\s*:\s*"CHECKPOINT"', open(tp, encoding="utf-8", errors="ignore").read()))
    except Exception:
        pass
rev = 0
try:
    for ln in reversed(open(os.path.join(repo, ".gfork", "sdlc.jsonl"), encoding="utf-8", errors="ignore").readlines()):
        if '"kind":"CHARTER"' in ln:
            m = re.search(r'"rev":(\d+)', ln)
            if m: rev = int(m.group(1)); break
except Exception:
    pass
art = inp.get("artifactDirectoryPath") or ""
cid = inp.get("conversationId") or "default"
st_path = os.path.join(art, "scratch", f".gmem_wake_{cid}.json") if art else ""
prev_ckpt, prev_rev = -1, -1
if st_path and os.path.isfile(st_path):
    try:
        st = json.load(open(st_path, encoding="utf-8"))
        prev_ckpt = int(st.get("ckpt", -1))
        prev_rev = int(st.get("rev", -1))
    except Exception:
        pass
last_in = str(inp.get("lastUserInput") or "")
reason = ""
if ev in ("SessionStart", "PostCompact"): reason = ev.lower()
elif prev_ckpt >= 0 and ckpt > prev_ckpt: reason = "post_compaction"
elif re.match(r"^\s*/compact\b", last_in): reason = "compact_command"
elif prev_rev >= 0 and rev > prev_rev: reason = "charter_updated"
elif prev_ckpt < 0 and ckpt > 0: reason = "post_compaction"
if st_path:
    try:
        os.makedirs(os.path.dirname(st_path), exist_ok=True)
        json.dump({"ckpt": ckpt, "rev": rev}, open(st_path, "w", encoding="utf-8"))
    except Exception:
        pass
if not reason:
    print("{}"); sys.exit(0)
role = "researcher" if re.match(r"^\s*(/btw\b|btw\b|research\b)", last_in, re.I) else "implementor"
try:
    if role == "researcher":
        w1 = subprocess.check_output([gmem, "wake", "--role=researcher", "--dir", repo], text=True, stderr=subprocess.DEVNULL)
        w2 = subprocess.check_output([gmem, "sdlc", "status", "--dir", repo], text=True, stderr=subprocess.DEVNULL)
        wake = w1 + "\n" + w2
        foot = "Aligned with live CHARTER, active queue, and Dropped-For-Now ideas."
    else:
        wake = subprocess.check_output([gmem, "wake", "--role=implementor", "--next", "--dir", repo], text=True, stderr=subprocess.DEVNULL)
        foot = "Resume cleanly from this live gmem wake state and continue working through the active CONTRACTED queue continuously."
except Exception:
    print("{}"); sys.exit(0)
msg = f"[Auto gmem wake ({reason}, role={role})]\n{wake.strip()}\n{foot}"
print(json.dumps({"injectSteps": [{"systemMessage": {"systemMessage": msg}}]}))
PY
else
  printf '{}\n'
fi
