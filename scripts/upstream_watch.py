"""What changed upstream (aardappel/goose) since the last check, so the fork does not solve
solved problems twice and picks up fixes and language work early.

    python scripts/upstream_watch.py            # digest since the last check, then remember now
    python scripts/upstream_watch.py --since 2026-11-20

Prints: new commits on upstream/master not in this branch; pull requests merged, opened or
updated, and issues opened or closed, since then; and the open pull requests, each marked
`!` when its title or files touch what the fork works on (TOPICS, FILES). Needs gh and git.
State: .work/upstream_state.json (git-excluded). Writes the digest to .work/upstream_digest.md.
"""
import datetime, json, pathlib, re, subprocess, sys

REPO = "aardappel/goose"
ROOT = pathlib.Path(__file__).resolve().parents[1]
STATE = ROOT / ".work/upstream_state.json"
DIGEST = ROOT / ".work/upstream_digest.md"
# What the fork works on (docs/design/report_fork.md): a hit is worth reading before coding.
TOPICS = (
    r"contract|requires|ensures|invariant|\bz3\b|smt|prov(e|ing)|comptime|compile.time|#run|metaprog|"
    r"\bsort|simd|vectori|par for|parallel|false sharing|bounds.check|\bbce\b|\bjit\b|tinycc|tla|"
    r"\bsoa\b|swar|dict|hash|pure|own|sealed|coroutine|test"
)
# Files only the fork's features live in or lean on (not main.cpp or codegen, which every PR touches).
FILES = ("src/z3prove.h", "src/bce.h", "src/jit.h", "src/format.h", "stdlib/std.goose")


def sh(*cmd):
    return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", check=True).stdout


def gh_json(*args):
    return json.loads(sh("gh", *args))


def main():
    a = sys.argv[1:]
    state = json.loads(STATE.read_text()) if STATE.exists() else {}
    since = a[a.index("--since") + 1] if "--since" in a else state.get("since", "2026-11-27")
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    hot = lambda text, files=(): bool(re.search(TOPICS, text, re.I)) or any(
        f.startswith(p) for f in files for p in FILES)
    out = [f"# Upstream {REPO} since {since}", ""]

    subprocess.run(["git", "fetch", "-q", "upstream"], cwd=ROOT, check=False)
    log = sh("git", "log", "--format=%h %ad %s", "--date=short", "HEAD..upstream/master").strip()
    out += ["## Commits on upstream/master not in this branch", "", log or "(none)", ""]
    # Work upstream keeps on branches (rfc-ownership was found this way, late): those with
    # commits this branch lacks, newest first.
    out += ["## Upstream branches with commits not in this branch", ""]
    refs = sh("git", "for-each-ref", "--sort=-committerdate", "--format=%(refname:short) %(committerdate:short)",
              "refs/remotes/upstream").split("\n")
    for line in filter(None, refs):
        ref, date = line.split()
        if ref in ("upstream/master", "upstream/HEAD", "upstream"):
            continue
        n = int(sh("git", "rev-list", "--count", f"HEAD..{ref}").strip() or 0)
        if n:
            out.append(f"{'!' if hot(ref) else ' '} {ref} {date}: {n} commit(s)")
    out.append("")

    prs = gh_json("pr", "list", "-R", REPO, "--state", "all", "--limit", "100", "--search",
                  f"updated:>={since[:10]}", "--json", "number,title,state,mergedAt,updatedAt,files,url")
    out += ["## Pull requests updated since then (! touches the fork's work)", ""]
    for p in sorted(prs, key=lambda p: p["number"]):
        files = [f["path"] for f in p.get("files") or []]
        mark = "!" if hot(p["title"], files) else " "
        out.append(f"{mark} #{p['number']} {p['state'].lower()} {p['title']}  ({len(files)} files) {p['url']}")
    issues = gh_json("issue", "list", "-R", REPO, "--state", "all", "--limit", "100", "--search",
                     f"updated:>={since[:10]}", "--json", "number,title,state,url")
    out += ["", "## Issues updated since then", ""]
    for i in sorted(issues, key=lambda i: i["number"]):
        out.append(f"{'!' if hot(i['title']) else ' '} #{i['number']} {i['state'].lower()} {i['title']} {i['url']}")

    out += ["", "## Active community forks (non-self, branches ahead of upstream/master)", ""]
    try:
        forks = gh_json("api", f"repos/{REPO}/forks?sort=newest&per_page=20")
        forks.sort(key=lambda f: f.get("pushed_at") or "", reverse=True)
        forks = forks[:12]
        found_fork = False
        for f in forks:
            full = f.get("full_name", "")
            if not full or full.lower().startswith("mvolkau-red/"):
                continue
            pushed = (f.get("pushed_at") or "")[:10]
            try:
                branches = gh_json("api", f"repos/{full}/branches?per_page=15")
            except Exception:
                branches = []
            for b in branches:
                bname = b.get("name", "")
                if not bname:
                    continue
                try:
                    cmp = gh_json("api", f"repos/{REPO}/compare/master...{full.split('/')[0]}:{bname}")
                    ahead = cmp.get("ahead_by", 0)
                except Exception:
                    ahead = 0
                if ahead > 0:
                    found_fork = True
                    mark = "!" if hot(bname) else " "
                    out.append(f"{mark} {full}:{bname} (pushed {pushed}, +{ahead} commit(s)) https://github.com/{full}/tree/{bname}")
        if not found_fork:
            out.append("(none ahead of master among recent forks)")
    except Exception as e:
        out.append(f"(fork scan skipped: {e})")

    text = "\n".join(out) + "\n"
    DIGEST.parent.mkdir(exist_ok=True)
    DIGEST.write_text(text, encoding="utf-8")
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    print(text)
    if "--since" not in a:
        STATE.write_text(json.dumps({"since": now}) + "\n")


if __name__ == "__main__":
    main()
