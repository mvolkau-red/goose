// Stage 47B (`CP-168a`): 1-Command Onboarding (`goose tla init`).
// Bootstraps `.gfork/store.v1`, discovers nested multi-`.cfg` specs & `lib` dirs, writes `.gfork/tla.json`,
// emits a 10-line CI workflow, scaffolds the minimal ~48-line `.agents/skills/tla-review/SKILL.md`
// (+ `.cursor/skills/` pointer + 2-line `AGENTS.md` hook), and optionally installs `.git/hooks/pre-push`.
namespace gfork_tla;

import std;
import os;
import fs;
import path;
import proc;
import cas;
import csr;
import core;

root struct InitOpts {
    root_dir:  u8[>..] = ".",
    ci_mode:   u8[>..] = "auto",   // auto | github | gitlab | none
    skill_mode: u8[>..] = "auto",  // auto | antigravity | cursor | both | none
    hook_mode: u8[>..] = "",       // "" | "pre-push"
    force:     bool    = false,
    format:    u8[>..] = "text",   // text | json
}

fn minimal_tla_review_skill_md() -> const u8[:] {
    return """
---
name: tla-review
description: 98/2 deterministic TLA+ pre-push & MR review workflow backed by `goose tla review`. Always run the deterministic engine first, review only irreducible Tier-C prose/spec semantics, then finalize with hard HEAD pointer & scratch patch verification.
---

# TLA+ Pre-Push & MR Review (98/2 Deterministic Skill)

Move 98% of verification compute into deterministic Gfork tooling (`goose tla review`); spend agent tokens **only** on irreducible Tier-C prose and design semantics.

## Step 1 — Run the Deterministic Engine First (Unconditional)

Run immediately (zero extra flags needed for fail-closed default):

```bash
goose tla review --format=agent
```

This single command deterministically handles:
- Merge-base resolution & shared-branch/merge-only no-op skip (`SKIP_NOOP`).
- Recursive multi-`.cfg` discovery, transitive `EXTENDS` impact closure, and mandatory `FULL_CFG` escalation (when invariants/properties/constraints weaken or constants shrink).
- Exact BFS, dead-action & `@sometimes` reachability, quantified vacuity, and unbounded Z3 `prove_spec` (`tautology`/`subsumed_by`/`init_unsat_core`).
- Diff-scoped 8-op Rule×Op AST mutation grid cached per cell in `.gfork/cas` (`tla_mut1`, `<50 ms` warm, `0` silently skipped cells).
- Diff & CI-gate hygiene: CRLF/LF flips, stale/0-consumer symbols, forbidden committed caches, and CI/Makefile gate bypasses (`exit 0`, `|| true`, `allow_failure`, `when: manual`, empty `.cfg` globs).

**Rule**: Do **not** manually re-run `tlc` or re-derive checks already reported in the `<=4 KB` `semantic_packet`. If `verdict` is `SKIP_NOOP`, report the skip and stop.

## Step 2 — Tier-C Prose & Design Semantics (Apply `/ponytails` to the 2%)

Using `semantic_packet` (and only the linked RFC/ADR/Tech-Design/MR docs if present):
1. **Spec-to-Prose Fidelity**: Check whether changed actions/invariants faithfully model the documented protocol/ADR rather than silently weakening it.
2. **Qualifier Precision**: Flag overstated prose or comment qualifiers (`"established"`, `"committed"`, `"once"`, `"atomic"`, `"linearizable"`) unsupported by the formal guards/invariants.
3. **Evidence & MR Dedup**: Confirm any claimed state/mutant/evidence counts match `semantic_packet` and avoid duplicating already-open MR review comments.
4. Emit `findings.json` (`[{"severity":"BLOCKER|HIGH|MED|LOW|NIT|INFO","tag":"...","file":"path","line":12,"sha7":"<head_sha7>","title":"...","detail":"..."}]`) merging deterministic findings + Tier-C findings, and an optional `fix.diff` if proposing concrete fixes.

## Step 3 — Fail-Closed Finalize & Look-Ahead Verification (Max 3 Passes)

```bash
goose tla review --finalize findings.json --format=review-md
# With a concrete fix patch:
goose tla review --finalize findings.json --verify-patch fix.diff --format=review-md
```

- `--finalize` enforces the hard **`HEAD` Pointer Check** (`file:line (sha7)` must exist at live `HEAD`), verifies `fix.diff` in an isolated scratch copy (`0` regressions), and formats copyable 3/4-backtick GitLab/GitHub blocks with fixed 7-tag `Counts:`.
- If `--finalize` exits non-zero, correct invalid pointers or patch regressions and re-run (**at most 3 passes**). Return the verified `--format=review-md` output verbatim.
""";
}

fn github_ci_yml() -> const u8[:] {
    return """
name: TLA+ Review
on: [push, pull_request]
jobs:
  tla-review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }
      - name: Install Gfork TLA+ standalone bundle (if missing)
        run: |
          if ! command -v goose >/dev/null 2>&1; then
            GFORK_URL="${GFORK_TLA_URL:-https://github.com/mvolkau-red/goose/releases/latest/download/goose-tla-linux-x64.tar.gz}"
            mkdir -p "$HOME/.local/gfork" && curl -fsSL "$GFORK_URL" | tar -xz -C "$HOME/.local/gfork" --strip-components=1
            echo "$HOME/.local/gfork" >> "$GITHUB_PATH"
          fi
      - run: goose tla review --format=md
""";
}

fn gitlab_ci_yml() -> const u8[:] {
    return """
tla-review:
  stage: test
  variables:
    GIT_DEPTH: "0"
  before_script:
    - |
      if ! command -v goose >/dev/null 2>&1; then
        GFORK_URL="${GFORK_TLA_URL:-https://github.com/mvolkau-red/goose/releases/latest/download/goose-tla-linux-x64.tar.gz}"
        mkdir -p "$HOME/.local/gfork" && curl -fsSL "$GFORK_URL" | tar -xz -C "$HOME/.local/gfork" --strip-components=1
        export PATH="$HOME/.local/gfork:$PATH"
      fi
  script:
    - goose tla review --format=md
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
    - if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH'
""";
}

fn pre_push_hook_sh() -> const u8[:] {
    return """
#!/usr/bin/env bash
set -euo pipefail
exec goose tla review
""";
}

fn rel_to_root(root_norm: const u8[:], full_p: const u8[:], out: u8[>..]&) {
    out.clear();
    var pnorm: u8[>..] = [];
    for c in full_p { pnorm.push(if c == '\\' { '/' } else { c }); }
    if root_norm.len > 0 && pnorm.len > root_norm.len && starts_with(pnorm, root_norm) {
        var s = root_norm.len;
        if s < pnorm.len && pnorm[s] == '/' { s += 1; }
        out.append(pnorm[s..]);
        return;
    }
    out.append(pnorm);
}

fn init_write_if_needed(dst: const u8[:], content: const u8[:], force: bool, created: csr::CsrBytes&) -> bool {
    if !force && file_exists(dst) { return true; }
    let parent = fs::dir(dst);
    if parent.len > 0 { let _ = fs::make_dirs(parent); }
    if !write_file(dst, content) { return false; }
    let _ = csr::csr_push(created, dst);
    return true;
}

fn run_init(opts: const InitOpts&, out_msg: u8[>..]&) -> i64 {
    out_msg.clear();
    if opts.ci_mode != "auto" && opts.ci_mode != "github" && opts.ci_mode != "gitlab" && opts.ci_mode != "none" {
        format(out_msg, "goose tla init: invalid --ci value '", opts.ci_mode, "' (expected auto|github|gitlab|none)");
        return 2;
    }
    if opts.skill_mode != "auto" && opts.skill_mode != "antigravity" && opts.skill_mode != "cursor"
        && opts.skill_mode != "both" && opts.skill_mode != "none" {
        format(out_msg, "goose tla init: invalid --skill value '", opts.skill_mode, "' (expected auto|antigravity|cursor|both|none)");
        return 2;
    }
    if opts.hook_mode.len > 0 && opts.hook_mode != "pre-push" {
        format(out_msg, "goose tla init: invalid --hook value '", opts.hook_mode, "' (expected pre-push)");
        return 2;
    }
    var root: u8[>..] = [];
    if opts.root_dir.len > 0 { root.append(opts.root_dir); } else { root.append("."); }
    var abs_root: u8[>..] = [];
    if fs::abs(abs_root, root) {
        root.clear();
        root.append(abs_root);
    }
    cas::normalize_base(root);
    if !is_dir(root) {
        format(out_msg, "goose tla init: directory not found: ", root);
        return 2;
    }

    var created = csr::CsrBytes {};

    // 1. Bootstrap `.gfork/{store.v1, .gitignore, cas/, local/, tmp/}` (`CP-166`).
    var store_dir: u8[>..] = [];
    fs::join(store_dir, root, ".gfork");
    var cas_dir: u8[>..] = [];
    var local_dir: u8[>..] = [];
    var tmp_dir: u8[>..] = [];
    fs::join(cas_dir, store_dir, "cas");
    fs::join(local_dir, store_dir, "local");
    fs::join(tmp_dir, store_dir, "tmp");
    let _ = fs::make_dirs(cas_dir);
    let _ = fs::make_dirs(local_dir);
    let _ = fs::make_dirs(tmp_dir);

    var marker: u8[>..] = [];
    fs::join(marker, store_dir, "store.v1");
    var gi: u8[>..] = [];
    fs::join(gi, store_dir, ".gitignore");
    var ga: u8[>..] = [];
    fs::join(ga, store_dir, ".gitattributes");
    let had_gi = file_exists(gi);
    let had_ga = file_exists(ga);
    var sid: u8[>..] = [];
    let sv_created, _ = cas::ensure_gfork_store(store_dir, true, sid);
    if sv_created { let _ = csr::csr_push(created, marker); }
    if !had_gi && file_exists(gi) { let _ = csr::csr_push(created, gi); }
    if !had_ga && file_exists(ga) { let _ = csr::csr_push(created, ga); }

    // 2. Discover nested multi-`.cfg` targets & `lib` dirs.
    var targets: Target[>..] = [];
    discover_all_targets(root, targets);
    var spec_dirs = csr::CsrBytes {};
    var lib_dirs = csr::CsrBytes {};
    for t in targets {
        var rspec: u8[>..] = [];
        rel_to_root(root, t.spec, rspec);
        let sd = dir_of(rspec);
        let sd_key: const u8[:] = if sd.len > 0 { sd } else { "." };
        if csr::csr_find(spec_dirs, sd_key) < 0 { let _ = csr::csr_push(spec_dirs, sd_key); }
    }
    let lib_cands: (const u8[:])[] = ["lib", "specs/lib", "tla/lib", "docs/design/lib"];
    for lc in lib_cands {
        var full_lc: u8[>..] = [];
        fs::join(full_lc, root, lc);
        if is_dir(full_lc) && csr::csr_find(lib_dirs, lc) < 0 {
            let _ = csr::csr_push(lib_dirs, lc);
        }
    }

    // 3. Emit `.gfork/tla.json` (optional repo hooks for corporate TRACE/manifest/hash gates).
    var cfg_json: u8[>..] = [];
    cfg_json.append("{\n  \"schema\": \"gfork.tla.config.v1\",\n  \"spec_dirs\": [");
    for i in 0..csr::csr_len(spec_dirs) {
        if i > 0 { cfg_json.append(", "); }
        json_esc_into(cfg_json, csr::csr_get(spec_dirs, i));
    }
    cfg_json.append("],\n  \"lib_dirs\": [");
    for i in 0..csr::csr_len(lib_dirs) {
        if i > 0 { cfg_json.append(", "); }
        json_esc_into(cfg_json, csr::csr_get(lib_dirs, i));
    }
    cfg_json.append("],\n  \"configs\": [");
    var t_idx: i64 = 0;
    for t in targets {
        if t_idx > 0 { cfg_json.append(", "); }
        t_idx += 1;
        var rc: u8[>..] = [];
        rel_to_root(root, t.cfg, rc);
        json_esc_into(cfg_json, rc);
    }
    cfg_json.append("],\n  \"forbidden_paths\": [\".gfork/cas/\", \".gfork/local/\", \".gfork/tmp/\", \".gfork/mem/\", \".gfork/episodes/\", \"states/\", \"metadir/\", \".cache/\"],\n  \"trace_doc\": \"\",\n  \"fault_manifest_globs\": [],\n  \"state_files\": [],\n  \"generated_hashes\": []\n}\n");
    var tla_json_p: u8[>..] = [];
    fs::join(tla_json_p, store_dir, "tla.json");
    let _ = init_write_if_needed(tla_json_p, cfg_json, opts.force, created);

    // 4. Emit 10-line CI job (`--ci auto|github|gitlab|none`).
    var ci_kind: u8[>..] = [];
    if opts.ci_mode == "auto" {
        var gl_p: u8[>..] = [];
        fs::join(gl_p, root, ".gitlab-ci.yml");
        if file_exists(gl_p) { ci_kind.append("gitlab"); } else { ci_kind.append("github"); }
    } else {
        ci_kind.append(opts.ci_mode);
    }
    if ci_kind == "github" {
        var wf_p: u8[>..] = [];
        fs::join(wf_p, root, ".github/workflows/tla-review.yml");
        let _ = init_write_if_needed(wf_p, github_ci_yml(), opts.force, created);
    } else if ci_kind == "gitlab" {
        var gl_wf: u8[>..] = [];
        fs::join(gl_wf, root, ".gitlab/tla-review.yml");
        let _ = init_write_if_needed(gl_wf, gitlab_ci_yml(), opts.force, created);
    }

    // 5. Scaffold minimal ~48-line `.agents/skills/tla-review/SKILL.md` (+ `.cursor/skills/` + 2-line `AGENTS.md` hook).
    let do_agents = opts.skill_mode == "auto" || opts.skill_mode == "antigravity" || opts.skill_mode == "both";
    let do_cursor = opts.skill_mode == "auto" || opts.skill_mode == "cursor" || opts.skill_mode == "both";
    if do_agents {
        var sk_p: u8[>..] = [];
        fs::join(sk_p, root, ".agents/skills/tla-review/SKILL.md");
        let _ = init_write_if_needed(sk_p, minimal_tla_review_skill_md(), opts.force, created);
    }
    if do_cursor {
        var csk_p: u8[>..] = [];
        fs::join(csk_p, root, ".cursor/skills/tla-review/SKILL.md");
        let ptr_md = "---\nname: tla-review\ndescription: Pointer to .agents/skills/tla-review/SKILL.md (98/2 goose tla review).\n---\n\nFollow `.agents/skills/tla-review/SKILL.md`: run `goose tla review --format=agent`, review only Tier-C prose, and finalize via `goose tla review --finalize findings.json --format=review-md`.\n";
        let _ = init_write_if_needed(csk_p, ptr_md, opts.force, created);
    }
    if opts.skill_mode != "none" {
        var ag_p: u8[>..] = [];
        fs::join(ag_p, root, "AGENTS.md");
        if file_exists(ag_p) {
            var ag_src: u8[>..] = [];
            if read_file(ag_p, ag_src) && find(ag_src, "tla-review") < 0 {
                if ag_src.len > 0 && ag_src[ag_src.len - 1] != '\n' { ag_src.push('\n'); }
                ag_src.append("\n## TLA+ Review\n- Before pushing TLA+ changes, follow `.agents/skills/tla-review/SKILL.md` (`goose tla review --format=agent`).\n");
                let _ = write_file(ag_p, ag_src);
            }
        }
    }

    // 6. Optional `.git/hooks/pre-push` (`--hook pre-push`).
    if opts.hook_mode == "pre-push" {
        var git_dir: u8[>..] = [];
        fs::join(git_dir, root, ".git");
        if is_dir(git_dir) {
            var hk_p: u8[>..] = [];
            fs::join(hk_p, root, ".git/hooks/pre-push");
            let _ = init_write_if_needed(hk_p, pre_push_hook_sh(), opts.force, created);
            #if TARGET_OS != "windows" {
                var co: u8[>..] = [];
                var ce: u8[>..] = [];
                let _ = proc::run_args(["chmod", "+x", hk_p], co, ce, "", "", 5000);
            }
        }
    }

    if opts.format == "json" {
        format(out_msg, "{\"ok\":true,\"root\":");
        json_esc_into(out_msg, root);
        format(out_msg, ",\"configs_discovered\":", targets.len, ",\"lib_dirs\":", csr::csr_len(lib_dirs),
               ",\"ci\":");
        json_esc_into(out_msg, ci_kind);
        out_msg.append(",\"files_written\":[");
        for i in 0..csr::csr_len(created) {
            if i > 0 { out_msg.push(','); }
            var rf: u8[>..] = [];
            rel_to_root(root, csr::csr_get(created, i), rf);
            json_esc_into(out_msg, rf);
        }
        out_msg.append("]}");
    } else {
        format(out_msg, "Initialized Gfork TLA+ workspace at ", root, "\n");
        format(out_msg, "  store:   .gfork/store.v1 (BLAKE3-256 cas.v2)\n");
        format(out_msg, "  configs: ", targets.len, " discovered across ", csr::csr_len(spec_dirs), " dir(s), ", csr::csr_len(lib_dirs), " lib dir(s)\n");
        format(out_msg, "  ci:      ", ci_kind, "\n");
        format(out_msg, "  skill:   ", opts.skill_mode, " (.agents/skills/tla-review/SKILL.md)\n");
        format(out_msg, "  written: ", csr::csr_len(created), " file(s)\n");
        format(out_msg, "  5-rung:  1) goose tla check  2) review  3) review --deep  4) prove  5) trace\n");
    }
    return 0;
}
