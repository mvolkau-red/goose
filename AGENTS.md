# Gfork — Project Charter & Agent Front Door

**North Star**: Build Gfork (Goose fork on `fork`, PR #1, tracking `aardappel/goose` `master`) with maximal cross-pillar synergy, performance as user-value and enabler (never benchmark-maxxing), batteries-included zero-external-infra defaults, 0 new reserved keywords (`45` total), strict 4-sigil hygiene (`#`, `@`, `$`, `const`), `0` new `stdlib/` files (`-4` in `53A`), `docs/agents.md <= 110` lines, and formal + bare-metal verification by default.

<!-- gfork:agentic:start v1 -->
- **Wake first**: run `gmem wake --role=implementor --next` (or `--role=researcher` / `--role=verifier`) to load the active `CHARTER` (`<= 195` tok), `KILL` tombstones, `LESSON`s, and top-priority ticket from `.gfork/sdlc.jsonl`.
- **Daily operator commands** (`/compact`, fresh workers, `btw research`, `fold`, `amend charter`): see [`docs/OPERATOR_CARD.md`](docs/OPERATOR_CARD.md).
- **Single live roadmap & correction queue**: [`docs/design/future_plan_phases52_plus.md`](docs/design/future_plan_phases52_plus.md) and [`docs/design/correction_plan.md`](docs/design/correction_plan.md) (check `gmem sdlc plan check`).
- **Local host paths** (untracked): `.gfork/local/machine.md`.
- **Zero-overwrite memory**: write SDLC updates via `gmem sdlc` (atomic `.gfork/mem/inbox/` -> `.gfork/sdlc.jsonl`), never hand-race shared Markdown files.
<!-- gfork:agentic:end -->

## 4-Skill Routing (Load Only What Your Task Needs)

| Skill | File | Scope |
| :--- | :--- | :--- |
| **`ponytails`** | [`.agents/skills/ponytails/SKILL.md`](.agents/skills/ponytails/SKILL.md) | Craft: smallest complete change, YAGNI, semantic compression, concise replies. |
| **`gfork-cli`** | [`.agents/skills/gfork-cli/SKILL.md`](.agents/skills/gfork-cli/SKILL.md) | Portable Agent Toolkit: `gmem` wake/SDLC/Charter/Fold, 5 CLIs (`ggrep`/`gfd`/`gdu`/`gjq`/`gawk`), 98/2 `goose` checks. |
| **`gfork`** | [`.agents/skills/gfork/SKILL.md`](.agents/skills/gfork/SKILL.md) | Gfork Repo Maintainer Playbook: Core Invariants `#1–#7`, 3-round `/ponytails` + Generalization + Mutant Gate, Win11/WSL2 benchmarks, PR #1. |
| **`tla-review`** | [`.agents/skills/tla-review/SKILL.md`](.agents/skills/tla-review/SKILL.md) | Standalone 98/2 deterministic `goose tla review` pre-push & MR formal review. |
