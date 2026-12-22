# Gfork TLA+ Adoption Guide: Getting, Vendoring, CI Automation & Going Beyond TLC

> **Audience**: Engineering teams with an existing real-world TLA+ / PlusCal corpus who want 10×–500× faster model checking, CI-grade verification, unbounded Z3 proofs, and service-log trace validation **while keeping 100% backward compatibility with Java TLC (`tla2tools.jar`)**.  
> **Readiness Status Today**: **Core Engine Production-Ready (Classical TLC / PlusCal `8.0/10`, Py-Mutant Replacement `8.5/10` — Phase 45 + `Step 46-0` Complete)** — Ready today for local dev & CI acceleration (`93/94` `tlaplus/Examples` parity, `11–814×` vs Java TLC), checked 64-bit `i64` arithmetic (optional `--int32`), `LET RECURSIVE`, sharded multi-worker full traces, Tier-2 compiled `CommunityModules`/HO-folds/tuple-binders, `--lift --lib` (`12.3×`), **portable CUDA + Vulkan `--lift-gpu` & `tla-auto --gpu=auto`** (`gpu::open_best()`, `<= 31`-bit portable SPIR-V `run_exact_bfs_u32` + optional `VK_KHR_shader_atomic_int64` `<= 63`-bit + N-GPU `WorkDeque`), **`--mode=hunt` (fail-closed exit `13`) & `FalsifyCampaign`**, per-survivor mutant JSON/SARIF & tuple `UNCHANGED` (`44B`), `PtrHash` frontend + split `tla_graph1`/`tla_inv1` & `tla_prove1` CAS, Verdi `@spec::refines` Z3 commuting-diagram proofs, `#sm::machine` 5-executable single-source specs, `goose tla` audit/shrink/trace/elle/linearize (`CheckOpts.adaptive = true` default + `gfork_tla` release tarball bundling shipped in **`Step 46-0`**), `\* @sometimes`/`@deadline`/`@ctl`/`@ltl`/`@prob` annotations, and `gfork_prism` Conformal IMDP SLAs ([§6 Known Production Gaps & V1.0 TODOs](#6-known-production-gaps--v10-todos-prioritized-roadmap)).  
> **Verified Against**: `mvolkau-red/goose` branch `fork` `HEAD 5bd8bb7e` (C++20 compiler + pure-Goose `tools/tla/` & `packages/gfork_tla/`).  
> **Standing Maintenance Rule**: Whenever a stage ships a TLA+ feature, closes a Tier-1/Tier-2/`--lift`/`--prove` gap, or uncovers a new caveat, update the [§5 Live TLA+ Capability Matrix](#5-live-tla-capability-matrix-by-tier--head-5bd8bb7e) and [§6 Known Production Gaps](#6-known-production-gaps--v10-todos-prioritized-roadmap) in the same commit, and log any empirical corrections in [correction_plan.md](design/correction_plan.md).  
> **Companion Reference**: [Verification & Formal Methods](gfork_verification_and_formal.md) · [Live 98/2 Capability Matrix](gfork_capability_matrix.md) · [CLI Flags](gfork_cli_flags.md)

---

## 1. Quick-Start Decision: What Works Today vs. Where to Keep Java TLC

| Workflow | Status Today | Recommendation |
| --- | :---: | --- |
| **Fast BFS + Exact 0-Collision State Check (`tlc --exact`, Tier-2 `tla2goose`)** | ✅ **Ready** | Use on every PR & local edit (`11×` interp, `116–814×` compiled vs. Java TLC). |
| **Vacuity & Dead-Action Detection (`\* @sometimes Pred`, `--check-coverage`)** | ✅ **Ready** | Adopt immediately — 100% ignored by Java TLC (`\*` comments). |
| **Unbounded Z3 Safety Proofs (`tla2goose --prove` + `goose --tla-prove`)** | ✅ **Ready** *(decidable subset)* | Run on safety specs (Int/Bool/Arrays/Sets/Records); cleanly falls back to BFS on unsupported syntax. |
| **External Service Log Trace Validation (`--trace prod.jsonl`)** | ✅ **Ready** | Validate Go/Rust/Java/C++/Python JSONL logs against unmodified `.tla` specs today. |
| **PlusCal Auto-Translation (`--algorithm` / `--fair algorithm`)** | ✅ **Ready** | Translates untranslated P- and C-syntax PlusCal automatically on load (or uses existing `BEGIN TRANSLATION`). |
| **Zero-Ceremony 98/2 Onboarding, Review, Audit & Query (`goose tla init\|review\|audit\|shrink\|eval\|step\|blame\|reach\|sweep`)** | ✅ **Ready** | Run **`goose tla init`** once (`.gfork/store.v1`, 10-line CI, 48-line cross-agent skill, opt pre-push hook) and **`goose tla review`** on every PR/push (0-flag fail-closed multi-`.cfg` BFS + Z3 + diff-scoped 8-op CAS mutants + hygiene + `--finalize` HEAD-pointer & patch verify). |
| **Liveness (`WF_v`/`SF_v` `v' # v` up to 64), Core `CommunityModules`, `TLA_LIBRARY`, `LOCAL` & `.cfg` Overrides** | ✅ **Ready** | Shipped in Stage 36B; keep optional nightly `goose tla diff-tlc` parity gate against `tla2tools.jar` for specs using BigInt or extended `CommunityModules`. |
| **GPU BFS directly from `.tla` (`tla2goose --lift-gpu` & `tla-auto --gpu=auto`)** | ✅ **Ready** *(CUDA + Portable Vulkan iGPU/dGPU, shipped `44B`/`44D`)* | Auto-emits `#gpu::kernel(256)` + `gpu_bundle` + `gpu::open_best()` (`94.9 Mstates/s` CUDA `<= 63`-bit, portable `<= 31`-bit Vulkan SPIR-V `run_exact_bfs_u32` on Intel/AMD/NVIDIA + optional `VK_KHR_shader_atomic_int64` `32..63`-bit + N-GPU `WorkDeque` + `tla-auto --gpu=auto` BLAKE3 CAS & CPU fallback). |

### 1.1 Switch vs. STAY Decision Box (Honest Tool Boundaries)
* **Switch to Gfork today** if you have `.tla`/`.cfg`/PlusCal specs and want `11–814×` faster BFS, zero-JVM CI/PR audits (`--faults`, `--unfair`, vacuity, shrinking), unbounded Z3 safety proving (`--tla-prove`), external JSONL trace checking (`elle`/`linearize`), GPU BFS (`--lift-gpu`), or progressive convergence into verified Goose services (`@spec::refines` / `#sm::machine` / `gfork_prism` IMDPs / `evidence_bundle`).
* **STAY on Alloy (Kodkod/SAT)** for open-world **relational/structural instance synthesis** (`sig`/`fact`/transitive closure `^r`/`*r`, graph/RBAC schemas). Only Alloy 6 behavioral (`var`/LTL) state machines map cleanly to TLA+/`@spec`.
* **STAY on Apalache** for deep symbolic bounded counterexample search over huge/unbounded data domains where safety is *false* (Gfork's `--tla-prove --bmc` covers its flat decidable fragment only).
* **STAY on Java TLC** (or keep a nightly `goose tla diff-tlc` job) if your spec requires **CPU out-of-core disk-spilled seen sets**, **`BigInt`/`Reals`**, **Java `.class` module overrides**, or **multi-threaded liveness**.
* **STAY on Stateright** if your production actors are written in Rust and you specifically want in-process Rust-struct model checking without JSONL trace export or Goose migration.

### 1.2 Cross-Ecosystem Migration Rosetta Stone & Custom Python Mutant Recipe

| Coming From | Readiness | Day-0 Drop-In (Zero Rewrite) | Day-7 / Day-30 Pay-for-Play Upgrade |
| :--- | :---: | :--- | :--- |
| **Classical TLA+ / TLC** | `7.5/10` | `goose tla check --adaptive Spec` + nightly `diff-tlc` (`0` `.tla`/`.cfg` edits). | `goose tla audit --deep --base --faults K=a,b --unfair --fail-on warn`; `\* @sometimes`/`@ctl`/`@ltl`/`@prob`; `--lift` / `--lift-gpu` / `@spec::refines`. |
| **PlusCal** | `7.5/10` | Run `tlc`/`tla-auto` directly on untranslated P-/C-syntax PlusCal (`pcal.goose` auto-translates; respects existing `BEGIN TRANSLATION`). | Add `\* @sometimes` & `--check-coverage`; keep TLC toolbox only if you need write-back `-termination`/`-label`. |
| **Custom Py Mutants** | `8.5/10` | Replace generic fault/unfair/sweep Python loops with `goose tla audit --deep --faults K=a,b --unfair --fail-on warn` + `sweep --matrix` (`50–300×` vs JVM TLC, `0` temp `.cfg`s, per-survivor JSON/MD/SARIF & tuple `UNCHANGED` shipped in `44B`). | For domain-specific AST mutants not in the 4 built-in mutators, point a 15-line wrapper at `tlc --exact --override Op=MutatedOp` or `tla-auto` (still `11–814×` faster). |
| **Spock** | `6.5/10` | Feed existing JSONL service traces directly into `goose tla trace prod.jsonl`; keep CUDA/Vulkan GPU BFS (`--lift-gpu`, no Apple Metal yet). | Author new typed models in native Goose `@spec::model` + `spec::TraceMonitor<M>` + Z3 `--tla-prove` + `#sm::machine`. |
| **Stateright / Everystate** | `5.0/10` | Validate existing Rust/Go/TS service JSONL logs via `goose tla trace --check-history linearize\|elle` (Porcupine + 11/11 Adya DSG). | If moving critical state machines to Goose: `@spec::model` + `goose sim --explore-schedules` + `storage_sim` + `gpu_vopr` (`5.06B trans/s`) + `CVT-MAP-Elites`. |
| **Quint** | `4.0/10` | Export via `quint compile --target tlc` → run `goose tla check --adaptive` / `audit` / `prove` (zero `.qnt` frontend in Gfork). | Replace Quint simulator loops with `goose tla eval --stdin-jsonl` / `step` / `blame` / `reach`, or migrate active typed models to native `@spec::model`. |
| **Alloy (Alloy 6 `var`)** | `2.5/10` | Translate operational `var`/LTL state machines to `.tla` (`\* @ltl`/`@ctl`) + `goose tla graph --format=mermaid` + `shrink --core`. | Encode data/RBAC invariants directly in Goose `#record` + `#policy` + `#migrate` (Z3-proved); **STAY on Alloy** for pure relational synthesis. |

**Porting Custom Python Mutant & Sweep Scripts in 3 Commands (`0` Temp `.cfg` Files):**
```bash
# 1. Generic AST mutants (4 built-in mutators) + pre-engineered fault constants + unfairness:
#    NOTE: pass --fail-on warn so surviving mutants fail CI (default --fail-on error treats survivors as warn).
goose tla audit Raft --deep --faults FaultMode=drop,dup,stale --unfair --fail-on warn --format=md

# 2. Parameter matrix sweep (replaces Python temp-.cfg loops):
goose tla sweep Raft --matrix N=2,3,4 --matrix MaxTerm=2,3

# 3. Domain-specific custom mutant hook (replace Java TLC inside any existing Python mutant loop):
tlc --exact --override SendVote=SendVote_MutantBuggy --max-states 50000 Raft.tla Raft.cfg
# Exit 12 = KILLED, 0 = SURVIVED, 2 = INVALID_EVAL, 13 = BUDGET_EXCEEDED
```

---

## 2. Getting, Building & Vendoring Gfork (Local Dev + Reproducible CI)

> [!IMPORTANT]
> **Published Tagged Release Tarballs Are Not Uploaded Yet (`P0 TODO`).**  
> Upstream `aardappel/goose` releases do **not** include Gfork's TLA+ engine. `scripts/package_release.py` already bundles `libz3` (`--z3-lib`/`--require-z3`), `tools/tla/`, prebuilt `gfork_tla`/`tlc`/`tla2goose`/`tla-auto`, `gfork_pack`, and `SHA256SUMS` (`Step 46-0` ✅). Until tagged release archives are published, use **Option A (Pinned Git Submodule)** for local dev or **Option C (Pinned Container Image)** for zero-friction CI.

### Prerequisites (Source Build — Option A)
- **CMake ≥ 3.27**, **C++20 compiler** (Clang, GCC, or MSVC), and a **C compiler on `PATH`** (`clang`/`gcc`/`cl`) for Tier-2 compiled checkers.
- **Optional (Recommended)**: **Z3** (`libz3-dev` on Ubuntu/Debian, `brew install z3` on macOS, or Z3 release archive on Windows) for `--tla-prove` / `--tla-spacer`.
- **Headless Tip**: Do **NOT** pass `-DGOOSE_BUILTIN_LIBS=all` — leaving it unset (default `""`) skips SDL3, Vulkan, X11/Wayland, and Box3D completely. CUDA SDK is **never** required.

### Minimum Artifacts Required for Offline Vendoring
If you cache or redistribute your internal build, **all 7 items** must travel together:
1. `goose[.exe]` — compiler & Z3 driver (`--tla-prove`, dispatches `goose tla <verb>`).
2. `stdlib/` — placed beside `goose` (or set runtime env var **`GOOSE_STDLIB`**, *not* `GOOSE_STDLIB_PATH`!).
3. `tcclib/` — staged by CMake at `build/tcclib/`, placed beside `goose` (or `GOOSE_TCCLIB`). *Required even for `goose build` because `tlc.goose` runs compile-time `#check #run` via TinyCC.*
4. Precompiled **`gfork_tla[.exe]`** (placed beside `goose` so `goose tla <verb>` runs natively with zero fallback to `packages/gfork_tla/cli.goose`).
5. Precompiled `tlc[.exe]`, `tla2goose[.exe]`, and `tla-auto[.exe]` (built via `goose build --release`).
6. Runtime sources **`tools/tla/{vals,engine,live}.goose`** — imported by every Tier-2 checker that `tla2goose` generates.
7. `libz3.{so,dylib,dll}` (if compiled with `-DGOOSE_Z3_DIR`) + a host C compiler on `PATH` for Tier-2 builds.

### Option A — Local Dev: Pinned Git Submodule + Cached Build
```bash
# Add once, pinning an exact commit SHA on branch `fork`
git submodule add -b fork https://github.com/mvolkau-red/goose.git third_party/gfork
git -C third_party/gfork checkout <PINNED_40_CHAR_SHA>
git add .gitmodules third_party/gfork

# Then build & cache once via the Makefile in §3:
make gfork-build
```

### Option C — Production CI: Reproducible Pinned `Containerfile` (Works TODAY)
Bundles `goose` (with Z3), `stdlib/`, `tcclib/`, prebuilt `tlc`/`tla2goose`/`tla-auto`, `tools/tla/{vals,engine,live}.goose`, `clang`, and optional pinned `tla2tools.jar` for side-by-side TLC parity:

```dockerfile
# syntax=docker/dockerfile:1
# Pin base image by @sha256:... digest in production CI
FROM ubuntu:24.04 AS builder
ARG GFORK_REPO=https://github.com/mvolkau-red/goose.git
ARG GFORK_COMMIT=<PINNED_40_CHAR_SHA>

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates git cmake ninja-build clang lld libz3-dev python3 \
    && rm -rf /var/lib/apt/lists/*

RUN git clone --filter=blob:none "${GFORK_REPO}" /src/gfork \
    && git -C /src/gfork checkout "${GFORK_COMMIT}"

# Headless Release build WITH Z3 and WITHOUT SDL3/Box3D builtin libs
RUN cmake -S /src/gfork -B /build -G Ninja \
      -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ \
      -DGOOSE_Z3_DIR=/usr \
      -DGOOSE_VERSION="gfork-${GFORK_COMMIT}" \
    && cmake --build /build --parallel \
    && cmake --install /build --prefix /opt/gfork

# Precompile pure-Goose TLA+ binaries (incl. gfork_tla for `goose tla <verb>`) + stage Tier-2 runtime sources
ENV GOOSE_HOME=/tmp/goose-build-home
RUN cd /src/gfork \
    && /opt/gfork/bin/goose build --release tools/tla/tlc.goose       -o /opt/gfork/bin/tlc \
    && /opt/gfork/bin/goose build --release tools/tla/tla2goose.goose -o /opt/gfork/bin/tla2goose \
    && /opt/gfork/bin/goose build --release tools/tla/auto.goose      -o /opt/gfork/bin/tla-auto \
    && /opt/gfork/bin/goose build --release packages/gfork_tla/cli.goose -o /opt/gfork/bin/gfork_tla \
    && mkdir -p /opt/gfork/tools/tla \
    && cp tools/tla/vals.goose tools/tla/engine.goose tools/tla/live.goose /opt/gfork/tools/tla/

FROM ubuntu:24.04 AS runtime
ARG TLC_VERSION=1.8.0
ARG TLC_URL=https://github.com/tlaplus/tlaplus/releases/download/v${TLC_VERSION}/tla2tools.jar
ARG TLC_SHA256=<PINNED_TLA2TOOLS_JAR_SHA256>

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl clang lld libz3-4 openjdk-21-jre-headless make coreutils jq \
    && mkdir -p /opt/tla \
    && curl -fsSL "${TLC_URL}" -o /opt/tla/tla2tools.jar \
    && echo "${TLC_SHA256}  /opt/tla/tla2tools.jar" | sha256sum -c - \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /opt/gfork /opt/gfork
ENV PATH="/opt/gfork/bin:${PATH}" \
    GOOSE_HOME="/tmp/goose-home" \
    GOOSE_CC="clang" \
    GOOSE_TLC_BIN="/opt/gfork/bin/tlc" \
    TLA2TOOLS_JAR="/opt/tla/tla2tools.jar"
WORKDIR /workspace
```

> **Relocatable Packaging (Stage 36B ✅)**: `tla-auto` and `packages/gfork_tla/` now resolve `tools/tla/{vals,engine,live}.goose` relative to `DirOf(argv[0])` (override via `--tla-runtime-dir` or `GOOSE_TLA_DIR`), default `GOOSE_HOME` to `~/.goose`, and auto-retry Tier-1 `tlc` on Tier-2 exit-4 `shape_escape` — no `cd /opt/gfork` workaround required!

---

## 3. Day-0 1-Command Onboarding (`goose tla init` + `goose tla review`) & Optional `Makefile`

**Recommended (Stage 47B `CP-168a` — replaces the 190-line Makefile below for 98% of teams):**
```bash
# 1. One-time bootstrap (.gfork/store.v1 BLAKE3 CAS, 10-line CI workflow, 48-line cross-agent skill, optional pre-push hook):
goose tla init --ci auto --skill auto --hook pre-push

# 2. Daily pre-push & CI gate (0-flag fail-closed default: <50 ms warm CAS / 0.5–2.5 s edited hunk):
goose tla review
# For AI-assisted Tier-C prose review (<=4 KB semantic_packet -> --finalize HEAD pointer & scratch patch gate):
goose tla review --format=agent
goose tla review --finalize findings.json --verify-patch fix.diff --format=review-md
```

**Optional Legacy/Custom `Makefile` (when vendoring source via `third_party/gfork` + Java TLC parity):**
Assumes your existing corpus lives in `specs/*.tla` with paired `specs/*.cfg` (and optional shared modules in `specs/lib/`). Works with Option A (`third_party/gfork`) locally and Option C (`GFORK_DIR=/opt/gfork GFORK_BIN_DIR=/opt/gfork/bin`) in CI.

```makefile
# ==============================================================================
# TLA+ Verification Makefile (Gfork + Optional Java TLC Side-by-Side Parity)
# ==============================================================================
SHELL := /usr/bin/env bash
.SHELLFLAGS := -euo pipefail -c

SPEC_DIR        ?= specs
LIFT_DIR        ?= specs/lifted
ARTIFACT_DIR    ?= artifacts/tla
TLA_LIB_DIR     ?= specs/lib
GFORK_DIR       ?= third_party/gfork
GFORK_BUILD_DIR ?= .cache/gfork-build
GFORK_BIN_DIR   ?= .cache/gfork-bin

# Always export GOOSE_HOME so auto.goose does not create .work/goose_home in CWD
export GOOSE_HOME     ?= $(CURDIR)/.cache/goose-home
export GOOSE_PROGRESS ?= plain

Z3_DIR ?= $(shell if [ -f /usr/include/z3.h ]; then echo /usr; \
          elif command -v brew >/dev/null 2>&1 && [ -f "$$(brew --prefix z3 2>/dev/null)/include/z3.h" ]; then brew --prefix z3; fi)

JAVA           ?= java
TLA2TOOLS_JAR  ?= /opt/tla/tla2tools.jar

# `--workers auto` dynamically resolves `hardware_threads()` (or override with an explicit core count).
WORKERS        ?= auto
BUDGET_MS      ?= 2000
SPEC_TIMEOUT_S ?= 300
Z3_K           ?= 4
Z3_BMC         ?= 16
Z3_RLIMIT      ?= 2000000

CFGS := $(sort $(wildcard $(SPEC_DIR)/*.cfg))
EXE  := $(if $(filter Windows_NT,$(OS)),.exe,)

GOOSE     := $(GFORK_BIN_DIR)/goose$(EXE)
TLC       := $(GFORK_BIN_DIR)/tlc$(EXE)
TLA2GOOSE := $(GFORK_BIN_DIR)/tla2goose$(EXE)
TLA_AUTO  := $(GFORK_BIN_DIR)/tla-auto$(EXE)
GFORK_TLA := $(GFORK_BIN_DIR)/gfork_tla$(EXE)

GFORK_SHA  := $(shell git -C "$(GFORK_DIR)" rev-parse HEAD 2>/dev/null || echo "prebuilt")
STAMP_FILE := $(GFORK_BIN_DIR)/.built-$(GFORK_SHA)

TIMEOUT_CMD := $(shell command -v timeout 2>/dev/null || command -v gtimeout 2>/dev/null || true)
RUN_TIMEOUT  = $(if $(TIMEOUT_CMD),$(TIMEOUT_CMD) $(SPEC_TIMEOUT_S),)
LIB_POS_ARG := $(if $(wildcard $(TLA_LIB_DIR)),$(TLA_LIB_DIR),)

.PHONY: help gfork-build tla-check tla-check-strict tla-diff-tlc tla-trace tla-lift tla-ci tla-clean

help:
	@echo "  make gfork-build        Build & cache pinned goose (+Z3), tlc, tla2goose, tla-auto"
	@echo "  make tla-check          Fast adaptive check across $(SPEC_DIR)/*.cfg"
	@echo "  make tla-check-strict   Explicit Z3 --tla-prove + --exact BFS + --check-coverage"
	@echo "  make tla-diff-tlc       Side-by-side Java TLC vs Gfork exact distinct-state parity"
	@echo "  make tla-trace SPEC=specs/Foo.tla TRACE=prod.jsonl  Validate external service JSONL trace"
	@echo "  make tla-lift           Lift eligible safety specs -> native Goose @spec in $(LIFT_DIR)/"
	@echo "  make tla-ci             Full CI gate (timeouts, SARIF 2.1.0, summary table, exit code)"
	@echo "  make tla-clean          Remove artifacts, lifted outputs, and CAS cache"

# --- 1. Build & Cache Vendored Toolchain ---
gfork-build: $(STAMP_FILE)

$(STAMP_FILE):
	@if [ -x "$(GOOSE)" ] && [ -x "$(TLC)" ] && [ -x "$(TLA2GOOSE)" ] && [ "$(GFORK_SHA)" = "prebuilt" ]; then \
	  echo "[gfork] using prebuilt toolchain in $(GFORK_BIN_DIR)"; exit 0; \
	fi
	@test -f "$(GFORK_DIR)/CMakeLists.txt" || { echo "ERROR: $(GFORK_DIR) missing (git submodule update --init)"; exit 1; }
	@mkdir -p "$(GFORK_BUILD_DIR)" "$(GFORK_BIN_DIR)" "$(GOOSE_HOME)"
	cmake -S "$(GFORK_DIR)" -B "$(GFORK_BUILD_DIR)" -DCMAKE_BUILD_TYPE=Release \
	  $(if $(Z3_DIR),-DGOOSE_Z3_DIR="$(Z3_DIR)",) -DGOOSE_VERSION="gfork-$(GFORK_SHA)"
	cmake --build "$(GFORK_BUILD_DIR)" --config Release --parallel
	@if [ -f "$(GFORK_BUILD_DIR)/Release/goose$(EXE)" ]; then cp "$(GFORK_BUILD_DIR)/Release/goose$(EXE)" "$(GOOSE)"; \
	else cp "$(GFORK_BUILD_DIR)/goose$(EXE)" "$(GOOSE)"; fi
	@rm -rf "$(GFORK_BIN_DIR)/tcclib" "$(GFORK_BIN_DIR)/stdlib"
	@cp -R "$(GFORK_BUILD_DIR)/tcclib" "$(GFORK_BIN_DIR)/tcclib"
	@cp -R "$(GFORK_DIR)/stdlib"       "$(GFORK_BIN_DIR)/stdlib"
	"$(GOOSE)" build --release "$(GFORK_DIR)/tools/tla/tlc.goose"          -o "$(TLC)"
	"$(GOOSE)" build --release "$(GFORK_DIR)/tools/tla/tla2goose.goose"    -o "$(TLA2GOOSE)"
	"$(GOOSE)" build --release "$(GFORK_DIR)/tools/tla/auto.goose"         -o "$(TLA_AUTO)"
	"$(GOOSE)" build --release "$(GFORK_DIR)/packages/gfork_tla/cli.goose" -o "$(GFORK_TLA)"
	@rm -f "$(GFORK_BIN_DIR)"/.built-* && touch "$@"

# --- 2. Fast Local Dev Check (Adaptive Z3 -> Interp -> Cached Compiled Tier-2) ---
# `tla-auto` resolves `tools/tla/{vals,engine,live}.goose` relative to `DirOf(argv[0])` or `GOOSE_TLA_DIR`.
tla-check: gfork-build
	@test -n "$(CFGS)" || { echo "No .cfg files in $(SPEC_DIR)/"; exit 1; }
	@fail=0; \
	for cfg in $(CFGS); do \
	  spec="$${cfg%.cfg}.tla"; \
	  echo "=== [tla-check] $$spec ($$cfg) ==="; \
	  $(RUN_TIMEOUT) "$(TLA_AUTO)" \
	      --tlc "$(TLC)" --tla2goose "$(TLA2GOOSE)" --goose "$(GOOSE)" \
	      --tla-runtime-dir "$(GFORK_DIR)/tools/tla" \
	      --budget "$(BUDGET_MS)" --workers "$(WORKERS)" \
	      $(if $(LIB_POS_ARG),--lib "$(LIB_POS_ARG)",) \
	      "$$spec" "$$cfg" || fail=1; \
	done; exit $$fail

# --- 3. Strict Verification (Explicit Z3 Unbounded Proof + Exact BFS + Dead-Action Coverage) ---
# NOTE: auto.goose skips Phase 0 Z3 when --check-coverage is passed, so we invoke --tla-prove explicitly.
tla-check-strict: gfork-build
	@mkdir -p "$(ARTIFACT_DIR)/smt2"
	@fail=0; \
	for cfg in $(CFGS); do \
	  spec="$${cfg%.cfg}.tla"; base="$$(basename "$$cfg" .cfg)"; smt="$(ARTIFACT_DIR)/smt2/$${base}.smt2"; \
	  if "$(TLA2GOOSE)" --prove "$$spec" "$$cfg" $(LIB_POS_ARG) > "$$smt" 2>/dev/null && [ -s "$$smt" ]; then \
	    set +e; "$(GOOSE)" --tla-prove "$$smt" --k "$(Z3_K)" --bmc "$(Z3_BMC)" --rlimit "$(Z3_RLIMIT)"; zrc=$$?; set -e; \
	    if [ $$zrc -eq 1 ]; then echo "FAIL: Z3 found bug in $$spec"; fail=1; fi; \
	  fi; \
	  $(RUN_TIMEOUT) "$(TLA_AUTO)" \
	      --tlc "$(TLC)" --tla2goose "$(TLA2GOOSE)" --goose "$(GOOSE)" \
	      --tla-runtime-dir "$(GFORK_DIR)/tools/tla" \
	      --no-spacer --exact --check-coverage --budget "$(BUDGET_MS)" --workers "$(WORKERS)" \
	      $(if $(LIB_POS_ARG),--lib "$(LIB_POS_ARG)",) \
	      "$$spec" "$$cfg" || fail=1; \
	done; exit $$fail

# --- 4. Side-by-Side Parity Gate vs. Java TLC ---
tla-diff-tlc: gfork-build
	@test -f "$(TLA2TOOLS_JAR)" || { echo "ERROR: TLA2TOOLS_JAR=$(TLA2TOOLS_JAR) not found"; exit 1; }
	@mkdir -p "$(ARTIFACT_DIR)/diff"
	@fail=0; \
	for cfg in $(CFGS); do \
	  spec="$${cfg%.cfg}.tla"; base="$$(basename "$$cfg" .cfg)"; \
	  g_out="$(ARTIFACT_DIR)/diff/$${base}.gfork.json"; j_out="$(ARTIFACT_DIR)/diff/$${base}.tlc.txt"; \
	  rm -rf "$(ARTIFACT_DIR)/diff/$${base}.meta"; \
	  set +e; \
	  $(RUN_TIMEOUT) "$(TLC)" --exact --workers "$(WORKERS)" --format=json "$$spec" "$$cfg" $(LIB_POS_ARG) > "$$g_out"; grc=$$?; \
	  $(RUN_TIMEOUT) $(JAVA) -XX:+UseParallelGC -cp "$(TLA2TOOLS_JAR)" tlc2.TLC \
	    -workers "$(WORKERS)" -metadir "$(ARTIFACT_DIR)/diff/$${base}.meta" -config "$$cfg" "$$spec" > "$$j_out" 2>&1; jrc=$$?; \
	  set -e; \
	  gs="$$(jq -r '.states_distinct // -1' "$$g_out" 2>/dev/null || echo -1)"; \
	  js="$$(grep -Eo '[0-9]+ distinct states found' "$$j_out" | tail -1 | awk '{print $$1}')"; js="$${js:--1}"; \
	  gok=$$( [ $$grc -eq 0 ] && echo PASS || echo FAIL ); jok=$$( [ $$jrc -eq 0 ] && echo PASS || echo FAIL ); \
	  printf "%-28s Gfork=%s(rc=%d,states=%s)  TLC=%s(rc=%d,states=%s)\n" "$$base" "$$gok" "$$grc" "$$gs" "$$jok" "$$jrc" "$$js"; \
	  if [ "$$gok" != "$$jok" ] || { [ "$$gok" = "PASS" ] && [ "$$gs" != "$$js" ]; }; then fail=1; fi; \
	done; exit $$fail

# --- 5. External Service Log Trace Validation (Any Language Emitting JSONL) ---
tla-trace: gfork-build
	@test -n "$(SPEC)" && test -n "$(TRACE)" || { echo "Usage: make tla-trace SPEC=specs/Foo.tla TRACE=prod.jsonl [CFG=specs/Foo.cfg]"; exit 2; }
	"$(TLC)" --trace "$(TRACE)" --trace-max-stutter 2 --format=json "$(SPEC)" $(CFG) $(LIB_POS_ARG)

# --- 6. Lift Eligible Safety Specs -> Native Goose `@spec` ---
tla-lift: gfork-build
	@mkdir -p "$(LIFT_DIR)"
	@for cfg in $(CFGS); do \
	  spec="$${cfg%.cfg}.tla"; base="$$(basename "$$cfg" .cfg)"; out="$(LIFT_DIR)/$${base}.goose"; \
	  if "$(TLA2GOOSE)" --lift "$$spec" "$$cfg" $(LIB_POS_ARG) > "$$out.tmp" 2>"$$out.err"; then \
	    mv "$$out.tmp" "$$out"; rm -f "$$out.err"; "$(GOOSE)" check "$$out"; echo "[lift] OK $$out"; \
	  else rm -f "$$out.tmp"; echo "[lift] SKIP $$spec: $$(head -n 1 "$$out.err")"; fi; \
	done

# --- 7. Full CI Gate (Timeouts + SARIF 2.1.0 Artifacts + Markdown Summary) ---
tla-ci: gfork-build
	@mkdir -p "$(ARTIFACT_DIR)/sarif" "$(ARTIFACT_DIR)/logs"
	@pass=0; fail=0; total=0; \
	echo "| Spec | Verdict | Distinct States | Depth | Time (s) |"; \
	echo "| --- | --- | ---: | ---: | ---: |"; \
	for cfg in $(CFGS); do \
	  spec="$${cfg%.cfg}.tla"; base="$$(basename "$$cfg" .cfg)"; \
	  sarif="$(ARTIFACT_DIR)/sarif/$${base}.sarif"; errlog="$(ARTIFACT_DIR)/logs/$${base}.stderr"; \
	  total=$$((total + 1)); t0=$$(date +%s); \
	  set +e; \
	  $(RUN_TIMEOUT) "$(TLA_AUTO)" \
	      --tlc "$(TLC)" --tla2goose "$(TLA2GOOSE)" --goose "$(GOOSE)" \
	      --tla-runtime-dir "$(GFORK_DIR)/tools/tla" \
	      --exact --check-coverage --format=sarif --budget "$(BUDGET_MS)" --workers "$(WORKERS)" \
	      $(if $(LIB_POS_ARG),--lib "$(LIB_POS_ARG)",) \
	      "$$spec" "$$cfg" > "$$sarif" 2> "$$errlog"; \
	  rc=$$?; set -e; dt=$$(( $$(date +%s) - t0 )); \
	  states="$$(jq -r '.runs[0].properties.statesDistinct // "-"' "$$sarif" 2>/dev/null || echo "-")"; \
	  depth="$$(jq -r '.runs[0].properties.depth // "-"' "$$sarif" 2>/dev/null || echo "-")"; \
	  if [ $$rc -eq 0 ]; then pass=$$((pass + 1)); echo "| $$base | PASS | $$states | $$depth | $$dt |"; \
	  else fail=$$((fail + 1)); echo "| $$base | **FAIL (rc=$$rc)** | $$states | $$depth | $$dt |"; cat "$$errlog" >&2; fi; \
	done; \
	echo "TLA+ CI Summary: $$pass/$$total passed, $$fail failed."; test $$fail -eq 0

tla-clean:
	rm -rf "$(ARTIFACT_DIR)" "$(LIFT_DIR)" "$(GOOSE_HOME)/cas"
```

### Exit Code Quick Reference (CI Scripting)
| Tool / Mode | Pass | Spec / Trace Violation | Parse / CLI / Eval / Unknown | Tier-2 Shape Escape |
| --- | :---: | :---: | :---: | :---: |
| `tlc` / Tier-2 `tla2goose` (BFS/Liveness/Coverage/`--mode=hunt`) | `0` | `12` *(TLC-compatible)* | `2` (`13` = `BUDGET_EXCEEDED` on `--max-states` / `--mode=hunt`) | `4` *(retry `--tier 1`)* |
| `tlc --trace` / Tier-2 `--trace` | `0` | `1` | `2` | `4` |
| `goose --tla-prove` (Z3) | `0` | `1` *(real BMC bug)* | `2` *(unknown / no Z3 / error)* | — |
| Lifted `@spec` binary (`tla2goose --lift`) | `0` | `1` | `2` | — |

### 3.1 JSONL Trace Value Schema & Real-World `.cfg` Gotchas
* **JSONL Trace Encoding (`tlc --trace` / `goose tla trace`)**:

| TLA+ Value | JSONL Encoding | Notes |
| :--- | :--- | :--- |
| Int / Bool / String | `42`, `true`, `"idle"` | Plain JSON primitives. |
| Model value (`CONSTANT n1`) | `{"$mval": "n1"}` | Matches `.cfg` `CONSTANT n1 = n1` model values. |
| Set (`{1, 2}`) | `{"$set": [1, 2]}` | Order-independent; elements recursively encoded. |
| Tuple / Sequence (`<<a, b>>`) | `[a, b]` | Plain JSON array (1-indexed in TLA+). |
| Record (`[k |-> v]`) | `{"k": v}` | Plain JSON object (keys not starting with `$`). |
| Function (`[n1 |-> 1, n2 |-> 2]`) | `{"$fn": [[{"$mval":"n1"}, 1], [{"$mval":"n2"}, 2]]}` | Array of `[key, val]` pairs (use plain object for string-domain records). |
| Action hint / Partial state | `{"_action": "Vote", "term": 2}` | Omitted vars wildcard-match up to `4,096` candidates (`cand_cap_hits` warns on cap). |

* **Known `.cfg` & Module Gotchas**:
  1. **Built-in stdlib `.cfg` overrides (`Nat <- MyNat`, `Seq <- BoundedSeq`, `Int <- BoundedInt`)** currently fail (`front.goose:2745-2757`) because built-in modules are skipped from `rawdefs`. *Workaround:* bind a thin `EXTENDS` sidecar defining `MyNat == 0..3` or override user-defined constants/operators (`Op <- [Mod] Target`).
  2. **16 Built-in `CommunityModules` ops** (no JVM): `FiniteSetsExt` (`Max`, `Min`, `Sum`, `FoldSet`), `SequencesExt` (`Front`, `Last`, `Cons`, `Reverse`, `Range`, `ToSet`, `RemoveAt`, `InsertAt`, `FoldLeft`, `FoldRight`), `Functions` (`Restrict`, `IsInjective`). Other modules (`BagsExt`, `Graphs`, `Relations`, etc.) require pure-TLA+ `.tla` files on `TLA_LIBRARY` (Java overrides are unsupported).
  3. **Forced single-threaded fallback**: `engine.goose:1919` forces `workers = 0` whenever liveness/CTL/LTL/DTMC, `--por`, `--coverage`, or audit mode is active; `--exact` is disabled when `VIEW` or `SYMMETRY` is active.
  4. **Current `goose tla` flag notes**: `goose tla check` defaults `CheckOpts.adaptive = true` (`--no-adaptive` opt-out, shipped in **`Step 46-0`** `c532ee9f`), and supports `--gpu`, `--int32`, `--lib`, `--workers auto`; use `TLA_LIBRARY=...` for non-`check` verbs, pass `--format=dot|mermaid` on `goose tla graph`, and pass explicit `--trace a.jsonl --trace b.jsonl` (no glob expansion).

---

## 4. Going Beyond Basic Spec Checking: The Unintrusive vs. Intrusive Ladder

### Track A — Unintrusive (0 Edits to Existing `.tla`/`.cfg` · 100% Java TLC Compatible)

1. **Adaptive 4-Tier Speedup + Monte Carlo Deep Bug Hunting (`✅ WORKS TODAY`)**:
   - `tla-auto` runs Z3 unbounded proof → interpreted `tlc` (within `--budget` ms) → cached compiled Tier-2 C binary (`116–814×` faster than Java TLC).
   - For huge ($>10^9$) state spaces where BFS cannot finish, run simulation directly:
     ```bash
     tlc --simulate --seed 42 --depth 80 --traces 1000 Spec.tla Spec.cfg
     ```
2. **Unbounded Z3 Symbolic Proving & CTI Triage (`✅ WORKS TODAY`)**:
   - Proves invariants for *arbitrary* parameter bounds (not just tiny `N = 3` TLC configs!) via 1-induction, Houdini mutual k-induction (`--k`), Spacer CHC, and BMC (`--bmc`) with actionable variable-diff CTIs:
     ```bash
     tla2goose --prove Spec.tla Spec.cfg > spec.smt2
     goose --tla-prove spec.smt2 --k 4 --bmc 16 --rlimit 2000000 --format=json
     ```
3. **Unintrusive Sidecar Overlays via `EXTENDS` (`✅ WORKS TODAY`)**:
   - Create `specs/MySpec_Gfork.tla` containing `MODULE MySpec_Gfork` + `EXTENDS MySpec` plus extra invariants and **any Tier-B1 Gfork comment annotations** (`\* @sometimes`, `\* @deadline`, `\* @history`, `\* @ctl`, `\* @ltl`, `\* @weight`, `\* @prob`) + `MySpec_Gfork.cfg`. **Zero bytes touched** in `MySpec.tla` or `MySpec.cfg`!
4. **External Production/Test Log Trace Validation (`✅ WORKS TODAY` for Go / Rust / Java / C++ / Python!)**:
   - Emit one JSON object per observed step (NDJSON/JSONL) from your real service or integration test and validate it against your unmodified `.tla` spec (interpreted OR Tier-2 compiled!):
     ```jsonl
     {"state": "idle", "count": 0, "peers": {"$set": [{"$mval": "n1"}, {"$mval": "n2"}]}}
     {"_action": "Increment", "count": 1}
     ```
   - Supports **partial state observations** (omitted vars wildcard-matched up to 4,096 candidates), optional `"_action"` narrowing, `--trace-max-stutter N` hidden transitions, invariant checks at every step, and field-level closest-enabled-transition diffs on violation!
5. **Machine-Readable CI Gates & Counterexample Regression Skeletons (`✅ WORKS TODAY`)**:
   - `--format=json|sarif` (SARIF 2.1.0 for GitHub Code Scanning) and `tlc --emit-test repro.goose Spec.tla Spec.cfg`.

---

### Track B — Intrusive (Tier B1: TLC-Safe Comments · Tier B2: Gfork Artifacts)

#### Tier B1 — TLC-Safe Comment Annotations Inside `.tla` (100% Ignored by Java TLC!)
Because Java TLC ignores all `\* ...` comments, you can embed these directly in `.tla` (or in an `EXTENDS` sidecar) without breaking TLC:

| Annotation | Exact Live Syntax | What It Checks |
| --- | --- | --- |
| **Non-vacuity witness** | `\* @sometimes PredName` | Fails CI if `PredName` is never reached (catches trivially-green broken specs!). |
| **Bounded liveness** | `\* @deadline K Trigger => Target` | Injects ghost counter verifying `Target` occurs within `≤ K` steps of `Trigger`. |
| **Past-time history** | `\* @history ever\|prev\|since Ghost ...` | Tracks past-time predicates cleanly as ghost state. |
| **CTL branching logic** | `\* @ctl EF\|AF\|AGEF\|AG\|EG\|EU\|AU P [Q]` | O(V+E) CTL model checking (e.g., resettable/inevitable states). |
| **General LTL (Büchi)** | `\* @ltl [] (P => <> Q)` | Arbitrary LTL (`[]`, `<>`, `U`, `W`, `/\`, `\/`, `~`, `=>`). |
| **Probabilistic DTMC** | `\* @weight Act 0.25` + `\* @prob K\|steady P <= 0.01` | Quantitative Markov-chain failure/SLA probability bounds. |
| **Z3 Type Hint** | `\* @type: var : Int` | Assists `tla2goose --prove` / `--chc` type inference. |

> [!NOTE]
> **Bare & Named `\* @sometimes` (Stage 36B ✅)**: Both `\* @sometimes PredName` (same line) and bare `\* @sometimes` on the line directly above `PredName == ...` (including `LOCAL PredName == ...`) now bind cleanly; orphaned bare `\* @sometimes` fails closed with a parse error.

#### Tier B2 — Adding Gfork-Native Artifacts (`tla2goose --lift` & Verification Ecosystem)
- **`tla2goose --lift Spec.tla Spec.cfg > lifted.goose`** (`✅ WORKS TODAY` on safety + `@sometimes` specs):
  - Emits a clean, readable native Goose `@spec::model` struct + typed `pure fn` invariants/witnesses + `spec::verify_exact` (~12.3× faster than `tlc --exact`, e.g., 716k states in 965 ms) + live `goose lsp` inline badges.
  - Fails closed (does not silently miscompile) if `.cfg` uses `PROPERTIES`, `SYMMETRY`, `VIEW`, `CONSTRAINTS`, `ACTION_CONSTRAINTS`, or `POSTCONDITION`.
- **Refinement Proofs & Live Conformance (`✅ WORKS TODAY` for Goose services)**:
  - Attach `@spec::refines("Model::act", ...)` to prove implementation↔spec refinement statically in Z3 (`goose check --contracts=prove --verdict --format=sarif`) and validate live runs via zero-JSON `spec::TraceMonitor<M>`.
- **Extreme-Scale Engines (`✅ WORKS TODAY` — `--lift-gpu` shipped in Stage 42A!)**:
  - `tla2goose --lift-gpu Spec.tla Spec.cfg > gpu_bfs.goose` auto-emits `#gpu::kernel(256)` + `stdlib/gpu_bfs.goose` (**94.9 Mstates/s** GPU Exact BFS + out-of-core spill) for finite `<= 63`-bit safety specs (failing closed with `exit 4` above 63 bits or on temporal properties).
  - `stdlib/gpu_vopr.goose` (**5.06B trans/s** GPU VOPR), `stdlib/linearize.goose` (256-op Wing–Gong Porcupine + 1-minimal shrinker), and `stdlib/elle.goose` (all 11 Adya/Jepsen isolation anomalies, also exposed via `goose tla trace --check-history elle|linearize`) work today.
- **Shipped PR Verification Suite (`packages/gfork_tla/` in Stage 36B + Phase 38 ✅ DONE)**: One unified dual-use package (`packages/gfork_tla/` + `goose tla` CLI verb) shipping **zero-ceremony `goose tla audit Spec` & `goose tla shrink Spec`** (human + LLM PR review instrumentation: static lint, single-BFS vacuity, superfluous/bloat var detection, parallel subprocess AST `mutate` 50–300× faster than Python+JVM TLC, `--faults`/`--unfair` negative cases, `--trace` Reality Check, `--base` PR diff, and minimal trace/config/core shrinking), plus arbitrary-state `eval`/`step`/`blame`/`reach` and `sweep` — reused directly by `--verdict[=audit|claims|full]` (Z3 `unsat_core` + tautology/subsumption + post-fault recovery `@sometimes`), 3-tier `@scenario`, and symbol-checked `#doc"""..."""`.

#### Shipped Power-User & PR-Review Surface: Dual-Use `packages/gfork_tla/` & `goose tla` (Stage 36B ✅ DONE; Z3 `unsat_core` in Stage 38A)
Everything third-party TLA+ teams currently hack together with Python regex scripts, manual LLM spec-review guesswork, temp `.tla`/`.cfg` wrappers, and slow JVM `tla2tools.jar` cold starts (~1.5–3 s/run) maps onto **one unified engine (`packages/gfork_tla/`)** exposed both as a zero-Goose CLI (`goose tla <subcommand>`) and as an importable Goose package (`import gfork_tla`, reused internally by `test/tla_ci.goose`, Stage 38A `--spec-audit`, `goose sim --verify-tla`, and `goose lsp`; `stdlib/tla.goose` stays decoupled via `GOOSE_TLC_BIN`).

**Smart Zero-Ceremony Target Resolution** (all `goose tla` verbs):
- **`goose tla audit Raft`** (bare stem) automatically resolves `Raft.tla` + sibling `Raft.cfg` (checking CWD, then `specs/`, `tla/`, `docs/design/` if uniquely matched), or accepts a directory (`goose tla audit specs/`) to run every `.cfg` pair!
- **Bare `--base`** (no arg) auto-detects the git merge-base (`origin/main` → `origin/master` → `main` → `master`), extracts the base spec directory cleanly via `git archive <ref>` (handling multi-module `EXTENDS`/`INSTANCE`), and defaults `--fail-on` to `regression` so legacy warnings never block unrelated PRs.
- **Deterministic output**: concise human summary on TTY by default; explicit `--format=md|json|sarif` (or `GOOSE_FORMAT=...` in CI/agent environments) — `--format=md` is hard-capped to **≤40 lines** for PR comments & LLM context windows.

| Subcommand / API | Replaces Today's Manual / Python+TLC Hack | Zero-Ceremony Example (CLI) |
| --- | --- | --- |
| **`goose tla audit`** *(Fast default `<1 s`)* | Manual `/ponytails` LLM guesswork on PRs | `goose tla audit Raft` *(static `MustAssign`/`MustPrime`/`VacuousFairness`/unlisted invs + single-BFS vacuity `=>`/`\A`/`P~>Q` w/ `"Bad=>FALSE"` filter + const/COI-bloat vars + `sole_blocker` dead guards + leave-one-out XOR explosion profiler + sound `SYMMETRY`/gap hints)* |
| **`goose tla audit --deep --base`** | Python regex mutants + manual PR diff review | `goose tla audit Raft --deep --base --faults Fault=a,b --unfair --fail-on warn --trace logs/run1.jsonl --format=md` *(adds parallel subprocess AST `mutate` [4 fixed mutators; `--fail-on warn` gates survivors], negative-case `--faults`/`--unfair`, Reality Check `--trace` [repeat flag per file; no glob], and PR delta table + SARIF)* |
| **`goose tla shrink`** | Hand-trimming 80-step random traces & huge `.cfg`s | `goose tla shrink Raft` *(loop excision + 1-step forward shortcutting + step-diff + static COI `read_mask`)* · `--cfg` *(independent per-constant binary search)* · `--core` *(greedy `Init==empty` `--init-core`; Z3 `unsat_core` runs inside `goose --tla-prove`)* |
| **`goose tla eval` / `step` / `blame` / `reach`** | Temp `.tla` with fake `Init`, `DUMP`, manual guard bisection, negated-inv hack | `goose tla eval Raft --state '{"term":2}' --expr 'Safety'` *(or `--stdin-jsonl` 10k states in ~5 ms)* · `step` · `blame --inv Safety` · `reach --to 'committed # {}'` |
| **`goose tla check` / `prove` / `mutate` / `sweep` / `trace` / `diff-tlc` / `graph` / `lift`** | Fragmented `tlc`/`tla2goose`/`auto` binaries & Python sweep scripts | `goose tla check Raft` *(defaults to 4-tier adaptive Z3→Interp→Tier-2→GPU `--gpu`, `--no-adaptive` opt-out, `--workers auto`, `--int32`, `--lib`)* · `mutate` · `sweep --matrix N=2,3,4` · `trace` *(incl. `elle`/`linearize`)* · `diff-tlc` · `graph --format=mermaid` · `lift` |

```goose
// Programmatic Goose API (same engine used by external CI, internal test/tla_ci.goose & --spec-audit):
import gfork_tla;
var rep: gfork_tla::AuditReport = .{};
let ok = gfork_tla::audit("specs/Raft.tla", "specs/Raft.cfg", .{
    deep: true, faults: ["Fault=split,drop"], unfair: true, traces: ["logs/run1.jsonl"], ..
}, rep);
assert(ok && rep.errors == 0 && rep.mutants_survived == 0); // 0 dead actions, 0 vacuity, 0 surviving mutants
```

> [!NOTE]
> **Engine Implementation Guardrails (Grounded in Live `tools/tla/` & `src/tu_z3.cpp`)**:
> 1. **Native Subprocess Workers for Mutation/Faults/Sweep**: Live `vals.goose` `fail()` calls `exit(2)` directly, `front.goose` overloads `Node.cache` for both `isk==1` constants and `N_UNCHANGED`/`N_BOXACT` `ulist[]` indices, and `interp.goose` keeps persistent temporal `∀` bindings in `envs[]`. Therefore `mutate`, `--faults`, `sweep`, and `shrink --cfg` execute via **compiled native subprocess workers** (`--mutant-id <k> --override K=V --max-states M --workers auto`) — giving **0 stale-cache risk**, **OS-enforced timeout/OOM kills** on infinite `RECURSIVE` mutants, free N-core parallelism, and exact **5-way exit-code classification** (`12=KILLED`, `2=INVALID_EVAL_ERR` [excluded from denominator], `0=SURVIVED`, `13/timeout=BUDGET_EXCEEDED`, baseline 0-hit=`DEAD_SKIPPED`) while remaining **50–300× faster than JVM TLC**! Single-process `--stdin-jsonl` stays for read-only queries (`eval`/`step`/`blame`).
> 2. **Zero-Overhead Audit & High-SNR Filters**: `audit_mode` forces `workers = 0` (matching `coverage_mode` in `engine.goose`) and checks a single branch only on `N_IMPLIES`/`N_FORALL` (0% overhead when off; never disables short-circuiting of `P => Q`). Mandatory `"Bad => FALSE"` idiom filter and `isk == 1` config-disabled downgrade eliminate vacuity false positives; `UpdateToUnchanged` + `UnchangedHavoc` (`|ObservedDomain(v)| <= 16`) eliminate naive `UNCHANGED`-drop crash noise; `SYMMETRY` hints check all 3 soundness preconditions (model-value set `|S| >= 2`, no literal/`<`/`+`/`CHOOSE`, and **no liveness**).
> 3. **Stage 36B + Stage 38A Architecture (✅ Shipped)**: Stage 36B shipped the 0-C++-extra behavioral `audit`/`shrink`/Reality Check engine (~610 LOC pure Goose); Stage 38A added Z3 `unsat_core` (`core.minimize=true`) + Z3 tautology/subsumption in `src/tu_z3.cpp` (~95 LOC C++) + `state_post_fault[s]` post-fault recovery `@sometimes` (~45 LOC Goose), unified with Goose `@spec` under `--verdict[=audit|claims|full]` and cached by BLAKE3 CAS!

---

## 5. Live TLA+ Capability Matrix (By Tier — `HEAD c532ee9f`)

**Legend**: ✅ **Shipped & Verified** · ⚠️ **Partial / Bounded Subset** · ❌ **Not Supported / Fail-Closed** · 🚫 **Permanently Out-of-Scope (Killed)**

### 5.1 Standard TLA+ / PlusCal / TLC Support & Gap Matrix

| Capability / Feature | Tier-1 `tlc` (Interpreter) | Tier-2 `tla2goose` (Compiled BFS) | `tla2goose --lift` (`@spec` / `--lift-gpu`) | `tla2goose --prove` / `--chc` (Z3) | Status / Tracking |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Core TLA+ & `.cfg`** (`SPECIFICATION`, `INIT`/`NEXT`, `INVARIANT`, `PROPERTY`, `CONSTANT`, `Op <- [Mod] Target`, `CONSTRAINT`, `ACTION_CONSTRAINT`, `VIEW`, `ALIAS`, `POSTCONDITION`, `CHECK_DEADLOCK`, `INSTANCE WITH`, `LOCAL`, `TLA_LIBRARY`, `ENABLED`, PlusCal P/C) | ✅ | ✅ | ⚠️ Safety + `@sometimes` (`--lib` omits `fn main()`; fails closed on `PROPERTIES`/`SYMMETRY`/`VIEW`/`*CONSTRAINT`) | ⚠️ Safety `INVARIANT`s (hands rest to BFS) | Shipped `36B` + `42A` (`d5ec7774`) |
| **64-bit Checked Integers (`i64`, optional `--int32` TLC parity)** | ✅ | ✅ | ✅ Native `i64` | ✅ Unbounded SMT `Int` | Shipped `42A` (`d5ec7774`) |
| **Arbitrary-Precision `BigInt` / `Reals` / TLAPS `THEOREM`/`PROOF` / Java `.class` Module Overrides** | 🚫 | 🚫 | 🚫 | 🚫 | Permanently pruned (no JVM / no BigInt overhead) |
| **Top-Level & `LET RECURSIVE`** (single, mutual, free-var capture) | ✅ | ✅ | ❌ Fail-closed | ❌ Fail-closed | Shipped `42A` (`d5ec7774`) |
| **Standard Modules + 16 Core `CommunityModules` + HO Folds (`FoldSet`/`FoldLeft`/`FoldRight`)** | ✅ | ✅ *(13 FO ops + 3 HO folds compiled)* | ❌ Fail-closed | ❌ Fail-closed | Shipped `36B` + `42A` (`d5ec7774`) |
| **Tuple Binders & `\subset`/`\supset`/`\supseteq` & Multi-Key `EXCEPT`** | ✅ | ✅ *(tuple binders + `\subset`/`\supset`/`\supseteq` compiled; dynamic `[S -> T]` falls back cleanly to Tier-1)* | ⚠️ Flat bounds only | ✅ *(`\subset`, multi-key `EXCEPT`, finite tuple unrolling)* | Shipped `42A` (`d5ec7774`) |
| **Lifted Data Types (`--lift` / `--prove`)** | ✅ Full TLA+ domain | ✅ Full (auto Tier-1 fallback on exit-4) | ✅ Bool, `i64`, fixed arrays, `u64` bitsets `<=64`, **fixed records (`LV_REC`), fixed tuples, tail-zeroed bounded `Seq`** (no nested funcs / sets > 64) | ⚠️ Flat records/arrays/sets/tuples (`Int`/`Bool`) | Shipped `42A` (`d5ec7774`) |
| **GPU Exact BFS (`--lift-gpu` & `tla-auto --gpu=auto`, `94.9 Mstates/s`)** | — | — | ✅ CUDA `<= 63`-bit + portable `<= 31`-bit Vulkan SPIR-V `run_exact_bfs_u32` (Intel/AMD/NVIDIA) + optional `VK_KHR_shader_atomic_int64` (`32..63`-bit Vulkan) + `gpu::open_best()` + `tla-auto --gpu=auto` BLAKE3 CAS + N-GPU `WorkDeque` | — | Shipped `42A` + `44B` (`a90a1412`) + `44D` (`37fa3ed1`) |
| **Sharded Multi-Worker Traces & `--workers auto`** | ✅ `u32` packed parent + cold RPC shortest trace (`hardware_threads()`) | ✅ Same (`hardware_threads()`) | ✅ Exact BFS / GPU BFS | — | Shipped `42A` (`d5ec7774`) |
| **Fairness & Liveness (`WF_v`/`SF_v`, up to 64 instances)** | ⚠️ Single-threaded (`workers = 0` when liveness/POR/coverage active) | ⚠️ Same | ❌ Safety only (`spec_temp = false`) | ❌ Safety only | Open P2 (§6.3) |
| **Out-of-Core Seen-Set Disk Spill** | ❌ CPU RAM-only | ❌ CPU RAM-only | ✅ GPU `--lift-gpu` supports `--spill-dir` | — | Open P2 (§6.3) |
| **Prebuilt Release Tarballs (`goose` + `libz3` + `tools/tla/` + `SHA256SUMS`)** | ❌ Source / Containerfile | ❌ Same | ❌ Same | ❌ Same | Open P0 (§6.1) |

### 5.2 Capabilities Gfork Ships ON TOP of Java TLC

| Beyond-TLC Capability | Status | Engine / Command |
| :--- | :---: | :--- |
| **Zero-Collision Exact BFS (`--exact`) & `116–814×` Compiled Tier-2** | ✅ | `tlc --exact`, `tla2goose`, `goose tla check` |
| **`PtrHash` Front-End & Split `tla_graph1` / `tla_inv1` Comment-Immune CAS** | ✅ (`d5ec7774`) | `tools/tla/{front,auto}.goose` (adding 1 invariant reuses cached graph verdicts) |
| **Unbounded Symbolic Z3 Safety Prover (1-inductive, k-inductive, Spacer CHC, BMC)** | ✅ | `tla2goose --prove` / `--chc` + `goose --tla-prove` |
| **TLC-Safe Comment Extensions (`\* @sometimes`, `@deadline`, `@history`, `@ctl`, `@ltl`, `@weight`/`@prob`)** | ✅ | 100% ignored by Java TLC; two-sided sound DTMC Interval Iteration + `gfork_prism` IMDPs |
| **Zero-Ceremony PR Audit, Parallel AST Mutation (`50–300×` vs JVM), Shrink & Reality Check** | ✅ | 14 `goose tla` verbs (`audit --deep --base --faults --unfair --trace`, `shrink`, `eval`/`step`/`blame`/`reach`/`sweep`/`diff-tlc`/`graph`/`lift`) + `3.0 MiB` `tlc.wasm` |
| **Production Log Trace Validation & History Oracles (`elle` + Wing-Gong `linearize`)** | ✅ | `tlc --trace prod.jsonl`, `goose tla trace --check-history elle\|linearize`, `spec::TraceMonitor<M>` |
| **Tier-1 Control-Plane Skeleton Emission (`tla::emit_skeleton` + Verdi `@spec::refines`)** | ✅ (`42A`+`43E`+`44A`) | `stdlib/{tla,spec}.goose` + `goose check --verdict=full` *(legacy `#tla"""` mini-DSL deleted in `44A` `19a6e09f`; use `tla::check_inline`/`@spec::model`)* |
| **Best-First / Beam Bug-Hunting (`--mode=hunt`, fail-closed `exit 13`) & `FalsifyCampaign`** | ✅ (`44A` `19a6e09f`) | `tools/tla/engine.goose` (`--mode=hunt`, fail-closed exit `13`) + `packages/gfork_opt/falsify.goose` (`FalsifyCampaign` + `CVT-MAP-Elites` + `Exp3Hedge`) |

---

## 6. Known Production Gaps & V1.0 TODOs (Prioritized Roadmap)

### 6.1 P0 — Hard Blockers for Enterprise TLA+ Corpora & Effortless Vendoring
- [x] **Dual-Use `packages/gfork_tla/` + `goose tla` CLI Verb & Relocatable Runtime Discovery (Stage 36B ✅)**: Promoted into `packages/gfork_tla/` (`src/blessed.txt`, `stdlib/tla.goose` decoupled via `GOOSE_TLC_BIN`), resolved runtime `.goose` files relative to `DirOf(argv[0])` (`--tla-runtime-dir` / `GOOSE_TLA_DIR`), wired `goose tla <verb>` & `goose sim --verify-tla` in `src/main.cpp` with `PrebuiltToolIsFresh` freshness check.
- [ ] **Publish Tagged Gfork Release Tarballs (`scripts/package_release.py`)**: `scripts/package_release.py` now bundles `goose`, `gfork_tla`, `tlc`, `tla2goose`, `tla-auto`, `gfork_pack`, `libz3`, `tools/tla/`, and `SHA256SUMS` (`Step 46-0` ✅); remaining step is uploading tagged release archives.
- [x] **Bare `\* @sometimes` Silent-Ignore Fix (Stage 36B ✅)**: Binds bare `\* @sometimes` to the following `Op ==` (including `LOCAL Op ==`) and fails closed if orphaned.
- [x] **Real-World TLA+ Syntax & Lexer Aliases (Stage 36B ✅)**: `[x, y \in S |-> e]`, `[<<x, y>> \in S |-> e]`, `{<<x, y>> \in S : P}`, `CHOOSE <<x, y>> \in S : P`, `EXCEPT ![a, b] = v`, `\land`/`\lor`/`\lnot`/`\neg`/`\leq`/`\le`/`\geq`/`\ge`/`\neq`/`\equiv`/`\subset`/`\supset`/`\supseteq`.
- [x] **`TLA_LIBRARY`, Space-Safe Multi-Dir Search & `LOCAL` Scoping (Stage 36B ✅)**: Reads `TLA_LIBRARY`, uses `\n`-delimited space-safe library paths, and enforces `LOCAL` module visibility across `EXTENDS`/`INSTANCE`/`.cfg`.
- [x] **`.cfg` Non-CONSTANT & Module-Scoped Operator Overrides (Stage 36B ✅)**: Supports `Op <- Target` and `Op <- [Mod] Target` on defined operators.
- [x] **Core `CommunityModules` Subset (Stage 36B ✅)**: 16 builtins (`SequencesExt`, `FiniteSetsExt` `FoldSet`/`Max`/`Min`/`Sum`, `Functions`, `TLCExt`, infix higher-order `SortSeq(s, <)`, unbounded sentinel `CHOOSE x : x \notin S`).
- [x] **Fairness Subscript `v' # v` Soundness, 64 Fairness Instances & Sound DTMC `@prob` Interval Iteration (Stage 36B ✅)**: Exact `v' # v` across `tlc` & `tla2goose`, `u64` 64-instance fairness masks, and sound two-sided Interval Iteration (`S_>0`/`S_1` + outward IEEE-754 margin, fail-closed `INCONCLUSIVE` exit `2`).

### 6.2 P1 — Power-User Audit, Shrink, Query/Mutation Engine, Trace Validation & Zero-Ceremony DX
- [x] **PR Audit, Shrink, Reality Checker & Subprocess Mutation Engine (`packages/gfork_tla/{core,audit,shrink,gfork_tla,cli}.goose` + `tools/tla/audit_ops.goose`, Stage 36B ✅)**: Zero-ceremony `goose tla audit [Spec]` (Fast Tier `<1 s`, `--deep` parallel `thread_spawn` subprocess AST `mutate` w/ 5-way exit classification, zero-temp-file `--faults`/`--unfair`, `--trace` Reality Check w/ `cand_cap_hits`, `--base [ref|json]` PR diff via `git archive`, `--fail-on error|warn|regression`, `text|md|json|sarif`), `goose tla shrink [Spec]` (Pass-1 loop excision + Pass-2 lossless `--step-state` 1-step forward shortcutting + `--cfg` + `--core`), plus `eval` (`--state`/`--stdin-jsonl`), `step`, `blame`, `reach`, `sweep`, `diff-tlc`, `graph`, and `lift` — dogfooded in `test/tla_ci.goose` (0 temp `.cfg` files).
- [x] **Structured Counterexample Traces & Real Line Numbers in JSON/SARIF (Stage 36B ✅)**: Structured `"trace": [...]` with lossless round-trippable JSON, real `.tla` line numbers, and `--simulate` honoring `--format=json|sarif`.
- [x] **`auto.goose` Exit-4 Tier-1 Fallback & Split `tla_graph1`/`tla_inv1` CAS (Stage 36B + 42A ✅)**: Automatically retries Tier-1 `tlc` on Tier-2 `shape_escape` (exit `4`) with strict `--tier 1|2` override, comment-stripped `.tla`/`.cfg` hashing, and per-invariant `tla_inv1` PASS reuse + sharded multi-worker full counterexample trace reconstruction (`u32` packed parents + cold-path RPC).
- [x] **Packaged `diff-tlc` & `graph` Mermaid/DOT Runner (Stage 36B ✅)**: `goose tla diff-tlc` parity checker and `goose tla graph --format=dot|mermaid` (`--dump-graph`).
- [x] **CLI & Mutant-Engine Adoption Polish (`CP-153`, `44B` `a90a1412` + `Step 46-0` ✅)**: Per-survivor mutant ID/kind/action/line in `audit.goose` JSON/MD/SARIF, tuple `UNCHANGED <<x, y>>` in `UnchangedHavoc` (`audit_ops.goose`), uniform `--lib`/`--int32`/`--workers auto`/`--gpu` flags in `packages/gfork_tla/cli.goose`, clear `.cfg` `Nat`/`Seq`/`Int` override hint (`front.goose:2739,2756`), `CheckOpts.adaptive = true` default (`packages/gfork_tla/core.goose:38`), and `gfork_tla` tarball bundling (`scripts/package_release.py:402`).
- [x] **Adaptive Intel/AMD iGPU & Dedicated GPU TLA+ DX (`CP-154a` shipped `44B` `a90a1412`, `CP-154b` shipped `44D` `37fa3ed1`)**: Shipped `gpu::open_best()` (CUDA dGPU > Vulkan Discrete > Vulkan iGPU, skipping `llvmpipe`), portable `<= 31`-bit `gpu_bfs::run_exact_bfs_u32` (runs on Intel/AMD/NVIDIA over `atomic_cas_u32` SPIR-V), `tla2goose --lift-gpu` over `gpu_bundle` + `open_best()`, Tier-3 `tla-auto --gpu=auto` (BLAKE3 CAS + CPU fallback + shortest-trace replay), plus `44D` optional `VK_KHR_shader_atomic_int64` (`32..63`-bit Vulkan) & N-GPU iGPU+dGPU `WorkDeque` frontier stealing!
- [x] **Standalone `elle`/`linearize` JSONL CLI (Stage 36B ✅)**: `goose tla trace --check-history elle|linearize` validating JSONL histories fail-closed.
- [x] **Smart Zero-Ceremony CLI Defaults (Stage 36B ✅)**: Bare stem `.goose`/`.tla` resolution, sibling `.cfg` & `specs/`/`tla/`/`docs/design/` lookup, directory mode, bare `--base` merge-base detection, `--workers auto` (`hardware_threads()`), `--timeout <S>`, and `GOOSE_FORMAT` env override.

### 6.3 P2 — Power & Extreme-Scale Extensions
- [ ] **Multi-threaded Liveness / `--coverage` / `--por` & Worker-Side `--exact` Dedup (~350–500 LOC)**.
- [x] **`tla2goose --lift-gpu` → `stdlib/gpu_bfs.goose` (Stage 42A ✅)**: Auto-emits 94.9 Mstates/s GPU Exact BFS kernels (`#gpu::kernel(256)` + `gpu_bfs::run_exact_bfs`) for strict `≤ 63`-bit packed TLA+ safety models (failing closed with `exit 4` above 63 bits or on temporal properties).
- [x] **Checked 64-bit `i64` Default (`--int32` TLC Parity) & `LET RECURSIVE` Lambda-Lifting (Stage 42A ✅)**: Full checked 64-bit integer arithmetic across `tlc`/`tla2goose` with `0 B` RAM overhead and `LET RECURSIVE` (single, mutual, free-var capture) in `front.goose`.
- [ ] **Disk-Backed / Out-of-Core Seen-Set Spill (~400 LOC)** (CPU `tlc`; GPU `--lift-gpu` already supports `--spill-dir` via `gpu_bfs.goose`).
