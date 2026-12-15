# Gfork Compiler CLI Flags, Subcommands & Environment Reference

> **Status**: Authoritative reference through **Phase 35 ✅ COMPLETE (Stage 35C)** (`HEAD` synced with upstream `aardappel/goose` `34cdaa04`; covers Phases 31–35).
> **Standing Maintenance Rule**: Whenever a phase adds, modifies, deprecates, or prunes any CLI verb, compiler flag, TLA+ tool flag, or `GOOSE_*` environment variable, this document **must** be updated in the same commit.
> **Companion Guides**: [Agent Guide](agents.md) · [llms.txt](llms.txt) · [Comptime Capabilities](gfork_comptime.md) · [Verification & Formal Methods](gfork_verification_and_formal.md) · [Verified GPU Compute](gfork_gpu.md) · [TLA+ Adoption Guide](gfork_tla_adoption_guide.md) · [Mechanical Sympathy](gfork_mechanical_sympathy.md) · [Phases 31+ Roadmap](design/followup_plan_phases31_plus.md)

---

## 1. 90/10 Quick-Start Defaults vs Specialized Opt-Ins

Most day-to-day engineering and CI workflows only need a handful of defaults (**90% path**). Every other flag exists for specialized performance tuning, formal research, or compiler debugging (**10% opt-ins**).

| Workflow (90% Default Path) | Recommended Command | What You Get Out of the Box |
| --- | --- | --- |
| **Fast edit-run loop** | `goose file.goose` or `goose dev file.goose` | In-process TinyCC JIT (`--fast` shard cache / `ResidentDevSession` ~33–77 ms incremental edit); `#!` scripts auto-cache native binaries. |
| **Fast dev executable** | `goose build --fast file.goose` | Per-file TinyCC shards (`-O0` unless overridden) + direct `TCC_OUTPUT_EXE` linking (~175–650 ms warm). |
| **Balanced native build** | `goose build file.goose` | `-O2` inlining, parallel content-cached C shards, BCE + Z3 contract proving active. |
| **Checked chaos / VOPR build** | `goose build --profile checked file.goose` | `-O3` / `/O2 /Ob3` speed with `GS_DEBUG=1` overflow/bounds/tag checks & runtime contracts **KEPT ON** (distinct `checked` cache dir). |
| **Peak release binary** | `goose build --release --cpu=native --lto=thin file.goose` | `-O3` / `/O2 /Ob3`, target ISA SIMD (`x86-64-v3`/native), cross-TU ThinLTO across shards, runtime & C packages. |
| **Run tests & `@expect`** | `goose test file.goose` | Executes top-level `expect` / `@expect` checks + `#platform test` entrypoints. |
| **CI verification gate** | `goose check --verdict --format=sarif --audit-policy policy.txt file.goose` | Single exit-code gate: Z3 contracts, `@monoid`/laws, BCE elision, GPU abortfree, FFI/trusted audit policy, SARIF 2.1.0 output. |
| **Deterministic simulation** | `goose sim --seed 1 --steps 1000 --verify-tla Spec.tla file.goose` | Seeded PRNG + virtual clock (`stdlib/sim.goose`), `@expect`/`@sometimes`/monitors, JSONL trace checked against TLA+. |
| **TLA+ verification** | `goose run tools/tla/auto.goose -- Spec.tla` | Adaptive 4-tier pipeline: Z3 Spacer/k-inductive proof first, fast interpreter next, Tier-2 compiled parallel BFS when large. |
| **Build script runner** | `goose do [step]` | Runs cached `./build.goose` with forwarded step arguments. |

---

## 2. Subcommands (Verbs)

Legend for **Origin**: `Gfork-new` (added in Gfork), `Gfork-mod` (upstream verb extended by Gfork).

| Verb | Origin | Purpose & Defaults | Wins | Cost |
| --- | --- | --- | --- | --- |
| `goose test <file>` | Gfork-new | Compiles & runs file with `--expects` enabled and `#platform test` active. | One-word test entry point; integrates `expect` and `@expect pure fn` caching. | Minimal (~10 LOC dispatch in `src/main.cpp`); still runs single-file entrypoints (suite discovery lives in `build.goose`). |
| `goose do [step] [args...]` | Gfork-new | Runs `./build.goose` with `--cache` enabled and forwards step args. | Zero-config project task runner (like `zig build` / `just`) in pure Goose with native binary caching. | Requires `build.goose` in CWD; adds one cache binary under `GOOSE_HOME/scripts`. |
| `goose dev <file>` | Gfork-new | Watches `<file>` + sibling `.goose` + `#import_file`/`#import_dir` deps; hot-reloads via TinyCC or `ResidentDevSession`. | **33–77 ms** single-function incremental rebuilds (9–21× faster than cold); Tier-2 `--hot` `.so`/`.dll` reload preserves live server state. | Resident memory stays warm (~60–260 MB) while watcher runs; signature edits fall back to full compile. |
| `goose sim <file>` | Gfork-new | Deterministic simulation & VOPR driver (`stdlib/sim.goose`): runs `expect` checks, injects `GOOSE_SIM_*` env vars, supports `--check-coverage`, `--verify-determinism`, `--explore-schedules N --explore-depth D`, `--replay-schedule CSV`, and `--verify-tla`. | Byte-exact reproducible concurrency/fault-injection testing ("Jepsen at home"), bounded schedule-tree search with minimal choice-vector shrinking, determinism verification, and closed-loop TLA+ trace validation. | Requires wiring program through `stdlib/sim.goose` / `web::entry_sim`; `--explore-schedules` branches exponentially with depth (bounded by `N`/`D`). |
| `goose query validity <file> <Fn\|*> <sources> <invalidators>` | Gfork-new | Intra-procedural forward dataflow query (text or `--format=json`) flagging any handle/slot-index/slice-offset from `<sources>` used after `<invalidators>` without re-acquisition. | Statically catches stale WAL offsets, slab slot indices, and recycled `io_ring` slots across branches, loops, and `break`/`continue` paths in <50 ms. | Intra-procedural approximation (conservative across opaque indirect calls); exits `1` on findings. |
| `goose asm <file> <Fn> [--cpu=native] [--mca] [--opt-remarks]` | Gfork-new | Compiles `<file>` (`--release`, optional `--cpu`/`--opt-remarks`), disassembles matching Goose/C symbol(s) (`ns::fn` aware) via `llvm-objdump`/`objdump`, prints insn/SIMD/`cmov`/stack-spill/trap summary, and optionally pipes through `llvm-mca`. | Instant single-command mechanical-sympathy & microarchitecture inspection without manual objdump/mangling scripts. | Compiles target binary into a temporary directory (auto-cleaned via `DirGuard`). |
| `goose fix --codemod <m.goose> <file>` | Gfork-new | Runs a Goose codemod over Stage-1 flat SoA reflection tables, validates non-overlapping `SourceEdit`s, applies atomically, and formats with `goose format`. | Type-aware, zero-regex AST migrations in pure Goose with deterministic formatting; `--check` enables CI dry-run. | Requires writing a small codemod `.goose` script; full Stage-1 parse/check cost per invocation. |
| `goose build` | Gfork-mod | Extended with `--fast`, `--release`, `--profile <fast\|default\|checked\|release>`, `--cpu`, `--lto`, `--pgo-gen/use`, `--target`, `--no-shards`, content-cached parallel C shards & direct `TCC_OUTPUT_EXE`. | 2.3–25× faster dev builds (`--fast`), **23.0× faster** checked builds than `--debug` (`--profile checked`), cross-compilation via `zig cc` (`--target`), peak native speed (`--release --lto --pgo`). | Distinct `ProfileTag` cache directories under `GOOSE_HOME/build` increase disk footprint when mixing many flag combinations. |
| `goose run` | Gfork-mod | Extended with `--cache` / `--no-cache` (auto-enabled for `#!` shebangs), `--expects`, `--contracts-prop`, and `--comptime-*`. | Sub-5 ms repeat startup for Goose CLI scripts (`#platform script;`) without manual build step. | First invocation of a `#!` script compiles a native binary (~0.2–1 s); cache stored in `GOOSE_HOME/scripts`. |
| `goose check` | Gfork-mod | Extended with `--verdict`, `--format`, `--audit`, `--audit-policy`, `--contracts=*`, `--z3-bounds`, `--bce-hot`, `--expects`. | Full static verification, security boundary audit, and CI SARIF reporting without invoking C codegen or a C compiler. | Enabling `--z3-bounds` or `--contracts-mutate` increases check latency proportionally to function/branch count. |
| `goose lsp` | Gfork-mod | Extended with `<1 ms` content-hashed Z3 proof inlay badges (`✓ proved` / `✓ monoid` / `⚠ kept`), checkfree-gated BCE (3.5× faster), 2s cache-only comptime bound, full `#`/`@`/`$` syntax parity. | Instant editor verification feedback without blocking keystrokes on heavy `#check #run` workloads. | Cache misses on un-run `#check #run` blocks display stale/pending status until explicitly compiled. |

---

## 3. Build, Optimization, Cross-Compilation & Caching Flags

### 3.1 90% Everyday Build Flags

| Flag | Origin | Default | Behavior | Wins | Cost |
| --- | --- | --- | --- | --- | --- |
| `--fast` | Gfork-new | off | Per-file TinyCC shards (`-O0` unless `-O` given) + direct in-process `TCC_OUTPUT_EXE` ELF/PE32+ link. | **0 external CC/linker forks**; **175–650 ms** warm rebuilds (16× faster C compile on 1-file edit). | Generated machine code is unoptimized TinyCC output (2–5× slower runtime than `-O2`); not for benchmarks/prod. |
| `--release` | Gfork-new | off | C `-O3` (MSVC `/O2 /Ob3`) release codegen across shards, runtime, and C packages. | +10–25% runtime throughput over `-O2` on tight loops & HTTP/SIMD workloads. | Longer C compile time (~1.3–1.8× vs `-O2`); separate `ProfileTag` cache entry. |
| `--profile <fast\|default\|checked\|release>` | Gfork-new | `default` | Unified build profile selector. `checked` combines `-O3` / `/O2 /Ob3` with `GS_DEBUG=1` overflow/bounds/tag checks & runtime contracts ON (rejects `--contracts=off` / `--debug` / `--fast`). | **3–8× faster** VOPR/Jepsen chaos runs than `--debug` while keeping every safety assertion active; zero fragile manual flag combos. | Separate `checked` `ProfileTag` cache dir under `GOOSE_HOME/build`. |
| `--cache` / `--no-cache` | Gfork-new | auto for `#!` | Caches native executable in `GOOSE_HOME/scripts` for `goose run` / `goose do`; `--no-cache` forces in-process TinyCC. | Instant repeat execution of Goose scripts & tools (`bench/*.goose`, `build.goose`). | Cold cache miss pays native build time once per content hash. |
| `--target <triple>` | Gfork-new | host | Cross-compiles via `zig cc` (e.g., `aarch64-linux-musl`, `x86_64-windows-gnu`, `wasm32-wasi`). | Single-command static cross-builds (ARM64 ELF, Linux→Windows PE32+, WASI `.wasm`) with zero platform SDKs. | Requires `zig` on `PATH`; native C packages must support the target OS/ABI. |

### 3.2 10% Specialized Tuning & Dev-Daemon Flags

| Flag | Origin | Default | Behavior | Wins | Cost |
| --- | --- | --- | --- | --- | --- |
| `--cpu[=]<arch\|native>` | Gfork-new | `x86-64-v2` (x64) | Passes `-march=<arch>` / `-mcpu=<arch>` (e.g. `x86-64-v3`, `native`) keyed in `ProfileTag`. | Unlocks AVX2/BMI2/FMA auto-vectorization and hardware SIMD intrinsics (+15–40% on compute/codec kernels). | `native` / `x86-64-v3` binaries are not portable to pre-2013 CPUs lacking AVX2. |
| `--opt-remarks` | Gfork-new | off | Passes Clang `-Rpass=loop-vectorize -Rpass-missed=loop-vectorize -Rpass=inline` (or GCC `-fopt-info-vec-optimized -fopt-info-vec-missed`) and bypasses shard cache hits so remarks always print. | Pinpoints missed auto-vectorization or inlining decisions in hot loops directly from `goose build` or `goose asm`. | Recompiles shards while enabled; verbose compiler remarks on stderr. |
| `--lto[=thin\|full]` | Gfork-new | off (`thin` if bare) | Cross-TU LTO (`-flto=thin` / `-flto=full`, `clang-cl -fuse-ld=lld`, MSVC `/GL`+`/LTCG`). | Cross-shard & runtime inlining (+5–18% on HTTP dragrace & interpreter loops); smaller binaries. | Slower link step (especially `full`); requires matching linker (`lld` / GCC LTO plugin). |
| `--pgo-gen[=dir]` | Gfork-new | `pgo-data` | Builds instrumented binary writing execution profiles to `dir` (forces `--no-shards`). | Collects real hot-path branch/call counts for profile-guided layout. | Instrumented binary runs 2–5× slower; requires representative training workload. |
| `--pgo-use[=]<path>` | Gfork-new | off | Optimizes using collected PGO profile (content-hashed into `ProfileTag`, forces `--no-shards`). | +5–15% branch prediction & icache wins on complex state machines (e.g. parsers, TLA+ interpreter, HTTP). | Two-step build workflow; stale profiles can slightly mis-optimize changed code. |
| `--no-shards` | Gfork-new | off | Emits and compiles a single monolithic C translation unit instead of parallel per-file shards. | Useful for debugging C output, PGO, or single-file `-o out.c` export. | Loses parallel CC & incremental shard caching (2.25–16× slower incremental builds). |
| `--static-lib` | Gfork-new | off | Archives compiled Goose + runtime objects into a static library (`.a` / `.lib`) for embedding in external C/C++/Zig/Roc hosts (Stage 35C). | Zero-overhead static linking with `export fn` and per-thread `goose_thread_attach()` / `goose_thread_detach()` (e.g., `packages/gfork_bridge/` + `fourneau-zig`). | Requires host link against system libs required by linked native packages. |
| `--header <out.h>` | Gfork-new | off | Emits a matching C ABI header declaring `goose_init()`, `goose_thread_attach()`, `goose_thread_detach()`, and every `export fn` signature (usable with `--static-lib` or `--shared`, Stage 35C). | Single source of truth for external C/Zig `@cImport` callers with zero manual header drift. | Covers C-ABI-compatible `export fn` signatures only. |
| `dev --once` | Gfork-new | off | Runs `goose dev` for a single build/exec cycle and exits. | Deterministic CI smoke test for the hot-reload pipeline. | Not interactive. |
| `dev --hot` | Gfork-new | off | Tier-2 shared-library (`.so`/`.dll`) hot-reload preserving live host state across edits. | Sub-second reload of servers/simulations without dropping open state/sockets. | Requires reload-safe state boundary; slight `.so` indirection overhead in dev. |
| `dev --handoff-port N` | Gfork-new | `-1` (off) | Enables socket/port handoff across Tier-1 restarts on port `N`. | Zero-downtime local HTTP server reloads during development. | Dev-only; Unix/platform socket handoff semantics. |
| `dev --bench-edit <file>` | Gfork-new | off | Benchmarks a single-function `ResidentDevSession` incremental edit cycle on `<file>` and exits. | Exact reproducible compiler latency profiling (`scan`, `ptc`, `cg`, `cc`, `link`). | Benchmark utility only. |
| `dev --interval-ms N` | Gfork-new | `200` (min `25`) | File-watcher polling interval in milliseconds. | Lower values make edits feel instantaneous; higher values save idle CPU. | Very low values (`25 ms`) increase idle `stat()` syscall rate on large trees. |

---

## 4. Comptime Execution, Budgeting & Introspection Flags

*(All flags below are `Gfork-new`; see [Comptime Capabilities](gfork_comptime.md) for semantics.)*

| Flag | Tier | Default | Behavior | Wins | Cost |
| --- | --- | --- | --- | --- | --- |
| `--comptime-trace` | 90% | off | Streams start, live `comptime::progress` heartbeats, completion timings, and a **sorted top-10 duration + peak RSS summary footer** across all Stage 0/1/2 `#run`/`#check` blocks (JIT & `#comptime(native)`) to stderr. | Makes long-running comptime checks transparent and exposes slow blocks with **0 extra CLI flags**. | Extra stderr output; negligible runtime overhead. |
| `--comptime-opt` | 90% | off | Compiles `#check #run` programs to cached native `--release` binaries under `GOOSE_HOME/checkbin/` (global equivalent of per-block `#comptime(native)`). | **10–50× faster** heavy compile-time verifiers/generators; unlocks `par for`, `cuda_rt`, `io_ring`, `sqlite` at comptime. | First cold compile of the check binary takes ~0.5–2 s; cannot combine with `--comptime-strict` or `--comptime-pure`. |
| `--dump-comptime <dir>` | 10% | `comptime-generated/` | Redirects generated `#insert #run` files into `<dir>` instead of beside the source file. | Keeps source tree clean during inspection or CI artifact capture. | Leaves generated files outside default editor jump-to-file location. |
| `--comptime-limit <S>` | 10% | `0` (unlimited; LSP: `2s`) | CPU-second cap for `#run`/`#check` (`0` = unbounded per Phase 31A). | Lets CI cap runaway builds while allowing local 1B+ state verifiers to run unbounded. | Setting too low aborts legitimate heavy `#check #run` proofs; setting `0` relies on `--comptime-mem` / `--comptime-stack-depth` guards. |
| `--comptime-steps <N>` | 10% | `0` (none) | Deterministic step cap (loop iterations + function entries) for `#run` / `#const_check`. | Reproducible machine-independent fuel limit for untrusted or CI builds. | Injecting step counters slows JIT `#run` execution slightly (~5–15%). |
| `--comptime-mem <MB>` | 10% | `80%` system RAM (`0` = none) | RSS memory cap in MiB for `#run`/`#check` (both JIT and `#comptime(native)`). | Prevents a buggy comptime loop from OOM-killing the developer workstation. | Background RSS polling adds trivial overhead; legitimate huge state tables may need raising or `0`. |
| `--comptime-stack-depth <N>` | 10% | `4096` (`0` = none) | Call-depth guard catching pathological infinite recursion immediately. | Fast, clear error on infinite recursion even when `--comptime-limit 0`. | Deep legitimate recursive algorithms (>4096 frames) must raise it or switch to iterative loops. |
| `--comptime-strict` | 10% | off | Promotes undeclared file reads in `#run`/`#check` (missing `#import_file`/`#import_dir`) from warning to hard error. | Guarantees hermetic, reproducible comptime build caching. | Incompatible with `#comptime(native)` / `--comptime-opt`. |
| `--comptime-pure` | 10% | off | Restricts `#run` to `pure fn` + compiler hooks only (no filesystem, no clock). | Strict sandbox for untrusted codegen libraries. | Disables `#import_file` reads and native `#check` acceleration. |

---

## 5. Verification, Contracts, BCE, Audit & Simulation Flags

*(See [Verification & Formal Methods](gfork_verification_and_formal.md) for full semantics.)*

### 5.1 90% CI & Verification Gate Flags

| Flag | Origin | Default | Behavior | Wins | Cost |
| --- | --- | --- | --- | --- | --- |
| `--verdict` | Gfork-new | off | Runs full verification pipeline (no C codegen), prints machine-auditable verdict (contracts, `@monoid`/laws, BCE elisions, **`surviving_traps` breakdown** for `bounds`/`div`/`overflow`/`assert`/`abort`, GPU abortfree, `extern`/`trusted`/`as!` escapes), exits `0` (PASS) or `1` (FAIL). | Single canonical CI verification gate covering proofs AND remaining runtime trap sites (pinpoints exact targets to reach `checkfree`). | Runs full Z3 contract/law/GPU proof passes; slower than plain `goose check --no-z3`. |
| `--format[=]text\|json\|sarif` | Gfork-new | `text` | Selects output format for `--verdict`, `--audit` (`text`\|`json`), and `--tla-prove` (valid SARIF 2.1.0 for GitHub Code Scanning / IDE upload). | Unified CI/GitHub Security & AI-agent output without duplicate `--*-json` flags. | Slightly larger stdout payload in JSON/SARIF modes. |
| `--audit` | Gfork-new | off | Lists all reachable `extern fn` (symbol + `dylib`) and `trusted fn`, grouped by `stdlib`/`package`/`program`; with `--format=json`, emits structured JSON including `native_packages` (`c_sources`, `cmake_target`, content `c_hash`). | Instant TCB & native C supply-chain perimeter audit in 0 extra tools (`--format=json` closes `mk query perimeter`). | Negligible AST reachability walk (~1 ms). |
| `--audit-policy <file>` | Gfork-new | off | Enforces `allow` / `deny` rules (`stdlib`, `package`, `*`, or path substrings) over reachable `extern`/`trusted` functions; exits non-zero on violation. | Hard supply-chain & safety-boundary gate in CI (zero-FFI pure modules, audited unsafe islands). | Requires maintaining a small text policy file per repo. |
| `--expects` | Gfork-new | off (on in `test`/`sim`) | Runs top-level `expect <expr>;` and `@expect pure fn` checks in a batched, content-cached JIT pass. | Fast compile-time/test-time inline assertions with caching so unchanged expects cost ~0 ms. | Cold JIT startup once per changed expect batch. |
| `--contracts=prove\|check\|off` | Gfork-new | default (prove-and-elide, keep unproved) | `prove`: error if any contract isn't statically proved by Z3; `check`: skip Z3, keep all runtime checks; `off`: strip runtime contract checks + skip Z3. | Clear 3-mode dial: hard formal gate (`prove`), fast dev (`check`), or zero-overhead unchecked prod (`off`). | `prove` rejects unprovable non-linear contracts unless rewritten/helped; `off` removes runtime safety net. |
| `--no-z3` | Gfork-new | off | Disables Z3 SMT contract/law proving (keeps runtime contract checks). | Cuts compile time on large codebases when iterating on non-contract code (used in `--fast --no-z3`). | Leaves provable runtime contract checks un-elided and skips compile-time law/contract proofs. |

### 5.2 10% Deep Proof, BCE, Fuzz/Prop, Sim & TLA+ Driver Flags

| Flag | Origin | Default | Behavior | Wins | Cost |
| --- | --- | --- | --- | --- | --- |
| `--z3-bounds` / `--z3-bounds=hot` | Gfork-new | off | Runs Z3 on surviving bounds checks (`=hot` targets loop-nested checks only). | Eliminates remaining bounds checks in tight inner loops that interval BCE couldn't prove. | `--z3-bounds` adds substantial Z3 time on large files; **`--z3-bounds=hot`** captures ~90% of speed win at ~10% compile cost. |
| `--bce-hot` | Gfork-new | off | Prints surviving bounds checks ranked by loop nesting depth (heatmap). | Pinpoints exact lines where a single `requires` or loop rewrite eliminates a hot bounds check. | Diagnostic printout only. |
| `--contracts-report` | Gfork-new | off | Reports every `requires`/`ensures`/`invariant` check: proved vs kept and exact reason. | Actionable feedback when strengthening specs to reach `--contracts=prove`. | Verbose stdout on large programs. |
| `--contracts-test` | Gfork-new | off | Verifies inline `// contract:proved\|kept` test assertions (at `-O1`). | Prevents silent proof regressions in compiler/stdlib test suites. | Test-harness flag only. |
| `--contracts-mutate` | Gfork-new | off | Mutates operators in contracted functions and reports mutants not killed by any contract. | Measures contract specification strength (catches vacuous/weak `ensures`). | Multiplies Z3 queries by mutant count; slow on large files. |
| `--contracts-prop` | Gfork-new | off | Property-based fuzzer for contracts (`-O0`, no Z3): generates inputs satisfying `requires`, checks `ensures`/`invariant`, runs 96-step binary/delta shrinking. | Finds counterexamples in seconds for non-linear/complex functions Z3 cannot decide. | Probabilistic (cannot prove absence of bugs); runs at `-O0`. |
| `--seed N` / `--replay N` | Gfork-new | `1` | Sets deterministic PRNG seed for `--contracts-prop` and `goose sim`; `--replay` replays exact failing seed. | 100% reproducible bug reproduction from a single integer. | Single-seed run explores one schedule/input sequence unless combined with `--repeat`. |
| `--repeat N` / `--prop-cases N` / `--filter ID` | Gfork-new | `1` / default / all | Controls property-test repetitions, cases per function, and function-name filter. | Fast targeted fuzzing of one function or exhaustive nightly soak runs. | Linear wall-time scaling with `repeat * cases`. |
| `sim --steps N` | Gfork-new | `1000` | Sets `GOOSE_SIM_STEPS` max virtual steps for `goose sim`. | Bounds simulation runtime cleanly in CI vs overnight soak runs. | Too few steps may miss deep state-space bugs. |
| `sim --trace <file.jsonl>` | Gfork-new | off | Sets `GOOSE_SIM_TRACE` to record JSONL state snapshots during `goose sim`. | Captures exact execution trace for post-mortem debugging and TLA+ trace refinement checking. | Disk/formatting overhead proportional to traced steps. |
| `sim --verify-tla <Spec.tla>` | Gfork-new | off | Automatically invokes `tools/tla/tlc.goose --trace <trace> <Spec.tla>` after `goose sim` completes (also works with `--verify-determinism`; rejected with `--explore-schedules`). | End-to-end refinement check proving the real Goose implementation trace conforms to the formal TLA+ spec. | Requires matching state snapshot schema between sim and TLA+ spec; adds TLC startup time. |
| `sim --check-coverage` | Gfork-new | off | Sets `GOOSE_SIM_CHECK_COV=1`: `sim::finish()` prints V4 check/`sometimes`/fault fire counts and fails non-zero if any registered `check` or `sometimes` property had 0 hits. | Instantly catches vacuous simulations and dead fault/recovery branches. | Negligible probe counter increments. |
| `sim --verify-determinism` | Gfork-new | off | Compiles once (`--fast`, `GOOSE_SIM_BUILD=1`), runs the simulation twice with the same seed and `GOOSE_SIM_HASH_OUT`, and fails if exit code, stdout, or `sim::record_hash` diverge. | Hard CI gate proving zero accidental OS-time/pointer/thread nondeterminism in VOPR harnesses. | 2× simulation runtime + one fast compile. |
| `sim --explore-schedules N` / `--explore-depth D` | Gfork-new | `0` / `8` | Systematic bounded BFS schedule-tree exploration over `sim::choose(s, arity)` decision points up to `N` schedules and depth `D`; automatically shrinks any failing schedule and prints the exact `--replay-schedule` reproducer. | Deterministically finds subtle 2–5 step interleaving bugs without lucky seeds and shrinks them to a tiny choice vector. | Bounded exponential branching (`N`/`D` cap); complements random-seed VOPR & GPU fuzzing. |
| `sim --replay-schedule <csv>` | Gfork-new | off | Sets `GOOSE_SIM_SCHEDULE=<csv>` (e.g. `'1,1,0'`) to replay an exact choice-vector prefix deterministically (fail-closed on malformed CSV). | One-flag exact reproduction of schedule-explorer failures. | None. |
| `query validity <file> <Fn\|*> <sources> <invalidators>` | Gfork-new | `--format=text` | Intra-procedural stale-handle detector (`text` or `--format=json`; rejects `sarif`), tracking `AsCast` aliases, branches, `IfExpr`/`MatchExpr`/`VarDecl` lowerings, terminating paths, `EarlyBlock`/`Break`/`Continue`, and loop fixpoints. | Guards `GforkCore` WAL/compaction, `GforkRecords` slabs, and `io_ring` slots statically before runtime. | Intra-procedural only; runs frontend through Purity (skips Optimize/Codegen). |
| `fix --codemod <file>` / `fix --check` | Gfork-new | none / off | Selects codemod script and optional non-mutating CI dry-run (`exit 1` if edits pending). | Safe automated migrations and CI lint-enforcement. | Dry-run still executes the full codemod pass. |
| `--tla-prove <Spec.smt2>` | Gfork-new | off | Runs Phase 31B native C++/Z3 4-stage TLA+ prover (P1 inductive + CTI, P2 k-induction, P3 Spacer CHC, P4 BMC) with Arrays/Sets/Records + `--format=text\|json\|sarif` on an SMT-LIB2 file generated by `tla2goose --prove` / `auto.goose`. | **Unbounded formal safety proof** of TLA+ specs in milliseconds directly inside `goose` (no JVM, no finite state explosion). | Takes SMT-LIB2 input (most users invoke via `tools/tla/auto.goose` or `tla2goose --prove`); unsupported TLA+ constructs cleanly report & defer to `tlc`/`tla2goose`. |
| `--k N` / `--bmc N` / `--rlimit N` | Gfork-new | `4` / `16` / `2000000` | Tunes `--tla-prove` k-induction depth (`--k`), bounded model-checking depth (`--bmc`), and Z3 resource limit (`--rlimit`, also used by `--tla-spacer`). | Deterministic solver bounds across machines (Z3 `rlimit` is wall-clock independent). | Higher `--k`/`--bmc`/`--rlimit` increase worst-case solver time on hard/unknown specs. |
| `--tla-spacer <file.smt2>` | Gfork-new | off | Direct single-stage Z3 Spacer CHC solver on an `.smt2` file (Phase 29A). | Direct power-user / `tla2goose --chc` backend without running full 4-stage `--tla-prove`. | Low-level SMT-LIB2 input; most users should use `--tla-prove` or `auto.goose`. |

---

## 6. Embedded TLA+ Toolchain Flags (`tools/tla/*.goose`)

All four tools are pure Goose (`tools/tla/tlc.goose`, `tla2goose.goose`, `auto.goose`, `pcal.goose`) and share unified Phase 31B verification flags.

| Tool & Flag | Tier | Default | Behavior | Wins | Cost |
| --- | --- | --- | --- | --- | --- |
| `auto.goose` (default) | 90% | `--spacer`, adaptive | Runs Z3 `--tla-prove` first, then `tlc` interpreter, then compiles Tier-2 parallel binary if state budget exceeded. | Single 90/10 command: milliseconds for provable/small specs, 100–800× vs Java TLC for million-state specs. | Slight orchestration overhead when cascading across tiers. |
| `--exact` (`tlc`, `tla2goose`, `auto`) | 90% | off (64-bit FP) | Zero-collision exact canonical state table (stores full packed states instead of 64-bit fingerprints alone). | Eliminates birthday-paradox hash collision false negatives on billion-state checks (soundness guarantee). | Higher RAM per distinct state (~2–4× vs 8-byte fingerprint); slightly slower hashing. |
| `--por` (`tlc`, `tla2goose`, `auto`) | 90% | off | Sound ample-set Partial Order Reduction (commuting action pruning). | Cuts redundant interleavings by 2–20× on concurrent actor/protocol specs. | Small ample-set analysis overhead; disabled automatically if temporal/liveness requires full graph. |
| `--coverage` / `--check-coverage` | 90% | off | Counts per-action firing transitions; `--check-coverage` exits non-zero if any action is dead (0 hits). | Instantly catches vacuous specs, typos in enabling guards, and unreachable fault handlers. | Negligible atomic/per-worker counter increment (~1–3%). |
| `--trace <file.jsonl>` + `--trace-max-stutter N` | 90% | off / `1` | Trace validation mode (both interpreted `tlc` and compiled Tier-2 `tla2goose` v2): validates implementation JSONL traces against spec with bounded stuttering. | Connects real runtime/sim executions directly to TLA+ specs at compiled native speed. | Requires JSONL variable names/types matching spec; larger stutter window widens backtracking search. |
| `--format[=]text\|json\|sarif` | 90% | `text` | Unified machine-readable verdict & counterexample trace output across `tlc`, Tier-2 binaries, and `auto.goose`. | Identical CI/SARIF pipeline for compiler contracts AND TLA+ models. | Minor formatting overhead. |
| `--workers N` / `-w N\|auto` | 90% | `0` (1w) | Parallel sharded BFS worker threads (supports `auto`). | 1.9–8× faster BFS with flat worker RSS (+25% for +7 workers). | Thread-sync overhead can slightly slow tiny (<5k state) specs. |
| `--no-deadlock` | 10% | deadlock checked | Disables terminal-state deadlock reporting (for terminating algorithms). | Prevents false positives on intentionally terminating specs. | Would hide real deadlocks in reactive/server protocols if enabled mistakenly. |
| `--simulate` / `--seed` / `--depth` / `--traces` (`tlc`) | 10% | off | Monte Carlo random walk simulation mode for huge specs. | Finds shallow bugs in seconds on >$10^9$-state specs where BFS won't finish. | Incomplete search (no proof of safety). |
| `--emit-test <file.goose>` (`tlc`) | 10% | off | Emits a standalone runnable Goose regression test from a counterexample trace. | Turns any formal counterexample into a permanent unit test automatically. | Generated test needs harness bindings for real code. |
| `tla2goose --prove \| --chc \| --contracts \| --lift` | 10% | Tier-2 BFS | Alternate backends: `--prove` (Z3 4-stage SMT2), `--chc` (Spacer SMT2), `--contracts` (inductive Goose contracts), `--lift` (TLA+ → native Goose spec migration). | Bridges TLA+ specs into Goose's native compiler, Z3 prover, and IDE tooling. | `--contracts`/`--chc` cover the decidable/inductive subset; `--lift` may require minor polish on exotic TLA+ operators. |
| `tla2goose --tier 1\|2`, `--idbits`, `--skip-inv`, `--unroll`, `--vunroll` | 10% | tier 2 | Low-level Tier-2 codegen tuning (direct-slot packing, model-value bit width, skipping invariants already proved by Spacer, quantifier unrolling). | Cuts generated C size & compile time (up to 27× on large specs) and avoids re-checking already-proved invariants. | Expert tuning; wrong `--idbits` overflows model value count (checked at runtime). |
| `auto.goose --compile`, `--spacer`/`--no-spacer`, `--budget`, `--rlimit` | 10% | adaptive | Overrides tier selection and time/Z3 budgets in `auto.goose`. | Deterministic benchmarking of a single tier or forcing Tier-2 compilation for huge specs. | Bypassing adaptive heuristic may waste compile time on small specs or timeout on huge ones. |

---

## 7. Compiler & Runtime Environment Variables (`GOOSE_*`)

| Env Var | Origin | Default | Purpose | Wins | Cost |
| --- | --- | --- | --- | --- | --- |
| `GOOSE_HOME` | Upstream (extended) | `~/.goose` | Stores packages, build shard caches (`build/obj/tcc-fast`), script cache (`scripts/`), comptime cache (`comptime/`), native check binaries (`checkbin/`), checkpoints. | Single relocatable cache directory for CI/Docker caching. | Disk usage grows over time across branches/profiles (safe to prune). |
| `GOOSE_CC` / `GOOSE_STDLIB` / `GOOSE_RUNTIME` | Upstream | auto-detected | Overrides C compiler, stdlib path, or runtime path when CLI flags aren't passed. | Clean CI matrix switching (`gcc` vs `clang` vs `msvc`) without editing scripts. | Ambient env can surprise local builds if forgotten (`goose toolchain` prints active values). |
| `GOOSE_PROGRESS` | Upstream | auto (`live` on TTY) | `plain` or `live` stderr progress bar rendering. | Clean CI logs when set to `plain`. | None. |
| `GOOSE_SIM_SEED` / `GOOSE_SIM_STEPS` / `GOOSE_SIM_TRACE` / `GOOSE_SIM_CHECK_COV` / `GOOSE_SIM_SCHEDULE` / `GOOSE_SIM_BUGGIFY` / `GOOSE_SIM_HASH_OUT` / `GOOSE_SIM_EXPLORE_OUT` / `GOOSE_SIM_BUILD` | Gfork-new | `1` / `1000` / unset | Consumed by `stdlib/sim.goose::init()` and `goose sim` multi-run modes (`--check-coverage`, `--verify-determinism`, `--explore-schedules`, `--replay-schedule`); `GOOSE_SIM_BUGGIFY=0` disables runtime `sim::fault` (`BUILD_RELEASE` constant-folds `sim::fault` to `false` at compile time). | Lets pre-built native binaries run deterministic sims, coverage checks, and schedule replays without recompiling. | None. |
| `GOOSE_CT_TABLES_FILE` / `OUT_FILE` / `FAIL_FILE` / `CKPT_DIR` | Gfork-new | internal | Compiler-managed IPC paths for `#comptime(native)` check binaries and `comptime::checkpoint_dir()`. | Enables resumable, full-speed native comptime execution without FFI ABI coupling. | Internal compiler protocol; not meant for manual editing. |
| `GOOSE_SERIAL_PARSE` / `GOOSE_SERIAL_CG` | Gfork-new | `0` (parallel) | Forces single-threaded parsing or C codegen (`1`). | Deterministic compiler debugging & bit-exactness verification against parallel workers. | 2.4–3.3× slower parse / ~3× slower codegen. |
| `GOOSE_NO_TCC_EXE` | Gfork-new | `0` (enabled) | Disables direct in-process `TCC_OUTPUT_EXE` linking (falls back to system linker). | Escape hatch if a platform linker quirk hits `TCC_OUTPUT_EXE`. | Slower `--fast` link time (~50–150 ms extra). |
| `GOOSE_TLC_BIN` | Gfork-new | auto (`tlc` / `goose run tools/tla/tlc.goose`) | Overrides `tlc` executable path used by `#check #run tla::check_file` / `tla::check_inline` (`stdlib/tla.goose`). | Lets CI point `#check #run tla::*` at a pre-built release `tlc` binary for instant check runs. | None. |
| `GOOSE_CG_PROFILE` | Gfork-new | `0` (off) | Emits fine-grained internal codegen phase timings. | Pinpoints compiler performance regressions. | Extra stderr noise. |

---

## 8. CLI Overlap & Pruning Audit (Completed in Stage 31D)

All four 90/10 CLI unifications from [research_mk_lang_synergies.md](design/research_mk_lang_synergies.md) are **implemented** with zero duplicate flags:

1. **`--audit --format=json` ✅ DONE (31D)**: Honors `--format=json` on `--audit` with `native_packages` (`c_sources` + deterministic content `c_hash`); no separate `--audit-json` or `query perimeter`.
2. **`--profile <fast|default|checked|release>` ✅ DONE (31D)**: `--profile checked` provides `-O3` + `GS_DEBUG=1` + runtime contracts ON in its own `ProfileTag` cache dir for high-speed VOPR/Jepsen chaos runs.
3. **`--verdict` `surviving_traps` ✅ DONE (31D)**: Reports deduplicated post-BCE/post-Z3 surviving runtime trap counts & locations (`bounds`, `div`, `overflow`, `assert`, `abort`) in text, JSON, and SARIF 2.1.0; no separate `panics` flag.
4. **`--comptime-trace` summary footer ✅ DONE (31D)** + **`stdlib/prof.goose` `--baseline` / `--save-baseline` / `--max-regress` ✅ DONE (31D)**: Sorted duration/RSS summary footer closes `comptime-cost` in 0 new flags, and `prof.goose` provides automated JSON baseline regression gating.

---

## 9. Planned Zero-Ceremony Smart Defaults & `goose tla` CLI (Stage 36B / 38A — Not Yet Shipped)

> **Design Rule (Predictable, Overridable, Fail-Closed)**: Smart defaults remove repetitive ceremony on the 90% path without ever guessing silently — whenever multiple targets match, the CLI prints the exact candidates and exits non-zero. Explicit paths and flags always override defaults.

| Command (Zero-Ceremony Form) | Planned Smart Default Behavior | Explicit Override / Fail-Closed Rule |
| --- | --- | --- |
| **`goose tla audit [Spec]`** *(36B)* | Bare stem `Raft` resolves `Raft.tla` + sibling `Raft.cfg` (checking CWD, then `specs/`, `tla/`, `docs/design/`). Directory arg (`specs/`) audits every `.cfg` pair. Zero args audits the unique spec in CWD (or lists candidates if >1). Runs Fast Tier (`<1 s`) with concise human summary; `--deep` adds parallel subprocess AST `mutate`, `--trace <path\|glob>` runs Reality Check, `--faults Const=v1,v2` + `--unfair` test negative cases. | Explicit `.tla` + `.cfg` paths always work; `--format=text\|md\|json\|sarif` (`md` ≤40 lines for PRs/LLMs). |
| **`goose tla audit Spec --base`** *(36B)* | Bare `--base` auto-detects git merge-base (`origin/main` → `origin/master` → `main` → `master`), extracts base modules via `git archive <ref>`, and defaults `--fail-on` to `regression` (legacy warnings don't block unrelated PRs). | `--base <git-ref\|report.json>` and `--fail-on error\|warn\|regression` override explicitly. |
| **`goose tla check Spec`** *(36B)* | Adaptive Z3 → Interp → Tier-2 pipeline with `--workers auto` (real CPU core detection) + bare stem / sibling `.cfg` resolution. | `--exact`, `--por`, `--no-spacer`, `--workers N`, `--timeout S`. |
| **`goose tla shrink Spec`** *(36B/38A)* | Auto-finds failing trace and runs loop excision + 1-step forward shortcutting + step-diff + static COI `read_mask` projection. `--cfg` shrinks `CONSTANTS` (with coupled `ASSUME`-group step-down); `--core` extracts `Init==empty` core (36B) + Z3 `unsat_core` w/ `core.minimize=true` (38A). | `--format=text\|md\|json`. |
| **`goose run/check/test/dev/build/asm <stem>`** *(36B)* | Bare stem auto-appends `.goose` when `<stem>` does not exist literally and `<stem>.goose` exists (e.g., `goose test kv`, `goose asm kv hot_get`). | Exact path takes precedence; never matches across subdirectories silently. |
| **Zero-arg workspace verbs** *(36B)* | `goose test` runs `test/*.goose` (or `build.goose test`); `goose check` / `dev` / `build` resolve `main.goose` / `src/main.goose`; `goose format` formats CWD `.goose` files (excluding `comptime-generated/`, `build/`, `third_party/`); bare `goose sim foo --verify-tla` finds sibling `foo.tla` / `specs/foo.tla`. | Fails closed with candidate list if multiple entrypoints exist; explicit file/path always overrides. |
| **`GOOSE_FORMAT=text\|md\|json\|sarif`** *(36B)* | Lets CI pipelines and AI agents set default machine-readable output once in env without repeating `--format=...` on every command. | Explicit `--format=...` flag always takes precedence over `GOOSE_FORMAT`. |
