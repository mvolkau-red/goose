# Follow-Up Roadmap (Phases 22–26): Shared Foundations, Platforms, and the Gaps the Profiling Found

**Date**: 2026-12-09, revised the same day to fold in the DX report and the platform design.
**Branch**: `fork` (Phases 11–21 complete; synced with upstream `origin/master` `fb318d84`).
**Predecessors**: [Phases 11–15](next_horizon_plan.md) | [Phases 16–21](next_stage_plan_phases16_19.md) | [Fourneau dragrace](../../bench/fourneau/README.md)
**Sources evaluated here**:
1. [Remaining Jai comptime features](research_jai_remaining_comptime.md)
2. [Jai metaprogram build + Zig cross-build](research_jai_zig_metaprogram_build.md)
3. [Stdlib gaps & upstream forks](research_stdlib_gaps_and_upstream_forks.md)
4. [DX, hot reload, effects, dragrace compactness & scripting](research_dx_usability_hotreload_effects_scripting.md) (reviewed 2026-12-09, see its header)
5. [Platforms](platforms.md): the design this plan is built around (`#platform`, top-level statements, interpolation, `sh"..."`)

---

## 0. Rules of this plan

- **One general mechanism per need.** A feature that serves one use case (a script SDK, a `#script`
  directive, an `#out` tag) is replaced by the general one it is a case of, or not done.
- **Reuse before adding.** Every item names the existing piece it builds on (`#insert #run`,
  `#check #run`, `comptime.decls()`, tagged literals, `cap.goose`, `checks.goose`, `build.goose`).
- **Dogfood gate.** A phase is done when its features have replaced code in this repository: Python
  scripts (82 files, 19k lines today), hand-written loops, duplicate helpers. Each phase lists what.
- **Measured gates.** Every performance claim in an exit gate is a number measured before and after.
- **0 new reserved keywords.** Directives are `#` words (`#platform` is not a keyword).
- **Mandatory 3-round Ponytails review**, **100% tree-sitter parity**, **0 regressions** across
  `tla_ci`, `tla_examples_verify`, `phase14..21`, `format.py`, `lsp_protocol.py`.

## 1. What each source contributes

| Source | Already on `fork` | Adopt (where) | Reject / superseded |
| --- | --- | --- | --- |
| 1. Jai comptime | `checks::must_use`, `const for`/`const if` in statements, `@note`, `#run` values | `@note`/`Ty`/`sizeof` in `const for`; `const` value params; batched `#run`; file/struct `const if` + `TARGET_*`; `decl_layouts` (Phase 23) | `#expand` macros, mutable `#code` AST, ambient `context.allocator`, always-on `_type_table`, `#no_abc` |
| 2. Jai/Zig build | `stdlib/build.goose` content-addressed DAG; Stage 1–3 hooks | `--target` + `zig cc`; `build.goose` v2 + `goose do` **as the `build` platform** (Phase 23) | rebuilding LLVM/musl in Goose; SAT package resolution |
| 3. Stdlib gaps | upstream `master` merged at `1d20afdf` | `rfc-par-for`, soundness PRs, stdlib gaps, dedup (Phase 22) | `dispatch-enum` until measured |
| 4. DX report | `goose run --cache` (4 ms warm, measured), `goose dev` (blocking), `purity.h`, `fs::glob`, `cli::parse<T>` | `goose dev` Tier 1, LSP AST cache, LSP effect modifier, `#run` init order (Phase 22); Fourneau loop as `web` platform, hot swap (Phase 24) | script SDK and `--script` (→ platforms); `#fmt` tag (→ plain interpolation); `#import`+`import` "paper-cut" (not one: delete the line); `Str` aliases; `=>`/`!` syntax |
| 5. Platforms | — | `#platform` + `script`/`test`/`build` (Phase 23), `web` (Phase 24), `entry_sim` (Phase 26) | `#script`, `#out"..."`/`#err"..."`, `#import,file` respelling (platforms.md 9) |

### Profiling findings that set priorities (from Phase 21)

1. **Layout visibility**: `ConnSlot` silently weighed 8,224 bytes → `decl_layouts` + `const assert sizeof<ConnSlot> <= 64` (Phase 23).
2. **OS-conditional tuning**: `PRAGMA mmap_size` helped Linux, hurt Windows → file/struct `const if TARGET_OS` (Phase 23).
3. **Aliasing & specialization**: `begin_response`/`end_response` patching and sequential route compares → `distinct` (Phase 22) + `const` value params (Phase 23) + routes baked by the `web` platform's entry (Phase 24).
4. **Linux dragrace host**: `zig cc --target x86_64-linux-musl` from Windows (Phase 23, used in 24).
5. **Compactness** (DX report): `server.goose` is 531 lines because the app owns the event loop → the `web` platform owns it (Phase 24).

---

## 2. How the phases depend on each other

```mermaid
flowchart LR
    P22["Phase 22: shared foundations<br/>returning os/fs/proc APIs, proc::spawn, eprint,<br/>comma imports, goose dev Tier 1, LSP cache"]
    P23["Phase 23: comptime + language surface<br/>batched #run, const for Ty/@note, const if, TARGET_*<br/>interpolation, tag\"...\", sh, top-level statements<br/>#platform: script, test, build (+ zig cc)"]
    P24["Phase 24: web platform<br/>Fourneau loop as platform, routes by @note,<br/>goose dev host + hot swap, io_uring, TLS, H2"]
    P25["Phase 25: TLA+<br/>auto driver as a script program, tier 2,<br/>PlusCal, wasm"]
    P26["Phase 26: verification & tooling<br/>Spacer, SARIF, sealed witnesses,<br/>entry_sim, gs_lut32"]
    P22 --> P23 --> P24
    P23 --> P25
    P24 --> P26
    P23 --> P26
```

| Phase | Theme | Exit gate (measured) | Dogfood gate |
| --- | --- | --- | --- |
| **22** | Upstream harvest, returning APIs, quick DX wins | LSP edit-check < 30 ms on `bench/fourneau` (from ~150–400 ms); `goose dev` restarts a server in < 150 ms | `tools/tla`, `stdlib/build.goose` and tests use the returning forms; `bench/fourneau/run_compare.py` ported (needs only `spawn`) |
| **23** | Comptime 80/20, language surface, `#platform` (`script`, `test`, `build`), `zig cc` | cold script ≤ 60 ms, warm ≤ 5 ms; `print("a ${x}")` = same C as `print("a ", x)`; static musl Fourneau from Windows | 5 Python scripts ported, each ≤ 1.2x the Python's lines; packages' C built by the `build` platform |
| **24** | `web` platform, Fourneau, dev loop, Linux engine | `server.goose` ≤ 150 lines at ≥ today's req/s; reload without dropping SSE clients | Fourneau and `samples/conduit` on the `web` platform |
| **25** | TLA+ | see Phase 25 | auto driver written as a `script` program |
| **26** | Verification & tooling | see Phase 26 | `--verdict --format=sarif` in this repo's CI |

---

## 3. Phases

### Phase 22 — Upstream harvest, returning APIs, quick DX wins

1. **Upstream & community harvest** (unchanged): `rfc-par-for` (`distinct` `__restrict`, `chunk`/`chunk_at`,
   by-value `par for` captures, force-inline `simd for`, `pure extern fn`, tree-shaped float/`min`/`max`
   reductions); soundness/perf PRs `Christian-SC26` `#492`/`#493`/`#495`/`#497`, `DanielHesslow` `#426`,
   `aguspiza` `#444`, `peterkmg` `#510`/`#512`, `Adiuk24` `read-file-direct` + `#501`, `haydenflinner` `#347`.
2. **Returning and iterating forms of `os`/`fs`/`proc`** (replaces the script SDK; NRVO, so no copy):
   `read_file(p) -> u8[>..], bool`, `fs::join(a, b) -> u8[>..]`, `os::temp_dir() -> u8[>..]`,
   `fs::each_file(root, pattern) { p => ... }` over `fs::glob`, `each_line(text) { l => ... }`,
   `proc::run(argv) -> proc::Out { code, out, err }`; the out-parameter forms stay for hot paths.
   **`proc::spawn(argv) -> linear Child`** (`read_line`, `write`, `wait`, `kill`) and the **`eprint`**
   builtin. ~350 Goose + ~150 C.
3. **Stdlib production gaps** (unchanged scope): `ring_buffer`, `time` (PR `#416` + Hinnant calendar),
   `os::{stat, on_signal, is_tty, pid, linear File, mmap_ro}`, streaming `crypto::Sha256` + `uuid` +
   `hkdf` + `chacha20_poly1305`, `crc32` + `lz4` + `gzip`, `url` + HTTP client + `ws`, `log`.
4. **Ponytails consolidation**: SwissTable `ordered_dictionary`; `str_pool` (5 duplicate arenas in
   `tla`/`build`/`sim`/`http`) and `set`; one `ascii::eq_ci`, `parse_int`, `base64url`, `hex`;
   `checks::must_use()` on in `bench/fourneau/` and `tools/tla/`; delete the redundant `#import html;`
   in both `views.goose` (verified unnecessary).
5. **Quick DX wins** (no design needed):
   - **comma imports** `import std, os, fs;` (~15 LOC, `ParseImport`);
   - **`goose dev` Tier 1**: spawn and kill the child instead of waiting on it, watch the program's
     files and `#import_file`/`#import_dir` inputs recursively, rebuild with the shard cache (~80 LOC,
     `src/main.cpp`);
   - **LSP stdlib AST cache** across edits (~200 LOC, `src/lsp.h`);
   - **LSP effect modifier**: a semantic-token modifier on calls that reach `extern`/global writes/
     threads, from `src/purity.h` (~40 LOC; the `!` look without syntax);
   - **`#insert #run` globals initialize at the directive's position**, not after the file's globals
     (deficiencies Comptime 9).

### Phase 23 — Comptime 80/20, language surface, `#platform`, `build` + `zig cc`

1. **Comptime 80/20** (from source 1; batched `#run` first, because every platform hook is a `#run`):
   - batched single-JIT `#run` + pure-const baking (5–10x on files with many `#run`s);
   - `@note` + 3rd binder `<N, A, Ty>` + `sizeof`/`alignof`/`offsetof` in `const for`/`const if`;
   - `const` value parameters (`fn parse_csv<const SEP: u8>`), feeding route baking (24) and TLA+ `idbits`;
   - file-scope and struct-field `const if` + `TARGET_*`/`HOST_*` constants; `const requires`;
     Stage 1 `decl_layouts` (`const assert sizeof<ConnSlot> <= 64`).
2. **Language surface** ([platforms.md](platforms.md) sections 3–6):
   - **interpolation in ordinary string literals**: `"x = ${x}"` is spliced into `print`/`eprint`/
     `format`/`str` arguments, and is `str(...)` elsewhere (~120 LOC, reusing `SplitTaggedString`);
   - **single-line tagged literals** `tag"..."` (~20 LOC lexer) and **`sh"..."`** in `proc`
     (argv per word, a hole is one word, no shell; `@must_use` `Cmd` with `.run()`/`.out()`/`.ok()`/
     `.spawn()`);
   - **top-level statements** in a root file without `fn main` (`let`/`var` are locals of the entry,
     `const` stays global, `?` exits 1; ~150 LOC);
   - tree-sitter + TextMate for all three.
3. **`#platform name(params);`** (~180 LOC): `prelude`/`entry`/`check`/`entry_test`/`entry_sim` hooks
   desugared to `#insert #run` at the directive, `#insert #run` at the end of the root file and
   `#check #run`; params as a struct literal of `name::Params`.
   - **`script`** (~40 lines): imports, `args`, `__top` + exit code, `checks::must_use`.
   - **`test`**: `entry` collects `test_*` functions and `expect` blocks; aligned with upstream PR
     `#455` (`goose test`) so the two converge, not fork.
4. **`build` platform = `build.goose` v2 + `goose do [step]`** (~650 LOC with the toolchain part):
   the top-level statements of `build.goose` declare the graph on `stdlib/build.goose`'s DAG
   (`LazyPath`, `CompileGoose`, `CompileC`, parallel, cached); `TargetSpec` + `--target <triple>` +
   `zig cc` driver (`src/toolchain.h`, `src/build.h`, `src/packages.h` without `#ifdef _WIN32` in
   `LoadSidecar`); `Wsl`/`Podman`/`Wasmtime` runners; optional `#sha256` package pinning.
5. **Dogfood**: port `bench/fourneau/run_compare.py` (if not done in 22), `scripts/upstream_watch.py`,
   `bench/compile_cost.py`, `test/step7_features.py`, `test/comptime_cache.py` to `#platform script`;
   build `packages/sqlite` and `packages/http_io` C through the `build` platform.

### Phase 24 — `web` platform, Fourneau, dev loop, Linux engine

1. **`stdlib/platform/web.goose`**: the event loop, `ConnSlot` `bitmap_pool`, `RemBuf` reassembly,
   h2c dispatch and the SQLite writer actor move out of `bench/fourneau/server.goose`. `entry` reads
   handlers marked `@note("GET /api/articles")` from `comptime.decls()` and emits the router with
   routes baked by `const` value params; `check` runs `checks::forbid_blocking_in_handlers`;
   `entry_test` serves in-process for tests. **Gate: `server.goose` ≤ 150 lines** at ≥ today's req/s.
2. **Typed SQL rows**: `sqlite::query_into<T>` with `const for <N, A, Ty> in fields<T>` (Phase 23),
   replacing the column-by-column reads and the 11-field `WriteOp` literals.
3. **The dev loop on the platform host**: the platform holds the listening socket across `goose dev`
   restarts (Tier 1 handoff, no refused connections); then **Tier 2** hot swap (`--shared --fast` app
   part, the platform as the stable host owning sockets, SSE hub and SQLite); **Tier 3** migrates
   `AppState` when its `decl_layouts` hash is unchanged, else restarts.
4. **Linux engine** (unchanged): `io_uring` multishot accept, provided buffer rings, fixed files,
   `SEND_ZC`; TLS 1.3 handshake → kTLS 1.3 + ALPN + ACME HTTP-01; HTTP/2 `DATA`, `WINDOW_UPDATE`,
   multiplexed SSE, `gzip`; `Containerfile` + static musl via the `build` platform; official
   `wrk`/`oha`/`h2load` numbers.

### Phase 25 — TLA+ Tier-2 Parity (`SYMMETRY`/`VIEW`), 128+ Variables, `wasm32-wasi` & PlusCal
1. **Compiled Tier-2 `SYMMETRY`, `VIEW`, `CONSTRAINT` & `ALIAS` (`tools/tla/tla2goose.goose`)**: emit specialized symmetry canonicalization over Tier-2 raw/mask slots + Tier-2 `N_POW`, `Bags`, `SortSeq`, `SelectSeq`, plus TLC-style warning when combining liveness with `SYMMETRY`.
   - Partly done (2026-12-09): `tla2goose` compiles `SYMMETRY` through tier 1, with the engine's shared group and orbit fingerprint (`sym_load`, `sym_fp`), matching TLC's counts. Left: canonicalization over tier-2 slots, `VIEW`, `CONSTRAINT`, `ALIAS`.
2. **Lift 63-Variable Limit**: upgrade `u64` variable masks (`read_mask`, `prime_mask`, `g_assigned`, `umask`) to fixed `u64[2]`/`u64[4]` (128–256 state variables, zero heap allocation).
3. **Language & Ecosystem**: parameterized `INSTANCE`, higher-order operator params (`Op(F(_), x)`), pure-Goose PlusCal (`--algorithm`) → TLA+ preprocessor (`tools/tla/pcal.goose`), and **`tlc.wasm`** (`wasm32-wasi` via Phase 23 `zig cc` + `docs/design/wasm.md`) for EveryState-class browser model checking.
   - Done (2026-12-09), found on an external corpus of 94 cfgs: `THEOREM`/`LEMMA` skipped, constants of instanced modules, refinement properties `Abs!Spec`, `ENABLED` in a predicate `Init`; compiled model-value comparison and state-dependent `SUBSET`. Both modes give TLC's results on 93 of 94; the 94th is the PlusCal case of this item.
4. **Interpret, then compile past a budget (`auto`)**, written as a `#platform script` program (the first non-trivial user of `sh"..."`, `proc::spawn` and the cache): run the interpreter; past a budget of 1-5 s, generate, build with gcc (cached by the hash of the generated program and `tools/tla`) and run the compiled checker; always compile an induction check (a predicate `Init`). Measured on the corpus at 1 worker: 105-122 s, against 390 s interpreted, 330 s compiled (292 s of it builds) and 78 s for the best choice per cfg made in advance ([tla_and_embedded_dsls.md](tla_and_embedded_dsls.md) section 1). Starting the build beside the interpreter, instead of after the budget, gets closer to 78 s. Not `--fast`: TinyCC's checkers run 6-9x slower than gcc's.
5. **Compile time of generated checkers**: done (2026-12-09) for constant tables, `Init` predicates, `ENABLED` and nested disjunctions (largest build 351 s to 13 s; corpus total 1,273 s to 292 s). Left: a `Next` with many large actions still makes 20-28k lines (14-15 s with gcc); one C file per action group would let the build run in parallel.
6. **Interpreter predicate `Init` and memory with workers**: an induction check enumerates its 1.38M initial states 13x slower interpreted than compiled, on one thread; with 8 workers memory reaches 2.0-2.6 GB against 0.5-0.6 GB on one (cause not looked into yet).

### Phase 26 — Spacer k-Induction, SARIF `--verdict` + LSP Inlays, 0-Byte `sealed` Witnesses & AVX2 `gs_lut32`
1. **Z3 Spacer CHC / k-Induction (`src/z3prove.h`, `tools/tla/tla2goose.goose`)**: prove k-inductive loop invariants and non-1-inductive TLA+ transition invariants automatically (informed by `achavasse/goose`).
2. **Machine-Readable `--verdict --format=json|sarif` & LSP Live Verdict Hints (`src/main.cpp`, `src/lsp_handlers.h`)**: SARIF 2.1.0 CI output + cached Z3 contract/law inlay badges (`✓ proved`, `✓ monoid`, `⚠ kept`) in `goose lsp` (<5 ms via Z3 VC disk cache).
3. **Zero-Byte `sealed` Proof Witnesses (`src/codegen_types.h`)**: allow `struct ValidUtf8Witness { sealed _p: empty }` to erase to **0 bytes / 0 instructions** in emitted C.
4. **`--contracts-prop` Counterexample Shrinking + Compiler E-Graph Pass**: delta-shrink failing property inputs in `src/propgen.h` (aligned with PR `#455` `goose test`), and wire Z3-verified `stdlib/egraph.goose` into `@optimize_egraph` pure bitvector kernels & `tla2goose` guards.
5. **Hardware Mechanical Sympathy v2**: port `simdutf` UTF-8 validation & `vpshufb` Base64URL onto `gs_lut16`, add runtime-dispatched AVX2 32-byte `gs_lut32`/`byte_mask64` (**>4 GB/s CSV**, **>8 GB/s JSON**, **>4 GB/s HTML escape**), and add Stage-1 `checks::max_coro_frame(64)` L1-cache-line coroutine frame budget lint.
6. **`entry_sim` for the `web` platform**: the same handlers under `goose sim` with `cap.goose`'s virtual clock, seeded RNG and fault-injecting fs/net, replaying a failing seed byte for byte (the Roc-platform boundary, used for deterministic simulation instead of a host split).

---

## 4. Simplification log (what this revision removed or merged)

| Was (in a source report or the previous plan) | Now | Why |
| --- | --- | --- |
| `stdlib/script.goose` SDK (aliases, `read`/`join`/`sh` wrappers) | returning overloads in `os`/`fs`/`proc` (22) + `#platform script` (23) | one API for scripts and programs; the platform is 40 lines |
| `--script` / `#prelude script;` | `#platform script;` | the same mechanism serves `web`, `test`, `build`, `sim` |
| `#fmt"""..."""` tag | `"...${x}..."` in ordinary literals | no tag to remember; zero-cost in `print` |
| `#out"..."` / `#err"..."` (asked) | `print("...${x}")` / `eprint(...)` | `#` means compile time; a value tag would be a second `print` |
| "`#import foo;` should imply `import foo;`" | delete the redundant line | verified: `#run` programs already see `import`s |
| `Str`/`StrBuf` aliases in std | not done | the size class is the type's point; inference and interpolation remove most spellings |
| `=>`/`!` effect syntax or lint | LSP effect modifier (22) | purity inference already knows; no syntax churn |
| hot reload as its own track | part of the `web` platform (24) | the platform is the stable host Tier 2 needs |
| `--audit-policy` files for app boundaries | a platform's `check` hook | the policy travels with the platform |
| LSP stdlib AST cache (DX report, unscheduled) | Phase 22 | everyday latency; no dependency |
| upstream PR `#455` `goose test` (watched only) | `test` platform aligned with it | one runner, not two |
| `#import,file` / `#import,dir` respelling (Jai comma convention) | not done | two spellings for shipped directives; keep the comma for a new variant |

## 5. Open questions to settle before Phase 23

1. **Interpolated literal outside the format family**: always `str(...)` (allocates), or a lazy
   value that `format` consumes? `str(...)` is simpler; a lazy value saves a buffer when passed to a
   user function taking `const u8[:]`. Start with `str(...)`, measure on Fourneau.
2. **`sh` word splitting**: quotes in static text (`sh"git commit -m 'two words'"`) or none (holes
   only)? Quotes are friendlier and cost a 30-line splitter.
3. **Top-level `return n`** as the exit code (C# allows it), or `exit(n)` only? `exit` exists; skip
   `return` unless the ports want it.
4. **Platform location**: `stdlib/platform/*.goose` (namespace `platform::script`?) or top-level
   `script.goose`? Prefer the subdirectory, `#platform script` resolving there first.
