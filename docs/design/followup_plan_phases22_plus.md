# Follow-Up Roadmap (Phases 22–26): Closing Remaining Gaps, Profiling Findings & Evaluated Research

**Date**: 2026-12-09
**Branch**: `fork` (following completion of Phases 11–21 + baseline Fourneau profiling & optimization; synced with upstream `origin/master` `fb318d84`)
**Predecessors & Imported Research Reports**:
- [Next Horizon Plan (Phases 11–15)](next_horizon_plan.md)
- [Next Stage Plan (Phases 16–21): Verified Mechanical Sympathy, TLA+ Parity & Fourneau Dragrace](next_stage_plan_phases16_19.md)
- [Goose Fourneau Dragrace Suite & Profiled Comparative Benchmarks](../../bench/fourneau/README.md)
- **Research Reports (Phases 16–19)**: [Mechanical Sympathy, SIMD/SWAR & APL](research_mechanical_sympathy_simd_swar_apl.md) | [Bend2, Interaction Nets & Algebraic Laws](research_bend2_interaction_nets_laws.md)
- **New Research Reports (Evaluated Below for Phases 22–26)**:
  1. [Remaining Jai Comptime Features for Goose](research_jai_remaining_comptime.md)
  2. [Bridging Jai's Metaprogram Build System & Zig's "Build Everything on Everything"](research_jai_zig_metaprogram_build.md)
  3. [Goose Stdlib Gap Audit & Stealable Upstream Branches / Community Forks](research_stdlib_gaps_and_upstream_forks.md)

---

## 1. Honest Evaluation of the 3 New Research Reports + Baseline Profiling Findings

### 1.1 Report Evaluation Matrix (Already Shipped vs. Adopt vs. Reject)

| Report | Already Shipped on `fork` | High-ROI Adopt (0 New Keywords) | Explicitly Reject |
|---|---|---|---|
| **[1. Jai Remaining Comptime](research_jai_remaining_comptime.md)** | `checks::must_use` already exists in `stdlib/checks.goose` using `CallEdgeRow.discarded` (just dogfood across `bench/fourneau/` & `tools/tla/`). | **(a)** `@note` + 3rd binder `<N, A, Ty>` + `sizeof`/`alignof`/`offsetof` in `const for`/`const if` (~150 LOC); **(b)** `const` value params (`#bake_arguments`, ~180 LOC); **(c)** batched single-JIT `#run` + pure-const baking (~120 LOC); **(d)** struct-field & file-scope `const if` (~120 LOC); **(e)** signature `const requires` (~100 LOC) + Stage 1 `decl_layouts` (~80 LOC). | `#expand` backtick macros, mutable `#code`/`Code_Node*` AST loops, ambient thread-local `context.allocator`, always-on `_type_table`, unsafe `#no_abc`. |
| **[2. Jai + Zig Metaprogram Build](research_jai_zig_metaprogram_build.md)** | `stdlib/build.goose` content-addressed FNV-1a DAG & Stage 1–3 hooks (`#check #run`, `--audit-policy`, `--verdict`). | **(a)** `TargetSpec` + `--target <triple>` + `zig cc` cross-toolchain driver (`src/toolchain.h`, `src/build.h`, `src/packages.h`, ~180 LOC) enabling **static Linux `musl` Fourneau builds directly from Windows**!; **(b)** `TARGET_*`/`HOST_*` constants; **(c)** `stdlib/build.goose` v2 (`LazyPath`, `CompileGoose`, `CompileC`, parallel DAG, `goose do`, `Wsl`/`Podman`/`Wasmtime` runners, ~350 LOC) + Stage 1–3 hooks (~120 LOC); **(d)** optional `wasm32`/`wasm64-wasi` target. | Rebuilding LLVM/musl/mingw inside Goose; imperative non-cached build scripts; npm/Cargo SAT-solver package resolution. |
| **[3. Stdlib Gaps & Upstream Forks](research_stdlib_gaps_and_upstream_forks.md)** | Upstream `master` 8 commits (`fb318d84`: `#433`, `#467`, `#468`, `#473`, `#491`, `#499`, `cute_spirv v1.15`) and `#479` are **already merged** at `1d20afdf`. | **(a)** Cherry-pick upstream `rfc-par-for` (`distinct` `__restrict`, `chunk`/`chunk_at`, by-value captures, force-inline `simd for`, `pure extern fn`, float/`min`/`max` reductions); **(b)** Cherry-pick soundness/perf PRs (`Christian-SC26` `#492`/`#493`/`#495`/`#497`, `DanielHesslow` `#426`, `aguspiza` `#444` `.h` rebuild, `peterkmg` `#510`/`#512`, `Adiuk24` `read-file-direct` + `#501`, `haydenflinner` `#347`, `Fasky05` `#416`, `bsandham` `circular-buffer`); **(c)** Fill top stdlib gaps (`ring_buffer`, `time`, `crc32`/`lz4`/`gzip`, `os::{stat, File, signal, mmap_ro}`, `url` + HTTP client + `ws`, streaming `crypto::Sha256` + `uuid`/`hkdf`/`chacha20_poly1305`, `str_pool`, `set`, `log`); **(d)** Ponytails dedup (`ordered_dictionary` -> SwissTable `soa`, unify `ascii::eq_ci`/`parse_int`/`base64url`/`hex`). | Speculative bloat (`dispatch-enum` until evaluated vs `const for <N, V> in variants<E>`). |

### 1.2 Baseline Fourneau Profiling Findings & What They Unlock Next
Profiling `bench/fourneau/server.goose` against native C (`clang -O2`), Node.js v24, and Python 3.12 yielded immediate, measured gains AND exposed the exact next compiler/stdlib leverage points:
- **Shipped now (verified in [bench/fourneau/README.md](../../bench/fourneau/README.md))**:
  - Zero-copy `goose_hio_recv` + pre-allocated `WSAPOLLFD` (`http_io.c`), 32-byte `ConnSlot` + lazy `rem_pool` + backlog `accept()` drain (**Churn +13–45%**), hybrid SSE2/inline `html::escape` (**Templates CPU +29%**, `16.6 µs → 12.9 µs`, **3.33–3.81× C**), pre-baked `send_response_raw` (**Plaintext write 2.44×**, end-to-end **41,384 req/s = 1.09× C**), MRU `last_hit` + `memcmp` SQLite cache, and non-blocking async SQLite WAL group-commit (**Conduit Write 8c = 15,670–17,647 req/s = 1.89–2.21× C / 2.3–3.0× Node.js / 4.0–12.3× Python**).
- **Gaps exposed directly by profiling (feeding Phases 22–26)**:
  1. **Layout visibility gap**: Our original `ConnSlot` silently weighed 8,224 bytes (copied on every `accept()`!). **Stage 1 `decl_layouts` + `const assert sizeof<ConnSlot> <= 64`** (Report #1) catches cache-line regressions at compile time!
  2. **OS-conditional tuning gap**: `PRAGMA mmap_size` regressed Windows small-DB WAL reads (`7.4 µs → 10.6 µs`) while helping Linux. **Struct/file-scope `const if TARGET_OS == OS_LINUX`** (Reports #1 & #2) expresses OS-tuned hot paths cleanly with 0 runtime branches.
  3. **Aliasing & specialization gap**: Profiling showed `http::begin_response`/`end_response` (`out[p] = ...` patching) lost ~3 µs on 23.7 KB Templates due to pointer-aliasing/inlining barriers, and `server.goose` route matching still runs sequential string compares. **Upstream `rfc-par-for`'s `distinct` (`__restrict`)** (Report #3) + **`const` value params (`#bake_arguments`)** (Report #1) will eliminate both!
  4. **Cross-compilation to Linux dragrace host**: With **`zig cc` + `--target x86_64-linux-musl`** (Report #2), we can compile and verify static Linux `io_uring` Fourneau binaries straight from Windows + Podman/WSL2!

---

## 2. Integrated 5-Phase Execution Plan (Phases 22–26)

| Phase | Theme | Primary Sources | Exit Gate |
|---|---|---|---|
| **Phase 22** | **Upstream Soundness/Perf Harvest + Stdlib Production Gaps & Ponytails Consolidation** | Report #3 (`rfc-par-for`, Tier A/B PRs, stdlib gaps & dedup) | `distinct`, `chunk`, `read-file-direct`, `ring_buffer`, `time`, `os::stat`/`linear File`/`signal`, streaming `Sha256`, `str_pool`, SwissTable `ordered_dictionary`, unified `eq_ci`/`base64url`/`hex`; 0 regressions |
| **Phase 23** | **Remaining Jai Comptime 80/20 + Unified Jai/Zig `build.goose` + `zig cc` Cross-Build** | Reports #1 & #2 (`@note`/`Ty`/`sizeof` in `const for`, `const` value params, batched `#run`, struct/file `const if`, `decl_layouts`, `--target` + `zig cc`, `build.goose` v2 `LazyPath` + `goose do`) | Static `x86_64-linux-musl` + `aarch64-linux-musl` + Windows builds from one `build.goose`; 5–10× faster multi-`#run` builds; `const assert sizeof<ConnSlot> <= 64` enforced |
| **Phase 24** | **Linux `io_uring` Ring Engine, TLS 1.3→kTLS 1.3, Full H2 & Official Fourneau Submission** | Phase 21 profiling + Report #2 (`zig cc` Linux builds) | True `io_uring` provided-buffer ring + TLS 1.3→kTLS + H2 `DATA`/SSE + `Content-Encoding: gzip` + `Containerfile`; Linux `wrk`/`oha`/`h2load` numbers beating `roux`/`fourneau-zig` with `<30 MiB` RSS |
| **Phase 25** | **TLA+ Tier-2 Parity (`SYMMETRY`/`VIEW`), 128+ Vars, `wasm32-wasi` & PlusCal** | Phase 20 gaps + Report #2 (`wasm32-wasi` via `zig cc`) | Compiled Tier-2 `TwoPhase` (4 RMs + `SYMMETRY`) >5× faster than interpreter; 80-var spec passes; `tlc.wasm` runs under `wasmtime`/browser; PlusCal corpus specs pass |
| **Phase 26** | **Spacer k-Induction, SARIF `--verdict` + LSP Inlays, 0-Byte `sealed` Witnesses & AVX2 `gs_lut32`** | Phase 16–19 synergies + Report #3 (`achavasse` k-induction, `haydenflinner` NEON) | Spacer proves non-1-inductive loop/TLA+ spec; `--verdict --format=sarif` + LSP inlays; `sizeof(ValidUtf8Witness) == 0`; `simdutf` UTF-8 & `vpshufb` Base64URL >5× faster; AVX2 `csv::scan_tape` >4 GB/s; `checks::max_coro_frame(64)` |

---

## 3. Detailed Deliverables by Phase

### Phase 22 — Upstream Harvest, Core Stdlib Gaps & Ponytails Consolidation
1. **Upstream & Community PR Harvest**:
   - Cherry-pick/integrate upstream `rfc-par-for` (`distinct` call-site-verified `__restrict`, `chunk`/`chunk_at`, by-value `par for` captures, force-inline `simd for`, `pure extern fn`, tree-shaped float/`min`/`max` reductions).
   - Cherry-pick compiler/runtime soundness & perf fixes: `Christian-SC26` (`#492`, `#493`, `#495`, `#497`), `DanielHesslow` (`#426` big struct copy aliasing), `aguspiza` (`#444` rebuild package C on `.h` changes), `peterkmg` (`#510`, `#512` LTO symbols & Windows long paths), `Adiuk24` (`read-file-direct` zero-copy `read_file` + `#501` `native-find-bytes`), and `haydenflinner` (`#347` `find_all` + ARM64 NEON).
2. **Fill Top Production Stdlib Gaps**:
   - `stdlib/ring_buffer.goose` (adapted from `bsandham/goose:feat/circular-buffer` — power-of-2 ring buffer + two-slice `readable_slices` for `http_io`/SSE/BFS).
   - `stdlib/time.goose` (PR `#416` + Howard Hinnant branchless calendar: `format_iso8601`, `parse_iso8601`, `format_http_date`, `Duration`).
   - `stdlib/os.goose` + `src/runtime/runtime_os.h`: `stat(path) -> FileInfo, bool`, `on_signal` (`SIGINT`/`SIGTERM` graceful shutdown), `is_tty`, `pid`, `linear File` (`open`/`read`/`write`/`close`), and `mmap_ro`.
   - `stdlib/crypto.goose`: streaming `Sha256` (`init`/`update`/`finish`, removing the `O(msg.len)` temp allocation in `hmac_sha256`!), `uuid_v4`/`uuid_v7`, `hkdf_sha256`, and constant-time `chacha20_poly1305`.
   - `stdlib/crc32.goose` (slice-by-8 SWAR) + pure-Goose `lz4` block codec + `gzip`/`deflate` (`Content-Encoding: gzip` for Fourneau).
   - `stdlib/url.goose` + HTTP client (`http::write_request`/`parse_response`, `parse_cookie`, `mime_for_ext`) + `stdlib/ws.goose` (RFC 6455 WebSocket with SWAR 8-byte XOR mask) + `stdlib/log.goose` (`src_file()`/`src_line()`).
3. **Ponytails Consolidation**:
   - Upgrade `stdlib/ordered_dictionary.goose` to SwissTable `soa struct { tag: u8, idx: u32 }` at 87.5% load (matching `dictionary` & `string_dictionary`).
   - Extract `stdlib/str_pool.goose` (replaces 5 duplicate string arenas across `tla`/`build`/`sim`/`http`) and ergonomic `stdlib/set.goose`.
   - Deduplicate `ascii::eq_ci` (3 copies), `std::parse_int` (4 copies), `base64url` (parameterize `stdlib/base64.goose` AVX2/AVX-512 SIMD), and `hex::encode`/`decode` (backed by `gs_lut16`).
   - Dogfood `checks::must_use()` across `bench/fourneau/` and `tools/tla/`.

### Phase 23 — Remaining Jai Comptime 80/20 + Unified Jai/Zig `build.goose` (`zig cc`)
1. **Jai Comptime 80/20 (~650 LOC total, 0 new keywords)**:
   - Bridge `@note` + 3rd binder `<N, A, Ty>` + `sizeof<T>`/`alignof<T>`/`offsetof<T, A>` into `const for`/`const if` (`src/typecheck_expansion.h`).
   - `const` value parameters (`#bake_arguments`, `fn parse_csv<const SEP: u8>(...)`, `src/typecheck_calls.h`) — specialize & fold constants before BCE/Z3/`simd fn` (accelerate CSV delimiters, HTTP route literals, `ByteSet` masks, TLA+ `idbits`).
   - Batched single-JIT `#run` value compilation + automatic pure-const baking (`const X = pure_fn(lit)`, `src/comptime.h`) for 5–10× faster multi-LUT builds.
   - Struct-field & file-scope `const if` (`TARGET_OS`, `TARGET_ARCH`, `TARGET_PTR_BITS`, `BUILD_DEBUG`) + signature-level `const requires` (`#modify` lite) + Stage 1 `decl_layouts` table (automated cache-line/padding/C-ABI lints, e.g., `sizeof<ConnSlot> <= 64`).
2. **Zig + Jai Unified Build System (~790 LOC total)**:
   - **`TargetSpec` + `--target <triple>` + `zig cc` driver** (`src/toolchain.h`, `src/build.h`, `src/packages.h`): multi-token `cc_argv`, target-keyed `tc.id` cache, decouple `LoadSidecar`/`SystemLibs`/`CFlags` from `#ifdef _WIN32`.
   - **`stdlib/build.goose` v2 + `goose do [step]`**: `LazyPath`, `CompileGoose`, `CompileC` (replacing CMake/Make for C packages like `sqlite3.c`/`http_io`), transitive input hashing, parallel worker execution, `Wsl`/`Podman`/`Qemu`/`Wasmtime` target runners, and declarative Stage 1–3 hooks (`--check`, `--audit-policy`, `--contracts=prove`, `--verdict`, generated OpenAPI/SQL artifacts).
   - Optional package content-hash pinning (`import foo from "owner/repo@v1#sha256:..."` / `goose.hashes`).

### Phase 24 — Linux `io_uring` Ring Engine, TLS 1.3 → kTLS 1.3 & Official Fourneau Dragrace Submission
1. **True `io_uring` SQE/CQE Loop (`packages/http_io/src/http_io.c`)**: multishot `IORING_OP_ACCEPT`, provided buffer rings (`IORING_REGISTER_PBUF_RING`), fixed file table (`IORING_REGISTER_FILES`), and `IORING_OP_SEND_ZC` on Linux 5.19+ (keeping `epoll`/`WSAPoll` fallbacks).
2. **TLS 1.3 Handshake → `kTLS` 1.3 Handoff**: minimal OpenSSL/wolfSSL TLS 1.3 handshake + ALPN (`h2`/`http/1.1`) + session ticket reuse handing AES-128-GCM TX/RX keys to `http_io::enable_ktls`, plus pure-Goose ACME HTTP-01 flow.
3. **Full HTTP/2 & Compression Parity in `bench/fourneau/server.goose`**: wire `H2_DATA` stream buffering + `http::H2Conn` `WINDOW_UPDATE` for `POST /echo` & `POST /api/articles`, multiplexed HTTP/2 SSE/Datastar, `distinct` + `const` route baking, and `Content-Encoding: gzip`.
4. **Linux / Podman / `zig cc` Reproducible Dragrace Kit**: add `bench/fourneau/Containerfile` and `build.goose` cross-building static `x86_64-linux-musl` + running `wrk`/`oha`/`h2load`, publishing official Linux multi-core numbers in `bench/fourneau/README.md`.

### Phase 25 — TLA+ Tier-2 Parity (`SYMMETRY`/`VIEW`), 128+ Variables, `wasm32-wasi` & PlusCal
1. **Compiled Tier-2 `SYMMETRY`, `VIEW`, `CONSTRAINT` & `ALIAS` (`tools/tla/tla2goose.goose`)**: emit specialized symmetry canonicalization over Tier-2 raw/mask slots + Tier-2 `N_POW`, `Bags`, `SortSeq`, `SelectSeq`, plus TLC-style warning when combining liveness with `SYMMETRY`.
   - Partly done (2026-12-09): `tla2goose` compiles `SYMMETRY` through tier 1, with the engine's shared group and orbit fingerprint (`sym_load`, `sym_fp`), matching TLC's counts. Left: canonicalization over tier-2 slots, `VIEW`, `CONSTRAINT`, `ALIAS`.
2. **Lift 63-Variable Limit**: upgrade `u64` variable masks (`read_mask`, `prime_mask`, `g_assigned`, `umask`) to fixed `u64[2]`/`u64[4]` (128–256 state variables, zero heap allocation).
3. **Language & Ecosystem**: parameterized `INSTANCE`, higher-order operator params (`Op(F(_), x)`), pure-Goose PlusCal (`--algorithm`) → TLA+ preprocessor (`tools/tla/pcal.goose`), and **`tlc.wasm`** (`wasm32-wasi` via Phase 23 `zig cc` + `docs/design/wasm.md`) for EveryState-class browser model checking.
   - Done (2026-12-09), found on an external corpus of 94 cfgs: `THEOREM`/`LEMMA` skipped, constants of instanced modules, refinement properties `Abs!Spec`, `ENABLED` in a predicate `Init`; compiled model-value comparison and state-dependent `SUBSET`. Both modes give TLC's results on 93 of 94; the 94th is the PlusCal case of this item.
4. **Interpret, then compile past a budget (`auto`)**: run the interpreter; past a budget of 1-5 s, generate, build with gcc (cached by the hash of the generated program and `tools/tla`) and run the compiled checker; always compile an induction check (a predicate `Init`). Measured on the corpus at 1 worker: 105-122 s, against 390 s interpreted, 330 s compiled (292 s of it builds) and 78 s for the best choice per cfg made in advance ([tla_and_embedded_dsls.md](tla_and_embedded_dsls.md) section 1). Starting the build beside the interpreter, instead of after the budget, gets closer to 78 s. Not `--fast`: TinyCC's checkers run 6-9x slower than gcc's.
5. **Compile time of generated checkers**: done (2026-12-09) for constant tables, `Init` predicates, `ENABLED` and nested disjunctions (largest build 351 s to 13 s; corpus total 1,273 s to 292 s). Left: a `Next` with many large actions still makes 20-28k lines (14-15 s with gcc); one C file per action group would let the build run in parallel.
6. **Interpreter predicate `Init` and memory with workers**: an induction check enumerates its 1.38M initial states 13x slower interpreted than compiled, on one thread; with 8 workers memory reaches 2.0-2.6 GB against 0.5-0.6 GB on one (cause not looked into yet).

### Phase 26 — Spacer k-Induction, SARIF `--verdict` + LSP Inlays, 0-Byte `sealed` Witnesses & AVX2 `gs_lut32`
1. **Z3 Spacer CHC / k-Induction (`src/z3prove.h`, `tools/tla/tla2goose.goose`)**: prove k-inductive loop invariants and non-1-inductive TLA+ transition invariants automatically (informed by `achavasse/goose`).
2. **Machine-Readable `--verdict --format=json|sarif` & LSP Live Verdict Hints (`src/main.cpp`, `src/lsp_handlers.h`)**: SARIF 2.1.0 CI output + cached Z3 contract/law inlay badges (`✓ proved`, `✓ monoid`, `⚠ kept`) in `goose lsp` (<5 ms via Z3 VC disk cache).
3. **Zero-Byte `sealed` Proof Witnesses (`src/codegen_types.h`)**: allow `struct ValidUtf8Witness { sealed _p: empty }` to erase to **0 bytes / 0 instructions** in emitted C.
4. **`--contracts-prop` Counterexample Shrinking + Compiler E-Graph Pass**: delta-shrink failing property inputs in `src/propgen.h` (aligned with PR `#455` `goose test`), and wire Z3-verified `stdlib/egraph.goose` into `@optimize_egraph` pure bitvector kernels & `tla2goose` guards.
5. **Hardware Mechanical Sympathy v2**: port `simdutf` UTF-8 validation & `vpshufb` Base64URL onto `gs_lut16`, add runtime-dispatched AVX2 32-byte `gs_lut32`/`byte_mask64` (**>4 GB/s CSV**, **>8 GB/s JSON**, **>4 GB/s HTML escape**), and add Stage-1 `checks::max_coro_frame(64)` L1-cache-line coroutine frame budget lint.

---

## 4. Execution Discipline (Unchanged)
- **0 new reserved keywords** across all of Phases 22–26.
- **Mandatory 3-round Ponytails review** (`.agents/skills/ponytails/SKILL.md`) before committing each phase.
- **100% tree-sitter parity** (`python tree-sitter/build.py --check`) and **zero regressions** across `tla_ci`, `tla_examples_verify`, `phase14..21`, `format.py`, and `lsp_protocol.py`.
