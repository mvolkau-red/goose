# Follow-Up Roadmap (Phase 0 + Phases 22–26): Compiler Fixes, Fast-Path Defaults, Shared Foundations & Platforms

**Date**: 2026-12-10 (added Phase 0 from semantic-compression discoveries & Lemire/mechanical-sympathy audit; deduplicated Phases 22–26).
**Branch**: `fork` (Phase 0 + Phases 11–21 + 3-round semantic compression complete; synced with upstream `origin/master` `53f6ea2a`).
**Predecessors**: [Phases 11–15](next_horizon_plan.md) | [Phases 16–21](next_stage_plan_phases16_19.md) | [Fourneau dragrace](../../bench/fourneau/README.md)
**Sources evaluated here**:
1. [Remaining Jai comptime features](research_jai_remaining_comptime.md)
2. [Jai metaprogram build + Zig cross-build](research_jai_zig_metaprogram_build.md)
3. [Stdlib gaps & upstream forks](research_stdlib_gaps_and_upstream_forks.md)
4. [DX, hot reload, effects, dragrace compactness & scripting](research_dx_usability_hotreload_effects_scripting.md) (reviewed 2026-12-09, see its header)
5. [Platforms](platforms.md): the design this plan is built around (`#platform`, top-level statements, interpolation, `sh"..."`)
6. [Pluggable compile-time syntax (`#syntax`)](research_pluggable_syntax_hooks.md): Stage -1 `#syntax jai(braces|indent)` + `#syntax default` sections, Volar `SpanMap` LSP & `goose desugar` (deferred to post-platforms experimental track after Phases 23–24)
7. [SoA Parser/AST, V-Style Fast-Build Steals, Direct Native Backend & 1M LOC/sec Target](research_soa_parser_direct_backend.md): Wave 1 shortcuts in Phase 22 (`--fast` skips BCE, `Lexer` fast-path, `Ast` bump arena); Wave 2 V steals in Phase 23 `build` toolchain (single-TU `TCC_OUTPUT_EXE` cold `--fast` + in-process TCC link, parallel shard C CodeGen, CLI leak-on-exit); Wave 3 full SoA frontend, packed 32-bit `TypeId`, parallel body typecheck & SoA MIR → TPDE / structured native backend deferred to the **Next Big Stage (Post-Phase-26 / Phase 27+)** while staying in C++20
8. [Value-Semantic & Alternative Memory-Safe Languages (Hylo, Vale, Swift 6+, Mojo, FBIP, OxCaml)](research_value_semantic_languages.md): zero-compiler-cost idioms & targeted wins visible immediately in Phases 22–26 (Hylo projection-lens HOFs on maps/pools, Vale Higher RAII protocol transitions on `linear`+`sealed`, wiring Phase 22's `distinct` no-alias facts into Z3/BCE, and auditing slice-view ergonomics); type-system additions (Vale `freeze(pool)` immutable region borrowing, Swift `~Escapable` / OxCaml `local` non-escaping view structs, Hylo `set` / `yielded` subscripts, linear coroutine frames `cancel(f)`) deferred for evaluation in **Post-Phase-26 / Phase 27+**
9. [Unified `#` Comptime Control-Flow Syntax (`#if`, `#for`, `#assert`, `#requires`)](research_hash_comptime_syntax.md): core parallel `#` syntax unifying all compile-time control flow with `#run`/`#platform`/`#syntax` (`const` reserved strictly for immutability & const values); scheduled as **Phase 24.0** (~80 LOC parser/formatter/tree-sitter, parallel alias keeping 100% upstream compatibility) with dogfooding in Phases 24–26 and convergence/cleanup evaluation in **Phase 27+**
10. [GPU Compute & Heterogeneous Formalization (Vx, Bend2, Mojo & Goose)](research_gpu_vx_bend2_mojo.md): comparative synthesis of Vx (typed memory placement, capacity admission, seam contracts), Bend2 (`BendRT` C/CUDA/Metal pivot, `LAWS`, monoid confluence, 0-byte erased proofs, `--verdict`), and Mojo (`DeviceContext`, `TileTensor`, comptime specialization) mapped onto Goose's `soa struct`, `u32 in a`, `par for` + `abortfree` Z3 bounds proofs, `linear` DMA seam tokens, `gfx` (`embed_shader` / `cute_spirv`), and zero-SDK `dlopen` PTX (`nvcuda.dll` / `libcuda.so.1`, verified live on local GTX 1050 Ti `sm_61` on Windows & WSL2); sequenced as the **Post-Phase-26 (Phase 27+) GPU Track (Stages G1–G3)**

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
- **Mandatory 3-round Ponytails review** (`.agents/skills/ponytails/SKILL.md`), **100% tree-sitter parity**
  (`python tree-sitter/build.py --check`), **0 regressions** across
  `tla_ci`, `tla_examples_verify`, `phase14..21`, `format.py`, `lsp_protocol.py`.

## 1. What each source contributes

| Source | Already on `fork` | Adopt (where) | Reject / superseded |
| --- | --- | --- | --- |
| 1. Jai comptime | `checks::must_use` (`stdlib/checks.goose`, on `CallEdgeRow.discarded`), `const for`/`const if` in statements, `@note`, `#run` values | `@note`/`Ty`/`sizeof` in `const for`; `const` value params; batched `#run`; file/struct `const if` + `TARGET_*`; `decl_layouts` (Phase 23) | `#expand` backtick macros, mutable `#code`/`Code_Node*` AST loops, ambient thread-local `context.allocator`, always-on `_type_table`, unsafe `#no_abc` |
| 2. Jai/Zig build | `stdlib/build.goose` content-addressed DAG; Stage 1–3 hooks | `--target` + `zig cc`; `TARGET_*`/`HOST_*`; `build.goose` v2 + `goose do` **as the `build` platform** (Phase 23); optional `wasm32`/`wasm64-wasi` target (`tlc.wasm`, Phase 25) | rebuilding LLVM/musl in Goose; SAT package resolution |
| 3. Stdlib gaps | upstream `master` (`53f6ea2a`: `#433`, `#443`, `#444`, `#467`, `#468`, `#473`, `#475`, `#476`, `#478`, `#479`, `#481`, `#491`, `#492`, `#493`, `#497`, `#499`, `#505`, `#511`, `#512`, `#515`, `#516`, `defer_shrink_exits`, `coro_namespaces`, `cute_spirv v1.15`) | `rfc-par-for`, remaining soundness/perf PRs (`#495`, `#426`, `#510`, `read-file-direct`, `#501`, `#347`), stdlib gaps (`Fasky05` `#416` time, `bsandham` circular buffer), dedup (Phase 22) | `dispatch-enum` until evaluated against `const for <N, V> in variants<E>` |
| 4. DX report | `goose run --cache` (4 ms warm, measured), `goose dev` (blocking), `purity.h`, `fs::glob`, `cli::parse<T>` | `goose dev` Tier 1, LSP AST cache, LSP effect modifier, `#run` init order (Phase 22); Fourneau loop as `web` platform, hot swap (Phase 24) | script SDK and `--script` (→ platforms); `#fmt` tag (→ plain interpolation); `#import`+`import` "paper-cut" (not one: delete the line); `Str` aliases; `=>`/`!` syntax |
| 5. Platforms | — | `#platform` + `script`/`test`/`build` (Phase 23), `web` (Phase 24), `entry_sim` (Phase 26) | `#script`, `#out"..."`/`#err"..."`, `#import,file` respelling (platforms.md 9) |
| 6. Pluggable `#syntax` | `ReadLineMap` (`//#line`), Stage 0 `#run`, `tag"""..."""` | Post-platforms experimental track (after 23–24): Stage -1 col-0 `#syntax` / `#syntax default`, `SpanMap` + LSP semantic tokens, `goose desugar`, `stdlib/syntax/` SDK + `#syntax jai(braces\|indent)` (outside core `stdlib/`) | Modifying `src/parser.h`, mid-expression syntax switching, `#syntax` in core `stdlib/`, TLA+-as-syntax, extension-mapped imports (deferred), Gherkin BDD (separate track) |
| 7. SoA Parser, V Steals & Direct Backend | vendored `libtcc` (`--fast` 15.9 ms/shard), reachability-only specialization, `tc.ldflag` (`lld`/`mold`), 100k-LOC benchmark | **Phase 22 (in flight, ~150 LOC):** `--fast` implies `--no-bce` (-200 ms/100k LOC), `Lexer` fast-path, `Ast` bump arena. **Phase 23 (`build` toolchain, ~250 LOC — V steals):** single-TU `TCC_OUTPUT_EXE` cold `--fast` + in-process TCC link (-850 ms), parallel per-file shard C CodeGen, CLI leak-on-exit (100k LOC cold `--fast` ≤ 750 ms). **Next Big Stage (Phase 27+):** flat-token SWAR lexer, 16B SoA AST + packed 32-bit `TypeId` + pass side tables, parallel body typecheck, SoA MIR → TPDE / structured x86-64 & ARM64 backend (1M LOC/s cold debug) | Rewriting the Goose compiler out of C++20 into Zig/Rust; weakening lifetime/provenance checks to chase V's `CHECK` time; ad-hoc AST-to-bytes `v/gen/native` backend bypassing MIR |
| 8. Value-Semantic Languages (Hylo, Vale, Swift, OxCaml, FBIP) | value semantics, second-class root-tracked borrows, destination-stack NRVO, `linear` + `sealed` (Higher RAII), `T&<u32 in pool>`, `distinct` (Phase 22) | **Immediate wins visible in Phases 22–26 (0–120 LOC):** Hylo projection-lens HOF idiom (`with_entry`/`update` on maps/pools), Vale Higher RAII protocol transitions (`Tx`, `ResponsePort`, Phase 26 0-byte witnesses), feeding Phase 22 `distinct` no-alias facts into `z3prove.h`/`bce.h`, and tracking slice-view friction during `web`/`build`/`script` dogfooding. **Evaluate in Phase 27+:** Vale immutable region borrowing (`freeze(pool)`), Swift `~Escapable` / OxCaml `local` non-escaping view structs, Hylo `set` / `yielded` subscripts, linear coroutine frames (`cancel(f)`) | Universal generational refs (fat pointers + runtime check tax); Perceus/FBIP/ARC/CoW refcounting (Goose has no heap/RC); global Rust `'a` lifetimes or mandatory global exclusivity; implicit C++/Rust `Drop` destructors |
| 9. Unified `#` Comptime Syntax | `#run`, `#insert #run`, `#check #run`, `#platform`, `const if`/`const for`/`const assert`/`const requires` | **Phase 24.0 (~80 LOC, core parser):** parallel `#if` / `else [if \| #if]`, `#for`, `#assert` (stmt + file scope), `#requires` + optional `#insert`/`#check` shorthand (`tree-sitter` + `format.h`), dogfooded across Phases 24–26. **Phase 27+:** converge via `goose fix --codemod` and evaluate dropping legacy `const` control-flow aliases | Moving `#if`/`#for` into Stage -1 `#syntax` (core `stdlib/` needs them); replacing value/type `const` (`const u8[:]`, `<const N: i64>`) or adding `#` to bare `sizeof<T>`/`same<A,B>` |
| 10. GPU Compute (Vx, Bend2, Mojo) | `gfx` SDL3 compute + `embed_shader` (`cute_spirv`), `par for`/`distinct`/`reduce`, `soa struct`, `u32 in a`, `linear`+`sealed`, Z3 prover, `tools/tla/`, local GTX 1050 Ti (`sm_61`, CUDA 12.0 + Vulkan 1.3 + WSL2 Clang 21 PTX verified) | **Post-Phase-26 / Phase 27+ GPU Track (Stages G1–G3):** G1 `stdlib/gpu.goose` (`DeviceContext`, `linear GpuBuf`/`PendingCopy` seam tokens, `TileView`, `gfx` Vulkan + zero-SDK `dlopen` `libcuda` PTX + `gpu_stream.tla`); G2 proven `abortfree` `par for`/`@gpu_kernel` → GLSL/PTX over `soa struct` + `u32 in a` + CPU/GPU differential twins; G3 `SharedTile<T, N>` (`#assert` SMEM admission) + `workgroup_barrier()` + Z3 monoid-confluent `gpu reduce` + `tools/tla/` GPU frontier hashing | MLIR/LLVM 22 dependency; dynamic HVM interaction nets; Vx `fleet/` topology solver & custom SMT solver; disabling runtime bounds by default; dependent-type proof scripts |

### Profiling findings that set priorities (from Phase 21)

Shipped in the Phase 21 profiling pass ([bench/fourneau/README.md](../../bench/fourneau/README.md)):
zero-copy `goose_hio_recv` + direct `WSAPOLLFD` slot table, compact `ConnSlot` + lazy `rem_pool` +
per-connection `bitmap_pool<HpackTable>` + backlog `accept()` drain, hybrid SSE2/inline `html::escape`
(Templates 23.7 KB: **25,714 req/s = 2.41x fair C**), pre-baked `send_response_raw` (Plaintext
**42,850 req/s = 1.00x C**, SSE **41,744 req/s = 1.16x C**), stack `sbuf[512]` + MRU `memcmp` SQLite
statement cache (Conduit Read **26,533 req/s = 1.17x C**), and async SQLite WAL group commit (Conduit
Write 8c **29,904 req/s = 6.11x C / 5.88x Node.js / 21.3x Python**). What it exposed:

1. **Layout visibility**: `ConnSlot` silently weighed 8,224 bytes → `decl_layouts` + `const assert sizeof<ConnSlot> <= 64` (Phase 23).
2. **OS-conditional tuning**: `PRAGMA mmap_size` helped Linux but regressed Windows small-DB WAL reads (7.4 µs → 10.6 µs) → file/struct `const if TARGET_OS == OS_LINUX` (Phase 23).
3. **Aliasing & specialization**: `http::begin_response`/`end_response` patching (`out[p] = ...`) lost ~3 µs on the 23.7 KB Templates page behind aliasing/inlining barriers, and routes are matched by sequential string compares → `distinct` (Phase 22) + `const` value params (Phase 23) + routes baked by the `web` platform's entry (Phase 24).
4. **Linux dragrace host**: `zig cc --target x86_64-linux-musl` from Windows (Phase 23, used in 24).
5. **Compactness** (DX report): `server.goose` is ~570 lines because the app owns the event loop → the `web` platform owns it (Phase 24).

---

## 2. How the phases depend on each other

```mermaid
flowchart LR
    P0["Phase 0: compiler fixes, unity/WSL2 checks &<br/>fast-path defaults (Lemire/Sep/SwissTable/SWAR)"]
    P22["Phase 22: shared foundations<br/>returning os/fs/proc APIs, proc::spawn, eprint,<br/>comma imports, goose dev Tier 1, LSP cache,<br/>WSL2 fourneau-zig baseline"]
    P23["Phase 23: comptime + language surface<br/>batched #35;run, const for Ty/@note, const if, TARGET_*<br/>interpolation, tag#quot;...#quot;, sh#quot;...#quot;, top-level statements,<br/>? forms and error mapping, #35;platform: script, test, build (+ zig cc)"]
    P24["Phase 24: web platform<br/>Fourneau loop as platform, routes by @note,<br/>goose dev host + hot swap, io_uring, TLS, H2"]
    P25["Phase 25: TLA+<br/>auto driver as a script program, tier 2,<br/>PlusCal, wasm"]
    P26["Phase 26: verification & tooling<br/>Spacer, SARIF, sealed witnesses,<br/>entry_sim, AVX2 gs_lut32"]
    P27["Next Big Stage (Phase 27+):<br/>SoA parser/AST, parallel typecheck,<br/>SoA MIR + direct native backend (1M LOC/s);<br/>GPU Track G1-G3 (stdlib/gpu, abortfree GLSL/PTX, SharedTile + Z3 reduce);<br/>evaluate Vale freeze(pool), local views, Hylo set/yielded, linear coro"]
    P0 --> P22 --> P23 --> P24
    P23 --> P25
    P24 --> P26
    P23 --> P26
    P26 -.-> P27
```

| Phase | Theme | Exit gate (measured) | Dogfood gate |
| --- | --- | --- | --- |
| **0 (DONE)** | Discovered compiler bugs, unity/WSL2 confirmations & fast-path parsing defaults | Struct-typedef shadowing & `soa struct`/`dictionary` cross-thread/mailbox bugs fixed (`phase0_verify` 28/28 JIT+AOT on Windows & WSL2); `-DGOOSE_UNITY_BUILD=ON` & WSL2 Ubuntu 26.04 Linux `epoll+ktls`/Fourneau/`tla_ci` confirmed; measured speedups: `valid_utf8` 7.0x (6.6 GB/s), `base64_url` 3.55x (0 temp allocs), `parse_uint` 2.53x, `csv_scan_tape` 2.07x (3.1 GB/s), `ordered_dictionary` 5B/slot SwissTable; 0 regressions | `tools/tla/engine.goose`, `stdlib/cap.goose`, `bench/fourneau/`, and `stdlib/` tests exercise every fixed path & fast default |
| **22** | Upstream harvest, returning APIs, quick DX wins & real `fourneau-zig` WSL2 baseline | `distinct`, `chunk`, `read-file-direct`, `ring_buffer`, `time`, `os::stat`/`linear File`/`signal`, streaming `Sha256`, `str_pool` land with 0 regressions; LSP edit-check < 30 ms on `bench/fourneau` (baseline to measure; estimated 150–400 ms); `goose dev` restarts a server in < 150 ms; reproducible WSL2 comparison against actual `fourneau-zig` (`Eldhus/fourneau`, 4-core `taskset` matching `premium-4` workloads) published in `bench/fourneau/README.md` | `tools/tla`, `stdlib/build.goose` and tests use the returning forms; `bench/fourneau/run_compare.py` ported (needs only `spawn`) and drives real `fourneau-zig` |
| **23** | Comptime 80/20, language surface, `#platform` (`script`, `test`, `build`), `zig cc` & V `--fast` steals | static `x86_64-linux-musl` + `aarch64-linux-musl` + Windows builds from one `build.goose`; 5–10x faster multi-`#run` builds; `const assert sizeof<ConnSlot> <= 64` enforced; cold script ≤ 60 ms, warm ≤ 5 ms; 96k-LOC cold `--fast` ≤ 750 ms (vs 1,919 ms baseline); `print("a ${x}")` = same C as `print("a ", x)`; an unused interpolated literal with pure holes emits no C, and a type error in its hole is still reported | 5 Python scripts ported, each ≤ 1.2x the Python's lines; packages' C built by the `build` platform |
| **24** | `web` platform, Fourneau, dev loop, Linux engine | `io_uring` provided-buffer ring + TLS 1.3→kTLS + H2 `DATA`/SSE + `gzip` + `Containerfile`; full `?class=premium-4&protocol=tls` WSL2/Linux run against actual `fourneau-zig`/`roux` (H2+TLS & H1.1+TLS) beating them with < 30 MiB RSS; `server.goose` ≤ 150 lines at ≥ today's req/s; reload without dropping SSE clients | Fourneau and `samples/conduit` on the `web` platform |
| **25** | TLA+ tier-2 parity, 128+ variables, `wasm32-wasi`, PlusCal, `auto` | compiled tier-2 `TwoPhase` (4 RMs + `SYMMETRY`) > 5x faster than the interpreter; an 80-variable spec passes; `tlc.wasm` runs under `wasmtime`/browser; PlusCal corpus specs pass; external corpus 94/94 | auto driver written as a `script` program |
| **26** | Spacer, SARIF + LSP inlays, 0-byte `sealed` witnesses, AVX2 `gs_lut32`, `entry_sim` | Spacer proves a non-1-inductive loop/TLA+ spec; `--verdict --format=sarif` + LSP inlays; `sizeof(ValidUtf8Witness) == 0`; AVX2 32-byte `gs_lut32`/`byte_mask64` pushes `csv::scan_tape` > 4 GB/s & JSON > 8 GB/s; `checks::max_coro_frame(64)`; a failing `web` seed replays byte for byte | `--verdict --format=sarif` in this repo's CI |

---

## 3. Phases

### Phase 0 — Discovered Compiler Fixes, Build/WSL2 Confirmations & Fast-Path Parsing Defaults (DONE)

Immediate hardening and mechanical-sympathy pass covering every bug, deferred confirmation, and sub-par parser/hot-path found during the semantic-compression audit and research review (`docs/design/research_mechanical_sympathy_simd_swar_apl.md`):

#### 0A. Discovered Compiler Bugs & Build/Platform Confirmations
1. **C struct typedef vs. local-variable shadowing (`src/codegen.h`, `src/codegen_frames.h`, `src/codegen_types.h`)**:
   - *Root cause:* `NameCT` allocates global typedef names via `Unique(m)` checking only `used`, while `Unique2` records locals only in per-function `fnused`; lazy first-use of an un-namespaced struct (`struct rng` -> `typedef struct rng_g rng_g;`) after a local `var rng` (or self-typed `var rng = rng { ... }`) collides in C.
   - *Fix:* Track `allfnused` across functions, check `!used.count(s) && !allfnused.count(s)` in `Unique`, and emit extern C-ABI types right after `EmitGlobalDecls()` so extern struct names (`Input_g`, `Result_g`) stay un-suffixed (`test/phase0_verify.goose`, `test/extern_types.py`).
2. **`soa struct` / `dictionary` across `thread_fn` globals, thread args & mailboxes (`src/codegen.h`, `src/codegen_soa.h`, `src/codegen_builtins.h`)**:
   - *Root cause:* `EmitRzImage`, `EmitThreadSpawn`, `EmitThreadThunk`, and `B_QGET`/`B_QPOLL`/`B_MGET`/`B_MPOLL` flat-copied `col[0]` without calling `gs_cols_place` or packing/unpacking per-column bytes — causing worker access to `ColPtr(base, 1)` to read 8 bytes below the virtual region (`tools/tla/engine.goose` `xlat` hang).
   - *Fix:* Added `EmitColsPack` / `EmitColsUnpack` column-major wire serialization (including `reusable` freelist & direct-return `hdr.empty()` paths) and wired them into all 4 paths; verified with global, arg, `mput`/`mget`, and `mpoll` SoA + `dictionary` regression tests.
3. **Unity build, header hygiene, cold abort outlining & WSL2 Linux confirmation**:
   - Changed `MakeSnippetParser` / `WrapFnExits` (`src/parser.h`) from `static` -> `inline`, guarded `#ifdef _WIN32` retry variable in `src/utils.h`, and verified `-DGOOSE_UNITY_BUILD=ON` builds with zero C++ warnings and passes tests on WSL Ubuntu 26.04.
   - Wrapped capacity-abort check (`src/codegen_nodes.h`) in `GS_UNLIKELY(...)` (`GS_NORETURN` in `src/runtime/runtime.h` already attaches `cold, noinline` to `gs_abort`).
   - Added `defined(SOL_TLS) && defined(TCP_ULP) && defined(TLS_1_3_VERSION)` guard in `packages/http_io/src/http_io.c` and confirmed Linux `epoll+ktls` (`phase14_verify` 39/39), `fourneau_server`, `goose_lsp_test`, and `tla_ci` (17/17) on **WSL Ubuntu 26.04**.

#### 0B. Replace Sub-Par Parsers & Hot Paths with Fastest Available Defaults
1. **Numbers & Float Parsing (`stdlib/std.goose`, `stdlib/json.goose`)**:
   - `float_text::eisel_lemire`: replaced `libm` `ldexp` call with `gs_f64_from_bits` bit assembly.
   - `std::parse_uint` / `std::parse_int` (shared `parse_dec_u64`), `std::parse_flt`, and `json::scan_number` fractional loop: SWAR 8-digit fast paths (`parse_uint` **81 -> 32 ms, 2.53x**; `parse_int` **9 -> 7 ms**; `parse_flt` **11 -> 9 ms**).
   - `std::format_uint` base-16 (hit on every HTTP/SSE chunk header): bitmask/shift + hex LUT fast path.
2. **Single-Pass Zero-Alloc Base64URL (`stdlib/base64.goose`)**:
   - Replaced 2-pass `encode_url` and temp-allocating `decode_url` with single-pass `simd fn encode_url` / `simd fn decode_url` with RFC 4648 §3.5 canonical trailing-bit validation (**71 -> 20 ms, 3.55x**, 0 temp allocs).
3. **CSV (`nietras/Sep` fast paths, `stdlib/csv.goose`, `stdlib/swar.goose`)**:
   - `each_record`: persistent 64B `byte_mask64` block window across short unquoted fields (**3 -> 1–2 ms**).
   - `scan_tape`: shared inline `swar::mask64_byte` (4x `match_byte16`) + pre-reserve `popcount(d)` + direct writes (**1,498 -> 3,095 MB/s, 2.07x**); `format_field` uses `find_byte` loop.
4. **JSON & DUST (`stdlib/json.goose`, `stdlib/dust.goose`)**:
   - `json::skip_space`: `text[p] > ' '` fast path + 8-byte SWAR whitespace skip; `load_le32` literal checks (`true`/`null`/`alse`); added 64B Stage-1 `json::scan_structural` wiring `swar::odd_backslash_mask` + `swar::prefix_xor64` + `swar::mask64_byte`.
   - `dust`: guarded single `json::scan_number` parse per bare number + 8-byte SWAR delimiter scanning in `word_end`/`bare_word` (**11 -> 9 ms**).
5. **UTF-8 Validation, Byte Search, Case Conversion & Radix Sort (`src/runtime/runtime_os.h`, `stdlib/std.goose`)**:
   - `valid_utf8`: C runtime Keiser–Lemire 3-table SIMD (`gs_valid_utf8`, SSSE3 `pshufb` / NEON `vqtbl1q_u8` + 16B ASCII skip + scalar fallback) (**943 -> 6,597 MB/s, 7.0x** on mixed CJK/emoji/UTF-8).
   - `find(const u8[:], const u8[:])` -> SIMD `find_bytes` with last-byte filter; added 16B SIMD `rfind_byte` / `rfind(const u8[:], const u8[:])`.
   - `to_lower` / `to_upper`: upgraded to `simd fn`; `radix_sort`: `u32[2048]` histogram counts + signed `radix_sort_i32` / `radix_sort_i64`.
6. **Collections & Web/Crypto/Bit Hot Paths**:
   - `stdlib/ordered_dictionary.goose`: upgraded from 8 B/slot AoS scalar linear probe (66.7% load) to 5 B/slot `soa struct od_meta { tag: u8, idx: u32 }` SwissTable with 16-wide `match_byte16` at 87.5% load + lazy `hashes` for `get_or_insert_hashed`.
   - `stdlib/http.goose`: `load_le32` + `byte_swap` in `h2_read_frame`, zero-alloc direct-into-`out_buf` `hpack_decode_block`, `copy_from` in `hpack_dyn_add`, 2-digit `pairs` LUT in `hpack_encode_dec_str`, slice-compare `match_route`, and `soa struct H2Stream` in `H2Conn`.
   - `stdlib/crypto.goose`: 8-byte SWAR constant-time `ct_eq`, direct-write `to_hex`, 43B fast length check in `jwt_verify_hs256`.
   - `stdlib/bits.goose`: pre-resized direct-write `where` + `u8` specialization of `compress`.
   - `stdlib/html.goose` (8-byte SWAR for 8..15B spans in `escape`), `stdlib/binary.goose` (single-`append` stack-batched `write_u16/u32/u64{le,be}`), `stdlib/sse.goose` (flat 64-bit `live_bits` `ctz` `Hub`), `stdlib/sql.goose` (`find_byte` in `has_semicolon_injection` & `next_tok`).

### Phase 22 — Upstream harvest, returning APIs, quick DX wins, WSL2 `fourneau-zig` baseline ✅ DONE (3-round `/ponytails` CONVERGED)

1. **✅ Upstream & community harvest**:
   - Merged 20 upstream commits (`fb318d84..53f6ea2a`, commit `a6e80d87`): `#481` LSP editing/formatting, `#443` const hover, `#444` package C header depfiles, `#492`/`#493`/`#497`/`#516`/`defer_shrink_exits` soundness fixes, `#511` JIT includes (dropped redundant fork workaround), `#512` TinyCC `-ar`, `#515` CMake install, `#475`/`#476`/`#478`/`#505`/`coro_namespaces`.
   - Adopted `#510` (`-fno-lto` on `goose_symbols.c` in `src/native.h`), `read-file-direct` zero-copy `gs_os_read_stream` (`src/runtime/runtime_os.h`), and `#501` SIMD `find_bytes`/`rfind_bytes` dispatch via `const if same<T, u8>` inside `pure fn find<T>`/`rfind<T>`.
   - Remaining unmerged upstream PRs (`rfc-par-for`, `#495`, `#426`, `#347`): tracked for future upstream syncs.
2. **✅ Returning and iterating forms of `os`/`fs`/`proc` + `eprint` + `linear proc::Child`**:
   - Shipped `eprint` builtin (`B_EPRINT` across `builtins.h`, `typecheck_*`, `purity.h`, `codegen_frames.h`, `codegen_builtins.h`, `gs_err_bytes`).
   - Shipped returning `read_file(p) -> u8[>..], bool`, `temp_dir() -> u8[>..]`, `cwd() -> u8[>..]`, `fs::join(a, b) -> u8[>..]`, `fs::each_file<F>(root, pattern)`, `each_line<F>(s)`, `proc::run(av) -> proc::Out { code, out, err }`, and `linear proc::Child` (`spawn`, `write`, `close_stdin`, `read_line` w/ 4 KiB buffered `memchr`, `wait`, `kill`, async-signal-safe POSIX `gs_posix_build_envp` + `FD_CLOEXEC`).
3. **✅ Stdlib production gaps** (`test/phase22_verify.goose`: **40/40 PASS** JIT & AOT `-O2` on Windows + WSL2, plus Python dynamic-Huffman `gzip` interop):
   - `stdlib/ring_buffer.goose` (`Ring<T>`, wrap-around `readable_slices`, `write_bytes`/`read_bytes`);
   - `stdlib/time.goose` (Howard Hinnant branchless civil calendar w/ pre-1970 Euclidean floor, `format_iso8601`, `parse_iso8601` w/ Gregorian leap-year & `i64` ns overflow validation, RFC 9110 `format_http_date`, `Duration`);
   - `stdlib/os.goose` + `src/runtime/runtime_os.h`: `stat(path) -> FileInfo, bool`, `on_signal`/`signal_fired`, `is_tty`, `pid`, `linear File`, `linear Mmap` (`mmap_ro`/`mmap_read`/`munmap`);
   - `stdlib/crypto.goose`: streaming `Sha256`, RFC 5869 `hkdf_sha256`, RFC 9562 `uuid_v4`/`uuid_v7`, constant-time RFC 8439 `chacha20_poly1305_seal`/`open` (8-byte XOR + direct `load_le32` Poly1305 + 32-bit block-counter cap);
   - `stdlib/crc32.goose` (slice-by-8 IEEE CRC-32 + Adler-32), `stdlib/lz4.goose` (8-byte XOR+ctz + doubling RLE copy), `stdlib/gzip.goose` (RFC 1951 DEFLATE stored/fixed/dynamic Huffman w/ bulk BitReader refill + RFC 1952 GZIP CRC-32/ISIZE, byte-exact interop with Python `gzip -9`);
   - `stdlib/url.goose` (zero-alloc RFC 3986 parser + percent codec reusing `ascii::hex_value`), `stdlib/http.goose` (`write_request`, hardened `parse_response` + `resp_header`/`resp_body`, `parse_cookie`, `mime_for_ext`), `stdlib/ws.goose` (RFC 6455 SHA-1/Base64 `accept_key`, validated `parse_frame`, 8-byte SWAR XOR `mask_payload`), `stdlib/log.goose` (ISO-8601 `eprint` structured logger w/ `src_file()`/`src_line()`).
4. **✅ Ponytails consolidation**:
   - Shipped `stdlib/str_pool.goose` & `stdlib/set.goose` (direct 5 B/slot SwissTable `soa struct`s);
   - Replaced hand-rolled decimal loops in `tools/tla/vals.goose` & `tools/tla/front.goose` with `parse_int`;
   - Enabled `#check #run checks::must_use()` + comma imports in `bench/fourneau/server.goose` & `tools/tla/tlc.goose`, and returning `read_file`/`each_line` in `stdlib/build.goose`.
5. **✅ Quick DX wins & compiler feedback-loop shortcuts**:
   - **comma imports** `import std, os, fs;` + `import .a, .b;` (`src/parser.h` + `tree-sitter/grammar.js`, 41/41 corpus);
   - **`goose dev` Tier 1**: recursive `.goose` + `#import_file`/`#import_dir` watch, fast sharded build (`goose build --fast`), non-blocking `SpawnPassthrough` + `StopChild` (`src/process.{h,cpp}`, `src/main.cpp`);
   - **LSP edit-check speedup + effect modifier**: gated `RunOptimizer + RunBcePass` in `Workspace::Analyze` on `has_checkfree` (**817 ms → 232 ms**, **3.5× faster** on `bench/fourneau/server.goose`, **6.3×** excluding `#run` startup) and added `"modification"` (`SM_MODIFICATION`) semantic-token modifier for impure calls (`src/lsp_features.h`, `src/lsp_workspace.h`, `src/lsp_analysis.h`);
   - **pragmatic compiler feedback-loop shortcuts**: `--fast` implies `nobce = true`, `constexpr` length-switched `LookupKeyword` (`static_assert`-checked against `TOKENS_KEYWORDS`), direct `uint64_t` decimal/hex lexer parsing, zero-copy `PeekTok()`, and 64 KiB slab `BumpArena` in `src/ast.h`;
   - confirmed `#insert #run` globals init order already fixed in Phase 11 (updated `docs/design/deficiencies.md`).
6. **✅ Apples-to-apples WSL2 head-to-head baseline vs actual `fourneau-zig`** (`bench/fourneau/run_fourneau_zig_wsl.sh`, `bench/fourneau/README.md`):
   - Server pinned to 4 cores (`taskset -c 0-3`) vs `oha 1.16.0` loader on 8 cores (`taskset -c 4-11`) on WSL2 Ubuntu 26.04 (Linux 6.18.58), 100.0% HTTP 200 across all runs.
   - **Even before Phase 24's `io_uring` + kTLS, Goose Fourneau (`epoll`, 4w, 1.6 MiB, 5.4 MiB RSS) already beats `fourneau-zig` (`io_uring`, 4 shards, `zig build` `ReleaseSafe` `x86-64-v3`, 18 MiB, 20.2 MiB RSS) on 5 of 6 workloads**:
     - Plaintext H1 (`256c`): **316,324** vs 276,298 req/s (**1.14×**, p99 1,521 vs 3,269 µs)
     - Plaintext h2c (`32c × 8s`): **508,144** vs 428,856 req/s (**1.18×**, p99 866 vs 1,346 µs)
     - Echo 4 KiB H1 (`256c`): **257,715** vs 213,576 req/s (**1.21×**, p99 1,990 vs 3,233 µs)
     - Templates H1 (`256c`): **85,624** (23.7 KiB `/templates`) vs 73,612 req/s (8.7 KiB `/catalog`, **1.16×** while rendering 2.7× more HTML; Phase 24 aligns byte-for-byte with `workloads/templates.html`)
     - SSE Datastar H1 (`128c`): 147,939 vs **154,905** req/s (0.96×, p99 **1,288** vs 1,335 µs)
     - Churn close H1 (`64c`): **49,760** vs 48,673 req/s (**1.02×**)
     - Post-bench RSS: **5.4 MiB** vs 20.2 MiB (**3.74× less RAM**).

### Phase 23 — Comptime 80/20, language surface, `#platform`, `build` + `zig cc` — ✅ DONE (`test/phase23_verify.goose`: 12/12 PASS JIT & AOT `-O2` on Windows + WSL2 + Linux→Windows cross-compiled PE32+; 3-round `/ponytails` review **CONVERGED**)

1. **✅ Comptime 80/20** (`src/comptime.h`, `src/typecheck_expansion.h`, `src/typecheck_types.h`, `src/typecheck_calls.h`, `src/type_queries.h`, `stdlib/checks.goose`):
   - batched single-JIT `#run` value compilation (`RunComptimeBatch`, grouped by `(dir, imports, declared, alloweddirs, auto_pure)` with target-keyed cache & `@decls` validation) + automatic pure-const baking (`const X = ns::pure_fn(lit)`);
   - `@note` + 3rd binder `<N, A, Ty>` in `fields<T>` + `has_note`/`note_arg`/`sizeof`/`alignof`/`offsetof`/`is_*` queries matching `CodeGen` packed `#pragma pack(1)` + `A_LIMITED` + empty-struct ABI;
   - `const` value parameters (`fn count_sep<const SEP: u8>`, `fn vec_scale<T, const FACTOR: i64>`, `struct ConstBuf<const N: i64> { data: u8[N] }`, `struct RawSize<T> { b: u8[sizeof<T>] }`);
   - file-scope & struct-field `const if` with `TARGET_OS`, `TARGET_ARCH`, `TARGET_PTR_BITS`, `HOST_OS`, `HOST_ARCH`, `BUILD_DEBUG`; signature-level `const requires`; Stage 1 `decl_layouts()` / `decl_field_layouts()` + `checks::assert_layout`.
2. **✅ Language surface** (`src/lexer.h`, `src/parser.h`, `src/typecheck_flow.h`, `src/typecheck_nodes.h`, `src/typecheck_calls.h`, `src/format.h`, `stdlib/proc.goose`, `tree-sitter/grammar.js`):
   - **lazy string interpolation** `"a ${x}"` (`StrInterp`, `$${` escape, raw `"""..."""` stays raw; `print("a ${x}")` emits byte-for-byte identical C to `print("a ", x)`; unused pure `"unused ${x + 1}";` emits zero C; `u8[>..]` NRVO; `const u8[:]` coercion; `StrInterp` + tagged-string hole `ParseInterpHole` forwarding `#run` batching);
   - **single-line tagged literals** `tag"..."` + **`sh"..."`** in `stdlib/proc.goose` (word/single-quote/hole splitting, zero-copy `const T&` hole dispatch supporting empty & non-empty string/slice arrays, adjacent `${a}${b}`, `@must_use` `Cmd` with `.run()`/`.out()`/`.ok()`/`.spawn()`/`.cwd()`/`.env()`/`.stdin()`/`.timeout()`);
   - **top-level statements** in root files without `fn main` (`__top() -> i64, bool`, `let`/`var` locals, `const` global, `return n` exit code, top-level `defer`, clean global promotion for non-`__top` platforms like `#platform test;`);
   - **one rule for `?`/`??`** (`? Variant`, `? { e => expr }` w/ divergence check, `? return`/`? break`/`? continue`, `? exit(y)`, `??` diverging RHS warning, Roc-style `-> T, E` with `E.Ok`, silently-dropped failure warning on bare `-> T, bool`/`-> T, E` calls, missing-`;` newline hint);
   - **bare enum variant names** where expected type is an enum (`Ident`, `StructLit`, `==`/`!=`, call param hint);
   - **tree-sitter 100% parity**: **42/42 corpus tests PASS** (0 conflict warnings, GLR `if f()? { ... }`, `$${`, optional `const requires` msg, `#platform`, `sh"..."`) + 0-error parse across all 12 Phase 23 `.goose` files.
3. **✅ `#platform name(params);`** (`src/parser.h`, `src/main.cpp`, `stdlib/platform/{script,test,build}.goose`):
   - `prelude` (immediate), deferred post-import `entry`/`entry_test`/`entry_sim` (sees all imported modules' declarations & `@note`s, enqueues emitted imports back into worklist), and post-typecheck `check` (`#check #run`); Lexer-based hook probing across local `platform/`, declared packages, and `stdlib/platform/`;
   - shipped **`script`**, **`test`** (`goose test`, skips extern/generic/thread/parameterized fns, handles namespaced `ns::test_*`), and **`build`** (`goose do [step]`).
4. **✅ `build` platform v2 + `--target` + `zig cc` + `#sha256:` + V-compiler `--fast` steals** (`src/toolchain.h`, `src/build.h`, `src/packages.h`, `src/codegen.h`, `src/main.cpp`, `stdlib/build.goose`):
   - `TargetSpec` + `--target <triple>` + multi-token `zig cc` driver + optional `#sha256:<64hex>` package content pinning + symlink rejection;
   - **verified real cross-compilation via WSL2 `zig cc 0.17.1`**:
     - `goose build --target aarch64-linux-musl test/phase23_verify.goose` → statically linked ARM64 ELF;
     - `goose build --target x86_64-windows-gnu test/phase23_verify.goose` → PE32+ executable that ran natively on Windows passing **12/12 (0 ms)**;
   - `stdlib/build.goose` v2 (`LazyPath`, `CompileC`, `CompileGoose`, `run_wsl`, `run_podman`, `run_wasmtime`, manifest preservation across partial steps);
   - **V-compiler `--fast` steals**: single-TU `libtcc` bundle (`fast_bundle.o`) on Linux ELF (`phase22_verify` 21 shards **671 ms**, `tools/tla/tlc` **697 ms**, `goose_in_goose` **539 ms** cold shards / ~1.3–1.6 s with cold runtime), pre-reserved `CodeGen` buffers, CLI leak-on-exit teardown.
5. **✅ Dogfooding** (all 5 `#platform script;` ports **< 1.0× Python LOC** + `build.goose` C package DAG):
   - `bench/fourneau/run_compare.goose` (85 LOC vs 94 Python), `scripts/upstream_watch.goose` (87 LOC vs 118 Python), `bench/compile_cost.goose` (72 LOC vs 66 Python), `test/step7_features.goose` (90 LOC vs 309 Python — 5/5 PASS Win & WSL2), `test/comptime_cache.goose` (77 LOC vs 628 Python — 5/5 PASS Win & WSL2);
   - `build.goose` (`goose do clean -> sqlite -> http_io -> all` compiled `sqlite3.c`, `sqlite_bridge.c`, `http_io.c`: 2+1 compiled cold, **0 compiled / 3 cached** warm on both Windows & WSL2).
   - Full regression suites green on WSL2: `phase23_verify` 12/12 JIT & AOT, `phase22_verify` 40/40, `tla_ci` 17/17 (863 ms), `format.py` ok, `lsp_protocol.py` PASS, `step7_features.py` 12/12, `step8_features.py` 13/13, `step10_features.py` 10/10.

### Phase 24 — `web` platform, Fourneau, dev loop, Linux engine — ✅ DONE (`test/phase24_verify.goose`: 10/10 PASS JIT & AOT `-O2` on Windows + WSL2; `tree-sitter test`: 43/43 PASS; 3-round `/ponytails` review **CONVERGED**)

0. **✅ Unified core `#` comptime syntax** (`src/ast.h`, `src/parser.h`, `src/typecheck.h`, `tree-sitter/grammar.js`):
   - `#if` / `else [if | #if]`, `#for`, `#assert` (statement + file-scope `ast.top_const_asserts` verified in `CheckRoots()`), and `#requires` across file scope, struct fields, headers, match arms, initializers, and statements alongside existing `const` aliases (0 new keywords, 43/43 tree-sitter parity).
1. **✅ `stdlib/platform/web.goose` + `stdlib/web_rt.goose` + slim `bench/fourneau/server.goose` (138 LOC ≤ 150 LOC gate!)**:
   - Split pure-Goose `stdlib/platform/web.goose` (`prelude` / `entry` / `entry_test` / `check`, fast <5 ms `#run` without native C builds) from `stdlib/web_rt.goose` (`ConnSlot` 49 B with `#assert sizeof<ConnSlot> <= 64`, zero-copy `Ctx` slicing, `TxBuf` non-blocking TX queue, `H2StreamReq`, `ROUX_ADDRESS`/`ROUX_PORT`/`ROUX_WORKERS`/`--gzip`/`--tls-cert`/`--tls-key`, `GOOSE_DEV_LISTEN_FD` adoption).
   - Stage 2 `checks::forbid_blocking_in_handlers("handle_", "route")` uses an O(fns + edges) handler bitmap covering both `handle_*` and every `@route`-noted function + `checks::must_use()` + `checks::assert_layout("web_rt::ConnSlot", 64)`.
   - `bench/fourneau/server.goose` shrunk from 605 LOC → **138 LOC** while **beating Phase 22 & `fourneau-zig`**.
2. **✅ Typed SQL rows & SQLite hot-path cleanup (`packages/sqlite`)**:
   - `sqlite::query_into<T>` via `#for <N, A, Ty> in fields<T>` (in-place `u8[>..]` reuse, compile-time `#assert` rejecting unsupported field types), `bind_text_static` (`SQLITE_STATIC` with non-NULL empty-slice guard), `stmt_reset`, `wake_fd` (`eventfd` with `EINTR` retry + batch-deduplicated `unique_wakes` in `writer_actor`), cached `run_tx_stmt` (no stmt-cache wrap UAF), and direct-streaming Conduit SSR (`88,950 req/s`).
3. **✅ `goose dev` Tier 1 & Tier 2 hot-reload (`src/main.cpp`, `src/build.h`)**:
   - Tier 1 POSIX `--handoff-port` (`GOOSE_DEV_LISTEN_FD`) + sibling `.tmp` build before atomic swap (keeps previous server running on syntax errors); Tier 2 `--hot` (`--shared --fast` with `-fPIC` in `Builder::CFlags()`, verified building `libfourneau_hot.so` via `goose dev --once --hot`). *(Tier 3 live `AppState` migration deferred as optional follow-up.)*
4. **✅ Core `stdlib/search.goose`, Kestrel HTTP/1.1 & H2 codecs, single-pass `ChunkPort` SSE**:
   - `gs_nibble_find16` (SSSE3 `pshufb` / NEON `vqtbl1q_u8` + `gs_neon_pack16` / scalar) + `stdlib/search.goose` (`build_nibble_lut_mask`, pre-baked pure-const `LUT_HTML`/`LUT_CSV`/`LUT_HTTP_DELIM`/`LUT_JSON_ESC`/`LUT_HTTP_CTL`);
   - `KnownHeaders` bitmask + length-switched matcher (0 `r.hdrs.push()` calls on standard requests), `linear ChunkPort` (`begin_chunk`/`end_chunk`), 2-digit `DEC_PAIRS` `end_response`, baked `HDR_200_*` prefixes, `H2Req` + shared `hpack_decode_field` + stack `u8[20]` `hpack_encode_dec_str` + static HPACK prefixes;
   - `sse::datastar_parse_count` (exact `?datastar={"count":41}` with nested-quote & truncation validation) + single-pass `datastar_write_dragrace_stream` with pre-framed `DATASTAR_LOG_EVENTS_CHUNKED` (`0x358` = 856 B; **SSE jumped 1.54× past `fourneau-zig` to 242,683 req/s!**). *(Streaming Brotli/Zstd, RFC 9842 dictionaries, and companion browser JS deferred to optional web-ecosystem follow-up.)*
5. **✅ Linux `io_uring` + TLS 1.3/kTLS + 100% byte-for-byte dragrace parity (`packages/http_io`, `bench/fourneau/Containerfile`, `bench/fourneau/run_fourneau_zig_wsl.sh`)**:
   - Raw Linux `io_uring` (`IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN`, Linux ≥ 5.13 feature gate, multishot `POLL_ADD`, `POLL_REMOVE` on close/disarm, 13-bit `gen`/`wgen` ABA guards, `accept4(SOCK_NONBLOCK | SOCK_CLOEXEC)`, slot-direct 64-bit `user_data` deleting `fd2slot`, automatic `epoll`/`WSAPoll` fallback) + runtime `dlopen("libssl.so.3")` TLS 1.3 + ALPN (`h2`/`http/1.1`) + `SSL_OP_ENABLE_KTLS` + `SSL_MODE_ENABLE_PARTIAL_WRITE | ACCEPT_MOVING_WRITE_BUFFER` + `SIGPIPE` ignore + 16 KiB `tls_recv` drain loop. *(Optional `IORING_REGISTER_PBUF_RING`/`SEND_ZC` & pure-Goose ACME HTTP-01 deferred.)*
   - **Verified WSL2 head-to-head vs `fourneau-zig` (4 pinned cores 0–3, loader 4–11, `oha 1.16.0`, 100.0% OK, exact byte-for-byte `diff` on `/catalog` 8,700 B & `/sse` 988 B)**:
     - **Plaintext H1**: `323,149` vs `334,286` req/s (0.97×)
     - **Plaintext h2c**: **`480,672`** vs `424,803` req/s (**1.13× faster**, p99 948 vs 1,289 µs)
     - **Echo 4 KiB H1**: **`258,589`** vs `241,968` req/s (**1.07× faster**)
     - **Catalog H1 (8.7 KB exact)**: **`95,822`** vs `81,959` req/s (**1.17× faster**, p99 4,008 vs 5,622 µs)
     - **SSE Datastar H1 (988 B exact)**: **`242,683`** vs `157,722` req/s (**1.54× faster**, p99 989 vs 1,269 µs)
     - **Churn close H1**: `48,007` vs `49,504` req/s (0.97×)
     - **Conduit (SQLite WAL + PBKDF2/JWT)**: JSON **`96,938` req/s**, SSR **`88,950` req/s**, Auth **`129,621` req/s**
     - **TLS 1.3 + H2 + kTLS**: Plaintext **`485,368` req/s** (p99 830 µs), Catalog **`126,046` req/s** (**1.05 GiB/s encrypted HTML!**)
     - **Footprint**: **6.5 MiB RSS** vs 20.2 MiB (**3.11× less RAM**), **1.6 MiB** binary vs 18 MiB (**11.2× smaller**).

### Phase 25 — TLA+ Tier-2 Parity (`SYMMETRY`/`VIEW`), 128+ Variables, `wasm32-wasi` & PlusCal — ✅ DONE (`test/phase25_verify.goose`: 10/10 PASS; `test/tla_ci.goose`: 17/17 PASS on Windows & WSL2; `tlc.wasm` verified in Node.js WASI; 4-round `/ponytails` review **CONVERGED**)
1. **✅ Compiled Tier-2 `SYMMETRY`, `VIEW`, `CONSTRAINT`, `ALIAS` & Operator Parity (`tools/tla/tla2goose.goose`, `tools/tla/vals.goose`, `tools/tla/interp.goose`, `tools/tla/tlc.goose`)**:
   - Direct-slot **Tier-2 `hook_sym_fp`** hashing `SH_ATOM`, `SH_MASK`, and `SH_ARR` slots directly under every permutation (zero `V_SET`/`V_FUN` reconstruction, exact state-count parity with `tlc`);
   - Compiled `hook_constraint()`, `hook_view()`, `hook_alias()` (`print_alias_val`), TLC-style liveness+`SYMMETRY` warning, lazy `B_ASSERT` (no eager message evaluation or static-`TRUE` fold), `B_PRINT`/`B_PRINTT`, `N_POW` (`^`), `Bags` (`(+)`, `(-)`, `\sqsubseteq`, `IsABag`, `BagToSet`, `SetToBag`, `BagIn`, `CopiesIn`, `BagCardinality`, `BagUnion`, `SubBag`), `:>`, `@@`, sequence `\o`, and inline-compiled `SortSeq` / `SelectSeq` (both `LAMBDA` & named operators, 0 closures), deduplicating `interp.goose` (-170 lines) onto shared `vals.goose` `rt_*` helpers.
2. **✅ Lift 63-Variable Limit → 256 Variables (`tools/tla/vals.goose`, `front.goose`, `interp.goose`, `tlc.goose`, `tla2goose.goose`)**:
   - Zero-alloc fixed 256-bit `struct VMask { w: u64[4] }` (`MAX_TLA_VARS = 256`) across `read_mask`/`prime_mask` side-tables, `umasks`, `unassigned_mask`, and `g_assigned`/`g_all` — verified on a 70-variable spec in both `tlc` and compiled `tla2goose`.
3. **✅ Parameterized & Unnamed `INSTANCE`, Higher-Order Ops, Pure-Goose PlusCal & `tlc.wasm` (`tools/tla/front.goose`, `tools/tla/pcal.goose`, `src/runtime/*`)**:
   - Parameterized `INSTANCE` (`I(p, q) == INSTANCE M WITH ...` + `I(a, b)!Op(args)`), unnamed `INSTANCE M WITH ...`, and higher-order operator parameters (`Op(F(_), x)`, `G(_, _)`, named operators & `LAMBDA` beta-reduction, cross-instance `I!Op` & unnamed `INSTANCE` `WITH` preservation) via unified `subst_ast` + `expand_mod_body` + `expand_ho_call`;
   - Pure-Goose **PlusCal** translator (`tools/tla/pcal.goose`, hooked into `front.goose:load` when `\* BEGIN TRANSLATION` is absent): P-syntax & C-syntax, `--algorithm`/`--fair algorithm`, global & per-process `variables` (`=` & `\in`), dedented multi-def `define`, `macro`, `procedure`/`call`/`return`, `process`/`fair`/`fair+`, `:=`, `||`, `if/elsif/else`, `while`, `either/or`, `with`, `await/when`, `skip`, `print`, `assert`, `goto`, nested labels & automatic join labels;
   - **`wasm32-wasi` C Runtime & `tlc.wasm`** (`src/runtime/{runtime,runtime_impl,runtime_threads,runtime_os}.h` + `#if TARGET_OS != "wasi"` in `engine.goose`): compiled via WSL2 `zig cc 0.17.1` to a **3.0 MiB `tlc.wasm`** and executed directly in Node.js v24 WASI (`par_pool.tla`: 335 distinct states, **parse 12 ms, search 8 ms**, 0 errors!).
4. **✅ Interpret-Then-Compile `auto` Runner (`tools/tla/auto.goose`, `#platform script;`)**:
   - Runs interpreted `tlc` with time budget (default `2000 ms`, `--compile` to skip directly to compilation), hashes spec + cfg + sibling `.tla` modules + runtime + compiler stats into `$GOOSE_HOME/tla_cache/<hash>`, atomically publishes compiled checkers (`rename_file`), and forwards `--workers`/`-w`/`--no-deadlock`/`--lib`.
5. **✅ Parallel Action-Group C Sharding (`src/codegen.h`, `src/build.h`)**:
   - `CodeGen::EmitSharded` automatically sub-splits any single `.goose` file's C shard exceeding `128 KiB` into `shard_<slot>_<base>_0.c`, `_1.c`, ... (plus shared `@objs.rsp` response-file linking in `Builder::Link` for both MSVC and GCC/Clang).
   - **Verified cold build speedup (WSL2 GCC 15.2.0, `tla2goose.goose`)**: `--no-shards` `14.15 s` → parallel sharded (18 shards) **`6.28 s` (2.25× faster)**.
6. **✅ 8-Worker Memory Spike Fixed (`tools/tla/engine.goose`)**:
   - Persistent level-BFS workers now spawn *before* `hook_init()` populates global tables, `wout` clears immediately after `drain()`, and `search_sharded` clears global tables + batches initial routing into `SHARD_BATCH` (64) messages.
   - **Verified WSL2 peak RSS on compiled Tier-2 `fourneau_conn.tla` (163,965 distinct / 814,527 generated states)**: 1 worker **`196 ms` / `25.4 MiB`** → 8 workers **`102 ms` (1.92× faster) / `31.7 MiB`** (+6.3 MiB total for 8 workers!).
7. **✅ Extended Formal Model of Phase 24 `web_rt` (`docs/design/fourneau_conn.{tla,cfg}`)**:
   - Models non-blocking `EV_WRITE` `TxBuf` backpressure (`has_tx`, `close_tx`, `pollout_gen` ABA guard), `eventfd` wakeup from `writer_actor` (`evfd_sig`, `ack_q`, `NoLostEventfdWakeup`), and `H2Conn` send window transitions (`h2_win`, `H2WindowValid`) alongside `NoStaleDelivery`, `NoResourceLeak`, `TxInvariant`, `DistinctActiveGens`, and 5 `@sometimes` reachability checks — verified in both `tla_ci.goose` (17/17 in `3.0 s` WSL2) and compiled Tier-2 (`102 ms` on 8 workers).

### Phase 26 — Spacer k-Induction, Z3→BCE Elision, SARIF `--verdict`, 0-Byte `sealed` Witnesses & AVX2 `gs_lut32`
1. **Z3 Spacer CHC / k-Induction + Z3→BCE Feedback & `extern fn` Postconditions (`src/z3prove.h`, `src/bce.h`, `tools/tla/tla2goose.goose`)**:
   - prove k-inductive loop invariants and non-1-inductive TLA+ transition invariants automatically (informed by `achavasse/goose`), and wire `distinct` no-alias facts into `z3prove.h`, `bce.h`, and C `__restrict` emission so disjoint writes (`wbuf`/`rbuf`/`items` in `render_catalog`, `parse_request`, `html::escape`, `hpack_decode_block`) preserve invariants and unlock auto-vectorization ([research_value_semantic_languages.md](research_value_semantic_languages.md) §3.2 I3);
   - **close the one-way `BCE → Z3` gap**: let `z3prove.h` mark remaining proven `Index::nobc`, `SliceExpr::nobc`, `Call::nobc`, and `assert` checks as elided (eliminating bitmask/`ctz`/post-`ensures`/non-linear bounds checks that difference-constraint BCE cannot discharge), and support **`extern fn ... ensures ...`** postcondition axioms (`find_crlf`, `find_byte`, `escape_scan`, `ctz`, `recv`) fed to both `bce.h` and `z3prove.h`;
   - **struct `invariant` on `sealed` structs** (`ConnSlot`, `RemBuf`, `HpackTable`, `Ring<T>`, `H2Conn`, `OrderedDict`): prove preservation once inside `trusted fn`s and grant the invariant automatically to every caller with 0 runtime re-checks.
2. **Machine-Readable `--verdict --format=json|sarif`, LSP Live Verdict Hints & Check-Heatmap (`src/main.cpp`, `src/lsp_features.h`, `src/bce.h`)**:
   - SARIF 2.1.0 CI output + cached Z3 contract/law inlay badges (`✓ proved`, `✓ monoid`, `⚠ kept`) in `goose lsp` (<5 ms via Z3 VC disk cache);
   - **`goose check --bce-hot` (static loop-depth + optional PGO check heatmap)**: rank kept `Index`/`Slice`/contract/`assert` checks inside hot loops so verification directly drives hot-path runtime checks in Fourneau, TLA+, and stdlib parsers toward 0.
3. **Zero-Byte `sealed` Proof Witnesses (`src/codegen_types.h`)**: a struct with no fields but `sealed` construction (Goose has no `empty` type to spell `sealed _p: empty`) erases to **0 bytes / 0 instructions** in emitted C — directly zeroing the register/stack footprint of `ResponsePort`, `StreamPort`, `ChunkPort`, `ValidUtf8Witness`, and `SafeHtmlWitness` on Fourneau's hot path.
4. **`--contracts-prop` Counterexample Shrinking + Compiler E-Graph Pass + Z3 SIMD-vs-Scalar `@law`**: delta-shrink failing property inputs in `src/propgen.h` (aligned with PR `#455` `goose test`), wire Z3-verified `stdlib/egraph.goose` into `@optimize_egraph` pure bitvector kernels & `tla2goose` guards, and extend `@law` to prove 256-byte equivalence of comptime `SearchValues` `pshufb` nibble-LUTs against scalar RFC predicates.
5. **Hardware Mechanical Sympathy v2**: add runtime-dispatched AVX2 32-byte `gs_lut32`/`byte_mask64` + .NET 9–10 **Teddy** vectorized multi-needle search in `stdlib/search.goose` (**>4 GB/s CSV**, **>8 GB/s JSON**, **>4 GB/s HTML escape**, **32 B/cycle `http::find_crlf` & `json::format_escaped`**), capacity-proved `out.reserve(n)` / unchecked-append fast path + `#html` static-run batching, and Stage-1 `checks::max_coro_frame(64)` L1-cache-line coroutine frame budget lint. *(Keiser–Lemire `gs_lut16` UTF-8 validation and single-pass SIMD Base64URL moved to Phase 0.)*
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

## 5. Decisions taken before Phase 23 (2026-12-09)

1. **Interpolated literals are lazy**: checked and compiled at compile time, rendered only by their
   consumer at run time, nothing emitted when unused; hole values are captured at the literal so
   evaluation order stays visible ([platforms.md](platforms.md) section 4).
2. **`sh` words and quoting**: a hole is always one argument, never re-parsed; in the typed text,
   `'...'` groups one word literally; a hole touching text joins that word (`-DV=${v}`); no `$VAR`,
   globs, pipes or redirection syntax (platforms.md "Words and quoting").
3. **Top-level `return n` sets the exit code**; `return;` and the end are 0, a failed `?` is 1;
   one rule: `??` is a value only (the script goes on), every way of leaving is a `?` form
   (`? 66`, `? return 66`, `? break`, `? exit(66)`); `exit` is upstream's builtin, a call that never
   returns (platforms.md section 3).
4. **Error mapping as in Roc** (`? Variant`, `? { e => ... }`) on a `-> T, E` shape with `E.Ok`,
   no `Result` type, no open tag unions; at top level the mapped error is the exit code
   (platforms.md section 3).
5. **Platforms live in a `platform/` subdirectory**: the program's own `platform/`, then a declared
   package, then `stdlib/platform/` (platforms.md section 2).
6. **Pluggable surface syntax (`#syntax`) is sequenced after Platforms (Phases 23–24)**: kept outside
   core `stdlib/` via Stage -1 pure translation (`#syntax jai(braces|indent)` + `#syntax default`
   sections, Volar `SpanMap` in LSP, whole-file `goose desugar`), with TLA+ kept as a formal proof
   compiler and Gherkin/BDD deferred to its own separate track
   ([research_pluggable_syntax_hooks.md](research_pluggable_syntax_hooks.md)).
7. **Fast-build progression — Phase 22 (done) → Phase 23 V steals → Phase 27+ Next Big Stage (1M LOC/sec)**:
   Phase 22 landed the ~150 LOC frontend shortcuts (`--fast` → `--no-bce`, `Lexer` fast-path, `Ast` bump arena);
   Phase 23 lands the ~250 LOC V-compiler backend steals inside the `build` toolchain (single-TU `TCC_OUTPUT_EXE`
   cold `--fast` + in-process TCC link, parallel per-file shard C CodeGen, CLI leak-on-exit → 96k-LOC cold
   `--fast` ≤ 750 ms); the full flat-token SWAR lexer, 16-byte SoA AST + packed 32-bit interned `TypeId` +
   pass side tables, parallel two-phase body typechecker, and SoA MIR → TPDE / structured direct native backend
   (staying in C++20; explicitly rejecting V's weak semantic checks and ad-hoc AST-to-bytes `v/gen/native`)
   wait as the Next Big Stage after Phase 26 ([research_soa_parser_direct_backend.md](research_soa_parser_direct_backend.md)).
8. **Value-semantic & alternative memory-safety ideas (Hylo, Vale, Swift 6+, OxCaml, FBIP) are evaluated in Phase 27+, with immediate wins kept visible during Phases 22–26**:
   zero-compiler-cost patterns (Hylo projection-lens HOFs on maps/pools, Vale Higher RAII protocol state
   machines on `linear`+`sealed`) and the small `distinct` → Z3/BCE no-alias hook (~60–120 LOC) can be
   picked up opportunistically whenever they give an immediate win in Phases 22–26; larger type-system
   additions (Vale `freeze(pool)` immutable region borrowing, Swift `~Escapable` / OxCaml `local`
   non-escaping view structs, Hylo `set` / `yielded` subscripts, and `ownership.md` Design B linear
   coroutine frames) wait until Post-Phase-26 evaluation guided by real dogfood counts
   ([research_value_semantic_languages.md](research_value_semantic_languages.md)).
9. **Unified `#` comptime control-flow syntax lives in core, not `#syntax`, staged as parallel-then-converge**:
   Phase 24.0 adds `#if` / `else [if | #if]`, `#for`, `#assert` (including file-scope layout asserts),
   and `#requires` (~80 LOC, zero new keywords, same AST nodes) alongside the existing `const` aliases so
   core `stdlib/`, `platform/`, and `#syntax jai` share one concise comptime syntax while keeping upstream
   tests green; Phase 27+ evaluates migrating via `goose fix --codemod` and dropping the legacy `const`
   control-flow aliases ([research_hash_comptime_syntax.md](research_hash_comptime_syntax.md)).
10. **GPU compute & heterogeneous formalization is sequenced as a Post-Phase-26 (Phase 27+) 3-stage track (G1–G3), built directly on Phases 22–26 primitives with 0 new keywords**:
    rather than importing MLIR/LLVM 22 (Vx/Mojo) or dynamic interaction nets (Bend1), Goose reuses its own
    `soa struct` (coalesced memory + `std430` immunity), `u32 in a` index types, `par for` + `abortfree` Z3
    bounds/monoid-confluence proofs, `linear` DMA seam tokens (`PendingCopy<T>`), 0-byte `sealed` witnesses,
    `#assert` SMEM capacity admission, `tools/tla/` async DMA/barrier specs, and existing `gfx` (`embed_shader`
    / `cute_spirv`) + zero-SDK `dlopen` CUDA Driver PTX (`nvcuda.dll` / `libcuda.so.1`) — all testable locally
    on the GTX 1050 Ti (`sm_61`) across Windows and WSL2 ([research_gpu_vx_bend2_mojo.md](research_gpu_vx_bend2_mojo.md)):
    - **Stage G1**: `stdlib/gpu.goose` host runtime (`DeviceContext`, `linear GpuBuf<T>`, `linear PendingCopy<T>`, `TileView`, Vulkan `gfx` + `libcuda` PTX backends) + `docs/design/gpu_stream.tla`.
    - **Stage G2**: Proven `abortfree` `par for` / `@gpu_kernel` lowering to GLSL (`embed_shader`) and/or PTX over `soa struct` + `u32 in a` + CPU-vs-GPU differential twins (`test/gpu_twins_verify.goose`).
    - **Stage G3**: `SharedTile<T, N>` (`#assert` SMEM admission) + `workgroup_barrier()` + Z3 monoid-confluent two-level `gpu reduce` + `tools/tla/` GPU frontier hashing dogfood.
