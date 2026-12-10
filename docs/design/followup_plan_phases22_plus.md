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
    P27["Next Big Stage (Phase 27+):<br/>SoA parser/AST, parallel typecheck,<br/>SoA MIR + direct native backend (1M LOC/s);<br/>evaluate Vale freeze(pool), local views, Hylo set/yielded, linear coro"]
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

### Phase 22 — Upstream harvest, returning APIs, quick DX wins

1. **Upstream & community harvest** (synced with upstream `origin/master` `53f6ea2a` on 2026-12-10;
   already landed via upstream merge: `#481` LSP document highlight/type definition/prepare rename/code actions/range & on-type formatting, `#443` const hover, `#444` package C header depfile rebuilds, `#492`/`#493`/`#497`/`#516`/`defer_shrink_exits` soundness fixes, `#511` JIT includes, `#512` tinycc `-ar`, `#515` CMake install, `#475`/`#476`/`#478`/`#505`/`coro_namespaces`):
   - remaining upstream `rfc-par-for` (unmerged branch): `distinct` (call-site-verified `__restrict`), `chunk`/`chunk_at`, by-value
     `par for` captures, force-inline `simd for`, `pure extern fn`, tree-shaped float/`min`/`max` reductions;
   - remaining open soundness & perf PRs: `Christian-SC26` (`#495`), `DanielHesslow` (`#426`
     big struct copy aliasing), `peterkmg` (`#510` no LTO on generated `goose_symbols` tables),
     `Adiuk24` (`read-file-direct` zero-copy `read_file` + `#501` `native-find-bytes`),
     `haydenflinner` (`#347` `find_all` + ARM64 NEON).
2. **Returning and iterating forms of `os`/`fs`/`proc`** (replaces the script SDK; NRVO, so no copy):
   `read_file(p) -> u8[>..], bool`, `fs::join(a, b) -> u8[>..]`, `os::temp_dir() -> u8[>..]`,
   `fs::each_file(root, pattern) { p => ... }` over `fs::glob`, `each_line(text) { l => ... }`,
   `proc::run(argv) -> proc::Out { code, out, err }`; the out-parameter forms stay for hot paths.
   **`proc::spawn(argv) -> linear Child`** (`read_line`, `write`, `wait`, `kill`) and the **`eprint`**
   builtin. ~350 Goose + ~150 C.
3. **Stdlib production gaps**:
   - `stdlib/ring_buffer.goose` (from `bsandham/goose:feat/circular-buffer`): power-of-2 ring + two-slice
     `readable_slices` for `http_io`, SSE and BFS queues;
   - `stdlib/time.goose` (on PR `#416`, "UTC timestamp formatting in `os`", + Howard Hinnant's branchless
     calendar): `format_iso8601`,
     `parse_iso8601`, `format_http_date`, `Duration`;
   - `stdlib/os.goose` + `src/runtime/runtime_os.h`: `stat(path) -> FileInfo, bool`, `on_signal`
     (`SIGINT`/`SIGTERM` graceful shutdown), `is_tty`, `pid`, `linear File` (`open`/`read`/`write`/
     `close`), `mmap_ro`;
   - `stdlib/crypto.goose`: streaming `Sha256` (`init`/`update`/`finish`, removing the `O(msg.len)`
     temporary in `hmac_sha256`), `uuid_v4`/`uuid_v7`, `hkdf_sha256`, constant-time `chacha20_poly1305`;
   - `stdlib/crc32.goose` (slice-by-8 SWAR) + pure-Goose `lz4` block codec + `gzip`/`deflate`
     (`Content-Encoding: gzip` for Fourneau);
   - `stdlib/url.goose` + HTTP client (`http::write_request`/`parse_response`, `parse_cookie`,
     `mime_for_ext`) + `stdlib/ws.goose` (RFC 6455, SWAR 8-byte XOR mask) + `stdlib/log.goose`
     (`src_file()`/`src_line()`).
4. **Ponytails consolidation**:
   - `stdlib/str_pool.goose` and `stdlib/set.goose` (count the arenas it replaces first: `tools/tla`'s
     `sbytes` is one; the earlier "5 in `tla`/`build`/`sim`/`http`" was not verified);
   - `std::parse_int` used instead of remaining hand-rolled decimal loops (`x * 10 + d` in
     `tools/tla/vals.goose` and other non-hot-path files);
   - `checks::must_use()` on in `bench/fourneau/` and `tools/tla/`.
5. **Quick DX wins** (no design needed):
   - **comma imports** `import std, os, fs;` (~15 LOC, `ParseImport`);
   - **`goose dev` Tier 1**: spawn and kill the child instead of waiting on it, watch the program's
     files and `#import_file`/`#import_dir` inputs recursively, rebuild with the shard cache (~80 LOC,
     `src/main.cpp`);
   - **LSP stdlib AST cache** across edits (~200 LOC, `src/lsp.h`); measure the edit-check baseline
     first (the DX report's 150–400 ms is an estimate);
   - **LSP effect modifier**: a semantic-token modifier on calls that reach `extern`/global writes/
     threads, from `src/purity.h` (~40 LOC; the `!` look without syntax);
   - **`#insert #run` globals initialize at the directive's position**, not after the file's globals
     (deficiencies Comptime 9);
   - **pragmatic compiler feedback-loop shortcuts** ([research_soa_parser_direct_backend.md](research_soa_parser_direct_backend.md) §6.1, ~150 LOC total, zero AST redesign — speeds up every build/test/LSP loop across Phases 22–26):
     - default `nobce = true` under `--fast` (`src/main.cpp:1882`, immediate **-200 ms** on 100k-LOC `--fast` builds);
     - `src/lexer.h` fast-path: length-switched keyword lookup (dropping `unordered_map` hash probes on every identifier), direct `uint64_t` integer parsing (skipping `numbuf`/`strtoull`), and zero-copy `PeekTok()` (no `std::string sval`/`numbuf` copies);
     - `src/ast.h` pooled bump arena for `Ast::New<T>`, `NewType`, and `NewDetail` (eliminating per-node `new`/`delete` churn across CLI & LSP).
6. **Apples-to-apples WSL2 benchmark against actual `fourneau-zig` (`https://fourneau.y2kbugger.com/?class=premium-4&protocol=tls`)**:
   - The public dragrace site compares against `fourneau-zig` / `roux` (not our synthetic `ref_c.c`), so add a reproducible WSL2 Linux harness (`bench/fourneau/run_fourneau_zig_wsl.sh` + `bench/fourneau/README.md`) that clones & builds actual `fourneau-zig` (`https://github.com/Eldhus/fourneau`) alongside Goose Fourneau on WSL Ubuntu 26.04 and runs the exact official dragrace setup (`h2load` / `wrk` / `oha`, pinned to 4 cores via `taskset -c 0-3` to mirror `premium-4`):
     - **Plaintext**: `GET /plaintext`, H2 `32×8`
     - **Echo 4 KiB**: `POST /echo`, H2 `128×2`
     - **Templates (~8.7 KB)**: `GET /catalog` (96 rows × 9 fields), H2 `128×2`
     - **SSE (Datastar)**: `GET /sse` (10 events), H2 `128×2`
     - **Connection churn**: `GET /plaintext`, H1.1 `64` one-shot (`Connection: close`)
     - **RealWorld (Conduit)**: SQLite WAL reads + writes, H2 `128×2`
   - Measure req/s, p50/p99 latency, and RSS (MiB) head-to-head on WSL2 over `h2c` / HTTP/1.1 first (the honest Phase 22 `epoll` vs. `fourneau-zig` `io_uring` baseline, plus noting any route/TLS gaps), and keep the exact same harness ready to switch to `protocol=tls` (H2+TLS & H1.1+TLS) as the Phase 24 exit gate once `io_uring` + TLS 1.3→kTLS land.

### Phase 23 — Comptime 80/20, language surface, `#platform`, `build` + `zig cc`

1. **Comptime 80/20** (from source 1, ~650 LOC; batched `#run` first, because every platform hook is a `#run`):
   - batched single-JIT `#run` value compilation + automatic pure-const baking (`const X = pure_fn(lit)`,
     `src/comptime.h`): 5–10x faster on files with many `#run`s (LUTs, platform hooks);
   - `@note` + 3rd binder `<N, A, Ty>` + `sizeof<T>`/`alignof<T>`/`offsetof<T, A>` in `const for`/
     `const if` (`src/typecheck_expansion.h`);
   - `const` value parameters (Jai's `#bake_arguments`; `fn parse_csv<const SEP: u8>(...)`,
     `src/typecheck_calls.h`): specialize and fold before BCE/Z3/`simd fn` (CSV delimiters, HTTP route
     literals for the `web` platform, `ByteSet` masks, TLA+ `idbits`);
   - struct-field and file-scope `const if` with `TARGET_OS`, `TARGET_ARCH`, `TARGET_PTR_BITS`,
     `HOST_*`, `BUILD_DEBUG`; signature-level `const requires` (`#modify` lite); Stage 1 `decl_layouts`
     (cache-line, padding and C-ABI lints: `const assert sizeof<ConnSlot> <= 64`; also the layout hash
     of Tier 3 hot swap in Phase 24).
2. **Language surface** ([platforms.md](platforms.md) sections 3–6):
   - **interpolation in ordinary string literals**: `"x = ${x}"` is a lazy `Interp<A>` value (the
     tagged-literal `__gs_interp_N` struct), typechecked at compile time and rendered only by its
     consumer: straight into `print`/`eprint`/`format`/`str`, into a temporary where a `u8[:]` is
     expected, in place where a `u8[>..]` is; holes are evaluated at the literal, and a hole that is a
     temporary (`${str(x)}`) moves into the lazy value (~160 LOC, reusing `SplitTaggedString`);
   - **single-line tagged literals** `tag"..."` (~20 LOC lexer) and **`sh"..."`** in `proc`
     (argv per word, a hole is one word, no shell; `@must_use` `Cmd` with `.run()`/`.out()`/`.ok()`/
     `.spawn()`);
   - **top-level statements** in a root file without `fn main` (`let`/`var` are locals of the entry,
     `const` stays global, `return n` sets the exit code, `?` exits 1; ~150 LOC);
   - **one rule for `?`/`??`**: `??` is a value only (a leaving right side, `?? exit(66)` included,
     warns and names the `?` form); every way of leaving is a `?` form: `? X`, `? { e => }`,
     `? return x`, `? break`, `? continue`, `? exit(y)` ([platforms.md](platforms.md) section 3, "One
     rule"); the forms take tokens that are a syntax error after `e?` today (~40 LOC);
   - **no silently dropped failure**: a bare statement `f(1);` whose call ends in a failure result
     (`-> T, bool`, `-> T, E`) warns by default and names `f(1)?;` or `let _ = f(1);` (today it compiles
     and drops the failure; measured). Reuses `CallEdgeRow.discarded`; single `-> bool` stays with
     `@must_use`; count the repository's hits first and fix them with `goose fix --codemod` (~30 LOC);
   - **Roc-style error mapping** ([platforms.md](platforms.md) section 3, "Errors with a value"):
     a `-> T, E` failure shape (`E` an enum with an `Ok` variant), `e ? Variant` (wraps the inner
     error into a one-field variant), `e ? { err => expr }`; at top level the outer error is the exit
     code (`? 66`, `? { e => ...; 66 }`, plain `?` prints the error and exits 1). Proposed in
     research_meta_roc_roadmap.md M1(a), never built; nominal enums, not Roc's open tag unions
     (~120 LOC parser + typecheck);
   - **bare variant names where an enum type is expected** (`return cfg, Ok`, `? Missing`,
     `state = Idle`, `err == Missing`, `set_mode(Fast)`), as `match` arms already resolve them; a
     name that also resolves in scope is an error asking for the qualified form (~100 LOC typecheck,
     no syntax; instead of `using LoadErr` / `LoadErr.*`);
   - tree-sitter + TextMate for the new syntax (interpolation holes, single-line tags, `? Variant`,
     `? { e => }`, `? return`/`break`/`continue`).
3. **`#platform name(params);`** (~180 LOC): `prelude`/`entry`/`check`/`entry_test`/`entry_sim` hooks
   desugared to `#insert #run` at the directive, `#insert #run` at the end of the root file and
   `#check #run`; params as a struct literal of `name::Params`. **Needed for `web`**: today
   `comptime.decls()` lists only the including file's declarations (spec 11.4: imported files come
   after it), so the end-of-root `entry` run must also list the imported modules' declarations and
   `@note`s (~40 LOC), or handlers in other files are invisible.
   - **`script`** (~40 lines): imports, `args`, `__top` + exit code, `checks::must_use`.
   - **`test`**: `entry` collects `test_*` functions and `expect` blocks; aligned with upstream PR
     `#455` (`goose test`) so the two converge, not fork.
4. **`build` platform = `build.goose` v2 + `goose do [step]`** (~790 LOC with the toolchain part):
   - **`TargetSpec` + `--target <triple>` + `zig cc` driver** (`src/toolchain.h`, `src/build.h`,
     `src/packages.h`): multi-token `cc_argv`, target-keyed `tc.id` cache, `LoadSidecar`/`SystemLibs`/
     `CFlags` decoupled from `#ifdef _WIN32`;
   - **`build.goose` v2 under `#platform build`**: its top-level statements declare the graph on
     `stdlib/build.goose`'s DAG (`LazyPath`, `CompileGoose`, `CompileC` replacing CMake/Make for C
     packages such as `sqlite3.c`/`http_io`), transitive input hashing, parallel workers, `Wsl`/
     `Podman`/`Qemu`/`Wasmtime` runners, and declarative Stage 1–3 steps (`--check`, `--contracts=prove`,
     `--verdict`, generated OpenAPI/SQL artifacts; audit policy through the platform `check` hook);
   - optional package content-hash pinning (`import foo from "owner/repo@v1#sha256:..."` / `goose.hashes`);
   - **V-compiler `--fast` steals** ([research_soa_parser_direct_backend.md](research_soa_parser_direct_backend.md) §3.2 & §7 Wave 2, ~250 LOC, zero AST redesign — accelerates Phases 23–26 and Phase 24's hot-swap dev loop):
     - **single-TU `TCC_OUTPUT_EXE` cold `--fast` path + in-process TCC link** (`src/build.h`, `src/jit.h`): when `opts.fast` has a cold build (`missing.size() > ~8`) and no MSVC/TLS linker blockers, compile one unified C unit directly to an executable inside vendored `libtcc` (parses `sp.common_h` once instead of 102× and avoids `ld.bfd`, saving ~850 ms on 96k LOC); on warm 1-shard rebuilds, link cached `.o` files via `libtcc` or `lld`/`mold`;
     - **parallel per-file shard C CodeGen** (`src/codegen.h`, `src/main.cpp`): emit shard bodies concurrently into thread-local buffers once typechecking finishes (~259 ms → ~60–80 ms);
     - **CLI leak-on-exit teardown** (`src/main.cpp`, `src/ast.h`): skip per-node `~Ast()` destructors on one-shot CLI exit (`goose build`/`check`, keeping full cleanup in `goose lsp` and tests).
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
   part, after checking that `--shared` (which implies `--standalone`) builds with `--fast` at all;
   the platform as the stable host owning sockets, SSE hub and SQLite); **Tier 3** migrates
   `AppState` when its `decl_layouts` hash is unchanged, else restarts.
4. **Linux engine** (in the `web` platform's runtime, `packages/http_io/src/http_io.c`):
   - true `io_uring` SQE/CQE loop: multishot `IORING_OP_ACCEPT`, provided buffer rings
     (`IORING_REGISTER_PBUF_RING`), fixed file table (`IORING_REGISTER_FILES`), `IORING_OP_SEND_ZC` on
     Linux 5.19+, keeping the `epoll`/`WSAPoll` fallbacks;
   - TLS 1.3 handshake → kTLS 1.3: minimal OpenSSL/wolfSSL handshake + ALPN (`h2`/`http/1.1`) + session
     ticket reuse, AES-128-GCM TX/RX keys handed to `http_io::enable_ktls`; pure-Goose ACME HTTP-01;
   - HTTP/2 and compression parity: `H2_DATA` stream buffering + `http::H2Conn` `WINDOW_UPDATE` for
     `POST /echo` and `POST /api/articles`, multiplexed HTTP/2 SSE/Datastar, `distinct` + `const` route
     baking, `Content-Encoding: gzip`;
   - reproducible dragrace kit: `bench/fourneau/Containerfile`, static `x86_64-linux-musl` through the
     `build` platform, and re-running Phase 22's WSL2/Linux `fourneau-zig` harness under full
     `?class=premium-4&protocol=tls` (`H2+TLS` & `H1.1+TLS`), publishing the head-to-head numbers in
     `bench/fourneau/README.md`.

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
1. **Z3 Spacer CHC / k-Induction (`src/z3prove.h`, `tools/tla/tla2goose.goose`)**: prove k-inductive loop invariants and non-1-inductive TLA+ transition invariants automatically (informed by `achavasse/goose`), and wire Phase 22's `distinct` no-alias facts into `z3prove.h`/`bce.h` so disjoint writes do not havoc unrelated invariants ([research_value_semantic_languages.md](research_value_semantic_languages.md) §3.2 I3).
2. **Machine-Readable `--verdict --format=json|sarif` & LSP Live Verdict Hints (`src/main.cpp`, `src/lsp_features.h`)**: SARIF 2.1.0 CI output + cached Z3 contract/law inlay badges (`✓ proved`, `✓ monoid`, `⚠ kept`) in `goose lsp` (<5 ms via Z3 VC disk cache).
3. **Zero-Byte `sealed` Proof Witnesses (`src/codegen_types.h`)**: a struct with no fields but `sealed` construction (Goose has no `empty` type to spell `sealed _p: empty`) erases to **0 bytes / 0 instructions** in emitted C.
4. **`--contracts-prop` Counterexample Shrinking + Compiler E-Graph Pass**: delta-shrink failing property inputs in `src/propgen.h` (aligned with PR `#455` `goose test`), and wire Z3-verified `stdlib/egraph.goose` into `@optimize_egraph` pure bitvector kernels & `tla2goose` guards.
5. **Hardware Mechanical Sympathy v2**: add runtime-dispatched AVX2 32-byte `gs_lut32`/`byte_mask64` (**>4 GB/s CSV**, **>8 GB/s JSON**, **>4 GB/s HTML escape**), and add Stage-1 `checks::max_coro_frame(64)` L1-cache-line coroutine frame budget lint. *(Keiser–Lemire `gs_lut16` UTF-8 validation and single-pass SIMD Base64URL moved to Phase 0.)*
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
7. **Fast-build progression — Phase 22 (in flight) → Phase 23 V steals → Phase 27+ Next Big Stage (1M LOC/sec)**:
   Phase 22 lands the ~150 LOC frontend shortcuts (`--fast` → `--no-bce`, `Lexer` fast-path, `Ast` bump arena);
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
