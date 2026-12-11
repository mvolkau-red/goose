# Follow-Up Roadmap (Phase 0 + Phases 22–29): Foundations, Platforms, TLA+, Verification, Compiler Speed & GPU Compute

**Date**: 2026-12-11 (materialized, deduplicated & re-ordered Phases 26–29 from all linked research reports after Phase 25 completion).
**Branch**: `fork` (Phase 0 + Phases 11–25 complete and pushed at `df3c751a`; synced with upstream `origin/master`).
**Predecessors**: [Phases 11–15](next_horizon_plan.md) | [Phases 16–21](next_stage_plan_phases16_19.md) | [Fourneau dragrace](../../bench/fourneau/README.md)
**Sources evaluated here**:
1. [Remaining Jai comptime features](research_jai_remaining_comptime.md) — **DONE (Phase 23)**
2. [Jai metaprogram build + Zig cross-build](research_jai_zig_metaprogram_build.md) — **DONE (Phases 23 & 25)**
3. [Stdlib gaps & upstream forks](research_stdlib_gaps_and_upstream_forks.md) — **DONE (Phase 22)**
4. [DX, hot reload, effects, dragrace compactness & scripting](research_dx_usability_hotreload_effects_scripting.md) — **DONE (Phases 22–24)**
5. [Platforms](platforms.md) — **DONE (Phases 23–24; `web::entry_sim` in Phase 26)**
6. [Unified `#` Comptime Control-Flow Syntax (`#if`, `#for`, `#assert`, `#requires`)](research_hash_comptime_syntax.md) — **DONE (Phase 24.0)**; legacy `const if`/`const for` parser aliases kept (~15 LOC) for conflict-free upstream merges
7. [Value-Semantic & Alternative Memory-Safe Languages (Hylo, Vale, Swift 6+, Mojo, FBIP, OxCaml)](research_value_semantic_languages.md) — immediate micro-wins materialized in **Phase 26** (`with_entry` HOF on maps, `linear sqlite::Tx`, 0-byte `sealed struct` witnesses, existing root-class disjointness → Z3/`__restrict`); L1 (`freeze(pool)`), L2 (`local` views), L4 (linear coros) deferred until profiled; L3 (`set`/`yielded`) cut
8. [SoA Parser/AST, V-Style Fast-Build Steals, Direct Native Backend & 1M LOC/sec Target](research_soa_parser_direct_backend.md) — Wave 1 & partial Wave 2 shipped (Phases 22–23); high-ROI incremental speedup materialized as **Phase 27** (`TCC_OUTPUT_EXE`, parallel shard C CodeGen, canonical `TypeExpr *` interning, flat 5B/token SWAR lexer, sparse cold `Node` side maps, 100k-LOC telemetry); full 16B SoA AST + MIR→TPDE gated as **Phase 29B**
9. [GPU Compute & Heterogeneous Formalization (Vx, Bend2, Mojo & Goose)](research_gpu_vx_bend2_mojo.md) — materialized as **Phase 28 (Stages 28A/28B/28C)** on live local GTX 1050 Ti (`sm_61`, `nvcuda.dll` + `/usr/lib/wsl/lib/libcuda.so.1` + `vulkan-1.dll` / `libvulkan.so.1`)
10. [Pluggable compile-time syntax (`#syntax`)](research_pluggable_syntax_hooks.md) — **PARKED off critical path** (empirically audited at ~670–950 C++ LSP LOC / ~2,300–3,100 total LOC for only ~2 LOC marginal gain over Tier 1 + Tier 2; any future revival scoped strictly to bounded DSL islands like `#sql`/`#wire`/`#routes`)
11. [Empirical `#syntax jai` vs. `#platform web` & Low-Noise Core Ergonomics Validation](research_syntax_jai_vs_platform_ergonomics.md) — **PROMOTED to Phase 27B**: Tier 1 (`linear web::Res`, `@static_route`, `#html"""..."""` + `@let`, comptime-slotted `r.query_rows` / `json::write_obj` — 0 C++ / 0 LSP LOC) + Tier 2 (optional newline `;` inside 27A's flat SWAR lexer, `fn = expr`, `const` string/array inference, struct field punning, `_ = expr` — ~205 C++ / ~35 LSP LOC) cuts Fourneau `server.goose` from 138 dense (~230 formatted) LOC → **~76 clean LOC** with 0 throughput regression and 1 canonical dialect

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
| 6. Pluggable `#syntax` | `ReadLineMap` (`//#line`), Stage 0 `#run`, `tag"""..."""` | **Parked off critical path** (validated in [research_syntax_jai_vs_platform_ergonomics.md](research_syntax_jai_vs_platform_ergonomics.md); future revival restricted to bounded DSL islands `#sql`/`#wire`/`#routes`) | General-purpose `#syntax jai(indent)` (~670–950 C++ LSP LOC / ~2,300–3,100 total LOC + dual-dialect tax for ~2 LOC gain over Phase 27B) |
| 11. `#syntax jai` vs. Ergonomics Validation | `#html"""..."""`, 0-byte `ResponsePort` (Phase 26), AVX2 `search.goose` (Phase 26) | **Phase 27B (~400 LOC total):** Tier 1 (`linear web::Res`, `@static_route`, `#html` `@let`, `r.query_rows` / `json::write_obj` — 0 C++ / 0 LSP) + Tier 2 (newline-ASI optional `;` in 27A flat SWAR lexer, `fn = expr`, `const` string/array infer, struct field punning, `_ = expr` — ~205 C++ / ~35 LSP) | General-purpose indentation dialect; Volar LSP `SpanMap` rewrite; separate formatter |
| 7. SoA Parser, V Steals & Direct Backend | `--fast` skips BCE, `constexpr` `Lexer`, `Ast` 64 KiB bump arena, `fast_bundle.o` `libtcc` (Phase 22–23), 128 KiB parallel action-group C sub-sharding (Phase 25) | **Phase 27 (~1.1k LOC):** finish Wave 2 (`TCC_OUTPUT_EXE` Linux cold `--fast` + parallel shard C CodeGen), canonical `TypeExpr *` interning (O(1) pointer equality), flat 5B/token SWAR lexer, sparse cold `Node` side maps + template `Children`, 100k-LOC stage telemetry. **Phase 29B (conditional):** full 16B SoA AST + parallel TC + SoA MIR → TPDE | Rewriting out of C++20; weakening lifetime/provenance checks; ad-hoc AST-to-bytes backend bypassing MIR |
| 8. Value-Semantic Languages (Hylo, Vale, Swift, OxCaml, FBIP) | value semantics, root-tracked borrows, `SliceRestrict` auto-`__restrict`, NRVO, `linear` + `sealed`, `T&<u32 in pool>` *(Note: `distinct`/`chunk` were NOT merged in Phase 22)* | **Phase 26 (~200 LOC):** Hylo `with_entry` projection HOF on maps, `linear sqlite::Tx`, true 0-byte `sealed struct Foo {}` erasure (`ResponsePort`/`StreamPort`/`ValidUtf8Witness`), feeding existing root-class disjointness into `z3prove.h`. **Deferred until profiled:** `freeze(pool)`, `local` view structs, linear coro `cancel(f)` | Universal generational refs; refcounting/ARC/CoW; Rust `'a` lifetimes; implicit destructors; `set`/`yielded` subscripts (L3); adding `distinct` syntax where `SliceRestrict` already works |
| 9. Unified `#` Comptime Syntax | **DONE (Phase 24.0):** `#if`/`else [if \| #if]`, `#for`, `#assert` (stmt + file scope), `#requires`, 43/43 tree-sitter parity | Keep ~15-LOC legacy `const if`/`const for` parser aliases indefinitely for conflict-free upstream merges | Deleting legacy `const` aliases (causes merge churn); `#insert f()` shorthand; moving `#if`/`#for` into `#syntax` |
| 10. GPU Compute (Vx, Bend2, Mojo) | vendored `cute_spirv` (`src/gfx.h`), `par for` + `ParCheck`, `soa struct`, `u32 in a`, `linear`+`sealed`, Z3 `@monoid`, `tools/tla/`, live GTX 1050 Ti (`sm_61`, `nvcuda.dll` + `/usr/lib/wsl/lib/libcuda.so.1`) | **Phase 28 (28A/28B/28C):** 28A zero-SDK `dlopen` `packages/cuda_rt/` + `stdlib/gpu.goose` (`linear GpuBuf`/`PendingCopy`/`ComputePass`, `TileView`, 0-byte witnesses) + `gpu_stream.tla`; 28B proven `abortfree` `@gpu_kernel` over `soa struct` + `u32 in a` → direct PTX + GLSL (`cute_spirv`) + `--verdict` GPU section + CPU/GPU differential twins; 28C `SharedTile<T, N>` (`#assert` SMEM) + uniform `workgroup_barrier()` + Z3 `@monoid` 2-level `gpu reduce` | MLIR/LLVM 22; dynamic HVM nets; raw 1,200-LOC Vulkan boilerplate (use `gfx` as optional adapter); premature GPU TLA+ hashing before PCIe break-even proof; dependent-type proof scripts |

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
    P0["Phase 0 (DONE):<br/>compiler fixes & fast parsers"]
    P22["Phase 22 (DONE):<br/>os/fs/proc, LSP cache, WSL2 baseline"]
    P23["Phase 23 (DONE):<br/>comptime, interpolation, #35;platform, zig cc"]
    P24["Phase 24 (DONE):<br/>#35;if/#35;for, web platform, io_uring, TLS 1.3"]
    P25["Phase 25 (DONE):<br/>TLA+ Tier-2, 256 vars, PlusCal, tlc.wasm, auto"]
    P26["Phase 26: Verification & Hot-Path<br/>extern ensures, Z3 Slice/Pop/assert nobc,<br/>SARIF + LSP inlays + --bce-hot, 0-B sealed,<br/>wired AVX2 search.goose, web::entry_sim"]
    P27["Phase 27: Compiler Speed (27A) &<br/>Tier 1+2 Ergonomics (27B)<br/>TCC_OUTPUT_EXE, interned types, flat SWAR lexer,<br/>opt ';', fn = expr, web::Res, #35;html Fourneau"]
    P28["Phase 28: Verified GPU Track (G1-G3)<br/>cuda_rt dlopen + stdlib/gpu + gpu_stream.tla,<br/>abortfree @gpu_kernel PTX/GLSL + twins,<br/>SharedTile + barrier + Z3 @monoid reduce"]
    P29["Phase 29: Deep Formal v3 & Optional SoA/MIR<br/>29A: k-induction/Spacer CHC, sealed struct invariant<br/>29B (conditional): 16B SoA AST + MIR -> TPDE"]
    P0 --> P22 --> P23 --> P24 --> P26
    P23 --> P25 --> P26
    P26 --> P27 --> P28 --> P29
```

| Phase | Theme | Exit gate (measured) | Dogfood gate |
| --- | --- | --- | --- |
| **0 (DONE)** | Compiler fixes, unity/WSL2 & fast parsers | `phase0_verify` **28/28**; `valid_utf8` 7.0× (6.6 GB/s), `base64_url` 3.55×, `parse_uint` 2.53×, `csv_scan_tape` 2.07× (3.1 GB/s), `ordered_dictionary` 5B/slot | `tools/tla`, `stdlib/cap`, `bench/fourneau` |
| **22 (DONE)** | Returning APIs, DX wins & WSL2 `fourneau-zig` baseline | `phase22_verify` **40/40**; LSP warm edit **15.8 ms**; `fourneau-zig` baseline measured on WSL2 (5.4 MiB RSS vs 20.2 MiB) | `tools/tla`, `stdlib/build.goose`, `bench/fourneau` |
| **23 (DONE)** | Comptime 80/20, `"${x}"`, `sh"..."`, `#platform`, `zig cc` | `phase23_verify` **12/12** + cross-compiled PE32+ & ARM64 musl; `--fast` `libtcc` `fast_bundle.o` **539–697 ms**; 42/42 tree-sitter | 5 Python scripts ported (<1.0× LOC); `build.goose` C DAG |
| **24 (DONE)** | `#if`/`#for`, `web` platform, `io_uring`, TLS 1.3/kTLS | `phase24_verify` **10/10**; `server.goose` **138 LOC**; beats `fourneau-zig` on h2c **1.13×** (481k), Catalog **1.17×** (96k), SSE **1.54×** (243k), TLS+H2 **485k**; **6.5 MiB RSS**; 43/43 tree-sitter | `bench/fourneau/server.goose` on `#platform web;` |
| **25 (DONE)** | TLA+ Tier-2, 256 vars, PlusCal, `tlc.wasm`, `auto`, C shards | `phase25_verify` **10/10**; `tla_ci` **17/17** (3.0 s WSL2); `tlc.wasm` **3.0 MiB** (20 ms on Node WASI); 8w RSS **31.7 MiB** (102 ms, 1.92×); cold sharded build **2.25× faster** (`6.28 s` vs `14.15 s`) | `tools/tla/auto.goose` (`#platform script;`), extended `fourneau_conn.tla` |
| **26** | Verification closure, 0-B `sealed`, AVX2 `search.goose` & `web::entry_sim` | `extern fn ensures` + Z3 `Slice`/`Pop`/field-`Dot`/`assert` `nobc`; `--verdict --format=json\|sarif` + `<5 ms` cached LSP inlays + `--bce-hot`; `sizeof<ResponsePort>() == 0`; `--contracts-prop` shrinks failing input; wired AVX2 `search.goose` pushes `csv::scan_tape` **> 4 GB/s** & JSON **> 8 GB/s**; `checks::max_coro_frame(64)`; `goose sim` replays failing `web` seed byte-for-byte | `html`/`csv`/`json`/`http` use `search.goose`; `http::ResponsePort`/`StreamPort` 0-byte; `linear sqlite::Tx`; `with_entry` on maps; `web::entry_sim` on Fourneau |
| **27** | Incremental compiler speedup (**27A**) + Tier 1 & Tier 2 low-noise ergonomics (**27B**) | **27A:** 96k-LOC cold `--fast` **≤ 450 ms** (≥ 200k LOC/s); Lex+Parse **≥ 3× faster**; AST peak RSS **-30–40%**; byte-identical C on golden corpus; 0 ASan/LSP leaks. **27B:** `bench/fourneau/server.goose` **≤ 85 clean formatted LOC** (down from 138 dense / ~230 formatted) with **0 req/s regression** (still ≥ 485k H2+kTLS, byte-exact 8,700 B Roux catalog), 100% tree-sitter & LSP/format parity | `bench/compile_cost.goose` automated stage telemetry + rewritten `bench/fourneau/server.goose` using `web::Res`, `@static_route`, `#html`, `r.query_rows`, optional `;`, `fn = expr` |
| **28** | Verified GPU Compute Track (28A G1 → 28B G2 → 28C G3) on GTX 1050 Ti | `gpu_stream.tla` in `tla_ci`; compile-fail tests for unawaited `PendingCopy`, leaked `GpuBuf`, unproven OOB kernel, non-uniform barrier, non-monoid `gpu reduce`; CPU vs GTX 1050 Ti bit-exact / ≤ 1 ULP twins on Win + WSL2; published PCIe break-even & GB/s table | `stdlib/gpu.goose` + `packages/cuda_rt/` (`dlopen`) + `test/gpu_twins_verify.goose` + `bench/gpu/` (`saxpy`, `blur`, `mandelbrot`, columnar scan, `reduce`) |
| **29** | Deep Formal v3 (29A) & Conditional SoA/MIR Backend (29B) | **29A:** k-induction / Z3 Spacer CHC proves non-1-inductive loops & `tla2goose`/`auto.goose` safety pre-checks within bounded `rlimit`; `sealed struct invariant` proved once per mutator with 0 caller re-checks. **29B (conditional):** triggered only if Phase 27 cold build hits a real ceiling (target ≥ 1M LOC/s) | Spacer pre-check integrated in `tools/tla/auto.goose`; `sealed struct invariant` on `Ring<T>`, `ConnSlot`, `H2Conn` |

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

### Phase 26 — Verification Closure, Zero-Byte `sealed` Witnesses, Wired AVX2 `search.goose` & `web::entry_sim` — ✅ DONE (`test/phase26_verify.goose`: 11/11 PASS on Windows & WSL2; `test/tla_ci.goose`: 17/17 PASS; `tree-sitter test`: 43/43 PASS; 3-round `/ponytails` review **CONVERGED**)
1. **✅ Z3→BCE Closure, `extern fn ... ensures` & Root-Class No-Alias (`src/parser.h`, `src/ast.h`, `src/typecheck_calls.h`, `src/z3prove.h`, `src/bce.h`, `src/codegen_builtins.h`, `src/codegen_soa.h`)**:
   - Allowed `requires`/`ensures` contracts on `extern fn` (before or after `= "symbol"`, rejecting `old(...)`), typechecked onto `FnSpec::{ext_requires,ext_ensures,ext_result}`, consumed soundly in BOTH Z3 (`ModularCall` with `all_req_ok` gating & unmodeled `ext_requires` tracking) and BCE (`ApplyExternEnsures` with pre-`BumpVar` argument capture & `NoWrap` guard); annotated `popcount`, `clz`, `ctz`, `find_byte`, `find_any`, `nibble_find16_raw`, `html::escape_scan`, `http::find_crlf`;
   - Closed Z3→BCE elision gaps: `SliceExpr::nobc` (with conservative `^k` `from_end` handling + `sub.len == hi - lo`), `Call::nobc` on `B_POP` / `B_POP_N` (both regular & SoA arrays), field-rooted `s.arr[i]` / `s.arr.len` (`Dot` base with full `flens`/`farrs` tracking), and trap-free `B_ASSERT` elision via strict `IsSideEffectFree` allowlist;
   - Wired exact, concrete, non-component, flat-ref/slice parameter root-class disjointness (`FnSpec::roots`/`views`, excluding `export fn` and `var` params) into `z3prove.h` `MayAlias` / `Havoc` / `ForgetByEffects`.
2. **✅ Unified CI Quality Pipeline: SARIF `--verdict`, `<5 ms` Cached LSP Inlays, `--bce-hot` & Prop Shrinking (`src/utils.h`, `src/z3prove.h`, `src/bce.h`, `src/lsp_features.h`, `src/propgen.h`, `src/main.cpp`)**:
   - Added `--verdict --format=text|json|sarif` (valid SARIF 2.1.0 + JSON reusing `JsonQuote`, covering contracts, `@law`, `overbudget`, BCE index/pop/slice/assert elision, escapes, and surviving mutants);
   - Persisted content-hashed (`#hash <Hex16>`) per-file verdict badges under `GOOSE_HOME/build/z3cache/verdicts/` and wired `<1 ms` cached LSP inlay badges (`✓ proved`, `✓ monoid`, `⚠ kept`) into `InlayHints` (`src/lsp_features.h`) with stale-hash and line-count guards;
   - Added `--bce-hot` static loop-depth heatmap ranking kept checks (`depth` desc) + `--z3-bounds=hot` scoping Z3 bounds queries strictly to `bce->hotnodes` (`loopdepth >= 1`);
   - Added binary/delta counterexample shrinking (up to 96 steps, shrinking ints to exact boundary & grow-shrink/slice lengths) to `--contracts-prop` (`src/propgen.h`).
3. **✅ Zero-Byte `sealed struct` Witnesses, Coro Layout Check & Value-Semantic Micro-Wins (`src/parser.h`, `src/ast.h`, `src/typecheck_{nodes,exprs,linear,types,builtins,flow}.h`, `src/type_queries.h`, `src/comptime.h`, `tree-sitter/grammar.js`, `stdlib/`, `packages/sqlite/`)**:
   - Implemented `sealed struct Foo {}` (unforgeable via literals, `default<T>()`, `resize()`, or omitted fields outside declaring file / `trusted fn`), true `sizeof == 0` in `TypeByteSize` & `decl_layouts()`, and converted `http::ResponsePort`, `http::StreamPort`, `http::ValidUtf8Witness`, and `html::SafeHtmlWitness` to **0-byte `sealed struct`s** *(preserving live offsets on `BodyPort`/`ChunkPort`)*;
   - Added `linear sqlite::Tx` (`sealed struct Tx` + `begin_tx`/`begin_tx_cap`/`commit`/`rollback` backed by cached `run_tx_stmt`) and Hylo-style single-probe `with_entry` / `with_existing` projection lenses on `stdlib/dictionary.goose` & `stdlib/ordered_dictionary.goose`;
   - Exposed `st->coro` (`LAYOUT_CORO = 2`, accurate hidden-field alignment) in `decl_layouts()` + `checks::max_coro_frame(max_bytes)` in `stdlib/checks.goose`.
4. **✅ Wired AVX2 `stdlib/search.goose` + Exhaustive 0..256 LUT Proof (`src/runtime/{runtime_impl,runtime_os}.h`, `src/runtime_inline.cpp`, `stdlib/{search,html,csv,json,http}.goose`)**:
   - Added runtime-CPUID-dispatched **AVX2 32-byte** `gs_nibble_find32_avx2`, `gs_scan_mask64_{tables,blocks}_avx2`, and `gs_html_escape_scan_avx2` (with MSVC `__declspec(noinline)` + Clang/GCC `__attribute__((target("avx2")))` guards);
   - Wired `stdlib/search.goose` across `html.goose` (`LUT_HTML`), `csv.goose` (`LUT_CSV`), `json.goose` (`LUT_JSON_ESC` with inline 8B SWAR short-key fast path), and `http.goose` (`LUT_HTTP_CTL` RFC 9110 header-name CTL defense + `LUT_CRLF`), plus exhaustive 0..256 `#run search::assert_all_luts()` compile-time proof;
   - **Verified single-core 16 MiB AVX2 throughput**: Windows Clang 23: **HTML `12.0 GB/s`**, **JSON `16.0 GB/s`**, **CSV `13.5 GB/s`**, `byte_mask64` `3.71 GB/s`; WSL2 GCC 15.2: **HTML `9.55 GB/s`**, **JSON `7.79 GB/s`**, **CSV `7.93 GB/s`**, `byte_mask64` `3.95 GB/s`.
5. **✅ Closed-Loop `web::entry_sim` (`stdlib/platform/web.goose`)**:
   - Implemented `web::entry_sim(Params)` driving `__web_dispatch(ctx, w)` directly in-memory under `stdlib/sim.goose` with `:memory:` SQLite, safe `writer_tid = -2` guard, `sim::verify_fired` + `sim::verify_sometimes`, JSONL `--trace` output, and deterministic byte-for-byte `--seed` replay.

### Phase 27 — Incremental Compiler Speedup (27A) & Tier 1+2 Low-Noise Ergonomics (27B)

#### 27A — Incremental Compiler Speedup (Wave 2 Finish, Canonical Interned Types & Flat SWAR Lexer)
1. **Finish Wave 2 Fast-Build Steals (`src/jit.h`, `src/build.h`, `src/codegen.h`)**:
   - In-process `TCC_OUTPUT_EXE` linking for Linux ELF cold `--fast` (eliminating external linker fork where compatible, falling back cleanly to `lld`/`mold` for external native libs);
   - Parallel per-shard C CodeGen (pre-assign `SpecName` + `CT`, emit function bodies into per-thread shard buffers before linking).
2. **Canonical `TypeExpr *` Interning (`src/ast.h`)**:
   - Intern `ConstOf`/`PlainOf`/`LinearOf`/`RefTo`/`SliceOf`/`ArrayOf` in a flat hash table on `Ast` returning canonical `TypeExpr *` pointers — delivers O(1) pointer equality `a == b` in `TypeEq`/`TEq` and eliminates qualifier allocation churn without a 35-header `TypeId` rewrite.
3. **Flat 5-Byte/Token SWAR Lexer & Slimmed Hot AST Nodes (`src/lexer.h`, `src/parser.h`, `src/ast.h`)**:
   - Pre-lex each file into parallel `uint8_t tag[]` + `uint32_t byte_off[]` with SWAR whitespace/ident skip (O(1) `tags[pos + k]` lookahead, parallel per-file lexing, eliminates tentative-parse re-scanning);
   - Move cold vectors on `Call`/`Binary` (`rightkills`, `dispatch`, `fmtspecs`, `fmtcontexts`, `fvparams`, `fvremap`) into sparse `Ast` side maps and replace `std::function` in `Node::Children` with a template visitor.
4. **Automated 100k-LOC Stage Telemetry (`bench/compile_cost.goose`)**:
   - Stage-by-stage ms + peak RSS benchmark (Lex, Parse, Typecheck, BCE, CodeGen, TCC, Link) across `tlc`, `fourneau`, `goose_in_goose`, and 96k-LOC synthetic — target: **96k-LOC cold `--fast` ≤ 450 ms (≥ 200k LOC/s), Lex+Parse ≥ 3× faster, AST peak RSS -30–40%**.

#### 27B — Tier 1 (`#platform web` & `#html`) & Tier 2 (Core Low-Noise Polish) Ergonomics
Validated in [research_syntax_jai_vs_platform_ergonomics.md](research_syntax_jai_vs_platform_ergonomics.md); directly leverages **Phase 26** (0-byte `ResponsePort` + AVX2 `search.goose`) and **27A** (flat SWAR token stream):
1. **Tier 1 — Zero-Compiler-Cost `#platform web` & `#html` Ergonomics (`stdlib/web_rt.goose`, `stdlib/platform/web.goose`, `stdlib/html.goose`, `stdlib/json.goose`, ~180 Goose LOC, 0 C++ / 0 LSP LOC)**:
   - **`linear struct web::Res`**: bundles `(ctx: web_rt::Ctx&, port: linear http::ResponsePort, w: u8[>..]&)` at 0 extra bytes (via Phase 26's 0-byte `ResponsePort`) with fluent linear-consuming methods (`r.text`, `r.bytes`, `r.html`, `r.json`, `r.datastar`, `r.db_write`, `r.body`, `r.query`, `r.scratch`) — eliminates 12× repeated 65-char handler signatures while keeping static exactly-once response proofs;
   - **`@static_route(route, mime, body [, close = true])`** in `stdlib/platform/web.goose`: comptime-bakes raw HTTP/1.1 keep-alive/close responses + H2 direct bodies (eliminates manual `RESP_PT_KA`/`RESP_PT_CL`/`RESP_CH_CL` constants);
   - **`#html"""..."""` `@let` binding & value formatters** (`stdlib/html.goose`, ~15 LOC): enables `@let name = expr` inside `#html` templates and zero-alloc `html::append_hole` value formatters (`Kr`, `Day`, `TwoD`);
   - **Comptime-slotted `r.query_rows(sql)` + `sqlite::tx` + `json::write_obj`**: replaces manual `ctx.st_*` statement caching, `stmt_reset`, `ctx.scratch.clear()`, and hand-escaped JSON strings with zero allocations;
   - **Dogfood gate**: rewrite `bench/fourneau/server.goose` onto Tier 1 + Tier 2 (**138 dense / ~230 formatted LOC → ≤ 85 clean formatted LOC**, byte-exact 8,700 B Roux catalog, **0 throughput regression** on Fourneau H2+kTLS/H1/Catalog/SSE/Conduit, verified with `web::entry_sim`).
2. **Tier 2 — Surgical Low-Noise Core Syntax (`src/lexer.h`, `src/parser.h`, `src/typecheck*.h`, `src/format.h`, `src/lsp_features.h`, `tree-sitter/grammar.js`, ~205 C++ LOC incl. ~35 LSP LOC)**:
   - **Optional Semicolons at Newline (Go/Swift ASI rule)** emitted directly inside 27A's flat SWAR lexer (after ident, literal, `)`, `]`, `}`, `return`, `break`, `continue`), while keeping explicit `;` fully valid for multi-statement lines and conflict-free upstream merges;
   - **Single-Expression `fn` (`=` body)**: `fn f(x: i64) -> i64 = x * x` / `fn echo(r: linear web::Res) = r.bytes(...)` (keeps `fn` grep & O(1) parser error-recovery anchor);
   - **`const` Type Inference for Strings & Fixed Arrays**: `const JWT_SECRET = "..."`, `const CAT_MONS = [31, 28, ...]`;
   - **Struct-Literal Field Punning** (`Point { x, y }`) and **Bare `_ = expr` Discard** (without ceremonial `let _ =`);
   - **Exit gate**: 100% pass across `format.py`, `lsp_protocol.py`, `tree-sitter/build.py --check`, and `phase27_verify.goose`.

### Phase 28 — Verified GPU Compute Track (Stages 28A → 28C on Live GTX 1050 Ti `sm_61` Win + WSL2)
1. **Stage 28A (G1 — Safe GPU Host Runtime + Zero-SDK CUDA Driver, ~300 LOC, 0 compiler changes)**:
   - Zero-SDK `dlopen` `packages/cuda_rt/` (`nvcuda.dll` on Windows / `libcuda.so.1` on Linux/WSL2, matching Phase 24's `libssl.so.3` pattern) + optional `gfx` Vulkan adapter;
   - `stdlib/gpu.goose`: `DeviceContext`, `linear GpuBuf<T>`, `linear PendingCopy<T>` (structural seam token), `linear ComputePass`, `TileView<T>`, and Phase 26 0-byte `sealed` witnesses (`Synced`, `CoalescedLayout`);
   - Formal model `docs/design/gpu_stream.tla` verified in `tla_ci.goose` (double-buffered async DMA ring + fence/generation ABA guards);
   - Verified on live GTX 1050 Ti (`saxpy`, `blur`, `mandelbrot` matching CPU `par for` bit-exact / ≤ 1 ULP, plus compile-fail linear resource tests).
2. **Stage 28B (G2 — Proven `abortfree` `@gpu_kernel` Lowering, ~600 LOC)**:
   - Reuse `ParCheck` write-disjointness + `bce`/`z3prove` `nobc` (`abortfree`) over `soa struct` + `u32 in a` (plus 2D tiled indexing support);
   - Direct PTX emitter for the narrow `u32`/`i32`/`f32` `soa` kernel subset (zero external Clang/LLVM needed on Windows or Linux) + GLSL 450 emitter piped into vendored `cute_spirv` (`src/gfx.h`) for portable SPIR-V/MSL/HLSL;
   - Wire GPU kernel proof counts into Phase 26's `--verdict --format=sarif` + `test/gpu_twins_verify.goose` (CPU `par for` vs GTX 1050 Ti differential twins) + published PCIe break-even & GB/s table in `bench/gpu/`.
3. **Stage 28C (G3 — `SharedTile<T, N>`, Uniform Barriers & Z3 `@monoid` `gpu reduce`, ~350 LOC)**:
   - `SharedTile<T, N>` with `#assert sizeof<SharedTile<T, N>> <= GPU_SMEM_BYTES` (48 KiB on `sm_61`), structurally uniform `workgroup_barrier()` check in `ParCheck`, and two-level workgroup tree reduction (`gpu reduce`) requiring Z3-proved `@monoid(id)`. *(GPU TLA+ frontier hashing gated on G2 PCIe break-even data.)*

### Phase 29 — Deep Formal v3 (29A) & Conditional SoA/MIR Native Backend (29B)
1. **Stage 29A — Bounded k-Induction / Z3 Spacer CHC & `sealed struct invariant`**:
   - Bounded loop k-induction (`k=2..4`) + `Z3_mk_fixedpoint` Spacer CHC for non-1-inductive loop invariants and `tla2goose`/`auto.goose` safety pre-checks (skipping multi-million-state BFS when Spacer proves safety within a fixed `rlimit`);
   - `sealed struct ... invariant P` proved once at every declaring-file mutator exit and granted automatically to all callers with 0 runtime re-checks (`Ring<T>`, `ConnSlot`, `H2Conn`).
2. **Stage 29B (Conditional — gated on Phase 27 100k-LOC telemetry)**:
   - Full 16B `uint32_t NodeIdx` SoA AST + parallel two-phase body typecheck + SoA MIR → TPDE direct x86-64/ARM64 native backend (staying in C++20, targeting ≥ 1M LOC/s) **only if** Phase 27 cold builds hit a real ceiling; evaluate `freeze(pool)`, `local` view structs, and linear coro frames (`cancel(f)`) once dogfood counts justify them.

---

## 4. Simplification & Cut Log (Why Superficial / Redundant Items Were Removed)

| Was (in earlier plan or research doc) | Now | Why |
| --- | --- | --- |
| `stdlib/script.goose` SDK / `--script` / `#fmt` / `#out` / `Str` aliases | Returning `os`/`fs`/`proc` + `#platform` + `"${x}"` (Phases 22–23) | One general mechanism per need |
| `distinct` syntax → Z3/BCE/`__restrict` | Existing specialization root-class disjointness (`SliceRestrict` + `z3prove.h`, Phase 26) | `distinct` was never merged; `SliceRestrict` already emits `__restrict` with 0 new syntax |
| Compiler `@optimize_egraph` C++ pass | Cut (keep `stdlib/egraph.goose` as a library) | GCC/Clang `-O2` already optimizes bitvector kernels better than a C++ AST↔Goose bridge |
| Z3 `@law` for 256-byte `pshufb` nibble LUT | 10-LOC exhaustive `0..256` `#assert`/test (Phase 26) | Exhaustive check over 256 bytes is instant (<0.1 ms) and 100% sound with 0 C++ Z3 code |
| Teddy multi-needle search / PGO in `--bce-hot` / `#html` batching | Cut; keep AVX2 `gs_nibble_find32` + static loop-depth `--bce-hot` | All hot Goose workloads are single-byte char classes; Catalog already beats `fourneau-zig` 1.17× |
| `#syntax jai` (`research_pluggable_syntax_hooks.md`) | Permanently parked; replaced by **Phase 27B** Tier 1 + Tier 2 | Validated in [research_syntax_jai_vs_platform_ergonomics.md](research_syntax_jai_vs_platform_ergonomics.md): ~670–950 C++ LSP LOC (~2,300–3,100 total) + dual-dialect tax for ~2 LOC gain over Phase 27B (~400 LOC total, ~35 LSP LOC); future `#syntax` revival scoped strictly to bounded DSL islands (`#sql`/`#wire`/`#routes`) |
| Delete legacy `const if`/`const for` parser aliases | Keep ~15-LOC parser alias indefinitely | Zero maintenance cost and keeps upstream `aardappel/goose` merges conflict-free |
| Full 16B SoA AST + TPDE native backend immediately | Split: Phase 27 incremental speedup (~1.1k LOC) first; Phase 29B gated on telemetry | Captures 70–80% of the speed win without freezing AST evolution during Phases 26 & 28 |
