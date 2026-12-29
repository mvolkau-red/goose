# Research: Frontier & Hardened WebAssembly for Gfork (`wasm32` / `wasm64`, Pre-Write `GS_GROW_CHECK`, SIMD128 `v128`, Zero-C++ JS/TS/WIT Bridge & Verified WebGPU Twin)

> [!NOTE]
> **Implementation Feedback (`HEAD d5ec7774`, 2026-12-20; updated 2026-12-29)**: All 6 `P0-1..P0-6` blockers shipped in Stage 37A-4 (`W0–W2`); WGSL shipped via `src/gpu_wgsl.c` (71 C LOC + vendored `cute_spirv.h`, not ~240 C++ `WgslEmitter`); `gs_v32_permd_u32_hw` (`src/runtime/runtime_ext.h:1822-1835`) and `--cpu=relaxed-simd` (`src/build.h:244-248`, `src/runtime/runtime_ext.h:1769-2038`) are **now wired**. **Live gaps** (`correction_plan.md` `CP-208`): `W3`/`W4` (`GS_GROW_CHECK` loop-hoist, in-browser `tlc.wasm` in `doc_serve`, `gfork-duck.wasm`) and 1-op `i32x4.relaxed_dot_i8x16_i7x16_add_s` for `u7 × i8` (`research_tinyasr_and_int4_simd_synergies.md` #2) remain unbuilt/demand-gated (`54B` `wasm_frontier`). Line drifts: `gs_colhdr` `:984`, `gs_reserve_region` `:867`, `gs_sp_newnode` `:1141`.

> **Date**: 2026-12-16 *(3-Agent Adversarial Synthesis: Frontier Explorer × Field Reuser × Safety/Architecture Auditor + Judge Verdict)*  
> **Guardrails**: **0 new language keywords** · **5-Axiom Core intact** · **`docs/agents.md ≤ 110 lines` (at most +1–2 lines)** · **0.0% native x86_64/ARM64 runtime regression** · **0% `stdlib/` bloat** · **Conflict-free `aardappel/goose` upstream merges**  
> **Companion Blueprints**: [Running Goose on WebAssembly (Upstream Proposal)](wasm.md) · [Phases 37–40+ Future Roadmap](future_plan_phases37_plus.md) · [External Storage Bridges (Zig/Roc/C-ABI)](research_external_storage_bridges_zig_roc_cabi.md) · [GPU Portability, Hybrid & Scale](research_gpu_portability_hybrid_and_scale.md)

---

## 1. Ground-Truth Audit: Upstream vs. Gfork Today (Live Codebase Reality)

1. **Upstream `aardappel/goose` (`master`)**: Contains **zero WASM implementation** — only the unimplemented design note [docs/design/wasm.md](wasm.md) (outlining fixed partitions vs. relocating `u64` handle stacks) and community discussion (Issue #246 on 32-bit/embedded stack shrinking).
2. **Gfork (`fork`, Phase 23/25 `df3c751a`)**: Already wires `--target wasm32-wasi` (via `zig cc`, `src/toolchain.h:34-115`, `src/build.h:163,218,595`), WASI runtime guards (`src/runtime/runtime*.h`), `TARGET_OS == "wasi"` / `TARGET_ARCH == "wasm32"`, and `stdlib/build.goose::run_wasmtime()`, proven by a 3.0 MiB `tlc.wasm` running `par_pool.tla` in 20 ms under Node.js WASI.
3. **Six Live P0/P1 Soundness & Usability Blockers Discovered in Code Audit**:
   - **P0-1 — 3-Way `wasm32` ABI Corruption (`src/codegen_types.h:251-255, 311-317` & `src/type_queries.h:257-282`)**:
     - Under Clang `#pragma pack(push, 1)` on `wasm32` (`ptr_bytes = 4`): `T*` = **4 B**, `gs_rref` = **8 B**, `sl_T` (`{ T* data; int64_t len; }`) = **12 B**, `gs_rhdr` (`{ uint8_t* base; int64_t len; }`) = **12 B** (16 B on x64).
     - Today `CodeGen::FixedSize` hardcodes 64-bit sizes (`TY_REF` = `8/16`, `TY_SLICE` = `16`), `PadAlign` hardcodes `8`, and `TypeByteSize` returns `ptr_bytes * 2` (**8 B**) for `TY_SLICE` and `ptr_bytes * 3` (**24 B on x64 / 12 B on wasm32**, falsely assuming a `cap` field!) for `gs_rhdr`. Pushing slices into a growable array bumps `top += 16` while C indexes at stride 12 — **instant memory corruption on element 2**; `WholeStore` reads 8 bytes out of a 4-byte `T*` stack local!
   - **P0-2 — Unpacked `gs_colhdr` vs. Packed `gs_rhdr` SoA Corruption (`src/runtime/runtime_impl.h:808, 875`)**:
     - `gs_rhdr` (`codegen_types.h:571`) is inside `#pragma pack(push, 1)` (12 B on `wasm32`, `len` at `+4`), while `gs_colhdr` (`runtime_impl.h:808`) is outside `#pragma pack(1)` (16 B on `wasm32`, `len` at `+8`). `memcpy(&h, gs_colnotes[j].h, sizeof h)` over-reads and corrupts `h.len`.
   - **P0-3 — 100% Unchecked Stack & SoA Column Overruns (`GS_STACK_GAP = 0`, `runtime.h:138`)**:
     - WASM linear memory has no guard pages. With zero pre-write growth checks across `codegen_*.h` and `runtime*.h`, exceeding 4 MiB on *any* stack or SoA column silently corrupts neighboring allocations and allocator metadata.
   - **P0-4 — Three 64 KiB C Shadow-Stack Overflow Bombs (`runtime_os.h:218, 2191, 2201` + `build.h:512-529`)**:
     - `gs_os_read_stream`, `gs_os_read_stdin`, and `gs_os_read_stdin_max` each declare `uint8_t buf[65536];` on the C stack, while `build.h` passes **no** `-Wl,-z,stack-size=...` for WASI (`wasm-ld` defaults to a **64 KiB** shadow stack → instant silent `.data`/`.bss` smash on first `read_file`/`read_stdin`!).
   - **P0-5 — Host-64 vs. Target-32 `#run` Comptime Poisoning (`src/comptime.h:1132`)**:
     - `comptime.h:1132` sets `subp->target = tgt` (`ptr_bits = 32`) on a subprogram that executes on **64-bit host TinyCC JIT**, and `B_CT_BAKE` (`codegen_builtins.h:208, 228`) serializes host 64-bit struct bytes expecting `blob.size() == FixedSize(t)` on 32-bit target.
   - **P0-6 — Eager 4 MiB `calloc` Per Stack + Dead-Stripped Exports + Broken Reactor Linking**:
     - `gs_os_reserve` (`runtime_impl.h:482`) calls `calloc(1, 4 MiB)` per stack (10–35 stacks = **40–140 MiB** zeroed at boot, instant OOM on 128 MiB Cloudflare Workers & mobile Safari).
     - `src/codegen_emit.h:1183, 1238` only emits `__declspec(dllexport)` on `_WIN32` (zero `__attribute__((export_name("...")))` on `__wasm__` → `wasm-ld` strips every `export fn`, `goose_init`, `goose_exit`).
     - `src/build.h:192, 506, 583` passes `-fPIC`, `-shared`, and `.so` instead of `-mexec-model=reactor` and `.wasm`; `usesthreads` fails with raw linker errors instead of a clean compile error; `runtime_os.h:24` lacks `|| defined(__wasi__)` for `<sys/random.h>` (`getentropy`); **zero** automated WASM tests exist in `test/`.

---

## 2. 2025–2026 Ecosystem Reality Check (Informing Our Architecture)

- **WASM 3.0 & Memory64 (`wasm64`)**: Standardized in WASM 3.0; shipped by default in Chrome 133+, Firefox 134/143+, Safari, and Wasmtime. Breaks the 4 GB cap with 64-bit ABI parity, **but** carries a real **10–100% slowdown** on pointer-heavy workloads vs. `wasm32` (larger pointers, 64-bit address math, per-access JIT bounds checks vs. `wasm32`'s 4 GB guard-page fast path). **Implication**: Keep **`wasm32`** as the high-speed default for browser/edge/CLI (`<128 MiB–2 GiB`), and pair it with **`wasm64-wasi`** for server-side Wasmtime multi-GB analytics & huge state spaces!
- **SIMD128 (`v128`) & Relaxed SIMD**: Baseline SIMD128 is universal (**95%+** global browser sessions, Wasmtime, V8, Cloudflare Workers). Relaxed SIMD is hardware-non-deterministic (Chrome/Firefox 145+, slower Safari rollout). **Implication**: Enable **deterministic baseline `-msimd128` by default** on WASM (preserving Gfork's bit-exact browser == server == `goose sim` VOPR invariant!); gate `-mrelaxed-simd` strictly behind opt-in `--cpu=relaxed-simd`.
- **WASI 0.2 (`wasip2`) / WASI 0.3 & Component Model**: WASI 0.2 is production-mature in Wasmtime; WASI 0.3 adds native `async`/`stream<T>`/`future<T>`. Zig targets core Wasm (`wasm32-wasi` / `wasm32-freestanding`) cleanly and composes into components via external WIT tooling (`wasm-tools` / `jco`). **Implication**: Emit clean `.wit` + ESM JS/TS bindings from pure-Goose `packages/gfork_bridge/glue.goose` (**0 C++ LOC**), rather than embedding a C++ WIT/Canonical-ABI compiler inside `goose`!

---

## 3. Judge's Synthesis: Resolving the 5 Architectural Clashes

| Clash | Frontier Explorer (Agent 1) | Field Reuser (Agent 2) | Safety Auditor (Agent 3) | **Judge's Binding Verdict** |
|---|---|---|---|---|
| **1. Stack Growth Checks** | BCE/Z3 loop-hoisted GCE + `(top, lim)` in `PlanTopCaches` (<2% tax) | Put `gs_check_grow` inside `CodeGen::Bump()` + `PlanTopCaches` (~45 LOC) | **`Bump()` is POST-WRITE = UNSOUND!** 11 growth classes (incl. `AlignStk` wraparound, `soa`, `gs_fmt_quoted`, varints, `from_bytes`, `B_RESIZE` mul-overflow). Rely on Clang LICM for `stk->lim`. | **Agent 3 safety + Agent 1 loop-hoisting.** 100% **pre-write** `GS_RESERVE` / `GS_RESERVE_MUL` / `GS_COLS_CHECK` across all 11 classes; let Clang `-O2` LICM hoist `stk->lim` (no `ExpandTopMarkers` bloat); add ~25-LOC BCE counted-loop pre-reserve in Phase 38A; prove 100% coverage via native `-DGS_GROW_CHECK=1 -DGS_STACK_RESERVE=65536` + real `PROT_NONE` guard-page torture gate! |
| **2. Memory Model (`wasm32` Relocating vs. Fixed+Open-End vs. `wasm64`)** | 3-tier: Lazy Open-End + `u64` Relocating Handles (`SyncReach`-hoisted) + `wasm64-wasi` | 256 KiB fixed partitions + `GS_GROW_CHECK` | **REJECT Relocating Handles**: measured `78` derefs, `102` `mem*`, `77` bumps, `2,631` `->`, plus `codegen_soa.h` → **3.5–5.5k LOC**, permanent upstream merge war, UAF farm, 2–3× peak RAM (kills 128 MB Workers). Ship Contiguous Arena + Open-End (`wasm32`) + `wasm64-wasi`. | **Agent 3 WINS decisively.** Reject relocating stacks for Phases 37–39+. Ship **Contiguous Zero-Copy Partition Arena** (64–256 KiB lazy `memory.grow` — zero `calloc` zero-fill loop!) + **Static Dominant Open-End Stack** (`BoundStacks()` places primary growable stack at linear-memory tail!) + **`wasm64-wasi`** for >2 GiB server/Wasmtime workloads. |
| **3. `wasm32` ABI & `#run` Safety** | Focus on runtime/perf | Found 3-way `FixedSize`/`TypeByteSize`/`sl_T` split + unpacked `gs_colhdr` + dead-stripped `export fn` + broken reactor link | Found same 3-way split + `#run` host-64 vs target-32 poisoning (`comptime.h:1132`) + `B_CT_BAKE` hazard + 3× 64 KiB shadow-stack bombs | **UNANIMOUS GATE W0 (Must land first!)**: Unify `FixedSize`/`PadAlign`/`TypeByteSize`, pack `gs_colhdr`, emit `_Static_assert(sizeof(T) == FixedSize(T))`, two-context `#run` split + fail-closed `B_CT_BAKE`, shrink WASM I/O stack bufs + `-Wl,-z,stack-size=1048576,--stack-first`, fix `export_name` + `-mexec-model=reactor`. |
| **4. WASM SIMD128 (`v128`)** | `v128` backend in `runtime_ext.h` + `gs_clmul64` `~0ULL` 6-op shift-XOR fast path | Exact `pshufb` needs `0x8F` mask (`wasm_i8x16_swizzle` zeroes `16..127` instead of wrapping mod 16!) + 2×`v128` for `gs_v32_*` | Keep 0.0% native regression & deterministic baseline | **COMBINE Agent 1 + Agent 2**: `~105 LOC C` in `runtime_ext.h` (`wasm_i8x16_bitmask`, `0x8F`-masked `wasm_i8x16_swizzle` for exact `pshufb`, 2×`v128` `gs_v32_*`, and Z3-proved `gs_clmul64(~0ULL)` 6-op shift-XOR fast path!). Default `-msimd128`; `--cpu=relaxed-simd` strictly opt-in. |
| **5. Interop & Browser WebGPU Twin** | `WgslEmitter` (`gpu_wgsl`, ~240 C++ LOC) + `tlc.wasm` + `gfork-duck.wasm` + Edge Isolates + `gfork_search.wasm` | Zero-C++ `glue.goose` (`gfork.mjs`/`gfork.d.ts`/`gfork.wit`) + `effects<F>()` `wasm_safe` + `compiler_laws_fuzz` Oracle 7 | Zero `stdlib/` JS/Emscripten/Asyncify/COOP-COEP bloat; `agents.md` ≤ +2 lines | **PHASED SYNERGY**: Land zero-C++ `glue.goose` JS/TS/WIT + `effects<F>()` sandbox policies + Oracle 7 in **Phase 37**; land `verify_claims.wasm` + interactive `tlc.wasm` in `doc_serve.goose` in **Phase 38**; land **~240-LOC `WgslEmitter`** (`gpu_wgsl`) + `gfork-duck.wasm` (<250 KiB brotli) & `gfork_search.wasm` (<300 KiB) in **Phase 39**! |

---

## 4. Complete Hardened Architecture (Where Gfork Beats Every Rival on WASM)

### 4.1 Why Gfork's WASM Architecture Is Category-Defining (Not "Me-Too")
1. **50–150× Smaller Binaries than DuckDB-Wasm / Go / Rust**: Pure-Goose zero-C-dep engines (`zstd`/`gzip`/`brotli`/`parquet`/`arrow_ipc`/`gfork_columns`/`gfork_kv`/`blake3`/`spec`/`tlc`) + whole-program `livespecs` DCE + zero GC/RTTI/unwinder → **150–650 KiB raw (~60–250 KiB brotli)** vs. DuckDB-Wasm's ~35–40 MiB!
2. **Compile-Time Proved Deterministic Sandboxes (Axiom A3 `effects<F>()`)**: Unlike Rust/C++/Go (runtime-only WASI capability errors), Gfork statically proves `!effects<export_fn>().has(Thread | Net | Fs | OsTime | Blocking | Extern | Abort)` and `!holds_note<T, "secret">` at compile time — guaranteeing deterministic, non-leaking, trap-free Edge Isolates (Cloudflare Workers / Fastly / Spin) that replay **bit-identically** in `goose sim` VOPR!
3. **Zero-Guard-Page Safety Without Relocating-Stack Tax**: Pre-write `GS_GROW_CHECK` across all 11 growth classes + BCE counted-loop pre-reserve + contiguous zero-copy `memory.grow` arena + Open-End dominant stack (`wasm32`) + `wasm64-wasi` gives **100% memory safety**, **<0.3 ms** cold start, **<1–3% growth-check overhead**, **1.0× live RAM**, and **0.0% native x86_64/ARM64 regression** (`GS_GROW_CHECK=0` compiles away completely!).
4. **Native-Class `v128` SIMD Across the Entire Stack**: One ~105-LOC `#elif defined(__wasm_simd128__)` block in `src/runtime/runtime_ext.h` immediately lights up `stdlib/vsimd.goose`, `json.goose` (1.5–2.5 GB/s), `csv.goose`, `blake3.goose` (1.2–2.0 GB/s), `gfork_columns.goose` (8–15 GB/s filter), `sort_simd.goose`, and Phase 39A `GforkSearch` 4-bit RaBitQ `i8x16.swizzle` FastScan (15–25 ns/vec in a browser tab!) with **zero Goose source changes**.
5. **Verified WASM + WebGPU Twin (`WgslEmitter`, Phase 39)**: Mirrors `GlslEmitter` (`src/gpu_emit.h:1773-2302`, ~240 C++ LOC) sharing `VerifyGpuAbortFree()`, Stage 36C `soa` dead-column pruning, and BLAKE3 CAS — emitting zero-SDK, Z3-proved trap-free WGSL compute shaders reading linear-memory TypedArray slices at **100–400 GB/s** in browsers!

### 4.2 Complete Pre-Write `GS_GROW_CHECK` Specification (All 11 Growth Classes)
Every check MUST occur **before** writing and use overflow-safe unsigned arithmetic:
```c
#if GS_GROW_CHECK
#define GS_RESERVE(stk, top, n) \
    do { if (GS_UNLIKELY((uint64_t)(n) > (uint64_t)((stk)->lim - (top)))) gs_stack_overflow((top)); } while (0)
#define GS_RESERVE_MUL(stk, top, cnt, esz) \
    do { if (GS_UNLIKELY((uint64_t)(cnt) > (uint64_t)((stk)->lim - (top)) / (uint64_t)(esz))) gs_stack_overflow((top)); } while (0)
#else
#define GS_RESERVE(stk, top, n)            ((void)0)
#define GS_RESERVE_MUL(stk, top, cnt, esz) ((void)0)
#endif
```
All 11 verified sites covered (zero gaps, zero `lim - top` unsigned wraparound):
1. `EmitPush` / `EmitAppend` / `B_RESIZE` / `BulkDefaultLoop` (`codegen_builtins.h:591-1218`) — `GS_RESERVE_MUL` prevents both `resize(v, 1<<62)` wrap and `[..cap]` 32-bit `size_t` truncation.
2. Construction / literals / varints / pads (`codegen_construct.h:14-1480`) — exact byte count + **`10` B before `gs_uleb_write`/`gs_zig_write`**.
3. Prefix reserve / patch / reprefix / slide (`codegen_builtins.h:1654`, `codegen_stmts.h:1116,1420`, `codegen_calls.h:847,939`) — reserve `ms - 1` / `ms - oms` **before `memmove`**.
4. Text rendering (`codegen_render.h:53-581`, `codegen_builtins.h:1622`) — `GS_FMT_MAX` (32 B) before scalar `gs_fmt_*`; **overflow-checked `2*n + 2` before `gs_fmt_quoted`**.
5. Serialization (`codegen_builtins.h:1697-1760`) — `from_bytes` verification bitmap `bn` checked against `lim - top` + payload `pn`.
6. **`soa struct` column arrays** (`runtime_impl.h:760-800`, `codegen_soa.h:107-358`) — store `int64_t rows` capacity at `c[0] - 8*n` (covered by `slack`), emit `GS_COLS_CHECK(base, ncols, new_len)` before every `push`/`resize`/`append`/`fill`/`copy`/`unpack`; shrink `slack` on WASM (`n * 128` + 128 B alignment instead of `n * 4104`).
7. **`AlignStk` / `AppendAlignTop`** (`codegen.h:1033-1042`) — check `pad` before advancing `top` so `#align(64/128)` can never push `top > lim` and wrap `lim - top` to `~0ULL`.
8. `LargeFixedOnStack` (`codegen_values.h:522-543`, lowered to `1024 B` on `wasm32`) — reserve `sizeof(CT(t))` before deref/zero.
9. Pools & **both** span trees (`codegen_builtins.h:659,1013,1153`, `runtime_impl.h:960,1376`, **`runtime_os.h:3042-3045` `gs_spc_newnode`**) — pass `gs_stack *` and reserve `GS_SPAN_NODE` (512 B) before `memset`.
10. `MatchExpr` var payload / `EmitDispatch` / queues / `EmitRzImage` (`codegen_nodes.h:1084`, `codegen_calls.h:1149`, `codegen_builtins.h:386-416,1260`).
11. Runtime builders (`runtime_ext.h:23-28`, `goose.h:33-38` `gs_bld_append`).

---

## 5. Staged Synergy Plan (Phases 37–39) & Mandatory Verification Gates

| Stage | Placement in 37+ Plan | Concrete Deliverables | Est. LOC | Hard Verification & Kill Gate |
|---|---|---|---|---|
| **W0–W1: ABI Lock, Shadow-Stack Fix & 100% Pre-Write `GS_GROW_CHECK`** | **Phase 37 (Stage 37A)** | Unify `FixedSize`/`PadAlign`/`TypeByteSize` (`TY_SLICE = ptr+8`, `gs_rhdr = ptr+8`, resz `TY_REF = 2*ptr`), pack `gs_colhdr`, emit `_Static_assert` on all C typedefs, two-context `#run` split + fail-closed `B_CT_BAKE`, shrink 3× 64 KiB `runtime_os.h` stack bufs + `-Wl,-z,stack-size=1048576,--stack-first`, `__attribute__((export_name))` + `-mexec-model=reactor` + `.wasm` + drop `-fPIC`, clean error on `usesthreads`, 100% pre-write `GS_GROW_CHECK` across all 11 classes, contiguous zero-copy `memory.grow` partition arena + Open-End dominant stack (`wasm32`) + `--target wasm64-wasi` + `wasm32-freestanding`. | **~330–390 C++/C** | 100% native Goose test suite passes with `-DGS_GROW_CHECK=1 -DGS_STACK_RESERVE=65536` + ASan + real `PROT_NONE` guard page (**`SIGSEGV` = FAIL; `gs_stack_overflow` = PASS**); static C-codegen unchecked-bump linter 0 hits; **0.0% native dragrace regression** (`GS_GROW_CHECK=0`); `os::read_file` > 128 KiB passes on `wasmtime` & `node:wasi`; <16 MiB cold RAM for 10-stack module. |
| **W2: Zero-C++ JS/TS/WIT Bridge, Sandbox Policies & SIMD128 `v128`** | **Phase 37 (Stage 37A/37C)** | `packages/gfork_bridge/glue.goose`: `emit_wasm_js` (`gfork.mjs`), `emit_wasm_dts` (`gfork.d.ts`), `emit_wit` (`gfork.wit`); `stdlib/checks.goose::wasm_safe()` + `policies/{wasi_portable,wasm_sandbox}.policy` over `effects<F>()`; `stdlib/build.goose::run_wasm_node()`; **Oracle 7** in `test/compiler_laws_fuzz.goose` (`wasmtime`/`node:wasi` bit-exact parity vs native); **`#elif defined(__wasm_simd128__)`** in `src/runtime/runtime_ext.h` (`wasm_i8x16_bitmask`, `0x8F`-masked `wasm_i8x16_swizzle`, 2×`v128` `gs_v32_*`, Z3-proved `gs_clmul64(~0ULL)` fast path) + default `-msimd128` (`src/build.h`). | **~110 C/C++ + ~220 Goose** | `compiler_laws_fuzz` Oracle 7 (`wasm32-wasi` + `wasm64-wasi`) **100% bit-exact** vs native `-O0` across all 5 bug-class families; SIMD128 `@verify::shadow` 0-diff vs scalar (`json.goose` ≥1.5 GB/s, `blake3.goose` ≥1.2 GB/s, `GforkColumns` ≥8 GB/s in V8/Wasmtime); **Edge Policy/OIDC Isolate** dogfood (`<150 KiB`, `<0.3 ms` cold start, `wasm_sandbox.policy` green). |
| **W3: BCE Loop-Hoisted `GS_GROW_CHECK` + Portable Proof/Model-Checker WASM** | **Phase 38 (Stages 38A/38C)** | BCE counted-loop pre-reserve (~25 C++ LOC, certified by Stage 38A `--verdict --claims`!); compile `tools/verify_claims.goose` → `<120 KiB` `verify_claims.wasm`; embed **`tlc.wasm` (<350 KiB brotli)** directly inside Stage 38C `tools/doc_serve.goose` for live in-browser `#doc` formal verification! | **~25 C++ + ~120 Goose/JS** | Growth-check overhead **<2%** on tight push loops; `verify_claims.wasm` independently audits real `--verdict --claims` bundles in `node:wasi`/browser; `tlc.wasm` checks `par_pool.tla` in <25 ms in-browser with 0 JVM. |
| **W4: Verified WebGPU Twin (`WgslEmitter`) + Flagship Browser Engines** | **Phase 39 (Stage 39A, Demand-Gated)** | `WgslEmitter` (`gpu_wgsl`, ~240 C++ LOC in `src/gpu_emit.h`, sharing `VerifyGpuAbortFree()`, Stage 36C `soa` dead-column pruning, & BLAKE3 CAS); showcase **`gfork-duck.wasm`** (Parquet/Arrow IPC + `zstd` + `GforkColumns` + `v128` + WebGPU WGSL, **<250 KiB brotli** vs. 35 MiB DuckDB-Wasm!) and **`gfork_search.wasm`** (4-bit RaBitQ `i8x16.swizzle` + `u16` BMW hybrid search, **<300 KiB**!). | **~240 C++ + ~180 Goose/JS** | `VerifyGpuAbortFree()` 0 unproven traps; bit-exact `gfork-duck.wasm` parity vs DuckDB-Wasm & PyArrow; **≥50× smaller** bundle + head-to-head browser throughput benchmark in `docs/benchmarks.md`. |

---

## 6. Explicitly Rejected WASM Traps (Do NOT Build)

- **❌ Relocating `u64` Handle Stacks (`docs/design/wasm.md §4/§6`)**: 3.5–5.5k LOC across all 16 `codegen_*.h` files + `codegen_soa.h`, permanent upstream `aardappel/goose` merge conflicts, high UAF risk, 1.15–1.50× pointer-chase tax, and 2–3× peak RAM (OOMs 128 MiB Cloudflare Workers). Reconsider only if a real multi-giant-independent-stack browser workload proves impossible under `wasm32` Open-End + `wasm64-wasi` + streaming 2,048-row morsels.
- **❌ Post-Write `Bump()`-Only Growth Checks**: Unsound — writes precede `Bump()`, and missing `AlignStk`/`soa`/`gs_fmt_quoted`/varint checks cause `lim - top` unsigned wraparound to `~0ULL`, silently disabling all downstream checks.
- **❌ Emscripten Runtime, Asyncify, or `SharedArrayBuffer` COOP/COEP Threads in `stdlib/`**: Bloats `stdlib/` and breaks zero-dep portability; keep browser host wrappers strictly in opt-in `packages/gfork_bridge/glue.goose` or `examples/`.
- **❌ C++ `wit-bindgen` / Canonical-ABI Codegen Inside `goose` Compiler**: Emit `.wit` from pure-Goose `glue.goose` (0 C++ LOC) and let standard `wasm-tools` / `jco` compose WASI 0.2/0.3 components.
- **❌ Multi-Memory or WasmGC Backends**: C cannot dynamically index memories (`gs_sp + k`), and WasmGC arrays cannot grow in place or share linear memory with `soa` / C FFI / WebGPU TypedArrays.
- **❌ Per-Region `calloc(1, 4 MiB)` Startup Zero-Fill on WASM**: Kills cold-start (<1 ms) and 128 MiB edge isolate caps; `memory.grow` pages are already guaranteed zero by the WebAssembly specification.
