# Goose documentation

Goose is a memory-safe systems language with no heap allocator, garbage
collector, or lifetime annotations ([what it is and why](../README.md)). Start
with the language guides below, arranged from introduction to detailed
specification. The other documents cover the library, tools, and compiler.

## The language, in reading order

| Document | What it is | Read it when |
|---|---|---|
| [README](../README.md) | What Goose is and why, in one page, with the numbers. | You want to know whether to look further. |
| [Tutorial](tutorial.md) | The language by example, concentrating on what is different about Goose: where values live, the array family, references that survive growth, enums in two sizes, `return … from`, threads. | You are new to Goose. It takes about an afternoon to read. |
| [Language reference](reference.md) | Every feature organized by topic, with a compiling example for each, linking into the specification for every rule. | You know the basics and want complete coverage, or want to look something up. |
| [Gfork Syntax Additions & Live DX Gap Matrix](gfork_syntax_and_dx.md) | Concise Gfork-vs-Goose syntax delta (`0` new reserved keywords, strict 4-sigil rules), 95/5 One-Way table ("Write THIS, Never THAT"), and live DX gap/tarpit tracker. | You already know Goose/Rust/Go/Zig and want the exact Gfork delta & canonical idioms. |
| [Parallel loops](parallel_loops.md) | `simd for` and `par for` in depth: what a body may do, how the compiler turns it into SIMD code and threads, what is fast, what to expect from different CPUs, and a dozen example programs. | You have a hot loop. |
| [Specification](goose_spec.md) | The exact rules, in the language an implementor needs: size classes, construction, the lifetime and shrink rules, the compilation model, the representation. | You want to know why something did not compile, or are writing an implementation. |

## Library and tools

* [Standard library](stdlib.md): **90** top-level modules under `stdlib/` (**103** git-tracked incl. `platform/` & `specs/`, `-4` diet in `53A`/`53C-DAY1-DX-AND-REPO-DIET`, +upstream `deque` in `76077934`) — core data
  structures (`std`, `dictionary`, `ordered_dictionary`, `string_dictionary`,
  `slot_pool`, `slice_pool`, `bits`, `csr`, `ilp`), math (`vec`, `mat`, `quat`, `math`), OS/tooling
  (`os`, `fs`, `proc`, `cli`, `build`, `comptime`, `ffi`, `test`, `prof`), formats/SIMD/codecs (`binary`,
  `base64`, `csv`, `json`, `dust`, `derive`, `regex`, `swar`, `vsimd`, `sort_simd`, `blake3`, `zstd`, `gzip`, `brotli`, `lz4`), web/net/storage (`http`, `http_client`, `html`,
  `sse`, `web_rt`, `web_routes`, `io_ring`, `crypto`, `oidc`, `s3`, `gfork_core`, `gfork_kv`, `gfork_records`, `gfork_views`, `gfork_query`, `gfork_columns`, `parquet`, `arrow_ipc`), verification, living docs & GPU (`tla`, `spec`, `law`, `doc`, `cas`, `sim`,
  `linearize`, `elle`, `egraph`, `cap`, `checks`, `exception`, `gpu`, `gpu_col`, `gpu_hybrid`, `gpu_bfs`, `gpu_vopr`), plus `gfx`,
  `audio`, `physics`, `ui`, `http_io`, `tcp`, `sqlite` (incl. `sql.goose`), `tls_crypto`, `cuda_rt`, `vk_rt`, `gfork_tla`, `gfork_cluster`, `gfork_bridge`, `gfork_ledger`, `gfork_search`, `gfork_opt`, `gfork_prism`, `gfork_evolve`, `gfork_decide`, `gfork_ml`, `gfork_mem`, `gfork_crdt`, `gfork_sm` (incl. `web.goose`), `pgwire`, and `gfork_pack` packages (plus `tools/{dr_gameday,sympathy,metal_probe,tune,replay,upgrade_check,store,bindgen,init,sdlc_verify,conformance_scan,verify_hw_leaves,verify_claims,regression_watchdog,evidence_bundle,doc_serve}.goose`, `tools/cli/{gmem,ggrep,gfd,gdu,gjq,gawk}.goose`, `scripts/dr_drill.sh`, and `test/dr_gameday_sim.goose`).
* [Polyglot Interop, Hosted Dylibs & Browser OPFS](gfork_polyglot_interop.md): hosted `--shared --flat-c-abi --symbol-prefix` (`H1–H6`), universal pure-Goose `goose bindgen` (C#/.NET `[LibraryImport]`+`[SuppressGCTransition]`, JDK 22+ Panama FFM `critical(true)`, Python `ctypes`+Arrow PyCapsule, TS/WASM/Bun, Go `CGO_ENABLED=0`, Rust/C11/Zig), thin `0x474B` TCP/`AF_UNIX` clients, Polyglot Formal Oracle (`formal_oracle.goose`), & zero-IndexedDB browser `OpfsBlockDev` local-first sync.
* [Agent CLI & Memory Suite (`gmem`, `ggrep`, `gfd`, `gdu`, `gjq`, `gawk`)](gfork_cli_suite.md): 6 zero-C-dep pure-Goose standalone binaries with verified OWASP-ASI06 agent memory/MCP/UDS daemon (`gmem`), token-economy bounds (`-A/-B/-C`, `--max-columns`, `--max-total`, `--max-bytes`, `--matrix`, `--cas-spill`, `--scrub`, `--map`, `--schema`, `-E`, `--max-results`, `--top`, chunked streaming `gjq`), and the 47-line `gfork-cli` agent skill.
* [Live 98/2 Capability & Bridge Matrix](gfork_capability_matrix.md): live-tracked, file:line-verified status across all 12 rival domains (SQLite/Turso, FoundationDB, SpacetimeDB, TigerBeetle, Valkey, DuckDB, ClickHouse, Kafka, NATS, RabbitMQ, Temporal/Restate, Turbopuffer), 11-rival TLA+/formal-methods matrix (§1.5), subsystem ceilings, and principled 2% bridges.
* [Gfork Active Forward Roadmap & Correction Ledger](design/future_plan_phases52_plus.md): **Phases 0 & 11–51 ✅ 100% COMPLETE** (`f5503d0e`, archived in [Phases 37–45](design/future_plan_phases37_plus.md) & [Phases 46–51](design/future_plan_phases46_plus.md)) → **Single Active Forward Roadmap: [Phases 52–54+ (`future_plan_phases52_plus.md`)](design/future_plan_phases52_plus.md)** (`52A` Robustness-First TLA+ Fortress + `PAC` → `52B` Algebraic Storage → `53A–53C` Diet/Reactive/2-Core/CI → `54+` Trigger-Gated) & [Living Correction & Distillation Plan](design/correction_plan.md).
* [Applied Recipes & Blueprints](recipes/testing_http_auth_storage.md): [HTTP, Auth & Storage Testing Playbook](recipes/testing_http_auth_storage.md) (7-layer zero-container pyramid, `web_rt::test_call_ctx`, `oidc::TestIdp`, `kv_check_all_crash_boundaries`, `scenario_observe<S>` ↔ `goose tla trace`, BDD vs. `@spec::scenario`, & containerless matrix) · [Verified Program & Data-Structure Superoptimization Recipe](recipes/verified_program_superopt.md) (living `examples/dmax_superopt/`, 4-Law RSI & `tune --batch`) · [Mechanical Sympathy & Verified Performance Playbook](recipes/mechanical_sympathy_verification.md) (`metal_probe`, `sympathy`, `E1` math, `vpshufb` FSM, FastLanes, `VirtualRing`) · runnable cluster recipes in `examples/cluster_recipes/`.
* [TLA+ Adoption Guide & Live TLA+ Capability Matrix](gfork_tla_adoption_guide.md): `gfork-tla-v1.0.0` — Tier-1 `tlc`, Tier-2 `tla2goose`, `--lift`/`--lift-gpu` v2 (`Quotient32BTable`/`GpuTreeDb2L`), `goose tla` 24 verbs (`init`/`review`/`audit`/`shrink`/`infer-types`/`repl`/`dap`/`studio`/`lsp`/`gen-tests`/`imdp`/`gpu-arena`), Z3 `--prove`/`QF_LRA`/`Endive` `--param`, `QD-Hunt`, `FuzzTLA`, & live by-tier support vs. gap tracking.
* [Verified GPU Compute (`#gpu::kernel`)](gfork_gpu.md): zero-SDK CUDA PTX 6.0, GLSL/SPIR-V 1.3 (`VK_KHR_shader_atomic_int64`, async transfer) & WebGPU WGSL (`gpu_wgsl`), static Z3/BCE abortfree + race-free + `SU/SL/SV`/`Fits32` + `checks::gpu_abi_layout` + `dp4a_s32`, `gpu::open_best()`, linear DMA handles, compressed 4-bit GPU SMEM (`gpu_hybrid`), GPU Exact BFS v2 (`gpu_bfs`, `GpuBfsArena`, `Quotient32BTable`, `GpuTreeDb2L`, `TSTS2`), and GPU multi-seed VOPR (`gpu_vopr`).
* [The command line](command_line.md): every command and option of
  `goose`: running, building and checking programs, what the compiler
  prints, writing the C yourself, the formatter and the language server.
* [Building programs and using packages](packages.md): libraries from git
  repositories or directories, a program's own C, and how to make a
  package.
* [Samples](../samples/README.md): thirty-five complete programs in reading
  order, from a tour of the language to a JSON parser, a threaded
  Mandelbrot, a spinning cube and two small games.
* [VS Code extension](../vscode/README.md): highlighting, checks on save,
  and one-key runs.
* [Other editors](editors.md): the language server in Neovim, Helix,
  Emacs and Zed, and `goose format`, the formatter, on save.
* [Debugging](debugger.md): `goose build -g`, and stepping the Goose source
  in LLDB, gdb, Visual Studio, IntelliJ and VS Code.

## Benchmarks

* [Gfork Performance & Benchmark Ledger](benchmarks.md): single Current-State cross-subsystem dashboard through **Phase 53C** across HTTP Dragrace, `$12 Server`, HttpArena, Compiler/CAS, Storage, GPU, SIMD/Codecs, CLI Suite, TLA+, Verified Domain Engines, Datalog vs SQL, Interop, Verif/ML Ops, & Polyglot/Browser OPFS.
* [Summary](../bench/summary.md): what the sixteen benchmarks show, gains
  and losses, and why.
* [Results](../bench/results.md): every measurement, against idiomatic and
  expert C++ and against safe Rust.
* [Design](../bench/design.md): what the suite tests and how it is run.

## The compiler

* [Targeting Gfork (Compilers, DSLs & Code Generators)](targeting_gfork.md): universal `//#line N "file"` source maps, `#if INT64_MIN` & checked/wrapping numeric lowering, memory/FFI invariants, `goose check --deep` proof hand-off, and dual-speed build loops.
* [Implementation notes](implementation.md): how the compiler works, pass
  by pass: the typechecker's roots and provenance, the shrink rules, the
  optimizer, bounds-check elimination, code generation and the runtime.
* [Testing](testing.md): the test suite, its fixtures and how to run it.

### Design notes

What may still be added to Goose, one topic per note. Each starts with a short
account of what exists, goes on to what is open, and ends with what was
considered and not chosen. The specification and the reference describe what
is built.

**Data and memory**

* [Index types and `checkfree`](design/index_types.md): what the types that
  carry a bounds check with the data cannot do yet, and what an extension has
  to keep true.
* [Index types: emptying, workers, and arrays that are not
  global](design/local_index_types.md): emptying an array that a type names, a
  root global in a worker, and types that name a local's array, held back.
* [Relative references](design/relative_references.md): copying whole linked
  structures, and links stored through a parameter.
* [Results that link into their destination](design/result_construction.md):
  the few places where a function's result may not hold such links.
* [Serialization](design/serialization.md): a verified view without a copy,
  loading a file in place, and links that `from_bytes` refuses.
* [Root structs and library pools](design/root_structs.md): what still keeps
  `reusable` in the language, copying an owner to a worker, nested owners, and
  arrays of them.
* [Independently owned dynamic data](design/owning_dynamic_data.md): an
  editor's open documents in slice pools, and what could follow: extensions of
  the pool, a stack for each element, and memory that the program does not own.
* [Nested growth](design/nested_growth.md): trees built in place in one array
  (spec §3.4): how the feature does on real algorithms, against pools of linked
  nodes, and what could still be added.
* [Column arrays](design/soa.md): a struct-of-arrays storage. A proposal, with
  measurements of what programs can write today.
* [Slicing sequential arrays](design/sequential_slicing.md): what may still be
  allowed in cutting runs out of arrays whose elements vary in size.
* [Read-only data and `const` types](design/string_constants.md): why constness
  is in the type, and what it still refuses for references to slices.
* [Linear handles](design/ownership.md): gaps in what `linear` guarantees,
  places it does not reach yet, handles that a coroutine holds across a wait,
  and handles that the compiler would release.
* [Cleanup at scope exit](design/scope_exit_cleanup.md): what a deferred body
  may do, cleanup only on failure, and scoped pool allocations.

**Functions, claims and concurrency**

* [Claims the compiler checks](design/llm_frontier.md): what is open beyond
  `checkfree`, `abortfree`, `requires` and `ensures`: a fuller report, `pure`,
  termination, aliasing facts for the C compiler, byte shuffles and SIMD
  types, and stale reads of a pool.
* [Parallel loops](design/child_threads.md): writes whose disjointness would
  have to be proven, what the lanes do not lower or compute slowly, and uneven
  work on the thread pool.
* [Goose code on the GPU](design/gpu.md): a GLSL shader's declarations
  written from Goose types, and `gpu fn`: Goose functions as compute, vertex
  and fragment shaders beside GLSL. A plan, with measurements of what a trip
  to the GPU costs beside `par simd for`.
* [Coroutines](design/coroutines.md): yields in blocks and inside expressions,
  smaller frames, references into a frame, cleanup across a wait, and the
  library on top.
* [Extending `const for` and `const if`](design/const_for.md): what
  compile-time expansion and selection cannot ask, repeat over or generate
  yet.
* [Namespaces](design/namespaces.md): private names, two libraries with one
  namespace, and nesting.
* [Call location](design/call_location.md): `src_file()` and `src_line()`, and
  what they leave out on purpose.

**Library, builds and tools**

* [Standard library design](design/stdlib_design.md): the principles and
  conventions a new function follows, what may be added, and what is left out on
  purpose.
* [Builds and packages](design/packages.md): what `goose build` and packages do
  not cover yet, such as a minimum compiler version, data files and build steps.
* [Dynamic externs](design/dynamic_externs.md): what calling C libraries through
  `extern "lib" { ... }` does not cover yet: optional libraries, callbacks, and
  types that need an adapter.
* [The in-process backend](design/jit_backend.md): what `goose run` cannot do
  yet, such as threads, and how it could.
* [The language server](design/language_server.md): checking generic code
  further, files it does not follow, and what to do if whole-program analysis
  becomes too slow.
* [Debugging](design/debugging.md): a debugger interface in the compiler,
  `goose dap`, what `-g` has to write for it, and a debugger for `goose run`.
* [WebAssembly](design/wasm.md): running without address-space reservation. A
  proposal that compares fixed partitions with stacks that move.

**The compiler, and background**

* [Simplifying the compiler's analyses](design/analysis_inventory.md): changes
  to the structure of the checker that would make holes less likely, or remove
  code.
* [Prior art](design/prior_art.md): the languages, libraries and papers nearest
  Goose's memory model, ranked, and what has no precedent.

## Getting the compiler

Prebuilt compilers for Windows, Linux and macOS are on the
[releases page](https://github.com/aardappel/goose/releases); see the
[README](../README.md#install-a-release) for platform requirements and how to
[build from source](../README.md#build-and-run). For questions and discussion,
join the [Discord](https://discord.gg/397eZdbnsR) or visit the
[GitHub repository](https://github.com/aardappel/goose).

## Standalone pages

These pages were made as finished HTML. They are kept in `docs/html` and
published as they are.

* [Goose, Byte by Byte](html/Goose,%20Byte%20by%20Byte.html): the
  language on one long illustrated page, with its data drawn byte by byte.
  It covers the array family, nested data kept inline, references the
  compiler proves valid, and where the speed comes from.

---

These pages are built from the repository's markdown by
[`docs/site/build.py`](site/README.md), so the same files can be read on
GitHub and here.
