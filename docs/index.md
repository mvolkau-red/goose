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

* [Standard library](stdlib.md): 97 modules under `stdlib/` (110 incl. `platform/` & `specs/`) — core data
  structures (`std`, `dictionary`, `ordered_dictionary`, `string_dictionary`,
  `slot_pool`, `slice_pool`, `bits`, `csr`, `ilp`), math (`vec`, `mat`, `quat`, `math`), OS/tooling
  (`os`, `fs`, `fs_par`, `proc`, `cli`, `build`, `comptime`, `ffi`, `test`, `prof`), formats/SIMD/codecs (`binary`,
  `base64`, `csv`, `json`, `dust`, `derive`, `regex`, `swar`, `vsimd`, `sort_simd`, `blake3`, `zstd`, `gzip`, `brotli`, `lz4`), web/net/storage (`http`, `http_client`, `html`,
  `sse`, `web_rt`, `web_routes`, `io_ring`, `crypto`, `oidc`, `s3`, `pgwire`, `sql`, `gfork_core`, `gfork_kv`, `gfork_records`, `gfork_views`, `gfork_query`, `gfork_columns`, `parquet`, `parquet_par`, `arrow_ipc`), verification, living docs & GPU (`tla`, `spec`, `law`, `doc`, `cas`, `sim`,
  `linearize`, `elle`, `egraph`, `cap`, `checks`, `exception`, `gpu`, `gpu_col`, `gpu_hybrid`, `gpu_bfs`, `gpu_vopr`), plus `gfx`,
  `audio`, `physics`, `ui`, `http_io`, `tcp`, `sqlite`, `tls_crypto`, `cuda_rt`, `vk_rt`, `gfork_tla`, `gfork_cluster`, `gfork_bridge`, `gfork_ledger`, `gfork_search`, `gfork_opt`, `gfork_prism`, `gfork_evolve`, `gfork_decide`, `gfork_ml`, `gfork_mem`, `gfork_crdt`, `gfork_sm`, `gfork_sm_web`, and `gfork_pack` packages (plus DR, sympathy, silicon autotuning, prod replay & upgrade-proof tools `tools/dr_gameday.goose`, `tools/sympathy.goose`, `tools/tune.goose`, `tools/replay.goose`, `tools/upgrade_check.goose`, `scripts/dr_drill.sh`, and `test/dr_gameday_sim.goose`).
* [Polyglot Interop, Hosted Dylibs & Browser OPFS](gfork_polyglot_interop.md): hosted `--shared --flat-c-abi --symbol-prefix` (`H1–H6`), universal pure-Goose `goose bindgen` (C#/.NET `[LibraryImport]`+`[SuppressGCTransition]`, JDK 22+ Panama FFM `critical(true)`, Python `ctypes`+Arrow PyCapsule, TS/WASM/Bun, Go `CGO_ENABLED=0`, Rust/C11/Zig), thin `0x474B` TCP/`AF_UNIX` clients, & zero-IndexedDB browser `OpfsBlockDev` local-first sync.
* [Agent CLI & Memory Suite (`gmem`, `ggrep`, `gfd`, `gdu`, `gjq`, `gawk`)](gfork_cli_suite.md): 6 zero-C-dep pure-Goose standalone binaries with verified OWASP-ASI06 agent memory/MCP/UDS daemon (`gmem`), token-economy bounds (`-A/-B/-C`, `--max-columns`, `--max-total`, `--max-bytes`, `--matrix`, `--cas-spill`, `--scrub`, `--map`, `--schema`, `-E`, `--max-results`, `--top`, chunked streaming `gjq`), and the 48-line `gfork-cli` agent skill.
* [Live 98/2 Capability & Bridge Matrix](gfork_capability_matrix.md): live-tracked, file:line-verified status across all 12 rival domains (SQLite/Turso, FoundationDB, SpacetimeDB, TigerBeetle, Valkey, DuckDB, ClickHouse, Kafka, NATS, RabbitMQ, Temporal/Restate, Turbopuffer), subsystem ceilings, and principled 2% bridges.
* [Gfork Active Roadmaps & Correction Ledger](design/future_plan_phases37_plus.md): **Phases 37–47 ✅ 100% COMPLETE** (`e396efe5`, incl. Phase 46 Zero-Tax Prod Replay & Mixed-Version Proofs, and Phase 47 Hosted `--shared` Hardening, Universal `goose bindgen`/Arrow/CAS/98/2 `goose tla review`, Polyglot SDKs & Browser `OpfsBlockDev`) → handing off to **[Phases 46–49+ Roadmap](design/future_plan_phases46_plus.md)** (**next up: `Phase 48`** → `.note.gfork.cert` cluster admission, `tla_sts1` CAS & zero-BFS equiv probes, per-tenant DRR isolation, generic verified superoptimizer, and Phase 49 fused verified Agent Memory + `fff`-class Codebase Search); plus the [Living Correction & Distillation Plan](design/correction_plan.md).
* [Applied Recipes & Blueprints](recipes/verified_program_superopt.md): [Verified Program & Data-Structure Superoptimization Recipe (with Stratified Reflexivity)](recipes/verified_program_superopt.md) — silicon-peak vs. headroom triage, 4-stage `ProxyGate`/`SaviTest`/`RatchetVerdict` loop, live `dadhi/dmax` (PR #212, promoted to `examples/dmax_superopt/` in `48C`) & Games Pilot `P3` dogfooding lessons, Singular DX fusion, and falsifiable blind-OOD meta-learning kill gate ([Stage 48C Synergy Handoff](design/stage48c_synergy_handoff.md)); plus runnable cluster recipes in `examples/cluster_recipes/`.
* [TLA+ Adoption Guide & Live TLA+ Capability Matrix](gfork_tla_adoption_guide.md): Tier-1 `tlc`, Tier-2 `tla2goose`, `--lift` / `--lift-gpu`, Z3 `--prove`, `goose tla` PR audit/shrink/mutation, and live by-tier support vs. gap tracking.
* [Verified GPU Compute (`#gpu::kernel`)](gfork_gpu.md): zero-SDK CUDA PTX 6.0, GLSL/SPIR-V 1.3 (incl. optional `VK_KHR_shader_atomic_int64` & async transfer queue) & WebGPU WGSL (`gpu_wgsl`) lowering, static Z3/BCE abortfree + race-free proofs, `gpu::open_best()`, linear DMA handles (`stdlib/gpu.goose`), compressed 4-bit GPU SMEM (`gpu_hybrid`), GPU Exact BFS (`gpu_bfs`), and GPU multi-seed VOPR (`gpu_vopr`).
* [The command line](command_line.md): every command and option of
  `goose`: running, building and checking programs, what the compiler
  prints, writing the C yourself, the formatter and the language server.
* [Building programs and using packages](packages.md): libraries from git
  repositories or directories, a program's own C, and how to make a
  package.
* [Samples](../samples/README.md): thirty-one complete programs in reading
  order, from a tour of the language to a JSON parser, a threaded
  Mandelbrot, a spinning cube and two small games.
* [VS Code extension](../vscode/README.md): highlighting, checks on save,
  and one-key runs.
* [Other editors](editors.md): the language server in Neovim, Helix,
  Emacs and Zed, and `goose format`, the formatter, on save.
* [Debugging](debugger.md): `goose build -g`, and stepping the Goose source
  in LLDB, gdb, Visual Studio, IntelliJ and VS Code.

## Benchmarks

* [Gfork Performance & Benchmark Ledger](benchmarks.md): single Current-State cross-subsystem dashboard across HTTP Dragrace, `$12 Server`, Compiler/CAS, Storage, GPU, SIMD/Codecs, CLI Suite, TLA+, Phase 39 Verified Domain Engines (`GforkLedger`, `GforkSearch`, `GforkOpt`), Phase 40 & 40.5 Quantitative Verification / `gfork_evolve` / `gfork_decide`, Phase 41 Fused EDA / Durable VSR / `gfork_crdt` / Certified DR, Phase 42 Non-Java TLA+ & `#sm::machine` DX, Phase 43 12/12 Production Domain Core + MEVE (`BitPackedSoA`, `EliasFano`, `SplitSoA`), Phase 44 Verified Sub-Microsecond ML Economy (`gfork_ml`, `ModelSlotRing`, Real-Game `P3` WebP, `tools/tune.goose`, compressed GPU SMEM), and Phase 45 Active-Pair Parallel Proof-Producing E-Graph, `HttpConnPool` (`80.58×`), `0x474B` CRDT/Edge Relays & 4 Distributed Demos.
* [Summary](../bench/summary.md): what the sixteen benchmarks show, gains
  and losses, and why.
* [Results](../bench/results.md): every measurement, against idiomatic and
  expert C++ and against safe Rust.
* [Design](../bench/design.md): what the suite tests and how it is run.

## The compiler

* [Implementation notes](implementation.md): how the compiler works, pass
  by pass: the typechecker's roots and provenance, the shrink rules, the
  optimizer, bounds-check elimination, code generation and the runtime.
* [Testing](testing.md): the test suite, its fixtures and how to run it.

### Design notes

The reasoning behind features, kept as it was written. The specification
and the reference describe what was built; these say why.

* [Index types and `checkfree` functions](design/index_types.md): bounds
  checks moved to where data enters the program, and functions the
  compiler proves check-free.
* [`const for`](design/const_for.md): specialization-time expansion over
  a struct's fields, an enum's variants, a list of types or a list of
  constants.
* [Relative references](design/relative_references.md): a measured
  comparison of self-relative and pool-relative links.
* [Serialization](design/serialization.md): the verified loader for
  structures of relative references.
* [Namespaces](design/namespaces.md): minimal namespaces and qualified
  names.
* [Call location](design/call_location.md): `src_file()` and `src_line()`, and why
  a default takes the line of the call that left it out.
* [Builds and packages](design/packages.md): the design behind `goose
  build` and packages from git.
* [The in-process backend](design/jit_backend.md): how TinyCC runs a
  program inside the compiler, and what it cannot do.
* [String constants, writability and threads](design/string_constants.md):
  why read-only data cannot be laundered into writable data.
* [Independently owned dynamic data](design/owning_dynamic_data.md): an
  editor's open documents as a worked example of slice pools.
* [Cleanup at scope exit](design/scope_exit_cleanup.md): `defer`,
  destructor types and pool finalizers compared against the compiler's
  exit paths and `return … from`; a proposal.
* [Nested growth](design/nested_growth.md): building a recursive tree
  (a JSON tape) in place on one stack by growing a container on the open
  path; the type relaxations, append handles with a checked push, the
  static proofs that elide the check, and how the result is stepped
  through without re-walking subtrees, compared.
* [Standard library design](design/stdlib_design.md): the library's
  original scope and conventions.
* [Compiler analyses](design/analysis_inventory.md): an inventory of the
  checker's analyses and options for simplifying them.
* [Column arrays](design/soa.md): a struct-of-arrays storage proposal, not
  implemented.
* [WebAssembly](design/wasm.md): running without address-space reservation,
  comparing fixed partitions with relocating stacks; a proposal.
* [Prior art](design/prior_art.md): the languages, libraries and papers
  nearest Goose's memory model, ranked, and what has no precedent.
* [Dynamic externs](design/dynamic_externs.md): `extern "lib" { ... }`,
  an extern fn bound from a shared library by name at program start; a
  proposal.
* [Coroutines](design/coroutines.md): stackless coroutines whose frame is
  an ordinary fixed-size value, driven by `resume` and scheduled by
  libraries; what Rust, C++, Kotlin, Go and Zig learned; a proposal.
* [Claims the compiler checks and spends](design/llm_frontier.md): where
  the next frontier lies for code written by language models and reviewed
  by people: contracts in the prover's own fact language, `abortfree`,
  `pure`, a race-free `par for` by proof, owning pool handles, and what
  each costs; a research note.
* [Debugging](design/debugging.md): Goose source lines, names and values
  in a debugger, through `#line` and a compiler-written map read by a
  `goose dap` adapter in front of `lldb-dap`, compared with visualizers in
  the native debuggers and with a debugger built into the compiler; a
  proposal.
* [Ownership without destructors](design/ownership.md): a qualifier
  (`own` in the note, built as `linear`) that is an obligation the checker
  discharges, never a release the compiler writes; what that costs against
  the existing non-copyable class, how pools and coroutine frames would use
  it, and what it leaves untouched; a research note.
* [Child threads](design/child_threads.md): fork-join over shared memory
  inside one program, with the parent dormant: `par for` as one claim with
  a thread level and a lane level, what a body may touch, structural and
  proven disjointness, a pool measured against today's spawn, and what
  ISPC, Halide, OpenMP, rayon and the rest built; a research note.
* [Slicing sequential arrays](design/sequential_slicing.md): handing on a
  run that a scan of a sequential array found. A prefix by count is always
  constant-time, and a suffix is constant-time at a loop's cursor, so the
  scan captures `log[i..]` and hands on `from[..n]`, with nothing to prove.
  It also covers why spans between two references, run-time checks and
  pointer-pair slices were rejected; implemented.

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
