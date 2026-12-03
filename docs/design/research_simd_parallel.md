# SIMD and data parallelism in Goose: state, plans, proposal

Research note, 2026-11-30. Repo state: `contracts-comptime` branch at 4cd76029 plus the uncommitted
Z3 tier (`src/z3prove.h`). Experiments: k.goose, k2.goose, k3.goose in [bench/research](../../bench/research) (their C is
regenerated from them),
WSL build `~/goose-build/goose`, gcc 15.2, clang 21.1.8, `-O3 -march=x86-64-v3`, Goose `-O0` so the
kernels stay separate C functions (at `-O2` Goose inlines them into `main`).

## 1. SIMD today

What exists:

| Piece | Where | What it does |
|---|---|---|
| Exact-width integer arithmetic | goose_spec.md:222-227 | `i32` loops stay in 32-bit registers "which lets backends vectorize it" |
| `simd fn` | goose_spec.md:3570-3615, implementation.md:6263-6357, runtime_inline.h:346-355 | body emitted once per level (AVX2, AVX-512) with `target(...)`, runtime `cpuid` dispatch; clang on x86-64 only (`GS_SIMD 2`, else 0). Measured 1-4% over 50 benchmarks (noise), 3-5x on base64/matmul |
| Struct-of-floats as GCC vectors | implementation.md:6359-6410, runtime_inline.h:326-340, codegen_values.h:1854-1917 | `+ - * /` on structs of 2-16 same-width floats emitted as `vector_size` ops (`gs_vf32_8` ...), `aligned(1), may_alias`; 1.25-1.6x on goose-fft. Not under MSVC/TinyCC |
| No FMA contraction | implementation.md:6292-6300 | `fp contract(off)` for the whole TU; `mul_add` is the only sanctioned fused op |
| In-order float sum shaping | implementation.md:6201-6240, codegen_stmts.h:513 | `sumred`: terms computed in blocks of 8 (vectorizable), added in source order (exact) |
| `restrict` | codegen.h:319-330, codegen_frames.h:588-635 | only on large fixed by-pointer params and result out-pointers. **Array (`T[>..]&`) params get no `restrict`** |
| No explicit vector types | goose_spec.md:4748, 4940-4946 | "alignment annotations and explicit vector types" out of scope for v1 |

What the C looks like. An array param is a `gs_rhdr *` (`{uint8_t *base; int64_t len}`) plus a
stack pointer; the loop reads `base`/`len` once into locals and indexes `((gs_f32 *)base)[i]`.
Release integer ops are wrapping macros (`gs_add_i32` is `(int32_t)((int64_t)a+(int64_t)b)`);
debug ops call checking functions. A kept bounds check is `GS_IDX` = unsigned compare plus a
`noreturn` `gs_idxfail` (k0.c:259).

Vectorization results (clang 21 remarks / gcc 15 `-fopt-info-vec`):

| Kernel (Goose) | Checks after BCE | clang | gcc | Why |
|---|---|---|---|---|
| saxpy `y[i] = a*x[i] + y[i]`, equal lengths | none (BCE used the caller's facts) | 8x4 | yes, versioned for aliasing | |
| saxpy, `x` shorter | `GS_IDX` on `x[i]` kept | yes | yes | monotonic check: compiler versions the loop on the bound |
| `for &v in xs { v = v*s }` | none | 8x4 | yes | |
| `for &v in xs { if v<0 {v=0} }` | none | 8x4 | yes | if-conversion works |
| `i32` sum, release | none | 8x4 | yes | wraps, so it is a plain reduction |
| `i32` sum, `--debug` | overflow check | **no** | | "potentially faulting early exit" |
| `f32` sum | none | **no** (terms only) | terms only | by design: exactness forbids reassociation (spec 3584) |
| 3-tap `u8` stencil | none | width 32 | yes, versioned | |
| gather `out[i] = src[idx[i]]` | `GS_IDX` on `src[...]` | **no** | **no** | data-dependent abort = "early exit loop with writes" |
| gather, check removed by hand | none | **no** | **no** | "cannot identify array bounds": `out` may alias `src` |
| gather, check removed + `#pragma clang loop vectorize(assume_safety)` | none | **yes (AVX2 gather)** | no | needs both: no check and no alias |
| gather via index type `u32 in src` (k3.goose) | none on `src` | **no** | | check gone, aliasing still blocks |
| masked gather `if j>=0 && j<src.len` | none | **no** | **no** | conditional load cannot be speculated |

Conclusion: under clang/gcc the plain loops already vectorize; Goose's BCE (12/13 checks gone in
k.goose) and wrapping release arithmetic do the work. The blockers are exactly three: a
data-dependent check (gathers), possible aliasing between array params (no `restrict`), and
float reassociation (forbidden on purpose). Under MSVC aliasing alone costs 3.3-3.6x on `blur`
(llm_frontier.md:1203-1213), and nine kept checks 1.75x (llm_frontier.md:1245-1249).

## 2. Parallelism today

* Model: `thread_fn` workers are separate programs with their own data stacks and globals, fed by
  one typed queue per type; everything crossing is **flat** and copied once (reference.md:3867-3895,
  goose_spec.md:4584). `thread_spawn_contained` isolates aborts.
* Cost: ~40 us per spawn+wait, 7-10 us per data-stack region (child_threads.md:140-150). Copy on
  send kills array kernels: a 128 MB transform runs 151 ms on 1 core, **418 ms** on 8 queue workers,
  50 ms with 8 in-place pooled workers (child_threads.md:127-138).
* No parallel-for, no job system, no pool in code (grep: no `par for` in `src/`). `child_threads.md`
  is a design note, "Nothing here is implemented" (child_threads.md:46).
* GPU: there is a real one, but only explicit. `gfx` (SDL3 GPU) has compute pipelines
  (`compute_pipeline`, `begin_compute`, `dispatch`, stdlib.md:2145-2153), shaders are GLSL compiled
  at Goose compile time to SPIR-V/MSL/HLSL by `embed_shader` (src/shaderc.h, cute_spirv), tested by
  `test/gfx/gfx_compute.goose`. `--gpu-jobs` in test/run_tests.py:979-985,1407 is only a semaphore
  limiting concurrent gfx tests. No Goose-to-GPU code generation.

## 3. What the docs plan

* `simd fn` open items: alignment, per-function choice of versions (goose_spec.md:4940-4946).
* `llm_frontier.md` §4: 4.1 `restrict` from distinct roots / `requires distinct(a,b)` (:1201);
  4.2 `abortfree` loops (:1242); 4.3 `par for` proven race-free (two-iteration disjointness, integer
  reductions only) (:1265); 4.4 explicit SIMD: fixed-width types lowered to GCC vector extensions,
  tails made safe by padding every data-stack top by one lane width, or SPMD lowering of `par for`
  bodies, optionally via an external ISPC backend first (:1390-1471); 4.5 the same bodies on GPU via
  a GLSL/HLSL printer into the existing `embed_shader` path, with layout (std430 vs packed), `i64`
  `.len`, no workgroups/atomics and float exactness as the costs (:1473-1584).
* `child_threads.md`: one claim, three keywords: `simd for`, `par for`, `par simd for` (:59-70,
  :479-600); body may write only its `for &x` element, a `chunk` it was handed, or proven-disjoint
  places; parent is dormant so reads are safe; order (:1082-1110): chunk builtins, effect summary,
  `par for` (structural), `simd for` + `restrict`, child programs, proven disjointness, SPMD/GPU.
* `contracts_smt_comptime.md`: C1 runtime clauses (done), C2 clauses as BCE facts, C3 Z3 tier
  (in progress: `src/z3prove.h` proves **contract checks only**, after BCE, z3prove.h:1-22), C4
  `invariant`; comptime via the embedded TinyCC (`#run`/`#insert`, §2.2-2.3).

## 4. Proposal: "share immutable, own your output"

The owner's isolation model already contains the right SIMD/GPU model; it only needs a smaller
unit than a thread. A worker today owns its data and receives copies. A *kernel* owns one disjoint
piece of an output and reads a frozen input in place. That is still share-nothing for writes, so
still no locks and no races, and it is the same contract for lanes, cores and a GPU:

```goose
kernel fn blur(dst: u8[:], src: const u8[:], y: u32 in rows)   // placeholder syntax
par simd for y, row in chunk(dst, W) { blur_row(row, src, y); }
```

* Writes: only through the chunk/element the loop handed out (structural, no prover needed). Chunk
  edges rounded to 64-byte multiples, so no false sharing by construction, not by luck.
* Reads: anything `const` while the parent is dormant (Rust scoped-threads argument).
* No aborts inside: every check proven (BCE, then Z3) or the loop is rejected, so lanes never abort
  mid-vector and a GPU never needs a robustness mode.
* One semantics, three lowerings chosen by keyword: lanes (`simd`), pool threads (`par`), GPU later.
  Output must equal the sequential loop byte for byte; float reductions stay out (or opt-in ordered tree).

How others compare:

| System | Shape | What Goose should take | What not |
|---|---|---|---|
| ISPC | SPMD: body per element, `uniform`/`varying`, masks | the lowering of `simd for` bodies; uniform inferred (not derived from the loop var) | a second toolchain long-term; use it only as a measuring backend |
| Mojo | `SIMD[T,N]` as base type, `vectorize`/`parallelize` higher-order fns | the two-level split, which Goose spells as keywords | library-only guarantees (none on races) |
| Zig `@Vector` | fixed-width types, `@splat/@reduce/@shuffle/@select` | the builtin set for explicit kernels | width guessing, manual tails |
| Odin `#simd[N]T` | same as Zig, `core:simd` intrinsics | same | same |
| Jai | inline `#asm` with vector regs, compile-time code generation | generate kernels at compile time | asm |
| Futhark | SOACs (map/reduce/scan), size types, GPU | size facts as types: Goose has `u32 in a` and contracts | functional-only |
| Halide | algorithm vs schedule (`.parallel(y).vectorize(x)`) | `par` outside, `simd` inside a nest | a separate DSL |

Where proof pays: Z3 today proves contract clauses only; the checks that block vectorization are
the `GS_IDX` and debug overflow checks left after BCE. Extending the Z3 pass to them, with
`requires`/`invariant` as facts, including content facts such as
`requires forall k in idx.len: idx[k] < src.len` (array theory, contracts_smt_comptime.md:83-86),
turns the gather row above from "no" to "no check"; `requires distinct(out, src)` or distinct
roots then emits `restrict`/`assume_safety` and clang vectorizes it. Same for debug overflow:
`ensures`/range facts on the accumulator remove the check that stops the `--debug` sum.

Comptime: generate kernel variants (lane width per `simd` level, unrolled shuffle/LUT tables for
base64, hashing, byte classes, the `std430` layout adapter for GPU upload). Caveat: comptime runs on
TinyCC, which has no vector extensions and does not vectorize, so comptime can generate variants
but cannot autotune them; autotuning needs a build-time clang run of the variants.

### Steps and measurements

| # | Step | Size | Measure |
|---|---|---|---|
| 1 | Cheap enablers: `GS_RESTRICT` on array params with distinct exact roots (llm_frontier 4.1); `#pragma clang loop vectorize(assume_safety)` / `GCC ivdep` on loops with no kept check and element-only writes; GCC `target_clones` for `simd fn` | ~100 lines codegen | count of `-Rpass=loop-vectorize` "vectorized" vs "not vectorized" over `bench/` and `samples/` before/after (a vectorization-coverage number for CI); MSVC `blur` 930 ms row; `bench/bce_ab.py` |
| 2 | Z3 for kept bounds/overflow checks in loops, with `requires`/`invariant` (incl. `forall` content facts) | extend `z3prove.h` | kept checks in `--stats` ("elided x/y"), loops still rejected for "early exit", compile time with rlimit, gather row of section 1 |
| 3 | `par for` structural: `chunk` builtin with cache-line-rounded edges, effect summary, lazy pool, `GOOSE_THREADS`, sequential fallback (TinyCC/wasm) | child_threads.md option A | the two issue workloads (78/151 ms single core), fork+join us at 8/32 threads, scaling 1..N, byte-identical output at `GOOSE_THREADS=1` vs N, perf counters for false sharing (HITM) |
| 4 | `simd for` / `par simd for` + explicit `f32x8`-style types on the existing `GS_VEC` lowering, tails safe by one-lane padding at data-stack tops; prototype SPMD via an ISPC printer for `abortfree` bodies | medium | base64, byte-class, gather, stencil vs Highway/ISPC hand versions; code size per `simd` level |
| 5 | GPU: print an admitted `par for` body as GLSL into `embed_shader`; map kernels only; `u32 in a` indices; scalar/vec4 element types until a layout story | few thousand lines | break-even array size vs step 3 incl. upload/readback; agreement with the CPU result (exact for integers, bounded for floats) |

Order rationale: 1 and 2 are invisible to users and measurable at once; 3 is where the
share-nothing cost (2.5x copies) disappears; 4 and 5 are backends for the body shape 3 already admits.

## 5. Result (2026-11-30, branch simd-par)

Built and measured on the 12-thread WSL machine, gcc 15.2, clang 21, while other builds ran
(load 10-16): the wall times are indicative, the CPU times and the counts are not noisy.

**Step 1, done.** `GS_IVDEP` (`CodeGen::IterationsIndependent`) goes on a `for` whose body is
straight-line with no kept check and whose stores are all to locals or to `a[i]` at its own
counter, when every array stored to is read only at `[i]` and is different storage from every other
array the loop touches (owners, parameters of exact classes of their own, a global against a
parameter not rooted at one). `restrict` could only be put on slice parameters' `data` (gcc and
clang both ignore it on a local, measured with a pointer loaded from a header, which is what an
array reference's elements are); it is on when the parameter's class is its own, exact and not a
global's, for all specializations of the function or none (otherwise `MergeSpecs` stops merging
them: the first suite run failed `merged_specs` on exactly that). `bench/vec_count.py`, 78 programs of
bench/: loops vectorized gcc 243 to 245, clang 188 to 196, 315 hinted loops (two programs lose
one loop each under clang, the hint changes its decisions). The gather kernel: `k3` keeps the `idx[i]`
check and is not hinted; `k4`, with it asserted away, gets the hint and clang emits the AVX2 gather
(2 to 4 vectorized loops in the file); gcc does not vectorize it either way. Not done: `requires
distinct`, Z3 for kept checks (step 2), `target_clones`, MSVC numbers (the `ivdep` macro is there,
not measured).

**Step 3, done in the v1 shape.** `par for i in lo..hi`, `par for i in n`, `par for &x, i in a`
(child_threads.md's syntax); a lazily started pool of `GOOSE_THREADS` threads (default
`hardware_threads()`), a mutex and two condition variables, chunks cut at multiples of the
iterations that fill 64-byte lines of every array stored to; sequential under TinyCC
(`goose run`), wasm and `GOOSE_THREADS=1`; an abort in a chunk is raised by the caller with the
same message, also for a contained worker. Admission is `par.h` (R1-R4 of child_threads.md 4.3,
structural ownership by `a[i]` and `&x`): rejected loops get an error naming the write, tested
by 9 `errors_tc/par_for_*` fixtures. Full suite: 0 failures but `runtime io` (a file-mode check on
the Windows mount, unrelated; the run before the fix of restrict/merging had 2 real ones).

| 1 core (`for`) vs `par for` at GOOSE_THREADS | seq | x1 | x4 | x12 |
|---|---|---|---|---|
| transform, 128 MB i64, 8 MB table, 20 passes: wall ms (cpu s) | 5857 (6.4) | 6658 (7.1) | 2164 (8.1) | 1262 (8.3) |
| saxpy, 128 MB f32 x2, 20 passes | 1040 (1.5) | 1438 (1.7) | 511 (2.1) | 465 (2.7) |
| stencil, 3 points, 128 MB i64 x2, 20 passes | 1180 (1.5) | 1765 (2.3) | 592 (2.4) | 598 (2.4) |
| mandelbrot, 1536 x 1536, 2000 iterations | 6747 (6.8) | 6771 (6.8) | 2847 (5.9) | 1750 (7.5) |

Compute-bound and table-lookup work scales 3.2-3.9x at 12 threads on the loaded machine; the
two bandwidth-bound kernels are done at 4 threads (2.0x), as the memory system allows. `par x1`
is slower than `for` on the cheap kernels (up to 1.5x): the chunk function sits in a nested
function, where BCE cannot see that `lo..hi` is inside the arrays, so the checks the plain loop
loses stay (and block vectorization). The 8 MB-table transform's 1 core time is 40x the issue's
151 ms because its kernel here is a random table read on every element; the speedup, not the
absolute, is the comparison. CPU time rises 15-30% at 12 threads (condition-variable parking,
no spinning: the fork-join costs tens of microseconds, so a loop of a few thousand cheap
iterations does not pay).

**Step 4, partly.** `simd for` (all `for` forms, same admission, `GS_IVDEP` unconditionally on the
loop; 2 `errors_tc/simd_for_*`, `codegen/simd_for`) is in; explicit vector types, SPMD and
`par simd for` are not.

**Compile-time cost** (`bench/compile_cost.py`, CPU seconds, noise +-40%, three programs, one
session, `base` run twice: 0.60 and 0.45 s on the self-hosted compiler): goose to C 0.45-0.60
(base), 0.60 (step 1), 0.49 (step 3); no change shows above the noise. C grows by 13 lines on
29,697 (step 1: hints, restrict) and by 26 over three programs after step 3; gcc -O2 time on that C
is as noisy as the Goose time. The par check walks `par for` and `simd for` bodies only.

**Deviations from child_threads.md.** Not built: `par simd for`; `chunk`/`chunk_at` and the
proven-disjointness form (so a 2-D `dst[y * W + x]` write is rejected, and image rows need the
per-element form); integer reductions (`total += x` is an error asking for a partial per
iteration); child programs with growable locals (a growable local is an error, no data stack
behind a pool thread); `par for x in arr` and an index binder on a range (only `&x, i` over a
named array, and `i` is an `i64`); a nested `par for` is rejected (the design runs it
sequentially); stackless bodies only. Differences in kind: the pool parks on a condition variable
and does not spin; the chunk count is the thread count, taken from a counter, not static per thread;
the check is before the optimizer, on the specializations' own bodies (an inlined copy of a
function keeps the verdict of its call key); the code generator's own `restrict` and `ivdep` use
the same root classes. `gs_gl` is adopted by the thunk and read once; nothing else of the
thread-local layout is used, so the upstream `gs_gl`/`gs_stks` change should merge cleanly.
