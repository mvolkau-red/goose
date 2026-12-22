# Gfork Games Pilot — Issues Found in Gfork (Fixed vs Deferred to Main Agent)

> **Purpose**: Clean, actionable engineering log of every compiler, GPU codegen, stdlib, ML, or tooling bug/gap discovered while dogfooding Gfork at full tilt on `SECTOR-09: THE CUBE ATRIUM` + Trained P3 Multi-Surface ML (`branch: games-pilot-p3`).  
> **Rule**: Pass 1 kept `games-pilot-p3` at `0` `src/` edits. In **Pass 2**, per explicit user direction to push toward the silicon performance floor and fix discovered blockers directly in this branch (delegating full compiler test-suite hardening to the main `fork` agent), **`GI-01` & `GI-08` are `FIXED_IN_BRANCH`** and **`GI-11` is `PARTIAL_FIX_IN_BRANCH`** with complete diagnostics for the main agent. Every remaining general Gfork language/compiler/stdlib issue is cleanly logged as **`DEFERRED_TO_MAIN_AGENT`** with exact `file:line`, repro, impact, and recommended fix.

---

## Summary Table

| ID | Area | Severity | Status | Location | 1-Line Summary |
| :--- | :--- | :---: | :--- | :--- | :--- |
| **GI-01** | `#gpu::kernel` Math Codegen | P1 | **`FIXED_IN_BRANCH`** *(needs main-agent full suite)* | `src/par.h:754-767,866-879`, `src/gpu_emit.h:126-140,1324-1365,2406-2430` | Lowered `sqrt`/`mul_add`/`sin`/`cos`/`exp`/`exp2`/`floor`/`ceil` directly to 1-cycle PTX SFU & Vulkan GLSL builtins! |
| **GI-02** | `#gpu::kernel` Value Structs | P1 | `DEFERRED_TO_MAIN_AGENT` | `src/par.h:461-472`, `src/gpu_emit.h:1883` | `vec3`/`float3` & fixed small arrays (`f32[4]`) rejected inside `#gpu::kernel` & GPU helpers (forces flat scalar registers) |
| **GI-03** | `#gpu::kernel` GLSL Helper Slices | P2 | `DEFERRED_TO_MAIN_AGENT` | `src/gpu_emit.h:2716` | Pure GPU helpers cannot accept `const f32[:]`/`const u32[:]` slice params under `GlslEmitter` (must read SSBOs in kernel body) |
| **GI-04** | Discrete `gpu::acquire_host` | P1 | `DEFERRED_TO_MAIN_AGENT` | `stdlib/gpu.goose:785-810` | `acquire_host<T>` on discrete GPUs routes through global spinlocked `g_emu_*` slab + temporary `u8[>..]` alloc instead of pinned staging |
| **GI-05** | Vulkan Async D2H Overlap | P2 | `DEFERRED_TO_MAIN_AGENT` | `stdlib/gpu.goose:959-966` | `download_async` is synchronous on discrete Vulkan (only CUDA uses pinned async `cuMemcpyDtoHAsync_v2`) |
| **GI-06** | `gfork_ml::bake` Dim/Weight Caps | P2 | `DEFERRED_TO_MAIN_AGENT` | `packages/gfork_ml/bake.goose:103` | Hard-capped at `in_d<=64, hid_d<=64, out_d<=16` (2-layer MLP only; no 3-layer/Conv1x1/int4 `.gfm` v2 bake yet) |
| **GI-07** | `stdlib/image` Codec Gap | P2 | `DEFERRED_TO_MAIN_AGENT` | `stdlib/` | No lightweight PNG/QOI/WebP encoder in `stdlib/` (games/recorders must write raw PPM `P6` or shell out to Pillow/ffmpeg) |
| **GI-08** | `#gpu::kernel` `math::sqrt` Namespace Mismatch | P1 | **`FIXED_IN_BRANCH`** *(needs main-agent full suite)* | `src/par.h:754,866`, `src/gpu_emit.h:126` | Fixed `ParCheck` & `IsMathCall` to accept empty `ns` (`stdlib/math.goose`) alongside `"math"` |
| **GI-09** | Missing `libz3.dll` Crash (`0xC0000005`) | P2 | `DEFERRED_TO_MAIN_AGENT` | `src/z3_bridge.h` / Win32 loader | Running `goose.exe` without `libz3.dll` in PATH/exe dir crashes with `0xC0000005` instead of printing a clean missing-DLL diagnostic |
| **GI-10** | `GlslEmitter` Short-Circuit RHS Helper Call | P1 | `DEFERRED_TO_MAIN_AGENT` | `src/gpu_emit.h` (`GlslEmitter`) | Calling any pure GPU helper on the RHS of `&&` or `||` fails SPIR-V compilation (`inline block inside short-circuit RHS`), breaking `gpu_bundle` Vulkan parity while CUDA PTX succeeds |
| **GI-11** | CUDA Synchronous Readback Overhead | P1 | **`PARTIAL_FIX_IN_BRANCH`** *(Win11 WDDM finding)* | `packages/cuda_rt/src/cuda_rt.c:302-320` | Routed `goose_cuda_dtoh_sync_u32` through persistent `g_stage_pool` pinned staging; Win11 Optimus WDDM still incurs ~10 ms/sync flush (needs 1-frame async double-buffer) |
| **GI-12** | `#import_file` Comptime-Only Scope | P2 | `DEFERRED_TO_MAIN_AGENT` | `src/comptime.h` | `#import_file "f" as X` is visible inside `#run` but unavailable directly as runtime `.rodata` without a `#insert #run` emitter boilerplate |
| **GI-13** | `par for` Rejects Local-Slice Helper Mutations | P2 | `DEFERRED_TO_MAIN_AGENT` | `src/par.h` | `par for` rejects calling pure-style helpers that write into thread-local stack slices (e.g. `vsimd::tmac_shift_lut4_i8(lut_i8[..], 4, lut32[..])`) even when `lut32` does not escape the iteration |
| **GI-14** | Relative CLI Path Package Source Mismatch | P1 | `DEFERRED_TO_MAIN_AGENT` | `src/module.h` / package resolver | Invoking `goose check/build examples/foo/main.goose` via relative path resolves transitive `../../packages/X` differently (`./packages/X` vs `../../packages/X`), whereas passing absolute path succeeds |
| **GI-15** | `par for` Fixed-Array `> 128 B` ABI Spill | P2 | `DEFERRED_TO_MAIN_AGENT` | `src/codegen.h` (`par for` data-stack check) | Returning or declaring a fixed array `> 128 B` (e.g. `f64[24] = 192 B`) inside a `par for` body triggers `"no data stack stands behind a pool thread"`, capping stack-only thread-local feature vectors at `128 B` (`f64[16]`) |

---

## Detailed Issue Records

### GI-01 & GI-08: `#gpu::kernel` Hardware Scalar Math Intrinsics & Empty-Namespace Match (**`FIXED_IN_BRANCH`**)
- **Location**: `src/par.h:754-767,866-879` (`ParCheck`), `src/gpu_emit.h:126-140,1324-1365` (`PtxEmitter`), `src/gpu_emit.h:2406-2430` (`GlslEmitter`).
- **Observed (Pass 1)**: Only `math::sqrt` and `math::mul_add` existed in `gpu_emit.h`, AND `ParCheck` checked `sf->ns == "math"` whereas `stdlib/math.goose` omits `namespace math;` (`ns == ""`) — rejecting even `sqrt` inside kernels!
- **Branch Fix (Pass 2)**: Updated `ParCheck` and `IsMathCall` to accept `sf->ns.empty() || sf->ns == "math"`, and lowered `sqrt`, `mul_add`, `sin`, `cos`, `exp`, `exp2`, `floor`, and `ceil` natively to 1-cycle PTX SFU (`sqrt.approx.f32`, `sin.approx.f32`, `cos.approx.f32`, `ex2.approx.f32`, `cvt.rmi.f32.f32`, `cvt.rpi.f32.f32`, `fma.rn.f32`) AND 1-cycle Vulkan GLSL built-ins (`sqrt`, `sin`, `cos`, `exp`, `exp2`, `floor`, `ceil`, `fma`).
- **Live Silicon Impact**: Rebuilt `goose.exe` in-branch, switched `examples/games_pilot/render_gpu.goose` to native hardware SFU calls, and measured `k_render_arena` dropping to **`3.38–4.43 ms`** at `960×540` (**`226–296 FPS` GPU kernel!**) and **`7.41 ms`** at `720p` — **faster than Pass 1 (`4.86 ms`) even after adding ACES filmic tonemapping, 4 sodium sconces, oily puddles, 6-part articulated bots, blasted rebar banner craters, smoke, sparks, and HUD!**
- **Main-Agent Handoff**: Add `abs`/`min`/`max`/`clamp`/`fract`/`rsqrt`/`log2` to the same switch + add dedicated `tests/gpu_math_sfu_test.goose` unit coverage in the main compiler test suite (including `f64` double-precision edge cases).

### GI-02: No Value-Type `vec2`/`vec3`/`vec4` Scalarization in `#gpu::kernel` (`DEFERRED_TO_MAIN_AGENT`)
- **Location**: `src/par.h:461-472`, `src/gpu_emit.h:1883-1898`.
- **Observed**: Small POD structs (`float3`, `vec3<f32>`) cannot be declared as locals, params, or return values inside `#gpu::kernel` or GPU helpers. Raymarching/SDF code has to expand `ox, oy, oz, dx, dy, dz, nx, ny, nz` into 3× scalar variables manually.
- **Pilot Workaround**: Flat scalar 32-bit registers (`ox, oy, oz`) + packed `const f32[:]` scene SSBO.
- **Recommended Main-Agent Fix**: Add SROA (Scalar Replacement of Aggregates) for flat 2/3/4-lane `f32`/`u32`/`i32` structs in `ParCheck` + `PtxEmitter`/`GlslEmitter` (maps natively to GLSL `vec3`/`vec4` and PTX scalar regs with 0 runtime cost!).

### GI-03: `GlslEmitter` Rejects `const T[:]` Slice Parameters in Pure GPU Helpers (`DEFERRED_TO_MAIN_AGENT`)
- **Location**: `src/gpu_emit.h:2716`.
- **Observed**: Helper functions called from `#gpu::kernel` cannot take `const u32[:]` or `const f32[:]` slices under `gpu_bundle` (GLSL rejects SSBO-as-param).
- **Pilot Workaround**: Keep brickmap/scene SSBO reads inline in `k_render_arena` and keep analytic SDF/math/shading in pure scalar helpers.
- **Recommended Main-Agent Fix**: Inline single-caller or slice-taking pure helpers at AST/IR level before `GlslEmitter`, or emit global SSBO references directly inside helper scope.

### GI-04 & GI-05: Discrete GPU Host Readback Ergonomics (`DEFERRED_TO_MAIN_AGENT`)
- **Location**: `stdlib/gpu.goose:785-810, 959-966`.
- **Observed**: On discrete GPUs (GTX 1050 Ti), `gpu::acquire_host<T>` hits `g_emu_*` spinlock + temporary heap alloc, and Vulkan `download_async` executes synchronously.
- **Pilot Workaround**: Double-buffered `linear GpuBuf<u32>` + CUDA pinned `download_async` / `await_download_u32` on discrete GTX 1050 Ti; `alloc_shared<u32>` + direct `readback_u32s` on Intel UHD 630 UMA.
- **Recommended Main-Agent Fix**: Back discrete `download_async` on Vulkan with a persistent `HOST_VISIBLE | HOST_CACHED` staging ring + transfer fence so CUDA and Vulkan achieve symmetric `<1 ms` 1080p frame readback.

### GI-06: `gfork_ml::bake` Limited to 2-Layer `f64` MLPs (`<= 64` In/Hid) (`DEFERRED_TO_MAIN_AGENT`)
- **Location**: `packages/gfork_ml/bake.goose:103`, `packages/gfork_ml/formats.goose:775-893`.
- **Observed**: `.gfm` v1 only encodes 2-layer `f64` MLPs (`in_d <= 64, hid_d <= 64, out_d <= 16`). Cannot yet Futamura-bake `f32` SIMD MLPs, 3-layer nets, or quantized `int4` T-MAC weight blocks directly into a single `.gfm` v2 file with IBP bounds.
- **Pilot Workaround**: Train a `16 -> 24 -> 2` `ACT_RELU` `.gfm` v1 MLP for Stage-B refinement (`gfork_ml::bake` with Stage-2 IBP) + companion trained `int4` T-MAC weight table (`128 B`) baked as `.rodata` for Stage-A 32-pixel SIMD screening!
- **Recommended Main-Agent Fix**: Add `.gfm` v2 supporting multi-layer `f32` AVX2/FMA and packed `int4` T-MAC layers with outward-rounded IBP certification.

---

*(Live entries discovered during M1–M5 implementation appended below with exact repros and verdicts.)*

### GI-08: `#gpu::kernel` Rejects `sqrt` Because `stdlib/math.goose` Has Empty Namespace (**`FIXED_IN_BRANCH`** — see GI-01 above)
- **Location**: `src/par.h:754,866`, `src/gpu_emit.h:126`.
- **Branch Fix (Pass 2)**: Fixed alongside `GI-01` by accepting `sf->ns.empty() || sf->ns == "math"`. Verified live with both CUDA PTX 6.0 and Vulkan SPIR-V 1.3 `gpu_bundle` builds.

### GI-09: `goose.exe` Crashes (`0xC0000005`) When `libz3.dll` Is Missing (`DEFERRED_TO_MAIN_AGENT`)
- **Location**: Windows dynamic Z3 binding / loader.
- **Observed**: Staging `goose.exe` alone into an isolated worktree without copying `libz3.dll` exits with Windows access violation `-1073741819` (`0xC0000005`) when Z3 initializes.
- **Pilot Workaround**: Copied `build_win\*.dll` alongside `.work_bin\goose.exe`.
- **Recommended Main-Agent Fix**: Check `LoadLibrary` / null function pointers before invoking Z3 C API and emit an explicit `"error: libz3.dll not found next to goose.exe or in PATH"` message.

### GI-10: `GlslEmitter` Rejects Pure Helper Calls on RHS of `&&` / `||` (`DEFERRED_TO_MAIN_AGENT`)
- **Location**: `src/gpu_emit.h` (`GlslEmitter` short-circuit lowering).
- **Observed**: `gpu_bundle` compiles `k_render_arena` cleanly to CUDA PTX, but Vulkan SPIR-V fails with `gpu_glsl: inline block inside short-circuit RHS` whenever a pure helper (`f_abs`, `f_fract`, `f_sin`, etc.) is called on the RHS of `&&` or `||` — causing `gpu_bundle` to silently emit CUDA-only unless checked!
- **Pilot Workaround**: Hoisted all helper calls into `let` bindings prior to `if` / `&&` / `||` in `render_gpu.goose` so `gpu_bundle` emits BOTH PTX and SPIR-V cleanly.
- **Recommended Main-Agent Fix**: Lower short-circuit `&&`/`||` containing inline helper blocks into temporary `bool` + `if` statements in `GlslEmitter` (matching `PtxEmitter`). Also consider a `gpu_bundle(..., strict=true)` flag or compiler warning when one backend in a bundle fails!

### GI-11: CUDA Synchronous Readback Overhead on Win11 WDDM Optimus (**`PARTIAL_FIX_IN_BRANCH`**)
- **Location**: `packages/cuda_rt/src/cuda_rt.c:302-320` (`goose_cuda_dtoh_sync_u32`).
- **Observed (Pass 1)**: On GTX 1050 Ti (`960×540`), Vulkan SPIR-V ran `6.64 ms` E2E (`150.5 FPS`), whereas CUDA PTX ran `30.84 ms` E2E (`32.4 FPS`).
- **Branch Fix & Discovery (Pass 2)**: Routed `goose_cuda_dtoh_sync_u32` (`nbytes >= 65536`) through the persistent pinned `g_stage_pool` (`stage_acquire` + `cuMemcpyDtoHAsync_v2` + `cuStreamSynchronize` + `memcpy` + `stage_release`), avoiding pageable double-copy. Live re-benchmarking (`27.93 ms` E2E for `fb` + `gbuf` syncs) revealed the deeper Win11 Optimus WDDM truth: each synchronous `cuStreamSynchronize` + D2H flushes the Windows WDDM command queue (~9–10 ms latency wall on laptops with hybrid Intel/NVIDIA graphics, regardless of pinned memory!).
- **Recommended Main-Agent Fix**: Expose a true 1-frame-lag double-buffered async `download_async` + `await_download` ring on both CUDA (`CUevent` polling) and Vulkan (`VkFence`) so Frame `N+1` renders while Frame `N`'s WDDM flush completes concurrently (`~0 ms` visible stall!).

### GI-12: `#import_file` Unavailable Directly in Runtime `.rodata` (`DEFERRED_TO_MAIN_AGENT`)
- **Location**: `src/comptime.h` (`#import_file` lowering).
- **Observed**: `#import_file "p3_tmac_w.bin" as P3_TMAC_W;` works inside `#run`, but referencing `P3_TMAC_W[..]` at runtime errors with `unknown variable: P3_TMAC_W`.
- **Pilot Workaround**: Used a 6-line `#insert #run` emitter in `p3_ml.goose` to materialize `const P3_TMAC_RODATA: u8[128] = [...]` in `.rodata`.
- **Recommended Main-Agent Fix**: Optionally lower `#import_file` directly to an immutable `.rodata` `const u8[N]` symbol (like Rust `include_bytes!`) when referenced from runtime code.

### GI-13: `par for` Rejects Helpers Mutating Thread-Local Stack Slices (`DEFERRED_TO_MAIN_AGENT`)
- **Location**: `src/par.h` effect/alias checker for `par for`.
- **Observed**: Calling `vsimd::tmac_shift_lut4_i8(lut_i8[..], 4, lut32[..])` or `extract_pixel_features(..., feat)` inside `par for` is rejected even when `lut32`/`feat` are stack-local `var`s private to each iteration.
- **Pilot Workaround**: Converted `extract_pixel_features` to value-returning `pure fn (...) -> f64[16]` and hoisted T-MAC slot LUT build outside `par for` (achieving **3.08× speedup**: `10.41 ms -> 3.38 ms`!).
- **Recommended Main-Agent Fix**: Allow `par for` calls to functions whose only writes target parameters proven to alias exclusively loop-body-local `var`s.

### GI-14: Relative CLI Path Causes Transitive Package Source-Path Mismatch (`DEFERRED_TO_MAIN_AGENT`)
- **Location**: Package/module canonicalizer in `src/`.
- **Observed**: Running `goose build examples/games_pilot/main.goose` from repo root reports `main needs package gfork_ml from ../../packages/gfork_ml, which main.goose:0 declared from ./packages/gfork_ml`, while passing the absolute path `e:\Dev\goose_games_pilot\examples\games_pilot\main.goose` succeeds cleanly!
- **Pilot Workaround**: Pass canonical absolute path to `goose check` / `goose build`.
- **Recommended Main-Agent Fix**: Canonicalize both entry-file path and transitive `import pkg from "..."` paths with `std::filesystem::weakly_canonical` before comparing package sources.

### GI-15: `par for` Rejects Fixed Arrays Larger Than 128 Bytes (`DEFERRED_TO_MAIN_AGENT`)
- **Location**: `src/codegen.h` (`par for` pool-thread data-stack guard).
- **Observed (Pass 2)**: Expanding `extract_pixel_features` from `f64[16]` (`128 B`) to `f64[24]` (`192 B`) caused `codegen: a par for body cannot make a growable value or call a function that does: no data stack stands behind a pool thread`, even though `f64[24]` is a fixed-size stack array with zero dynamic growth!
- **Pilot Workaround**: Distilled the top 16 multi-scale features (2-px local variance, 6-px coarse luma/gradient, ACES saturation, temporal delta, HUD/weapon priors) into `f64[16]` (`128 B` exact C-stack ABI), preserving full 12-thread `par for` speed (`2.5–3.8 ms` P3 CPU!).
- **Recommended Main-Agent Fix**: Lower fixed-size value arrays `T[N]` (at least up to a few KiB) purely on the native C thread stack inside `par for` pool threads instead of spilling `> 128 B` aggregates to the Goose data stack.
