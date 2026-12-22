# Gfork Games Pilot — Issues Found in Gfork (Fixed vs Deferred to Main Agent)

> **Purpose**: Clean, actionable engineering log of every compiler, GPU codegen, stdlib, ML, or tooling bug/gap discovered while dogfooding Gfork at full tilt on `SECTOR-09: THE CUBE ATRIUM` + Trained P3 Multi-Surface ML (`branch: games-pilot-p3`).  
> **Rule**: Keep this branch (`games-pilot-p3`) focused on the games pilot with **0 invasive `src/` compiler rewrites** unless a bug hard-blocks the pilot. Every general Gfork language/compiler/stdlib issue is cleanly classified as **`FIXED_IN_BRANCH`** (with commit SHA) or **`DEFERRED_TO_MAIN_AGENT`** (with exact `file:line`, repro, impact, and recommended fix for the main `fork` agent!).

---

## Summary Table

| ID | Area | Severity | Status | Location | 1-Line Summary |
| :--- | :--- | :---: | :--- | :--- | :--- |
| **GI-01** | `#gpu::kernel` Math Codegen | P1 | `DEFERRED_TO_MAIN_AGENT` | `src/gpu_emit.h:1324-1337, 2395-2397` | Only `math::sqrt` & `math::mul_add` lower in PTX/GLSL; `sin/cos/floor/abs/min/max/exp/rsqrt` unsupported in kernels |
| **GI-02** | `#gpu::kernel` Value Structs | P1 | `DEFERRED_TO_MAIN_AGENT` | `src/par.h:461-472`, `src/gpu_emit.h:1883` | `vec3`/`float3` & fixed small arrays (`f32[4]`) rejected inside `#gpu::kernel` & GPU helpers (forces flat scalar registers) |
| **GI-03** | `#gpu::kernel` GLSL Helper Slices | P2 | `DEFERRED_TO_MAIN_AGENT` | `src/gpu_emit.h:2716` | Pure GPU helpers cannot accept `const f32[:]`/`const u32[:]` slice params under `GlslEmitter` (must read SSBOs in kernel body) |
| **GI-04** | Discrete `gpu::acquire_host` | P1 | `DEFERRED_TO_MAIN_AGENT` | `stdlib/gpu.goose:785-810` | `acquire_host<T>` on discrete GPUs routes through global spinlocked `g_emu_*` slab + temporary `u8[>..]` alloc instead of pinned staging |
| **GI-05** | Vulkan Async D2H Overlap | P2 | `DEFERRED_TO_MAIN_AGENT` | `stdlib/gpu.goose:959-966` | `download_async` is synchronous on discrete Vulkan (only CUDA uses pinned async `cuMemcpyDtoHAsync_v2`) |
| **GI-06** | `gfork_ml::bake` Dim/Weight Caps | P2 | `DEFERRED_TO_MAIN_AGENT` | `packages/gfork_ml/bake.goose:103` | Hard-capped at `in_d<=64, hid_d<=64, out_d<=16` (2-layer MLP only; no 3-layer/Conv1x1/int4 `.gfm` v2 bake yet) |
| **GI-07** | `stdlib/image` Codec Gap | P2 | `DEFERRED_TO_MAIN_AGENT` | `stdlib/` | No lightweight PNG/QOI/WebP encoder in `stdlib/` (games/recorders must write raw PPM `P6` or shell out to Pillow/ffmpeg) |
| **GI-08** | `#gpu::kernel` `math::sqrt` Namespace Mismatch | P1 | `DEFERRED_TO_MAIN_AGENT` | `src/par.h:755,863`, `stdlib/math.goose` | `par.h` checks `ns == "math"` for GPU `sqrt`/`mul_add`, but `stdlib/math.goose` has no `namespace math;` (`ns == ""`) — rejecting `sqrt` inside kernels! |
| **GI-09** | Missing `libz3.dll` Crash (`0xC0000005`) | P2 | `DEFERRED_TO_MAIN_AGENT` | `src/z3_bridge.h` / Win32 loader | Running `goose.exe` without `libz3.dll` in PATH/exe dir crashes with `0xC0000005` instead of printing a clean missing-DLL diagnostic |
| **GI-10** | `GlslEmitter` Short-Circuit RHS Helper Call | P1 | `DEFERRED_TO_MAIN_AGENT` | `src/gpu_emit.h` (`GlslEmitter`) | Calling any pure GPU helper on the RHS of `&&` or `||` fails SPIR-V compilation (`inline block inside short-circuit RHS`), breaking `gpu_bundle` Vulkan parity while CUDA PTX succeeds |
| **GI-11** | CUDA `download_async` Per-Frame Page Pinning | P1 | `DEFERRED_TO_MAIN_AGENT` | `stdlib/gpu.goose` (CUDA host staging) | CUDA `download_async`+`await_download_u32` took `~23.9 ms` on Win11 WDDM (`30.8 ms` E2E vs `6.6 ms` Vulkan E2E — **4.6× slower** than Vulkan on the same GTX 1050 Ti!) due to per-frame `cuMemHostAlloc`/`cuMemFreeHost` |
| **GI-12** | `#import_file` Comptime-Only Scope | P2 | `DEFERRED_TO_MAIN_AGENT` | `src/comptime.h` | `#import_file "f" as X` is visible inside `#run` but unavailable directly as runtime `.rodata` without a `#insert #run` emitter boilerplate |
| **GI-13** | `par for` Rejects Local-Slice Helper Mutations | P2 | `DEFERRED_TO_MAIN_AGENT` | `src/par.h` | `par for` rejects calling pure-style helpers that write into thread-local stack slices (e.g. `vsimd::tmac_shift_lut4_i8(lut_i8[..], 4, lut32[..])`) even when `lut32` does not escape the iteration |
| **GI-14** | Relative CLI Path Package Source Mismatch | P1 | `DEFERRED_TO_MAIN_AGENT` | `src/module.h` / package resolver | Invoking `goose check/build examples/foo/main.goose` via relative path resolves transitive `../../packages/X` differently (`./packages/X` vs `../../packages/X`), whereas passing absolute path succeeds |

---

## Detailed Issue Records

### GI-01: `#gpu::kernel` Missing Standard Scalar Math Intrinsics (`DEFERRED_TO_MAIN_AGENT`)
- **Location**: `src/gpu_emit.h:1324-1337` (`PtxEmitter`), `src/gpu_emit.h:2395-2397` (`GlslEmitter`).
- **Observed**: Any `#gpu::kernel` calling `math::sin`, `math::cos`, `math::floor`, `math::exp`, `math::abs`, `math::min`, `math::max`, or `math::clamp` fails `ParCheck` / `gpu_emit` because only `math::sqrt` and `math::mul_add` have GPU intrinsic lowering.
- **Pilot Workaround**: Implemented a zero-cost pure-scalar 32-bit helper library in `examples/games_pilot/render_gpu.goose` (`f_abs`, `f_min`, `f_max`, `f_clamp`, `f_floor`, 3-FMA `f_exp_neg`, minimax `f_sin`/`f_cos`).
- **Recommended Main-Agent Fix**: Lower `abs`/`min`/`max`/`clamp`/`floor`/`ceil`/`fract`/`sin`/`cos`/`exp2`/`log2`/`rsqrt` directly to PTX (`abs.f32`, `min.f32`, `max.f32`, `cvt.rmi.f32.f32`, `sin.approx.f32`, `cos.approx.f32`, `ex2.approx.f32`, `rsqrt.approx.f32`) and GLSL built-ins (~60 C++ LOC). Unlocks instant 2–3× shorter & faster graphics/physics/ML kernels.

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

### GI-08: `#gpu::kernel` Rejects `sqrt` Because `stdlib/math.goose` Has Empty Namespace (`DEFERRED_TO_MAIN_AGENT`)
- **Location**: `src/par.h:755` (`cl->spec->sf->ns == "math"`), `src/par.h:863`, `stdlib/math.goose`.
- **Observed**: Although `src/gpu_emit.h:1324,2395` implements PTX and GLSL lowering for `sqrt`/`mul_add`, `ParCheck` checks `ns == "math"`, whereas `stdlib/math.goose` omits `namespace math;` (`ns == ""`). Calling `sqrt(x)` inside `#gpu::kernel` or a GPU helper is rejected as an illegal non-GPU call!
- **Pilot Workaround**: Implemented portable 32-bit `@z3::opaque pure fn f_sqrt(x: f32) -> f32` (4 Newton steps with range reduction) in `render_gpu.goose`.
- **Recommended Main-Agent Fix**: Match `cl->spec->sf->ns.empty() || cl->spec->sf->ns == "math"` in both `par.h:755` and `par.h:863` (and lower `sin/cos/floor/abs/min/max/exp2/rsqrt` per GI-01).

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

### GI-11: CUDA `download_async` 4.6× Slower Than Vulkan E2E on Win11 (`DEFERRED_TO_MAIN_AGENT`)
- **Location**: `stdlib/gpu.goose` CUDA `download_async` / `await_download_u32` host-staging path.
- **Observed**: On GTX 1050 Ti (`960×540`), Vulkan SPIR-V runs `4.86 ms` kernel / `6.64 ms` E2E (`150.5 FPS`), whereas CUDA PTX runs `6.91 ms` kernel / `30.84 ms` E2E (`32.4 FPS`) because per-frame host page pinning adds ~24 ms on Win11 WDDM.
- **Pilot Workaround**: Default `SECTOR-09` to Vulkan dGPU (`--cuda` and `--igpu` preserved for 3-GPU parity benchmarking).
- **Recommended Main-Agent Fix**: Maintain a persistent pinned host staging pool (`cuMemHostAlloc` once per context/size bucket, reused across frames) so CUDA E2E matches Vulkan `< 7 ms`.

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
