# Gfork 2-Level UI & Graphics Blueprint: Level 1 (Raylib × Odin/Jai DX) & Level 2 (GPUI-Lite × Clay on WebGPU / WebGL2 / WASM)

> [!NOTE]
> **Implementation Feedback (`HEAD d5ec7774`, 2026-12-20)**: **Disproved `0 C++` assumption** (`correction_plan.md` `CP-208`): Stage 38A only tightened `DylibValueOk` (`src/typecheck_calls.h:3260-3276`); **`#c_abi` was never implemented in `src/`**, so by-value C-dylib structs (`Vector2`/`Rectangle`/`Texture2D`/`Model`) require ~60 C++ LOC `#c_abi` (or C pointer shims). Update on `cute_spirv.h`: `opts.emit_wgsl` shipped for compute kernels in Phase 39B (`src/gpu_wgsl.c:35-71`), while `opts.emit_glsl300` (WebGL2 fallback) and `"GSHD"` (`src/gfx_blob.h:45-57`) remain unexposed and tracked demand-gated (`CP-208`).

> **Date**: 2026-12-17  
> **Method**: 3-Agent Research Trio (Frontier Explorer × Live-Code & Gfork Synergy Architect × UI Tarpit Scrutinizer) + Judge Calibration  
> **Live Codebase Anchor**: `e:\Dev\goose` (`fork` at `4e4f1e1a`, `Track 37C-Perf-2` Complete)  
> **Key Verdict**: Keep **95% of web/CRUD/app UI** on **Stage 37C BEDD (`dmax`/HTML/CSS/SSE)** and keep **all GPU/native UI strictly demand-gated in opt-in `packages/`** (**0 C++ parser/typechecker/codegen bloat**, **0 `stdlib/` bloat**, **+0 lines in `docs/agents.md` [currently 97/110]**). When triggered by real dogfoods (`P3` 3D-Ad visualizer, `gfork_dash` timeline/flamegraph canvas, dense 100k-row grids, games), **Level 1 (`packages/raylib/`, native-only)** and **Level 2 (`packages/gfork_ui/`, Clay-style flat-arena Flexbox + GPUI's 7 instanced GPU primitives)** share ONE stateless `Scene`/`DrawCmd` seam — amplified by **already-vendored `cute_spirv.h` v1.15 (`SPIR-V` + `HLSL` + `MSL` + `WebGPU WGSL` + `WebGL2 ES 3.00`)** and **upstream `goose_gfx` (`SDL3`/`SDL_GPU` + `GOOSE_GFX_HEADLESS=1`)**!

---

## 1. Live Codebase Ground Truth (`file:line` Verified)

1. **Vendored `cute_spirv.h` v1.15 ALREADY Implements All 5 Graphics Shader Backends**:
   - `src/shaderc.c:7-8, 294-295` compiles vendored `third_party/cute_spirv/cute_spirv.h` v1.15 for upstream's `embed_shader(...)` `"GSHD"` rodata blobs (`src/gfx_blob.h:26-63`).
   - Today `src/shaderc.c:294-295` only sets `opts.emit_hlsl = true; opts.emit_msl = true;`, leaving **`opts.emit_wgsl`** (`cute_spirv.h:127-135, 382-385`, WebGPU WGSL + binding reflection) and **`opts.emit_glsl300`** (`cute_spirv.h:71, 367-369`, WebGL2 GLSL ES 3.00) dormant!
   - Exposing them via an opt-in companion query / v2 blob costs **~45–60 C LOC** (`src/shaderc.c` + `src/gfx_blob.h`, **0 C++ compiler bloat**) and unlocks **1 GLSL source → Vulkan / Metal / D3D12 / WebGPU / WebGL2**.
2. **Upstream `aardappel/goose` Already Ships Blessed `goose_gfx` v5 (`src/blessed.txt:12-14`)**:
   - Provides `gfx` (SDL3 GPU: D3D12 / Vulkan / Metal + `GOOSE_GFX_HEADLESS=1` / `gfx::open_headless()`, `docs/stdlib.md:2465,2492`), `ui` (Nuklear + TTF atlas, `:3371-3802`), and `audio` (SDL3 PCM mixer, `:2922-2995`).
3. **`packages/vk_rt/src/vk_rt.c` (2,053 LOC) Is 100% Compute-Only**:
   - `vk_rt.c:1010-1015` actively prefers non-graphics compute queues and loads 52 compute entrypoints only (`:729-789`) — **0** `VK_KHR_surface`, `VK_KHR_swapchain`, `VkImage`, `VkRenderPass`, or `vkCmdDraw`. **Never** bloat `vk_rt` with 3.5k–6k LOC of graphics swapchain/windowing; reuse `SDL3`/`SDL_GPU` (`goose_gfx`) for native presentation!
4. **Goose FFI / C-ABI Rules & Stage 38A `#c_abi` Fix (`src/typecheck_calls.h:3186-3239`, `src/codegen_emit.h:1342`, `src/codegen_types.h:289,676-703`, `src/type_queries.h:214-275`, `src/typecheck_types.h:544`)**:
   - All normal Goose structs emit inside `#pragma pack(push, 1)` (`codegen_emit.h:1342`) for byte-exact wire layout.
   - `TypeCheck::DylibValueOk` (`typecheck_calls.h:3228-3239`) rejects `pad` structs by value across `extern "lib"`, **and** today had 2 live silent-ABI bugs (missing `#align(N)` `gs_align_pad` check and missing `alignof > 1` check on packed non-`#align` structs, risking ARM64 AAPCS64 HFA & GCC↔Clang SysV register corruption!).
   - **Stage 38A General Compiler Fix (`~60 C++ LOC`, 0 new keywords)**: Closes both live `DylibValueOk` bugs AND adds opt-in **`#c_abi`** struct note emitting ONLY `#c_abi` structs outside `#pragma pack(1)` with natural C alignment/padding (computed in `StructLayout`/`TypeByteSize`, verified via `_Static_assert(sizeof(T) == FixedSize(T))`, rejected from `ImageSafe`/`to_bytes`/`from_bytes`/`bytes_of`, and CAS-hashed via `st->notes`). This eliminates ~95% of C shim boilerplate for **every** C dylib (`Raylib`, `SDL3`, `Vulkan`, `OpenSSL`, `DuckDB`, `Win32`, `Cocoa`)!

---

## 2. Level 1 — Raylib Integration (`packages/raylib/`, Native Desktop / Games / Visualizers)

### 2.1 Lessons From Odin, Jai & Raylib 5.5–6.2
- **Odin (`vendor:raylib`)**: Zero-CMake `import` + `defer rl.CloseWindow()` + Karl Zylinski's hot-reload rule (thin host cradle owns `Window` + persistent root state struct; dynamic **`RAYLIB_SHARED`** keeps Raylib's global C `CORE` state pinned across DLL reloads!).
- **Jai (`Simp`/`GetRect`/`raylib-jai`)**: Per-frame `context.temporary_storage` bump arena (zero per-widget heap churn) + `#run` auto-generating bindings directly from headers.
- **Raylib 5.5 → 6.2 (2024–2026)**: `raylib_parser` → machine-readable **`raylib_api.json`** (`raylib`, `raymath`, `rlgl`, `raygui`); **Raylib 6.0 (Apr 2026)** added **`rlsw`**, a single-header CPU software renderer enabling zero-GPU headless CI visual checks; **Raylib 6.2 (Oct 2026)** added security hardening & unified `ImageDraw*`/`Draw*` conventions.

### 2.2 Exact Goose FFI & ABI Strategy for Raylib (Post-Stage 38A `#c_abi`)
- **All Value & Padded Raylib Structs** (`Color`, `Vector2/3/4`, `Rectangle`, `Camera2D/3D`, `Matrix`, `Texture2D`, `Image`, `Font`, **AND** padded `Shader`, `Model`, `Material`, `Mesh`, `AudioStream`, `Sound`, `Music`): Emit **`#c_abi`** + `#assert sizeof<T> == ...` generated at Stage-1 **`#insert #run`** from `embed_file("raylib_api.json")` — crossing `extern "raylib"` **directly by value** with 100% Win64 / x86-64 SysV / ARM64 AAPCS64 HFA register parity and zero pointer-shim boilerplate!
- **Only Variadics/Callbacks & Non-NUL String Ergonomics**: Skip C variadic `TextFormat` in favor of native Goose `$` string interpolation; use a tiny optional **`~0–50 LOC` `rl_shim.c`** ONLY if C callbacks (`SetTraceLogCallback`) or zero-copy `sl_u8` text wrappers are wanted (pure Goose stack NUL-buffer helper already covers `const u8[:]` with **0 C LOC**!).
- **HARD BOUNDARY — NO Raylib-on-WASM**: `gs_dl_bind` (`runtime_os.h:2753-2756`) panics on WASI, `checks::wasm_safe()` rejects non-stdlib `extern`, and Raylib's `rcore_web.c` is hardcoded to **Emscripten** (permanently rejected by Gfork's zero-Emscripten hardened WASM architecture!).

### 2.3 Five Gfork Superpowers Amplifying Raylib DX
1. **Compile-Time Resource & Pass Proofs (`linear` + `sealed` + `defer` + `?`)**: `sealed linear Window`, `DrawFrame`, `Mode2D`, `Mode3D`, `Texture`, `RenderTarget`, `Shader` turn GPU leaks or mismatched `BeginDrawing`/`EndDrawing` on early returns into **compile errors**.
2. **Static Purity Separation (`effects<F>()`)**: `#assert effects<step_sim>().is_pure()` / `#requires !effects<layout>().has(Extern | Fs | Net | Blocking)` cleanly isolates deterministic game/UI logic from `EF_EXTERN` draw calls.
3. **`<45 ms` Stateful Hot-Reload (`goose dev --shared`)**: Persistent host cradle owns `Window` + `RAYLIB_SHARED` + root state while hot-reloading `--shared` `tick_and_draw(state&, dt)` (`src/dev_daemon.h:69,145`) without losing GL context.
4. **Deterministic Headless Testing (`SimInput` + `goose sim` + `rlsw` + `@verify::shadow`)**: Parameterize input/clock over `<I>` (`LiveRaylibInput` vs. `SimInput` backed by `stdlib/sim.goose`) for 100k-seed headless replay/shrinking in ms + optional Raylib 6.0 `rlsw` golden pixel checks in headless CI.
5. **Single-Binary Assets**: `embed_file` + `LoadFontFromMemory`/`LoadImageFromMemory` + `embed_shader` eliminate broken relative paths and auto-trigger `goose dev` on asset edits.

---

## 3. Level 2 — GPUI-Lite × Clay on WebGPU / WebGL2 / WASM (`packages/gfork_ui/`)

### 3.1 Zed GPUI (2025–2026) — What to Steal vs. What Kills Full GPUI-in-Goose
- **Steal**: Standalone Apache-2.0 GPUI (`gpui` + `gpui_web`, proved on `delta.dev`; migrated off Blade to `wgpu`/WGSL in early 2026) proved **99% of 120 FPS editor/tool UIs only need 7 flat instanced GPU primitives**: `Quad` (SDF rounded rect/border), `Shadow` (analytic soft drop shadow), `Underline` (straight/wavy), `MonochromeSprite` (glyph/icon atlas), `PolychromeSprite` (RGBA sprites/emoji), `Path`, and `Clip/Surface` — paired with hybrid retained state + immediate ephemeral Element tree + Flexbox layout (orders of magnitude simpler than Skia or GPU-compute `Vello`!).
- **Reject (The 50,000-LOC Iceberg)**:
  - `delta.dev` ships a **~23 MB WASM bundle** (100× over Gfork's `<150–300 KiB` WASM moat!).
  - Custom text shaping / BiDi / Emoji / Subpixel-AA / IME (`CoreText`/`DirectWrite`/`cosmic-text`+HarfBuzz) = **25k–60k LOC** from scratch or **3–8 MiB** C WASM bloat.
  - Custom Accessibility (`AccessKit` / ARIA shadow DOM) = **15k–30k LOC**; `<canvas>` UIs break browser Ctrl+F, native copy/paste, autofill, mobile keyboards, and screen readers.
  - **2026 WebGPU Hardware Reality (~85–89% coverage, NOT universal)**: Linux Firefox & Linux Chrome on **Intel UHD 630 (Gen9.5)** and **GTX 1050 Ti (Pascal)** routinely return `navigator.gpu.requestAdapter() === null`! **WebGPU-only browser UI is DOA.**

### 3.2 Unified 95/5 Architecture: BEDD HTML Shell + Stateless `packages/gfork_ui/` High-FPS Island

```mermaid
flowchart TD
    Core["packages/gfork_ui/ Core (Pure Goose, 0 C/C++, wasm_safe & checkfree)\n• soa struct UiNode Clay-style flat-arena Flexbox (per-frame .clear() = 0 alloc!)\n• Trailing-block declarative API + .{ ... } + $ interp (0 new keywords!)\n• O(1) reactive dirty-gen binding to GforkRecords / DBSP #view / GforkKV\n• Emits 7-primitive GPUI Scene / DrawCmd POD byte stream"]
    Core --> Test["Headless MockRenderer (<1 ms)\n• goose sim / @scenario click+resize+no-overlap\n• Bit-exact BLAKE3 frame-hash (Oracle 7 native == wasm32)"]
    Core --> Web["Browser <canvas> Island INSIDE Stage 37C BEDD HTML+SSE (<150–280 KiB brotli WASM)\n• Zero-copy Uint8Array(wasmMem.buffer, ptr, len) via live glue.goose\n• 1 GLSL -> cute_spirv v1.15 -> WebGPU (WGSL) -> WebGL2 (ES 3.00) -> Canvas2D fallback\n• OffscreenCanvas native browser text atlas (0 HarfBuzz WASM; BEDD HTML owns inputs/ARIA!)"]
    Core --> Native["Native Desktop Presenter (0 vk_rt swapchain bloat!)\n• Reuses upstream SDL3/SDL_GPU (goose_gfx + embed_shader SPIR-V/MSL/HLSL)\n• Optional Level-1 Raylib bridge (rlgl + 1 SDF quad shader) for game HUDs"]
```

- **95% of UI (CRUD, forms, auth, text editing, settings, dashboards)** stays in **Stage 37C BEDD (`dmax`/HTML/CSS/SSE)** — free HarfBuzz, CoreText/DirectWrite, IME, ARIA, Ctrl+F, copy/paste, & mobile keyboards at **0 Goose LOC & 0 KiB WASM**.
- **5% High-FPS Island (`packages/gfork_ui/`)** owns games, `P3` 3D-Ad visualizer, `gfork_dash` zoomable `trace_ir` flamegraphs/timelines, 100k-row virtualized grids, and live spatial maps:
  - **CPU Layout**: `soa struct UiNode` (`parent`, `first_child`, `next_sib`, `rect`, `clip`, `flags`, `style_idx`) in a per-frame `.clear()` bump arena (`@bench(zero_alloc = true)`, Z3 `checkfree` + `#mono` CSR).
  - **GPU Upload**: Packed `#align(16)` `QuadInstance`/`ShadowInstance`/`GlyphInstance` uploaded zero-copy via `bytes_of(...)` → `SharedPage`/`GpuSharedRo` (native) or `Uint8Array(wasmMem.buffer, ptr, len)` (WASM via live `packages/gfork_bridge/glue.goose`).
  - **Declarative Syntax (0 New Keywords)**: Uses existing trailing-block closures (`ui.vstack(.{ gap: 8 }) { ... }`), `.{ ... }` structural literals, `const if`, and `$` interpolation.
  - **O(1) Reactive State**: Subscribes directly to `stdlib/gfork_views.goose` Z3-proved O(1) DBSP `#view`s and `GforkKV` `lsn` generations — **0 virtual-DOM diffing**.

---

## 4. Demand-Gated Phasing & Hard Kill Criteria (Strictly Outside Phases 37–40 Core Scope)

| Track | Package & Scope | C / C++ Compiler LOC | Package / Shader / JS LOC | Hard Kill Criteria |
| :--- | :--- | :---: | :--- | :--- |
| **U0 — Level 1 Raylib (Demand-Gated, Native Only)** | `packages/raylib/`: `#insert #run` `raylib_api.json` gen over Stage 38A `#c_abi` structs + optional `~0–50` LOC `rl_shim.c` + `linear` RAII (`Window`/`DrawFrame`/`Texture`/`Shader`) + `SimInput` + `--shared` hot-reload + `rlsw` CI demo | **0 C++ LOC** *(rides on Stage 38A `#c_abi`!; `0–50` C shim)* | `~400` Goose | Kill non-`#c_abi` packed structs over dylib; **permanently kill Raylib-on-WASM**; kill package if >500 LOC, touches `stdlib/`, or fails to beat `goose_gfx` on a real dogfood (e.g., `P3` 3D-Ad). |
| **U1 — Level 2 Headless Core (Demand-Gated)** | `packages/gfork_ui/`: Clay-style `soa` Flexbox arena (`checkfree` + `#mono` + `zero_alloc`), GPUI 7-primitive batcher, trailing-block widgets, DBSP `#view`/`GforkKV` dirty-gen hooks, `MockRenderer` + `@scenario` tests | **0 C++ LOC** | `~1,350–1,650` Goose | Kill if per-frame alloc > 0 after warmup, or native vs. `wasm32` `Oracle 7` BLAKE3 draw-list parity fails. |
| **U2 — Level 2 Native + Browser Presenters (Demand-Gated)** | Expose dormant `cute_spirv.h` v1.15 `emit_wgsl` + `emit_glsl300` (`~45–60 C` in `src/shaderc.c`/`gfx_blob.h` ONLY); 4–5 GLSL SDF/glyph uber-shaders; `SDL3`/`SDL_GPU` native presenter; `<250 KiB` WASM WebGPU → WebGL2 → Canvas2D browser island (`OffscreenCanvas` text atlas inside BEDD HTML shell) | **~45–60 C LOC** *(`shaderc.c`/`gfx_blob.h` ONLY — 0 C++ compiler bloat!)* | `~650–800` Goose + `~250` GLSL + `~220` ESM JS | **HARD KILL** custom OpenType/HarfBuzz/BiDi/IME/AccessKit in Goose, any `vk_rt` swapchain bloat, any WebGPU-only browser UI (must run 60fps when `requestAdapter() == null` on Linux UHD 630/GTX 1050 Ti!), any WASM >300 KiB brotli, or canvas CRUD replacing BEDD HTML. |
| **U3 — Complex Text / A11y (Strictly On-Demand)** | Opt-in `HarfBuzz`/BiDi or `AccessKit` package ONLY if a real desktop app requires RTL/screen readers | **0 C++ LOC** | Opt-in `packages/` | Never bundle into default WASM or `stdlib/`. |
