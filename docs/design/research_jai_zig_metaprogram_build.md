# Bridging Jai's Metaprogram Build System & Zig's "Build Everything on Everything" in Goose

> **Core Thesis:** **Jai** and **Zig** each solved the *other half* of the systems build problem.
> - **Jai (`build.jai`)** proved the compiler and build script should share one language and inspect/transform program semantics (reflection, linters, codegen, custom verification) — *but* imperative scripts lack automatic DAG parallelism, content-addressed caching, and hermetic cross-compilation.
> - **Zig (`build.zig` + `zig cc`)** proved a declarative `LazyPath` DAG + content-addressed cache + bundled cross-C toolchain achieves true **"build everything on everything"** (Linux/musl, Windows/mingw, macOS/`.tbd`, WASM from *any* host) — *but* `build.zig` treats the compiler as an opaque black box blind to ASTs, types, effects, and proofs.
>
> **Why Goose is in a uniquely privileged position to unite both:** Goose compiles to **portable C**, embeds **TinyCC** (instant `<20 ms` execution of `build.goose` with zero bootstrap compiler), already has **bounded Stage 0–3 reflection/checking/instrumentation** (`src/comptime.h`), and already follows *"tools are called, not replaced"* ([packages.md §1](packages.md#L68)) — meaning Goose can adopt **`zig cc`** as a drop-in cross-backend (~150 LOC!) instead of maintaining its own LLVM/musl/mingw/tbd distribution.

---

## 1. The Architectural Bridge: Two-Layer Metaprogram Build System

```mermaid
flowchart TB
    Entry["`build.goose` (Executed in <20 ms by Goose's vendored TinyCC JIT)"]
    Entry --> DAG["Outer Layer (Zig-inspired): Declarative LazyPath + Content-Addressed Parallel DAG"]

    subgraph DAG_NODES["Parallel Content-Addressed Build Steps"]
        S1["Codegen / Spec Steps\n(TLA+ check, shader compile,\nWriteFile / config.h, asset bake)"]
        S2["CompileC Steps (`zig cc` / native cc)\nC packages (sqlite, http_io, crypto)\nfor ANY target triple"]
        S3["CompileGoose Steps (Multi-Target Workspaces)\nx86_64-linux-musl | aarch64-linux-musl\nx86_64-windows-gnu | aarch64-macos | wasm64-wasi"]
        S4["Run / Test Steps (Host + Target Runners)\nnative | wsl/podman | qemu | wasmtime"]
    end

    DAG --> S1 --> S3
    DAG --> S2 --> S3
    S3 --> S4

    subgraph JAI_HOOKS["Inner Layer (Jai-inspired, Bounded): Per-Target Goose Stage 1-3 Hooks"]
        H1["Stage 1 Flat SoA Reflection\n(decl_structs, decl_notes, decl_effects, decl_layouts)"]
        H2["Stage 2 Checks & Policies\n(#check #run, @must_use, --audit-policy, --verdict, Z3)"]
        H3["Stage 3 Bounded Instrumentation & Emission\n(ct_wrap_fn tracing/coverage, OpenAPI/TS/SQL emit)"]
    end

    S3 -. "attaches deterministic hooks\n(no mutable Code_Node* chaos)" .-> JAI_HOOKS
```

### Side-by-Side Comparison: Jai vs. Zig vs. Unified Goose Build
| Capability | Jai (`build.jai`) | Zig (`build.zig`) | Unified Goose (`build.goose`) |
|---|---|---|---|
| **Build language** | Jai (bytecode VM) | Zig (compiled binary) | **Goose (instant vendored TinyCC JIT)** |
| **Execution model** | Imperative (`compiler_create_workspace`) | Declarative `Step` + `LazyPath` DAG | **Declarative `LazyPath` DAG (Zig)** |
| **Parallelism & caching** | Manual in user code | Automatic parallel DAG + SHA-256 cache | **Automatic parallel DAG + content-hash cache** |
| **Compiler-in-the-loop (AST/types/linters)** | Full (mutable `Code_Node*` message loop) | None (compiler is a black box) | **Bounded Stage 1–3 SoA tables + `#check #run` + Z3 `--verdict`** |
| **Cross-compiling Goose/language + C deps** | Needs external target SDKs / linkers | **Hermetic `zig cc` (musl + mingw + macOS `.tbd` + WASI)** | **Calls `zig cc` as first-class cross-toolchain (~150 LOC!)** |
| **External build tools (CMake/Make/Ninja)** | Partly needed for C libs | Eliminated (`allyourcodebase` C recipes in `build.zig`) | **Eliminated for C packages via `CompileC` recipes in `build.goose`** |
| **Cross-target testing** | Manual scripts | Built-in `--test-cmd` runners (`qemu`, `wine`, `wasmtime`) | **Target runners (`wsl`, `podman`, `qemu`, `wasmtime`) in `TestStep`** |

---

## 2. Live Audit of Goose's Current Build Plumbing (Exact Gaps Found)

Inspecting the real compiler files today reveals that Goose is **surprisingly close** — only a few host-vs-target hardcodings stand in the way:

| File | What Already Exists | What Currently Blocks "Build Everything on Everything" |
|---|---|---|
| [src/toolchain.h](../../src/toolchain.h#L33-L44) | Clean `Toolchain { name, style, cc, cxx, cflags, ldflag, id }` + banner caching + `GOOSE_HOME` cache. | Only searches `msvc`, `clang-cl`, `clang`, `gcc`, `cc`. Does **not** recognize `zig cc` / `zig c++` (which are two-token commands `zig` + `cc` + `-target <triple>`). |
| [src/build.h](../../src/build.h#L15-L89) | `BuildOptions`, parallel shard compilation, `CompileObject`, `LinkShared`, `--fast` (TinyCC). | **Conflates Host OS with Target OS!** Uses `#ifdef _WIN32` / `#ifdef __linux__` in `SystemLibs()` ([L75-L89](../../src/build.h#L75-L89)) and `#if defined(__x86_64__)` in `CFlags()` ([L62-L67](../../src/build.h#L62-L67)) — so `-march=x86-64-v2` and Windows/Linux link flags are baked to the *host*! |
| [src/packages.h](../../src/packages.h#L140-L160) | Flat git/path packages, `<name>.build` sidecars with `_windows`/`_linux`/`_macos` platform suffixes. | **Hardcodes host `#ifdef _WIN32` in `LoadSidecar()` ([L151-L157](../../src/packages.h#L151-L157))!** A Windows host cannot select `_linux` or `_macos` sources/libs when cross-compiling. |
| [src/native.h](../../src/native.h#L48-L57) | Builds package C sources once per `b.tc.id` into `GOOSE_HOME/build/pkg/.../<tc.id>`. | Already keyed by `b.tc.id`! Simply including the target triple inside `tc.id` gives **automatic per-target cached native package builds** for free! Also falls back to CMake/Ninja/`vcvars64.bat`, which break cross-compilation. |
| [stdlib/build.goose](../../stdlib/build.goose#L1-L120) | Pure-Goose content-addressed FNV-1a DAG (`add_target`, `add_dep`, `add_input`, `add_output`, manifest cache). | Currently runs opaque shell command strings sequentially; lacks `LazyPath`, `Target`, native `CompileGoose`/`CompileC` builders, auto-dep discovery, and parallel worker execution. |
| [docs/design/wasm.md](wasm.md#L63-L97) | Complete analysis of fixed-partition `wasm32`/`wasm64` (WASI) vs. relocating handles. | Not yet wired into `--target wasm32-wasi` / `wasm64-wasi` in `build.h` + `runtime.h`. |

---

## 3. Pillar 1 — "Build Everything on Everything" via `zig cc` + `--target`

### Why Calling `zig cc` Beats Every Alternative
Building a hermetic cross-compiler from scratch requires maintaining LLVM, Clang, `lld`, `musl`, `glibc` versioned symbol stubs, `mingw-w64` headers/CRT, macOS SDK `.tbd` stub linkers, and `wasi-libc` (~500K+ lines of build infrastructure).
**Zig already ships all of that inside a single ~45 MB portable binary (`zig cc` / `zig c++` / `zig ar`) with its own content-addressed sysroot cache — and requires ZERO Visual Studio, ZERO Xcode, ZERO Docker, ZERO host sysroots.**

Because Goose emits portable C99/C11 **and** Goose packages (`sqlite`, `http_io`, `crypto`, `gfx`) are C + Goose:
- Adding a `--target <arch>-<os>-<abi>` flag and teaching [src/toolchain.h](../../src/toolchain.h) to drive `zig cc -target <triple>` unlocks **instant cross-compilation of every Goose program AND its C dependencies from any host OS**:

| Host Machine | Target Triple (`goose build --target ...`) | Output Binary | Extra SDKs Needed |
|---|---|---|---|
| Windows / macOS / Linux | `x86_64-linux-musl` | **100% static Linux x64 ELF** | **None** (`zig` only) |
| Windows / macOS / Linux | `aarch64-linux-musl` | **100% static Linux ARM64 ELF** (AWS Graviton / Pi) | **None** (`zig` only) |
| Linux / macOS / Windows | `x86_64-windows-gnu` | **Standalone Windows x64 `.exe`** | **None** (`zig` only) |
| Windows / Linux / macOS | `aarch64-macos` / `x86_64-macos` | **macOS Mach-O binary** (via `.tbd` stubs) | **None** (`zig` only) |
| Windows / Linux / macOS | `wasm32-wasi` / `wasm64-wasi` | **WASI WebAssembly module** (once fixed-partition runtime lands) | **None** (`zig` only) |

### Concrete Compiler Changes (~150 LOC total across 3 files)
1. **`TargetSpec` struct (`src/toolchain.h`):**
   ```cpp
   struct TargetSpec {
       string triple;   // e.g. "x86_64-linux-musl", "" = native host
       string arch;     // "x86_64", "aarch64", "wasm32", "wasm64"
       string os;       // "linux", "windows", "macos", "wasi"
       string abi;      // "musl", "gnu", "msvc", "none"
       bool is_host = true;
   };
   ```
2. **Multi-token `Toolchain::cc_argv` (`src/toolchain.h`):**
   Change `string cc` to `vector<string> cc_argv` (so native is `{ "/usr/bin/clang" }` and Zig cross-driver is `{ "/path/to/zig", "cc", "-target", target.triple }`). Fold `target.triple` into `Toolchain::id` so `GOOSE_HOME/build/pkg/.../<tc.id>` and runtime objects cache cleanly per target without colliding!
   - When `--target` is set and `--cc` is not specified, auto-discover `zig` on `PATH` (or `GOOSE_HOME/config` `zig = "..."`) — failing with a clear one-line message (`install zig or pass --cc`) if missing.
   - Keep native `clang`/`gcc`/`msvc` + TinyCC `--fast` untouched for fast local host builds!
3. **Replace `#ifdef _WIN32` Host Checks with `TargetSpec` Checks:**
   - [src/packages.h:151](../../src/packages.h#L151): `LoadSidecar` picks `_windows` / `_linux` / `_macos` from `target.os`, NOT `#ifdef _WIN32`!
   - [src/build.h:62](../../src/build.h#L62): Only add `-march=x86-64-v2` when `target.arch == "x86_64"`; emit `-static` cleanly for `*-linux-musl`; pick `SystemLibs()` (`-lm -pthread`, `ws2_32`, etc.) from `target.os` & `target.abi`!
   - Output extension: `.exe` when `target.os == "windows"`, `.wasm` when `target.os == "wasi"`, none on Linux/macOS.
4. **Target Constants Exposed to Goose Code (`const if`):**
   Inject `TARGET_OS`, `TARGET_ARCH`, `TARGET_PTR_BITS` (and `HOST_OS`, `HOST_ARCH`) as compile-time constants so `packages/http_io`, `stdlib/os.goose`, and user code switch cleanly between `epoll` / `kqueue` / `WSAPoll` using `const if`!

---

## 4. Pillar 2 — Zig's Declarative `LazyPath` + Content-Addressed Parallel DAG

### Why Not Pure Imperative `build.jai`?
In Jai, `build.jai` runs imperatively top-to-bottom. That makes simple builds trivial, **but** as soon as a project builds 4 targets + C libraries + TLA+ specs + shaders + tests:
- Independent targets run sequentially unless you hand-code thread synchronization.
- Steps re-run unnecessarily unless you hand-code mtime/hash checks.
- Generated files require fragile hardcoded intermediate paths (`build/gen/foo.goose`).

### Upgrading [stdlib/build.goose](../../stdlib/build.goose) with Zig's Best Primitives
Keep the build script in **ordinary Goose** (run instantaneously by Goose's vendored TinyCC JIT via `goose do [step]` or `goose build --project`), where `fn build(b: Build&)` **constructs a declarative DAG** instead of executing commands inline:

1. **`LazyPath` (No Hardcoded Intermediate Paths):**
   Every file is either `SrcPath("src/main.goose")`, `GeneratedPath(step_id, "hpack_dfa.goose")`, or `ArtifactPath(compile_id)`. Passing a `LazyPath` as input to another step **automatically inserts the DAG edge** — impossible to forget a dependency!
2. **First-Class Build Steps (Replacing External CMake/Make):**
   - **`b.compile_goose(opts)`**: Compiles a Goose entry point for a given `Target` (`x86_64-linux-musl`, `x86_64-windows-gnu`, `aarch64-macos`, `wasm64-wasi`), automatically discovering transitive `import`s, `#import_file`s, and `embed_file`s for the content hash!
   - **`b.compile_c_lib(opts)`** *(Zig `allyourcodebase` pattern!)*: Compiles C libraries (`sqlite3.c`, `bearssl`, `zstd`, `http_io_shim.c`) directly via the target's `zig cc` / native `cc` with `WriteConfigHeader` — **completely replacing CMake, Ninja, Autotools, and `vcvars64.bat`** for 95% of C dependencies!
   - **`b.write_file(...)` / `b.gen_header(...)`**: Synthesizes `config.h`, version constants, or generated Goose modules deterministically into the content-addressed cache directory.
   - **`b.run_tool(...)` / `b.test_exe(exe, runner)`**: Runs code generators (e.g., TLA+ checker, shader compiler, asset packer) or test binaries — optionally wrapped with a **target runner** (`wsl`, `podman run --rm`, `qemu-aarch64`, `wasmtime`) for cross-target testing!
   - **`b.install(artifact, "bin/server")`**: Copies final artifacts atomically into `out/` (only if content hash changed).
3. **Content-Addressed Caching + Parallel Execution:**
   - Hash key per step = `SHA256/FNV(tool_id, target_triple, flags, sorted_input_file_hashes, upstream_output_hashes)`.
   - Independent DAG nodes execute in parallel using Goose's own threads / `mput`/`mget` worker pool!
   - **Zero timestamp bugs** (unlike Make/CMake, switching git branches or touching files never causes stale or redundant rebuilds).

---

## 5. Pillar 3 — Jai's Metaprogramming & Compiler-In-The-Loop Superpower

Here is where Goose **beats Zig's `build.zig` decisively**.
In Zig, `b.addExecutable(...)` is an opaque black box — `build.zig` cannot inspect struct fields, enforce architectural rules, attach Z3 proofs, or generate clients from resolved server types.

In Goose, a `CompileGoose` step in `build.goose` can declaratively attach **Goose's already-built bounded Stage 1–3 metaprogram hooks** ([src/comptime.h](../../src/comptime.h), [stdlib/comptime.goose](../../stdlib/comptime.goose), [src/audit.h](../../src/audit.h)):

```goose
// Example: One `build.goose` builds, verifies, cross-compiles, and cross-tests
// a complete Phase 15 Fourneau web application from Windows (or Linux/macOS)!
import build;

fn build(b: build::Build&) {
    // 1. Formal model check (cached by .tla file hash!)
    let tla_ok = b.run_goose("tools/tla/tlc.goose", ["docs/design/http2_conn.tla"]);

    // 2. Build embedded C dependencies hermetically via `zig cc` (NO CMake!)
    let targets = [
        build::target("x86_64-windows-gnu"),
        build::target("x86_64-linux-musl"),     // static prod container binary!
        build::target("aarch64-linux-musl"),    // static ARM64 prod binary!
    ];

    let all_release = b.step("release", "Build all platform release binaries");
    let test_all    = b.step("test-all", "Run unit + contract + cross-target tests");

    for tgt in targets {
        let sqlite = b.compile_c_lib(build::CLib {
            name: "sqlite3",
            target: tgt,
            sources: ["packages/sqlite/sqlite3.c"],
            defines: ["SQLITE_THREADSAFE=1", "SQLITE_OMIT_LOAD_EXTENSION"],
        });

        let srv = b.compile_goose(build::GooseExe {
            name: "conduit",
            entry: "examples/conduit/main.goose",
            target: tgt,
            optimize: build::Opt.Release,
            c_libs: [sqlite],
            // --- Jai-class Compiler-In-The-Loop Hooks (Goose Stages 1-3!) ---
            checks: [
                "stdlib/lint_must_use.goose",       // Catch dropped errors/qput!
                "tools/gen_openapi_from_routes.goose", // Emit OpenAPI from @route notes!
            ],
            audit_policy: "conduit.audit.policy",   // Only http_io & sqlite may use extern!
            contracts: build::Contracts.Prove,      // Z3 bitvector proofs + --verdict gate!
            depends_on: [tla_ok],
        });

        b.install(srv, build::out_name("conduit", tgt), all_release);

        // Cross-test Linux musl binary right from Windows via WSL2 / Podman!
        if tgt.os == "linux" && tgt.arch == "x86_64" {
            b.run_test(srv, ["--self-test"], runner: build::Runner.WslOrPodman, step: test_all);
        } else if tgt.is_host {
            b.run_test(srv, ["--self-test"], runner: build::Runner.Native, step: test_all);
        }
    }
}
```

Look at what that single ~45-line `build.goose` accomplishes — **zero CMake, zero Dockerfile build stages, zero Bash/PowerShell scripts, zero Python wrappers, zero external SDKs**:
1. Runs in `<20 ms` via Goose's embedded TinyCC JIT.
2. Verifies TLA+ specs, Z3 bitvector proofs, `--audit-policy` FFI boundaries, and `@must_use` linters as **first-class cached DAG nodes**.
3. Cross-compiles both Goose **and** `sqlite3.c` / `http_io` into **100% static Linux x64/ARM64 musl binaries** directly from Windows (or macOS/Linux) via `zig cc`.
4. Uses Stage 1 reflection (`decl_structs`, `decl_notes`) inside the build to emit OpenAPI / TypeScript / SQL schema artifacts into `LazyPath`s.
5. Automatically runs cross-compiled Linux binaries via WSL2 / Podman (`--runner`) on Windows!

---

## 6. Solving the Subtle Cross-Compilation Traps (Host vs. Target)

Bridging Jai comptime + Zig cross-compilation has **four subtle traps** that break naive designs. Solving them upfront keeps the architecture rock-solid:

### Trap 1: Where Does `#run` Execute When Cross-Compiling?
- **Rule:** `#run` / `#insert #run` / `#check #run` **ALWAYS execute on the HOST** via Goose's embedded TinyCC JIT (fast, zero QEMU required!).
- **Data Contract:** The compiler injects **both** `HOST_*` and `TARGET_*` constants (`TARGET_OS`, `TARGET_ARCH`, `TARGET_PTR_BITS`, `TARGET_ENDIAN`) into the `#run` environment.
- **Safety Guard on `#run` Baked Values (`B_CT_BAKE`):** When baking raw struct/array bytes (`__baked<T>`) across different endianness or pointer sizes (e.g., x64 host -> wasm32 target), either restrict `__baked<T>` to fixed-width scalar/POD arrays (`u8`, `u16`, `u32`, `u64`, `i32`, `i64`, `f32`, `f64` with explicit target endianness normalization!) or emit target-endian bytes in `codegen_builtins.h`! *(In practice, 99% of targets today are little-endian `x86_64`/`aarch64`/`wasm32`/`wasm64`, and Goose's baked tables are integer/byte LUTs — just forbid raw host pointers inside `#run` baked blobs, which Goose already forbids!)*

### Trap 2: Where Does `const if` / `sizeof<T>` / `offsetof<T, A>` Evaluate?
- **Rule:** **ALWAYS for the TARGET!**
- In `src/typecheck_types.h`, type sizing (`TypeSize` / `TypeAlign`) must read pointer size (`target.ptr_bits / 8`, 4 for `wasm32`, 8 for 64-bit targets) and target ABI alignment rather than host `sizeof(void*)`. That way `const if TARGET_OS == OS_LINUX` selects `epoll` fields and `const assert sizeof<Header> == 12` validates the exact **target** ABI even while compiling on Windows!

### Trap 3: Host Path Separators Poisoning Cache Keys
- **Rule:** Every path entering a DAG hash or `#import_file` cache key must be **relative to the project/package root with `/` forward slashes** (never `C:\Users\...` or `/home/...`). Goose already normalizes `/` in [src/packages.h:19](../../src/packages.h#L19) — extend the exact same normalization to `build.goose` DAG manifests so caches are portable across Windows/WSL2/CI!

### Trap 4: Mutable Git Tags & Supply-Chain Drift in Packages
- Goose's flat root-declared git imports (`import foo from "owner/repo@v1";`) avoid npm/Cargo SAT-solver bloat.
- **One tiny Zig `build.zig.zon` upgrade worth borrowing:** Allow an optional content-hash pin (`import foo from "owner/repo@v1#sha256:..."` or a single flat `goose.hashes` file) that verifies the unpacked package tree hash on fetch — giving **bit-for-bit reproducible builds** without adding a package registry or version-range solver!

---

## 7. Phased Implementation Plan (Ponytails-Sized, Zero Breaking Changes)

Every phase delivers immediate standalone value without breaking existing `goose build`, `goose run`, or `.build` sidecars:

| Phase | Scope | Target Files | ~LOC | Immediate Payoff |
|---|---|---|---|---|
| **B1: Target-Aware Compiler + `zig cc` Driver** | Add `TargetSpec` + `--target <triple>`, multi-token `Toolchain::cc_argv` (`zig cc -target ...`), decouple `LoadSidecar` / `SystemLibs` / `CFlags` from `#ifdef _WIN32`, include target triple in `tc.id` cache key. | [src/toolchain.h](../../src/toolchain.h), [src/build.h](../../src/build.h), [src/packages.h](../../src/packages.h), `src/main.cpp` | **~180** | **Instant "build everything on everything"!** From Windows, run `goose build --target x86_64-linux-musl app.goose` and get a 100% static Linux ELF (with C packages like `sqlite`/`http_io` included!). |
| **B2: `TARGET_*` Constants + Struct/File `const if`** | Expose `TARGET_OS`, `TARGET_ARCH`, `TARGET_PTR_BITS`, `HOST_OS` constants + allow `const if` on struct fields & file decls (from our Jai comptime report). | `src/parser.h`, `src/typecheck_types.h`, `src/typecheck_expansion.h` | **~140** | Clean cross-platform `packages/http_io` (`epoll`/`kqueue`/`WSAPoll`) and `stdlib/os.goose` with zero `#insert #run` hacks! |
| **B3: `stdlib/build.goose` v2 (`LazyPath` + Parallel DAG + `goose do`)** | Add `LazyPath`, `Target`, `CompileGoose`, `CompileC`, `WriteFile`, `RunStep`, `TestStep` (with `Wsl`/`Podman`/`Wasmtime` runners), transitive import/file hashing, parallel execution, and `goose do [step]` CLI verb (runs `build.goose` via TinyCC!). | [stdlib/build.goose](../../stdlib/build.goose), `src/main.cpp` | **~350** | Replaces CMake/Make/shell scripts for multi-target Goose + C projects; builds & cross-tests Windows + Linux musl in one parallel cached command! |
| **B4: Attach Jai-Style Stage 1–3 Compiler Hooks to `CompileGoose`** | Allow `CompileGoose` steps in `build.goose` to pass `--check <script.goose>`, `--audit-policy`, `--contracts=prove`, and `--verdict`, and collect emitted files (`LazyPath` outputs like OpenAPI/SQL/TS bindings) back into the DAG! | `src/main.cpp`, [src/comptime.h](../../src/comptime.h), [stdlib/build.goose](../../stdlib/build.goose) | **~120** | Unifies Zig's hermetic cross-DAG with Jai's compiler-in-the-loop reflection, linters, and Z3/TLA+ verification gates! |
| **B5 (Optional): WASM64/WASM32 Target Runtime** | Wire [wasm.md §3](wasm.md#L63-L97) fixed-partition growth checks into `runtime.h` + `--target wasm64-wasi` / `wasm32-wasi` via `zig cc`. | `src/runtime/runtime.h`, `src/codegen*.h` | **~250** | Extends "everything on everything" to browsers & edge WASI sandboxes using the exact same `build.goose` DAG. |

---

## 8. Bottom Line

- **Don't rebuild LLVM/musl/mingw/tbd inside Goose** — plug **`zig cc`** into `src/toolchain.h` (~180 LOC) to inherit Zig's entire hermetic cross-compilation ecosystem while keeping Goose's fast TinyCC JIT and native `clang`/`gcc`/`msvc` paths.
- **Don't copy Jai's imperative build scripts or mutable `Code_Node*` loops** — use **Zig's declarative `LazyPath` content-addressed parallel DAG** in `stdlib/build.goose` (executed instantaneously by TinyCC!) as the *outer* orchestrator, and **Goose's bounded Stage 1–3 reflection/checking/Z3 hooks** as the *inner* compiler-in-the-loop superpowers.
- For **~790 LOC total** (Phases B1–B4), Goose gets a build system that **neither Jai nor Zig alone has**: single-file Goose metaprogram builds that hermetically cross-compile Goose + C dependencies for every OS/arch *and* enforce type-aware linters, FFI audit policies, TLA+ models, and Z3 proofs in one cached parallel DAG.
