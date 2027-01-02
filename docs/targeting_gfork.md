# Targeting Gfork (Compilers, DSLs & Code Generators)

This guide is for compiler writers, formal-tool authors (`tla2goose`, protocol compilers, query/DSL transpilers), and `#insert #run` metaprogrammers emitting `.goose` source code. Gfork is designed to be a clean, deterministic, statically verified compilation target with zero GC, zero hidden heap allocations, and first-class source-map attribution.

---

## 1. Universal `//#line` Source Maps

Any regular `.goose` file **or** `#insert #run` spliced snippet may contain line-map directives:

```goose
//#line 42 "MySpec.tla"
fn step_0(x: i64) -> i64 { return x + 1; }
```

### Exact Syntax (Fail-Closed)
- Format: optional leading spaces/tabs, literal `//#line `, 1–9 ASCII digits (`>= 1`), at least one space/tab, `"filename"` (non-empty, no control characters `< 0x20` or `0x7F`), and only optional trailing spaces/tabs.
- Anything else (e.g. `//#line foo`, `//#line 0 "a"`, `//#line 10 ""`, `//#line 10 "a.tla" trailing comment`) is left untouched as an ordinary comment.
- Files without `//#line ` take a `0`-allocation fast path.

### What Automatically Remaps
1. **Compile diagnostics (text & JSON)**: `goose check` and `goose check --diagnostics json` rewrite diagnostic `file`, `line`, and same-file monotonic `endLine` to the mapped origin (with RFC 8259 JSON escaping for Windows/UNC paths), while `fixes` stay anchored to the physical `.goose` file so machine-applied edits never corrupt upstream DSL sources.
2. **Runtime trap & panic backtraces**: Both Clang/GCC native builds (`goose build`, `goose build --release`) and vendored TinyCC (`goose run` JIT and `goose build --fast`) emit mapped `#line` directives (under `-g` / `--debug-info`) and static `gs_fileN` locations unconditionally so `assert`, bounds, div, and overflow aborts point directly to the originating DSL line.
3. **Compile-time introspection & CAS**: `src_file()` and `src_line()` honor `//#line`, and the AST semantic hasher hashes the mapped coordinates for CAS soundness.
4. **Dogfooded in `tla2goose`**: `tla2goose` (BFS compiler, `--contracts`, `--lift`, `--lift-sm`, and `--lift-gpu`) emits `//#line N "<Spec>.tla"` directly from parsed AST node lines.

---

## 2. Numeric & Constant Lowering Rules

- **Signed `INT64_MIN` in `#if`**: Both `#if -9223372036854775808 < 0` and `const MIN = -9223372036854775808; #if MIN < 0` evaluate cleanly; out-of-range negations (`-9223372036854775809`, `-(-9223372036854775808)`) fail closed at parse/typecheck time.
- **Checked vs. wrapping arithmetic**: Unsigned `+`/`-`/`*` wrap modulo width; signed `+`/`-`/`*` trap on overflow in `--debug` / `--profile checked` (`GS_DEBUG`, elided when proved by BCE/Z3) and wrap two's-complement in `--release`. Bounds, `/`, `%`, and `as T` remain checked across all builds unless statically proved; emit `as!` only for intentional truncation/wrap. Signed `/` truncates toward zero (checked against `/ 0` and `INT64_MIN / -1`), while signed `%` is Euclidean (`[0, |b|)`).
- **Shift safety**: Goose masks runtime shift counts (`b & (bits - 1)`, preventing C shift UB); still bound counts explicitly for portable semantics, and never branch, index, or divide/modulo on `#secret` values (rejected statically by `SecretTaintChecker`).

---

## 3. Memory, Visibility & ABI Invariants

- **Data-stack first**: Prefer flat structs, fixed arrays (`T[N]`), slices (`const T[:]`), and arena/index handles over pointer graphs. Use `soa struct` for SIMD/columnar loops.
- **Explicit mutability & ownership**: Parameters are immutable by default; use `T&` for in-place mutation, `linear T` for must-consume handles, and `sealed struct ... invariant ...` for domain invariants enforced at construction.
- **4-sigil discipline (`0` extra keywords)**: `#` = comptime/codegen/GPU, `@` = verification/proof notes, `$` = interpolation, `const` = immutability. Never invent custom syntax outside these 4 sigils.
- **Host / FFI exports**: Use `export fn` + `goose build --shared --flat-c-abi --symbol-prefix <pfx>_` + `goose bindgen` to expose generated libraries to C/Rust/Python/C#/Java/Go/TS.

---

## 4. Verification & Proof Hand-Off

Generated code can carry first-class machine-checked contracts directly into Gfork's verifier:

```goose
//#line 18 "Counter.tla"
pure fn step_inc(x: i64) -> i64
    requires x >= 0 && x < 100
    ensures result == x + 1
{
    return x + 1;
}
```

- **Fast daily check**: `goose check --diagnostics json generated.goose`
- **Deep 1-flag proof gate**: `goose check --deep --format=json generated.goose` (emits `gfork.verdict.v1` with `claims`, `hardened_spec_lock_blake3`, and `modifies`).
- **Release / CI proof gate**: `goose check --deep=full --spec-lock=<hash> generated.goose` (adds 3-seed assertion-order `--z3-quake=3` and `--contracts-mutate`).
- **Independent certificate check**: `goose run tools/verify_claims.goose -- <manifest.json> --json` (and `--cross-check` for multi-solver Z3/CVC5/Bitwuzla verification).

---

## 5. Dual-Speed Build & Iteration Loop

| Phase | Command | Purpose |
| :--- | :--- | :--- |
| **Syntax / Type / Contract check** | `goose check --diagnostics json out.goose` | Sub-100 ms machine-readable errors mapped via `//#line` |
| **Fast inner loop (TinyCC JIT / `--fast`)** | `goose run out.goose` / `goose build --fast out.goose` | Rapid compile+run with mapped runtime trap backtraces |
| **Optimized native build (Clang/GCC)** | `goose build --release out.goose -o out` | Full `-O3` + ThinLTO + BCE/Z3 check elision (`0.0%` tax) |
| **Resident watch** | `goose dev out.goose` | Incremental rebuild on edit (fails closed to full rebuild when `//#line` is present) |
