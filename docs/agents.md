# Writing Goose / Gfork from Rust, Go & Zig Priors (Agent Guide)

> **Purpose**: Token-budgeted, zero-hallucination cheat sheet for AI coding agents and systems developers writing **Gfork** (Goose fork). Read this once before editing any `.goose` file.
> **Full References**: [CLI Flags](gfork_cli_flags.md) · [Comptime](gfork_comptime.md) · [Pattern Matching](gfork_pattern_matching.md) · [Verification & Formal Methods](gfork_verification_and_formal.md) · [Language Spec](reference.md) · [llms.txt](llms.txt)

---

## 1. Strict 4-Sigil Rule (Zero Exceptions)

| Sigil | Exclusive Domain | Examples | Never Do |
| --- | --- | --- | --- |
| **`#` / `#!`** | **Compile-time, codegen, layout, routing, GPU** | `#if`, `#for`, `#assert`, `#requires`, `#run`, `#insert #run`, `#check #run`, `#comptime(native)`, `#budget(...)`, `#import_file`, `#platform web`, `#hot`, `#cold`, `#inline`, `#mono`, `#gpu::kernel`, `#web::get(...)`, `#!web::static_text(...)` | Never write `@gpu::kernel`, `@hot`, `@web::get`, or `@inline` (rejected by compiler!). |
| **`@` / `@!`** | **Formal verification, proofs & specs ONLY** | `@monoid(0)`, `@associative`, `@commutative`, `@must_use`, `@expect`, `@sometimes`, `@spec::model`, `@spec::action`, `@spec::invariant`, `@spec::sometimes`, `@spec::temporal`, `@spec::refines` | Zero runtime codegen side effects. Never use `@` for template loops or attributes. |
| **`$`** | **String interpolation & `#html`/`#template` flow** | `"hi ${x}"`, `${=raw}`, `$for x in xs { ... }`, `$if cond { ... } $else { ... }`, `$do { stmt; }`, `$$` literal | Never use `@for`/`@if` inside templates. |
| **`const`** | **Immutability & compile-time value generics** | `const N: i64 = 64;`, `const u8[:]`, `fn f<const GZ: bool>()` | Prefer `#if`/`#for`/`#assert` over legacy `const if`/`const for`. |

---

## 2. Core Syntax & Ownership Differences vs Rust / Go / Zig

1. **References & borrowing (no lifetimes, no borrow-checker annotations)**:
   - Mutable ref param: `fn bump(x: i64&)`. Const ref param: `fn read(s: const MyStruct&)`.
   - Dynamic arrays `T[>..]` and `root struct`s pass **by reference automatically** — do **not** write `&x` at call sites (`warning: redundant &`).
   - Slice views: `arr[..]` (mutable slice `T[:]`), `const u8[:]` (immutable string/byte slice — Goose strings are UTF-8 byte slices, NOT `String`!).
   - Build dynamic strings/buffers with `var buf: u8[>..] = [];` + `buf.append("...")` / `format(buf, "x=", x)` / `str("a", 1)[..]`.
2. **Root structs vs value structs (critical!)**:
   - Any struct owning a dynamic vector (`T[>..]`) MUST be declared **`root struct`** (`root struct Report { err: u8[>..] = [] }`).
   - **No nested `root struct`s**: a `root struct` cannot contain another `root struct` as a field; pass reusable scratch `root struct`s (like `spec::Emitter<M>&`) as parameters instead! Use `stdlib/csr.goose` (`csr::CsrBytes`/`CsrSlice<T>`) for owned random-access string/slice lists, `map_into`/`filter_into` for 0-temp transforms, and `linear binary::PatchScope` for backpatched length headers.
   - Plain `struct` (fixed-size scalars, fixed arrays `T[N]`, slices `const u8[:]`) is copied by value, can be stored in `T[>..]`, and can be passed by value or `const T&`.
3. **Linear resources & 0-byte sealed witnesses**:
   - `linear` values (`File`, `Mmap`, `proc::Child`, `gpu::DeviceContext`, `gpu::GpuBuf<T>`, `http::ResponsePort`, `io_ring::RxLease`) MUST be consumed along **every** control-flow path (including early returns).
   - `sealed struct Foo invariant self.a <= self.b { ... }` enforces its invariant via Z3 on construction and every mutating method; 0-byte `sealed struct Synced {}` witnesses compile to 0 bytes.
4. **Control flow & expressions**:
   - `let x = 1;` (immutable), `var x: i64 = 0;` (mutable). Optional semicolons on block-ended statements.
   - `if cond { a } else { b }` and `match x { 0 => a, _ => b }` are expressions.
   - **Unified Pattern Matching & 6-Site Destructuring (Stage 32D)**:
     - O(1) `StrPat` prefix-trie + inline `gs_pm_le64`: `match path { "/health" => 1, "/lots/${id: i64}/bid" => id, "/ports/${p: 1024..=65535}" => p, "/skip/${_}/tail/${k}" => k.len, "/$${esc}" => 0, _ => -1 }`.
     - Multi-scrutinee `match a, b { .GET | .HEAD, "/ping" => ..., _, _ => ... }` (O(1) 2-level Enum+`StrPat` specialization, zero tuple alloc) & multi-arg Case Functions (`fn combine(a: Tok.Num, b: Tok.Str) -> i64 = ...`).
     - Irrefutable destructuring works identically across all 6 sites (`let`/`var`, `for`, `fn`/Case-Fn headers, closures, `match`, `is`): `let Point { x, y } = p;`, `let .{ id, slug } = r;`, `let Kr(v) = k;`, `let [a, b] = arr;`, `for Point { &x, y }, i in pts { x += y; }`, `fn area(Shape.Rect { origin: Point { x, y }, size: [w, h] }) -> i64 = w * h + x + y;`. Refutable patterns (dynamic slices `[a, b]`, enum variants) require `match` or `guard x is Pat else { ... }`.
     - Recursive composition & zero-overhead extensibility: `"/events/${Date { y: 2026, m, d }: parse_date}"`, `["--bind", "${h}:${p: 1024..=65535}", ..rest]`, `#bits(ver: u4, len: u16be, body: bytes(len) is "/rpc/${op}", ..rest)`, `#extract pure fn f(x) -> A, B, bool`, and Stage-1 `match #expand(sc) { ... }` + `#body(i)`.
   - Multi-return & parallel multi-assign: `fn f() -> i64, bool { return 42, true; }` called via `let v, ok = f();`; parallel swap/assign `a, b = b, a;` / `lot.bid, lot.uid = amt, uid;` evaluates all RHS before assigning targets. Discard with `let _ = expr;`.
   - Integer casts: `x as u32` (widening/checked), `x as! u64` (explicit narrowing/unchecked escape, tracked by `--verdict`).
   - **No function-value fields/arrays**: Goose functions are not first-class storable pointers; use generic `<F>` parameters or ADL overloads (`::spec_step(cur, em)`).
   - **Recursion hygiene (§7.8)**: Mark recursive functions `recursive fn`; never leave a non-fixed local (`u8[>..]`, `i64[>..]`) live across a recursive call (end its `{ ... }` scope first or use a global/caller-owned scratch buffer).
   - **Implicit `std` / `os` imports**: Import modules explicitly: `import std, os, fs, proc;`. Qualified calls use `::` (`fs::join`, `proc::run`, `spec::verify_exact`, `gpu_bfs::run_exact_bfs`).

---

## 3. 90/10 Everyday CLI Cheat Sheet

| Goal | Command |
| --- | --- |
| Fast edit-run / script | `goose run file.goose` or `goose dev file.goose` |
| Fast dev binary (TinyCC shards) | `goose build --fast file.goose -o app` |
| Checked chaos / VOPR binary (`-O3` + `GS_DEBUG` + contracts ON) | `goose build --profile checked file.goose -o app_chk` |
| Peak release binary | `goose build --release --cpu=native --lto=thin file.goose -o app` |
| Run `@expect` / `expect` tests | `goose test file.goose` |
| Full CI verification gate (incl. `surviving_traps`) | `goose check --verdict=full --format=json file.goose` (or `--format=sarif` / `GOOSE_FORMAT=json`) |
| FFI / `trusted` / effect supply-chain perimeter | `goose check --audit --format=json --audit-policy policy.txt file.goose` |
| Profile slow `#run` / `#check` blocks | `goose check --comptime-trace file.goose` |
| Explain error code or apply proven auto-fixes | `goose explain <CODE>` / `goose fix file.goose` |
| Init, review, audit, shrink, or check TLA+ specs | `goose tla init` · `goose tla review [--format=agent\|--finalize]` · `goose tla audit Spec [--deep --base]` · `goose tla check\|shrink Spec` |
| Deterministic VOPR / schedule search / replay | `goose sim file.goose --seed 1 --check-coverage --verify-determinism` / `--explore-schedules 64 --explore-depth 6` / `--replay-schedule '1,1,0'` |
| Static compiler queries (`validity`/`effects`/`goals`/`unslop`/`tables`/`cache`) | `goose query validity file.goose Fn src inv` · `goose query effects file.goose Fn --require noalloc,noblock,nopanic` · `goose query goals\|unslop\|tables\|cache` |
| Build & install pure-Goose CLI suite (`gmem`/`ggrep`/`gfd`/`gdu`/`gjq`/`gawk`) | `goose do cli-tools` (installs into `$GOOSE_HOME/bin/`) |
| Canonical formatting gate | `goose format --verify file.goose` |

---

## 4. Common Pitfalls & Exact Fixes

- **Passing `&` to a `root struct` / `T[>..]` / `linear` param** → remove `&` at the call site; Goose passes non-fixed values by reference automatically.
- **Using `proc::run(av, stdin, env)`** → `proc::run`'s 2nd arg is **`cwd`**, NOT `stdin`! For interactive stdin/stdout pipes use `proc::spawn` + `proc::write` + `proc::close_stdin` + `proc::read_line` + `proc::wait`.
- **Putting user-defined functions inside `#check #run`** → `#check #run` compiles in a standalone comptime program importing only the file's `import`s; put reusable check logic in an imported module (`stdlib/checks.goose`, `stdlib/spec.goose`, or a local helper module).
- **Mixing `#` and `@` notes** → codegen/routing/GPU/hints ALWAYS use `#`; verification/contracts/specs ALWAYS use `@`.
- **Forgetting `--release` when benchmarking** → `goose run` uses TinyCC JIT (`-O0` speed); always benchmark `goose build --release` (or `--profile checked` for chaos tests).
- **Reading mutable globals in `pure fn`** → `pure fn` forbids reading/writing global `var`s; drop `pure` on helpers that read module-level state.
- **Transitive effect checks & smart defaults (Stage 36B)**: Query `#requires !effects<f>().has(Alloc)` / `effects<F>()` (`Pure`, `Alloc`, `Blocking`, `OsTime`, `Fs`, `Net`, `Thread`, `Extern`, `Trusted`, `Abort`, `AsNarrow`, `Suspend`) directly instead of string-matching call graphs; bare stems (`goose test foo`, `goose tla audit Raft`) and zero-arg workspace verbs (`goose test`, `goose format`) resolve automatically and fail closed when ambiguous.
- **Editing `comptime-generated/` files** → **NEVER edit `comptime-generated/`**! Compiler diagnostics map back via `//#line` and `runsites`; always fix the source `#record`, `#policy`, `#migrate`, `#config`, or `#web::*` declaration.

---

## 5. Comptime Wiring, `GforkRecords`, `GforkKV`, SSE & Streaming Codecs (Stage 34C)

1. **Progressive Metaprogramming (`app::wire` & `BUILD_MODE`)**:
   - Use `BUILD_MODE` (`"run"|"build"|"test"|"sim"|"check"`) instead of string hacks.
   - Prefer Level-1 explicit `#insert(whole_program) #run app::wire([gfork_records::p()], BUILD_MODE);` (or `#platform web` for Level-0 HTTP apps); plugins emit lifecycle hooks, never `fn main()`.
2. **Zero-SQL `GforkRecords` (`#record`, `#policy`, `#migrate`)**:
   - Every `#record` struct MUST have one `#pk` field; optional `#unique`, `#index`, `#cold` (offloads blobs to cold varlen arena).
   - `#policy(read = "public"|"owner"|"none", write = "public"|"owner"|"none", shared_view = true|false)`: only keys `read`, `write`, `shared_view` are valid (unknown/duplicate keys fail closed). **`shared_view = true` REQUIRES `read = "public"`** (otherwise compile error + Z3 refutes `sse::prove_shared_view(false)`!).
   - `#migrate(from = V1, to = V2, ver = N)` requires a `pure fn` with `requires`/`ensures` and a positive integer `ver`.
   - `gfork_records` stores use generated `<Rec>Table { .. }`, `<Rec>_insert(...) -> i64`, `<Rec>_by_pk(tbl, pk)`, `<Rec>_by_<uniq>`, `<Rec>_can_read`/`<Rec>_can_write`, and `<Rec>_SHARED_VIEW_SAFE`.
3. **Reactive SSE, Compression & `GforkKV` Production Primitives**:
   - `#web::get`/`#web::post`/`#web::sse("/path", shared_view = true|false)` handlers take `r: linear WebRes` (or `r: web_rt::Ctx&`); `sse::SharedStream` (`shared_subscribe`/`shared_unsubscribe`/`shared_broadcast`/`shared_ack`/`shared_finish`) fans out 1 `ZstdStream` + 1 `BrotliStream` + `GzipStream` (always call `*_stream_init`).
   - HTTP responses negotiate 3-tier `Accept-Encoding` (`zstd` → `br` → `gzip`), expose `/healthz` + `/readyz` (503 during `SIGTERM` drain), and emit `X-Gfork-LSN` via `web_rt::set_gfork_lsn(req, lsn)`.
   - `gfork_kv`: `kv_idem_claim` takes 7 args (last `cached_out: u8[>..]&`), `kv_dlq_push` takes 8 args (last `payload`), `kv_cursor_lsn(core, group)` takes 2 args, `kv_recover(kv, core, dev, s)` takes 4 args.
   - `stdlib/os.goose` exports `on_signal()` / `signal_fired()` as unqualified globals (no `os::` prefix). `sizeof<T>` has no parentheses.
4. **Phase 37–38 Additions (Auth, CT, SIMD, GPU Hybrid, Bench, Verification & Living Specs)**:
   - `#platform bench;` + `#bench(zero_alloc = true)` (`#` sigil!) + `goose bench [--alloc|--deterministic|--gpu]` (7-class Roofline triage; use open-loop `oha`/`k6` for real `p99.9`), `prof::usl_fit(ns, ts)`, & canonical `prof::ProfileRecord` (`gfork.profile.v1`).
   - `vsimd`: `fma_f32x8`/`fma_f64x4` + 5 `i16x16`/`i8x32` ops; `ilp`: `interleave_coros<C>`, `LoadShedder`, `DbrRope`; `gpu_hybrid`: `default_config_for`, `HybridState`, `GpuSharedRo<T>`; `#secret` CT lints (`checks::constant_time()`, `goose asm --ct=strict|loop`), `checks::wasm_safe()`, `checks::no_untrusted_unchecked_skip()`, `checks::vocab()`.
   - **Phase 38 (95/5 DX & 5-Axiom Closure)**: `--verdict[=audit|claims|full]` (`VerdictManifest` + `tools/verify_claims.goose` + `spec_lock_blake3`), `@law::{idempotent,roundtrip,equiv,conservation,commutative,associative}`, 3-tier `@spec::scenario` (`ChaosDriver`/`BudgetSnapshot`/`#extract`), symbol-checked `#doc"""... ${@ref(Sym)} ..."""` (0 B in `--release`) + `tools/doc_serve.goose` + `tools/evidence_bundle.goose` (`gfork.evidence.v2`), `SrcLoc`/`src_func()`, `stdlib/cas.goose`, `gfork_kv::kv_open(path)`, `oidc::p()`, `r.signals<T>(out)`, `web_rt` `max_conc=1024`, & `goose sim` `--check-coverage` ON by default (`--no-coverage` opt-out).
