# Gfork Syntax Additions vs. Upstream Goose & Live DX Gap Matrix

> **Live Status**: Line-verified against **`HEAD 8ee2abb8`** (Phases 0 & 11–43 ✅ COMPLETE; `Step 44-0` completing; upstream synced through `a051413d`).  
> **Zero-Keyword Guarantee**: Gfork adds **`0` reserved keywords** (`45` identical to upstream `aardappel/goose`), **5 lexer tokens** (`tag"""`, `..=`, `??`, `#`, `@` + line-1 `#!/`), and enforces one strict **4-Sigil Discipline**.  
> **Companion Guides**: [Agent Guide](agents.md) · [Comptime](gfork_comptime.md) · [Pattern Matching](gfork_pattern_matching.md) · [Verification & Formal](gfork_verification_and_formal.md) · [Capability Matrix](gfork_capability_matrix.md) · [DX Singularity Blueprint](design/research_dx_singularity_and_jai_odin_roc.md)

---

## 1. Upstream Goose → Gfork Syntax Delta (Authoritative Quick Reference)

| Domain | Gfork Addition / Change | Example | Authoritative Deep Dive |
| :--- | :--- | :--- | :--- |
| **4-Sigil Discipline** | **`#`/`#!`** comptime/codegen/layout/GPU · **`@`/`@!`** verification/proofs ONLY (`0` runtime codegen side effects) · **`$`** string/template interpolation & flow · **`const`** immutability & value generics | `#hot`, `#cold`, `#inline`, `#align(64)`, `#mono`, `#gpu::kernel`, `@monoid(0)`, `@spec::model`, `@law::equiv`, `"hi ${x}"`, `<const N: i64>` | [gfork_comptime.md](gfork_comptime.md#1-the-4-sigil-design-discipline-phase-31a--enforced-by-parser--lsp) |
| **Comptime Flow & Queries** | `#if` (file/struct/stmt/arm), `#for` (`fields<T>`/`variants<T>`/ranges), `#assert` (file/stmt), `#requires` (constraints), automatic pure-const baking, **21 `QueryKind` ops** (`sizeof`, `alignof`, `offsetof`, `typename`, `same`, `has_default`, `holds_linear`, `holds_note`, `has_note`, `note_arg`, `is_*`, Axiom A3 `effects<F>()`) | `#assert sizeof<Slot> <= 64;`, `#requires !effects<F>().has(Alloc)` | [gfork_comptime.md](gfork_comptime.md#4-type--layout-queries-all-21-querykind-operations) |
| **Staged Metaprogramming** | `#run`, `#insert #run`, `#insert(whole_program[, produce\|assemble]) #run`, `#check #run`, `#comptime(native)`, `#budget(...)`, `#import`, `#import_file`, `#import_dir`, `#platform`, typed `#note`/`#!note`, 20 flat SoA reflection tables | `#insert(whole_program) #run app::wire([web::p()], BUILD_MODE);` | [gfork_comptime.md](gfork_comptime.md#5-execution-tiers-run-insert-run-check-run--comptimenative) |
| **Embedded DSLs & Living Docs** | Value `tag"""...${e}..."""` (`from_quote`/`from_interpolation`), comptime `#tag"""..."""` (`#html`/`#template` w/ `$for`/`$if`/`$do`/`${=raw}`), symbol-checked `#doc"""...${@ref(Sym)}..."""` (`0 B` in `--release`) | `#html"""$for x in xs { <li>${x}</li> }"""` | [gfork_comptime.md](gfork_comptime.md#7-static-assets-templates--generated-dispatch) |
| **Error & Optional Flow** | `?` propagation (`e?`, `e? return ...`, `e? break ...`, `e? continue`, `e? { err => ... }`, `e? ErrVariant` single-field auto-wrap) and `??` coalesce; explicit unchecked narrow cast `x as!` (tracked as `EF_AS_NARROW`) | `let v = parse(s)?;`, `let p = env_port() ?? 8080;`, `x as! u32` | [reference.md](reference.md) · §3 below |
| **Unified Pattern Matching (32D)** | Recursive `RPat` across **6 irrefutable sites** (`match`, `is`, `let`/`var`/`=`, `for`, `fn`/Case-Fn, closures); O(1) `StrPat` trie + `${id: i64\|lo..=hi\|bool\|fn}`; multi-scrutinee `match a, b` & multi-arg Case Fns; `..=`; `guard x is Pat else`; `#bits(...)`; `#extract`; `match #expand(sc)` + `#body(i)` | `match m, path { .GET, "/lots/${id: i64}" => id, _, _ => -1 }`, `#bits(ver: u4, len: u16be, body: bytes(len), ..rest)` | [gfork_pattern_matching.md](gfork_pattern_matching.md) |
| **Core Sugar & Ergonomics** | Optional semicolons (ASI); expression-bodied `fn f(x) -> T = expr`; parallel multi-assign `a, b = b, a`; anonymous `.{ a = 1 }`; tuple/newtype `struct Kr(i64)`; `..base` struct update; comma `import a, b, c;`; top-level script stmts; lazy `"hi ${x}"`; `defer if cond { ... }`; elementwise `[N]T` & uniform-struct math; `todo<T>`/`dbg<T>` (`EF_DEBUG`) | `fn sq(x: i64) -> i64 = x * x`, `let Kr(v) = k`, `a, b = b, a` | [agents.md](agents.md#2-core-syntax--ownership-differences-vs-rust--go--zig) |
| **Contracts & Verification** | `requires`, `ensures`, `result`, `old(e)`, loop `invariant`, `pure fn`, `sealed struct ... invariant P`, `sealed` fields, top-level `expect <expr>;`, `@spec::*`, `@law::*`, `@z3::opaque`/`@z3::fuel(N)`/`@z3::decreases(...)`, `--verdict[=audit\|claims\|full]` | `sealed struct Win invariant self.n <= self.cap { n: u32 = 0, cap: u32 = 64 }` | [gfork_verification_and_formal.md](gfork_verification_and_formal.md) |
| **Data Layout, Parallel & GPU** | `soa struct`, `#align(N)`, `#mono`, `par for` / `simd for` / `par simd for` + deterministic integer `reduce(+ \| * \| & \| \| \| ^ \| min \| max)`, `#gpu::kernel[(block_x)]`, `gpu_bundle(fn)` | `par simd for i in 0..n reduce(+) { a[i] * b[i] }` | [gfork_gpu.md](gfork_gpu.md) · [gfork_mechanical_sympathy.md](gfork_mechanical_sympathy.md) |

---

## 2. 95/5 Canonical One-Way Rules ("Write THIS, Never THAT")

To keep both human and AI-agent code minimal, fast, and zero-hallucination, prefer **ONE** canonical path everywhere:

| Task | ✅ Write THIS (Canonical Gfork) | ❌ Avoid / Superseded |
| :--- | :--- | :--- |
| **Compile-time `if`/`for`/`assert`** | `#if`, `#for`, `#assert`, `#requires` | Legacy upstream aliases `const if`/`const for`/`const assert` (kept only for upstream sync) |
| **String pattern captures** | `"/lots/${id: i64}"`, `"/skip/${_}"`, `"$${lit}"` | Legacy bare `"/lots/{id}"` |
| **Fallible propagation / defaults** | `let v = f()?;`, `f() ? break;`, `opt ?? fallback` | Verbose `let v, ok = f(); if !ok { return ..., false; }` |
| **Typed JSON struct serde** | `json::encode<T>(out, v)` / `json::decode<T>(s, out)` | Legacy `json::write_obj<T>`, `json::read`/`write`, manual `derive::read_struct` |
| **Web / multi-plugin app wiring** | `#insert(whole_program) #run app::wire([web::p(), ...], BUILD_MODE);` | Legacy `#platform web(...)` (hardcodes `fn main()` & SQLite; breaks `VerifiedViewer`) |
| **State machines & TLA+** | `#sm::machine` + `flow::p()`, `@spec::model`, `tla::check_inline` / `goose tla` | Legacy toy `#check #tla"""..."""` DSL (`stdlib/tla.goose:1-346`, scheduled for deletion `CP-149`) |
| **Codegen vs. proof attributes** | `#hot`/`#cold`/`#gpu::kernel`/`#web::get` vs. `@monoid`/`@spec::*`/`@law::*` | Never cross `#` and `@` (parser-rejected) |
| **CLI fix & verification gates** | `goose fix file.goose` · `goose check --verdict=full` | Deprecated `--apply-proven`, `--spec-audit` |
| **Module specialization & config** | `<const N: T>` generics, `#insert #run mod::bake(Cfg {})`, `app::wire` | Copy-pasting duplicate fixed-width structs or requesting compiler-level `import mod(P=v)` |

---

## 3. Live DX Gap & Triage Matrix (Open vs. Permanently Killed)

### A. Open High-ROI DX Gaps (Tracked in [`correction_plan.md`](design/correction_plan.md))

| Gap | Live Evidence (`HEAD 8ee2abb8`) | Planned Closure | Target |
| :--- | :--- | :--- | :---: |
| **`?` on 1-return `bool` & N-return (`N>=3`)** | `412` bare `if !fn()` + `29` 3+-ret sites blocked (`typecheck_flow.h:1923,2171`); `165` 2-ret sites unmigrated | Generalize `CheckTryExpr`/`CheckVarDecl` (`~100`L low-risk C++) + `U11` `goose fix` auto-rewrite for `const if`/`const for` (`167` sites) & `if !ok` (`~80`L `unslop.h`) + `IsVerifyReservedNote` 5 missing `@` notes (`3`L `ast.h:526`) | **`44D` (`CP-150`)** |
| **Legacy `#tla"""` toy DSL & `json::write_obj`** | `stdlib/tla.goose:1-346` (1 test caller, fools agents); `json::write_obj` dup (`11` callers) | Delete `stdlib/tla.goose:1-346` (`-340`L) & migrate/delete `json::write_obj` (`0` C++) | **`44A` (`CP-149`)** |
| **Typed zero-cost enum bitflags** | `209` manual bitflag ops + `93` `const F = 1<<k` across `stdlib/`/`packages/` | Pure-stdlib `bits::BitSet<E>` (`#requires is_enum<E>`, `popcnt`/`ctz`, Z3 BV-native, `~120`L Goose, `0` C++) | **`44A` (`CP-149`)** |
| **Roc-style zero-ambient-IO platform sandbox** | `#platform`/`app::wire` rely on ad-hoc checks or external `--audit-policy` files | Declarative `app::sandbox_policy(allowed_effects)` / `sandbox = true` preset over Axiom A3 `effects<F>()` + `cap.goose` (`~60–90`L Goose, `0` C++, `0` FFI tax!) | **`44A` (`CP-149`)** |
| **Reflection-backed `tools/sympathy.goose`** | `sympathy.goose:65-200` regex-scrapes `.goose` text & estimates `loop_lines * 48` | Rewire onto live Stage-1 `decl_layouts()`/`decl_field_access()`/`decl_notes()` + `CP-213` `--mca --format=json` (`0` C++) | **`44D` (`CP-150`)** |
| **Typed holes, match case-split & codec `as!`** | `756+` `as!` casts; manual missing match arms; no CLI hole oracle | Completing in **`Step 44-0`**: `CP-144` (`G0020` quick-fix + bare `todo()` + `query goals`), `CP-027` (`bce_claims` `nochk=true`), `CP-028` (`resolved_spec`) | **`Step 44-0` (active)** |
| **Demand-gated post-44 polish** | Hold until naturally touching hot upstream files (Principle #9) | Core `@must_use` (`~45`L), contextual `private` (`~110`L), `defer(err)` (`~90`L), `#partial match` + `is`-narrowing (`~85`L), rich `struct Name(T)` (`~100`L) | **Post-44 (demand)** |

### B. Permanently Killed Syntax / DX Tarpits (Do Not Re-Propose)
**No** compiler-level parameterized `import mod(P=v)` (`800–1,400` C++ across hottest upstream files; use `<const N>` + `#insert #run` + `app::wire`) · **No** Jai `using`, `it`/`it_index`, or mutable `#code` AST · **No** Odin implicit TLS `context` or duplicate `or_return`/`or_else` keywords · **No** Roc open row-polymorphic tag unions or `|>` pipe operator (UFCS `x.f(a)` is the ONE canonical chain style) · **No** `#syntax jai(indent)` dialect fragmentation · **No** silent compiler source mutation or blind loop fusion.
