# Gfork Syntax Additions vs. Upstream Goose & Live DX Gap Matrix

> **Live Status**: Line-verified against **`HEAD f5503d0e`** (**Phases 0 & 11–51 ✅ 100% COMPLETE**; upstream `aardappel/goose` `0` commits behind `origin/master` `6a4acbf2` as of `2026-12-24`; [Phases 46–51+ Roadmap](design/future_plan_phases46_plus.md)).  
> **Zero-Keyword Guarantee**: Gfork adds **`0` reserved keywords** (`45` identical to upstream `aardappel/goose`), **5 lexer tokens** (`tag"""`, `..=`, `??`, `#`, `@` + line-1 `#!/`), and enforces one strict **4-Sigil Discipline**.  
> **Companion Guides**: [Agent Guide](agents.md) · [Comptime](gfork_comptime.md) · [Pattern Matching](gfork_pattern_matching.md) · [Verification & Formal](gfork_verification_and_formal.md) · [Capability Matrix](gfork_capability_matrix.md) · [DX Singularity Blueprint](design/research_dx_singularity_and_jai_odin_roc.md)

---

## 1. Upstream Goose → Gfork Syntax Delta (Authoritative Quick Reference)

| Domain | Gfork Addition / Change | Example | Authoritative Deep Dive |
| :--- | :--- | :--- | :--- |
| **4-Sigil Discipline** | **`#`/`#!`** comptime/codegen/layout/GPU · **`@`/`@!`** verification/proofs ONLY (`0` runtime codegen side effects) · **`$`** string/template interpolation & flow · **`const`** immutability & value generics | `#hot`, `#cold`, `#inline`, `#align(64)`, `#mono`, `#gpu::kernel`, `@monoid(0)`, `@spec::model`, `@law::equiv`, `"hi ${x}"`, `<const N: i64>` | [gfork_comptime.md](gfork_comptime.md#1-the-4-sigil-design-discipline-phase-31a--enforced-by-parser--lsp) |
| **Comptime Flow & Queries** | `#if` (file/struct/stmt/arm), `#for` (`fields<T>`/`variants<T>`/ranges), `#assert` (file/stmt), `#requires` (constraints), automatic pure-const baking, **21 `QueryKind` ops** (`sizeof`, `alignof`, `offsetof`, `typename`, `same`, `has_default`, `holds_linear`, `holds_note`, `has_note`, `note_arg`, `is_*`, Axiom A3 `effects<F>()`) | `#assert sizeof<Slot> <= 64;`, `#requires !effects<F>().has(Alloc)` | [gfork_comptime.md](gfork_comptime.md#4-type--layout-queries-all-21-querykind-operations) |
| **Staged Metaprogramming** | `#run`, `#insert #run`, `#insert(whole_program[, produce\|assemble]) #run`, `#check #run`, `#comptime(native)`, `#budget(...)`, `#import`, `#import_file`, `#import_dir`, `#platform`, typed `#note`/`#!note`, **22** flat SoA reflection tables (`0..21`, incl. `DT_FIELD_ACCESS` & `DT_CLAIM`) | `#insert(whole_program) #run app::wire([web::p()], BUILD_MODE);` | [gfork_comptime.md](gfork_comptime.md#5-execution-tiers-run-insert-run-check-run--comptimenative) |
| **Embedded DSLs & Living Docs** | Value `tag"""...${e}..."""` (`from_quote`/`from_interpolation`), comptime `#tag"""..."""` (`#html`/`#template` w/ `$for`/`$if`/`$do`/`${=raw}`), symbol-checked `#doc"""...${@ref(Sym)}..."""` (`0 B` in `--release`) | `#html"""$for x in xs { <li>${x}</li> }"""` | [gfork_comptime.md](gfork_comptime.md#7-static-assets-templates--generated-dispatch) |
| **Error & Optional Flow** | `?` propagation (`e?`, `e? return ...`, `e? break ...`, `e? continue`, `e? { err => ... }`, `e? ErrVariant` single-field auto-wrap) and `??` coalesce; explicit unchecked narrow cast `x as!` (tracked as `EF_AS_NARROW`) | `let v = parse(s)?;`, `let p = env_port() ?? 8080;`, `x as! u32` | [reference.md](reference.md) · §3 below |
| **Unified Pattern Matching (32D)** | Recursive `RPat` across **6 irrefutable sites** (`match`, `is`, `let`/`var`/`=`, `for`, `fn`/Case-Fn, closures); O(1) `StrPat` trie + `${id: i64\|lo..=hi\|bool\|fn}`; multi-scrutinee `match a, b` & multi-arg Case Fns; `..=`; `guard x is Pat else`; `#bits(...)`; `#extract`; `match #expand(sc)` + `#body(i)` | `match m, path { .GET, "/lots/${id: i64}" => id, _, _ => -1 }`, `#bits(ver: u4, len: u16be, body: bytes(len), ..rest)` | [gfork_pattern_matching.md](gfork_pattern_matching.md) |
| **Core Sugar & Ergonomics** | Optional semicolons (ASI); expression-bodied `fn f(x) -> T = expr`; parallel multi-assign `a, b = b, a`; anonymous `.{ a = 1 }`; tuple/newtype `struct Kr(i64)`; `..base` struct update; comma `import a, b, c;`; top-level script stmts; lazy `"hi ${x}"`; `defer if cond { ... }`; elementwise `[N]T` & uniform-struct math; `todo<T>`/`dbg<T>` (`EF_DEBUG`) | `fn sq(x: i64) -> i64 = x * x`, `let Kr(v) = k`, `a, b = b, a` | [agents.md](agents.md#2-core-syntax--ownership-differences-vs-rust--go--zig) |
| **Contracts & Verification** | `requires`, `ensures`, `result`, `old(e)`, loop `invariant`, `pure fn`, `sealed struct ... invariant P`, `sealed` fields, top-level `expect <expr>;`, `@spec::*`, `@law::*`, `@z3::opaque`/`@z3::fuel(N)`/`@z3::decreases(...)`, `--verdict[=audit\|claims\|full]` | `sealed struct Win invariant self.n <= self.cap { n: u32 = 0, cap: u32 = 64 }` | [gfork_verification_and_formal.md](gfork_verification_and_formal.md) |
| **Data Layout, Parallel & GPU** | `soa struct`, `#align(N)`, `#mono`, upstream `6a4acbf2` SPMD `simd for` / `par for` / `par simd for` + `distinct` + `.chunk()`/`.chunk_at()` + `reduce var` (int & float) + `--simd` / `--simd-report`, `#gpu::kernel[(block_x)]`, `gpu_bundle(fn)`, typed `WorkerRef<M>` + `linear ReplyRef<R>` | `par simd for i in 0..n reduce sum { sum += a[i] * b[i]; }` | [parallel_loops.md](parallel_loops.md) · [gfork_gpu.md](gfork_gpu.md) · [gfork_mechanical_sympathy.md](gfork_mechanical_sympathy.md) |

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
| **State machines & TLA+** | `#sm::machine` + `flow::p()`, `@spec::model`, `tla::check_inline` / `goose tla` | Legacy toy `#check #tla"""..."""` DSL *(deleted in Phase `44A` `19a6e09f`)* |
| **Codegen vs. proof attributes** | `#hot`/`#cold`/`#gpu::kernel`/`#web::get` vs. `@monoid`/`@spec::*`/`@law::*` | Never cross `#` and `@` (parser-rejected) |
| **CLI fix & verification gates** | `goose fix file.goose` · `goose check --verdict=full` | Deprecated `--apply-proven`, `--spec-audit` |
| **Module specialization & config** | `<const N: T>` generics, `#insert #run mod::bake(Cfg {})`, `app::wire` | Copy-pasting duplicate fixed-width structs or requesting compiler-level `import mod(P=v)` |

---

## 3. Live DX Gap & Triage Matrix (Open vs. Permanently Killed)

### A. Shipped Phase 44–51 DX Closures & Open Gaps (Tracked in [`correction_plan.md`](design/correction_plan.md))

| Gap | Live Evidence (`HEAD f5503d0e`) | Status / Planned Closure | Target |
| :--- | :--- | :--- | :---: |
| **`?` on 1-return `bool` & N-return (`N>=3`) + `U11` + 5 `@` notes** | Generalized `CheckTryExpr`/`CheckVarDecl`, lossless `U11` `goose fix` (`const if/for` + `if !ok`), 5 `@` notes in `IsVerifyReservedNote` | **✅ SHIPPED** (`37fa3ed1`, `CP-150`) | **`44D` ✅** |
| **Legacy `#tla"""` toy DSL & `json::write_obj` deletion** | Deleted `stdlib/tla.goose:1-346` (`-340`L) & migrated/deleted `json::write_obj` | **✅ SHIPPED** (`19a6e09f`, `CP-149`) | **`44A` ✅** |
| **Typed zero-cost enum bitflags & Roc-style platform sandbox** | `bits::BitSet<E>` (`#requires is_enum<E>`, Z3 BV-native) & `app::sandbox_policy(allowed_effects)` over Axiom A3 `effects<F>()` | **✅ SHIPPED** (`19a6e09f`, `CP-149`) | **`44A` ✅** |
| **Reflection-backed `tools/sympathy.goose` + `--mca --format=json`** | Rewired onto `query tables --format=slab` (`GFTBLv1`) + `gfork.asm_mca.v1` + `gfork.utilization.v1` (`W1..W10`) | **✅ SHIPPED** (`37fa3ed1`, `495481ae`) | **`44D/50C` ✅** |
| **Typed holes, match case-split & codec `as!`** | `G0020` quick-fix + bare `todo()` + `goose query goals`, `bce_claims` `nochk=true`, generic `resolved_spec` | **✅ SHIPPED** (`38b53e2a`, `Step 44-0`) | **`44-0` ✅** |
| **`#run` import-closure isolation, `csr::CsrBytes`, `defer_apply` & `adaptive=true`** | `ScopeComptimeImports` + unspawned `thread_fn` guard (`CP-155`), `csr::CsrBytes` dedup across 5 sites + `gfork_vsr.defer_apply` + `CheckOpts.adaptive=true` + 2 ADRs (`CP-156`) | **✅ SHIPPED** (`c532ee9f`, `Step 46-0`) | **`46-0` ✅** |
| **Upstream SPMD `simd for` + `distinct` + `reduce var` (`CP-191`)** | Merged upstream `6a4acbf2`, deleted `-1,580` C/C++ duplicate CPU `par`/`RED_*` stack | **✅ SHIPPED** (`cc94230d`, `50A-Sync`) | **`50A-Sync` ✅** |
| **DX Singularity & Niceties Scrub (`CP-198`) + Typed `WorkerRef<M>` (`CP-204`)** | `goose init`, symmetric `--flag=val`/`--json`/`--selftest`, `NearestWord()` "did you mean?", `G0001..G0027`, LSP contract/effect hover, `std.goose` `format_flt`/`strip_prefix`/`ascii::*`/`div_ceil`, typed `spawn_worker<M>`/`WorkerInbox<M>`/`linear ReplyRef<R>` | **✅ SHIPPED** (`0ccc6bb9`, `f5503d0e`) | **`50C-1/51D` ✅** |
| **Demand-gated post-51 polish** | Hold until naturally touching hot upstream files (Principle #9) | Core `@must_use` (`~45`L), contextual `private` (`~110`L), `defer(err)` (`~90`L), `#partial match` + `is`-narrowing (`~85`L), rich `struct Name(T)` (`~100`L) | **Post-51 (demand)** |

### B. Permanently Killed Syntax / DX Tarpits (Do Not Re-Propose)
**No** compiler-level parameterized `import mod(P=v)` (`800–1,400` C++ across hottest upstream files; use `<const N>` + `#insert #run` + `app::wire`) · **No** Jai `using`, `it`/`it_index`, or mutable `#code` AST · **No** Odin implicit TLS `context` or duplicate `or_return`/`or_else` keywords · **No** Roc open row-polymorphic tag unions or `|>` pipe operator (UFCS `x.f(a)` is the ONE canonical chain style) · **No** `#syntax jai(indent)` dialect fragmentation · **No** silent compiler source mutation or blind loop fusion.
