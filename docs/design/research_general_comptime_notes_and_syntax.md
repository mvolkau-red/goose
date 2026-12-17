# Generalizing Comptime `@note`s, Structural Records & Natural Syntax Compaction in Goose

**Date**: 2026-12-11
**Status**: Validated design research — **P1–P4 SCHEDULED as Phase 27C** in [followup_plan_phases22_plus.md](followup_plan_phases22_plus.md) (superseding ad-hoc Tier-1 seams from Phase 27B and feeding directly into Phase 28 GPU Compute).
**Related**: [research_syntax_jai_vs_platform_ergonomics.md](research_syntax_jai_vs_platform_ergonomics.md) | [research_pluggable_syntax_hooks.md](research_pluggable_syntax_hooks.md) | [platforms.md](platforms.md)

> **Core Thesis:** Inspecting Phase 27B's live [bench/fourneau/server.goose](../../bench/fourneau/server.goose) (86 LOC) and [stdlib/platform/web.goose](../../stdlib/platform/web.goose) exposed four ad-hoc seams that violate Rule 0 (*"One general mechanism per need"*): `@static_route` silently attaching to the next `fn`, a 30-line fragile `parse_static_route` string scanner, 6 throwaway DTO/wrapper structs + `each_is2`/`each_is3`, and HTML-only `@let`.
>
> Replacing those seams with **four orthogonal, cross-domain primitives (P1–P4)** — **(P1) Anonymous & Target-Typed Structural Records `.{ ... }`**, **(P2) Typed/Structural Comptime `@expr` & Standalone `@!expr` Notes**, **(P3) Grouped Params `fn f(a, b: i64)` + Newtypes `struct T(U)` + Pattern `is`**, and **(P4) Unified `stdlib/template.goose` (`@{ ... }` universal code escape)** — delivers user-space note synonyms/partials (`pure fn`s!), typed JSON/schema/GPU/CLI/SQL/TLA notes, and zero-boilerplate DTOs across **all** Goose domains (~475 C++ LOC incl. ~68 LSP LOC + ~130 Goose LOC).
>
> Conversely, a formal grammar audit against [src/parser.h](../../src/parser.h) proves that **dropping `fn` is strictly ambiguous** with Goose's existing top-level/nested trailing-block calls `foo() { ... }`, **Jai `::` collides with Goose's `ns::item` separator**, and **sigils (`\foo`, `:Struct`, `..Enum`) save <1% of bytes while clashing with `:`, `..`, and `\`**.

---

## 1. Diagnosis: What Went Ad-Hoc in Phase 27B (and What `@let` Actually Is)

1. **What is `@let`?** It is **not** a Goose `@note` or compiler keyword. In [stdlib/html.goose](../../stdlib/html.goose), `#html"""..."""` runs a hand-written text scanner that treats `@for`, `@if`, `@else`, and `@let` as HTML-template-local sigils escaping back into Goose statements (note [bench/fourneau/server.goose:43](../../bench/fourneau/server.goose#L43): `@let price = ...; let disc = ...` only prefixed the first `let` because `html.goose` scans to `\n`). Every future `#sql`/`#md`/`#xml` template tag would have to reinvent `@let`/`@var`/`@match`.
2. **`@static_route(...)` accidentally attaches to `fn handle_echo`:** In [bench/fourneau/server.goose:59-62](../../bench/fourneau/server.goose#L59-L62), `ParseNotes` ([src/parser.h:1265-1287](../../src/parser.h#L1265-L1287)) loops `while (lex.tok == T_AT)` and attaches every note to the *following declaration*. Moving `@static_route(...)` to EOF fails to parse (`top-level declaration expected`).
3. **Untyped raw-string `Note::args` forces fragile string parsers:** `ParseNotes` stores `Note::args` as raw source text (`string`), forcing [stdlib/platform/web.goose:37-66](../../stdlib/platform/web.goose#L37-L66) to hand-parse `raw[i..i+12] == "close = true"` with zero typechecking, zero LSP completion, and no `const` or `#json` expressions.
4. **6 throwaway structs + arity-suffixed query helpers:** [bench/fourneau/server.goose:6-12](../../bench/fourneau/server.goose#L6-L12) defines `Offer`, `ArticleSummary`, `UserInfo`, `TwoD`, `Kr`, `Day` solely because Goose lacks anonymous structural records and newtype structs, and lines 74 & 80 call `q.each_is2()` / `q.each_is3()`.

---

## 2. P1 — Anonymous & Target-Typed Structural Records `.{ ... }`

In Goose, `{ ... }` inside an expression is already a **block expression**. By contrast, **`.{ ... }`** (`T_DOT` + `T_LCURLY`) is **100% unused in [src/parser.h](../../src/parser.h)**, **LL(1) unambiguous everywhere**, and pairs directly with Goose's already-shipped bare **`.Variant`**:

- **Target-typed nominal struct literal** (when expected type is known from return type, param, typed binding, or array element):
  ```goose
  fn origin() -> Point = .{ x: 0, y: 0 }
  const OFFERS: Offer[3] = [.{ name: "Soup", pct: 10 }, .{ name: "Bread", pct: 25 }, .{ name: "Coffee", pct: 5 }]
  ```
- **Exact-shape anonymous structural record** (when no nominal target type is expected, e.g., `const OFFERS = [.{ name: "Soup", pct: 10 }]`, `json::write_obj(out, .{ id, slug, title })`, or `@route(.{ method: "GET", close: true })`):
  - Synthesizes & interns a canonical `SStruct` keyed by exact `(field_name, field_type)` pairs (matching `EnsureInterpHelper` at [src/parser.h:1339](../../src/parser.h#L1339)).
  - **Type-level spelling:** `struct { id: i64, slug: const u8[:], title: const u8[:] }` enables generic row unpacking `q.each<struct { id: i64, slug: const u8[:], title: const u8[:] }>()` without arity suffixes (`each_is2`/`each_is3`).
  - **Zero runtime overhead, 100% C-ABI layout, works automatically with `fields<T>` reflection** (`json::write_obj`, `format`, `sqlite`, `cli::parse`, `comptime::notes`).
  - **No structural subtyping / row polymorphism:** exact structural identity only (~150 C++ LOC + ~20 LSP LOC), keeping C ABI, borrow tracking, and Z3 proofs simple and sound.

---

## 3. P2 — Typed & Structural Comptime `@expr` / Standalone `@!expr` Notes

Instead of inventing a separate "note synonym" or "note partial" language construct, **make every `@note` a real compile-time Goose expression** — then **ordinary `pure fn`s ARE user-space note constructors, synonyms, and partials!**

```goose
// Pure user-space library (stdlib/platform/web.goose or any user package):
struct Route {
    method: const u8[:],
    path:   const u8[:],
    mime:   const u8[:] = "",
    body:   const u8[:] = "",
    close:  bool        = false,
}
pure fn get(path: const u8[:]) -> Route  = .{ method: "GET",  path }
pure fn post(path: const u8[:]) -> Route = .{ method: "POST", path }
pure fn static_text(path, body: const u8[:], close: bool = false) -> Route =
    .{ method: "GET", path, mime: "text/plain", body, close }

// User-defined partial in app code — literally a 1-line pure fn:
pure fn api_v1(path: const u8[:]) -> Route = web::get("/api/v1${path}")
```

```goose
// Standalone module-level notes (`@!expr`, legal anywhere at top level, owner = ""):
@!web::static_text("/plaintext", "Hello, World!")
@!web::static_text("/health",    "ok")
@!web::static_text("/churn",     "ok", close = true)

// Declaration-attached typed, structural, or tagged-literal notes (`@expr`):
@web::post("/echo")            fn handle_echo(r: linear WebRes) = r.echo_body()
@api_v1("/articles")           fn list_articles(r: linear WebRes) = ...
@route(.{ method: "GET", path: "/metrics", cache_s: 30 }) fn metrics(r: linear WebRes) = ...
@schema(#json"""{"type":"object","required":["email"]}""")
@limit(64 * 1024)
struct RegisterReq { email: const u8[:], password: const u8[:] }
```

### Stage-0 Batched Evaluation Architecture (Solving the `#platform entry` Ordering Constraint)

In [src/main.cpp:493-595](../../src/main.cpp#L493-L595), `#platform entry` runs at the end of **Stage 0 (before Stage-1 `TypeCheck`)** so it can emit `main()` and routers for Stage 1 to typecheck. Evaluating `@expr` / `@!expr` via Goose's **existing Stage-0 batched pure-const evaluator** (`pending_bakes` / `ast.comptime_batch`, [src/parser.h:1176-1192](../../src/parser.h#L1176-L1192)) resolves the ordering cleanly:

```mermaid
flowchart LR
    P["Stage 0 Parse<br/>Collect @expr / @!expr ASTs<br/>(incl. .{...} & #json)"] --> B["Stage 0 Batched Const-Eval<br/>(ast.comptime_batch)<br/>Infer types + eval typed NoteVal"]
    B --> E["Stage 0.5 #platform entry<br/>& #insert #run<br/>Reads comptime::notes&lt;T&gt;()<br/>+ structural note_fields()"]
    E --> TC["Stage 1 TypeCheck<br/>Typechecks emitted entry + user code;<br/>note_val&lt;Decl, T&gt;() native"]
    TC --> C["Stage 2 #check #run<br/>& #platform check<br/>Full typed notes + call graph"]
```

- **Nominal typed consumption:** `comptime::notes<web::Route>()` yields real typed `web::Route` structs (deleting `parse_static_route` and `unquote` from `stdlib/platform/web.goose`).
- **Structural / inferred-type consumption:** Stage-0 records a typed `NoteFieldRow` table (`NT_I64`, `NT_F64`, `NT_BOOL`, `NT_STR`, `NT_STRUCT`, `NT_ARRAY`) readable via `comptime::note_fields(n)` / `note_field_*` in Stage 0/2, while Stage 1 `note_val<Decl, "route">` exposes the exact inferred anonymous struct type natively.
- **Purity boundary (prevents circularity):** Stage-0 `@expr` / `@!expr` may reference literals, `.{ ... }`, tagged literals (`#json"""..."""`), `const`s, and `pure fn`s from imported modules/platforms (not functions defined later in the same file). Bare `@init_db` / `@monoid` unit markers and legacy `@route("GET /x")` remain 100% compatible.
- **Cross-domain wins:** Eliminates string-parsed notes across **web** (`web::Route`), **CLI** (`@cli::flag(.{ short: 'w', env: "WORKERS" })`), **SQL** (`@sql::table(.{ name: "articles", strict: true })`), **JSON** (`@json::field(.{ rename: "user_id" })`), **GPU Phase 28** (`@gpu::kernel(.{ block: 256, smem_max: 4096 })`), **TLA+/Z3** (`@z3::monoid(.{ identity: 0 })`), and **tests** (`@test::case(.{ timeout_ms: 500 })`).

---

## 4. P3 & P4 — Quick Core Compactions & Unified `stdlib/template.goose`

- **P3.1 — Grouped same-type parameters (Go/Odin/Jai, ~20 C++ / ~5 LSP LOC):** `fn sub(a, b, c: i64) -> i64` / `fn static_text(path, body: const u8[:], close: bool = false)`. Zero ambiguity in `ParseParams`.
- **P3.2 — Newtype / positional structs (`struct Kr(i64)`, ~45 C++ / ~8 LSP LOC):** Desugars to `{ _0: i64 }` with positional constructor `Kr(total)` and `.0` access. Eliminates dummy field names (`{ v: ... }`) across strong typedefs (`UserId(u64)`, `Fd(i32)`), witnesses, and template formatters (`${Kr(total)}`, `${Day(d)}`, `${TwoD(n)}`).
- **P3.3 — Pattern `is` expression (`if opt is .Some(v) { ... }`, ~40 C++ / ~10 LSP LOC):** Eliminates verbose single-arm `match opt { .Some(v) => ..., _ => {} }` across `stdlib/`, `tools/tla/`, and error handling (`is` contextual).
- **P4 — Unified `stdlib/template.goose` (~80 Goose LOC, 0 C++ / 0 LSP LOC):** Extracts the template control-flow compiler (`@for`, `@if`, `@else`, **`@{ <any Goose statements> }`**, `${expr}`) out of `stdlib/html.goose` into a shared SDK usable by `#html`, `#sql`, `#md`, `#xml`, `#svg`, and `#c` — replacing ad-hoc `@let` with one universal `@{ ... }` code escape.

---

## 5. Formal Grammar Audit: Why Radical Declaration Compaction (`fn`, `\foo`, `:Struct`, `..Enum`, Jai `::`) Was Rejected

| Candidate | Example | Unambiguous in Goose? | Proof / Verdict |
|---|---|---:|---|
| **Drop `fn`** | `foo() { ... }` | **NO** | Hard collision with `allow_top_stmts` ([src/parser.h:1197](../../src/parser.h#L1197)) & nested trailing-block calls (`foo() { ... }` is already a valid call!), plus arbitrary lookahead past Goose's 10 contextual `fn` modifiers (`pure`, `trusted`, `coro`, `inline`, `extern`, `export`, `recursive`, `checkfree`, `deprecated`, `simd`). |
| **Prefix `\foo`** | `\echo(r: linear WebRes) = ...` | Technically yes | Saves only **2 bytes** over `fn ` (~30 B = 0.4% of `server.goose`), clashes with escape / Windows path / Haskell lambda mental model, requires `AltGr` on ISO keyboards, ugly beside modifiers (`pure trusted \foo`). |
| **`:` for `struct`** | `:Point { x: i64 }` | Fragile | Overloads type/slice/field `:` token; clashes with `soa`/`sealed`/`root` modifiers and breaks O(1) `Resync()`. |
| **`..` for `enum`** | `..Color { Red, Green }` | **NO / Clash** | `..` is already Goose's range & slice operator (`0..10`, `a[..]`, `u8[>..]`). |
| **Pure context inference** | `Point { x: i64 }` | **NO** | Collides at top level (`allow_top_stmts`) with struct literals `Point { x: 1 }`; `Empty {}` cannot distinguish `struct` vs `enum`. |
| **Jai/Odin `::`** | `echo :: (r: WebRes) = ...` | **NO in Goose** | `::` is already Goose's namespace separator (`web_rt::Ctx`, `fn ns::foo`), colliding directly on `T_COLONCOLON`. |

**Conclusion:** Goose's 2-letter `fn` and `struct`/`enum`/`type` anchors are already at the minimal unambiguous LL(1) floor given `allow_top_stmts` + `ns::` + 10 modifiers. Real compaction comes from **P1–P4** (taking `bench/fourneau/server.goose` from 86 LOC down to **~66–70 clean LOC** with **zero ad-hoc web-only syntax** and universal cross-domain value).

---

## 6. Scheduled Execution Plan (Phase 27C)

| Priority | Deliverable | Est. Cost | Dogfood / Exit Gate |
|---|---|---:|---|
| **P1** | Anonymous & target-typed `.{ ... }` + inline `struct { ... }` type | ~150 C++ / ~20 LSP | Delete `Offer`, `ArticleSummary`, `UserInfo`, `each_is2`, `each_is3` from `server.goose` & `web_rt.goose` |
| **P2** | Typed/structural `@expr` + standalone `@!expr` (Stage-0 batch eval + `comptime::notes<T>()` + `note_fields()`) | ~220 C++ / ~25 LSP / ~50 Goose | Delete `parse_static_route` & `unquote` from `stdlib/platform/web.goose`; `@!web::static_text` & `@web::get`/`post`; ready for Phase 28 `@gpu::kernel(.{ ... })` |
| **P3** | Grouped params `a, b: T`, newtypes `struct T(U)`, pattern `if x is .Pat` | ~105 C++ / ~23 LSP | `struct TwoD(i64); struct Kr(i64); struct Day(i64)` in `server.goose`; grouped params & `is` across `stdlib/` & `phase27c_verify.goose` |
| **P4** | Shared `stdlib/template.goose` with universal `@{ ... }` escape | 0 C++ / ~80 Goose | Replace ad-hoc `@let` in `stdlib/html.goose` & `bench/fourneau/server.goose`; `server.goose` **≤ 70 clean LOC**, 0 Fourneau req/s regression, 100% tree-sitter/LSP/format parity |
