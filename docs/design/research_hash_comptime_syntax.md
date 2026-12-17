# Unified `#` Comptime Control-Flow Syntax (`#if`, `#for`, `#assert`, `#requires`) & Convergence Plan

Status: design & evaluation note (2026-12-10). Evaluated alongside [const_for.md](const_for.md),
[platforms.md](platforms.md), [research_jai_remaining_comptime.md](research_jai_remaining_comptime.md),
[research_pluggable_syntax_hooks.md](research_pluggable_syntax_hooks.md), and
[followup_plan_phases22_plus.md](followup_plan_phases22_plus.md).

---

## 1. Thesis & Problem Statement

Goose already establishes a clear visual rule in [platforms.md](platforms.md) (§2):
**`#` marks compile-time execution and directives** (`#run`, `#insert #run`, `#check #run`, `#check #tla`,
`#import`, `#import_file`, `#import_dir`, `#tag"""..."""`, `#platform`, and post-Phase-24 `#syntax`).

Yet compile-time control flow and structural expansion still use **`const`**, overloading the keyword with two
unrelated concepts:
1. **Value & type immutability** (`const MAX = 10;`, `const u8[:]`, `const f: i64`, `fn f<const SEP: u8>`), vs.
2. **Compile-time evaluation & code expansion** (`const if` / `else const if`, `const for`, `const assert`,
   `const requires`).

This split creates concrete friction as comptime usage grows in Phases 23–26:
- **Redundant noise**: `else const if` repeats 3 words (13 chars) on every branch; nested `const for` + `const if`
  clutters generic reflection and OS-conditional code.
- **Parser lookahead hacks**: `const assert` collides with `const assert = 1;` (requiring `AtConstAssert()` in
  `src/parser.h`), and file/struct `const if` collides on `T_CONST` with `const` globals/fields.
- **No file-scope `#assert`**: Layout contracts like `#assert sizeof<ConnSlot> <= 64, "...";` currently require
  wrapping inside a function body or a `#check #run` directive.
- **Double-`#` verbosity**: `#insert #run f();` and `#check #run f();` repeat `#` even though `#insert` only
  ever runs `#run`, and `#check` only runs `#run` or `#tla`.

### Why This Belongs in Core (Not Stage -1 `#syntax`)
Per [research_pluggable_syntax_hooks.md](research_pluggable_syntax_hooks.md) (§1, §7), `#syntax` stays **outside
core `stdlib/`** so stdlib remains canonical Goose. Yet `stdlib/`, `stdlib/platform/`, `bench/fourneau/`, and
`tools/tla/` are where 95% of comptime control flow lives. Putting `#if` / `#for` / `#assert` / `#requires` in
`src/parser.h`:
- Costs **~60–80 LOC in `src/parser.h`** + **~15 lines in `tree-sitter/grammar.js`** + **~5 lines in `src/format.h`**;
- Emits the **exact same existing AST nodes** (`ConstIf`, `ConstFor`, `ConstAssert`) — **0 lines** in
  `resolve.h`, `expansion_bind.h`, `typecheck*.h`, `optimize.h`, `bce.h`, `z3prove.h`, `codegen*.h`, or `lsp*.h`;
- Adds **0 new reserved keywords**;
- Aligns canonical Goose and `#syntax jai` onto **one shared comptime syntax** with zero translation needed.

---

## 2. Proposed Grammar & Clean `#` vs. `const` Boundary

### 2.1 Syntax Table

| Construct | Legacy `const` Form (Parallel Alias) | New Core `#` Form | Allowed Positions | Notes |
|---|---|---|---|---|
| **Comptime branch** | `const if c { } else const if d { } else { }` | `#if c { } else if d { } else { }` *(optional `else #if`)* | Statements, match arms, struct inits, file scope, struct fields | Zero `T_HASH` + `T_IF` conflict. |
| **Comptime loop** | `const for <N, A[, Ty]> in fields<T> { }` | `#for <N, A[, Ty]> in fields<T> { }` | Statements, match arms, struct inits | Zero `T_HASH` + `T_FOR` conflict. |
| **Comptime assertion** | `const assert c, "msg";` | `#assert c, "msg";` | Statements **and** file scope | Eliminates `AtConstAssert()` lookahead hack; unlocks top-level `#assert sizeof<ConnSlot> <= 64, "...";`. |
| **Signature constraint** | `const requires c, "msg"` | `#requires c, "msg"` | `fn` and `struct` headers | Zero `T_HASH` + `"requires"` conflict. |
| **Directive shorthand** *(optional)* | `#insert #run f();`<br>`#check #run f();` | `#insert f();`<br>`#check f();` | Top-level, statements, expressions (as `#insert #run` / `#check #run`) | `#check #tla` stays distinct; old `#insert #run` / `#check #run` stay valid aliases. |
| **Immutability & const params** | `const X = 1;`, `const u8[:]`, `<const SEP: u8>` | **Keep `const`** | Declarations, types, generic params | Value/type qualifier, not compile-time control flow. |
| **Comptime queries** | `sizeof<T>`, `alignof<T>`, `offsetof<T, A>`, `same<A, B>`, `has_note<A, "x">`, `note_arg<A, "x">`, `is_int<T>` | **Keep bare** | Expressions & `#if` / `#assert` / `#requires` conditions | Already 0 collisions across the repo; reads cleaner inside `#if sizeof<T> <= 64`. |

### 2.2 The `else if` vs. `else #if` Rule
In `src/parser.h`, `const if` currently forbids `else if` so a reader cannot mistake a runtime `if` for a
compile-time branch. For `#if`:
- **Accept both `else if` and `else #if`** (making `#` optional on continuations, with `else if` as the concise
  default).
- **Zero silent footgun**:
  - In file scope, struct fields, match arms, and struct initializers, a runtime `if` is syntactically illegal
    anyway — `else if` can only mean a compile-time branch.
  - In statement blocks, `ConstCondition` **immediately rejects any runtime expression** with a targeted error:
    `"runtime condition in #if / else if chain; write else { if ... } for a runtime branch"`.
- `goose format` normalizes chains to one canonical spelling (`#if ... else if ... else ...`).

### 2.3 Before / After Example

```goose
// Before (mixed `const` and `#`)
const if TARGET_OS == "linux" {
    extern fn poll_wait(fd: i32) -> i32 = "gs_epoll_wait";
} else const if TARGET_OS == "windows" {
    extern fn poll_wait(fd: i32) -> i32 = "gs_wsapoll_wait";
}

fn write_json<T>(out: u8[>..]&, v: const T&)
    const requires is_struct<T>, "write_json requires a struct"
{
    const assert sizeof<T> <= 4096, "payload too large";
    const for <N, A, Ty> in fields<T> {
        const if !has_note<A, "skip"> {
            const if is_int<Ty> { format(out, v.A); }
            else const if is_slice<Ty> { out.append(v.A); }
        }
    }
}
```

```goose
// After (1-to-1 rule: `#` = compile-time execution/control, `const` = read-only/value)
#assert sizeof<ConnSlot> <= 64, "ConnSlot must fit one L1 cache line";

#if TARGET_OS == "linux" {
    extern fn poll_wait(fd: i32) -> i32 = "gs_epoll_wait";
} else if TARGET_OS == "windows" {
    extern fn poll_wait(fd: i32) -> i32 = "gs_wsapoll_wait";
}

fn write_json<T>(out: u8[>..]&, v: const T&)
    #requires is_struct<T>, "write_json requires a struct"
{
    #assert sizeof<T> <= 4096, "payload too large";
    #for <N, A, Ty> in fields<T> {
        #if !has_note<A, "skip"> {
            #if is_int<Ty> { format(out, v.A); }
            else if is_slice<Ty> { out.append(v.A); }
        }
    }
}
```

---

## 3. Exact Compiler Surface (~80 LOC Total)

| File | Change | Est. LOC |
|---|---|---:|
| `src/parser.h` | Accept `T_HASH` alongside `T_CONST` at the 7 existing dispatch sites (`ParseTopDecl`, `ParseFieldList`, `ParseStructDecl`, `ParseFnDecl`, `ParseArms`, `ParseInitList`, `ParseStatement`); accept `else [if \| #if]` in `ParseConstIf` / `ParseStaticConstIf`; allow file-scope `#assert` (evaluated via `EvalParseConstCond` or checked during typecheck for `sizeof<T>`!); optionally accept `#insert <expr>` / `#check <expr>` without redundant `#run`. | ~65 |
| `src/format.h` | Verify `T_HASH` glues directly (`0` spaces) before `T_IF`, `T_FOR`, `assert`, `requires` (`case T_HASH: return 0;` already exists at line 107). | ~5 |
| `tree-sitter/grammar.js` | Allow `choice('const', '#')` in `_const_if_head`, `_const_for_head`, `const_assert_statement`, plus file/struct `#if`, file `#assert`, `#requires`, and optional `#` on `else if`. | ~20 |
| `src/typecheck*.h` / `src/codegen*.h` / `src/lsp*.h` | **0 lines** — reuses `ConstIf`, `ConstFor`, `ConstAssert` unchanged (only file-scope `#assert` adds a ~5-line loop in `TypeCheck` over `ast.top_asserts` so `sizeof<T>` / `offsetof<T, f>` work on resolved structs!). | ~10 |

---

## 4. Phased Rollout & Convergence Strategy (Respecting Phases 22–26)

Phase 22 is complete and Phase 23 is finishing; do **not** churn Phase 23 mid-flight. Execute in two clean stages:

### Stage 1 — Parallel Core `#` Forms (Phase 24.0, before `web` platform & `sqlite::query_into<T>`)
- Land `#if` / `else [if | #if]`, `#for`, `#assert` (statement + file scope), `#requires`, and optional `#insert`/`#check` shorthand in core `src/parser.h`, `src/format.h`, and `tree-sitter/grammar.js`.
- Keep `const if` / `const for` / `const assert` / `const requires` as zero-cost parser aliases (**0 regressions**, **100% upstream compatibility**).
- Immediately dogfood `#if`/`#for`/`#assert`/`#requires` across Phase 24 (`stdlib/platform/web.goose`, `sqlite::query_into<T>`, `stdlib/search.goose`, OS-conditional `http_io`), Phase 25 (`tools/tla/`), and Phase 26 (`z3prove`/AVX2).
- Ship a small `goose fix --codemod` script to rewrite `const if`/`else const if`/`const for`/`const assert`/`const requires` → `#` forms on demand.

### Stage 2 — Evaluation & Convergence (Phase 27+ Consolidation)
- After Phases 24–26 validate the `#` style across the repo, decide between two clean endpoints:
  1. **Full convergence (single style, drop `const` control flow)**: emit a deprecation warning on `const if`/`const for`/`const assert`/`const requires` pointing to `goose fix --codemod`, migrate all fork code, then delete the legacy `const` control-flow parse paths (and `AtConstAssert()`).
  2. **Canonical `#` + thin upstream alias**: standardize all fork code and `goose format` on `#if`/`#for`/`#assert`/`#requires`, while keeping the ~15-line `const if`/`const for` parser alias only as long as we continue pulling upstream `aardappel/goose` `stdlib/` and `test/` commits without manual conflict churn.

### Open Questions to Resolve Before Phase 24.0 Implementation
1. **Should `#insert f();` / `#check f();` single-`#` shorthand be included in Phase 24.0**, or keep `#insert #run` / `#check #run` unchanged for now?
2. **File-scope `#assert`**: should it run post-typecheck (`ast.top_asserts`) so `#assert sizeof<ConnSlot> <= 64, "...";` works on concrete structs without needing a dummy function? *(Recommended: yes, ~10 LOC.)*
3. **Formatter canonicalization**: should `goose format` preserve `#if` vs `const if` as written during Stage 1, and normalize `else #if` → `else if` (or leave optional `#` as written)? *(Recommended: preserve during Stage 1, migrate via `goose fix --codemod`.)*
