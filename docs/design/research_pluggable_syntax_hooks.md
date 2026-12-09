# Pluggable Compile-Time Syntax (`#syntax`), Composable Syntax Builders & Platform Synergy

Status: research & post-platforms design note (2026-12-09). Evaluated alongside
[platforms.md](platforms.md), [followup_plan_phases22_plus.md](followup_plan_phases22_plus.md),
[research_jai_remaining_comptime.md](research_jai_remaining_comptime.md),
[research_roc_0_1.md](research_roc_0_1.md), and
[tla_and_embedded_dsls.md](tla_and_embedded_dsls.md).

---

## 1. Executive Thesis & Honest Critique

Keeping custom surface syntax **outside the core parser** as a compile-time translation layer protects Goose's hand-written parser (`src/parser.h`), typechecker, BCE, Z3 prover, and upstream mergeability.

Prior art (**Racket `#lang`**, **OCaml Camlp4/PPX**, **Lean 4 `syntax`/`macro`**, **Scala 3 quiet syntax**, **Rhombus/Honu**, **Volar/TypeScript**) exposes **five traps** that must be solved from day one for this to feel first-class rather than a fragile preprocessor:

| # | Trap / Blind Spot | Why It Hurts | Principled Goose Solution |
|---|---|---|---|
| **1** | **The Upstream-Merge Paradox** | Keeping `#syntax` out of `src/parser.h` makes *upstream -> fork* merges trivial, **but** any `stdlib/*.goose` written in `#syntax jai` still cannot merge *fork -> upstream* directly because upstream has no `#syntax` hook. | Keep core `stdlib/` in canonical Goose; use `#syntax` in apps, examples, and personal packages. Add `goose desugar <file>` to emit clean, formatted canonical Goose for upstream export. |
| **2** | **Line-Only `//#line` Breaks LSP** | Goose's existing `ReadLineMap` (`src/ast.h:2975`) tracks lines only. In `#syntax jai`, columns shift on every line — breaking hover, go-to-def, rename, and exact squigglies (the OCaml PPX failure mode). | Have `#syntax` return a flat SoA **`SpanMap`** (`orig_off/len <-> gen_off/len`, Volar-style) so `goose lsp` projects cursor & diagnostic positions bi-directionally. |
| **3** | **Static Highlighters Go Blind** | Tree-sitter and TextMate cannot execute arbitrary Goose `#syntax` modules per keystroke (the Racket `#lang` external-LSP failure mode). | Allow every `#syntax` provider to export an optional pure `semantic_tokens(src)` wired directly into `goose lsp` (`textDocument/semanticTokens/full`). |
| **4** | **Monolithic Parser Duplication** | Re-implementing a full 3,000-line parser per dialect is unmaintainable. | Provide a composable **`stdlib/syntax/` SDK** (trivia-preserving lexer, Roc-style layout/semi passes, Honu/Rhombus token-tree rewriter, auto-`SpanMap` emitter) so `#syntax jai` is ~280 LOC. |
| **5** | **Per-File TinyCC Cost & Supply-Chain Risk** | Recompiling a translator per file kills `<30 ms` LSP latency; ambient I/O in `#syntax` creates supply-chain backdoors and breaks caching. | Enforce **100% `--comptime-pure`** + `--comptime-steps` + audit/platform policy (`allow-syntax`/`deny-syntax`), keep each translator's `TCCState` **resident per build/LSP session** (reusing Phase 23 batched JIT), and cache per-section output under `GOOSE_HOME/syntaxcache/`. |

---

## 2. Prior Art Scorecard

| System | Mechanism | What Worked | Failure Mode to Avoid |
|---|---|---|---|
| **Racket (`#lang`)** | Line-1 reader delegates file to a module producing syntax objects with source spans. | Total surface freedom targeting one core semantics + runtime. | External LSPs & static highlighters go blind; dialect fragmentation. |
| **OCaml (`Camlp4` -> `PPX`)** | Camlp4 mutated the parser grammar; PPX rewrites fixed-grammar AST nodes. | PPX killed Camlp4's grammar-ambiguity disasters. | Black-box errors & broken LSP inside macro payloads; private AST coupling. |
| **Lean 4 (`syntax`/`macro`)** | Extensible packrat parser + pure elaborator embedded directly inside LSP. | Best-in-class IDE UX inside custom DSLs. | Requires replacing hand-written RD parser (~3,000+ LOC C++ rewrite, breaks upstream mergeability). |
| **Rhombus / Honu (Shrubbery)** | Universal lexical token-tree layer (`()`, `[]`, `{}`, layout groups) before rewriting. | Surface dialects compose cleanly without writing expression parsers. | Keep token-tree machinery inside a library (`stdlib/syntax/`), not user syntax. |
| **Scala 3 / Roc Layout** | Optional braces via explicit block introducers (`=`, `then`, `do`, `=>`) + indentation. | Multi-line conditions stay unambiguous without `\` line continuations. | Avoid silently mixing braces and indentation inside the same construct. |
| **Vue Volar / Svelte LS** | Transpile DSL -> canonical target + bi-directional byte-range source map inside LSP. | Full typechecking, hover, go-to-def, rename, and diagnostics with zero core typechecker edits. | Must guard rename/codemods against editing synthetic tokens. |

**Verdict for Goose:** Combine **Racket's `#syntax` directive** + **Rhombus's token-tree builder SDK** + **Volar's bi-directional `SpanMap` in `goose lsp`** + **provider-supplied LSP semantic tokens** — keeping `src/parser.h` untouched.

---

## 3. Architecture: Stage -1 `#syntax` in Goose's Existing Pipeline

Goose already follows a strict staged model ([research_meta_roc_roadmap.md](research_meta_roc_roadmap.md)). Pluggable syntax fits cleanly as **Stage -1**, hooking into `ParseProgram` (`src/main.cpp:258-286`) right after `LoadSource` and before `ParseFileTop`:

```mermaid
flowchart TB
    Raw["Raw File (#35;syntax jai / #35;syntax default sections)"] --> Split{"Col-0 #35;syntax sections?"}
    Split -- "None (0 ns overhead)" --> Parse["Stage 0: Standard ParseFileTop (src/parser.h)"]
    Split -- "Yes" --> Cache{"Per-section cache<br/>GOOSE_HOME/syntaxcache<br/>Hex16(ver, mod, args, raw)"}
    Cache -- "Hit (<0.2 ms)" --> Out
    Cache -- "Miss" --> JIT["Resident Pure TinyCC Session<br/>(--comptime-pure, --comptime-steps)<br/>syntax_mod::translate(raw, args)"]
    JIT --> Out["Flat Binary Outputs:<br/>1. Canonical Goose source<br/>2. Flat SoA SpanMap (orig <-> gen)<br/>3. Optional SemanticTokens[]<br/>4. Diagnostics[] (orig spans)"]
    Out --> Parse
    Parse --> Rest["Stages 0-3: Resolve -> Typecheck -> Par/Purity -> #35;check #35;run -> BCE -> Z3 -> Codegen"]
    Out -. "bi-directional SpanMap + SemanticTokens" .-> LSP["goose lsp (hover, goto-def, rename, Z3/effect inlays)"]
    Out -. "goose desugar" .-> Export["Formatted Canonical .goose Source"]
```

### 3.1 Core Invariants (Non-Negotiable)
1. **Top-level col-0 sections only (`#syntax <mod>[(args)]` ... `#syntax default`):** Never switch syntax mid-expression. Inside expressions/statements (where live `${local_var}` interpolation is needed), Goose already has `"..."` interpolation (Phase 23) and `tag"..."` / `tag"""..."""` / `#tag"""..."""` ([platforms.md](platforms.md) §§4–5, [tla_and_embedded_dsls.md](tla_and_embedded_dsls.md) §3).
2. **Strictly Pure & Deterministic (`--comptime-pure` mandatory):** A `#syntax` translator is a pure function `(raw_bytes, args) -> (goose_bytes, span_map, sem_tokens, diags)` under `--comptime-steps`. Zero ambient I/O, network, clock, or env reads.
3. **Auditable Authority:** Tracked in `--audit` / `--audit-policy` (`allow-syntax` / `deny-syntax`) and enforceable by a platform's `check` hook (`platforms.md` §2).
4. **Canonical Goose Target:** Translators emit valid canonical Goose text (never private C++ `Node*` pointers). Z3 contracts, `--verdict`, BCE, `checkfree`, `par for`, `simd for`, `soa struct`, `linear`, `coro fn`, `#platform`, and `--target` cross-compilation all work automatically.
5. **Resident Translator JIT:** Compile each distinct `#syntax` module once per `goose` build / LSP session (reusing Phase 23's batched TinyCC JIT infrastructure). Translating 1,000 lines takes `<0.5 ms`; unchanged sections hit disk cache in `<0.2 ms`.

### 3.2 Compiler Surface (~360 LOC C++ Total, 0 Lines in `src/parser.h`)
- **`src/main.cpp` (~90 LOC):** Col-0 `#syntax` section splitter in `ParseProgram`, resident TinyCC translator runner + `GOOSE_HOME/syntaxcache/`, `goose desugar <file>` CLI (desugars whole file to formatted canonical Goose).
- **`src/ast.h` (~80 LOC):** Flat `SpanMap` (`gen_off, gen_len, orig_off, orig_len`) generalizing `LineMapEntry` (`PlaceOf` automatically feeds C `#line` for native GDB/LLDB/PDB debugging and panic stack traces!).
- **`src/lsp_features.h` (~140 LOC):** Bi-directional `OrigToGen` / `GenToOrig` span projection across sections + `textDocument/semanticTokens/full` merging per-section tokens.
- **`src/audit.h` (~50 LOC):** Report active `#syntax` translators in `--audit` and enforce `allow-syntax` / `deny-syntax`.

---

## 4. Composable Syntax Builder SDK (`stdlib/syntax/`)

Instead of monolithic parsers, `stdlib/syntax/` provides small, pure-Goose building blocks (reusing `swar`, `find_byte`, `str_pool`):

1. **Layer 1 — Lexer, Layout & Span Emitter (~350 LOC):**
   - `syntax::lex(src)` — trivia-preserving Goose-superset tokenizer keeping comments, newlines, indent columns, raw/tagged strings, and exact byte spans.
   - `syntax::layout_indent(tokens, opts)` — Roc-like off-side indentation pass converting indentation under `=`, `then`, `do`, `=>`, `->` into virtual `{` `}` tokens (rejecting mixed tabs/spaces).
   - `syntax::insert_semis(tokens)` — Go/Swift/Jai automatic semicolon insertion at newlines (continuing inside `()`/`[]`, after infix/prefix continuations, or before leading `.`/`|>`).
   - `syntax::Emitter` — `copy(tok)` (1:1 span map), `emit_mapped(orig_span, text)`, `emit_synthetic(text)`, `copy_trivia(tok)` (preserves comments for clean `goose desugar` output).
2. **Layer 2 — Token-Tree ("Shrubbery") Enforestation (~200 LOC):**
   - Turns balanced `()`/`[]`/`{}` (including layout-emitted virtual `{}`) into a shallow Token Tree so declaration and statement rewrites never need a full expression parser.

---

## 5. First Flagship Preset: `#syntax jai` (`braces` vs. Roc-like `indent`)

### 5.1 Honest Semantic Mapping (Jai/Odin Bindings onto Goose)

| Jai Surface Syntax | Canonical Goose Output | Verification / Notes |
|---|---|---|
| `x :: expr` *(compile-time OR runtime immutable)* | `const x = expr;` | **Verified in `src/typecheck_flow.h:3303`:** Goose defines `const x: T` as `let x: const T`, so `::` -> `const` works cleanly for **both** compile-time literals (`MAX :: 100`) **and** runtime immutable values (`n :: xs.len`), giving deep immutability by default. *(Nuance: `s :: buf[0..10]` yields `const u8[:]`; use `s := buf[0..10]` when mutating elements through a slice/ref.)* |
| `x := expr` *(mutable)* | `var x = expr;` | Exact Jai/Odin semantics; zero mutability guessing in Stage -1. |
| `foo :: (a: i64, b: i64) -> i64 { ... }` | `fn foo(a: i64, b: i64) -> i64 { ... }` | Same pattern for `pure`, `struct`, `soa struct`, `enum`. |
| `Point :: struct { x: f32; y: f32; }` | `struct Point { x: f32, y: f32 }` | Normalizes `;`/newlines to `,` inside struct/enum bodies. |
| `for xs { print(it); }` | `for it, it_index in xs { print(it); }` | Only when no explicit binder (`for x, i in xs`) is written. |
| `ifx c then a else b` | `if c { a } else { b }` | Goose `if` is already an expression. |
| Optional `;` | Inserted via `layout::insert_semis` | Always enabled in `#syntax jai`. |
| `*T`, `<<p`, `using`, `#no_abc`, `#expand`, `context` | **Explicitly NOT emulated** | Goose has flat values, `&` refs, `checkfree`, Z3 proofs, and explicit capabilities; never fake unsafe or type-dependent illusions in Stage -1. |

### 5.2 Parameterized Layout: `#syntax jai(braces)` vs. `#syntax jai(indent)`

One preset with a layout parameter controls curly braces vs. Roc-like space indentation (keeping `:` exclusively for types and `::` / `:=`):

```text
#syntax jai(indent)
#platform script

fib :: (n: i64) -> i64 =
    if n <= 1 then
        return n
    fib(n - 1) + fib(n - 2)

fs::each_file("samples", "*.goose") |p| =>
    r :: sh"goose check ${p}".run()
    if r.code != 0 then
        eprint("FAIL ${p}: ${r.err}")

#syntax default

// Standard canonical Goose in the same file — zero translation overhead.
fn helper(x: i64) -> i64 { return x + 1; }
```

- **Block introducers (Roc-like):** `=`, `then`, `do`, `=>`, `->` (zero collision with `:` types or `::` / `:=`).
- **Trailing-block HOFs:** `|p| =>` indented on the next line; `{ x: 1, y: 2 }` remains exclusively for struct/data literals.
- **Native Goose Phase 23 features work inside `#syntax jai` for free:** `"FAIL ${p}"` interpolation, `sh"..."` single-line tags, `? Variant` / `? { e => }` / `??` error mapping, bare enum variants, top-level statements, and `#platform script`/`web`/`test`/`build`!

---

## 6. Wider Odin / Jai / Roc Boundary & DSL Taxonomy (Reference)

### 6.1 Stage -1 Translatable vs. Core-Only Boundary
- **Cleanly translatable in Stage -1 (pure surface sugar, if ever added later):** Odin `or_return`/`or_else`/`or_break`/`in a..=b`/`when`; Roc `|>` pipes, `dbg expr`, `{ ..rec, x: 1 }` -> `Point { x: 1, ..rec }`.
- **Must stay in Core Goose (never fake in Stage -1):** type-dependent features (`using`, bare `.Variant` — already planned in core Phase 23 in [platforms.md](platforms.md) §3!), nominal `distinct` types, open tag unions, and purity-driven `!` effect checking (already planned as an LSP semantic modifier in Phase 22!).

### 6.2 Multi-Syntax Sections & Volar LSP Support
- A col-0 `#syntax <name>` / `#syntax default` splitter partitions a file into contiguous top-level sections sharing **one file scope** (imports, namespace, private symbols), cached **per section**.
- `goose lsp` concatenates translated sections into one virtual canonical Goose document, runs parsing/typechecking/purity/Z3 once, and projects **hover, go-to-def (even cross-section!), diagnostics, Z3 verdict badges, and effect modifiers** via `SpanMap`, while merging per-section `textDocument/semanticTokens/full`.
- **Rename (`F2`) & `goose fix` codemods** only apply edits to 1:1 copied identifier spans (`orig_text == gen_text`), skipping/reporting synthetic tokens so source can never be corrupted.
- **`goose format`** formats `#syntax default` sections with `src/format.h` and delegates custom sections to an optional `provider::format(raw_section)`.

### 6.3 Potential Future DSL Space & Unified 3-Tier Continuum
- **Tier A — Inline Expressions/Stmts (`"..."` interpolation, `tag"..."`, `tag"""..."""`, `#tag"""..."""`):** Inside function bodies with live `${local_var}` holes (already shipped / extended in Phase 23).
- **Tier B — Top-Level Sections (`#syntax <mod>` ... `#syntax default`):** Zero `"""` noise; one shared pure-Goose module can power both Tier A and Tier B (e.g., routes, HTML components, SQL, binary wire specs, PEG parsers, decision tables, e-graph rewrite rules, stratified Datalog, literate Markdown).
- **Tier C — Execution Platforms (`#platform script|web|test|build|sim`, [platforms.md](platforms.md)):** Owns `prelude`, `entry`, `check`, `entry_test`, `entry_sim`, and host runtime. **Self-description rule:** A `#platform` never silently changes the syntax of plain `.goose` files — every non-canonical file explicitly declares `#syntax ...` (or uses `#syntax default`).

---

## 7. Locked-In Decisions, Sequencing & Explicit Deferrals (2026-12-09)

### Locked-In Scope (Post-Platforms Experimental Track)
1. **Sequencing:** Ship **Goose Platforms first** (Phases 23–24: `#platform`, batched `#run`, string interpolation, `sh"..."`, `?`/`??` error mapping, `web`/`script`/`test`/`build` platforms, `zig cc`), then layer `#syntax` on top of the exact same resident TinyCC JIT and platform check hooks.
2. **Scope boundary:** `#syntax` stays **outside core `stdlib/`** (apps, examples, personal packages) so `stdlib/` stays 100% canonical and upstream-mergeable.
3. **One focused preset first (`#syntax jai`):** Jai/Odin bindings (`::` -> `const`, `:=` -> `var`), optional `;`, layout parameter (`#syntax jai(braces)` vs. Roc-like `#syntax jai(indent)`), plus `#syntax default` section reset. No separate Odin/Roc presets for now.
4. **Simple `goose desugar`:** Desugars the entire file cleanly to formatted canonical Goose (no section-filtering flags).

### Explicitly Deferred / Separate Tracks
- **Extension-mapped imports (`.feature`, `.sql`, `.tla`, `.md`):** Kept as a future idea only; not in v1.
- **TLA+ -> Goose:** Kept strictly as a **formal verification / proof compiler** (`tools/tla/` + Z3 refinement), *not* reduced to a Stage -1 syntax transform.
- **Gherkin / Executable BDD:** Tackled as its **own separate design track** later — separating specification steps/oracles from implementation ties deeply into verification (`goose sim`, TLA+ traces, `@note` step resolution, and `test`/`sim` platforms) and may either plug into `#syntax` or become a richer verification mechanism of its own.

### Minimal Implementation Plan (Post-Phase 24)

| Step | Deliverable | Est. LOC | Synergy |
|---|---|---|---|
| **S1 — Stage -1 Kernel & `SpanMap`** | Col-0 `#syntax` / `#syntax default` section splitter in `src/main.cpp`, resident TinyCC session, per-section `GOOSE_HOME/syntaxcache/`, `SpanMap` in `src/ast.h`, `--audit` syntax policy, `goose desugar` CLI | ~220 C++ | 0 lines in `src/parser.h`; reuses Phase 23 batched TinyCC JIT & `PlaceOf` debug `#line`. |
| **S2 — LSP Projection & Semantic Tokens** | Bi-directional `OrigToGen`/`GenToOrig` projection in `src/lsp_features.h` + merged `textDocument/semanticTokens/full` + safe rename guard | ~140 C++ | Full hover, go-to-def, Z3/effect inlays & highlighting across sections. |
| **S3 — `stdlib/syntax/` Builder SDK** | `lex.goose`, `layout.goose` (Roc-like indent + optional `;`), `tree.goose`, `emit.goose` (auto-`SpanMap`) | ~550 Goose | Pure Goose, dogfoods `swar`/`find_byte`/`str_pool`. |
| **S4 — `#syntax jai(braces\|indent)`** | Single focused Jai preset with braces vs. Roc-like indent parameter + `#syntax default` reset + `goose desugar` round-trip tests | ~280 Goose | Proves Stage -1 + LSP + canonical upstream export end-to-end. |
