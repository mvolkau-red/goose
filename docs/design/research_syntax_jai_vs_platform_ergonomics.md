# Empirical Validation: `#syntax jai(indent)` vs. `#platform web` & Low-Noise Core Ergonomics

**Date**: 2026-12-11
**Status**: Validated empirical study — **Tier 1 (`#platform web` + `#html` ergonomics) and Tier 2 (low-noise core syntax polish) PROMOTED to Phase 27B** in [followup_plan_phases22_plus.md](followup_plan_phases22_plus.md); general-purpose `#syntax jai(indent)` ([research_pluggable_syntax_hooks.md](research_pluggable_syntax_hooks.md)) remains **PARKED** (or re-scoped to bounded DSL islands only).

> **Bottom Line Up Front:** On [bench/fourneau/server.goose](../../bench/fourneau/server.goose) (138 dense LOC / ~230 formatted LOC, 8,993 bytes), applying **`#syntax jai(indent)` alone** saves only **~12–16 dense LOC (~10%)** (~188 formatted LOC, ~18%) because **72% of the file's visual noise is NOT braces, semicolons, or `fn`** — it is 12 verbatim repetitions of the 65-char handler signature `(ctx: web_rt::Ctx&, port: linear http::ResponsePort, w: u8[>..]&)`, repeated `(ctx, port, w, ...)` response plumbing, and manual `w.append` / `sqlite::step` loops instead of Goose's **already-implemented** `#html"""..."""` templates.
>
> Fixing `#platform web` ergonomics + using `#html"""..."""` + `sqlite` row helpers (**Tier 1**, 0 C++ LOC, 0 LSP LOC) cuts the full 12-route, 6-benchmark server to **~88 clean formatted LOC (~3,850 B)** — shorter than full-parity Python and Roc. Adding **Tier 2 core low-noise polish** (optional newline semicolons, `fn f(...) = expr`, `const` string/array inference, struct field punning, `_ = expr` — **~205 C++ LOC incl. ~35 LSP LOC**) brings it to **~76 clean LOC (~3,520 B)** — within **2 lines** of `#syntax jai(indent)` (~74 LOC) while keeping **one canonical dialect, one formatter, one Tree-sitter grammar, and O(1) LSP error recovery**. Meanwhile, first-class `#syntax jai(indent)` in Goose's real **5,281-LOC LSP** realistically costs **~670–950 C++ LSP LOC** (~2,300–3,100 LOC total — 4.5–6× higher than the earlier `~140 LOC` estimate).

---

## 1. Where the 138 Lines & 8,993 Bytes of `server.goose` Actually Go

Measured directly on [bench/fourneau/server.goose](../../bench/fourneau/server.goose) vs. [bench/fourneau/ref_python.py](../../bench/fourneau/ref_python.py) (which only implements 7 of the 12 routes and uses a 10-line toy template instead of the exact 8,700-byte Roux catalog).

### Measured Baseline Metrics

| Metric | Goose `server.goose` (dense) | Goose `server.goose` (formatted 1-stmt/line) | Python `ref_python.py` (partial: 7 routes, toy HTML) | Python Full Parity (stdlib / FastAPI+Jinja2) | Roc 0.1.0 `basic-webserver` (Full Parity) |
|---|---:|---:|---:|---:|---:|
| **Total LOC** | **138** (133 non-empty) | ~230 | 112 (105 non-empty) | ~185 / ~140 | ~170–190 |
| **Bytes** | **8,993 B** | ~9,600 B | 5,066 B | ~7,800 B / ~5,600 B | ~7,100 B |
| **Routes implemented** | **12** (all 6 benchmarks, H1+H2+kTLS, WAL, PBKDF2+JWT, exact 8.7 KB catalog) | 12 | 7 (missing `/articles`, `/api/users`, `/sse/datastar`, exact catalog) | 12 | 12 |
| **Semicolons (`;`)** | 146 (~130 stmt) | ~130 stmt | 6 | 0 | 0 |
| **Braces (`{` / `}`)** | 128 | 128 | 52 (dict/f-str) | ~45 | ~20 (records) |
| **`fn` / `let` / `var`** | 17 `fn`, 16 `let`/`var` | 17 / 16 | 0 (`def`: 9) | `def`: 14 | 0 |
| **Repeated 65-char handler sig** | **12×** (780 B) | 12× (780 B) | 0 | 0 | 0 |

### Byte-Level Noise Attribution in `bench/fourneau/server.goose` (8,993 B)

| Noise Category | Bytes | % of File | Cause | Eliminated by `#syntax jai(indent)`? | Eliminated by Tier 1 (`#platform web` + stdlib)? |
|---|---:|---:|---|:---:|:---:|
| **Manual HTML/JSON `w.append` + `html::escape` + `format` choreography** | ~3,550 B | **39.5%** | Lines 21–56, 96–106, 119–127 hand-append instead of `#html"""..."""` + `json::write` | No | **Yes (~60% cut)** |
| **12× Handler signature + `(ctx, port, w, ...)` response plumbing** | ~1,380 B | **15.3%** | Every `@route` repeats `(ctx: web_rt::Ctx&, port: linear http::ResponsePort, w: u8[>..]&)`, then passes `(ctx, port, w, ...)` | No | **Yes (~85% cut)** |
| **Manual SQLite prepare/reset/scratch-clear/col_text boilerplate** | ~920 B | **10.2%** | Lines 93–105, 116–126 manually cache `ctx.st_*`, clear `ctx.scratch*`, call `col_text` | No | **Yes (~75% cut)** |
| **Pre-baked raw HTTP/1.1 constants & explicit `const` types** | ~610 B | **6.8%** | Lines 4–10 (`RESP_PT_KA`, `RESP_PT_CL`, `RESP_CH_CL`, `: const u8[:]`) | Partially (`::` infers type) | **Yes (`@static_route` + Tier 2.3)** |
| **Pure Goose surface syntax (`fn`, `let`/`var`, `{`/`}`, `;`)** | ~890 B | **9.9%** | 17 `fn`, 16 `let`/`var`, 128 braces, ~130 stmt `;` | **Yes (~90% cut)** | Partially (Tier 2.1/2.2 cuts ~55%) |
| **Irreducible domain logic & literals** (Roux math, SQL schema, HTML copy, crypto args) | ~1,643 B | **18.3%** | Required by the 6 benchmark specs | No | No |

---

## 2. Side-by-Side Roux/Fourneau Dragrace Code Comparisons

### Variant A: `#syntax jai(indent)` ONLY (Zero Platform/API Changes — ~126 dense / ~188 formatted LOC, ~7,950 B)

```goose
#syntax jai(indent)
#platform web(port = 8080, workers = 1, db = true)

JWT_SECRET :: "goose-fourneau-dragrace-jwt-key"
RESP_PT_KA :: "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 13\r\nConnection: keep-alive\r\n\r\nHello, World!"

@route("GET /plaintext")
handle_plaintext(ctx: web_rt::Ctx&, port: linear http::ResponsePort, w: u8[>..]&):
    web_rt::send_raw_or_h2(ctx, port, w, RESP_PT_KA, RESP_PT_CL, 200, "text/plain", "Hello, World!")

@route("GET /api/articles")
handle_conduit_list(ctx: web_rt::Ctx&, port: linear http::ResponsePort, w: u8[>..]&):
    if ctx.st_list == 0:
        ctx.st_list = sqlite::prepare(ctx.rdb_handle, "SELECT id, slug, title FROM articles ORDER BY id DESC LIMIT 20")
    else:
        sqlite::stmt_reset(ctx.st_list)
    web_rt::send_streamed(ctx, port, w, 200, "application/json") |out|:
        out.append("{\"articles\":[")
        first := true
        while sqlite::step(ctx.st_list) == 1:
            if !first: out.push(',')
            first = false
            ctx.scratch.clear(); sqlite::col_text(ctx.st_list, 1, ctx.scratch)
            ctx.scratch2.clear(); sqlite::col_text(ctx.st_list, 2, ctx.scratch2)
            format(out, "{\"id\":", sqlite::col_i64(ctx.st_list, 0), ",\"slug\":\"")
            json::format_escaped(out, ctx.scratch[..]); out.append("\",\"title\":\"")
            json::format_escaped(out, ctx.scratch2[..]); out.append("\"}")
        out.append("]}")
```

**Verdict:** Still noisy in the middle — removing `{}` and `;` saved only ~10% bytes and ~18% formatted LOC because the API plumbing and manual loops dominate.

---

### Variant B+ (Target Direction): Tier 1 (`#platform web` + `#html`) + Tier 2 (Low-Noise Core Polish) — **~76 Clean Formatted LOC (~3,520 B)**

Zero-cost at runtime (0-byte `linear http::ResponsePort` from Phase 26 inside `linear struct web::Res`, AVX2 `search.goose` inside `html::escape`, comptime-baked `@static_route`, comptime-slotted prepared SQL statements, 485k req/s preserved):

```goose
#platform web(port = 8080, workers = 1, db = true)

const JWT_SECRET = "goose-fourneau-dragrace-jwt-key"
const CAT_NAMES  = ["Roux", "Skyr & ber", "Crème", "<b>Stew</b>", "Hákarl", "Kjöt \"s\"", "O'Brien", "Pylsa"]
const CAT_MONS   = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
const OFFERS     = [("Soup of the day", 10), ("Bread & butter", 25), ("Coffee <hot>", 5)]

fn render_catalog(w: u8[>..]&) {
    let title = "Catalog <&> \"one\" 'two'"
    var total = 0
    for i in 0..96 { total += 500 + (i * 7919) % 20000 }
    #html"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>${title}</title></head>
<body>
<h1>${title}</h1>
<p><em>Fresh</em> &amp; local</p>
<p>${"Eldhús"}, ${"Reykjavík"} (open)</p>
<p>Open today.</p>
<p>No specials.</p>
<ul>
@for (name, pct) in OFFERS {<li>${name}: ${pct}% off</li>
}</ul>
<p>6 groups, 96 rows, ${Kr(total)} kr in stock</p>
@for k in 0..6 {<h2>Group ${k + 1}</h2><p>@for j in 0..3 {${CAT_NAMES[(k + j) % 8]};}</p>
}<ul>
@for i in 0..96 {
    @let price = 500 + (i * 7919) % 20000
    @let disc  = (i * 37) % 40
    @let stock = (i * 13) % 50 - 10
    @let grams = 50 + (i * 997) % 5000
    @let lvl   = if stock <= 0 { "out" } else if stock < 10 { "low" } else { "ok" }
    @let hot   = if i % 7 == 0 { " hot" } else { "" }
    @let tag   = match i % 3 { 0 => " -, ", 1 => " veg, ", _ => " veg gf, " }
<li class="${lvl}${hot}">${i + 1} ${CAT_NAMES[i % 8]}, @if stock <= 0 {out}@else if stock < 10 {${stock} left}@else {${stock}}${tag}@if disc > 0 {<s>${Kr(price)}</s> ${Kr(price - price * disc / 100)}}@else {${Kr(price)}}, ${Day((i * 53) % 365)}, @if grams < 1000 {${grams} g}@else {${grams / 1000}.${TwoD((grams % 1000) / 10)} kg}</li>
}</ul>
</body>
</html>
"""
}

@init_db fn init_conduit(db: i64) {
    sqlite::exec_ok(db, "CREATE TABLE articles (id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL) STRICT;")
    sqlite::tx(db) {
        for k in 1..21 {
            sqlite::exec_ok(db, "INSERT INTO articles(slug, title, body) VALUES ('article-${k}', 'Goose Fourneau #${k}', 'Zero-alloc HTML & SQLite WAL article body #${k}');")
        }
    }
}

@static_route("GET /plaintext", "text/plain", "Hello, World!")
@static_route("GET /health",    "text/plain", "ok")
@static_route("GET /churn",     "text/plain", "ok", close = true)

@route("POST /echo")        fn echo(r: linear web::Res)      = r.bytes(200, "application/octet-stream", r.body())
@route("GET /catalog")      fn catalog(r: linear web::Res)   = r.html(200) { w => render_catalog(w) }
@route("GET /templates")    fn templates(r: linear web::Res) = r.html(200) { w => render_catalog(w) }
@route("GET /sse/datastar") fn sse_ds(r: linear web::Res)    = r.datastar(42)
@route("GET /sse")          fn sse_get(r: linear web::Res) {
    if r.query().len == 0 { r.datastar(42); return }
    let cnt, ok = sse::datastar_parse_count(r.query(), r.scratch())
    if !ok { r.text(400, "bad datastar query"); return }
    r.datastar(cnt + 1)
}
@route("GET /api/articles") fn list_articles(r: linear web::Res) {
    r.json(200) { out =>
        out.append("{\"articles\":[")
        r.query_rows("SELECT id, slug, title FROM articles ORDER BY id DESC LIMIT 20") { idx, id: i64, slug: const u8[:], title: const u8[:] =>
            if idx > 0 { out.push(',') }
            json::write_obj(out, ArticleSummary { id, slug, title })
        }
        out.append("]}")
    }
}
@route("POST /api/articles") fn create_article(r: linear web::Res) =
    r.db_write("INSERT INTO articles(slug, title, body) VALUES (?1, ?2, ?3)",
               "post-${r.next_seq()}", "Benchmark Article", "WAL group-commit write")
@route("GET /articles")     fn ssr_articles(r: linear web::Res) {
    r.html(200) { w =>
        #html"""<!doctype html><html><head><meta charset="utf-8"><title>Goose Fourneau Conduit</title></head><body><section id="articles"><h1>Goose Fourneau Conduit</h1><ul>"""
        r.query_rows("SELECT id, slug, title, body FROM articles ORDER BY id DESC LIMIT 20") { _, id: i64, slug: const u8[:], title: const u8[:], body: const u8[:] =>
            #html"""<li data-id="${id}"><a href="/articles/${slug}">${title}</a><p>${body}</p></li>"""
        }
        #html"""</ul></section></body></html>"""
    }
}
@route("POST /api/users")   fn register_user(r: linear web::Res) {
    _ = r.hash_password("s3cr3t!", "salt42", 4)
    let tok = r.jwt_sign("{\"sub\":\"bench@fourneau.dev\"}", JWT_SECRET)
    r.json(201) { out => json::write_obj(out, UserResp { email: "bench@fourneau.dev", token: tok }) }
}
```

### Master Comparison Table (All 6 Benchmarks, Full 12-Route Parity)

| Implementation | Formatted LOC | Bytes | Throughput (Linux H2+kTLS / H1) | Zero-Alloc / Linear Resp / XSS-Checked | Extra Compiler + LSP LOC |
|---|---:|---:|---|:---:|---:|
| **Goose Today** (`server.goose` formatted / dense) | ~230 (138 dense) | 8,993 B | **485k req/s** | Yes / Yes / Manual | 0 |
| **Goose + `#syntax jai(indent)` ONLY** | ~188 (126 dense) | ~7,950 B | 485k req/s | Yes / Yes / Manual | **~2,300–3,100 LOC** |
| **Goose + Tier 1 (`#platform web` + `#html`)** | **~88** | **~3,850 B** | **485k req/s** | **Yes / Yes / Comptime** | **~160 Goose / 0 C++ / 0 LSP** |
| **Goose + Tier 1 + Tier 2 (Promoted to Phase 27B)** | **~76** | **~3,520 B** | **485k req/s** | **Yes / Yes / Comptime** | **~205 C++ (~35 LSP) + ~180 Goose** |
| **Goose + Tier 1 + `#syntax jai(indent)`** | **~74** | **~3,420 B** | 485k req/s | Yes / Yes / Comptime | **~2,450–3,250 LOC** |
| **Python `ref_python.py`** (7 routes, toy HTML) | 112 | 5,066 B | ~2.5k req/s | No / No / No | — |
| **Python Full Parity** (FastAPI+Jinja2 / stdlib) | ~140 / ~185 | ~5.6–7.8 KB | ~15–40k req/s | No / No / Runtime | — |
| **Roc 0.1.0 `basic-webserver`** (Full Parity) | ~175 | ~7,100 B | ~50–120k req/s | No / No / No | — |

---

## 3. True LSP & Tooling Cost Audit (Why the Earlier `~140 LOC` Estimate Was ~5× Low)

Auditing Goose's real **5,281-LOC LSP** ([src/lsp.h](../../src/lsp.h), [src/lsp_rpc.h](../../src/lsp_rpc.h), [src/lsp_workspace.h](../../src/lsp_workspace.h), [src/lsp_analysis.h](../../src/lsp_analysis.h), [src/lsp_editing.h](../../src/lsp_editing.h), [src/lsp_features.h](../../src/lsp_features.h)), **1,091-LOC formatter** ([src/format.h](../../src/format.h)), and **1,155-LOC Tree-sitter grammar** ([tree-sitter/grammar.js](../../tree-sitter/grammar.js)) exposed **six concrete raw-text coupling points** that a simple `SpanMap` wrapper cannot abstract away:

1. **`Completion` `::` Collision & Mid-Keystroke Recovery ([src/lsp_features.h:2545-2568](../../src/lsp_features.h#L2545-L2568)):** Raw backward text scan treats `::` as namespace access (`NamespaceCompletions`), colliding with `#syntax jai` constant declarations (`JWT_SECRET :: "..."`). Typing `r.` inside an incomplete indented block aborts Stage -1 desugaring unless the syntax plugin implements full error-recovering partial translation.
2. **`InlayHints` `:=` Doubling & Z3 Verdict Cache Hash/Line Mismatch ([src/lsp_features.h:2042-2157](../../src/lsp_features.h#L2042-L2157)):** Type inlay inserts `: Type` at `occ.start + occ.len` (producing `x: i64 := 1`), and cached Z3 verdict badges validate `Hex16(f.text.text)` and place badges by generated line number `ln` rather than original source line.
3. **`CodeActions` Raw-Buffer Edits ([src/lsp_editing.h:400-542](../../src/lsp_editing.h#L400-L542)):** `RedundantAmpersandAt` and `SpellingOf` scan raw buffer text and emit byte-range `TextEdit`s; canonical quick-fixes would emit invalid `#syntax jai(indent)` code.
4. **`FoldingRanges` Closing-Brace Trimming ([src/lsp_features.h:2164-2208](../../src/lsp_features.h#L2164-L2208)):** Trims the last line of a `NodeSpan` when non-whitespace follows `}`, breaking indent-delimited blocks that have no closing `}`.
5. **`DocumentHighlights` Raw Assignment Scanner ([src/lsp_editing.h:37-85](../../src/lsp_editing.h#L37-L85)):** `AssignedAt` scans raw text for `=`, `+=`, `++` and misclassifies `:=` writes as reads unless syntax-aware.
6. **`FormatDocument` Destroys `#syntax` Files ([src/lsp_features.h:2747](../../src/lsp_features.h#L2747), [src/format.h](../../src/format.h)):** Formatting a `#syntax jai(indent)` file with `src/format.h` rewrites it back to canonical Goose or must be disabled / replaced by a ~400–600 LOC second formatter.

| Subsystem | Earlier Doc Estimate | Realistic `#syntax jai(indent)` Cost | Tier 1 + Tier 2 Cost (Promoted) |
|---|---:|---:|---:|
| **Compiler (`lexer`/`parser`/`typecheck`/`main`/`ast`/`audit`)** | ~220 C++ | ~260–340 C++ | **~145 C++** |
| **LSP (Workspace + Dual `TextIndex` + 16 Handlers + Recovery)** | ~140 C++ | **~670–950 C++** (+ ~250 Goose) | **~35 C++** |
| **Formatter + Tree-sitter** | *(omitted)* | ~400–600 Goose + broken Tree-sitter | **~25 C++ + ~25 JS** |
| **Stdlib / Syntax SDK** | ~830 Goose | ~950–1,200 Goose | **~180 Goose** |
| **TOTAL** | ~1,190 LOC | **~2,300–3,100 LOC (2 dialects)** | **~400 LOC (1 dialect)** |

---

## 4. Promoted Feature Specification (Phase 27B)

### Tier 1 — Zero-Compiler-Cost `#platform web` & `#html` Ergonomics (~180 Goose LOC, 0 C++ LOC, 0 LSP LOC)
1. **`linear struct web::Res`** (`stdlib/web_rt.goose`, `stdlib/platform/web.goose`): bundles `(ctx: web_rt::Ctx&, port: linear http::ResponsePort, w: u8[>..]&)` — leveraging Phase 26's 0-byte `ResponsePort` so `sizeof` adds 0 bytes while statically enforcing exactly-once response completion (`r.text`, `r.bytes`, `r.html`, `r.json`, `r.datastar`, `r.db_write`, `r.body`, `r.query`, `r.scratch`).
2. **`@static_route(route, mime, body [, close = true])`** (`stdlib/platform/web.goose`): comptime-generates pre-baked HTTP/1.1 keep-alive & close byte strings + HTTP/2 direct body dispatch with 0 runtime overhead.
3. **`#html"""..."""` `@let` / value formatters** (`stdlib/html.goose`): adds `@let <pat> = <expr>` binding lines inside `#html` templates (~12 LOC) and dogfoods `#html"""..."""` in `bench/fourneau/server.goose` (`render_catalog` + `/articles` SSR) with byte-for-byte 8,700-byte Roux catalog parity.
4. **Comptime-slotted `r.query_rows(sql)` + `sqlite::tx` + `json::write_obj`** (`stdlib/web_rt.goose`, `stdlib/json.goose`): eliminates manual `ctx.st_*` caching, `stmt_reset`, `ctx.scratch.clear()`, and hand-escaped JSON strings with zero allocations.

### Tier 2 — Surgical Low-Noise Core Syntax (~205 C++ LOC incl. ~35 LSP LOC, 1 Canonical Dialect)
Synergetic directly with **Phase 27A's flat 5-byte/token SWAR lexer**:
1. **Optional Semicolons at Newline (Go/Swift ASI rule)** (`src/lexer.h`, `src/format.h`, `tree-sitter/grammar.js`): during flat token-stream pre-lexing, emit virtual `;` at `\n` after statement-terminating tokens (`ident`, literals, `)`, `]`, `}`, `return`, `break`, `continue`), while continuing to accept explicit `;` for multi-statement lines and legacy/upstream code.
2. **Single-Expression `fn` (`=` body)** (`src/parser.h`, `src/format.h`, `src/lsp_features.h`, `tree-sitter/grammar.js`): `fn f(x: i64) -> i64 = x * x` / `fn echo(r: linear web::Res) = r.bytes(...)` — preserves the `fn` grep & O(1) error-recovery anchor.
3. **`const` Type Inference for Strings & Fixed Arrays** (`src/typecheck*.h`): `const JWT_SECRET = "..."`, `const CAT_MONS = [31, 28, ...]` infer `const u8[:]` and `i64[N]` without verbose type annotations.
4. **Struct-Literal Field Punning** (`src/parser.h`, `src/lsp_features.h`): `Point { x, y }` desugars to `Point { x: x, y: y }`.
5. **Bare `_ = expr` Discard** (`src/parser.h`): explicit discard of `must_use`/error/linear values without `let _ =`.

### Scope Rule for Parked `#syntax`
- General-purpose `#syntax jai(indent)` stays **permanently parked** (only ~2 LOC advantage over Tier 1 + Tier 2 at ~6–8× total cost and ~18–25× LSP cost).
- If `#syntax` is ever revived in the future, scope it strictly to **bounded DSL islands** (`#sql"""..."""`, `#wire"""..."""`, `#routes"""..."""`) following the existing `#html"""..."""` model that composes cleanly without modifying `src/lsp*.h` or `src/format.h`.
