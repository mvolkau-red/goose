# Research: Unified Zero-Overhead Pattern Matching, Case-Function Parity, `#match_expansion` & Eve-Style Relational Queries

> **Date**: 2026-12-14  
> **Living Progress Tracker**: [Gfork Pattern Matching Coverage](../gfork_pattern_matching.md)  
> **Companion Blueprints**: [Reactive DB, Datastar CQRS & Unified WAL Streams](research_reactive_db_cqrs_and_wal_streams.md) · [GforkCore & Verified Storage](research_gforkdb_verified_storage_and_jepsen_at_home.md) · [Phases 31–36 Roadmap](followup_plan_phases31_plus.md)

---

## 1. Motivation: One Zero-Overhead Mechanism From Routes to Storage to UI

Auditing Gfork's current compiler ([src/ast.h](../../src/ast.h#L536-L584), [src/typecheck_flow.h](../../src/typecheck_flow.h#L2645-L2745), [src/codegen_nodes.h](../../src/codegen_nodes.h#L650-L765), [docs/reference.md §8.2](../reference.md#L1701-L1740)) reveals a high-leverage unification opportunity:

1. **Gfork ALREADY has** zero-copy interpolated string pattern matching (`StrPat` in `match` and `is`) AND zero-vtable variant-dispatched **Case Functions** (`fn area(s: Shape.Circle)`).
2. **Yet today they stop half-way**:
   - `StrPat` lowers to a linear `O(N)` chain of `if (slen == N && memcmp(...))` (forcing Phase 30C to write a separate `#insert #run` `stdlib/dispatch.goose` router), lacks `${_}` and typed captures (`"${id: i64}"`, `"${slug: http::seg}"`), and uses `{name}` rather than Gfork's `$` interpolation sigil.
   - `match` is single-scrutinee and 1-level only (no `match method, path`, no struct/newtype/nested/slice/binary patterns).
   - **Case Functions** dispatch on 1 enum arg only and cannot destructure payload fields in the parameter header (`fn area(Shape.Rect { w, h }) = w * h`).
   - `let`/`var`, `for`, `fn`, and closures lack irrefutable struct/newtype/fixed-array destructuring parity.
   - User-defined and abstract data structures (`sealed struct`, `dictionary`, `json`, `regex`, binary WAL/HTTP2/Zstd frames, `GforkRecords`) cannot participate in pattern matching at all.

Fixing this cleanly **right after Stage 32C (as Stage 32D — before Phases 33–35)** avoids rewriting Phases 33–35 later and immediately gives every upcoming subsystem (`SimBlockDev`, `GforkCore` binary WAL frames, VSR-lite state machines, `GforkRecords`, Datastar CQRS routing, `live_auction`/`live_grid`) a single, blazing-fast, exhaustive, zero-overhead pattern engine.

---

## 2. Central `match` Routes vs `#web::*` Attributes (Re-Evaluation)

| Criterion | Central `match r.method(), r.path()` (Upgraded `StrPat`) | Distributed `#web::*` Attributes (`bench/fourneau/server.goose`) |
| --- | --- | --- |
| **Visibility & Precedence** | **Single central table** showing every route, auth middleware scope, and exact matching priority in one screen. | Spread across functions/files; priority implicit. |
| **Static Checks** | Compiler directly flags shadowed/unreachable routes (`"/lots/${id}"` before `"/lots/new"`), enforces `linear WebRes` on every arm, and needs zero `#insert #run` magic. | Needs custom Stage-1/2 `#check` pass. |
| **Performance** | Once `codegen_nodes.h` emits **O(1) length-switch + prefix-trie + `load_le64`/`load_le32` word-compares**, central `match` equals or beats `stdlib/dispatch.goose` everywhere! | Relies on `stdlib/dispatch.goose` `#insert #run`. |
| **Generality** | Identical syntax & O(1) codegen works for HTTP, CLI (`ggrep`/`gjq`), MIME types, HTTP headers, WebSocket/SSE frames, TLA+ tokens. | Web-specific (`stdlib/web_routes.goose`). |
| **Reflection / Static Baking** | Explicit helper/table needed for OpenAPI or static-response H1/H2 pre-baking (`#!web::static_text`). | Automatic via `decl_note_vals`. |

**Unified 90/10 Architecture**:
- Upgrade `StrPat` codegen inside `src/codegen_nodes.h` to emit **O(1) length-switch + prefix-trie + `load_le64`/`load_le32`** directly for *all* string `match`es.
- Make **central `match r.method(), r.path()`** the default idiomatic router for Gfork apps (`examples/live_auction.goose`, `examples/live_grid.goose`, CLI/protocol dispatch).
- Keep `#web::*` as optional thin sugar for multi-file apps that want reflection/OpenAPI/static-route baking — lowering `#web::*` directly into the **exact same `match`** and retiring `stdlib/dispatch.goose`'s duplicated route codegen!

```goose
fn route(r: linear WebRes, db: AuctionDB&) {
    match r.method(), r.path() {
        .GET,  "/health"               => r.text(200, "ok")
        .GET,  "/lots/stream"          => stream_lots(r.sse(), db)
        .GET,  "/lots/${id: i64}"      => get_lot(r, db, id)
        .POST, "/lots/${id: i64}/bid"  => post_bid(r, db, id)
        _,     _                       => r.status(404)
    }
}
```

---

## 3. Site-Wide Destructuring Parity (Including Case Functions)

To keep Goose orthogonal and predictable across every construct (tracked live in [docs/gfork_pattern_matching.md](../gfork_pattern_matching.md)):

### 3.1 Irrefutable Destructuring Across All 6 Binding Sites
Any pattern that **always matches statically** (`Struct { a, b, .. }`, `.{ a, b }`, `Kr(v)`, `[a, b]` fixed-size array) lowers at zero cost (direct field/element moves or references with full `const`/`&`/`linear`/BCE/Z3 support) in **all 6 places**:
1. **`match`** arms (`match p { Point { x, y } => ... }`)
2. **`is`** (`if r is .{ id, slug }`)
3. **`let` / `var`** (`let Point { x, y } = p`, `let Kr(cents) = price`, `let [lo, hi] = bounds`)
4. **`for` binders** (`for Article { id, title } in articles`, `for &Lot { high_bid, .. } in lots`)
5. **Regular `fn` & Case-Function parameters**:
   ```goose
   fn area(Shape.Circle { r }) -> f64 = 3.14159 * r * r
   fn area(Shape.Rect { w, h }) -> f64 = w * h
   fn area(Shape.Dot) -> f64 = 0.0
   ```
6. **Closure / trailing-block parameters** (`q.each { .{ id, slug } => ... }`).

### 3.2 Refutable Matching Parity Across `match`, `is` (`if`/`guard`) & Case Functions
- **`match` & `expr is Pat`** share one lowering engine (`IsExpr` already lowers to `MatchExpr`), so `if x is Pat` and `guard x is Pat else { ... }` automatically gain **every** new pattern: multi-value tuples, nested structs/variants, dynamic slices `[cmd, "--flag", val, ..rest]`, typed `StrPat` (`"/lots/${id: i64}"`), `#bits`, and `#extract`.
- **Case Functions (Spec §8.2)** gain **multi-position enum dispatch** (`fn collide(a: Shape.Circle, b: Shape.Rect)` → compiled 2D tag table `tag_a * N + tag_b` with full exhaustiveness, 0 vtables) alongside irrefutable payload destructuring in headers!
- **Why refutable value/string/slice clauses stay OUT of cross-file function overloading**: Goose overload resolution is statically type-directed (or closed-enum tag tables). Allowing arbitrary runtime value/string/slice clauses across files breaks O(1) prefix-trie fusion and introduces fragile import-order precedence bugs. Central `match` (or `#match_expansion`) handles those cleanly and exhaustively in one place.

### 3.3 Orthogonal Recursive Composition (One `Pat` Grammar, One `CheckPat` Lowering)
Instead of hardcoding flat special cases (where string captures only bind a bare identifier and structs cannot contain string/slice patterns), **every pattern slot in Gfork is recursively a full `Pat`** lowered by one unified `CheckPat(val, pat)` compiler pass:

```goose
// 1. Interpolated string -> deeper struct, slice, range, or enum pattern on the spot:
match path {
    "/events/${Date { y: 2026, m, d }: parse_date}" => list_day(m, d)
    "/files/${[dir, ..rest]: split('/')}"           => serve_tree(dir, rest)
    "/lots/${id: 1..=10000}/bid"                    => bid_active(id)
    _                                               => not_found()
}

// 2. Struct / Slice / Binary #bits -> deeper StrPat, Struct, Range, Enum:
match argv {
    ["--bind", "${host}:${port: 1..=65535}", ..rest] => run_server(host, port, rest)
    ["-o", out, ..rest]                              => set_out(out, rest)
    _                                                => usage()
}

match req {
    Req { method: .POST, path: "/lots/${id: i64}/bid", auth: .Some(User { id: uid, active: true, .. }) } =>
        post_bid(id, uid)
    _ => reject()
}

// 3. Nested irrefutable destructuring in Case Functions, fn, let, for:
fn render(Shape.Rect { origin: Point { x, y }, size: [w, h] }) = ...
```

- **Why this is *simpler*, not heavier (`/ponytails`)**: One recursive `Pat` AST + one `CheckPat` pass replaces 5 separate flat matchers, guarantees zero arbitrary "works here but not inside `${...}` or inside a struct/slice" surprises, and propagates `linear`, `&`, BCE, and Z3 proofs uniformly at every nesting level.
- **Note on `${pat: ExtractorOrType}`**: When `pat` is a bare identifier (`"${id: i64}"`), it binds `id` directly (90% case); when `pat` is a deeper pattern (`"${Date { y: 2026, m, d }: parse_date}"` or `"${[head, ..tail]: split('/')}"`), the extracted value is immediately matched against `pat` before the arm commits (backtracking cleanly to the next arm if the inner pattern fails!).

---

## 4. Zero-Overhead Extensible Pattern Matching for ANY Data Structure (Jai `for_expansion` Analogy)

Traditional extensible pattern systems (Scala `unapply`/`unapplySeq`, F# Active Patterns, Haskell `ViewPatterns`, Egison) often box results into `Option`/tuples/closures or evaluate arms sequentially without fusing shared lookups.

Gfork eliminates *all* runtime overhead using **two composable compile-time tiers** (zero closures, zero heap allocations, full `linear`/`return`/`break`/`BCE`/`Z3` preservation):

### Tier A — Inline Comptime Extractors (`#extract`, 90% Case)
Any type, `sealed struct`, or module exposes a normal `inline` extractor function returning `(T..., bool)` or `Optional<T>`:
- **Typed & segment `StrPat` captures**: `"${id: i64}"` (`std::parse_int`), `"${slug: http::seg}"` (stops at `/` via `find_byte`), `"${tok: regex::exact("[a-z0-9]+")}"`.
- **`sealed struct` encapsulation**: Match on abstract/invariant-bearing types (`RxLease`, `TileView`, `WalFrame`, `json::Val`, `dictionary`) without exposing private fields.
- **Zero-cost lowering**: `TypeCheck` directly inlines the extractor AST into the arm's condition and local bindings (exact same mechanism already used by `TryExpr` & `IsExpr`!).

### Tier B — Whole-Match Comptime Expansion (`#match_expansion`, 10% Power Case — Jai `for_expansion` for `match`!)
When matching many arms against a custom DS, per-arm extraction cannot share work across arms. With `#match_expansion` (built directly on Gfork's **existing Stage-1 `#insert #run` + `MatchArm` reflection** — zero new macro language!):
1. A type or namespace provides `#match_expansion` receiving the static table of arm patterns + arm body blocks at compile time.
2. At compile time (in pure Goose!), it synthesizes **one fused inline decision tree** directly inside the caller's body:
   - **Binary protocols (`#bits`)**: One upfront `buf.len >= min_len` check + inline `load_be16`/`load_le64` bitshifts (powers `GforkCore` 4 KiB superblocks & CRC32C WAL frames, HTTP/2 frames, `stdlib/zstd.goose` headers, PTX/ELF/PE32+ with Z3/BCE-proved **0 bounds checks**!).
   - **Multi-pattern Regex (`ggrep`/`gawk`/lexers)**: One single-pass lazy DFA covering all arms simultaneously!
   - **`dictionary` / `set` / `json`**: Single hash probe or single-pass tape scan dispatching across all arms!
   - **`GforkRecords` / `GforkColumns`**: Direct SwissTable probe, roaring-bitmap intersection, or 2,048-row `soa` scan!
3. Because the generated code splices inline into the enclosing function (exact Jai `for_expansion` discipline), `return`, `break`, `continue`, `defer`, `linear` resources, and Z3/BCE contracts all flow natively with **zero lambdas and zero overhead**.

---

## 5. The "Eve" Horizon: Compiled Relational Patterns Unifying DB, Reactivity, UI & Verification

Chris Granger's **Eve** proved the expressive power of centering a system around relational pattern matching (DB queries + reactive IVM + UI rendering + rules in one model), while demonstrating what *not* to copy (slow dynamic tuple soup, hard-to-debug unordered global rules, awkward imperative I/O).

Gfork captures Eve's full unifying power **at `-O3` & GPU speeds** with **zero extra compiler bloat** by building on `#match_expansion` + `GforkCore`:

1. **Compiled Relational Patterns (`GforkRecords` / `GforkColumns`)**:
   - Declarative multi-table join patterns (matching shared variable bindings across records, Eve/Datalog style) compile via `#match_expansion` straight into inline SwissTable probes, bitmap checks, or `#gpu::kernel` morsel scans — **AND statically extract the exact `(table_mask, key_bloom_64)` read-set for `GforkCore` WAL watches!**
2. **Reactive `UI = f(state)` (`#html` + Datastar SSE)**:
   - Relational pattern + `#html` (`$for`/`$if`) *is* Eve's `search → bind UI`, compiled to `12 GB/s` AVX2 escaping + `150:1` streaming Zstd fat morphs!
3. **State-Machine & Formal-Spec Isomorphism (`@spec` ↔ Implementation)**:
   - Multi-scrutinee `match state, event` + struct/nested patterns + multi-arg Case Functions make `io_ring`, `GforkCore` VSR-lite, and `http2_conn` 1:1 isomorphic to their `@spec` / TLA+ models with compiler-enforced exhaustiveness.
4. **Algebraic Term Rewriting (`stdlib/egraph.goose`, `gjq`, `tla2goose`)**:
   - Nested ADT/struct/slice patterns compress AST passes, E-graph rewrite rules, and query optimizers into concise, exhaustive rules.

---

## 6. Wise Integration Order (Why Stage 32D Before Phase 33 Eliminates Redos)

With the main agent completing **Stage 32C** and about to enter **Phase 33 (Jepsen-at-Home / VOPR)** and **Phase 34 (`GforkCore` / `GforkKV` / `GforkRecords` / Datastar CQRS)**, landing pattern matching **immediately as Stage 32D** prevents rewriting Phases 33–34 later:

| Stage | Deliverable | Immediate Dogfood Payoff (Zero Redos!) | Wins / Cost |
| --- | --- | --- | --- |
| **Stage 32D (Right after 32C, BEFORE Phase 33!)** | **Core Engine + Parity + Extensibility**:<br>1. Multi-scrutinee `match a, b` + multi-arg Case Functions (`fn f(E1.A, E2.B)`).<br>2. O(1) length-switch + prefix-trie + `load_le64` `StrPat` codegen + `${name}`/`${_}`/typed `${id: T}` captures + shadowed-arm warnings.<br>3. Struct, `.{...}`, newtype, nested, fixed-array, & dynamic-slice patterns with **6-site irrefutable parity** (`match`, `is`, `let`/`var`, `for`, `fn`/Case-Fn params, closures).<br>4. Inline `#extract` + Jai-style `#match_expansion` + `#bits` binary frame matcher. | - **Phase 33** immediately uses `match state, ev` + struct/slice patterns in `SimBlockDev`, `linearize.goose`, `elle.goose`.<br>- **Phase 34A** immediately uses `#bits` for `GforkCore` 4 KiB superblocks & CRC32C WAL frames, and multi-dispatch `match`/Case Fns for VSR-lite (`@spec` 1:1).<br>- **Phase 34C** immediately uses central O(1) `match r.method(), r.path()` in `examples/live_auction.goose`, `examples/live_grid.goose`, and `bench/fourneau/server.goose` (retiring `dispatch.goose` route codegen!). | **Win**: Unifies routing, binary parsing, CLI args, state machines, and custom DS matching at O(1)/zero-alloc speed before writing 5,000+ LOC of Phases 33–35.<br>**Cost**: ~850–950 LOC across `src/{ast,parser,typecheck*,codegen_nodes,dump,format}.h` + `tree-sitter` + `format.py`, 0 new reserved keywords. |
| **Phase 34C / 35B** | **Eve-Style Relational Patterns & Auto Read-Set Derivation** over `GforkRecords` / `GforkColumns` | Pure-`stdlib/` `#match_expansion` compiling declarative joins to SwissTable/`soa`/`#gpu::kernel` + auto-deriving WAL watch read-sets for Datastar `UI = f(state)`. | **Win**: Eve's unified DB+UI model at `-O3`/GPU speed.<br>**Cost**: Pure stdlib (`0` extra compiler complexity). |

---

## 7. GPU Pattern Matching (`#gpu::kernel` — Mechanical Sympathy, Break-Even & 6 Engines)

Grounded in our measured GTX 1050 Ti (`sm_61`, `112 GB/s` GDDR5 peak, `49,152 B` SMEM/block, `~2–4 GB/s` PCIe) baselines in [docs/benchmarks.md](../benchmarks.md) (`98.9 GB/s` SAXPY, `83.2 GB/s` Z3 `@monoid` reduce, `94.90 Mstates/s` / `50.5–61.9×` GPU Exact BFS):

### 7.1 Honest PCIe & Warp-Divergence Break-Even Rule
- **Keep on CPU AVX2 (`12–16 GB/s`)**: Single-request HTTP routing, small host-RAM files (`< 4–16 MB`), pointer-chasing ASTs, and backtracking regex (PCIe transfer is slower than CPU AVX2).
- **GPU wins huge (`4–60×`)** whenever data is **VRAM-resident** (`GforkColumns` `GpuColCache`, `gpu_bfs.goose` seen-table/frontiers), **compute-per-byte is high** (multi-pattern DFA, multi-hop graph/relational joins, multi-step BFS/VOPR), or **output is tiny** (`@monoid` scalar/histogram, sparse hit indices, or failing VOPR seed).

### 7.2 Six High-Leverage GPU Pattern Engines (All Z3-Proved Abortfree + Race-Free)
1. **Branchless Columnar Filtering (`GforkColumns`, 60–90 GB/s)**: Pure value-returning `match` arms over `soa struct` rows lower to predicated PTX (`setp`/`selp`, 0 warp divergence) feeding directly into our `83.2 GB/s` Z3 `@monoid` SMEM tree reduction.
2. **Bit-Packed State-Machine Patterns (`#bits` + `match` in GPU Exact BFS & GPU VOPR)**: Replaces manual `u64` bit-twiddling with declarative `@spec` / VOPR transition patterns compiled to branchless register shifts inside `gpu_bfs.goose` (`94.9+ Mstates/s`) and Phase 33C's `2,048–16,384`-seed parallel GPU VOPR.
3. **Zero-Divergence SMEM DFA / Multi-Pattern String & Regex (`#match_expansion` → `SharedTile`)**: Equivalence-class compressed 256–512-state DFAs / Aho-Corasick tries fit in **8–16 KiB** of 1-cycle `SharedTile<u8, N>` (`state = smem_dfa[state * K + class_lut[byte]]` — zero divergence across all 32 warp lanes!) for VRAM log/column regex & multi-literal filtering.
4. **Parallel Binary `#bits` Page / Frame Scrubbing**: Coalesced `load_le32`/`load_le64` bitfield validation across tens of thousands of fixed-stride 4 KiB `GforkCore` pages / WAL sectors / telemetry frames.
5. **Eve / Datalog Relational Joins & Subgraph Patterns (CSR / `soa` WCOJ)**: Warp-cooperative sorted-list intersection & hash-joins over VRAM-resident CSR/SoA tables (`Edge(a,b), Edge(b,c), Edge(c,a)` or multi-table OLAP joins — **10–50×** vs CPU).
6. **GPU Relational E-Matching (`stdlib/egraph.goose`, POPL 2022 style)**: Compiles algebraic rewrite patterns into relational joins over flat SoA e-node tables (`op`, `child0`, `child1`, `eclass`) for sub-millisecond equality saturation.

### 7.3 Two Tiny PTX Primitives Unlocking All Six Engines (Wins / Cost)

| Primitive | Phase | Exact Lowering (`src/gpu_emit.h` + `stdlib/gpu.goose`) | Wins | Cost |
| --- | --- | --- | --- | --- |
| **`gpu::warp_ballot(pred: bool) -> u32`** | **33C / 35B** | PTX 6.0 `vote.ballot.sync.b32` + `popc.b32` for intra-warp stream compaction (1 `atomic_add_u32` per 32-thread warp instead of 32). | **3–10× faster** sparse hit compaction across `GforkColumns` filters, GPU DFA hits, relational joins, AND speeds up `gpu_bfs.goose` frontier append! | ~30 LOC in `src/gpu_emit.h` + `stdlib/gpu.goose`; 0 new keywords. |
| **Branchless GPU `match` & `#bits` Lowering** | **33C** | Lowers pure scalar `match` arms (enum tags, ranges, `#bits` unpacks) inside `#gpu::kernel` to predicated `setp`/`selp` + `.const`/`SharedTile` LUTs. | Zero warp-divergence cliff; identical pattern syntax on CPU & GPU for VOPR, Exact BFS, and `GforkColumns`. | ~80 LOC in `src/gpu_emit.h` reusing Stage 32D's unified `Pat` lowering. |
