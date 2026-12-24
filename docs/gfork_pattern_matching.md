# Gfork Pattern Matching, Destructuring & Case-Function Dispatch Coverage

> **Status**: Authoritative living tracker through **Phase 51 ✅ 100% COMPLETE** (`HEAD f5503d0e`, `0` commits behind upstream `aardappel/goose` `origin/master` `6a4acbf2` as of `2026-12-24`; includes `Step 44-0` `G0020` LSP `"Add missing match arm(s)"` quick-fix and `44D` generalized `?` on `-> bool` & `N>=3`).
> **Standing Maintenance Rule**: Whenever any phase adds, optimizes, or changes pattern matching, destructuring, Case Functions, `#extract`, or `#match_expansion`, this document **must** be updated in the same commit.
> **Companion Guides**: [Syntax & DX](gfork_syntax_and_dx.md) · [CLI Flags](gfork_cli_flags.md) · [Comptime](gfork_comptime.md) · [Verification & Formal](gfork_verification_and_formal.md) · [Master Benchmarks](benchmarks.md) · [Unified Pattern Matching Research](design/research_unified_zero_overhead_pattern_matching.md)

---

## 1. Two-Rule Parity Principle (Irrefutable vs Refutable)

To avoid surprising gaps across language constructs while keeping zero hidden runtime panics and zero vtables, Gfork divides pattern matching into two clean classes:

1. **Irrefutable Destructuring** (*always succeeds statically — guaranteed total*):
   - Structs (`Point { x, y }`, `Article { id, .. }`), anonymous structural records (`.{ id, name }`), newtypes (`Kr(v)`), fixed-size arrays (`[a, b]`), and multi-value tuples (`a, b`).
   - **Target Parity**: Must work identically across **all 6 binding sites** — `match`, `is`, `let`/`var`, `for`, `fn` / Case-Function parameters, and closure parameters.
2. **Refutable Matching** (*may fail at runtime and branch — exhaustiveness or fallback checked*):
   - Enum variants (`Shape.Circle c`, `.Some(v)`), integer/bool literals & ranges (`1..10`, `1..=10`), byte-slice string patterns (`"/lots/${id: i64}"`), dynamic slices (`[head, ..tail]`), binary bitstrings (`#bits`), inline `#extract`, and `#match_expansion`.
   - **Target Parity**: Works across **all refutable sites** — `match`, `expr is Pat` (`if x is Pat`, `guard x is Pat else`), and **Case Functions** (closed-enum tag dispatch — see §3 for why arbitrary runtime value/string clauses stay in `match`/`#match_expansion` rather than cross-file overload resolution).
3. **Orthogonal Recursive Composition (One `Pat` Grammar, One `CheckPat` Pass)**:
   - Every pattern slot — inside enum payloads, struct fields, slice elements, `#bits` payloads, `#extract` outputs, **and interpolated string captures (`"${pat: ExtractorOrType}"`)** — accepts **any deeper pattern** recursively!
   - Examples that work automatically with zero special cases:
     - String → deeper struct/slice/range: `"/events/${Date { y: 2026, m, d }: parse_date}"`, `"/lots/${1..=100: i64}/bid"`, `"/path/${[head, ..rest]: split('/')}"`.
     - Struct / Slice / `#bits` → deeper string/struct/range: `Req { method: .POST, path: "/lots/${id: i64}/bid" }`, `["--port", "${p: 1024..=65535}", ..rest]`, `#bits(kind: u8 as FrameKind.Data, len: u16be, body: bytes(len) is "/rpc/${op}")`.
     - Nested Case-Function header destructuring: `fn render(Shape.Rect { origin: Point { x, y }, size: [w, h] })`.
     - Compiler simplicity win (`/ponytails`): one recursive `Pat` AST + one `CheckPat` lowering pass is *smaller* and cleaner than separate flat matchers, and enforces `linear`/`&`/BCE/Z3 uniformly at every depth.

---

## 2. Current-State Completeness Matrix (Sites × Pattern / DS Kinds)

Legend: **✅ Supported** · **🟡 Partial** · **⬜ Planned (Stage 32D / 34–35)** · **🚫 Intentionally Excluded (with Rationale)**

| Pattern / Data Structure | `match` | `is` (`if` / `guard`) | Case Functions (`fn f(E.V)`) | `fn` & Closure Params | `let` / `var` / Assign | `for` Loop Binders | Compiler Code & Notes |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| **Flat Enum Variant (`V`, `V x`, `V &x`, `.V(x)`)** | ✅ | ✅ | ✅ *(1..N enum args, `E.V` / `E.V&`)* | 🚫 *(refutable)* | 🚫 *(refutable; use `guard is`)* | 🚫 *(refutable)* | `ast.h`, `typecheck_flow.h`, `typecheck_calls.h`, `codegen_calls.h`; Case Fns use 1D/ND tag jump table (0 vtables). |
| **Multi-Value / Tuple (`a, b`)** | ✅ *(32D)* | ✅ *(32D)* | ✅ *(32D: 2+ enum args)* | ✅ *(multiple params)* | ✅ *(`let a, b = x, y` & P32A `a, b = x, y`)* | ✅ *(`for x, i in xs`)* | `parser.h`, `typecheck_pat.h`, `typecheck_calls.h`, `codegen_calls.h`; zero-alloc multi-scrutinee `match a, b` & unified 1D/ND Case-Fn jump tables. |
| **Int / Bool Literals & Ranges (`lo..hi`, `lo..=hi`)** | ✅ | ✅ | 🚫 *(use `match`)* | 🚫 *(refutable)* | 🚫 *(refutable)* | 🚫 *(refutable)* | Exhaustiveness & overlap checked (`ArmRange`, `RPat` `RP_INT`/`RP_BOOL`). |
| **Byte-Slice String Patterns (`StrPat`)** | ✅ *(32D O(1) trie + `gs_pm_le64`)* | ✅ *(inherits `match`)* | 🚫 *(use `match`)* | 🚫 *(refutable)* | 🚫 *(refutable)* | 🚫 *(refutable)* | `typecheck_flow.h`, `typecheck_pat.h`, `codegen_nodes.h`, `runtime.h`: O(1) length-switch + discriminating-byte prefix-trie + inline `gs_pm_le64`/`32`/`16`, `${name}`/`${_}`/typed `${id: i64}`/`${p: lo..=hi}`/`${ok: bool}`/`${pat: fn}`, `$${` escape, & compile-time shadowed-arm warnings (**2.55–2.91×** vs linear `if`/`==`). |
| **Arm Guards (`if cond`) & `#for`/`#if` Arms** | ✅ | 🟡 *(via `&& cond`)* | 🚫 *(not total tag table)* | 🚫 | 🚫 | 🚫 | `parser.h`; `#for` expands variants/arms at comptime; `if cond` + `RP_OR` preserve full scope isolation & `linear` checking. |
| **Struct & Anonymous Record (`S { a, b, .. }`, `.{ a, b }`)** | ✅ *(32D)* | ✅ *(32D)* | ✅ *(32D: `E.V { a, b }`)* | ✅ *(32D)* | ✅ *(32D: `let`/`var`, `=`, `.=`)* | ✅ *(32D: `for S { &x, y } in xs`)* | Irrefutable across all 6 sites (`PmEmitIrrefutable`); refutable (`S { a: 0, b }`, const globals, nested literals) in `match`/`is` only; `ispad` & `SAlias` handled cleanly. |
| **Newtype / Tuple Struct (`Kr(v)`)** | ✅ *(32D)* | ✅ *(32D)* | ✅ *(32D)* | ✅ *(32D)* | ✅ *(32D)* | ✅ *(32D)* | Single/multi positional `_0`/`_1` unwrap (irrefutable across all 6 sites) or nested refutable pattern in `match`/`is`. |
| **Nested & Composed Patterns (`Some(S { p: "/a/${[h, ..t]: split}" })`)** | ✅ *(32D)* | ✅ *(32D)* | ✅ *(32D: nested irrefutable payload)* | ✅ *(32D: nested irrefutable)* | ✅ *(32D: nested irrefutable)* | ✅ *(32D: nested irrefutable)* | One unified recursive `RPat` AST (`src/ast.h`) + `LowerRichMatch`/`PmEmitIrrefutable` (`src/typecheck_pat.h`) with full `byref`/linearity/BCE/TRE/Z3 (`EarlyBlock`+`HasLoopBreak`+`Summarize`) parity & O(1) 2-level Enum+`StrPat` specialization. |
| **Fixed-Size Array (`[a, b]`)** | ✅ *(32D)* | ✅ *(32D)* | ✅ *(32D)* | ✅ *(32D)* | ✅ *(32D)* | ✅ *(32D)* | Exact length statically known ⇒ irrefutable across all 6 sites (0 bounds checks). |
| **Dynamic Slice (`[a, "--f", v, ..rest]`)** | ✅ *(32D)* | ✅ *(32D)* | 🚫 *(refutable)* | 🚫 *(refutable)* | 🚫 *(refutable)* | 🚫 *(refutable)* | Length-checked once per arm; BCE/Z3 prove 0 element bounds checks; refutable in `let`/`fn`/`for` rejected at compile time. |
| **Binary / Bitstring (`#bits(...)`)** | ✅ *(32D)* | ✅ *(32D)* | 🚫 *(refutable)* | 🚫 *(refutable)* | 🚫 *(refutable)* | 🚫 *(refutable)* | Single bounds check + inline `u1..u64`/`i16..i64` `be`/`le` + dynamic `bytes(len)` + nested `is`/`==` sub-patterns + `..rest` (immutable per-step offset safe across `RP_OR`). |
| **Inline Comptime Extractors (`#extract`)** | ✅ *(32D)* | ✅ *(32D)* | 🚫 *(use `match`)* | 🚫 *(unless total)* | 🚫 *(unless total)* | 🚫 *(unless total)* | Zero-closure, zero-alloc inline unpack for `#extract fn f(x) -> A, B, bool` with full `linear`/BCE/Z3 visibility. |
| **Whole-Match Fusion (`#match_expansion`)** | ✅ *(32D)* | 🟡 *(single-arm)* | 🚫 | 🚫 | 🚫 | 🚫 | Jai `for_expansion`-style Stage-1 `match #expand(sc) { ... }` + `#body(i)` splicing arm bodies directly into emitted dispatch code. |
| **Relational DB Patterns (`GforkRecords` / `GforkColumns`)** | ✅ *(34C/35B `#query`)* | ✅ *(34C/35B)* | 🚫 | 🚫 | 🚫 | ✅ *(34C/35B)* | Pure-stdlib `#query` / `#view` + `egraph` pushdown → SwissTable/`soa`/`#gpu::kernel` + auto WAL read-set. |

---

## 3. Why Certain Combinations Are Intentionally Excluded (Design Clarity)

1. **No refutable patterns in bare `let` / `fn` params / `for`**: Bare `let [a, b] = dynamic_slice` or `let .Some(v) = opt` would silently introduce hidden runtime aborts. Gfork forces explicit handling via `guard x is Pat else { ... }`, `let v = expr ? { ... }`, or `match`.
2. **Case Functions stay closed-enum tag dispatch (not cross-file string/value pattern clauses)**:
   - Goose's Case Functions (`fn area(s: Shape.Circle)`) compile to a **direct O(1) tag jump table** with compile-time exhaustiveness across all variants of `Shape` (no vtables, no runtime clause ordering ambiguity across imports).
   - Allowing arbitrary runtime value/string/slice clauses scattered across files (Erlang/Haskell style) breaks O(1) whole-table prefix-trie fusion and makes clause precedence fragile across files. Those belong in a **central `match`** (or `#web::*` lowered into one central `match`).
   - **Parity we *do* add in Stage 32D**: (a) **irrefutable payload destructuring** directly in Case-Function & regular `fn` headers (`fn area(Shape.Rect { w, h }) = w * h`), and (b) **multi-argument Case-Function dispatch** (`fn collide(a: Shape.Circle, b: Shape.Rect)` → 2D tag table, matching `match a, b`!).

---

## 4. Current-State Capabilities & Planned Upgrades — Wins / Cost Ledger

| Capability | Status | 90/10 Tier | Wins | Cost |
| --- | --- | :---: | --- | --- |
| **ADT `match` + Case Functions (`fn f(E.V)`) + `expr is Pat`** | ✅ Live | **90%** | Zero-vtable exhaustive 1D & multi-arg ND tag dispatch, by-value & variable-mode `&` payload refs, `#for` arm expansion, full linearity/BCE/Z3 parity. | Unified 1D/ND `TryDispatch`/`EmitDispatch` actually *deleted* ~145 LOC of codegen duplication. |
| **32D Upgraded `StrPat` (Prefix-Trie + `gs_pm_le64` + `${id: T}` + `${_}`)** | ✅ Live *(32D)* | **90%** | Turns *every* string `match` (HTTP routes, CLI, headers, MIME, TLA+) into O(1) length-switch + discriminating-byte prefix-trie + inline `gs_pm_le64`/`32`/`16` (**18.9–20.7 ns/op** vs **48.4–57.3 ns/op** linear chain = **2.55–2.91×** faster, median **2.56×**, 0 allocs; dogfooded in `http::mime_for_ext` & `stdlib/platform/web.goose` retiring `dispatch.goose` route codegen); catches shadowed routes at compile time. | Keeps legacy `{ident}` alias cleanly alongside `${name}`/`${_}`/`${id: i64}`/`${p: lo..=hi}`/`${ok: bool}` & `$${` escape. |
| **32D Multi-Scrutinee `match a, b` & Multi-Arg Case Functions** | ✅ Live *(32D)* | **90%** | Central `match m, path` (with O(1) 2-level Enum+`StrPat` specialization) & 1:1 `@spec` `(state, event)` state machines + 2D/ND Case Functions (`fn combine(a: Tok.Num, b: Tok.Str)`) with zero tuple allocation & full `linear` parity. | Flat `tag0 * N1 + tag1` switch; pair/triple ambiguity checked statically. |
| **32D Struct / Newtype / Nested / Slice Patterns + 6-Site Irrefutable Parity** | ✅ Live *(32D)* | **90%** | One recursive `RPat` AST + `LowerRichMatch`/`PmEmitIrrefutable` across `match`, `is`, `let`/`var`, `for`, `fn`, Case Fns, and closures (`fn area(Shape.Rect { origin: Point { x, y }, size: [w, h] })`, `for Point { &x, y } in pts`, `["--bind", "${h}:${p: 1024..=65535}", ..rest]`), full Z3 `EarlyBlock`/`HasLoopBreak`/`Summarize` & BCE/TRE parity; `tree-sitter` 49/49 (generate 5.3× faster at 9.7s!) & `format.py` 100%. | ~1.5k LOC across AST/Parser/TC/Z3/CG (`src/typecheck_pat.h`); 0 new reserved keywords. |
| **32D Inline `#extract` + Jai-Style `#match_expansion` + `#bits`** | ✅ Live *(32D)* | **10%** (power DS) / **90%** (consumer) | Zero-overhead, zero-lambda pattern matching for *any* custom DS (`#extract` multi-return bool unpack, Stage-1 `match #expand(sc)` + `#body(i)` whole-match fusion, `#bits` single-bounds-check `u1..u64`/`i16..i64` `be`/`le` + `bytes(len)` binary frames). | Reuses Stage-1 `#insert #run` & `LowerRichMatch` inline lowering; 0 new reserved keywords. |
| **34C/35B Compiled Relational DB Queries (`GforkRecords` / `GforkColumns`)** | ✅ Live *(34C–43E)* | **90%** (DB apps) | Typed `#record`/`#view`/`#query` + unified `egraph` optimizer compiled directly to SwissTable/`soa`/`BitPackedSoA`/`#gpu::kernel` + automatic WAL watch read-set derivation. | Pure `stdlib/` metaprogram (0 extra compiler complexity). |
| **33C/35B GPU `#gpu::kernel` Branchless `match`/`#bits`, SMEM-DFA & `gpu::warp_ballot`** | ✅ Live *(35B/36C)* | **10%** (VRAM/GPU) | Branchless PTX `setp`/`selp` & GLSL/SPIR-V guarded `match`/`#bits` + `warp_ballot`/`warp_alloc_u32` compaction + zero-divergence `SharedTile` DFA (**60–96 GB/s** on VRAM `GforkColumns`, `gpu_bfs.goose`, & GPU VOPR). | Lives in `src/gpu_emit.h` + `stdlib/gpu.goose`; wins on VRAM-resident / high-compute workloads. |
