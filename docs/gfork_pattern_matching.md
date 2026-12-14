# Gfork Pattern Matching, Destructuring & Case-Function Dispatch Coverage

> **Status**: Authoritative living tracker through **Phase 32B** (`HEAD` synced with upstream `aardappel/goose` `a8de9df3`).
> **Standing Maintenance Rule**: Whenever any phase adds, optimizes, or changes pattern matching, destructuring, Case Functions, `#extract`, or `#match_expansion`, this document **must** be updated in the same commit.
> **Companion Guides**: [CLI Flags](gfork_cli_flags.md) · [Comptime](gfork_comptime.md) · [Verification & Formal](gfork_verification_and_formal.md) · [Master Benchmarks](benchmarks.md) · [Unified Pattern Matching Research](design/research_unified_zero_overhead_pattern_matching.md)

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
| **Flat Enum Variant (`V`, `V x`, `V &x`, `.V(x)`)** | ✅ | ✅ | ✅ *(1 arg, `E.V` / `E.V&`)* | 🚫 *(refutable)* | 🚫 *(refutable; use `guard is`)* | 🚫 *(refutable)* | `ast.h:536`, `typecheck_flow.h`, `reference.md §8.2`; Case Fns use tag jump table (0 vtable). |
| **Multi-Value / Tuple (`a, b`)** | ⬜ *(32D)* | ⬜ *(32D)* | ⬜ *(32D: 2+ enum args)* | ✅ *(multiple params)* | ✅ *(`let a, b = x, y` & P32A `a, b = x, y`)* | ✅ *(`for x, i in xs`)* | `parser.h:2716`, `parser.h:4654`; 32D adds `match a, b` & multi-arg Case Fns. |
| **Int / Bool Literals & Ranges (`lo..hi`, `lo..=hi`)** | ✅ | ✅ | 🚫 *(use `match`)* | 🚫 *(refutable)* | 🚫 *(refutable)* | 🚫 *(refutable)* | Exhaustiveness & overlap checked (`ArmRange`, `ast.h:558`). |
| **Byte-Slice String Patterns (`StrPat`)** | 🟡 *(linear `memcmp`, `{name}`, no `_`/typed)* | 🟡 *(inherits `match`)* | 🚫 *(use `match`)* | 🚫 *(refutable)* | 🚫 *(refutable)* | 🚫 *(refutable)* | `ast.h:564`, `typecheck_flow.h:2646`, `codegen_nodes.h:665`. **32D** upgrades to O(1) length-switch + prefix-trie + `load_le64`, `${name}`/`${_}`/typed `${id: i64}` + overlap warnings! |
| **Arm Guards (`if cond`) & `#for`/`#if` Arms** | ✅ | 🟡 *(via `&& cond`)* | 🚫 *(not total tag table)* | 🚫 | 🚫 | 🚫 | `parser.h:3436-3442`; `#for` expands variants/arms at comptime. |
| **Struct & Anonymous Record (`S { a, b, .. }`, `.{ a, b }`)** | ⬜ *(32D)* | ⬜ *(32D)* | ⬜ *(32D: `E.V { a, b }`)* | ⬜ *(32D)* | ⬜ *(32D)* | ⬜ *(32D)* | Irrefutable when fields have no literal sub-patterns; refutable (`S { a: 0, b }`) in `match`/`is` only. |
| **Newtype / Tuple Struct (`Kr(v)`)** | ⬜ *(32D)* | ⬜ *(32D)* | ⬜ *(32D)* | ⬜ *(32D)* | ⬜ *(32D)* | ⬜ *(32D)* | Single-field unwrap (irrefutable) or nested literal check (refutable in `match`/`is`). |
| **Nested & Composed Patterns (`Some(S { p: "/a/${[h, ..t]: split('/')}" })`)** | ⬜ *(32D)* | ⬜ *(32D)* | ⬜ *(32D: nested irrefutable payload)* | ⬜ *(32D: nested irrefutable)* | ⬜ *(32D: nested irrefutable)* | ⬜ *(32D: nested irrefutable)* | One unified recursive `Pat` AST + `CheckPat` pass: arbitrary nesting across enums, structs, slices, `StrPat` `${pat: Extractor}`, `#bits`, and `#extract` with full `byref`/linearity/BCE/Z3 parity. |
| **Fixed-Size Array (`[a, b]`)** | ⬜ *(32D)* | ⬜ *(32D)* | ⬜ *(32D)* | ⬜ *(32D)* | ⬜ *(32D)* | ⬜ *(32D)* | Exact length statically known ⇒ irrefutable across all 6 sites (0 bounds checks). |
| **Dynamic Slice (`[a, "--f", v, ..rest]`)** | ⬜ *(32D)* | ⬜ *(32D)* | 🚫 *(refutable)* | 🚫 *(refutable)* | 🚫 *(refutable)* | 🚫 *(refutable)* | Length-checked once per arm; BCE/Z3 prove 0 element bounds checks. |
| **Binary / Bitstring (`#bits(...)`)** | ⬜ *(32D)* | ⬜ *(32D)* | 🚫 *(refutable)* | 🚫 *(refutable)* | 🚫 *(refutable)* | 🚫 *(refutable)* | Lowers to single bounds check + `load_be16`/`load_le64` bitmask ops (WAL, HTTP/2, Zstd, ELF). |
| **Inline Comptime Extractors (`#extract`)** | ⬜ *(32D)* | ⬜ *(32D)* | 🚫 *(use `match`)* | 🚫 *(unless total)* | 🚫 *(unless total)* | 🚫 *(unless total)* | Zero-closure, zero-alloc inline unpack for `sealed struct`, parsers (`http::seg`, `dec_i64`), `dictionary`, `json`. |
| **Whole-Match Fusion (`#match_expansion`)** | ⬜ *(32D)* | ⬜ *(single-arm)* | 🚫 | 🚫 | 🚫 | 🚫 | Jai `for_expansion`-style Stage-1 expansion compiling all arms into one Trie/DFA/SwissTable/index probe. |
| **Relational DB Patterns (`GforkRecords` / `GforkColumns`)** | ⬜ *(34C/35B)* | ⬜ *(34C/35B)* | 🚫 | 🚫 | 🚫 | ⬜ *(34C/35B)* | Pure-stdlib `#match_expansion` (Eve/Datalog joins → SwissTable/`soa`/`#gpu::kernel` + auto WAL read-set). |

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
| **ADT `match` + Case Functions (`fn f(E.V)`) + `expr is Pat`** | ✅ Live | **90%** | Zero-vtable exhaustive tag dispatch, by-value & variable-mode `&` payload refs, `#for` arm expansion, full linearity/BCE/Z3 parity. | Currently 1-level & 1-enum-arg only; Case Fn payload requires `s.field` instead of header destructuring. |
| **Current `StrPat` (`match s { "/a/{x}" => ... }`)** | 🟡 Live (upgrade in 32D) | **90%** | Zero-copy slice captures built into the language today. | Currently emits linear O(N) `memcmp` chain; `{x}` crosses `/`; no `_` or typed captures; `{x}` diverges from `$` interpolation sigil. |
| **32D Upgraded `StrPat` (Prefix-Trie + `load_le64` + `${id: T}` + `${_}`)** | ⬜ Stage 32D | **90%** | Turns *every* string `match` (routes, CLI, headers, MIME, TLA+) into O(1) word-compare dispatch; eliminates `dispatch.goose` route codegen duplication; catches shadowed routes at compile time. | ~200 LOC in `typecheck_flow.h` + `codegen_nodes.h`; keeps `{name}` alias temporarily only if needed by existing tests (migrate cleanly). |
| **32D Multi-Scrutinee `match a, b` & Multi-Arg Case Functions** | ⬜ Stage 32D | **90%** | Central `match r.method(), r.path()` routing & 1:1 `@spec` `(state, event)` state machines with zero tuple allocation. | ~120 LOC in `parser.h`, `typecheck_flow.h`, `codegen_nodes.h`. |
| **32D Struct / Newtype / Nested / Slice Patterns + 6-Site Irrefutable Parity** | ⬜ Stage 32D | **90%** | Clean destructuring in `match`, `is`, `let`, `for`, `fn`, Case Fns, and closures (`fn area(Shape.Rect { w, h }) = w * h`, `[cmd, "--flag", val, ..rest]`); BCE elides slice checks. | ~300 LOC across AST/TC/CG + `tree-sitter` + `format.py`. |
| **32D Inline `#extract` + Jai-Style `#match_expansion` + `#bits`** | ⬜ Stage 32D | **10%** (power DS) / **90%** (consumer) | Zero-overhead, zero-lambda pattern matching for *any* custom DS (`sealed struct`, `dictionary`, `json`, `regex`, binary WAL/HTTP2/Zstd frames) with whole-`match` fusion. | ~250 LOC reusing Stage-1 `#insert #run` + `TypeCheck` inline lowering; 0 new reserved keywords. |
| **34C/35B Compiled Relational DB Patterns (`GforkRecords` / `GforkColumns`)** | ⬜ Phase 34C/35B | **90%** (DB apps) | Eve/Datalog-style joins compiled directly to SwissTable/`soa`/`#gpu::kernel` + automatic WAL watch read-set derivation for Datastar `UI = f(state)`. | Pure `stdlib/` library over `#match_expansion` (0 extra compiler complexity). |
| **33C/35B GPU `#gpu::kernel` Branchless `match`/`#bits`, SMEM-DFA & `gpu::warp_ballot`** | ⬜ Phase 33C/35B | **10%** (VRAM/GPU) | Branchless PTX `setp`/`selp` `match`/`#bits` + 1-atomic/warp `vote.ballot.sync.b32` compaction + zero-divergence `SharedTile` DFA (**60–90 GB/s** on VRAM `GforkColumns`, faster `gpu_bfs.goose` & GPU VOPR). | ~110 LOC in `src/gpu_emit.h` + `stdlib/gpu.goose`; wins only on VRAM-resident / high-compute / tiny-readback workloads (small host-RAM scans stay on CPU AVX2). |
