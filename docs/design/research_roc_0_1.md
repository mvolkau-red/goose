# Roc 0.1.0: what to take, what it says about our direction

Research note, 2026-12-01. Builds on [research_roc.md](research_roc.md) (local functions, captures,
`?`, `expect`, `pure fn`) and does not repeat it. Sources were read today: the
[release post](https://rtfeldman.com/roc-0.1.0), [rust-to-zig](https://rtfeldman.com/rust-to-zig),
[fp-vs-c](https://rtfeldman.com/fp-vs-c), and the langref Markdown in the Roc repo
(`docs/langref/*.md`, `design/lambda-set-specialization.md`, `src/backend/README.md`). One
check was compiled with `goose -o` (section 2.1). Nothing was timed.

## 0. Corrections to research_roc.md

- **Lambda sets were not dropped.** 0.1.0 lists "zero-heap-allocation lambdas" as a feature. The
  Zig compiler rebuilt lambda-set specialization from Ayaz Hafiz's `cor` prototype
  ([design doc](https://github.com/roc-lang/roc/blob/main/design/lambda-set-specialization.md):
  "By codegen time, a closure is a tagged union"). What was removed was the old Rust compiler,
  whose closure handling was "architectural across several compiler phases". The verdict in
  research_roc.md still stands: Goose does not need lambda sets because its function values
  never escape. The reason it gave, that Roc had given up on them, was wrong.
- **Morphic is gone. Perceus stays.** The tree has no Morphic code; the post says only that
  Morphic "informed" the work. In-place update comes from Perceus refcounts: an update happens
  in place when the count is 1 ([expressions](https://github.com/roc-lang/roc/blob/main/docs/langref/expressions.md#opportunistic-mutation)),
  and a new ARC pass on the low-level IR (`src/lir/arc_*.zig`) inserts the counts.
- **Abilities are gone.** Static dispatch replaced them, and it is more than UFCS: section 1.1.
- **Roc now has loops and mutable locals.** `var $x`, `for`, `while` and `break` are in the
  language. It moved toward imperative code where Goose already is.

## 1. What 0.1.0 decided, and the reason for each

| # | Decision | Why (Roc's words or the docs') |
|---|---|---|
| 1.1 | **Static dispatch is the only ad hoc polymorphism** ([langref](https://github.com/roc-lang/roc/blob/main/docs/langref/static-dispatch.md)). Methods live in a `.{ }` block on a nominal type. `x.m(a)` is `Type.m(x, a)`. `where [a.to_str : a -> Str]` constrains type variables, and it is inferred when a function has no annotation. Where aliases (`a.Showable`) name groups of constraints. Nothing is declared as "implementing" anything | "no runtime overhead"; dynamic dispatch is "unsupported by design" |
| 1.2 | **Well-known method names drive the syntax.** `+` calls `plus` and both operands must have one type. `==` calls `is_eq`; `for` calls `iter`; `Dict` calls `to_hash`; `dbg` calls `to_inspect` | The same-type rule is what lets `total + 1` infer the type of the literal |
| 1.3 | **Six derived methods** (`is_eq`, `to_hash`, `parser_for`, `encoder_for`, `map`, `map!`). Structural types get them automatically. A nominal type opts in with `is_eq : _` | For a nominal type "the right answer isn't always the structural one" (1/2 == 2/4) |
| 1.4 | **Literals convert at compile time.** `from_numeral`, `from_quote` and `from_interpolation` run during compilation, and returning `Err(msg)` becomes a compile error. Interpolation has two stages: the segments are checked at compile time, then a closure that cannot fail runs at run time (`Html` rejects `<script` and escapes `<`) | Literals from the source are checked at compile time; values from run time cannot fail |
| 1.5 | **Encoding is format × type, by static dispatch** ([parsers](https://github.com/roc-lang/roc/blob/main/docs/langref/parsers.md)). A format is a type with methods (`parse_str`, `parse_record_start`, `missing_field`). Each format owns its error type. A parser built as a top-level constant is assembled at compile time and reads directly into the value, with no tree | No allocation beyond the value itself. A shape the format does not support is a compile error |
| 1.6 | **Purity is in the type.** `->` is pure and `=>` is effectful, and there is no effect polymorphism. A `!` name suffix is enforced with a warning. A wrong purity annotation is an error now and is planned to become a warning ([functions](https://github.com/roc-lang/roc/blob/main/docs/langref/functions.md)) | You can see where the effects are, and pure code can run at compile time |
| 1.7 | **Compile-time evaluation is implicit and total for pure code.** Every top-level value is evaluated at compile time, and so is any expression that "could have been a top-level declaration". A crash during it is a compile error. File inputs are declared: `import "config.json" as config_text : Str` ([compile-time](https://github.com/roc-lang/roc/blob/main/docs/langref/compile-time.md)) | Effectful code never runs at compile time, so `roc check` cannot do I/O. That is a supply-chain guarantee |
| 1.8 | **The platform owns all I/O, the allocator and `main`** ([platforms](https://github.com/roc-lang/roc/blob/main/docs/langref/platforms.md)). The app compiles to a library and the host calls it. There is no FFI except what the platform exposes | Security ("no escape hatches"), ecosystem fit (no stdin-blocking package in a server), and per-domain allocation (an arena per request with a no-op `free`) |
| 1.9 | **Errors:** `Try(ok, err)` is a plain nominal tag union, and errors are open structural tags that `?` unions. `x ? Tag` / `? \|e\| …` remaps an error; `??` gives a default. `crash` is for bugs. Integer overflow crashes, and `plus_try`/`plus_wrap` are the alternatives ([errors](https://github.com/roc-lang/roc/blob/main/docs/langref/errors.md)) | "`?` and `??` compile to a single check of the tag", so an `Err` costs the same as an `Ok` |
| 1.10 | **Layout is exposed in the docs.** The discriminant goes after the payload and is 0, 1 or 2 bytes. Nominal and opaque wrappers cost nothing. Recursive unions are refcounted boxes. Tags are numbered alphabetically at the host boundary | So that performance can be predicted from the docs |
| 1.11 | **Fast builds first** (0.1.0 post): `roc check` takes 874 ms cold and 20.8 ms warm on 66k lines; `--opt=dev` 985 ms cold and 80 ms warm. A dev backend emits x86/aarch64 directly from the LIR; LLVM is used for `--opt=speed` only. **Dev builds do not monomorphize**: generics are compiled once over boxed values (`--specialize=no`, [types](https://github.com/roc-lang/roc/blob/main/docs/langref/types.md#performance)). The cache is per file, loaded with no parsing; the data uses 32-bit indices in SoA form; tests are cached when their inputs have not changed | "fast feedback loops"; cold and optimized builds were deliberately left slower |
| 1.12 | **Tooling:** top-level `expect` runs as a test, and an inline `expect` reports and continues. Code with type errors still runs until it reaches the error. Packages are URLs named by content hash, with size limits; `roc bump` derives the semver bump from an API diff; `roc glue` generates host types | Elm-style friendliness, and resistance to supply-chain attacks |
| 1.13 | **Roadmap (2027):** built-in property-based testing, effect simulation, a debugger, and "theorem-prover-inspired ways to verify programs" | — |

## 2. Fit with Goose

Legend: **have** = already there; **cheap** = library or sugar with no new semantics;
**lang** = a language change; **no** = does not fit.

### 2.1 Dispatch, derive, literals

- **1.1 Static dispatch: have, minus `where`.** Goose has UFCS (spec §7.1), overloads resolved
  statically, lookup in the namespace of `x`'s type, and case functions (§8.2). That is the same
  mechanism. Goose has no `where`: generics are checked only per instantiation and errors carry
  the call chain (§7.7). A `where` would add documentation and errors at the definition, not
  new power. **Skip** unless the language server needs it to complete members on `T`.
- **1.2 Operators via methods: lang, medium.** Goose has no user operators; ordering exists on
  numerics only (§4.5). `vec`/`mat`/`quat` and the planned fixed-point and units types want
  them. If this is ever done, copy Roc's same-type rule: it keeps literal adaptation (§7.7)
  intact.
- **1.3 Derived methods: cheap, already possible.** `const for <N, A> in fields<T>`
  ([const_for.md](const_for.md)) is Roc's derive mechanism written as library code. Verified
  today: `fn hash_fields<T>(v: T) -> u64 { var h: u64 = 0; const for <N, A> in fields<T> { h =
  hash_combine(h, hash(v.A)); } return h; }` plus a one-line opt-in `fn hash(k: key) -> u64 {
  hash_fields(k) }` compiles, and `dictionary<key, i64>` uses it. The stdlib does not use
  `const for` anywhere today, and stdlib.md tells users to write `hash` by hand. Structural
  `==` is already built in (§4.5). The one-line opt-in has the same shape as Roc's `to_hash : _`.
- **1.4 Literals checked at compile time: cheap through `#run`, sugar later.**
  `regex::compile(pattern)` aborts at run time on a malformed literal pattern. With `#run`, a
  generator can call `comptime.fail` and turn that into a compile error today. The general form
  would be: a call whose arguments are all literals, to a function marked as a literal checker,
  runs at compile time. That is a small language change once purity is checked (1.6). Roc's
  two-stage interpolation (check the template at compile time, escape the values at run time)
  is the right model for SQL, HTML and format strings.

### 2.2 Encoding and decoding

- **1.5: cheap, and the best item in this note.** `json`'s typed reader is written by hand,
  field by field (stdlib.md "Reading into your own types"). A generic
  `json::read<T>(r: Reader&) -> T` / `json::write<T>(out, v)` over `fields<T>` and
  `variants<E>` (the field name is `N`) is library code. For format × type, make the format a
  struct and pick its primitives by overload (`read_str(f: Json&, …)`,
  `read_str(f: Bin&, …)`). That is Roc's static dispatch in Goose terms. The binary image of
  [serialization.md](serialization.md) stays the zero-copy path, and this one covers text
  formats.
- What to copy exactly: each format owns its error type; `missing_field` is a format method;
  a shape the format does not support fails at specialization (a `const assert` in the
  generic); and no intermediate tree is built, which the `Reader` design already does.
- **Columns (multi_column.md, on the `dod` branch)** and
  zero-size fields: Roc has no SoA. Derived readers over a `columns struct` would read rows and
  push them, so `fields<T>` of a columns struct must yield the row fields. Check this when
  `dod` merges.

### 2.3 Purity, comptime, capabilities

- **1.6 Purity in the type: cheap as a checked `pure fn`** (research_roc.md change 6). The new
  point from 0.1.0 is that purity in Roc is not mainly a style rule. It is the single fact that
  three features rest on: compile-time evaluation, contracts calling functions, and the claim
  that no dependency can do I/O at compile time. In Goose these are three separate plans:
  `pure` calls in `ensures` (contracts roadmap item 5), capabilities for `#run` file reads
  (deficiencies, Comptime 7), and effect summaries (`ComputeEffects`). One `pure` check serves
  all three.
- **1.7 Implicit compile-time evaluation: needs a decision; see 3.2.** Goose has `let T = #run
  f()` (explicit, and the value must be flat). Roc's declared file imports (`import "x.json" as
  t : Str`) solve two of our open items with no capability system: the cache key is complete
  (Comptime 7), and comptime code reads nothing undeclared.
- **1.8 Platforms: lang if done fully; cheap as an audit.** In Goose any module can declare an
  `extern fn`, so there is FFI everywhere. Roc's guarantee costs us nothing as a report:
  `--audit` lists every `extern fn` and `trusted fn` the program reaches, by module (already
  wished for in deficiencies, Contracts 9). The capability plan
  ([research_linear_capability_types.md](research_linear_capability_types.md)) is the full
  version. Host-provided allocation does not apply: Goose's data stacks are the allocator.

### 2.4 Errors, layout, numbers

- **1.9 Errors:** `e?` on a nominal Result ADT, and `??` on optionals and Results, are
  **cheap** (parser sugar; `?` was proposed in research_roc.md). Open structural error unions
  (`[BadNumStr, Overflow]` inferred and merged) are **lang, large**: Goose ADTs are nominal
  and closed, and that keeps exhaustiveness and layout simple. **Skip** them. A multi-result
  `-> T, Err` plus `return from` covers the cases that Roc solves with unions.
- **Overflow:** Roc crashes on overflow by default, removes checks it can prove unneeded, and
  offers `_wrap`/`_try` methods. Goose wraps in release (§6.2), so contract proofs need an
  overflow-freedom goal (`modular` branch). That goal is the same query as Roc's removal of
  checks it can prove; we are building it already.
- **1.10 Layout:** **have** (spec App. C is normative and more detailed). Roc's "discriminant
  after the payload" matches our ADT padding rules closely enough that nothing needs doing.

### 2.5 Compile speed and tooling

- **1.11 Dev builds that do not monomorphize: no as stated, cheap as identical-code folding.**
  Goose checks each instantiation semantically (roots, writability, §7.7), so it cannot box.
  The code generator, however, could emit one C body for instantiations whose C is
  byte-identical after renaming. Roc's numbers support the lever that research_roc.md found:
  fewer C lines means a faster build (`cc` 11.8 s against 0.32 s for Goose itself). The dev
  backend has an equivalent here: the TinyCC JIT ([jit_backend.md](jit_backend.md)).
- **Test caching:** cheap. Upstream PR 455 (`goose test`) is the place for it. Key each test
  on a hash of its generated C.
- **Running code that has type errors: no.** It conflicts with whole-program checking and with
  the safety model (§9). The Elm-quality error message is the part to take, and Goose's call
  chains already do a lot of that.
- **`roc bump` (semver bump from an API diff): cheap** with the `comptime.decls` tables. Do it
  later, when packages exist ([packages.md](packages.md)).

## 3. Where Roc challenges the fork's direction

1. **Z3 at compile time against Roc's cheaper path.** Roc reaches its reliability claims
   through purity, compile-time evaluation, `expect` and (planned) property tests, and leaves
   proving for 2027. Our measured Z3 yield on ordinary code is low: 11 of 153 kept bounds
   checks for 9x the front-end time (`--z3-bounds`, off by default). The contract wins are on
   specs written as contracts (the outbox invariant, 0.29 s). **We may be wrong** to treat Z3
   as the main safety tool for ordinary code. The cheaper tool is contracts used as test
   oracles: `requires` filters generated inputs, and `ensures` is the oracle. Measure it before
   adding prover features (item 6).
2. **Three metaprogramming systems against one.** Goose has `const for` (derive),
   `#run`/`#insert` (TinyCC, text) and generics. Roc has one: pure code evaluated at compile
   time plus static dispatch. Our `#run` pays for a separate TinyCC program, a cache, a CPU
   limit, a `comptime-generated/` dump, and flat-data-only values. **We may be wrong** to grow
   `#run` (P3 typed bodies, a message loop) for jobs that `const for` plus pure functions
   already cover: serializers, hashes, tables. Keep `#run` for external specs (TLA+, schemas),
   where text generation is the point.
3. **Explicit `#run` against implicit compile-time evaluation.** research_metaprogramming.md
   §3.4 says not to copy implicit evaluation ("hidden cost"). Roc shows that it is safe when
   purity is checked: effectful code never runs, a crash is a compile error, and file inputs
   are declared. The hidden-cost objection stands, because Roc admits that the compiler can
   hang and that binaries grow. A middle path: a `const`/`let` global whose initializer is pure
   and constant is baked automatically, and anything else needs `#run`.
4. **Capabilities against plain purity for comptime I/O.** The plan is sealed capabilities for
   `#run` file reads. Roc gets the same guarantee from "comptime is pure" plus declared
   imports, with no new type machinery. **We may be over-building** for comptime. Capabilities
   still earn their place for run-time authority (which package may open sockets), and that is
   Roc's platform split.
5. **We may be under-investing in friendliness.** Roc spent its 0.1.0 budget on warm builds
   (20 ms) and error messages, not on top speed: it is 2.6-8.9% slower than C on deflate. The
   fork's reports lead with speed-ups. Its cold build is dominated by `cc` (11.8 s), and no
   warm-build number exists. For users, the warm edit-check loop is the number that matters.
6. **Where the fork is right and Roc is not:** no refcounts and no heap sharing (in-place
   update without counting), closed nominal ADTs (simpler exhaustiveness and ABI), contracts
   that a prover already checks (Roc only has it on the roadmap), and function values that
   never escape (no lambda-set inference to maintain, which cost Roc a rewrite).

## 4. Ranked actions, smallest first

1. **Derived `hash` in std (`hash_fields<T>`).** `fn hash<T>(v: T)` over `fields<T>` as the
   `dictionary` fallback when no `hash` overload exists, or as an opt-in one-liner. The check
   above compiles.
   - Measure: lines of hand-written `hash` removed in the repo; lookup ns against the
     hand-written version (it should be the same).
2. **`--audit`: externs and trusted code reached, by module.** This is Roc's no-FFI guarantee
   as a report, with no language change.
   - Measure: the list for the self-hosted compiler and the TLA+ checker; time added (it
     should be about 0).
3. **Declared comptime file inputs.** `#run` may read only files named in an `#import "x" as
   name` (or a `--comptime-read` list), and those enter the cache key. This closes Comptime 7
   without capabilities.
   - Measure: the cache-miss correctness test (edit an undeclared file, expect a compile
     error); `#run` hit time unchanged (8-12 ms).
4. **`json::read<T>` / `json::write<T>` over `fields<T>`/`variants<E>`, format as a type.**
   - Measure: ns per record against the hand-written `read_items`, which should be within
     10%; C lines per derived type; a malformed-input fuzz of 1M cases with no abort.
5. **`?`, `? Tag` and `??` sugar, plus a checked `pure fn`** (research_roc.md 6, made
   concrete). `pure` is the predicate that items 3 and 7 and contracts in `ensures` share.
   - Measure: lines removed from stdlib error paths; how many std functions infer as pure.
6. **Contracts as property tests.** `goose test --contracts-fuzz f` generates arguments
   filtered by `requires` and checks `ensures` (Roc's planned built-in PBT, fed by our
   clauses).
   - Measure: V2 mutant kill rate of fuzzing against Z3 on the 16-clause fixture and the
     stdlib clauses, plus CPU seconds for each. This decides challenge 3.1.
7. **Fold identical C bodies across instantiations** (Roc's dev-mode answer to
   monomorphization cost, in a form that fits Goose).
   - Measure first: the share of `main`'s 29.7k C lines that are byte-identical function
     bodies after renaming. Build only if that share is above about 15%; then measure `cc_s`
     in `bench/compile_cost.py`.
8. **Literal checkers at compile time** (`regex`, format strings, units). Start with `#run`
   plus `comptime.fail`; add sugar once `pure` exists.
   - Measure: run-time aborts on literal patterns in samples and tests that become compile
     errors.

## 5. What not to copy

- **Lambda-set inference, Perceus refcounts, boxed dev builds.** All three solve problems that
  Goose's value model does not have.
- **Open structural tag unions and row-polymorphic records.** They are powerful, but they cost
  inference, layout and exhaustiveness complexity, and errors as multiple results already work.
- **Hindley-Milner with optional annotations everywhere.** Goose's local inference plus
  per-instantiation checking gives better error locations for a systems language.
- **Running programs that have type errors.** It conflicts with the safety model.
- **A `!` naming rule.** A checked `pure` keyword says the same thing without renaming half the
  stdlib.
- **Operators on mixed types.** If operators come, they are same-type only, as Roc found.
- **"Any expression that could be top-level" evaluated implicitly.** Roc admits that it can
  hang the compiler and grow binaries. Bake only pure constant globals automatically.

Skipped and not checked: the Roc tutorial, `roc glue`, the `Iter` fusion limit (16 operations)
and the LSP. No Goose change was built. The section 2.1 check ran on the WSL
`goose-build-main` binary only.
