# Compile-time execution and compiler internals: a survey for Goose

2026-11-30. Sources were fetched today unless marked **[memory]**. Goose context:
[contracts_smt_comptime.md](contracts_smt_comptime.md) (phases 1-3 of `#run`/`#insert`),
`src/jit.h` (`CompileJit`/`RunJit`, `tcc_add_symbol`), `src/z3prove.h` (Z3 tier over the
specialized bodies). The Goose AST is a pointer graph (`struct Node` with `origin`, `src/ast.h`).

## 1. Language by language

### Jai
- **Staging.** `#run expr` runs at compile time, "in an interpreted bytecode mode"; a cycle between `#run`s is an error, `#run, stallable` waits on dependencies ([community wiki](https://github.com/Jai-Community/Jai-Community-Library/wiki/Metaprogramming)). The Way to Jai says the interpreter "loads dll's dynamically", yet also "you can't run FFI during a #run": the sources disagree ([26A](https://github.com/Ivo-Balbaert/The_Way_to_Jai/blob/main/book/26A_Metaprogramming.md)). Uses it lists: bake tables, `#run assert(...)`, house-style checks, contacting a build server. So I/O is allowed.
- **Re-entry.** `#insert "c := a + b;";` (string) or a `Code` value; `#insert,scope()` sees the macro scope; `#placeholder Var;` declares a name a metaprogram will supply (wiki). Generated strings are written to `.build/.added_strings_w2.jai` (26A), which is how errors in them are located.
- **AST.** `#code (a < b)` makes a `Code`; `compiler_get_nodes(code)` gives the tree, which can be edited and resubmitted (wiki, 26A).
- **Type-directed hooks.** `#modify { ... return bool, "msg"; }` runs at each polymorph resolution, can rewrite `$T` or reject it: `#modify { return Width >= Height, "Width of a Bitmap must be >= Height."; }` ([26B](https://github.com/Ivo-Balbaert/The_Way_to_Jai/blob/main/book/26B_Macros.md)). `add10 :: #bake_arguments add(a=10);` is compile-time currying into a new procedure ([22A](https://github.com/Ivo-Balbaert/The_Way_to_Jai/blob/main/book/22A_Polymorphic_procedures.md)).
- **Macros.** `#expand` procs are hygienic; a backtick (`` `a ``) reaches the caller's scope, `` `defer `` and `` `return `` act in the caller (26B).
- **Build metaprogram.** `compiler_create_workspace`, `compiler_begin_intercept(w)`, `add_build_file`, `while ... compiler_wait_for_message()`; kinds `.FILE .IMPORT .PHASE .TYPECHECKED .ERROR .DEBUG_DUMP .COMPLETE`; phases include `ALL_SOURCE_CODE_PARSED`, `TYPECHECKED_ALL_WE_CAN`, `ALL_TARGET_CODE_BUILT`, `PRE_WRITE_EXECUTABLE`; `add_build_string` adds code mid-build (wiki, [30B](https://github.com/Ivo-Balbaert/The_Way_to_Jai/blob/main/book/30B_Manipulating_the_build_process.md)). `Message_Typechecked` carries `declarations`, `structs`, and `all` with `subexpressions`; the MISRA example walks `Type_Info_Pointer` and calls `compiler_report(msg, make_location(decl))`, so user checks report like compiler errors (30B). TYPECHECKED messages repeat after code is injected, so a metaprogram must guard against defining a name twice ([Marchetti](https://teiolass.gitlab.io/posts/metaprogramming_cards_1)). Workspaces cannot see each other's namespaces (wiki). Full type info is also baked into the binary as `_type_table` (26A).

### Zig
- **Staging.** One language; `comptime` params/blocks force evaluation; generics are functions returning `type`: `fn List(comptime T: type) type { return struct { items: []T, len: usize }; }` ([langref](https://ziglang.org/documentation/master/)).
- **Reflection.** `@typeInfo(T)` (fields in source order). In current master `@Type` is gone, replaced by `@Int(signedness, bits)`, `@Struct(...)`, `@Pointer(...)` (langref, master). Bodies/AST are not exposed.
- **Limits.** Calling an extern at comptime is "comptime call of extern function"; default quota 1000 backward branches, raised by `@setEvalBranchQuota`; the doc admits unbounded comptime recursion can overflow the compiler stack. `inline for` unrolls so types can be loop values. The only file input is `@embedFile(path)`; `@compileLog` deliberately fails the build so logs are not left in (langref).
- **build.zig** is ordinary Zig declaring "a DAG of steps, which are independently and concurrently run", with code generation as a step and results in `.zig-cache` ([build system](https://ziglang.org/learn/build-system/)). I/O lives there, not in comptime.

### D
- **CTFE** is triggered wherever a value is required (enum/static init, template args, `static if`, `static foreach`, mixins, `__traits` args); no mutable globals, no asm, no non-portable casts; `__ctfe` selects a CTFE-safe path ([function spec](https://dlang.org/spec/function.html)). File input is `import("file")` with `-J` **[memory]**.
- **`__traits`**: `allMembers`, `getMember`, `getAttributes` (UDAs), `getOverloads`, `parameters`, `getFunctionAttributes`, `getLocation`, `getUnitTests`, `compiles`; symbols and signatures, never bodies ([traits](https://dlang.org/spec/traits.html)).
- **Re-entry** by strings: `enum s = "int y;"; mixin(s);` ([statements](https://dlang.org/spec/statement.html)). Template constraints `if (isIntegral!T)` **[memory]**. Errors in mixins point into the generated string, a known pain **[memory]**.

### Nim
- Macros take `untyped` (raw AST, no symbol lookup) or `typed` (already semchecked) `NimNode`s and return AST; semantic analysis runs again on the result; `bindSym` binds at definition site ([manual](https://nim-lang.org/docs/manual.html)).
- The VM forbids FFI, casts, and pointer types ("likely to be lifted over time") (manual). `staticRead(filename)` and `staticExec(command; input; cache)` exist ([system](https://nim-lang.org/docs/system.html)): I/O and process spawning at compile time, with an explicit cache key.
- Templates are hygienic by default; `gensym`/`inject`, `{.dirty.}` turns it off (manual).
- **Effects as capabilities:** `{.raises: [].}`, user-defined `{.tags: [ReadIOEffect].}`, `{.forbids: [...].}`, `{.effectsOf: f.}`, `func` = no side effects; inferred over the call graph, checked against annotations (manual). This is the closest existing thing to "capabilities as a checked library-defined vocabulary".

### Lean 4 / Idris 2
- Lean: parse, macro-expand, elaborate, kernel-check, compile, interleaved per command; the kernel re-checks elaborator output, so a buggy metaprogram cannot produce an unsound proof ([Lean reference](https://lean-lang.org/doc/reference/latest/Elaboration-and-Compilation/)). Extensions are interpreted unless precompiled (same page).
- The monad stack `CoreM` > `MetaM` > `TermElabM` > `TacticM`, plus `CommandElabM`; `MetaM` gives `inferType`, `whnf`, `isDefEq`: metaprograms call the type checker's own reduction and unification ([metaprogramming book](https://leanprover-community.github.io/lean4-metaprogramming-book/main/04_metam.html)).
- Idris 2 `Elaboration`: `check : TTImp -> m expected`, `quote`, `goal`, `getType`, `getCons`, `getReferredFns`, `declare : List Decl -> m ()`, `failAt : FC -> String -> m a`, and file access only through `readFile`/`writeFile` relative to a `LookupDir` (project or build dir), no general IO ([Language.Reflection](https://www.idris-lang.org/Idris2/base/source/Language.Reflection.html)). Elaborated terms are type-checked again ([Idris docs](https://docs.idris-lang.org/en/latest/elaboratorReflection/elabReflection.html)).

### Rust
- Proc macros get a `TokenStream` ("a far more stable interface"), are unhygienic, run with the compiler's stdin/files ("same security concerns that Cargo's build scripts have"), report by panic or `compile_error!`, and an infinite loop hangs the compiler ([reference](https://doc.rust-lang.org/reference/procedural-macros.html)).
- No types because expansion is interleaved with early name resolution and must finish into a complete AST before later phases ([rustc-dev-guide](https://rustc-dev-guide.rust-lang.org/macro-expansion.html)); typing needs the expanded crate. The chicken-and-egg is structural, not an oversight.
- Const eval: only `const fn`, no writes to statics, no pointer-to-address casts, overflow/OOB are errors in const contexts; const generic args cannot use outer generic params in expressions ([const eval](https://doc.rust-lang.org/reference/const_eval.html)).

### Scala 3
- `inline def` + one splice `${ impl('x) }`; `'{ ... }` quotes are `Expr[T]`; macros cannot be used in the file that defines them, and files calling not-yet-compiled macros are "suspended" ([macros](https://docs.scala-lang.org/scala3/guides/macros/macros.html)).
- `quotes.reflect` exposes typed trees (`Term`), `TypeRepr`, `Symbol`; `asExprOf[T]` re-checks; tree well-formedness is checked during expansion; advice: keep reflection internal, use `-Xcheck-macros` ([reflection](https://docs.scala-lang.org/scala3/guides/macros/reflection.html)). Errors: `report.errorAndAbort`.

### Others
- **Terra:** Lua stages Terra; `quote`/backtick and `[ ]` escapes; functions and types are Lua values; JIT on first call; quotes are hygienic, `symbol()` shares names deliberately ([Terra](https://terralang.org/getting-started.html)). The closest model to Goose+TinyCC: a host language holding typed native code as values.
- **Racket:** phase 0 run time, phase 1 expansion; module instances are distinct per phase; hygiene by scope sets on syntax objects ([Racket reference](https://docs.racket-lang.org/reference/syntax-model.html)). Phase separation is what makes compile-time state reproducible.
- **achavasse's Goose:** a call whose arguments are all constants is tried at compile time and falls back to a runtime call if it fails; `#if` is `#if` + `if constexpr`; jump count capped ([metaprogramming](https://chiselapp.com/user/achavasse/repository/goose/doc/tip/docs/metaprogramming.md)). Z3 verifies per function, `requires [ ... ] ensures [ @result > 0 ]`, refinement types `sint(32) where [@val>0]`, k-induction for loops ([verification](https://chiselapp.com/user/achavasse/repository/goose/doc/tip/docs/verification.md)).
- **Austral:** Free vs Linear universes, use exactly once, checked by counting uses per branch and forbidding consumption in loops; capabilities rooted in `RootCapability` passed to the entrypoint, cannot be duplicated, narrowed (Filesystem to Path), surrendered; "cannot be created from nothing" is the one rule the type system does not enforce ([spec](https://austral-lang.org/spec/spec.html)).
- **Vale:** region annotations `<a' ro>`, read-only regions, `pure` blocks, "planned features" ([regions](https://vale.dev/guide/regions)). **Hylo:** "access to a mutable value through exactly one binding at any given time", `inout` projections are not references ([bindings](https://docs.hylo-lang.org/language-tour/bindings)).
- **Regrets in general** (C3 author): meta code is "exponentially harder" to read, breaks renames and IDEs (types created by running code), syntax extension turns each codebase into a DSL; external generators are often simpler ([C3 blog](https://c3-lang.org/blog/the-downsides-of-compile-time-evaluation/)).

## 2. Comparison

| | Runs on | Sees | Re-entry | Hygiene | I/O |
|---|---|---|---|---|---|
| Jai | bytecode VM | Type_Info, Code nodes, typechecked decls (message loop) | string, Code | macros yes, strings no | yes |
| Zig | comptime interpreter | types (@typeInfo) | types/values only | n/a | @embedFile only |
| D | CTFE interpreter | symbols, signatures, UDAs | string mixin | no | import() only |
| Nim | VM | untyped/typed AST | AST | templates yes | staticRead/Exec |
| Lean/Idris | interpreter or compiled | full typed terms, unifier | terms, re-checked by kernel | yes | Idris: dir-scoped files |
| Rust | native dylib | tokens | tokens | no (proc) | unrestricted |
| Scala 3 | JVM | typed trees, types, symbols | typed quotes | quotes yes | unrestricted |
| Terra | Lua + LLVM JIT | types, functions as values | quotes | yes | Lua |

## 3. Recommendations for Goose

### 3.1 Phased API: flat, read-only, handle-based
TinyCC runs comptime code natively in the compiler's process, so a struct-of-pointers API would expose `Node*` layout and every compiler refactor would break metaprograms (Rust chose tokens for stability, [reference](https://doc.rust-lang.org/reference/procedural-macros.html)). Instead, inject a few host functions via `tcc_add_symbol` that return **integer handles and plain arrays of PODs**, built once per query from the `Ast`:

- **P1 (now, phase 1):** no compiler view. `goose_ct_emit(ptr,len)` + file read. Done in the design note.
- **P2: types and signatures.** `ct_types()` returns a table of rows `{id, kind, name, size, align, elem_type, field_first, field_count}`; `ct_fields`, `ct_funcs` (`{id, name, param_first, param_count, ret_type, flags(checkfree, inline, extern), requires_count, ensures_count, loc}`). This is Zig's `@typeInfo` + D's `__traits` and covers code generation from the program's own types (serializers, SoA, fuzz harness signatures). Notes/UDAs (Jai notes, D `getAttributes`) are cheap here and are the hook users want first.
- **P3: typed bodies as a node table.** Per specialization: `{id, kind, type, parent, first_child, next_sibling, origin_loc, sym}` in preorder, a struct-of-arrays dump of the post-typecheck, pre-codegen tree (Jai's `Message_Typechecked.all`). Read-only. Add call graph edges and `ComputeEffects` summaries (written vars) as separate tables: these are the "flow information" that linear checks need.
- **P4: message loop.** A metaprogram registered per build gets callbacks at fixed points: after parse, after typecheck of each specialization, before codegen (Jai's phases). Goose is whole-program and call-graph ordered (spec §10.1), so a single "all typechecked" callback plus a fixed-point rerun is enough; no per-declaration stalls.

**Re-entry: source text first, always.** It reuses the parser, the formatter, `--roundtrip`, LSP and `Node::origin`; Jai and D both run on strings. Add a source-map pragma (`#line "Spec.tla" 42`) so generated-code errors name the spec line; Jai's dump of added strings to a file is the minimum. Defer AST construction: it is Scala/Lean's luxury, needs hygiene machinery, and doubles the API. For hygiene of strings, give `ct_gensym("tmp")` and require generated top-level names to be declared (`#placeholder`-style), so collisions are an error, not a capture.

### 3.2 The five uses
- **(i) Checks to Z3.** Let a metaprogram attach clauses, not solver calls: `ct_add_requires(func_id, "x < n")` / `ct_add_ensures` / `ct_add_assert(node_id, "...")`, as source text parsed in the function's scope. They flow through the existing lowering (IfExpr tagged `contract`) and the existing three tiers, keeping rlimit determinism and the expected-list gate. Jai's `compiler_report(msg, loc)` is the model for plain errors. Never expose Z3 handles: the kernel argument from Lean ([reference](https://lean-lang.org/doc/reference/latest/Elaboration-and-Compilation/)) applies, generated claims must be re-checked by the trusted prover, not asserted by the metaprogram.
- **(ii) Type computation.** Start with Jai's `#modify` shape: a comptime function run at each monomorphization with the type arguments, which returns accept/reject + message, or replaced type args. Then Zig-style functions returning a type (as a source string or a type id). Toward dependent types: refinement types as contracts on values (`where [...]`, achavasse's design) are reachable with today's Z3 tier; full dependent types need a unifier exposed to metaprograms (Lean `MetaM`), which is a different compiler. Do not promise it.
- **(iii) Linear/capability checking as a library.** Feasible over P3: a linear checker is Austral's rule (count uses per path, no consumption inside loops of outer vars) over the node table + CFG ([spec](https://austral-lang.org/spec/spec.html)). Mark types with notes (`@linear`), check in the "all typechecked" callback, report via `compiler_report`. Capabilities need one thing a library cannot give: that a capability cannot be forged; Austral leaves that rule unenforced. Nim's `tags`/`forbids` effects ([manual](https://nim-lang.org/docs/manual.html)) are the cheaper first step: an effect set per function inferred over the call graph, which Goose already has via `ComputeEffects`.
- **(iv) Instrumentation.** Read-only bodies are not enough; the metaprogram needs **insertion points**, not rewriting: `ct_insert_before(node_id, "src")`, `ct_wrap_function(func_id, prologue, epilogue)`. Coverage = a counter per branch node; tracing = prologue per function; fuzz harness = generated `main` from P2 signatures + `requires` as the input filter. Keep these edits as a list applied before codegen, so they compose and stay deterministic.
- **(v) Specs to code.** Phase 1 already covers it; add the source map and the cache below.

### 3.3 Determinism, caching, I/O
- Make every compile-time input a recorded dependency: files read through the host `ct_read_file` (not `fopen`) are hashed; the `#run` result is cached under hash(comptime program C source, args, read files' contents, compiler version, queried-table version). Nim's `staticExec(..., cache)` makes the key explicit ([system](https://nim-lang.org/docs/system.html)); Zig's build DAG caches steps ([build](https://ziglang.org/learn/build-system/)).
- Rerun when any key part changes; a metaprogram that queried P3 tables depends on the whole typed program, so it reruns on any change. That is the price; keep spec-to-code (P1) out of it.
- Scope file access like Idris (`readFile : LookupDir -> path`, [Language.Reflection](https://www.idris-lang.org/Idris2/base/source/Language.Reflection.html)): reads under the project dir, writes only to the build dir, no network, no process spawn by default; `--comptime-unsafe` to lift. Native code inside the compiler cannot be sandboxed (Rust says as much); this is a determinism rule, not a security boundary. Say so in the docs.
- Bound execution: a wall-clock limit is non-deterministic, so count instead: a step counter inserted at loop back-edges in the comptime C (Zig's backward-branch quota), plus a host-side guard stack size. An abort already longjmps to a compile error.

### 3.4 What not to copy
- **Implicit compile-time evaluation** (achavasse: any constant-argument call is tried at compile time). Hidden cost and surprising behaviour; keep `#run` explicit.
- **Unhygienic token/string splicing without names checks** (Rust proc macros, D mixins): require `gensym` and declared outputs.
- **Exposing internal object layout** (Jai's `Code_Node` structs tie metaprograms to compiler versions **[memory: user reports of breakage between Jai betas]**); expose versioned tables.
- **Rewriting typechecked code** in place (Jai TYPECHECKED re-messages after injection; Marchetti). Allow insertions in a fixed phase only, and one rerun to a fixed point, with an iteration cap.
- **`@compileLog`-style output with no error** is fine to copy, inverted: Zig makes it fail the build so it is not left in.
- **Syntax-extending macros** (C3's DSL objection): no user syntax, only `#run`, `#insert`, notes.
- **Same-file definition restriction / suspension** (Scala): Goose compiles comptime code as a separate program, so keep comptime code in imported modules and say so; no suspension machinery.
- **Unbounded recursion crashing the compiler** (Zig admits it): run comptime on a guarded stack.

Skipped: Hylo `sink`/`set` conventions and Vale generational references were not on the fetched pages; D `import()` and template constraints, Jai `Code_Node` breakage are from memory.
