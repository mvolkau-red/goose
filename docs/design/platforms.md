# Platforms: One Comptime Mechanism for Scripts, Servers, Tests, Simulation and Builds

Status: design, 2026-12-09. Replaces the "script SDK + `--script` prelude" proposal of
[research_dx_usability_hotreload_effects_scripting.md](research_dx_usability_hotreload_effects_scripting.md)
section 6, and is the spine of Phases 23-24 in
[followup_plan_phases22_plus.md](followup_plan_phases22_plus.md).

## 1. The problem, and why not an SDK

A 10-line Python ops script is 28 lines of Goose today. The DX report counted where the lines go:
imports (5), `fn main` (2), out-parameter buffers and `run3`-style arity helpers, newline-packed
directory listings, and `print("a ", x, " b")` argument lists. Its answer was a `stdlib/script.goose`
SDK: aliases (`Str`, `StrBuf`), returning wrappers (`read`, `join`, `sh`) and a `--script` mode that
injects `import script;` and wraps a `main`.

That answer is a one-off, and it forks the API. Every helper in it exists already in `os`, `fs` and
`proc` in another shape, so a script and a program would do the same thing two ways, and nothing it
adds helps a server, a test or a build. The useful parts are general, and each belongs elsewhere:

| What the script needs | Where it goes instead | Who else gains |
| --- | --- | --- |
| no `fn main`, imports done for it | the **platform** (`#platform script;`), a comptime metaprogram (section 2) | servers, tests, simulation, builds: each is a platform |
| `"x = ${x}"` instead of `print("x = ", x)` | **interpolation in ordinary string literals** (section 4) | all code: `abort`, `format`, `str`, logs |
| `sh"goose check ${p}"` | a **single-line tagged literal** in `proc` (section 5), on the existing tag machinery | any program that runs a process; `html"..."`, `regex"..."` on one line |
| `read(path)`, `join(a, b)`, `run(argv) -> Out` | **returning overloads** of `os`/`fs`/`proc` (NRVO, no copy), `proc::spawn` | `tools/tla`, `build`, tests, Fourneau |
| `import std, os, fs;` on one line | **comma-separated imports** | every file |

So the "SDK" dissolves into four general features and a 40-line platform module.

## 2. `#platform name(params);`

A platform is an ordinary module (in `stdlib/platform/` or a package) that may define any of three
comptime hooks. The root file names it once, before its declarations:

```goose
#platform script;                         // stdlib/platform/script.goose
#platform web(port = 8080, workers = 4);  // parameters: a struct literal of web::Params
```

The directive is sugar over machinery that exists (goose_spec.md 11.4), so it adds no new kind of
compile-time execution:

| Hook (in the platform module) | Runs | Desugars to | Typical use |
| --- | --- | --- | --- |
| `fn prelude(p: Params)` | at the directive | `#insert #run name::prelude(name::Params { ... });` | `emit("import std, os, fs, proc;\n")`, namespace aliases |
| `fn entry(p: Params)` | after the root file is parsed | `#insert #run name::entry(...);` at the end of the root file, so `comptime.decls()` sees every declaration | emit `fn main()`: wrap the top-level statements, collect `@note("route")` handlers or `test_*` functions |
| `fn check(p: Params)` | after typechecking | `#check #run name::check(...);` | policy: `checks::forbid_effects`, `checks::forbid_blocking_in_handlers`, `checks::must_use` |
| `fn entry_test`, `fn entry_sim` | instead of `entry`, under `goose test` / `goose sim` | as `entry` | the same app under the test runner or the deterministic simulator |

- **Parameters** are a struct of the platform (`struct Params { port: i64 = 8080 }`), so they are
  typed and have defaults, as Jai's module parameters (`#import "Basic"(MEMORY_DEBUGGER=true)`) and
  .NET's `#:property` are. The directive's `(port = 8080)` is the literal's field list.
- **One per program, in the root file.** A `#platform` in an imported file is an error, as
  declaring a package there is (11.1). Composition is by the extra entries (`entry_test`,
  `entry_sim`), not by stacking platforms: a web app under `goose test` is the web platform's test
  entry, which knows how to start the server in-process.
- **Where a platform is found** (decided 2026-12-09): `#platform web` resolves as an import does
  (spec 11.1), in a `platform/` subdirectory: the program's own `platform/web.goose` first, then a
  declared package `web` (its entry module defines the hooks), then the standard library's
  `stdlib/platform/web.goose`. The file declares `namespace web;`, so hooks are `web::entry` and
  parameters `web::Params`. A program can therefore override or fork a standard platform by
  copying it into its own `platform/`.
- **Without `#platform`** nothing changes. A root file with top-level statements and no platform
  gets the default entry (section 3).
- The platform's runtime part is imported as any module (`import script;` comes with the
  directive), and its code is audited as any code is. A strict platform's `check` hook enforces the
  Roc boundary ("only the platform reaches `extern`") with the `EffectRow` table
  `checks::forbid_effects` already reads, instead of a separate `--audit-policy` file.

### Why a directive, and why `#platform script` rather than `#script` or `#platform,script`

- `#script` alone is the one-off this design avoids: the next request would be `#server`, `#test`.
- In Jai, `#directive,modifier` changes *how* a directive works (`#import,file`, `#import,dir`,
  `#run,stallable`); the module is the argument (`#import "Basic"`). A platform is a module, so
  `#platform script` follows Jai's convention, and parameters follow Jai's module parameters. A
  comma modifier is still the right spelling for a variant of the directive itself, should one be
  needed (`#platform,strict web` instead of a `strict` field); none is needed yet.
- The `#` keeps Goose's rule that compile-time work is visible where it happens: the reader sees
  that this line runs a metaprogram. `--dump` shows the emitted prelude and `main`.

### Prior art, and where this differs

| | Roc | Jai | .NET 10 file apps | Goose platform |
| --- | --- | --- | --- | --- |
| choose | `app [main!] { pf: platform "..." }` | `#run build()` metaprogram, module params | `#:sdk Microsoft.NET.Sdk.Web` | `#platform web(port = 8080)` |
| entry | platform fixes `main!`'s type | `main` | top-level statements | `entry` hook emits `main`; top-level statements allowed |
| effects | only through the platform (no FFI in apps) | anything | anything | anything, unless the platform's `check` forbids it |
| host | separate language, app is a library | the program | the runtime | the same program: the platform is Goose code |

Goose takes Roc's *boundary* (the platform owns I/O and `main`, swappable for a simulator) without
its *host split* (there is no second language and no library boundary, so no FFI cost and no
hot path behind a call). It takes Jai's metaprogram and parameters, and .NET's single-file form.

## 3. Top-level statements (no `fn main`)

In the **root file only**, and only when it declares no `fn main`, statements may appear at top
level, among the declarations. They form the body of the program's entry, in source order:

```goose
#platform script;

let t0 = clock();
var fails = 0;
fs::each_file("samples", "*.goose") { p =>
    let r = sh"goose check ${p}".run();
    if r.code != 0 { fails += 1; eprint("FAIL ${p}: ${r.err}"); }
}
print("checked in ${clock() - t0} s, ${fails} failed");
if fails > 0 { return 1; }
```

That is the DX report's 28-line example in 10 lines, the Python version's count, with no new API
in a script module. (`fs::each_file` is the trailing-block form of the existing `fs::glob`, one of
the returning/iterating overloads of Phase 22; `eprint` is section 4.)

Rules, chosen so that nothing existing changes meaning:
- **`let` and `var` at the top level of such a file are locals of the entry**, initialized when the
  statements reach them (as C# top-level statements make them locals of `Main`). Anything else
  would run a `let x = sh"...".out()` before the `print` above it, since globals initialize before
  `main`. `const` declarations stay global (static data, usable in sizes).
- **Functions are not closures over them.** A top-level `fn` of the file is a global function as
  always; naming a script local in it is an error that says so ("`fails` is a local of the
  top-level statements: pass it, or declare the function inside a block"). Goose's nested functions
  (7.5) are the way to capture, as in any function body.
- **A file with `fn main` and top-level statements is an error.** Library files never have them,
  so importing a script's helpers stays possible through a module, as today.
- **`return n;` at top level sets the exit code** (decided 2026-12-09, as C#): `return;` and
  falling off the end are 0. The statements compile into `fn __top() -> i64, bool`: `return n` is
  `return n, true`, the end is `return 0, true`, and a failing `?` (`parse_int(a)?`) returns its
  failure, which the entry turns into exit code 1. The **default entry** (no platform) is
  `fn main() { let code, ok = __top(); exit(if ok { code } else { 1 }); }`. A platform's `entry` may
  call `__top` differently (timing, a summary line, a seed loop under simulation). `exit(n)` still
  works anywhere; `return` is the structured form, so `defer`s at top level run.
- **`?` and `??` at top level**: the one rule of the next subsection, with the exit code as the
  top level's "error": `?` leaves (the script ends), `??` stays (a value, the script goes on).
- `args` is not injected by the compiler; `os::args()` is there, and the script platform's prelude
  can emit `let args = args();` as the first statement. Platforms decide what is ambient.

Locals instead of globals are also the faster choice: they live on the stack frame of the entry,
and BCE and the inliner treat them as any function's locals.

### One rule: `??` is a value, `?` leaves (decided 2026-12-09)

Which to use is decided by one question: does the code go on after a failure?

- **`a ?? d` only supplies a value** and the code goes on. `d` must not leave: a `return`, `break`,
  `continue` or a diverging call (`exit`, `abort`) on the right of `??` is a warning that names the
  `?` form (`?? exit(66)` compiles today, because `exit` is a builtin call that never returns; it
  becomes "write `? exit(66)`").
- **`a ? ...` is every way of leaving on a failure.** What follows `?` says how:

| Form | In a function | At top level (the "error" is the exit code) |
| --- | --- | --- |
| `f()?` | returns the failure unchanged (`false`, or the same `E`) | prints the error, exits 1 |
| `f() ? X` | returns `X` as the error (`? Missing`, `? BadPort` wraps the inner error) | exits with `X` (`? 66`) |
| `f() ? { e => expr }` | returns `expr` as the error, computed from `e` | exits with `expr` (`{ e => eprint("${e}"); 66 }`) |
| `f() ? return x` | returns `x`, any results (also in a function with no failure shape: `-> i64`) | same as `? x`; `defer`s run |
| `f() ? break` / `? continue` | leaves or skips the loop iteration | same |
| `f() ? exit(y)` / `? abort(msg)` | ends the process (an `X` that never returns: no special case) | same |

Grammar: `?` is a postfix operator today, and after `e?` only `.`, `[`, `as` and binary operators
may follow (`f()?.len`, `f()? - 1` keep their meaning). The new forms start where nothing is legal
today: a name, a literal, `(`, `{`, `return`, `break` or `continue` right after the `?`. A
negative code needs parentheses (`? (-1)`), since `? - 1` is subtraction. Inside an `if` or `while`
condition, a `? { ... }` needs parentheses, as a trailing block does.

**A failure is never dropped silently** (decided 2026-12-09). Today `parse_int(s);` as a statement
compiles and drops both the value and the failure; measured on `fork`, a function went on and
returned `0, true` after a failed parse. `checks::must_use` catches this only for functions marked
`@must_use`, and none of the `-> T, bool` calls are. So a call whose results end in a failure (the
shapes `?` accepts: `-> T, bool`, and `-> T, E` with `E.Ok`) used as a bare statement is a
compiler warning, by default, naming the two ways out:
- `f(1)?;` (or any `?` form): leave on failure, the value is not needed;
- `let _ = f(1);`: drop the failure on purpose, visibly (the form the standard library already uses,
  `let _ = write_file(...)`).

(`f(1) ?? v;` would silence it with a value nobody reads, so the warning does not suggest it.)

A single `-> bool` result is not covered: it is as often a predicate (`contains`, `is_tty`) as a
success flag, and `@must_use` stays the way to mark the latter. The warning reuses the discarded-call
information `checks::must_use` already reads (`CallEdgeRow.discarded`) and runs in the typechecker, so
it needs no `#check`; `goose fix --codemod` can add the `let _ =` to existing code, after counting the
hits in the repository.

Whitespace means nothing here, as everywhere in Goose outside a tag touching its string:
`f(1)? 66` and `f(1) ? 66` are the same. `goose format` writes plain propagation tight (`f(1)?`)
and every continuing form spaced (`f(1) ? 66`, `f(1) ? return x`), so the two read differently. One
side effect: a forgotten `;` after `let x = f(1)?` makes the next line the mapped value instead of a
syntax error; it still fails to typecheck, and that error should say "missing `;` after the `?` on
the line before?" when the operand starts on a new line.

### Errors with a value: `? Variant` and `? { e => ... }` (Roc's error mapping)

Roc's `x ? Tag` and `x ? |e| ...` remap an error while propagating it. Goose cannot do that today:
`?` and `??` (spec 6.7) work only on a call returning `-> T, bool`, so a failure carries no value
to map. Proposed (Phase 23), on Goose's own convention that the error is a function's last result,
with nominal enums instead of Roc's open, inferred tag unions (rejected in research_roc_0_1.md 1.9):

- **A third failure shape: `-> T, E`** where `E` is an enum with a variant named `Ok`. The call
  failed when its last result is not `E.Ok`: one tag compare, as Roc's single check. No `Result`
  type is added, the value result stays a plain result (so a `u8[>..]` is still built in place by
  NRVO), and `-> T, bool` keeps working unchanged.
- **`e?`** on that shape returns the same error unchanged (the enclosing function returns
  `default<R>()` for its other results and that `E` value), so the enclosing function must have the
  same `E` last.
- **`e ? Variant`** maps: the enclosing function returns `Outer.Variant`. When the variant has one
  field of the inner error's type, the inner error goes into it (Roc's `? Tag` wrapping), else it is
  dropped (and from a `-> T, bool` call there is nothing to keep).
- **`e ? { err => expr }`** maps with a block, Goose's trailing-block syntax for Roc's `|e| ...`:
  `expr` is the outer error. It may also `return`, as any block in a function body.
- **`??` is unchanged**: a value, never an exit (the rule above).
- As today, it is parser sugar: `{ let v, err = e; if err != E.Ok { return default<R>()..., map(err); } v }`,
  with no run-time cost beyond the compare. As for trailing blocks, an `if` condition needs
  parentheses around a `? { ... }`.

```goose
enum LoadErr { Ok, Missing, BadPort { cause: ParseErr }, BadLine { line: i64 } }

fn load(path: const u8[:]) -> Config, LoadErr {
    let text = read_file(path) ? Missing;                  // -> T, bool: nothing to keep
    let port = parse_port(field(text, "port")) ? BadPort;  // -> T, ParseErr: wrapped as cause
    let host = field_at(text, 2) ? { e => BadLine { line: 2 } };
    return Config { port: port, host: host }, Ok;
}
```

**Variant names without the enum's name, where the type is known** (proposed with the above). `match`
already does it: an arm names `Missing`, not `LoadErr.Missing`, because the scrutinee's type says
which enum (spec 8.1). The same rule applies wherever an expression has an *expected type* that is
an enum, which the typechecker already knows for construction (spec 4.2):
- the right side of a typed `let`, an assignment, a field or element initializer;
- an argument, against its parameter's type;
- each value of a `return`, against that result's type (`return cfg, Ok`);
- the mapped side of `? Variant` / `? { e => ... }`, against the enclosing function's last result;
- the other operand of `==`/`!=` with an enum value (`if err == Missing`), and a `match` arm (today).

A bare name that the scope does not resolve is then looked up among the variants of the expected
type, with or without a payload literal (`BadLine { line: 2 }`). A name that is both a variant there
and something in scope (a local, a global, a function) is an error asking for `LoadErr.Missing`, so
adding a global never changes what a line means. Without an expected type (`let e = Missing;`) it
stays an unknown identifier. This is Swift's `.missing` and Zig's `.missing` without the dot, which
Goose's `match` arms already spell without one.

Why not `-> Config, using LoadErr` or `LoadErr.*`: both bring the variant names into the whole
body as names. They are a new keyword or a new form in a type position, they shadow (or are
shadowed by) locals and functions named `Ok` anywhere in the body, and they help only the one enum
named in the signature, not `set_mode(Fast)` or `state = Idle`. The expected type already says
which enum a name belongs to, at exactly the places it is needed. Cost: identifier resolution takes
the expected type where `typecheck` already passes it down (about 100 lines), no syntax.

**At top level**, the outer "error type" is the exit code, which makes the rule uniform:
- `load(p)?` prints `error: <file>:<line>: <the error, by format>` on stderr and ends with 1;
- `load(p) ? { e => eprint("cannot load ${p}: ${e}"); 66 }` ends with 66 (the block's value is the
  code);
- `load(p) ? 66` is the short form;
- `?? value` goes on, as everywhere.

A platform may print differently through its `entry` hook (the `web` platform answers 500 with the
error in dev builds, the `test` platform fails the test and shows it).

## 4. Interpolation in ordinary string literals

`"text ${expr} text"`, in any single-line string literal, holds an expression. `$${` writes `${`.
Raw strings (`"""..."""` without a tag) stay raw.

**Checked and compiled now, rendered when used** (decided 2026-12-09). An interpolated literal is a
lazy value, `Interp<A>`: the static segments (static data) and the hole values, held in the same
synthesized struct `__gs_interp_N` that tagged literals use today (so a plain literal is the
built-in case of a tagged one). At compile time every hole is typechecked and its `format` overload
resolved, so an error in a hole is reported even where the string is never used. At run time
nothing is formatted, concatenated or allocated until something consumes it:

- **Consumers render it directly into their output**: `print`, `eprint`, `format(out, ...)`, `str`
  and any `format` hook walk the segments and holes (`const for` over `A`'s fields) and write once.
  `print("x = ${x}, y = ${y}")` compiles to the same code as `print("x = ", x, ", y = ", y)`: no
  buffer, no allocation, one write.
- **Where a `u8[:]`/`const u8[:]` is expected** (a parameter, `abort("bad ${path}")`), it renders into
  a temporary of that statement; **where a `u8[>..]` is expected** (`let sku: u8[>..] = "SKU-${i}";`,
  a field, a `push`), it renders in place of the destination (NRVO, spec 4.3). `let s = "a ${x}";`
  without a type keeps the lazy value; `str(s)` or a typed `let` materializes it.
- **Unused, it costs nothing**: a lazy value no one consumes is dead, and so is its rendering code;
  only the hole expressions remain, and those of a `pure` expression (`src/purity.h`) go too.
- **When holes are evaluated**: at the literal, in order, as any expression is; only *rendering* is
  deferred. Deferring evaluation itself would be observable: in `let s = "${next()}"; step();
  print(s)`, `next()` would run after `step()`, and a hole reading a variable would show a later
  value. Where a hole is `pure` and reads nothing that changes before the use, the compiler may move
  it to the use, which no program can tell apart. Captured values follow the rules of any struct
  holding them: scalars by value, a slice as a reference that must outlive the lazy value (9.1).
- A literal without holes is the plain `const u8[:]` it is today.
- A hole renders with `format`, so user `format` overloads apply. There is no format-spec
  mini-language (`{x:F2}` in C#): a format is a value with a `format` overload (`fixed(x, 2)`,
  `hex(x)`, `pad(s, 8)` returning small structs), which costs nothing and composes.
- Measured: no `.goose` file in the repository has `${` in an ordinary string literal today, so the
  change breaks nothing here; a generator that emits `${` text writes `$${`.

`eprint` (stderr, newline, one write) joins `print` as a builtin; today stderr is
`write_stderr(s)` only.

**On `#out"..."` / `#err"..."`.** They are possible, but neither form should exist:
- the `#` form means "runs at compile time" and printing does not; the compile-time check a tag can
  give (`@const_check` on `from_quote`) needs no `#`;
- the value form `out"..."` is a 5-line tag any module can define (`fn from_interpolation` that
  writes to stdout), but it would be a second way to print beside `print("...${x}")`, one token
  shorter. If a platform wants it, it can define it; the standard library should not.

## 5. `sh"..."`: processes without a shell

Tagged literals (`tag"""..."""`) become legal on one line (`tag"..."`), which `html"..."` and
`regex"..."` also want. In `proc`, `sh` is a tag whose `from_interpolation` builds an argv, not a
command line:

```goose
let out = sh"git log -1 --format=%h ${path}".out();     // stdout; on failure: stderr + exit code, abort
let r = sh"goose check ${p}".run();                     // proc::Out { code, out, err }
if !sh"cmp -s ${a} ${b}".ok() { ... }
var child = sh"goose run server.goose".spawn();          // linear proc::Child: read_line, wait, kill
```

- The static text is split into words; **each hole is one word** (or one word per element, for a
  slice of strings), whatever it contains. No shell runs, so there is no injection and no quoting
  of values, and the same code works on Windows (as Bun's shell and `zx`). The word rules are below.
- The result is a `proc::Cmd` marked `@must_use`, so a bare `sh"..."`; that forgot `.run()` is an
  error through `checks::must_use`, which the script platform's `check` hook turns on.
- Pipes and redirection are methods (`.pipe(...)`, `.stdin(data)`, `.cwd(dir)`), not syntax; a real
  shell is one explicit word away (`sh"bash -c ${line}"`).
- `proc::spawn`/`Child` is the missing piece that kept `bench/fourneau/run_compare.py` in Python.

### Words and quoting

"Quoting" is only about the **text typed in the template**, never about values in `${...}`. A hole
is always exactly one argument: `msg = "fix: it's \"done\""` passed as `sh"git commit -m ${msg}"` is
one argv entry with its spaces and quotes intact, and nothing is ever re-parsed. The question
was what typed text with a space in it means:

```goose
sh"git commit -m 'fix typo'".run();
// (a) no quote syntax:  ["git", "commit", "-m", "'fix", "typo'"]      (what you meant? no)
// (b) single quotes:    ["git", "commit", "-m", "fix typo"]
```

Decision: **(b), single quotes only**, with three rules (about 30 lines of splitter):
1. Words split at runs of spaces and tabs (and newlines, in the `sh"""..."""` form, so a long command
   can wrap over several lines).
2. `'...'` in the static text groups its content into one word, literally: no escapes inside, and
   `''` is an empty argument. A `'` cannot appear inside a quoted word; for that text, use a hole.
   (`"` needs no rule: it would end the Goose literal, and `\"` inside it is just a character.)
3. **A hole touching static text joins that word**: `sh"cc -o ${out} -DVERSION=${v} ${srcs}"` gives
   `-DVERSION=1.2` as one word, as the shell's `-DVERSION="$v"` would; `${srcs}` alone is one word per
   element. A slice hole touching text is an error (which element would the text join?).

Not supported, on purpose: `$VAR` expansion (use `${env("VAR")}`), globs (use `fs::glob`), `~`,
`|`, `>`, `&&`, `;` (methods `.pipe(...)`, `.stdout_to(path)`, `.cwd(dir)`, or two statements). These
characters are ordinary text in a word, so `sh"echo a|b"` prints `a|b`. Anything that needs a real
shell says so: `sh"bash -c ${line}"`. On Windows the argv is turned into one command line with the
`CommandLineToArgvW` quoting rules the runtime already applies to `proc::run_args`
(`src/runtime/runtime_os.h`), so a hole holding quotes or backslashes still arrives as one argument.

## 6. Comma-separated imports

`import std, os, fs, proc;` and `#import html, sql;`. Each item keeps its own form (`.gen` relative,
`name from "source"` in the root file). Parser-only, about 15 lines in `ParseImport`.

Measured while reviewing: `samples/conduit/views.goose` writes `#import html;` and `import html;`,
which the DX report listed as a compiler paper-cut. It is not: a `#run` program already has every
`import` above it, and the sample checks with the `#import` removed. The fix is deleting the line
(in `bench/fourneau/views.goose` too).

## 7. The platforms worth shipping, and what each reuses

| Platform | Hooks | Reuses | Replaces / delivers |
| --- | --- | --- | --- |
| `script` | prelude (imports, `args`), entry (`__top`, exit code), check (`must_use`) | interpolation, `sh`, returning `fs`/`proc`, `goose run --cache` (4 ms warm) | the repository's 82 Python files (19k lines) one by one; `bench/fourneau/run_compare.py` first |
| `web` | prelude, entry (routes from `@note("GET /x")` handlers via `comptime.decls`), check (`forbid_blocking_in_handlers`), entry_test | the Fourneau loop (`http_io`, `bitmap_pool`, `RemBuf`, h2c) moved out of `bench/fourneau/server.goose` | `server.goose` from 531 to about 130 lines; the stable host for `goose dev` reloads (Tier 1 now, Tier 2 hot swap later) |
| `test` | entry: every `test_*` function and `expect` block, filter and seed flags | upstream PR 455 (`goose test`), `stdlib/test.goose` | the generic part of `test/*.py` runners |
| `sim` | `entry_sim` of any platform; or a platform of its own | `goose sim`, `cap.goose` (virtual clock, seeded RNG, faulty fs/net) | deterministic replays of the same app code |
| `build` | entry: the top-level statements are the build graph (`b.step(...)`), `goose do step` runs it | `stdlib/build.goose` DAG and cache, `--target` / `zig cc` | Jai's build metaprogram and Zig's `build.zig` in one file; CMake for packages' C |

The `tools/tla` interpret-then-compile driver (Phase 25) is a `script` program: it is the first
non-trivial dogfood of `sh"..."`, `spawn` and the cache.

## 8. Cost and performance gates

| | Work | Gate |
| --- | --- | --- |
| interpolation | parser: split as `SplitTaggedString` does into a lazy `Interp<A>`; `format` walks it; renders into a temporary or in place where a string type is expected (~160 LOC) | `print("a ${x}")` compiles to the same C as `print("a ", x)`; an unused literal with pure holes emits no C; a hole's type error is reported when unused |
| single-line tags, `sh`, `eprint` | lexer (~20), `proc` (`Cmd`, `Out`, `spawn`, `Child`, ~250 Goose + ~120 C) | `sh` runs no shell; argv round-trips holes with spaces and quotes on Windows and Linux |
| comma imports | parser (~15) | `--roundtrip` |
| top-level statements | parser collects them into `__top`, scope rule for `let`/`var` (~150) | existing root files compile unchanged (suite) |
| `#platform` | directive, hook lookup, deferred end-of-file run, params literal (~180) | cold `goose run` of a script ≤ 60 ms (two `#run`s; batched `#run` of Phase 23 makes them one), warm ≤ 5 ms (measured today: 4 ms warm with `--cache`, 36 ms without, Python 19 ms) |
| `script` platform | ~40 lines of Goose | `run_compare.py` and 4 more scripts ported, each at most 1.2x the Python's lines |

## 9. What this does not do (on purpose)

- **No type aliases `Str`/`StrBuf` in std.** The size class in `const u8[:]` versus `u8[>..]` is
  the point of the type; with interpolation, returning APIs and `let` inference a script rarely
  spells either.
- **No mandatory `!` on effectful calls.** Purity inference (`src/purity.h`) already knows; the
  editor shows it (an LSP semantic modifier, Phase 22). A `!` convention lint stays a
  possible `#check` of a strict platform, not a language rule.
- **No ambient globals from the platform.** A platform emits text the reader can see in `--dump`;
  it cannot inject names silently.
- **No `#import,file` respelling** of the shipped `#import_file`/`#import_dir`: two spellings for one
  thing. Use the comma modifier only for a new variant that needs one.
- **No implicit syntax switching from `#platform`.** A platform never silently changes the surface
  syntax of headerless `.goose` files; optional surface syntax (`#syntax jai(braces|indent)` /
  `#syntax default`) is always explicit in the file and sequenced after Platforms
  ([research_pluggable_syntax_hooks.md](research_pluggable_syntax_hooks.md)).
