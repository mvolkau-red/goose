# Goose Usability, DX, Stateful Hot-Reload, Visual Effects, Roux Dragrace & Scripting Ergonomics

> **Evaluation Lens:** Brutal honesty grounded in the live `fork` branch (`bench/fourneau/`, `samples/conduit/`, `src/main.cpp`, `stdlib/`, `docs/design/build_performance.md`, `docs/design/research_roc_0_1.md`). Every critique pairs directly with a **small-budget, high-leverage 80/20 fix** that preserves Goose's explicitness, flat-memory model, and zero-magic clarity.

> **Review, 2026-12-09** (against the code, and folded into [followup_plan_phases22_plus.md](followup_plan_phases22_plus.md)):
> - **Superseded: the script SDK and `--script` prelude (section 6, priorities 1 and 6).** Replaced by
>   [platforms.md](platforms.md): `#platform name(params);`, a comptime metaprogram with `prelude`,
>   `entry` and `check` hooks over the existing `#insert #run`/`#check #run`, top-level statements in
>   the root file, interpolation in ordinary string literals, a single-line `sh"..."` tag, comma
>   imports, and returning overloads in `os`/`fs`/`proc` instead of a parallel `script` API.
> - **Wrong: the duplicate `#import html;` + `import html;` (section 1 item 2, section 5 paper-cut 1).**
>   A `#run` program already has every `import` above it; `samples/conduit` checks with the
>   `#import` line deleted. Not a compiler change: delete the line in the two `views.goose`.
> - **Wrong: `#fmt"""SKU-${...}"""` "already supported" (section 1 item 6).** There is no `fmt` tag.
>   Interpolation in ordinary literals (platforms.md section 4) replaces it.
> - **Already there: `fs::glob`, `fs::walk_dir`, `cli::parse<T>`, `proc::run_args`** (section 6 asked
>   for them); what is missing is their returning forms and `proc::spawn`.
> - **Measured (WSL, small `fs::walk_dir` script, mean of 10):** `goose run --cache` 4 ms warm,
>   `goose run` 36 ms (TinyCC each time), `python3` 19 ms (not 25-40). Shebangs should say
>   `goose run --cache`.
> - **Rejected:** `Str`/`StrBuf` aliases in std (section 1 item 5), and the `=>`/`!` effect syntax and
>   lint (section 4 option 2) for now; option 1 (an LSP semantic modifier from `src/purity.h`) stays.
> - **Kept, scheduled:** `goose dev` Tier 1 (Phase 22), the Fourneau loop as the `web` platform and
>   `goose dev` host (Phase 24), the LSP stdlib AST cache (Phase 22), `#insert #run` global init order
>   (Phase 22), batched `#run` (Phase 23), `sqlite::query_into<T>` (Phase 24), Tier 2/3 hot swap (Phase
>   24, after the `web` platform).

---

## 1. Roux / Fourneau Dragrace Compactness Audit: Are We Winning?

### Measured Reality (Live Repo Files)
From [bench/fourneau/README.md](../../bench/fourneau/README.md) and live file counts:

| Implementation | Total LOC | Bytes | Templates 17 KiB (req/s) | Conduit Read (req/s) | Binary / Runtime |
|---|---:|---:|---:|---:|---|
| **Goose Fourneau (`server.goose` + `views.goose`)** | **567** (531 + 36) | 25.4 KB | **22,335** (**3.34× C!**) | **21,809** (**1.13× C**) | **1.58 MiB** static |
| **C Baseline (`ref_c.c`)** | **271** | 12.6 KB | 6,679 | 19,265 | 1.19 MiB static |
| **Node.js v24 (`ref_node.mjs`)** | **114** | 5.0 KB | 3,399 | 11,395 | ~80 MiB |
| **Python 3.12 (`ref_python.py`)** | **112** | 5.1 KB | 2,592 | 4,479 | ~40 MiB |
| *Goose Conduit Sample (`samples/conduit/`)* | *135 (114 + 21)* | *5.3 KB* | — | — | — |

### Honest Verdict: **Winning Decisively on Speed & Safety — NOT Yet Winning on Compactness**
Part of the 567 vs. 271 LOC gap is scope: [bench/fourneau/server.goose](../../bench/fourneau/server.goose) also includes HTTP/2 (`h2c`) + HPACK Huffman + `writer_actor` group-commit + `bitmap_pool` + partial TCP reassembly + Datastar SSE + linear `ResponsePort`, while `ref_c.c` is HTTP/1.1-only.

**However**, even comparing equal routes against **Roc/Roux** (~90–140 LOC) and **Zig `http.zig` / `zap`** (~130–200 LOC), Goose currently pays **6 concrete verbosity taxes** visible right inside [bench/fourneau/server.goose](../../bench/fourneau/server.goose#L19-L140) and [samples/conduit/conduit.goose](../../samples/conduit/conduit.goose#L8-L93):

1. **App code owns the raw event loop (~300 LOC of `server.goose`):** In Roux (Roc + Zig) and Zig web frameworks, the app declares routes and handlers while the server module owns `http_io` polling, `ConnSlot` `bitmap_pool`, `RemBuf` partial-TCP reassembly, and `h2c` dispatch. Lifting that loop into `stdlib/http_server.goose` (or `fourneau`) immediately shrinks `server.goose` from **531 LOC → ~130 LOC** — matching **Node/Python/Roc** while staying **3.3× faster than C**!
2. **14-line import waterfall + duplicate `#import`:** [server.goose:19-32](../../bench/fourneau/server.goose#L19-L32) imports 12 modules by hand, and [views.goose:3-4](../../samples/conduit/views.goose#L3-L4) must write **both** `#import html;` *and* `import html;`!
3. **Out-parameter ceremony everywhere (`var x: u8[>..] = []; ...; copy(x)`):**
   ```goose
   // Today (4 lines just to build a temp path):
   var td: u8[>..] = [];
   let _ = temp_dir(td);
   var dbp: u8[>..] = [];
   fs::join(dbp, td, "conduit_sample.sqlite");
   ```
   Because Goose already has **NRVO** ([stdlib_design.md §2.2](stdlib_design.md#L146-L154)), returning-value overloads (`fs::join(os::temp_dir(), "conduit_sample.sqlite")`) compile with **zero extra copies** while cutting 4 lines to **1**!
4. **Verbose SQLite row reading & `WriteOp` struct literals:** [conduit.goose:26-35](../../samples/conduit/conduit.goose#L26-L35) spends 10 lines reading 4 columns into temporaries + `copy(...)`, and [conduit.goose:64-71](../../samples/conduit/conduit.goose#L64-L71) writes 11 fields (`p1_is_str`, `p1_i`, `p1_s`, ...) for a 2-param `INSERT`. A `const for <N, A, Ty> in fields<T>` row scanner (`sqlite::query_into<ArticleRow>(db, sql, rows)`) and typed `WriteOp` helper turn 20 lines into **2 lines** — matching Roc/Roux's typed SQL ergonomics!
5. **Visual type noise (`const u8[:]` / `u8[>..]`):** Spelled out 40–60× per web/script file. Standard aliases `type Str = const u8[:]; type StrBuf = u8[>..];` (or `str` in `std`) cut visual clutter dramatically without hiding types.
6. **No general interpolated string literal outside `#html"""..."""`:** [server.goose:56-58](../../bench/fourneau/server.goose#L56-L58) writes `var sku: u8[>..] = []; format(sku, "SKU-", 1000 + i);` instead of `let sku = str("SKU-", 1000 + i);` or `#fmt"""SKU-${1000 + i}"""` (already supported by Goose's `#tag"""..."""` machinery!).

---

## 2. Performance as DX (Where Goose Feels Instant vs. Where It Still Stings)

A language's *interactive latency* is a core feature of DX (Roc 0.1's signature insight: 20 ms warm `roc check`, 35 ms Zig incremental rebuild):

| Workflow | Goose Today (Measured) | Comparison | Remaining Bottleneck & 80/20 Fix |
|---|---|---|---|
| **Warm script run (`goose run`)** | **~3–12 ms** (`GOOSE_HOME/scripts`) | Beats Python (~25–40 ms startup!) & rivals Bash! | Already awesome — make sure `--script` / shebang hits this cache by default! |
| **Incremental AOT (`goose build --fast`)** | **~16 ms / changed shard** (TinyCC `.o` + shard cache) | Competitive with Zig `-fincremental` (~35 ms) | Link step on Windows (`link.exe` / `lld-link`) dominates small edits; auto-detect `lld-link` on Windows too (today `toolchain.h` only auto-selects `mold`/`lld` on Linux!). |
| **Release `-O2` cold build** | Dominated by external `cc` (2–12 s) | Similar to C/Rust | Sharded parallel compilation already helps big apps; tiny single-file apps stay single-TU cleanly. |
| **LSP keystroke `check` latency** | Re-parses & re-checks whole program + `stdlib` on edit (~150–400 ms) | Slower than Roc's **20.8 ms** warm `check` | **#1 DX Latency Win (~200 LOC in `src/lsp.h`):** Cache parsed ASTs of unchanged imported files (especially `stdlib/*.goose`!) in `goose lsp` memory across keystrokes -> drops edit-check latency to **<30 ms**! |
| **Comptime `#run` cold latency** | 1 fresh `Ast` + TinyCC compile per `#run` directive | Slower when baking 10+ LUTs | Batch same-file `#run` expressions into **1 TinyCC unit** (5–10× faster cold comptime). |
| **Z3 contracts** | Cached on disk (`GOOSE_HOME/build/z3cache/`) | Instant on cache hit | Keep `--z3-bounds` opt-in; use `--contracts=check` in dev and `--contracts=prove --verdict` in CI. |

---

## 3. Hot-Reloading & Its Real Limitations (Especially Web State!)

### What `goose dev` Actually Does Today ([src/main.cpp:1555-1624](../../src/main.cpp#L1555-L1624))
Reading `src/main.cpp:1603-1623` exposes **three critical limitations**:
1. **Blocks forever on servers!** `run_once()` calls synchronous `RunPassthrough({ exe, "run", "--no-cache", target })` — for a long-running HTTP server, `goose dev` waits forever for the process to exit and **never reaches the file-polling loop on line 1615!**
2. **Shallow directory watch:** Only polls `*.goose` in `target`'s immediate directory (misses imported subdirectories, `packages/`, `.html`/`.css`/`.sql`/`#import_file` assets).
3. **Destroys all in-memory state on restart:** Even once fixed to spawn/kill a child process, a cold restart drops every live TCP/SSE connection, HTTP/2 stream, in-memory session/cache, and `bitmap_pool` slot!

### Principled 3-Tier Hot-Reload Architecture for Goose Web Scenarios

```mermaid
flowchart LR
    T1["Tier 1: Non-Blocking Process Restart + Socket Handoff (~60 LOC)\n• Spawn child + kill/restart on recursive dep change\n• Parent holds listening socket FD (0 EADDRINUSE / 0 refused syns)\n• SQLite WAL keeps durable state; Datastar auto-reconnects SSE!\n• Latency: ~60-150 ms via TinyCC"]
    T2["Tier 2: Stateful Code Hot-Swap (`--shared --fast`) (~250 LOC)\n• Stable Host Shell owns: listen FD, epoll/WSAPoll, open SSE FDs, SQLite writer, HostArena\n• Reloadable App DLL/SO owns: routes, handlers, compiled #html views\n• Atomic fn-pointer swap + broadcast Datastar SSE refresh\n• Latency: ~25-40 ms, 0 dropped SSE connections!"]
    T3["Tier 3: Schema-Safe State Migration (Goose Superpower!)\n• Compare Stage 1 type-layout hash of `AppState`\n• Same layout -> pass `&state` directly in place!\n• Changed layout -> serialize via `derive`/JSON (`to_bytes`/JSON) -> reload into new struct -> else fallback to Tier 1"]

    T1 --> T2 --> T3
```

### Brutally Honest Fundamental Limitations of Stateful Web Hot-Reload (Even in Tier 2/3)
No language (Erlang, Elixir, Jai, Zig, Rust `subsecond`, or Goose) can violate physics. Be explicit about the **4 hard boundaries**:
1. **Struct layout changes (`AppState` adds/removes/reorders fields):** Casting old memory to the new struct corrupts memory. Goose's advantage: **flat values + `const for` `derive` JSON/binary serialization** let Tier 3 detect a layout hash mismatch and either migrate fields by name (JSON round-trip!) or cleanly fall back to Tier 1 restart — never silently corrupting memory!
2. **Suspended `coro fn` frames mid-yield:** Changing locals or yield points inside a `coro fn` invalidates its flat frame layout. In dev hot-swap, **drain or cancel active request coroutines** before swapping the handler `.so`/`.dll` (easy because HTTP requests finish in `<1 ms`, and long-lived SSE streams live in the stable Host Shell's `sse::Hub`!).
3. **Static string/table pointers (`const u8[:]`) outliving `dlclose()`:** If `AppState` stores a `const u8[:]` slice pointing into the *old* `.so`'s `.rodata` and you call `dlclose()`, dereferencing it segfaults! **Rule:** In dev mode, never `dlclose()` old hot-swap `.so` generations (a few KB per edit is nothing over a dev session) *or* store strings in Host-owned `u8[>..]` arenas.
4. **C FFI / `sqlite` / OS handles (`linear` resources):** Open FDs, sockets, and `sqlite3*` handles **must live in the stable Host Shell**, passed to the hot-swapped handler as borrowed `const sqlite::ReadCap&` / `http::ResponsePort` — which matches Goose's **Fourneau architecture** naturally!

**80/20 Pragmatic Verdict:** Ship **Tier 1 immediately** (fix `goose dev` to use async spawn/kill + recursive dep watching + `--fast` cache + optional parent-held listen FD). Because Goose's Fourneau stack already puts durable truth in **SQLite WAL** and uses **Datastar SSE auto-reconnect (`Last-Event-ID`)**, Tier 1 alone delivers **~80 ms stateful-feeling web reloads** for ~60 LOC! Add Tier 2 (`--shared --fast` handler hot-swap) only when sub-40 ms zero-SSE-drop reloads matter.

---

## 4. Roc's Visual Effect Markers (`!` on Calls, `=>` on Function Types) — Fit for Goose?

In Roc 0.1 ([research_roc_0_1.md §1.6](research_roc_0_1.md#L36)):
- Pure function type: `A -> B`; effectful function type: `A => B`.
- Effectful calls visibly end in `!`: `echo!(format_name(x))`, `read_file!(path)`.

### What Makes It Great (Especially for AI-Written Code!)
- **Instant visual audit at the call site:** You immediately see where I/O, DB writes, network calls, or nondeterminism occur without hovering or chasing definitions across 5 files.
- **Zero monad boilerplate:** Far cleaner than Haskell `IO` or Rust `async` coloring, while enforcing the pure-core / imperative-shell boundary.

### The Crucial Catch in Goose (Do NOT Confuse Local Mutation with World Effects!)
Goose is an imperative flat-memory language where **local `&` mutation is everywhere**: `out.push(c)`, `d.insert(k, v)`, `sort(xs)`, `format(out, ...)`.
- If `!` were required on **all** `&`-mutating calls, Goose code would drown in exclamation marks (`out.push!(c); rows.push!(r); sort!(xs);`) — **destroying signal-to-noise**!
- Notice that even **Roc 0.1 itself** allows local mutation (`var $x`) inside **pure** (`->`, no `!`) functions!
- The **real boundary** worth marking visually is **World / Ambient Effects** (what Goose's `src/purity.h` ALREADY distinguishes!):
  - **Pure (local computation & explicit `&` arg mutation only):** deterministic, no global writes, no `extern` I/O, no threads/mailboxes.
  - **World-Effectful (`EFFECT_EXTERN` / `EFFECT_IMPURE` global writes / `EFFECT_THREAD`):** filesystem, sockets, SQLite, clock, RNG, env, stdout, mailbox `mput`/`mget`.

### Three Concrete Options for Goose (Recommended: Option 1 Now + Option 2 Opt-In)

| Option | Design | Pros | Cons | Verdict |
|---|---|---|---|---|
| **1. LSP Visual Effect Layer (0 syntax change!)** | Use existing `src/purity.h` in `goose lsp` to emit **semantic token modifier `effectful`** + optional **inlay hint (`!`)** on every call reaching `EFFECT_EXTERN`/`EFFECT_IMPURE`/`EFFECT_THREAD`. | **0 breaking changes**, works on all existing code today, instant visual clarity in VS Code/Neovim! | Not visible in plain GitHub diffs / raw terminal text. | **Ship immediately (~40 LOC in `lsp_features.h`)!** |
| **2. Function-Type `=>` + Opt-In `!` Lint (`#check #run`)** | Allow `fn(T) => R` (effectful) vs `fn(T) -> R` (pure) in function-type annotations (already unambiguous vs `match`!), AND add a stdlib `#check #run checks::effect_bang_convention()` lint enforcing trailing `!` on world-effectful (`extern`/IO/global-write) functions in strict modules! | Visible in GitHub PR diffs & AI reviews; 0 breaking changes to existing stdlib; leverages `purity.h` + Stage 2 checks! | Optional across ecosystem unless adopted in `os`/`fs`/`proc`/`sqlite`. | **Best 80/20 language/lint middle path!** |
| **3. Mandatory `!` Everywhere (Full Roc)** | Parser/typechecker error on every world-effectful call without `!`. | Maximum consistency. | Breaks every existing `.goose` file and `stdlib` signature; high churn for existing users/upstream merges. | **Defer / Skip** unless upstream adopts it. |

---

## 5. Comptime Integration Audit: Explicit, Predictable — Plus 4 Paper-Cuts to Smooth

Goose's comptime (`#run`, `#insert #run`, `#check #run`, `#tag"""..."""`, `const for`, `const if`, `@note`) is already **far more explicit and auditable** than C++ templates, Rust proc macros, or Zig's implicit comptime — you always see `#run` or `const` right where compile-time work happens.

**Four concrete integration paper-cuts hurt DX today:**

| Paper-Cut | Where It Bites Today | Crisp Fix |
|---|---|---|
| **1. Duplicate `#import html;` + `import html;`** | [samples/conduit/views.goose:3-4](../../samples/conduit/views.goose#L3-L4) and [bench/fourneau/views.goose](../../bench/fourneau/views.goose) must import the same module **twice** (once for comptime `#html"""..."""`, once for runtime `html::escape`). | Make `#import foo;` automatically imply runtime `import foo;` (or let `#tag"""..."""` resolve against regular `import foo;` when `foo` provides `expand`/`from_interpolation`) — eliminates a constant "why did that fail?" stumble! |
| **2. `const for` cannot read `@note` or field type `Ty`** | Forces users out of clean `const for` into verbose `#insert #run` string splicing for JSON/SQLite/CLI field metadata. | Bridge `has_note(A, ...)`, `note_arg(A, ...)`, `<N, A, Ty>`, and `sizeof`/`offsetof` into `typecheck_expansion.h` (~150 LOC). |
| **3. LSP shows stale/missing completions after editing `#run` inputs** | [deficiencies.md Comptime #11](deficiencies.md#L37-L38): editing a `.tla` or `#html` template doesn't refresh LSP symbols until a manual `goose check`. | Trigger fast cached `--comptime-pure` re-eval in LSP on save (bounded by `--comptime-steps`), keeping editor completions live! |
| **4. Globals inside `#insert #run` initialize *after* file globals** | [deficiencies.md Comptime #9](deficiencies.md#L34): surprising order bug when a file global references a `#insert #run`-generated constant/table! | Splice `#insert #run` globals at the **directive's source position** in global init order instead of appending to the end of `ast.globals`. |

---

## 6. Goose Scripts vs. Python & Bash: Honest Side-by-Side & The "Script SDK / Prelude" Design

### Why Even the Goose Repo Still Wrote `bench/fourneau/run_compare.py` in Python!
Compare writing a real 15-line ops/benchmark script in **Python**, **Bash**, and **Goose Today** vs. **Goose with `import script;` / `--script`**:

**Task:** *Find all `.goose` files under `samples/`, run `goose check` on each, collect failures, and report timing.*

```python
# Python (10 lines, ~35 ms startup)
import pathlib, subprocess, sys, time
t0 = time.monotonic()
fails = []
for p in sorted(pathlib.Path("samples").rglob("*.goose")):
    r = subprocess.run(["goose", "check", str(p)], capture_output=True, text=True)
    if r.returncode != 0:
        fails.append((p, r.stderr))
print(f"checked in {time.monotonic()-t0:.2f}s, {len(fails)} failed")
if fails: sys.exit(1)
```

```goose
// Goose TODAY (~28 lines — 2.8× longer!)
#!/usr/bin/env -S goose run
import std;
import os;
import fs;
import proc;

fn main() {
    let t0 = clock();
    var files: u8[>..] = [];
    if !fs::walk_dir("samples", files) { abort("walk_dir failed"); }
    var fails: i64 = 0;
    var pos: i64 = 0;
    while pos < files.len {
        var eol = pos;
        while eol < files.len && files[eol] != '\n' { eol += 1; }
        let p = files[pos..eol];
        pos = eol + 1;
        if fs::ext(p) == ".goose" {
            var out: u8[>..] = [];
            var err: u8[>..] = [];
            let rc = proc::run3("goose", "check", p, out, err);
            if rc != 0 {
                fails += 1;
                print("FAIL ", p, ": ", err);
            }
        }
    }
    print("checked in ", clock() - t0, "s, ", fails, " failed");
    if fails > 0 { exit(1); }
}
```

**Look at WHY Goose Today took 28 lines instead of 10:**
1. **5 lines of imports** (`std`, `os`, `fs`, `proc`, `cli`, `json`).
2. **Flat newline-packed strings instead of `each_line` / `glob` iterators** (`while pos < files.len { var eol = ... }` repeated in every script!).
3. **Out-parameter buffers (`var out: u8[>..] = []; var err: u8[>..] = [];`)** + `run2`/`run3`/`run4` arity helpers instead of returning-value NRVO helpers (`sh(["goose", "check", p])`).
4. **No background `proc::spawn` / `readline` / `kill`** (the exact reason [bench/fourneau/run_compare.py](../../bench/fourneau/run_compare.py) stayed in Python!).
5. **`fn main() { ... }` wrapper** even for 8-line shell scripts.

### Designing the "Script SDK + Optional Prelude" Cleanly (Concise *and* Explicit!)

> Superseded (2026-12-09) by [platforms.md](platforms.md); kept for the record.

A **curated script SDK / global prelude mechanism that stays explicit and auditable when needed** solves this cleanly with a **2-layer design** that avoids hidden magic while matching Python's brevity and beating Python 5–50× on startup + runtime speed:

#### Layer A — Explicit `stdlib/script.goose` SDK (~180 LOC, **0 compiler changes**, 100% explicit!)
One single import gives ergonomic, NRVO-returning scripting primitives while keeping hot zero-alloc APIs in `os`/`fs`/`proc`:
- **Type aliases:** `type Str = const u8[:]; type StrBuf = u8[>..];`
- **Returning file/path helpers (zero-copy NRVO):** `read(path) -> StrBuf`, `write(path, data)`, `join(a, b) -> StrBuf`, `env(key, def = "") -> StrBuf`, `glob(root, ext) { path => ... }` (HOF iterator — zero manual newline slicing!).
- **Clean line/text iterators:** `each_line(text) { line => ... }`, `split_ws(text) { tok => ... }`.
- **Subprocess with Bash `set -e` ergonomics + background `Popen`:**
  - `sh(argv: Str[:]) -> ProcOut` (returns `{ code, out, err }`, **no out-param setup!**)
  - `sh_ok(argv: Str[:]) -> StrBuf` (aborts with stderr if `rc != 0` — Bash `set -euo pipefail` by default!)
  - `spawn(argv: Str[:]) -> linear Child` (`read_line`, `wait`, `kill` — unlocks rewriting `run_compare.py` in pure Goose!)
- **Zero-boilerplate CLI & HTTP/JSON:** `flag_str`/`flag_int`/`flag_bool` (or `cli::parse<Args>()`), `http_get(url)` (once HTTP client lands).

Look at that **exact same script** with `import script;` (**11 lines — tied with Python, ~5 ms warm startup, native speed, statically typed, parallelizable with `par for`!**):

```goose
#!/usr/bin/env -S goose run
import script;

fn main() {
    let t0 = clock();
    var fails = 0;
    script::glob("samples", ".goose") { p =>
        let r = script::sh(["goose", "check", p]);
        if r.code != 0 { fails += 1; print("FAIL ", p, ": ", r.err); }
    }
    print("checked in ", clock() - t0, "s, ", fails, " failed");
    if fails > 0 { exit(1); }
}
```

#### Layer B — Optional `--script` / `#prelude` Mode for True Bash-Length One-Liners (~50 LOC in `parser.h` + `main.cpp`)
For 5–15 line throwaway/ops scripts (`#!/usr/bin/env -S goose run --script`), let `--script` (or an explicit `#prelude script;` top directive) perform **two tiny, transparent desugarings** (visible in `--dump` and `--audit`!):
1. Inject `import script;` (re-exporting the curated script toolkit — **no hidden ambient magic**, because `--script` / `#prelude script;` explicitly names it right on line 1!).
2. If the file has no `fn main()`, wrap top-level executable statements into `fn main() { ... }`.

**Why this beats both Python and Bash:**
- **Explicit when needed:** Production code uses normal imports (`import os; import fs;`) and `--audit-policy`; scripts opt into `import script;` or `#!/usr/bin/env -S goose run --script` explicitly on line 1.
- **No `set -euo pipefail` footguns, no quoting hell, no 40 MB Python venvs, 5 ms warm startup, static types + `par for` parallelism!**

---

## 7. Prioritized DX & Usability Action Plan (80/20 ROI)

| Priority | Action | Target Files | ~LOC | Direct User/DX Impact |
|---|---|---|---|---|
| **1 (Immediate)** | Create **`stdlib/script.goose`** (NRVO returning `read`/`join`/`env`/`sh`/`sh_ok`, `glob`/`each_line` HOFs, `Str`/`StrBuf`) + add **`proc::spawn`/`read_line`/`kill`** | `stdlib/script.goose`, `stdlib/proc.goose`, `src/runtime/runtime_os.h` | **~220** | Cuts Goose script LOC by **2.5–3×** (matches Python, replaces `run_compare.py` cleanly!). |
| **2 (Immediate)** | Fix **`goose dev`** async child spawn/kill + recursive watched imports/assets + `--fast` shard cache | [src/main.cpp](../../src/main.cpp#L1555-L1624) | **~80** | Makes `goose dev` actually work on **web servers** (`~80 ms` reload with SQLite WAL + Datastar SSE auto-reconnect!). |
| **3 (Immediate)** | Extract reusable **`stdlib/http_server.goose`** (event loop + `bitmap_pool` + `RemBuf` + `h2c` router) & typed `sqlite::query_into<T>` | `stdlib/http_server.goose`, `packages/sqlite/`, `bench/fourneau/server.goose` | **~200** (net **-350 LOC** in apps!) | Drops Fourneau dragrace `server.goose` from **531 LOC → ~130 LOC** — winning on **both** compactness AND 3.3× speed! |
| **4 (Quick Win)** | Smooth comptime paper-cuts: **`#import foo;` implies `import foo;`**, fix `#insert #run` global init order, add `#fmt"""..."""` string interpolation | `src/parser.h`, `src/comptime.h`, `stdlib/std.goose` | **~90** | Removes duplicate imports in `views.goose` and eliminates `var s: u8[>..] = []; format(s, ...)` noise! |
| **5 (High DX)** | **LSP stdlib AST cache** + **LSP visual effect highlighting/inlay `!`** (from existing `src/purity.h`) | `src/lsp.h`, `src/lsp_features.h` | **~240** | Drops LSP check latency from ~250 ms → **<30 ms** (Roc-class!) and gives Roc-style visual effect clarity with **0 breaking syntax changes**! |
| **6 (Medium)** | Optional **`--script` / `#prelude script;`** top-level main desugaring + opt-in **`checks::effect_bang_convention()`** (`#check #run`) | `src/parser.h`, `stdlib/checks.goose` | **~90** | Bash-compact 8-line Goose scripts + optional GitHub-diff-visible `!` effect discipline! |
| **7 (Later)** | **Tier 2 Stateful Hot-Swap** (`--shared --fast` handler DLL/SO + stable Host Shell + Stage 1 layout-hash state migration) | `src/main.cpp`, `stdlib/http_server.goose` | **~250** | Zero-dropped-SSE-connection ~30 ms stateful web hot-reload! |
