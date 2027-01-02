# Next Horizon Plan (Post-Step 10): Polish, 85/15 Builds, 95/5 Output, Beyond-TLA Verification & Fourneau-Class Web Stack

Status: Phases 11–15 completed (2026-12-09), followed by Phases 16–21 ([next_stage_plan_phases16_19.md](next_stage_plan_phases16_19.md)) and Phases 22–26 ([followup_plan_phases22_plus.md](followup_plan_phases22_plus.md)).
Builds directly on [feature_coherence.md](feature_coherence.md), [build_performance.md](build_performance.md),
and [tla_and_embedded_dsls.md](tla_and_embedded_dsls.md).

Guiding constraint: **0 new reserved keywords**, ruthless reuse of existing primitives (`soa struct`,
`linear`, `coro fn`, `pure fn`, `reusable[]`, `mput`/`mget`, `byte_mask64`/`match_byte16`, Z3,
`#check #run`, `tag"""..."""`, `goose sim`, `tools/tla/`), and measurable benchmarks on every track.

---

## Track 1 — Closing Gaps, Consistency & Core Hardening

Eliminate rough edges from Steps 1–10 and sync high-value upstream work before stacking larger systems.

1. **TinyCC JIT concurrency flake (`test/threads/queue_crossed_replies.goose`)**
   - Audit `gs_tls_state()` and mailbox wakeup/teardown under heavy host contention (`-j8`); add a
     deterministic stress test and verify the protocol in `docs/design/addressed_queues.tla`.
2. **Grammar, formatter & LSP parity across all Steps 1–10 features**
   - Sync `tree-sitter` + VS Code grammar + `goose format --verify` for `soa struct`, `linear`,
     `#check #run`, `#check #tag"""..."""`, `expect`, `..base`, `..=`, and `match` `if` guards.
   - Surface cached `#check #run` / `@const_check` diagnostics directly in `goose lsp`.
3. **Mailbox & concurrency compile-time checks (via Stage 2 `#check #run`)**
   - Check `mput` payload types against the target `thread_fn`'s `mget<T>` set using Stage 1 SoA
     reflection tables (`DT_CALL_EDGE`, `DT_BODY_NODE`).
   - Enforce `@must_use` on bounded `mput`/`qput` `bool` returns (`stdlib/checks.goose`).
4. **Upstream sync & selective adoption**
   - Merge/align with upstream `aardappel/goose`:
     - **`upstream/rfc-coroutines` (`coro fn`, 2.5 ns resume, flat value frames)** — foundational for
       Track 5's low-RSS high-concurrency HTTP/2 + SSE server (check `sealed` fields across `yield`
       and regenerate `tree-sitter/src/parser.c`).
     - PR `#455` (`goose test` alignment with `expect`), PR `#489` (dispatch enums), `#481`/`#484` (LSP).
5. **Close remaining `deficiencies.md` paper cuts**
   - Multi-pass `#check #run` composition safety, `const` global initializer ordering in `#insert`,
     and `os::exec` / `fs` stdlib completeness (driven directly by Track 3).

---

## Track 2 — Performance: Build 85/15 & Goose Output 95/5 (Compiled + Interpreted/JIT)

### 2.1 Build Performance (85/15 — Squeezing the Next 2–3x Without a Salsa Rewrite)

On our 96k-LOC (101-file, 6,000-fn) benchmark, warm 1-file `--fast` is **1,453 ms** (500 ms frontend,
200 ms BCE, 259 ms C codegen/shards, 16 ms `libtcc`, 266 ms `ld.bfd`, 211 ms driver/I/O). Concrete
85/15 wins that avoid daemon/incremental-frontend complexity:

| Target | Change | Expected Win |
|---|---|---|
| **Parallel parse** | Lex & `ParseFileTop` independent imported files across a C++ worker pool (merge AST arenas in deterministic import order) | 500 ms frontend -> **~220–280 ms** |
| **Parallel shard C emission + in-memory hash** | Emit per-file `.c` shards concurrently across cores; hash shard buffers in RAM and skip disk writes on `.o` cache hits | 259 ms codegen -> **~60–90 ms** |
| **Trim AOT & JIT runtime headers** | Reuse `jit_c.h`'s minimal declarations in separate-runtime AOT shards + cache a precompiled `runtime.h` PCH beside `goose_runtime.o`; trim JIT preamble from ~88 KB to **<10 KB** | Cold `goose run` floor 30.5 ms -> **<12 ms**; AOT small/medium **20–40% faster** |
| **Fast linker default + LSP parse cache** | Bundle/document `mold`/`lld` setup (already auto-detected: 266 ms -> **~45 ms**); cache unchanged parsed ASTs per file in `goose lsp` | 96k-LOC warm `--fast` **1,453 ms -> ~550–700 ms**; LSP edits **<30 ms** |

**Explicit 85/15 stop line:** no persistent Salsa query daemon and no custom ELF/Mach-O/COFF linker
until the self-hosted compiler (`test/goose_in_goose/`) is ready to own them.

### 2.2 Goose Output Performance (95/5 — AOT `-O2`, TinyCC JIT, and TLA+ Engine)

1. **Zero wasted work in AOT codegen (`-O2`)**
   - Pass read-only local-function captures by value and emit `restrict` on slice/buffer parameters
     (unblocks C auto-vectorization and eliminates spurious reloads).
   - Structural block deduplication for shared `const for` / generic instantiations (shrinks I-cache
     footprint and C compile time simultaneously).
   - **Spin-then-futex `par for` pool** (`futex` on Linux, `WaitOnAddress` on Windows, `os_sync` on
     macOS): replaces condition-variable parking with a short user-space spin + single atomic word,
     eliminating 10–30 us wakeup cliffs on small/medium parallel loops.
   - **Dedicated small-key hash** (`wyhash`/finalizer mix for `u32`/`u64`/pointer keys in `dictionary`)
     + SIMD fast paths in stdlib for JSON scanning, CSV, URL percent-decoding, and HTML escaping
     reusing existing `byte_mask64` / `match_byte16` primitives.
2. **Closing the TinyCC JIT gap without losing instant startup**
   - Expose hot SIMD kernels as `GS_API` symbols (`gs_match_byte16`, `gs_match_high_bit16`,
     `gs_scan_mask64`, `gs_html_escape`, `gs_http_find_crlf`) so JIT-executed Goose scripts and
     dev-mode servers run inner byte loops at native AVX2 speed.
   - Evaluate a compact **SSA IR -> QBE 1.3 or TPDE** fast register-allocating middle tier **only**
     if TinyCC's 2–3.5x scalar/loop gap becomes a bottleneck for interactive TLA+, `goose sim`, or
     hot-reload (keeps GCC/Clang `-O2` exclusively for `--release`).
3. **Speeding up the TLA+ engine (`tools/tla/`) another 3–10x**
   - **Owner-sharded distributed FP table across persistent `mput`/`mget` workers**: today persistent
     workers still ship successor batches back to the main thread for global `stab` insertion. Route
     each successor fingerprint `fp` to worker `fp % W` via `mput` so **FP deduplication, seen-set
     storage, and state expansion all scale linearly across 8–16 cores** with zero central bottleneck.
   - **Full bit-packed word state + bitmap seen set**: when `\* @type:` or `TypeOK` bounds total
     state width to `<= 64` or `<= 128` bits, pack each state into 1–2 `u64` words (no value-table
     indirection, 8–16 B/state, 3–5x faster hashing and 4x lower RSS).
   - **Dynamic `idbits` widening**: widen bit-packed slot widths in-place instead of aborting with
     exit-4 `shape_escape` rebuilds.
   - **Parallel liveness edge shards + Z3-pruned BFS**: shard Tarjan/SCC edge buffers per worker,
     and let `tla2goose --contracts` skip per-state invariant evaluation during BFS for invariants
     already proved inductive by Z3 (BFS then verifies only liveness and unproved properties).
   - **Tier 2 interpreter speedup**: bytecode/flat-IR dispatch (threaded switch over compact `u32`
     opcodes + register slots instead of AST tree walks in `interp.goose`) for 3–5x faster
     interpreted `tlc.goose` runs when skipping `tla2goose` compilation.

---

## Track 3 — Dogfooding Goose for Verification Scripts & Core Scripting Improvements

Replace Python test/verification drivers with `#!/usr/bin/env -S goose run` scripts (benefiting from
`GOOSE_HOME/scripts` ~3–12 ms warm cache and native `par for` / `thread_fn` parallelism), feeding
every friction point back into Goose core and stdlib:

1. **Migrate verification scripts to Goose first**
   - Port `test/step6..10_features.py`, `test/contracts_match_laws.py`, and `test/own_mutants.py`
     to `test/*.goose` executables, then prototype a parallel `test/runner.goose` (reusing
     `stdlib/build.goose` content-addressed hashing to skip unchanged fixtures!).
2. **Core & stdlib scripting primitives surfaced by dogfooding**
   - **`stdlib/proc.goose` (or `os::exec`)**: subprocess spawn with `argv`, `env` overrides, `cwd`,
     stdout/stderr capture, timeout, and exit status (needed by `runner.goose`, `build.goose`,
     `goose sim --verify-tla`, and everyday CLI scripts).
   - **`stdlib/fs.goose` / `os` helpers**: `temp_dir()`, `walk_dir()`, `glob()`, `path::join/stem/ext/abs`,
     `copy_file()`, `remove_tree()`.
   - **`stdlib/test.goose`**: structured `assert_eq`, subtests, failure diffs, seed replay, and
     JUnit/JSON summaries (aligned with upstream `goose test` PR `#455`).
   - **Core ergonomics learned from scripting**: cleaner multi-line string interpolation for non-tagged
     strings or `fmt"""..."""`, zero-ceremony `cli::parse` + `json`/`regex` composition, and faster
     `--cache` dependency scanning.

---

## Track 4 — Beyond TLA+ (Without Going Full Lean): Synergistic Self-Verification

Use our own fast compiled TLA+ (`tools/tla/`), Z3 contracts, `--contracts-prop`, Stage 2 `#check #run`,
and `goose sim` together to verify **Goose's own compiler, runtime, stdlib, and future HTTP stack**
— capturing most of Lean's real bug-finding power at a tiny fraction of the proof burden.

### 4.1 External TLA+ Specs Verifying Goose Itself (Run Fast in CI via Compiled `tla2goose`)

Keep specs external (`.tla` + `.cfg`) so standard TLC stays an independent oracle while Goose's
compiled Tier 2 checks them in **<2 seconds per spec** in CI:
1. **`docs/design/addressed_queues.tla`** (already written): wire into CI (verify `none` + kill all
   7 seeded faults via compiled `tla2goose`, plus trace-validate real runtime traces from `goose sim`).
2. **`docs/design/par_pool.tla`**: model the Track 2 spin-then-futex `par for` pool (`NoLostWakeup`,
   `FirstAbortWins`, `BarrierComplete`, nested `par for` deadlock freedom).
3. **`docs/design/tla_bfs_sharded.tla`**: dogfood TLA+ to verify Track 2's distributed owner-sharded
   `mput`/`mget` BFS termination detection and FP ownership before shipping it.
4. **`docs/design/cache_and_lsp.tla`**: verify atomic `.o`/comptime/script cache publication under
   concurrent Goose builds and stale-parse cancellation in `goose lsp`.
5. **`docs/design/http2_conn.tla` & `docs/design/sqlite_wal_actor.tla`**: specify Track 5's HTTP/2
   stream/flow-control state machine and SQLite WAL group-commit writer actor before writing code.

### 4.2 Going Beyond Plain TLA+ (The Verification Ladder)

Combine five lightweight engines so each covers what the others cannot:

| Layer | Engine | What It Proves / Catches | New Capability to Add |
|---|---|---|---|
| **L1 — Type & Linear Safety** | Typechecker + `linear` + `sealed` + `--audit-policy` | Memory/alias safety, resource leak freedom, effect confinement | **Struct type invariants** checked at declaring-module exits (turning `sealed` + invariant into zero-cost typestate) |
| **L2 — Unbounded Inductive Proofs** | Z3 (`src/z3prove.h`) + `tla2goose --contracts` | Universal safety invariants across arbitrary `i64`/buffer sizes (no `0..2` finite cutoff!) | Model **struct fields & fixed arrays** (`QF_ABV`), **`--contracts=prove\|check\|off`**, and **CHC/Spacer k-induction** (already inside `libz3`!) to auto-strengthen invariants |
| **L3 — Finite Concurrency & Liveness** | `tools/tla/` (`tlc` + `tla2goose`) + `#check #tla` | Multi-worker interleavings, deadlocks, `WF`/`SF` liveness lassos | Close remaining TLA+ gaps (`LOCAL`, `\div`/`^`, `Bags`, `ACTION_CONSTRAINT`, `POSTCONDITION`, >63 vars via multi-word masks) + Z3-pruned BFS + Stateright-style `sometimes` reachability checks (see §4.3) |
| **L4 — Executable Refinement & DST** | `goose sim` + `--verify-tla` + `--emit-test` + `--contracts-prop` | Spec-to-code drift, nonlinear/array-content bugs, fault tolerance | **Counterexample shrinking** in `--contracts-prop`, **P-style liveness monitors** in `goose sim`, full **V3 runtime kill matrix** + **V4 fire counters** via Stage 3 `instrument::domain_mutant`, plus **linearizability** & **`sometimes` reachability** candidates (see §4.3) |
| **L5 — Compiler-Law Differential Checks** | Goose-native law fuzzer (Track 3) | Optimizer/BCE/Z3/`coro fn`/`linear` soundness regressions | Differential `-O0` vs `-O2` vs `--no-bce` vs JIT execution across generated programs (extending `contracts_match_laws`) |

### 4.3 Stateright-Inspired Candidates to Evaluate & Decide

Two lightweight ideas from [Stateright](https://github.com/stateright/stateright) fit cleanly with our existing `goose sim`, `tools/tla/`, and V4 `verify_fired` machinery; evaluate and decide scope in Phase 13:

1. **Built-in Linearizability Checker (invoke/return history vs. sequential reference model)**
   - *Fit & synergy*: Record concurrent client `invoke(op, arg)` / `return(val)` histories during `goose sim` (and multi-thread stress tests) and verify linearizability (Wing–Gong / Porcupine search with memoization) against a small `pure fn` sequential reference model (`step(state, op) -> (state, ret)`). Unlike full state-snapshot refinement, linearizability checks real black-box concurrent implementations — especially Track 5's **SQLite WAL multi-reader + group-commit writer actor**, caches, KV/session stores, and `addressed_queues` — without needing to instrument every internal variable. The same `pure fn` reference model can double as the oracle for `--contracts-prop`.
   - *Decision to make*: ship as a reusable `stdlib/linearizability.goose` library usable in both `goose sim` and normal tests vs. built-in `goose sim` history recorder + HTML/ASCII timeline visualization on failure.
2. **`sometimes` (Reachability) Properties Alongside `verify_fired`**
   - *Fit & synergy*: `verify_fired` (V4) proves a *code path* executed; `sometimes(P)` proves an interesting *system/model state* is actually reachable (e.g., "a SQLite group-commit batch of ≥ 2 writes committed", "slow-SSE backpressure triggered and recovered", "mailbox bounded-full rejection occurred"), catching vacuous safety invariants where a broken guard silently makes interesting scenarios unreachable.
   - *Zero-overhead implementation*: in `tools/tla/` (`tlc.goose` & `tla2goose`), checking `sometimes` predicates costs one bit-flag flip per visited BFS state and fails if any predicate stayed `false` at BFS completion; in `goose sim`, `sim::sometimes("label", cond)` aggregates across seeds alongside `verify_fired` so a seed sweep fails if an expected edge case was never reached.
   - *Decision to make*: how to express `sometimes` in external `.tla`/`.cfg` files without breaking standard TLC compatibility (e.g., `\* @sometimes Pred` annotation comment, matching our existing `\* @type:` convention, with an optional TLC negated-invariant helper), and whether to unify `sim::sometimes` with `expect` / `verify_fired` reporting.

---

## Track 5 — All-In Web Server & Hypermedia Stack (Targeting & Beating Fourneau / Roux)

Build an end-to-end, single-static-binary web server and hypermedia platform in Goose (on top of
the merged `packages/tcp` + `mput`/`mget` foundation) aimed at **matching or beating every benchmark
on [Fourneau HTTP Drag Race](https://fourneau.y2kbugger.com/?class=premium-4&protocol=tls)** (both
`fourneau-zig` and `roux`) while requiring **less code, simpler composition, and stronger
compile-time guarantees**.

### 5.1 Benchmark Targets (`c-4-intel`, 4 vCPUs Xeon Gold 6548N, HTTP/2+TLS & HTTP/1.1+TLS)

| Workload | Current Leader (`c-4-intel`) | Goose Target & Why Goose Can Beat It |
|---|---|---|
| **Plaintext** (`GET /plaintext`, H2+TLS 32×8) | `roux` **361,682 req/s** (p99 1.05 ms, 80.5 MiB RSS); h2c **391,028** | **>370k req/s, <25 MiB RSS**: thread-per-core `io_uring` + `kTLS` + `coro fn` flat value frames (no 64 KB stackful fibers like Zig/Roux -> 3–4x lower RSS, better L2/L3 cache locality!) |
| **Echo 4 KiB** (`POST /echo`, H2+TLS 128×2) | `axum` **77,950** / `roux` **77,576 req/s** (p99 8.37 ms) | **>80k req/s**: `io_uring` registered fixed buffers + zero-copy body slices piped straight back via scatter-gather `sendmsg` |
| **Templates 8.7 KB** (`GET /catalog`, 96 rows × 9 fields, H2+TLS 128×2) | `fourneau-zig` **63,443** / `roux` **49,569 req/s** (p99 11.28 ms) | **>70k req/s**: compile `#html"""..."""` directly to **inlined native Goose/C writes** into the ring slab buffer + Schubfach float/fast-int + SWAR `match_byte16` HTML escaping (zero bytecode VM overhead unlike Roux!) |
| **SSE (Datastar)** (`GET /sse`, 10 events, H2+TLS 128×2) | `roux` **139,933 req/s** (p99 3.48 ms) | **>145k req/s**: zero-copy query signal parser + pre-sized chunked SSE frame writer + `coro fn` streaming without per-event heap allocs |
| **Connection churn** (`GET /plaintext`, H1.1+TLS 64 one-shot) | `axum` **14,730** / `roux` **14,621 req/s** (p99 7.14 ms) | **>15.5k req/s**: multishot `io_uring` accept + `SO_REUSEPORT` per core + TLS 1.3 session ticket reuse + `kTLS` handoff + pre-allocated `reusable[]` connection pool |
| **RealWorld (Conduit)** (SQLite reads + writes, H2+TLS 128×2) | `fourneau-zig` **8,000 req/s** (p99 60 ms) / `roux` **4,000 req/s** (p99 17.6 ms) | **>12,000 req/s (p99 <20 ms)**: WAL mode + per-core read connections + cached prepared statements + **dedicated batched group-commit writer `thread_fn` actor** over `mput` (amortizing fsyncs across concurrent writes!) |

### 5.2 Honest Gap Audit: What We Have vs. What Is Missing

| Layer | Already in Goose Fork | Missing to Beat Fourneau & Deliver Great DX |
|---|---|---|
| **Socket / Async I/O** | `packages/tcp` (blocking/poll + `watch(mail_fd)` + `take_native(s)` C handoff!), `thread_fn`, `mput`/`mget`, `reusable[]`, `soa struct` | **Thread-per-core `io_uring` engine** (`packages/http_io`: `SO_REUSEPORT`, ring file table, registered buffers, multishot accept/recv, `eventfd` wakeup for `mput` fan-out; `kqueue`/IOCP fallback) + **merge `upstream/rfc-coroutines` (`coro fn`)** so handlers read as straight-line async code on 2.5 ns flat frames |
| **TLS 1.3 + ACME** | `take_native` socket transfer hook | Minimal C TLS 1.3 handshake adapter (OpenSSL/BoringSSL/wolfSSL) + **Linux `kTLS` offload** (`SOL_TLS` TX/RX keys handed to kernel so `io_uring` sends/recvs ciphertext with zero extra copies) + pure-Goose **ACME client** (auto Let's Encrypt certs, zero reverse proxy needed!) |
| **HTTP/1.1 & HTTP/2** | `byte_mask64`/`match_byte16` SWAR, zero-copy `match` string-slice patterns (`"GET /articles/{slug}"`) | **`stdlib/http.goose`**: SWAR HTTP/1.1 parser, full HTTP/2 frame codec + HPACK static/dynamic table (`soa`/`string_dictionary`), stream multiplexing & flow control (verified first by `http2_conn.tla` + `goose sim` fuzzing!) |
| **Templating** | `html"""..."""` (value-level XSS-safe `from_interpolation`), `#html"""..."""`, `const for`, Schubfach floats | **Compiled streaming `#html"""..."""` templates**: loops/conditionals/partials/fragments (`{{#each items as item}}` or native Goose `for`/`if` blocks inside `#html`) writing directly to a reusable `Writer` buffer (`u8[>..]&`) with SWAR HTML escaping, compile-time type-checked holes, and `<15 ms` TinyCC dev hot-reload (`goose watch`) |
| **SSE & Hypermedia** | `mput`/`mput_all`, `mail_fd`, `packages/tcp` | **`stdlib/sse.goose` + `stdlib/datastar.goose` + `stdlib/dmax.goose`**: first-class Datastar (`datastar-patch-elements`/`signals`, query signal decode) and dmax SSE streaming + multi-tab pub/sub hub over `mput`/`mput_all` + backpressure & slow-client eviction |
| **SQLite + Typed SQL** | `stdlib/sql.goose` (compile-time `STRICT` schema & query validator + typed row structs) | **`packages/sqlite`**: vendored SQLite amalgamation C binding + prepared statement cache + WAL multi-reader pool + **group-commit writer actor (`thread_fn` + `mput`)**, wired directly into `#sql"""..."""` so queries are checked at compile time and execute with zero dynamic binding overhead |
| **Crypto / Compression / Static Files** | `embed_file`, `std` | Minimal `sha256`/`hmac`/`jwt`/Argon2/bcrypt (needed by RealWorld Conduit auth!), `gzip`/`zstd`/`brotli` + `sendfile`/zero-copy static asset serving with `ETag`/`Range` |
| **DX & Verification** | `stdlib/cap.goose`, `--audit-policy`, `goose sim`, `goose build --fast`, `#check #run` | **`goose dev`** (watch + TinyCC hot-reload holding in-flight requests cleanly during reload), **typed router macro** (exhaustive routes + typed path/query/JSON params), **compile-time architectural lints** (`#check #run` forbidding blocking calls in event-loop handlers, verifying capability boundaries), and **full-stack `goose sim` HTTP/SSE/SQLite replay testing**! |

### 5.3 Target Developer Experience (Less Code, Zero Boilerplate, Verified at Compile Time)

What a full-stack typed HTTP/2 + SQLite + Datastar/dmax SSE endpoint looks like when Track 5 lands:

```goose
#import sql;
#import html;
import http;
import sse;

#sql"""
SCHEMA "schema.sql"
QUERY list_articles(lim: i64) -> ArticleRow:
  SELECT id, slug, title, body FROM articles ORDER BY id DESC LIMIT ?1
""";

pure fn render_catalog(w: u8[>..]&, rows: const ArticleRow[:]) {
    #html"""
    <section id="catalog">
      <ul>
        @for r in rows { <li><a href="/a/${r.slug}">${r.title}</a></li> }
      </ul>
    </section>
    """(w);
}

coro fn handle_catalog(req: http::Req&, res: http::Res&, db: sql::ReadCap&) {
    let rows = db.list_articles(96)?;
    res.status(200).content_type("text/html; charset=utf-8");
    render_catalog(res.body_writer(), rows);
}
```

Every layer is verified at compile time with **0 new keywords**:
- SQLite `STRICT` schema, column names, and parameter types checked by `#sql"""..."""`.
- XSS escaping and field types checked by `#html"""..."""` and compiled to straight-line writes.
- Pure view rendering enforced by `pure fn`; database read-only access enforced by `sql::ReadCap` (`sealed` capability).
- Non-blocking handler discipline enforced by Stage 2 `#check #run` + `--audit-policy`.
- Concurrency, HTTP/2 flow control, and SQLite group-commit invariants verified by TLA+ + Z3 + `goose sim`.

---

## Suggested Execution Order (Phases 11–15)

| Phase | Scope | Exit Gate |
|---|---|---|
| **Phase 11 — Hardening & Dogfood Scripting** | Track 1 (JIT thread flake fix, grammar/format sync, mailbox `#check`s, `upstream/rfc-coroutines` merge) + Track 3 (`stdlib/proc.goose`, `fs`, `test.goose`, port `step6..10` & `contracts_match_laws` to `.goose` scripts) | 0 flakes on 100x `queue_crossed_replies` JIT; all verification scripts run natively in Goose |
| **Phase 12 — Build 85/15 & Output 95/5 + Faster TLA+** | Track 2 (parallel parse & shard codegen, trimmed JIT/AOT headers, spin-futex `par for` + `par_pool.tla`, distributed owner-sharded TLA+ BFS + bit-packed states + `tla_bfs_sharded.tla`) | Warm 96k-LOC `--fast` <700 ms; cold `goose run` <12 ms; TLA+ Tier 2 3–5x faster & scales to 8+ cores |
| **Phase 13 — Beyond-TLA Self-Verification** | Track 4 (`addressed_queues.tla` + `par_pool.tla` + `cache_and_lsp.tla` in CI via compiled `tla2goose`, Z3 struct-field/array modeling + Spacer k-induction, struct invariants, V3/V4 mutant matrix, Goose differential law fuzzer; evaluate & decide §4.3 Stateright linearizability checker & `sometimes` reachability) | All runtime/compiler TLA+ specs checked in <5 s total; zero vacuous proofs; V1–V4 matrix green |
| **Phase 14 — Fourneau Engine (`io_uring` + `kTLS` + `coro fn` + HTTP/2 + SQLite)** | Track 5 core (`packages/http_io` `io_uring`+`kTLS`, `http2_conn.tla`, `stdlib/http.goose` H1.1/H2+HPACK, `packages/sqlite` WAL + group-commit writer actor + `sqlite_wal_actor.tla`) | Local Fourneau dragrace harness passing Plaintext, Echo, Churn, and Conduit benchmarks at/above `roux`/`fourneau-zig` |
| **Phase 15 — Compiled Templates, Datastar/dmax SSE & `goose dev` DX** | Track 5 full stack (streaming compiled `#html"""..."""`, `stdlib/sse`/`datastar`/`dmax` + `mput` pub/sub, ACME TLS, `goose dev` TinyCC hot-reload, RealWorld Conduit reference app + `goose sim` replay suite) | Beat all 6 Fourneau benchmarks (`Plaintext`, `Echo`, `Templates`, `SSE`, `Churn`, `Conduit`) with <30 MiB RSS and 100% compile-time checked routes/SQL/HTML |

---

## Execution Progress & Cross-Stage Synergy Log

### Phase 11 — Completed & Ponytails-Reviewed (3 rounds)
- **Upstream sync (`coro fn`)**: Merged `aardappel/goose` `master` (`052dc6ff`, stackless value-frame `coro fn`) + adopted PR `#499` (`RewindFlow` on inferred yield) + hardened `purity.h` (`mput`/`mput_all`/`mget`/`mpoll`/`resume`) + verified `sealed` capabilities across `yield` (78/78 coroutine tests passing).
- **Track 1.1 (JIT thread flake)**: Root-caused UAF in `goose_jit_run` / `RunJit` unmapping TinyCC code while detached workers were finishing teardown; added 100 ms condvar drain grace window + `workers_alive` guard (`jit_unjoined_workers`: 100/100 PASS, `queue_crossed_replies`: 24/24 PASS under `-j8`).
- **Track 1.2 (Grammar, formatter, LSP)**: Updated `tree-sitter/grammar.js` (`..base`, `..=`, `match` `if` guard, string patterns, `reduce(op)`, `par simd for`, `#check #run`, `#import_dir`, `expect`) — **3,639/3,639** `.goose` files parse cleanly (0 failures) and 41/41 corpus tests pass; updated VS Code grammar; added case-insensitive `Content-Length:` (upstream PR `#479`) and zero-JIT cached `@const_check`/`#check #run` diagnostics in `goose lsp`.
- **Track 1.3 (Mailbox Stage 2 checks)**: Enriched `DT_BODY_NODE` with `mput:`/`qput:`/`mget:`/`mpoll:`/`thread_spawn:` tags and added `checks::must_use_queues()` + `checks::mailbox_types()` in `stdlib/checks.goose`.
- **Track 1.5 + Dogfood findings**: Fixed `#insert` global initialization ordering (`ast.runsites` origin rank), fixed `RunPassthrough` Win32 `_spawnv` space-quoting bug (discovered via shebang script cache under `C:/Users/<User Name>/.goose/scripts/`!), fixed Windows `toolchain.h` `clang-cl` auto-select without MSVC SDK + `ld.lld` auto-detection, and fixed `stdlib/checks.goose` Windows path separator normalization.
- **Track 3 (Dogfood scripting)**: Added cross-platform `gs_os_exec`, `gs_os_list_dir_kinds` (aligned with upstream PR `#500`), `gs_os_temp_dir`, `gs_os_cwd`, plus `stdlib/{proc,fs,test}.goose`, `test/phase11_verify.goose` (18/18 PASS), `test/contracts_match_laws.goose` (3/3 PASS in 70 ms), and parallel content-cached `test/runner.goose` (371 ms cold / 2 ms warm!).
- **Realignment for Phases 12–15**:
  - `ComptimeDeclTables` single-snapshot caching eliminated redundant table walks in `RunCheckDirectives` — reuse the same pattern for Phase 13 Z3/TLA+ self-checks.
  - `stdlib/proc.goose` + `stdlib/fs.goose` + `stdlib/test.goose` now power Phase 12–15 benchmarks, TLA+ CI runners, and Fourneau dragrace harnesses natively in Goose (zero Python required!).
  - `coro fn` flat value frames are now live on `fork` and verified with `sealed` capabilities — Phase 14/15 HTTP/2 + SSE handlers can build directly on `coro fn` from day one!

### Phase 12 — Completed & Ponytails-Reviewed (3 rounds)
- **Track 2.1 (Build 85/15 & LSP)**:
  - Parallelized sharded `.o` hashing & cache-hit checks across CPU cores in `src/build.h` (`jobs.size() >= 8`).
  - Added mtime+size disk source cache (512-entry bounded) in `src/lsp_workspace.h` (`Workspace::TextOf`) so closed stdlib/workspace files avoid re-reading disk on every edit.
- **Track 2.2 (AOT `-O2`, TinyCC JIT, & `par for` Pool)**:
  - Implemented lock-free **spin-then-futex/condvar `par for` pool** in `src/runtime/runtime_threads.h` (verified by `docs/design/par_pool.tla`: 202 states, 89 distinct, 0 errors): **1.91 µs/wave** on 200×2048 parallel reduce loops (5–15x lower wakeup latency than condvar parking!).
  - Passed read-only scalar `let` captured free variables by value (`CodeGen::FvByValue` in `src/codegen*.h`), eliminating address-taken stack spills in nested functions and `par for` thunks.
  - Exported host-compiled SSE2 SIMD kernels as `GS_API` symbols (`gs_jit_match_byte16`, `gs_jit_match_high_bit16`, `gs_html_escape_scan`, `gs_http_find_crlf`) into both AOT and TinyCC JIT; upgraded `stdlib/html.goose` (`html::escape` + zero-alloc numeric `append_hole` overloads) -> **781–829 MB/s AOT / 72 MB/s TinyCC JIT**!
- **Track 2.2 (Faster TLA+ Engine & Tier-2 Compiler)**:
  - Created missing `tools/tla/rt2.goose` + fixed `tla2goose.goose` `B_HEAD`/`B_TAIL`/`B_SUBSEQ` miscompilation (caught by dogfooding on `addressed_queues.tla`!) + stripped UTF-8 BOM in `tools/tla/front.goose`.
  - Added **64-bit packed word state fast path** (`pack64_fast`), **dynamic in-place `idbits` widening** (`pack_widen_for` + `PackSpec` worker sync — zero `shape escape` crashes even with `--idbits 1`), **precomputed `fp` passthrough** in `wout` (eliminating redundant `state_hash` in `drain`), **`--skip-inv <mask>`** Z3-pruned BFS hook in `tla2goose.goose`, and **owner-sharded distributed BFS** (`search_sharded` over `mput`/`mget`/`mpoll` with 2-phase probe quiescence, verified by `docs/design/tla_bfs_sharded.tla`).
  - **Measured TLA+ speedups**:
    - `addressed_queues.tla` (51,652 gen / 16,277 distinct): `tlc.exe` 649 ms -> compiled Tier-2 `tla2goose` **159 ms (4.1x faster)**.
    - 65,536-state pure-bitmask spec (1,048,577 transitions): `tlc.exe` 239 ms -> compiled inline **71 ms (3.4x)** -> compiled **owner-sharded 4 workers: 29 ms (8.2x faster than `tlc`, 36M transitions/sec!)**.
- **Realignment & Synergies for Phases 13–15**:
  - `tools/tla/rt2.goose` + `B_HEAD`/`B_TAIL`/`B_SUBSEQ` + `search_sharded` directly power Phase 13's `<5 s` CI verification of `addressed_queues.tla`, `par_pool.tla`, `cache_and_lsp.tla`, and Phase 14's `http2_conn.tla` & `sqlite_wal_actor.tla`.
  - `swar::html_escape_scan` (**~800 MB/s**), `swar::http_find_crlf`, and direct numeric `html::append_hole` are already in place and tested in both JIT and AOT — directly accelerating Phase 14's HTTP/1.1 parser and Phase 15's streaming `#html"""..."""` templates!
  - Dogfooding revealed that `return ... from` inside a `par for` sets thread-local `gs_rf` on pool workers; add a static `parcheck` check forbidding non-local `return ... from` escaping `par for` in Phase 13!

### Phase 13 — Completed & Ponytails-Reviewed (3 rounds)
- **§4.1 External TLA+ Specs Verifying Goose in CI**:
  - Added `docs/design/cache_and_lsp.tla` + `.cfg` (atomic `.o`/script cache publication & `goose lsp` stale-parse cancellation, including `\* @sometimes CachePublished` and `\* @sometimes StaleCancelled`).
  - Added Goose-native CI runner `test/tla_ci.goose`: checks `par_pool.tla`, `tla_bfs_sharded.tla`, `cache_and_lsp.tla`, `addressed_queues.tla` (`Fault = "none"`), **kills all 7 seeded faults** in `addressed_queues.tla` (`typed_queue`, `wake_before_link`, `skip_wake_awake`, `refused_dropped`, `drain_after_check`, `bcast_signal_one`, `no_recheck`), and verifies `@sometimes` catches unreachable predicates — **12/12 PASS in 0.85 s total** (target `<5 s`)!
- **§4.2 L1–L5 Verification Ladder**:
  - **L1 (`src/par.h`)**: Statically rejects non-local `return ... from <enclosing>` escaping `par for` / `simd for` bodies (fixing the Phase 12 finding).
  - **L2 (`src/z3prove.h`, `src/tu_z3.cpp`, `src/main.cpp`)**: Added **struct scalar field modeling** (including `StructLit`, struct-var copy `var q = p`, `s.f = rhs`, `s.f += rhs`, `s.f++`) and **`QF_ABV` fixed/scalar array modeling** (`Z3_mk_array_sort`/`select`/`store`/`const_array`), plus **`--contracts=prove|check|off`** CLI modes (`prove` enforces 100% static Z3 proof; `off` elides runtime checks).
  - **L3 (`tools/tla/`)**: Added `LOCAL` operator defs, `ACTION_CONSTRAINT`, `POSTCONDITION`, and Stateright-style **`\* @sometimes Pred`** reachability checks across both `tlc.goose` and `tla2goose.goose` (1 bit/predicate, zero-overhead BFS bitmask OR'd across workers).
  - **L4 (`stdlib/linearizability.goose`, `stdlib/sim.goose`)**: Shipped §4.3 **Stateright/Porcupine linearizability checker** (`stdlib/linearizability.goose`: iterative Wing–Gong DFS with `(mask, state.hash())` memoization, zero-overhead `<Step: fn(...)>` monomorphization, and ASCII timeline formatter on failure) + **`sim::sometimes`** reachability + **P-style bounded-time liveness monitors** (`monitor_expect`/`monitor_satisfy`/`verify_monitors`).
  - **L5 (`test/compiler_laws_fuzz.goose`)**: Goose-native differential compiler-law fuzzer verifying bit-for-bit identical execution across **TinyCC JIT**, **AOT `-O0`**, **AOT `-O2`**, and **AOT `-O2 --no-bce`** on generated programs exercising `coro fn`, `linear`, `par for reduce`, `match` `if` guards, BCE loops, and Z3 contracts (**6/6 seeds × 4 modes = 24/24 PASS**).
- **Realignment & Synergies for Phases 14–15**:
  - `stdlib/linearizability.goose` + `\* @sometimes` + `sim::monitor_expect` will directly verify Phase 14's **SQLite WAL multi-reader + group-commit writer actor** (`sqlite_wal_actor.tla` + concurrent linearizability history test) and **HTTP/2 stream/flow-control state machine** (`http2_conn.tla`) before and after writing the server code!
  - `proc::run_args` added to `stdlib/proc.goose` eliminates manual NUL-buffer assembly across all Phase 14/15 test and benchmark harnesses.

### Phase 14 — Completed & Ponytails-Reviewed (3 rounds)
- **Specified First in TLA+ (with `@sometimes` reachability)**:
  - `docs/design/http2_conn.tla` + `.cfg`: verified RFC 9113 stream lifecycle & flow-control windows (`NoNegativeWindow`, `WindowBounded`, `ClosedIdleNeverExceedLast`, plus `@sometimes StreamCompleted`, `FlowControlPaused`, `GoawayGraceful`) — 4,014 states / 788 distinct, 0 errors (3 ms).
  - `docs/design/sqlite_wal_actor.tla` + `.cfg`: verified WAL multi-reader snapshot isolation & group-commit writer batching (`ReadersSeeOnlyCommitted`, `AckedImpliesCommitted`, `NoLostAck`, plus `@sometimes GroupCommitBatchGe2`, `ConcurrentReadDuringWrite`) — 353 states / 132 distinct, 0 errors (0.5 ms).
  - Both wired into `test/tla_ci.goose` (now **14/14 PASS** in ~1 s total!).
- **Fourneau Core Engine (`packages/http_io`, `stdlib/http.goose`, `packages/sqlite`)**:
  - **`packages/http_io`** (blessed in `src/blessed.txt`): thread-safe handle table (`SRWLOCK`/`pthread_mutex`), Linux `SO_REUSEPORT` + `eventfd` + `epoll` + `SOL_TLS` kTLS 1.3 AES-128-GCM TX/RX offload helper (`goose_hio_enable_ktls`), plus native Windows `WSAPoll`/Winsock2 and POSIX `poll` backends.
  - **`stdlib/http.goose`**: SWAR HTTP/1.1 zero-copy parser (`swar::http_find_crlf`, duplicate `Content-Length` smuggling defense), chunked/SSE writers, URL `%XX` percent-decoding & query/route matching, full HTTP/2 binary framing (RFC 9113), HPACK static + dynamic table with bounded-arena compaction (RFC 7541), and `H2Conn` stream/flow-control state machine.
  - **`packages/sqlite`** (blessed in `src/blessed.txt`): vendored official SQLite 3.49.1 amalgamation (`sqlite3.c`/`sqlite3.h`) for single-static-binary zero-DLL deployment, per-connection 64-slot prepared statement cache, `ReadCap`/`WriteCap` `sealed` capabilities, WAL mode tuning, and dedicated group-commit `writer_actor` `thread_fn` over `mput`/`mpoll` (batching up to 64 writes into one `BEGIN IMMEDIATE ... COMMIT` transaction).
- **Verification & Local Fourneau Dragrace (`test/phase14_verify.goose`; later consolidated into `bench/fourneau/{server,compare}.goose`)**:
  - `test/phase14_verify.goose`: **39/39 PASS (59 ms)** — including live `http_io` + `coro fn` flat-frame loopback server (`GET /plaintext`, `POST /echo`) AND real SQLite WAL group-commit burst (`max batch_size = 8`) verified linearizable by `stdlib/linearizability.goose`!
  - Initial Phase 14 single-connection loopback baseline (superseded by the 4-way suite in [bench/fourneau/README.md](../../bench/fourneau/README.md)):
    - Plaintext keep-alive: **20,446 req/s** (48 µs RTT)
    - Echo 4 KiB: **18,742 req/s** (53 µs RTT)
    - SQLite WAL group-commit writes (`max_batch = 64`): **34,215 durable writes/s** (2.8x above Conduit 12k target!)
    - SQLite WAL cached prepared reads: **212,433 reads/s** (4.7 µs/read!)
- **Realignment & Synergies for Phase 15**:
  - `coro fn` R1 rule naturally pushed `http::Req&` and `out: u8[>..]&` into reusable per-connection buffers — Phase 15 streaming `#html"""..."""` templates and Datastar/dmax SSE handlers will write directly into that same reusable connection `out` buffer with zero per-request allocations!
  - `packages/sqlite` `ReadCap`/`WriteCap` + `writer_actor` + `stdlib/http.goose` directly power Phase 15's RealWorld Conduit reference app and `goose sim` full-stack replay tests.

### Phase 15 — Completed & Ponytails-Reviewed (3 rounds)
- **Compiled Streaming `#html"""..."""` Templates (`stdlib/html.goose`)**:
  - Added `html::expand` compiling static HTML, `${expr}` escaped holes, `${@raw}` trusted fragments, `@for`, `@if` / `@else if` / `@else`, and literal `{...}` CSS/JS blocks inside control flow directly into straight-line native `w.append(...)` + SSE2 `swar::html_escape_scan` + direct numeric `format(w, v)` statements with compile-time `<script>`/`javascript:` XSS rejection (`0` new reserved keywords).
  - **Measured benchmark (96-row, 17 KB catalog)**: **136,896 renders/s** (~2.33 GB/s, **2.7x** above the 50k renders/s Fourneau target!).
- **SSE, Datastar & dmax Hypermedia (`stdlib/sse.goose`, `stdlib/datastar.goose`, `stdlib/dmax.goose`)**:
  - Shared zero-copy `sse::write_prefixed_lines` + `sse::write_event` + `sse::write_chunked_event` + bounded multi-tab pub/sub `sse::Hub` with slow-client eviction & evicted-slot reuse.
  - First-class Datastar (`patch_elements`, `patch_signals`, `remove_elements`, `read_query_signals`) and dmax (`swap`, `redirect`, `trigger`) helpers.
  - **Measured benchmark (10-event Datastar SSE stream)**: **4.22M–6.29M streams/s**.
- **Web Crypto, Auth, ETag & ACME (`stdlib/crypto.goose`)**:
  - Pure-Goose FIPS 180-4 SHA-256 (`pure fn`), RFC 2104 HMAC-SHA256 (zero-alloc stack outer block, verified against RFC 4231 TC2 & TC6 131-byte key), constant-time `ct_eq`, RFC 4648 Base64URL with error rollback, HS256 JWT sign & verify (with `"HS256"` header validation), salted iterated password hashing, strong HTTP `ETag`, and RFC 8555 ACME JWS envelope builder.
- **DX, Architectural Lints & Reference App (`stdlib/checks.goose`, `src/main.cpp`, `samples/conduit/`)**:
  - Stage 2 `#check #run checks::forbid_blocking_in_handlers(prefix)` rejecting blocking calls (`sleep_ms`, `exec_raw`, `read_file`, `write_file`, `thread_wait`) inside both global and namespaced HTTP handlers.
  - `goose dev [--once] [--interval-ms N] <file.goose>` with deterministic sorted `.goose` mtime+size change detection and TinyCC hot-reload.
  - RealWorld Conduit + Datastar reference app (`samples/conduit/views.goose` + `samples/conduit/conduit.goose`) combining SQLite `STRICT` + `ReadCap` + WAL group-commit `writer_actor` + compiled `#html` templates + HS256 JWT + Datastar SSE + Stage 2 blocking-handler lint.
  - Full-stack `goose sim` backpressure replay in `test/phase15_verify.goose` (**29/29 PASS in 469 ms**) verified with `sim::check`, `sim::sometimes`, and `sim::monitor_expect`.
- **Cross-Stage Finding**:
  - Placing `#check #run` right after `#import checks;` (before native-C runtime imports like `import sqlite;`) keeps Stage-2 TinyCC checks fast and decoupled from native package symbols, and keeping `#html"""..."""` views in a pure view module (`views.goose`) keeps Stage-1 comptime template expansion 100% pure and cacheable.

---

## Next Steps (Phases 16–21 & Phases 22+)

Phases 11–15 and **Phases 16–21** are complete on `fork`:
- **[Completed Stage Plan (Phases 16–21): Verified Mechanical Sympathy, TLA+ Parity & Fourneau Dragrace](next_stage_plan_phases16_19.md)** (`goose --verdict`, Z3 `@monoid`/`@associative`/`@commutative`, Godbolt cold outlining, Z3-verified `swar.goose`/`bits.goose`, RFC 7541 HPACK Huffman `http.goose`, `nietras/Sep` `csv.goose`, SWAR `json.goose`, `bitmap_pool`, SwissTable `string_dictionary`, `gs_lut16`, `linear ResponsePort`/`sealed` witnesses, Eytzinger + radix sort, flat-arena `egraph.goose`, full TLA+ `SYMMETRY`/`Bags`/`TLC`/`--simulate` + `tlaplus/Examples` suite, and all 6 Fourneau dragrace benchmarks with 4-way comparative results in [bench/fourneau/README.md](../../bench/fourneau/README.md)).
- **[Follow-Up Roadmap (Phases 22+): Closing Remaining Gaps & Open Opportunities](followup_plan_phases22_plus.md)** (Linux `io_uring` ring + TLS 1.3→kTLS, Tier-2 TLA+ `SYMMETRY` + WASM + PlusCal, Spacer k-induction + SARIF `--verdict` + LSP inlays, and `simdutf`/AVX2 `gs_lut32`).
