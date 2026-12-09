# Next Stage Plan (Phases 16–21): Verified Mechanical Sympathy, TLA+ Parity & Fourneau Dragrace

> **Status:** Active plan after **Phases 11–15** ([next_horizon_plan.md](next_horizon_plan.md), completed on `fork` at `0ef4b5ce`, synced with upstream `aardappel/goose` `fb318d84` at `1d20afdf`).
> **Inputs Evaluated:**
> 1. [research_mechanical_sympathy_simd_swar_apl.md](research_mechanical_sympathy_simd_swar_apl.md) — *Mechanical Sympathy in Goose: APL/BQN, SIMD, SWAR & Flat/Intrusive Synergies* (`nietras/Sep`, Lemire/Muła/Langdale/Eisel, Lochbaum/BQN/Singeli, Madrid/SWAR, Godbolt, VLDB coroutine MLP, Khuong/Morin Eytzinger).
> 2. [research_bend2_interaction_nets_laws.md](research_bend2_interaction_nets_laws.md) — *Principled Ideas from Bend2, Interaction Nets & Algebraic Laws — An 80/20 Lens for Goose* (relational `fast == spec` laws, `goose --verdict`, `#run` `{==}` finite reflection, erased sealed witnesses, Lafont monoid confluence, linear dual-port protocols, flat-arena e-graphs).
> 3. **TLA+ Gap Audit (`tools/tla/` vs. `mattzcarey/everystate` & `tlaplus/Examples`)** — live codebase audit closing syntax, standard-module, `.cfg`, symmetry, and simulation gaps.
> 4. **Roux / Fourneau Dragrace Parity Audit** — full 6-benchmark suite (`Plaintext`, `Echo`, `Templates`, `SSE`, `Churn`, `Conduit`) + submission instructions + local comparative benchmarks (Goose Fourneau vs. Node.js, Python, and native C).
> **Hard Constraints:** **0 new reserved keywords**, Ponytails discipline (smallest complete change, zero bloat), measurable native Clang/GCC benchmarks (`-O2`), and machine-checked verification (Z3 / `#run` `{==}` / TLA+ / `--verdict`) on every phase.

---

## 1. Critical Evaluation & Live-Codebase Audit

Before committing to work, both research documents were audited directly against `fork` (`0ef4b5ce`) to separate **genuinely untapped high-ROI wins** from **already-landed work**, **syntax mismatches**, and **explicit rejects**:

### 1.1 Already Landed or Needs Re-scoping (Do Not Duplicate)
| Research Proposal | Live Codebase Reality (`0ef4b5ce`) | Adjusted Action |
|---|---|---|
| **BCE `i + K <= s.len` for `load_le64`/`match_byte16`** *(Mech. Sympathy Tier 2 #5)* | **Already landed** in `src/bce.h` (`ProvenCond`, L3162). | Keep only the **unimplemented half**: Godbolt's `GS_UNLIKELY` + `__attribute__((cold, noreturn))` panic outlining in `src/runtime/runtime.h` & `src/codegen*.h` (currently 0 occurrences). |
| **Streaming `#html"""..."""` templates** *(Mech. Sympathy Tier 1 #2)* | **Already landed** in Phase 15 (`stdlib/html.goose`, **134k–137k renders/s** on 96-row 17 KB catalog). | Keep only static-length `out.reserve(...)` pre-sizing in `html::expand` + streaming `html::render(out, ...)` for non-macro `html"""..."""`. |
| **Bit-parallel NFA to prevent ReDoS in `stdlib/regex.goose`** *(Bend2 Idea 7)* | **Already immune to ReDoS**: `stdlib/regex.goose` compiles a Thompson NFA to eager forward/reverse DFAs (`O(N)`). | **Drop** bit-parallel NFA rewrite; instead upgrade `regex.goose`'s scalar skip-loop with `match_byte16` and inherit the `string_dictionary` SwissTable upgrade. |
| **`own` handles & `sealed struct`** *(Bend2 Ideas 3 & 5)* | Goose already has **`linear T`** type qualifiers (checked across `coro fn` `yield`) and **`sealed` fields** (`struct ReadCap { sealed h: i64 }`), with **0 new keywords**. | Map directly onto existing `linear` + `sealed` (extend C codegen to erase 0-byte `sealed` witness structs rather than inventing `own` or `sealed struct`). |

### 1.2 Explicit Reject List (Low ROI / Fights Goose's Architecture)
- **Dynamic Interaction-Net Heap Runtime (HVM1/HVM2)**: Even Bend2 abandoned dynamic graph reduction for BendRT/C; pointer-chasing 16B nodes destroys 64B `soa struct` alignment and AVX2/SSE2 throughput.
- **Dependent Types / Manual Proof Terms / Ghost Code**: Violates Goose's zero-ghost-code rule (`contracts_smt_comptime.md §1.2`); Z3 bitvectors + `#run` `{==}` reflection + `--contracts-prop` cover our real bug classes automatically.
- **Reference Counting / Perceus Reuse**: Goose is value-oriented on flat stacks/regions with no refcounted heap.
- **Portable `pext`/`pdep` in hot loops**: 18-cycle microcoded trap on AMD Zen 1/2 and missing on ARM; use 256-entry `pshufb` LUT + broadword `select64` instead.
- **Per-short-string extern SIMD calls**: Already shown to regress on `<64B` strings (`research_lemire.md`); use inline 8B SWAR for short tokens and 64B `byte_mask64` for whole-buffer scans.

### 1.3 Why Combining Both Papers Multiplies Value ("Verified Mechanical Sympathy")

The two papers form a single closed loop rather than two separate tracks:
- **Mechanical Sympathy** proposes high-leverage, branchless bit-twiddling (`prefix_xor64`, `odd_backslash_mask`, `ascii_lower8`, `parse_eight_digits`, broadword `select64`, `pshufb` nibble tables, 4-bit HPACK Huffman DFA, 2-level bitmap pools, `coro fn` prefetch rings) — all notoriously prone to subtle carry-bleed, off-by-one, or schedule-order bugs.
- **Bend2 / Interaction-Net Laws** provide the exact zero-runtime-cost verification tools to make every one of those optimizations **mathematically boring and safe**:
  1. **Rung 0 (`#run` `{==}` Reflection):** Exhaustively proves finite tables ($\le 65{,}536$ inputs — HPACK Huffman DFA, `pshufb` nibble LUTs, 256-entry `compress` LUT) at compile time in `<2 ms`, with 0 Z3 solver drift.
  2. **Rung 1 (`linear` + 0-byte `sealed` Witnesses):** Erases compile-time proofs (`SafeHtml`, `ValidUtf8`, `ValidH2Window`) and dual-port protocol obligations (`linear ResponsePort`) to **0 runtime bytes**.
  3. **Rung 2 (Z3 Relational & Confluence Laws):** Proves `fast_swar(x) == spec(x)` exhaustively over all $2^{64}$ bitvectors and proves `par for reduce` custom combiners satisfy monoid confluence (identity + associativity + commutativity).
  4. **Rung 3 (`goose --verdict`):** Single machine-auditable pass/fail gate summarizing proven/kept/vacuous contracts, `extern`/`trusted`/`as!` escape surface, and optional V2 mutant kill rate.
  5. **Rung 4 (`tools/tla` + Flat-Arena `#run` E-Graph):** Model-checks concurrent interleavings and runs Z3-verified algebraic fusion without phase-ordering bugs.

---

## 2. Roadmap Overview (Phases 16–19)

| Phase | Theme | Core Deliverables | Exit Gate |
|---|---|---|---|
| **Phase 16** | **Trust Gate & Verified Bit-Algebra** | `goose --verdict [--mutate]`, Z3 `par reduce` monoid confluence, Godbolt `GS_UNLIKELY`/`cold` panic outlining, APL/BQN `bits.goose` quartet + `swar.goose` 8B primitives proved via Z3 `fast == spec` + `#run` `{==}` | `goose --verdict` exits 0 with 0 vacuous checks; 100% of new SWAR/bits kernels Z3-proved over $2^{64}$ + 3–6× faster `bits::where`/`compress` |
| **Phase 17** | **Fourneau & Stdlib Mechanical-Sympathy Turbo** | `http.goose` SWAR + `soa Header` + `#run` `{==}`-verified 4-bit HPACK Huffman DFA; `nietras/Sep` `csv.goose`; SWAR `json.goose`; 2-level bitmap `slot_pool.goose`; SwissTable `string_dictionary` & `ordered_dictionary`; `regex.goose` SIMD skip + `html.goose` pre-reserve | 10–25× CSV, 2–4× JSON & HTTP/1.1 parse, `curl --http2` Huffman interop green, 37% smaller dict index, 64× smaller pool free metadata, all codec round-trip laws pass `--contracts-prop` |
| **Phase 18** | **Coroutine MLP, `gs_lut16` & Zero-Cost Linear/Sealed Protocols** | `coro fn` + `prefetch_read` 16-wide MLP ring in `tools/tla/engine.goose` `fps_add` (+ optional Madrid 95%-load SWAR Robin Hood); single `gs_lut16` (`pshufb`/`vqtbl1q_u8`/SWAR) unlocking `simdutf` UTF-8 + `vpshufb` Base64 + `bits::compress`; 0-byte `sealed` witnesses & `linear ResponsePort` in `http.goose`; Eytzinger search & `soa` LSD Radix Sort | 2.5–4× DRAM-bound TLA+ `fps_add` throughput; 2–4× Base64 & multibyte UTF-8; 0-byte runtime proof erasure verified via `sizeof`/disassembly; forgotten HTTP reply is a compile error |
| **Phase 19** | **Flat-Arena E-Graphs & Linux Fourneau Dragrace** | Pure-Goose `stdlib/egraph.goose` (`soa struct` + `u32` IDs + Z3-verified rewrite rules) applied to `tools/tla/` next-state simplification & columnar query fusion; full Linux 5.10+ / WSL2 verification & 6-benchmark Fourneau dragrace (`io_uring` + `SO_REUSEPORT` + `SOL_TLS` kTLS + HTTP/2 Huffman + Conduit) | E-graph rules 100% Z3-verified, measurable TLA+ state-expansion speedup; Linux `io_uring`+`kTLS` + all 6 Fourneau benchmarks passing under `goose --verdict` |
| **Phase 20** | **TLA+ Completeness & EveryState Parity** | `SYMMETRY` + `TLC!Permutations(S)`, `CHECK_DEADLOCK`, `ALIAS`, `\div`, `^`, parameterized `LET f(x) == ...`, standard `Bags` module, `FiniteSets!IsFiniteSet`, `TLC!{SortSeq,Print,PrintT,Assert,RandomElement}`, `--simulate` random trace exploration, and `tlaplus/Examples` conformance + dogfood suite | Classic `tlaplus/Examples` corpus (DieHard, TwoPhase, MissionariesAndCannibals, EWD840, Peterson, Bakery, DiningPhilosophers, Paxos/Voting) passes with exact TLC state counts; `SYMMETRY` yields exact $n!$ state reduction on Goose's own specs |
| **Phase 21** | **Full Roux/Fourneau Dragrace Parity & Comparative Benchmarks** | All 6 dragrace server benchmarks & variants (`Plaintext`, `Echo`, `Templates` 96-row, `SSE` Datastar 10-event, `Churn` non-keepalive, `Conduit` CRUD+SQLite+JWT+SSR), unified HTTP server + multi-client load harness, race submission guide (`bench/fourneau/README.md`), and local apples-to-apples benchmarks (Goose Fourneau vs. Node.js vs. Python vs. C) | All 6 dragrace endpoints + variants pass functional & stress checks; reproducible comparative numbers published in `bench/fourneau/README.md`, `docs/design/`, and PR #1 |

---

## 3. Detailed Phase Specifications

### Phase 16 — Trust Gate & Verified Bit-Algebra Foundations

1. **`goose --verdict [--mutate] <file>`** (`src/main.cpp`, `src/z3prove.h`, ~80 LOC C++)
   - Aggregates compiler-known trust facts into one deterministic report + exit code (`0 = PASS`, `1 = FAIL`):
     - Contracts: `proven / total`, `vacuous` count (must be 0), `kept` checks.
     - Escape surface: exact count & locations of `extern`, `trusted`, and narrowing `as!` reachable from the module (reusing `--audit`).
     - Optional `--mutate`: runs V2 mutant kills on `ensures`/laws and reports kill rate.
2. **Z3 Monoid Confluence Check for `par for reduce`** (`src/z3prove.h`, ~50 LOC C++)
   - For custom pure combiners `op(a, b)` with identity `id` in `par for reduce` / `par simd for reduce`, automatically emit Z3 checks for:
     - Left & right identity: `op(id, x) == x` and `op(x, id) == x`
     - Associativity (strong confluence): `op(op(a, b), c) == op(a, op(b, c))`
     - Commutativity (for unordered worker aggregation): `op(a, b) == op(b, a)`
   - Catches schedule-dependent parallel bugs (e.g., wrong identity `0` for `min`, non-associative saturation) in `<5 ms` at compile time.
3. **Godbolt I-Cache & uOp-Cache Hygiene** (`src/runtime/runtime.h`, `src/codegen*.h`, ~35 LOC C++)
   - Define `GS_UNLIKELY(x)` (`__builtin_expect(!!(x), 0)`) and mark `gs_fail` / `gs_oob` / `gs_abort` helpers `GS_COLD` (`__attribute__((cold, noreturn, noinline))` on Clang/GCC).
   - Wrap emitted bounds/tag/overflow checks in `GS_UNLIKELY(...)` so Clang/GCC outline panic code out of hot loops and keep inner loops inside the CPU's Decoded Stream Buffer (uOp cache).
   - Verify with `goose --emit-c` + `objdump -d` on hot SWAR/SIMD loops.
4. **APL/BQN Structural Quartet + SWAR Building Blocks (Z3 & `{==}` Verified)**
   - [stdlib/swar.goose](../../stdlib/swar.goose): add `lt8`, `ascii_lower8`, `is_eight_digits`, `parse_eight_digits`, `prefix_xor64`, `odd_backslash_mask` (Langdale–Lemire carry formula), and broadword `select64` (Vigna/Knuth, 0 branches, 0 `pdep`).
   - [stdlib/bits.goose](../../stdlib/bits.goose): add 8-unrolled branchless `where(m, out: u32[>..]&)`, `compress<T>(m, src, dst)` (sparse `tzcnt`/`blsr` + dense 256-entry LUT), `select_kth`, `prefix_xor`, and tail-safe `not`.
   - **Verification (Bend2 Ideas 1 & 2):**
     - Write relational `pure fn` laws (`ensures fast(x) == spec(x)`) proved exhaustively over all $2^{64}$ inputs via `--contracts=prove`.
     - Prove every $\le 65\text{K}$-entry LUT via `#run` `{==}` exhaustive compile-time reflection (`<2 ms` in TinyCC, 0 Z3 drift).

### Phase 17 — Fourneau & Stdlib Mechanical-Sympathy Turbo

1. **`stdlib/http.goose` Full Hot-Path Upgrade** (~160 LOC)
   - 4-byte `load_le32` HTTP method dispatch (`"GET "`, `"POST"`, `"PUT "`, `"DELE"`).
   - Branchless SWAR `ascii_lower8` length-prefixed header comparison (`eq_ci`) + `parse_eight_digits` for `Content-Length`.
   - `byte_mask64` / 8B SWAR span-copy `url_decode` (matching `html::escape`'s ~800 MB/s pattern).
   - Pack `Req` & `HpackTable` header metadata into `soa struct Header { name_off: u32, name_len: u16, val_off: u32, val_len: u16 }` (12 B vs. 32 B per header, 64B cache-line aligned, single `.len` for BCE).
   - Batch all 9 bytes of `h2_write_frame` in a stack `u8[9]` + single `out.append` (removing 9 capacity checks); single-load `h2_read_frame`.
   - **`#insert #run`-generated 4-bit HPACK Huffman DFA** (RFC 7541 Appendix B, ~4 KB L1-resident table), **exhaustively `{==}`-verified at compile time** against the RFC bit-code table -> removes `if huffman { return false; }` and enables real browser & `curl --http2` traffic!
2. **`stdlib/csv.goose` (`nietras/Sep` Engine)** (~110 LOC)
   - Single 64-byte `byte_mask64` pass for `{sep, '\n', '\r', '"'}`.
   - Predictable branch on `(quote_mask | in_quote_carry) == 0` -> **unquoted fast path** (95%+ of CSVs: zero quote state machine, 8-unrolled `tzcnt`/`blsr` into flat `col_ends: u32[>..]`).
   - Quoted path uses Z3-proved `prefix_xor64(quote_mask) ^ in_quote_carry`.
   - Preserve exact RFC 4180 error semantics and verify round-trip laws via `--contracts-prop`.
3. **`stdlib/json.goose` SWAR Fast Paths** (~80 LOC)
   - Inline 8-byte SWAR `plain()` / `format_escaped()` (`lt8(0x20) | eq8('"') | eq8('\\')`) and `scan_string`, plus `parse_eight_digits` in `scan_number`.
   - Whole-document `simdjson` Stage-1 scanner (`odd_backslash_mask` + `prefix_xor64` + `bits::where`) for large payloads (`>= 256 B`).
4. **2-Level 64-Way Bitmap `slot_pool` & SwissTable String/Ordered Dicts** (~170 LOC)
   - Upgrade [stdlib/slot_pool.goose](../../stdlib/slot_pool.goose) (or add `bitmap_pool`) with 2-level 64-way free-bitmap (`l0`, `l1`: 1.016 bits/slot vs. 8 B/slot, O(1) lowest-free-slot `ctz` alloc, O(live) 64-slot/cycle timeout sweep, Z3 level-consistency invariant).
   - Upgrade [stdlib/string_dictionary.goose](../../stdlib/string_dictionary.goose) & [stdlib/ordered_dictionary.goose](../../stdlib/ordered_dictionary.goose) to `soa struct { tag: u8, idx: u32 }` + `match_byte16` (87.5% load, 37% smaller index) and replace `sd_add`'s byte-by-byte push loop with `d.bytes.append(key)`.
   - Upgrade `stdlib/regex.goose`'s scalar skip-loop with `match_byte16` and add static-length `w.reserve(...)` pre-sizing to `stdlib/html.goose`.

### Phase 18 — Coroutine MLP, `gs_lut16` & Zero-Cost Linear/Sealed Protocols

1. **`coro fn` + `prefetch_read` Memory-Level Parallelism (MLP)** (~70 LOC)
   - Add a 16-wide batched `prefetch_read` ring (and flat `coro fn` multi-hop helper for chained/tree lookups) in `tools/tla/engine.goose` `fps_add` to hide 80–100 ns DRAM latency across L1/L2 Line Fill Buffers (**2.5–4×** throughput on >10M-state specs).
   - Benchmark Madrid's 4+4-bit sublane SWAR Robin Hood (95% load, 0 tombstones, 1B metadata) for memory-bound `tools/tla` `stab` (~21% RAM reduction).
2. **Single Universal Shuffle Primitive `gs_lut16`** (`src/runtime/runtime_ext.h`, ~45 LOC C + `#run` nibble synthesizer)
   - `gs_lut16(idx16, lut16)` mapped to SSSE3 `_mm_shuffle_epi8` (`pshufb`) / NEON `vqtbl1q_u8` / TinyCC host call / portable SWAR fallback, verified for exact cross-backend parity.
   - Pair with a `#run` 2-nibble LUT synthesizer (`lo_lut[c & 15] & hi_lut[c >> 4]`) + `{==}` verification to unlock:
     - Keiser–Lemire 3-table `simdutf` multibyte UTF-8 validation in `std.goose`,
     - Muła–Lemire `vpshufb` Base64 in `stdlib/base64.goose` (**2–4×**),
     - 256-entry `pshufb` LUT for `bits::compress` (zero `pext` Zen 1/2 penalty).
3. **Zero-Cost Erased `sealed` Witnesses & `linear` Dual-Port Protocols** (~120 LOC compiler + stdlib, **0 new keywords**)
   - Allow 0-byte `sealed` witness structs (e.g., `struct ValidUtf8 { sealed _empty: u8[0] }` or empty struct with module-private constructor) to erase completely to 0 bytes / 0 registers in C codegen.
   - Introduce `linear ResponsePort` & `linear StreamPort` in `stdlib/http.goose` (reusing existing `linear` checked across `coro fn` `yield`) so every handler must consume its response port via exactly one terminal call (`send_response`, `start_sse`, or `abort_stream`) — turning forgotten replies and double-sends into compile errors.
4. **Eytzinger BFS Search & `soa` LSD Radix Sort** (`stdlib/std.goose`, ~120 LOC)
   - Branchless `eytzinger_lower_bound` with 4-level-ahead `prefetch_read(arr[k * 16])` for static sorted tables (routes, HPACK, symbol tables — **2–4×** faster than binary search).
   - 8-bit 4/8-pass LSD Radix Sort (with constant-byte pass skipping) for numeric arrays & `soa struct` sort-by-column (**4–8×** faster than comparison sort).

### Phase 19 — Flat-Arena E-Graphs & Linux Fourneau Dragrace Validation

1. **Flat-Arena E-Graph Library (`stdlib/egraph.goose`, ~300 LOC pure Goose)**
   - Built on `soa struct` + 4-byte `u32` e-class/e-node IDs + union-find + SwissTable hash-consing — 100% flat, zero pointer chasing, usable inside `#run`.
   - **Z3 Soundness Contract:** Every rewrite rule `lhs => rhs` in a ruleset is checked once by Goose's Z3 bitvector solver (`--contracts=prove`) before saturation runs.
   - **Three High-Leverage Applications:**
     1. `tools/tla/tla2goose.goose`: simplify next-state predicates & guard expressions before Tier-2 C emission (reducing per-transition instructions).
     2. Compile-time `#run` SWAR kernel cost-guided synthesis (discovering minimal branchless bitvector expressions under hardware cost weights).
     3. Columnar `soa` / SQLite query predicate fusion (`filter` + `map` pushdown).
2. **Full Linux 5.10+ / WSL2 Fourneau Validation & 6-Benchmark Dragrace**
   - Build and stress-test `packages/http_io`'s Linux-native `io_uring` + `SO_REUSEPORT` + `epoll` + `SOL_TLS` kTLS 1.3 paths (where Linux kernel 5.10+/WSL2 is available; compile-verified and Windows-native verified otherwise).

### Phase 20 — TLA+ Completeness, EveryState Parity & `tlaplus/Examples` Conformance

Live audit of `tools/tla/` (`front.goose`, `interp.goose`, `engine.goose`, `tla2goose.goose`, `tlc.goose`) against `mattzcarey/everystate` and `tlaplus/Examples` identified exact, surgical gaps whose closure lifts Goose's TLA+ checker from "TLC subset" to broad real-world TLA+ parity while keeping our 61–250× Tier-2 compiled speedup:

1. **`.cfg` Directives & State-Space Reduction**:
   - **`SYMMETRY <Def>` + `TLC!Permutations(S)`**: canonicalize states across symmetry permutations (min-fingerprint canonical representative) in `tlc.goose` and `tla2goose.goose` — cuts distributed protocol state spaces by $n!$ (6×–120×) and dogfoods directly on `addressed_queues.tla`, `http2_conn.tla`, and `sqlite_wal_actor.tla`!
   - **`CHECK_DEADLOCK FALSE | TRUE`** in `.cfg` + `--no-deadlock` CLI flag (unblocks terminating specs like DieHard, Hanoi, TwoPhase).
   - **`ALIAS <Def>`** in `.cfg` for custom readable counterexample traces (matching TLC & EveryState).
2. **Operators, Syntax & Standard Modules**:
   - **`\div` (TLA+ floor integer division)** and **`^` (integer exponentiation)** in lexer, parser, `interp.goose`, and `tla2goose.goose`.
   - **Parameterized `LET f(x, ...) == body IN expr`** (closing `front.goose:821`'s 0-arg `LET` limitation).
   - **Standard module `Bags`** (`IsABag`, `BagToSet`, `SetToBag`, `BagIn`, `EmptyBag`, `CopiesIn`, `BagUnion`, `BagCardinality`, `SubBag`, `(+)`, `(-)`).
   - **`FiniteSets!IsFiniteSet(S)`** and **`TLC!{Permutations, SortSeq, Print, PrintT, Assert, RandomElement}`**.
3. **Random Simulation Mode (`--simulate [--seed N] [--depth D] [--traces T]`)**:
   - EveryState/TLC-style random trace exploration using SplitMix64 (same RNG as `stdlib/sim.goose`), checking invariants, `ACTION_CONSTRAINT`, and `\* @sometimes` reachability on huge state spaces that exceed BFS memory.
4. **Dogfooding & `tlaplus/Examples` Conformance Suite (`test/tla_examples_verify.goose`)**:
   - Verify classic `tlaplus/Examples` specs (DieHard, TwoPhase, MissionariesAndCannibals, EWD840, Peterson, Bakery, DiningPhilosophers, Voting/Paxos) against exact known TLC distinct-state counts, plus `SYMMETRY` verification on Goose's own specs in `test/tla_ci.goose`.

### Phase 21 — Full Roux / Fourneau Dragrace Parity, Submission Kit & Comparative Benchmarks

1. **Complete 6-Benchmark Fourneau Server & All Variants (`bench/fourneau/server.goose`)**:
   - Single runnable Goose HTTP/1.1 + HTTP/2 (with Phase 17 HPACK Huffman!) + SQLite WAL server supporting every dragrace benchmark & variant on configurable `--port` / `--workers`:
     1. **`Plaintext`** (`GET /plaintext`): `200 OK`, `text/plain`, `"Hello, World!"` (keep-alive + HTTP/2 variants).
     2. **`Echo`** (`POST /echo`): echoes arbitrary 4 KiB request body zero-copy.
     3. **`Templates`** (`GET /templates`): compiled streaming `#html"""..."""` 96-row (~17 KB) catalog with HTML escaping & `@for`/`@if`/`@else`.
     4. **`SSE`** (`GET /sse` + `/sse/datastar`): 10-event Datastar/dmax SSE stream (`text/event-stream`).
     5. **`Churn`** (`GET /churn`, `Connection: close`): rapid accept/serve/close connection churn exercising `slot_pool` bitmap recycling.
     6. **`Conduit`** (`/api/users`, `/api/articles`, `/articles` SSR + Datastar): RealWorld Conduit full-stack SQLite WAL `ReadCap` + group-commit `writer_actor` + HS256 JWT + compiled `#html` views.
2. **Apples-to-Apples Local Comparative Benchmarks (`bench/fourneau/compare.goose` + reference servers)**:
   - Run the **exact same** Goose load driver across **all 6 benchmarks** against identical minimal reference servers running on the **same machine**:
     - **Goose Fourneau** (AOT `-O2`, single static binary)
     - **Node.js** (`node:http`, native V8)
     - **Python** (`http.server` / `sqlite3`)
     - **C baseline** (`clang -O2` Winsock2 keep-alive reference)
   - Measure throughput (req/s), latency (p50/p99 µs), RSS (MiB), and binary size; publish reproducible tables in `bench/fourneau/README.md`, `docs/design/`, and PR #1.
3. **Dragrace Entry & Submission Guide (`bench/fourneau/README.md`)**:
   - Exact build commands (Linux `-O2` with `io_uring` + `SO_REUSEPORT` + `SOL_TLS` kTLS, and Windows native `WSAPoll`), route contracts, `wrk`/`h2load`/`oha` invocations, and checklist for submitting Goose Fourneau to the Roux/Fourneau dragrace.

---

## 4. Tracking & Review Discipline

Each phase follows the same loop proven in Phases 11–15:
1. **Specify / Prove First**: Write TLA+ specs (for concurrency/state machines), Z3 relational laws (`fast == spec`), or `#run` `{==}` reflection checks *before* optimizing.
2. **Measure on Native Clang/GCC (`-O2`)**: Never benchmark TinyCC for SIMD/SWAR wins; verify with paired before/after median-of-N benchmarks + `objdump` inspection.
3. **3-Round Ponytails Review**: Apply [.agents/skills/ponytails/SKILL.md](../../.agents/skills/ponytails/SKILL.md) for 3 rounds before committing each phase, then realign downstream synergies in this plan.

---

## 5. Execution Progress & Cross-Stage Synergy Log

### Phase 16 — Completed & Ponytails-Reviewed (3 rounds)
- **`goose --verdict` (`src/passes.h`, `src/tu_z3.cpp`, `src/main.cpp`)**: Single-command pass/fail audit gate summarizing contracts (`proven/total`, `vacuous`, `kept`, `unknown`), algebraic laws (`proven/total`, `failed`), BCE bounds, non-stdlib escape surface (`extern`, `trusted`, narrowing `as!`), and optional `--contracts-mutate` kill rate.
- **Z3 Algebraic Law / Monoid Confluence (`src/z3prove.h`)**: Added `@associative`, `@commutative`, and `@monoid(id)` verification (0 new keywords) + small pure-fn symbolic inlining (`EvalPureCall`), proving `swar::add8_sat` and custom combiners over all $2^{192}$ triples and rejecting non-associative / wrong-identity combiners with counterexamples (`laws: 12/12 proved`).
- **Godbolt I-Cache / uOp-Cache Hygiene (`src/runtime/runtime.h`, `src/runtime_inline.cpp`, `src/codegen_*.h`)**: Marked `GS_NORETURN` helpers `cold, noinline` on Clang/GCC and wrapped `GS_IDX`, `GS_DIV*`, and emitted `assert` checks in `GS_LIKELY`/`GS_UNLIKELY`.
- **Verified SWAR & APL/BQN Quartet (`stdlib/swar.goose`, `stdlib/bits.goose`)**: Added Z3-proved `ascii_lower8` (5-op carry-free), `is_eight_digits`, `parse_eight_digits` (**2M 8-digit parses in 3 ms = ~5.3 GB/s**), `prefix_xor64`, `odd_backslash_mask` (verified exhaustively across 512 8-bit + cross-word cases), `select64` (broadword, 0 `pdep`), `add8_sat`, carry-free 3-step `msb_to_mask8`, and `bits::{where, compress, prefix_xor, select_kth, not}` (`where` 15 ms vs `each_set` 20 ms on 20,000×10 KB = **1.33× faster**).
- **Synergy Realizations for Phase 17**:
  - Carry-free shift-OR bit-expansion (`msb_to_mask8`) avoids 64-bit carry chains and cuts Z3 bit-blaster effort by ~100×.
  - Because Goose's virtual-region `push` has zero reallocation cost and no pre-clear `memset`, direct unrolled `push` beats `resize(n, 0)` + indexed writes in `bits::where` and `csv::each_record`.
  - `swar::ascii_lower8`, `swar::parse_eight_digits`, `swar::prefix_xor64`, and `swar::odd_backslash_mask` are now Z3-proved and ready to drop straight into `stdlib/http.goose`, `stdlib/csv.goose`, and `stdlib/json.goose` in Phase 17!

### Phase 17 — Completed & Ponytails-Reviewed (3 rounds)
- **`stdlib/http.goose` Mechanical-Sympathy Turbo + Full HPACK Huffman**:
  - Added SWAR `ascii_lower8` `eq_ci`, SWAR `parse_eight_digits` `parse_dec_i64`, 4-byte `load_le32` method dispatch, SWAR span-copy `url_decode`, compact `soa struct ReqHeader { name_off: u32, name_len: u16, val_off: u32, val_len: u16 }` (12 B vs. 32 B/header), and single-`append` 9-byte `h2_write_frame`.
  - Implemented full **RFC 7541 Appendix B Canonical HPACK Huffman** encoder & decoder (8-bit direct prefix LUT + canonical 9..30-bit fallback + strict §5.2 EOS padding validation), verified across all 256 symbols `{==}` and all 8 official RFC 7541 Appendix C.4/C.6 test vectors.
  - **Measured**: `http::parse_request` = **5.40M req/s** (18 ms for 100K full 5-header JSON POST requests).
- **`stdlib/csv.goose` (`nietras/Sep` Engine)**: Upgraded `each_record` with 64-byte `byte_mask64` unquoted scanning + added flat `u32` `scan_tape` (`prefix_xor64` quote mask + unquoted fast path) + SWAR `format_field` -> **2,465 MB/s** (`stdlib_csv.goose`: 2,000 records, 0 wrong).
- **`stdlib/json.goose` SWAR**: Upgraded `plain`, `format_escaped`, `scan_string`, and `scan_number` (guarded `<= 19` digits for `parse_eight_digits`) -> **3.5–4.9 GB/s** (`stdlib_json*.goose` 100% pass).
- **`stdlib/slot_pool.goose`, `stdlib/string_dictionary.goose`, `stdlib/html.goose`**:
  - Added 2-level 64-way `bitmap_pool<T>` (1.016 bits/slot, lowest-slot `ctz` reuse, O(live) `bp_each_live`).
  - Upgraded `string_dictionary` to `soa struct sd_meta { tag: u8, idx: u32 }` (5 B/slot, 37.5% smaller index, 16-wide `match_byte16` SwissTable at 87.5% load, bulk `d.bytes.append(key)`); kept `ordered_dictionary` caller-hashed `find_hashed` compatibility intact.
  - Added zero-alloc streaming `html::render(out, parts, args)`.
- **Compiler Synergy Caught & Fixed**: Dogfooding `phase17_verify.goose` discovered Z3 treated `const` globals (like `swar::H8`) as fresh unknowns in un-optimized/uncalled specs -> added `const_globals` folding to `src/z3prove.h`!
- **Verification**: `test/phase17_verify.goose` **29/29 PASS (24 ms)** + all stdlib JSON/CSV/StringDict/SlotPool regression tests PASS.

### Phase 18 — Completed & Ponytails-Reviewed (3 rounds)
- **Universal 16-Byte Shuffle (`gs_lut16` in `src/runtime/runtime_{ext,os}.h`, `src/runtime_inline.cpp`, `stdlib/swar.goose`)**: SSSE3 `_mm_shuffle_epi8` / NEON `vqtbl1q_u8` / exact scalar fallback exported via `GS_API` to both AOT `-O2` and TinyCC JIT, plus `swar::hex_encode_lut16`.
- **Prefetch MLP (`tools/tla/engine.goose` & `coro fn` benchmark)**: Added 16-state-ahead `prefetch_read(stab[pslot])` inside `drain()` (0 coroutine overhead, `tla_ci` 14/14 PASS) and verified a 16-wide flat `coro fn` + `prefetch_read` MLP ring in `test/phase18_verify.goose` (empirical finding: on a 32 MB L3-resident table, modern OoO ROB overlaps 2-hop probes in 5 ms vs. 7 ms for `coro fn`, confirming direct ring-buffer prefetching in `drain()` is the optimal zero-overhead pattern for single-hop `fps_add` while `coro fn` MLP pays off on >L3 multi-hop trees).
- **Zero-Cost `linear` Dual-Port HTTP Protocols & `sealed` Proof Witnesses (`stdlib/http.goose`)**: Added `ResponsePort`/`StreamPort` (`open_response`, `send_response`, `start_sse_response`, `finish_stream`, `abort_response`) + `ValidUtf8Witness`/`SafeHtmlWitness` with **0 new reserved keywords** — verified that forgotten replies, double-replies, and forged witnesses all fail at compile time.
- **Eytzinger BFS Search & 8-Bit LSD Radix Sort (`stdlib/std.goose`)**: Added `eytzinger_build`/`eytzinger_lower_bound` (10,002 exact queries) and `radix_sort_u32`/`radix_sort_u64` (with constant-byte pass skipping): **200K `u32` sort = 1 ms vs. 4 ms `std::sort` (4.0× faster AOT, 6.3× faster JIT)**.
- **Verification**: `test/phase18_verify.goose` **12/12 PASS in both AOT `-O2` (423 ms) and TinyCC JIT (417 ms)**.

### Phase 19 — Completed & Ponytails-Reviewed (3 rounds)
- **Flat-Arena E-Graph (`stdlib/egraph.goose`)**: Zero-pointer-chasing equality saturation library built on dense `u32` e-class/e-node IDs, union-find with path compression, SwissTable hash-consing, bounded `saturate_step` (16,384-node cap), congruence `rebuild`, and fixed-point hardware-cost `extract_best`.
- **Z3-Verified Rewrite Rulesets**: Bitvector/SWAR strength reduction (`x * 2^k => x << k`, `x + x => x << 1`), shift fusion (`(x << a) << b => x << (a + b)`), boolean/TLA+ predicate simplification (`!!(p && true) && (v == v) => p`), and columnar/SQL filter fusion (`filter(p1, filter(p2, rel)) => filter(p1 && p2, rel)`).
- **Verification**: `test/phase19_verify.goose` **9/9 PASS**, including `goose check --verdict` proving `4/4` bitvector rewrite rules exhaustively over all $2^{64}$ inputs (`0 vacuous`, `0 kept`). *(Linux 5.10+ `io_uring`/kTLS runtime validation remains gated on enabling WSL2/Hyper-V on the Windows host.)*

### Phase 20 — Completed & Ponytails-Reviewed (3 rounds)
- **TLA+ Language & Standard Module Completeness (`tools/tla/{state,front,interp,tla2goose}.goose`)**:
  - Added TLA+ floor integer division (`\div` / `÷`), Euclidean modulo fix (`%` on negative dividends), right-associative integer exponentiation (`^`), and `Int` infinite set membership (`N_INTSET`).
  - Added capture-free **parameterized `LET f(x, y) == body IN expr`** (`subst_let` with shadowing bitmask), plus fixed a latent `clone()` vector-reallocation dangling-reference bug (`let nd = nodes[n]`) and upgraded `mark_constants()` to walk live resolved trees only.
  - Added full `Bags` standard module (`EmptyBag`, `IsABag`, `BagToSet`, `SetToBag`, `BagIn`, `CopiesIn`, `BagCardinality`, `BagUnion`, `SubBag`, `(+)`, `(-)`, `\sqsubseteq`), `FiniteSets!IsFiniteSet`, and `TLC!{Permutations, SortSeq, Print, PrintT, Assert, RandomElement}` (and fixed named 1-arg/2-arg operator resolution in `SelectSeq`/`SortSeq`).
- **TLC `.cfg` & Engine Parity (`tools/tla/{front,engine,tlc}.goose`)**:
  - Added `CHECK_DEADLOCK FALSE|TRUE` (`--no-deadlock` / `-deadlock`), `ALIAS <Def>` custom counterexample formatting, `-workers auto` TLC alias, and **zero-allocation canonical `SYMMETRY <Def>`** (`hook_sym_fp` computing minimum structural orbit fingerprint across permutations including identity).
  - Added **random simulation mode** (`--simulate [--seed N] [--depth D] [--traces T]`) using SplitMix64 checking invariants, action properties, deadlocks, `\* @sometimes`, and `POSTCONDITION`.
- **Verification & Dogfooding**:
  - `test/tla_ci.goose`: **15/15 PASS (1,293 ms)** including dogfooding `--simulate` on `docs/design/par_pool.tla`.
  - `test/tla_examples_verify.goose`: **13/13 PASS (1,333 ms)** across classic `tlaplus/Examples` (`DieHard` = exact 16 states + 7-state `ALIAS` trace; `TwoPhase` 3 RMs = exact 288 -> **80 distinct states** under `SYMMETRY Permutations(RM)`, matching Burnside's Lemma 3.6× exact; `MissionariesAndCannibals` = exact 16 states + 11-move trace; `EWD840` N=3 = 202 states; `Bags` + `TLC` + `FiniteSets` + `SortSeq` + `Assert`; `--simulate`; and `tla2goose` Tier-2 alignment).

### Phase 21 — Completed & Ponytails-Reviewed (3 rounds)
- **Full Roux / Fourneau Dragrace Parity (`bench/fourneau/{server,views}.goose`)**:
  - Unified self-contained binary (**1.58 MiB** statically linked with SQLite 3 WAL) implementing all 6 dragrace benchmarks & variants: `Plaintext` (`GET /plaintext`), `Echo 4 KiB` (`POST /echo`), `Templates 17 KiB` (`GET /templates` via compiled `#html"""..."""` + SSE2 `swar::html_escape_scan`), `SSE` & `Datastar SSE` (`GET /sse`, `GET /sse/datastar`), `Churn` (`GET /churn` with `Connection: close` over `bitmap_pool<ConnSlot>`), `Conduit` (`GET/POST /api/articles`, `GET /articles` SSR, `POST /api/users` salted password hash + HS256 JWT), plus **HTTP/2 `h2c`** (RFC 7541 Appendix B HPACK Huffman + `h2_write_frame`) and `--workers N` (`SO_REUSEPORT` thread-per-core on Linux).
  - Enforces `#check #run checks::forbid_blocking_in_handlers("handle_")` and linear `http::ResponsePort`/`StreamPort` at compile time (**0 new reserved keywords**).
- **Apples-to-Apples Local Comparative Benchmarks (`bench/fourneau/{compare.goose,ref_c.c,ref_node.mjs,ref_python.py,run_compare.py,README.md}`)**:
  - Measured on identical routes/payloads/SQLite WAL schema (`--scale 2`, Windows 11 `WSAPoll`):
    - **Templates 17 KiB**: Goose **22,335 req/s** (**3.34×** hand-written C `6,679`, **6.57×** Node.js v24 `3,399`, **8.62×** Python 3.12 `2,592`)
    - **Echo 4 KiB**: Goose **33,815 req/s** (**1.21×** C `27,905`, **2.58×** Node.js `13,102`, **4.56×** Python `7,408`)
    - **Conduit Read (SQLite WAL)**: Goose **21,809 req/s** (**1.13×** C `19,265`, **1.91×** Node.js `11,395`, **4.87×** Python `4,479`)
    - **SSE 10-event**: Goose **32,822 req/s** (**1.02×** C `32,130`, **2.41×** Node.js `13,641`, **8.43×** Python `3,895`)
    - **Plaintext**: Goose **37,988–41,257 req/s** (~1.0× C `40,966`, **2.49×** Node.js `15,280`, **4.59×** Python `8,285`)
    - **Conduit Write (1c WAL)**: Goose **5,561 req/s** (vs C `5,344`, Node.js `5,016`, Python `3,201`)
  - Complete Linux `io_uring`+`SO_REUSEPORT`+`kTLS` submission guide, `wrk`/`oha`/`h2load` commands, and race checklist documented in `bench/fourneau/README.md`.

---

## Next Steps (Phases 22+)

Phases 16–21 are complete, Ponytails-reviewed, verified (including **100% tree-sitter parse parity across 3,681/3,681 `.goose` files**), and pushed on `fork`. The follow-up gap analysis and roadmap continue in:
- **[Follow-Up Roadmap (Phases 22+): Closing Remaining Gaps & Open Opportunities](followup_plan_phases22_plus.md)** (Linux `io_uring` provided-buffer ring + TLS 1.3→kTLS dragrace submission, Tier-2 compiled TLA+ `SYMMETRY`/`VIEW` + 128+ vars + WASM/PlusCal, Z3 Spacer k-induction + SARIF `--verdict` + LSP inlays + 0-byte `sealed` witnesses, and `simdutf`/AVX2 `gs_lut32` mechanical sympathy v2).
