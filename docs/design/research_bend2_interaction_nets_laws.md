# Principled Ideas from Bend2, Interaction Nets & Algebraic Laws — An 80/20 Lens for Goose

> **Goal:** Widen the design space without forcing artificial alignment. Extract the **core mathematical & engineering principles** from **Bend2** (HigherOrderCO / Victor Taelin), **Yves Lafont's Interaction Nets & Combinators**, **Functional-But-In-Place (FBIP)**, and **Equality Saturation (e-graphs)** — discard what fights Goose's flat-memory philosophy, and keep the **small-budget 80/20 ideas** that solve real Goose problems faster, more robustly, and more verifiably.

---

## 1. First Principles & Honest Non-Alignment (What *Not* to Import)

Before stealing anything, look at **Bend2's own evolution** — it is a remarkable validation of Goose's design:

- **Bend1** ran directly on **HVM** (dynamic Interaction Combinator graph reduction). It achieved textbook lock-free parallelism, but paid heavily on dense scalar/array/byte workloads due to pointer-chasing 16-byte heap nodes, cache misses, and lack of SIMD vectorization.
- **Bend2 (`bend2.dev` / `bendlang/bend`)** made a sharp pragmatic pivot: it **dropped dynamic interaction-net execution** in favor of **BendRT** (direct compilation to C/CUDA/Metal with ownership/RC reuse), while keeping the *principled guarantees* that actually mattered:
  1. **Specifications as explicit Laws** (`LAWS.bend`) verified against implementations (`PROOF.bend`) — built specifically to catch subtle bugs and AI-generated mistakes at compile time.
  2. **Affine/linear resource discipline + explicit erasure** (proofs and erased parameters compile to 0 runtime cost).
  3. **A single machine-auditable trust gate (`bend --verdict`)** confirming no `unsafe`/unverified escapes undermined the spec.

### Compare Theses: Goose (`llm_frontier.md`) vs. Bend2 (`bend2.dev`)
Look at [llm_frontier.md §0](llm_frontier.md#L60-L65):
> *"A claim is the unit of trust between a machine author and a human reviewer, and the claims worth having are the ones the compiler checks with the analyses it already runs, states in the language itself, and then spends on code generation."*

Goose and Bend2 are solving the **same core problem** (trustworthy, fast, parallel code written heavily by AI and reviewed by humans) from **opposite ends of the spectrum**:
- **Bend2** starts from **dependent type theory + affine functional IR** and compiles down toward C.
- **Goose** starts from **flat virtual memory + `soa struct` + BCE/Z3/TLA+** and lifts up toward verifiable claims.

### Explicit Reject List (Low ROI / High Complexity for Goose)
| Idea | Why We Explicitly Skip It |
|---|---|
| **Dynamic Interaction-Net Heap Runtime (HVM1/HVM2)** | Even Bend2 abandoned it for general execution. Pointer-chasing graph nodes destroy cache locality, 64B `soa struct` alignment, and AVX2/SSE2 throughput. |
| **Dependent Types / Inductive Proof Terms (`{a == b}`, `%rewrite`)** | Violates Goose's complexity budget and [contracts_smt_comptime.md §1.2](contracts_smt_comptime.md#L68) (*"No ghost code, no lemmas"*). Goose's Z3 bitvector solver + `--contracts-prop` + V2 mutation already prove machine-arithmetic & bounds facts automatically without manual proof scripts. |
| **Reference Counting / Perceus Reuse (BendRT / Koka)** | Goose has no GC and no refcounted heap; flat stack/region values already mutate in place ([research_linear_capability_types.md §1](research_linear_capability_types.md#L48)). |
| **Runtime Superpositions (`&L{a, b}`)** | Heavy runtime machinery; Goose's deterministic parallel work belongs in `par for`, `mput`/`mget` workers, and bit-parallel `u64` masks. |

---

## 2. Seven High-Leverage 80/20 Ideas Worth Stealing

Every idea below costs **0 new reserved keywords** (at most contextual attributes/flags or pure library/compiler passes), builds on machinery Goose **already has** (`z3prove.h`, `propgen.h`, `#run`, `soa struct`, `own`/`linear`, `sealed`, `par for reduce`), and targets a real problem in Goose today.

---

### Idea 1 — Relational Algebraic Laws (`fast(x) == spec(x)`) + `goose --verdict`
**Origin:** Bend2's `LAWS.bend` / `PROOF.bend` separation + `bend --verdict` trust gate.

**The Gap in Goose Today:**
Goose's `requires`/`ensures` ([contracts_smt_comptime.md](contracts_smt_comptime.md)) verify *single-function* input/output invariants, but real high-performance systems bugs live in **relational & algebraic laws across two functions**:
- **Optimization Equivalence:** `swar::eq8(a, b) == spec_eq8(a, b)`, `parse_eight_digits(w) == spec_parse8(w)`, `ascii_lower8(w) == spec_lower8(w)`, `prefix_xor64(w) == spec_prefix_xor(w)`.
- **Codec Round-Trip:** `base64::decode(base64::encode(x)) == x`, `hpack_decode(hpack_encode(h)) == h`, `h2_read_frame(h2_write_frame(f)) == f`, `url_decode(url_encode(s)) == s`.
- **Idempotence / Homomorphism:** `normalize(normalize(x)) == normalize(x)`, `json::parse(json::format(v)) == v`.

**The 80/20 Goose Implementation (~0 language changes + ~80 LOC for `--verdict`):**
1. **Laws are just ordinary `pure fn`s with `ensures`!** Because [src/z3prove.h](../../src/z3prove.h) already models full bitvectors AND [contracts_smt_comptime.md §1.7](contracts_smt_comptime.md#L133-L160) already turns `requires`/`ensures` into `--contracts-prop` property tests AND V2 mutation tests (`--contracts-mutate`):
   - **Fixed-width / SWAR laws** (`u8`–`u64`) are **proved exhaustively across all $2^{64}$ inputs by Z3** (`--contracts=prove`) — mathematically ruling out every bit-twiddling carry-bleed bug in [stdlib/swar.goose](../../stdlib/swar.goose), [stdlib/bits.goose](../../stdlib/bits.goose), and [stdlib/http.goose](../../stdlib/http.goose)!
   - **Variable-length codec laws** automatically run under `--contracts-prop` with seed replay and V2 mutation killing!
2. **`goose --verdict <file>` (Steal Bend2's killer AI-review UX in ~80 LOC C++):**
   Aggregate facts the Goose compiler **already knows** into a single machine-checkable audit verdict (exit 0 = `PASS`, exit 1 = `FAIL`):
   - Contracts: `proven / total`, `vacuous == 0`, `kept_checks` count (and `abortfree` / `checkfree` status).
   - Trust boundary: exact list of `extern`, `trusted`, and narrowing `as!` sites in the module.
   - Mutation strength (optional `--verdict --mutate`): V2 mutant kill rate on `ensures`/laws.
   - **Why it matters:** A human reviewing an AI-authored PR in Phase 14/15 runs one command and knows immediately whether the spec is real, non-vacuous, and uncheated.

---

### Idea 2 — Computational Reflexivity (`{==}`) via `#run` Exhaustive Finite Verification
**Origin:** Bend2's `{==}` (closing proofs by *evaluating* both sides to normal form rather than invoking an SMT solver).

**The Problem:**
SMT solvers (Z3) can be slow, unpredictable across versions, or return `unknown` on complex table lookups (`pshufb` nibble tables, HPACK Huffman DFAs, UTF-8 state tables, 8-bit/16-bit SWAR compression LUTs).

**The 80/20 Goose Trick (0 compiler changes — pure `#run`!):**
Goose already has a fast compile-time JIT (`#run` / `#insert`). For any function or lookup table over a **finite domain $\le 65{,}536$ inputs** (`u8`, `(u8, u8)`, `u16`, RFC 7541 static table, 256-entry `pshufb` compress mask):
- Run an **exhaustive `#run` equivalence check at compile time** (<2 ms in TinyCC!) comparing the generated LUT / fast kernel against the 3-line textbook spec on **every possible input**.
- If any input disagrees, `#run` calls `abort(...)`, failing the build immediately.
- **Result:** 100% mathematical certainty (exhaustive proof by reflection!), **0 Z3 rlimit tuning, 0 solver version drift**, and it composes directly with `#insert #run` table generation (generate the `pshufb` or HPACK table *and* prove it correct in the same `#run` block!).

---

### Idea 3 — Zero-Size Sealed Proof Witnesses (Bend2's Erased Proof Parameters at 0 Runtime Cost)
**Origin:** Bend2's erased (`-`) proof arguments + Girard's Linear Logic / Austral capabilities.

**The Problem:**
In web servers (Phase 14–15 Fourneau: [http.goose](../../stdlib/http.goose), [html.goose](../../stdlib/html.goose), SQLite), bugs happen when raw untrusted data reaches a sink without passing through a validator/sanitizer, or when a state transition is called out of order (e.g., `draw` without `bind_pipeline`, sending HTTP/2 `DATA` before `HEADERS` or past flow-control window). Runtime checks cost cycles and only catch bugs after shipping; full dependent types cost too much compiler complexity.

**The 80/20 Goose Solution (0 runtime bytes, 0 new keywords):**
Goose **already supports zero-size structs/columns** (`struct empty {}`) and has a 150–300 LOC sealed field-write rule planned in [research_linear_capability_types.md §3a](research_linear_capability_types.md#L86-L92):
- Define a **0-byte sealed witness struct** whose constructor is only accessible inside its defining module / `trusted fn`:
  ```goose
  sealed struct ValidUtf8 {}
  sealed struct SafeHtml {}
  sealed struct ValidH2Window {}
  ```
- A validator returns `(slice, ValidUtf8)` (or `ValidUtf8?`); a sink requires `_w: ValidUtf8`.
- **At runtime:** `sizeof(ValidUtf8) == 0` — **0 bytes in memory, 0 registers passed, 0 branches**, completely erased by C codegen!
- **At compile time:** Impossible for user or AI code to forge `ValidUtf8 {}` and bypass validation.
- This captures **80% of the bug-blocking power of Bend2's erased proof parameters** with **~0% of dependent-type complexity**.

---

### Idea 4 — Interaction-Net Confluence Laws for `par for reduce` & Deterministic Parallelism
**Origin:** Lafont's **Strong Confluence (Church–Rosser)** + **Disjoint Active Pairs**.

**The Principle:**
Interaction nets achieve **deterministic, lock-free parallelism** because of two exact properties:
1. **Disjointness:** No two active pairs touch the same writable memory -> zero races without locks.
2. **Confluence:** Applying reductions in *any* order yields the exact same result -> parallel schedule cannot change the answer.

**The Gap in Goose Today:**
Goose already proves race-freedom for `par for` (disjoint roots / writes), **but** `par for reduce` and `par simd for reduce` silently trust that a user-supplied custom combiner `op(a, b)` and identity `id` form a monoid! If `op` is non-associative or `id` is wrong (or if unordered worker accumulation isn't commutative), multi-threaded output silently differs from single-threaded output!

**The 80/20 Goose Win (~40 LOC in `z3prove.h`):**
When a user passes a custom pure combiner `op(a, b)` with identity `id` to `par for reduce` (or any parallel fold), emit **3 tiny Z3 queries** (or flag `--contracts=prove`):
1. **Left/Right Identity:** `op(id, x) == x` and `op(x, id) == x`
2. **Associativity (Strong Confluence for tree reduction):** `op(op(a, b), c) == op(a, op(b, c))`
3. **Commutativity (when unordered reduction is used):** `op(a, b) == op(b, a)`

For integer/bitvector/struct combiners (`+`, `*`, `|`, `&`, `^`, `min`, `max`, saturating add, histogram merge, SWAR lane merges), Z3 proves confluence in **<5 ms** and catches subtle parallel-only bugs (like using `-` or non-associative saturation or wrong identity `0` for `min`) **at compile time**!

*(Architectural corollary for graph/net algorithms)*: Whenever you *do* have a parallel graph/state rewrite (e.g., mesh relaxation, constraint propagation, TLA+ parallel level expansion), copy Interaction Nets' **Disjoint Active-Pair Array** pattern onto Goose's flat memory: extract a dense array of non-overlapping active pairs `(u32, u32)` -> run one lock-free `par for` pass over the array with **zero atomics and deterministic output**.

---

### Idea 5 — Dual-Port Linear Obligations for Protocols (`coro fn`, `mput`/`mget`, HTTP/2)
**Origin:** Lafont's **Linear Logic Wires** (every wire has two dual endpoints; neither can be silently dropped or duplicated) + Bend2's affine/linear discipline.

**The Real Bug Already Spotted in Goose:**
In [research_linear_capability_types.md §2.7](research_linear_capability_types.md#L73), `tools/tla/engine.goose:379` called `qput(Job{...})` and silently dropped its `bool` return value — risking a permanent collector deadlock when a bounded queue is full. Similarly, in Phase 14/15 HTTP/1.1 & HTTP/2 servers ([http.goose](../../stdlib/http.goose)), forgetting to reply on a request, replying twice, or dropping an open HTTP/2 stream without `END_STREAM`/`RST_STREAM` causes silent hangs or protocol violations.

**The 80/20 Goose Pattern (Using Upstream `own` Linear Handles):**
Pair Goose's `own` linear handles (from `upstream/rfc-ownership`) with **protocol endpoints**:
- **Must-Reply Obligation:** An HTTP handler receives `res: own ResponsePort` and must consume it via exactly one terminal call (`send_response(res, ...)`, `start_sse(res, ...)`, or `abort_stream(res)`). Returning early on an error path without replying becomes a **compile error**!
- **Must-Handle Send Failure:** A bounded `mput` / `qput` returns `own Job?` (returning the unsent linear payload on backpressure) or `@must_use bool` — making silent job drops structurally impossible!
- **Synergy with `http2_conn.tla`:** TLA+ verifies *global concurrent interleavings* (flow control windows, GOAWAY races), while `own` linear ports verify *local per-handler protocol completeness* (every opened stream/request is replied to or reset exactly once on every code path).

---

### Idea 6 — Flat-Arena E-Graphs (Equality Saturation) in `#run` for Z3-Verified Algebraic Optimization
**Origin:** Equational Rewriting (Bend2's rewrite laws) + **Equality Saturation** (`egg` / Willsey et al., POPL 2021) + Interaction Nets' local rewrite rules.

**Why This Beats Ad-Hoc Peephole Passes & Manual Rewrite Proofs:**
Traditional compilers (and manual algebraic optimizations) suffer from **phase-ordering** (applying rule A hides rule B) and **soundness bugs** (a handwritten peephole rewrite misses an edge case like `i64::MIN` or signed overflow).
- **Equality saturation** applies *all* algebraic laws simultaneously inside a compact **e-graph**, then extracts the lowest-cost expression according to a hardware cost model (e.g., fewest instructions, branchless SWAR, fused single-pass loop).
- **Why Goose Is Uniquely Suited for It:**
  1. A flat-arena e-graph in Goose is just **~250–350 LOC** using `soa struct` + 4-byte `u32` e-class/e-node IDs (union-find + SwissTable `dictionary` hash-consing — **10× faster and cleaner than pointer-based e-graphs**!).
  2. **Soundness by Z3:** Every rewrite rule `lhs => rhs` in the e-graph is **checked once by Goose's Z3 bitvector solver** (`lhs == rhs` for all bitvectors!) — impossible to introduce an unsound optimization!
  3. **Concrete Goose Targets (Zero Compiler Rewrite Needed via `#insert #run`):**
     - **SQL / Columnar Query Optimizer** (Phase 14–15 `packages/sqlite` or `soa struct` APL query pipelines): fuse `filter(p, map(f, xs))` and push predicates down before codegen.
     - **Bitvector / SWAR Kernel Synthesizer** (compile-time `#run`): feed hardware-cost weights (e.g., `mul = 3`, `shift/xor/and = 1`, `div = 20`) and let equality saturation discover/verify optimal branchless SWAR idioms.
     - **TLA+ Expression Simplifier** (`tools/tla/`): simplify complex next-state predicates before generating specialized Goose code, cutting state-expansion time directly!

---

### Idea 7 — Bit-Parallel State-Set Superposition (Hardware-Speed Alternative to Runtime Superpositions)
**Origin:** Interaction Calculus / Bend's Superposition (`&L{a, b}` evaluating multiple alternatives simultaneously while sharing common prefix work).

**The Honest 80/20 Translation for Flat Hardware:**
Runtime graph superpositions have huge pointer overhead. Yet for **finite branching automata** (regex NFAs, HTTP/URL state machines, small-branch TLA+ boolean predicates, multi-pattern matching):
- Packing 64 active states into one `u64` (Thompson bit-parallel NFA / Shift-Or / Bitap) or `bits::mask` over `soa struct` columns **is a hardware superposition**: a single 1-cycle bitwise transition advances all 64 parallel branches simultaneously with zero allocation and zero backtracking explosion!
- **Concrete Goose Target:** [stdlib/regex.goose](../../stdlib/regex.goose) (guaranteeing linear-time O(N) matching immune to ReDoS catastrophic backtracking in Phase 14–15 web routers/validators!) and bit-parallel multi-keyword dispatch.

---

## 3. The Unified 5-Rung Verification & Optimization Ladder for Goose

Combining our **Mechanical Sympathy (SIMD/SWAR/APL)** work with these **Bend2 / Interaction-Net / Algebraic-Law** principles gives Goose a remarkably clean, low-complexity verification ladder — every rung pays for itself in either **faster code** or **entire bug classes eliminated**:

```mermaid
flowchart TB
    R0["Rung 0: Comptime Exhaustive #run Reflection ('{==}')\nFinite LUTs <= 65K inputs (pshufb, HPACK, UTF-8 DFA, 8/16b SWAR)\nCost: ~10 LOC/table | Soundness: 100% decidable, 0 solver drift"]
    R1["Rung 1: Linear Handles (`own`) + 0-Byte Sealed Witnesses (Erasure)\nResource cleanup, must-reply HTTP/2 ports, SafeHtml/ValidUtf8 tokens\nCost: 0 runtime bytes | Eliminates: leaks, double-free, bypass, protocol drops"]
    R2["Rung 2: BCE + Z3 Bitvector Contracts & Relational Laws ('LAWS')\nBounds/overflow removal, `par reduce` monoid confluence, 64b SWAR == Spec\nCost: already built + ~40 LOC | Unlocks: SIMD vectorization & safe parallelism"]
    R3["Rung 3: `--contracts-prop` + V2 Mutation + `goose --verdict`\nUnbounded codec round-trips (CSV/JSON/HTTP/HPACK) + anti-vacuity audit gate\nCost: ~80 LOC CLI | Eliminates: AI-generated spec cheating & weak tests"]
    R4["Rung 4: `tools/tla` Model Checker + Flat-Arena `#run` E-Graph\nGlobal concurrent protocols (http2_conn.tla) + Z3-verified algebraic fusion\nCost: pure Goose libs | Solves: distributed races & phase-ordering"]

    R0 --> R1 --> R2 --> R3 --> R4
```

---

## 4. Concrete 80/20 Adoption Matrix (Complexity Budget vs. Payoff)

Ordered strictly from **highest 80/20 ROI & smallest complexity budget** to **optional deeper bets**:

| Priority | Idea | Where It Fits in Goose | Effort | Immediate Concrete Problem Solved |
|---|---|---|---|---|
| **1 (Now)** | **Relational SWAR/Codec Laws** (`ensures fast(x) == spec(x)`) | `stdlib/swar.goose`, `stdlib/bits.goose`, `stdlib/http.goose`, `stdlib/csv.goose` | ~5–15 LOC per law (**0 compiler changes!**) | Mechanically proves every new SIMD/SWAR bit-hack (from our perf research!) bit-for-bit equivalent to a readable 3-line spec over all $2^{64}$ inputs via Z3, and fuzzes codecs via `--contracts-prop`. |
| **2 (Now)** | **`#run` Exhaustive Finite Verification (`{==}`)** | Phase 14–15 HPACK Huffman DFA, `gs_lut16` nibble tables, `bits::compress` 256-entry LUT | ~15 LOC inside existing `#run` generators | 100% sound compile-time proof of every lookup table & DFA with 0 Z3 timeouts and 0 solver-version flakiness. |
| **3 (Soon)** | **`goose --verdict` Audit Gate** | `src/main.cpp` + `src/z3prove.h` | ~80 LOC C++ | Gives human reviewers (and CI / AI agents) Bend2's single pass/fail trust gate: proven/kept/vacuous counts + `extern`/`trusted` surface + mutant kill rate. |
| **4 (Soon)** | **Z3 Monoid/Confluence Check for `par reduce`** | `src/z3prove.h` | ~40–60 LOC C++ | Proves strong confluence (identity + associativity + commutativity) on custom parallel reductions — catches subtle schedule-dependent bugs before they ever run on multi-core. |
| **5 (With `own`)** | **0-Byte Sealed Proof Witnesses + Linear Reply Ports** | `upstream/rfc-ownership` + sealed field-write rule + `stdlib/http.goose` / `html.goose` | ~150–300 LOC compiler rule (already planned in [research_linear_capability_types.md](research_linear_capability_types.md)) | Bend2-style zero-cost erased proofs (`SafeHtml`, `ValidUtf8`) + linear `own ResponsePort` preventing forgotten HTTP replies, double-sends, and silent `qput` drops. |
| **6 (Explore)** | **Flat-Arena E-Graph (`soa struct` + `u32` IDs) in `#run`** | `stdlib/egraph.goose` (library) -> `tools/tla` / SQLite query planner / columnar APL pipelines | ~300 LOC pure Goose | Z3-verified algebraic rewrite optimization without phase-ordering bugs — useful once Phase 15+ builds DSL/query pipelines. |
| **7 (Explore)** | **Bit-Parallel NFA Superposition** | `stdlib/regex.goose` | ~120 LOC pure Goose | Eliminates ReDoS catastrophic backtracking in web route/input validation using 64-state-per-`u64` hardware superposition. |

---

## 5. Bottom-Line Synthesis

The real lesson from **Bend2** and **Interaction Nets** is **not** "switch to dependent types or interaction-net runtimes" — Bend2 itself proved you want direct flat C codegen for speed. The real lesson is **three small, composable principles that multiply Goose's existing stack**:

1. **Laws > Unit Tests, Reflection > Heuristics:** Use `#run` exhaustive reflection for finite tables ($\le 65\text{K}$), Z3 relational laws (`fast == spec` + monoid confluence) for 64-bit bit-twiddling & `par reduce`, and `--contracts-prop` + V2 mutants for unbounded codecs.
2. **Erase Proofs to Zero Bytes:** Sealed 0-byte witness structs + linear `own` handles give Goose Bend2's compile-time proof-carrying guarantees and Interaction Nets' dual-port protocol safety at **0 runtime bytes** and **0 dependent-type machinery**.
3. **One Honest Trust Gate (`--verdict`):** Make verification status, vacuity, mutation strength, and `extern`/`trusted` escape hatches visible in a single compiler verdict — closing the exact "AI author / human reviewer" trust loop Goose's own [llm_frontier.md](llm_frontier.md) was written to solve.
