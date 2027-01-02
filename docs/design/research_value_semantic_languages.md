# Value-Semantic & Alternative Memory-Safe Languages: Hylo, Vale, Swift, Mojo, FBIP & OxCaml

**Date**: 2026-12-10
**Status**: Research & design evaluation (deferred to **Post-Phase-26 / Phase 27+** for type-system additions, with zero-compiler-cost idioms & targeted wins visible immediately in **Phases 22–26**; linked from [followup_plan_phases22_plus.md](followup_plan_phases22_plus.md)).
**Related Goose notes**: [prior_art.md](prior_art.md) (stack/region memory models), [ownership.md](ownership.md) (`linear` obligations without destructors), [research_linear_capability_types.md](research_linear_capability_types.md) (Austral/Vale/Hylo/Perceus summary), [research_roc.md](research_roc.md), [relative_references.md](relative_references.md), [scope_exit_cleanup.md](scope_exit_cleanup.md).

> **Naming note**: "Veil" in discussion refers to **Vale** (generational references, regions, Higher RAII); **Val** was renamed to **Hylo** (strict Mutable Value Semantics). There is no major value-semantic systems language named "Veil".

---

## 0. Executive Summary

Across modern non-GC systems and functional languages seeking **memory safety without Rust's `'a` lifetime-annotation friction**, four distinct design families have emerged:

1. **Strict / Hybrid Mutable Value Semantics (MVS)** — **Hylo**, **Swift 6+**, **Mojo**: eliminate or restrict stored mutable references; rely on parameter passing conventions (`let`/`inout`/`sink`/`set`), law of exclusivity, non-escaping borrowed views (`Span<T>` / `~Escapable`), and move-only resources (`~Copyable`).
2. **Generational References, Regions & Higher RAII** — **Vale**: keep single ownership with arbitrary aliasing/graphs via generation-checked non-owning references, elide runtime checks statically via **immutable region borrowing**, and generalize RAII with **linear types (Higher RAII)**.
3. **Functional-But-In-Place (FBIP) & Precise RC** — **Koka**, **Lean 4**, **Roc**: pure value semantics on the surface compiled to destructive in-place updates whenever `RC == 1` (**Perceus** reuse analysis).
4. **Modes, Linear Capabilities & Lifetime Inference** — **OxCaml** (`local`/`unique`/`portable` modes), **Austral** (strict linear types + unforgeable capabilities), **Lobster** (whole-program ownership & lifetime inference eliding ~95% of RC).

**Where Goose already sits**: Goose occupies one of the cleanest points in this space—combining **Hylo/Swift-style value semantics + second-class root-tracked borrows** (no `'a` annotations), **data-stack arenas + destination-stack NRVO** (zero GC, zero RC), **Vale/Austral Higher RAII** (already shipped on `fork` as `linear` + `sealed` fields + `defer`), **compact offset handles** (`T&<u32 in pool>`) instead of fat generational pointers, and **`distinct`** call-site no-alias (landing in Phase 22).

**Bottom line for the roadmap**:
- **Immediate wins visible to Phases 22–26** (0 to small LOC, no type-system redesign):
  1. **Hylo projection-lens idiom via existing inline HOFs** (`with_entry`/`update` on maps/pools) — zero compiler changes.
  2. **Vale Higher RAII protocol patterns** on existing `linear` + `sealed` (`Tx`, `ResponsePort`, `File`, `Child`, Phase 26 0-byte witnesses) — zero compiler changes.
  3. **Feed Phase 22's `distinct` no-alias facts into Z3 & BCE** (`src/z3prove.h`, `src/bce.h`) — captures the main formal-verification & optimization upside of Hylo's exclusivity without making exclusivity global.
- **Later-stage evaluation (Post-Phase-26 / Phase 27+)**:
  1. **Vale Immutable Region Borrowing (`freeze(pool)`)** to statically elide generation/bounds checks across `gen_pool` / handle-heavy loops.
  2. **Swift `~Escapable` / OxCaml `local` non-escaping view structs** (small borrowed iterators/cursors/request views holding slices without Rust `'a` annotations).
  3. **Hylo `set` (write-only out-init)** for piecewise initialization of large/SoA/arena slots & **first-class `yielded` subscript lenses** if HOF lenses prove noisy.
  4. **Linear coroutine frames (`ownership.md` Design B, `cancel(f)`)** so `linear` handles and `defer` safely cross `yield`.
- **Explicitly reject**: universal generational references, Perceus/FBIP/ARC/CoW refcounting, global Rust `'a` lifetimes or mandatory global Hylo exclusivity, and implicit C++/Rust `Drop` destructors.

---

## 1. Comparative Landscape (2025–2026)

| Language | Core Mechanism | Stored Refs / Graphs? | Status (2025–2026) | Standout Mechanism |
|---|---|---|---|---|
| **Hylo** *(ex-Val)* | Strict Mutable Value Semantics (MVS) | No (handles/indices + projections) | Experimental (`hylo-new` Swift → LLVM, LSP, C-interop research) | 4 param conventions (`let`/`inout`/`sink`/`set`) + `yielded` subscript lenses |
| **Vale** | Generational Refs + Regions + Higher RAII | Yes (arbitrary aliasing/graphs) | Pre-1.0 / slowed (creator joined Modular/Mojo) | Runtime gen-check elided via immutable region borrowing; linear **Higher RAII** |
| **Swift 6+** | Hybrid MVS (CoW structs + ARC classes) | Yes (classes + `~Escapable` views) | Production (incl. Embedded Swift) | `~Copyable`, `~Escapable`, `Span<T>`, static Law of Exclusivity |
| **Mojo** | Python-syntax MVS + Ownership | Value-first + explicit refs | Active production (AI/GPU/MLIR) | `read`/`mut`/`owned` conventions + Vale-influenced linear/explicit destruction |
| **Koka / Lean 4 / Roc** | Functional-But-In-Place (FBIP) | Persistent values (mutated in-place if unique) | Lean 4 prod; Koka/Roc maturing | **Perceus** precise RC + reuse analysis (`RC == 1` → zero-alloc in-place overwrite) |
| **OxCaml** *(Jane Street)* | Orthogonal Mode System on OCaml | Yes (GC heap + stack locals) | Active prod / upstreaming | Modes: `local` (stack), `unique`/`linear` (in-place), `portable`/`contended` (race-free) |
| **Austral** | Strict Linear Types + Capabilities | Scoped borrow regions only | Experimental / research | ~600-LOC linear checker; capability security; branch-agreement rule |
| **Lobster** | Whole-program Ownership + Lifetime Analysis | Yes (single-owner tree + RC fallback) | Mature niche (Wouter van Oortmerssen) | Whole-program lifetime inference elides ~95% of RC with zero annotations |
| **Goose** *(baseline)* | Value Semantics + Data Stacks + `linear`/`sealed` | Offset handles (`T&<u32 in pool>`) | Active dev (`fork`) | Static root/depth borrows, destination-stack NRVO, `linear`+`sealed`, `soa struct`, zero GC/RC |

---

## 2. Deep Dive by Architectural Family

### 2.1 Strict & Hybrid Mutable Value Semantics: Hylo, Swift, Mojo

**Core thesis**: Make references strictly second-class (cannot be stored in structs or escape a call) and enforce exclusive mutation (*Law of Exclusivity*). This guarantees local reasoning, freedom from aliasing bugs and data races, and completely eliminates Rust's `'a` lifetime annotations.

- **Hylo (Dave Abrahams, Dimi Racordon)**:
  - **Parameter passing conventions** (4 conventions, no reference types in signatures):
    - `let`: default immutable, non-escaping borrow (pass-by-value or const-ref chosen by ABI).
    - `inout`: exclusive mutable borrow; caller cannot observe the target through any other path during the call.
    - `sink`: consuming move / ownership transfer.
    - `set`: write-only initialization of an uninitialized caller slot (unifies out-parameters, constructors, and builder APIs without extra moves).
  - **Subscripts as in-place lenses (`yielded`)**: A subscript is a coroutine-like projection that `yield`s a temporary element/slice directly into the caller's scope without returning a storable pointer. A single `yielded` subscript bundle adapts automatically to `let` (read), `inout` (mutate in place), or `sink` (consume)—eliminating duplicated `get` / `get_mut` / `take` methods. Hylo has demonstrated that positionless algorithms and even doubly-linked lists work under pure MVS using handles + projections.
  - **Trade-off**: Graphs, observers, and intrusive structures must be expressed via indices/arenas/handles rather than stored pointers.
- **Swift 6+**:
  - Proved practical MVS at scale via value `struct`/`enum` + Copy-on-Write (CoW) collections + `inout` exclusivity, falling back to ARC for reference `class`es.
  - Modern systems additions (`~Copyable`, `~Escapable`, **`Span<T>`**) remove ARC/CoW overhead for embedded & systems code: `~Copyable` gives unique move-only resources, and `~Escapable` + `Span<T>` allow zero-cost borrowed memory views that can be passed and composed without escaping their source scope.
- **Mojo**:
  - Maps the same ownership/MVS conventions (`read`, `mut`, `owned`) onto Python syntax + MLIR, and has begun adopting Vale-style explicit/linear destruction semantics for GPU/systems resources (following Evan Ovadia joining Modular).

### 2.2 Generational References, Regions & Higher RAII: Vale

**Core thesis (Evan Ovadia)**: Pure MVS and Rust's borrow checker impose friction on graphs, entity-component observers, and UI trees. Allow single ownership + unrestricted non-owning aliasing, and make non-owning references safe without tracing GC.

- **Generational References**: Every allocation carries a generation counter; every non-owning reference carries `(ptr, remembered_gen)` and checks equality on dereference—catching use-after-free deterministically with ~10.8% raw overhead before elision.
- **Regions & Immutable Region Borrowing**: Data is grouped into regions. Temporarily borrowing a region as immutable (freezing it across a scope/loop) lets the compiler **statically elide all generation checks** for dereferences into that region—recovering zero-cost inner loops without per-reference lifetime annotations.
- **Linear Types & Higher RAII**:
  - Conventional C++/Rust RAII only guarantees a zero-argument `drop()` runs at scope exit—it cannot require arguments, return an error, or force a state-machine transition (e.g., `commit(tx, log)` vs `rollback(tx)`).
  - Vale's **Higher RAII** uses linear structs that *cannot be implicitly dropped*: the compiler forces every control-flow path to pass the value to an explicit consuming function. Importantly, Vale decouples **linearity** (must be consumed once) from **exclusivity** (can still be borrowed/read before consumption).

### 2.3 Functional-But-In-Place (FBIP): Koka, Lean 4, Roc

**Core thesis**: Preserve pure immutable value semantics at the source level and recover C-speed in-place mutation automatically in the compiler.

- **Perceus (Koka, Lean 4)**: Precise (immediate drop on last use) reference counting paired with **reuse analysis**. On a functional update (`match node { Node(l, r) => Node(f(l), r) }`), if the runtime refcount is `1`, Perceus reuses the existing allocation in place with zero allocator traffic. Koka's `fip`/`fbip` annotations statically verify allocation-free execution.
- **Roc**: Uses opportunistic in-place mutation + static RC optimization on immutable collections when uniquely owned.
- **Trade-off**: Still requires refcounts on heap values; an accidental extra reference silently flips an `O(1)` in-place write into an `O(n)` copy, making worst-case latency less predictable than explicit `inout`/arena code.

### 2.4 Orthogonal Modes, Linear Capabilities & Lifetime Inference: OxCaml, Austral, Lobster

- **OxCaml (Jane Street)**: Extends OCaml with an orthogonal **mode axis** rather than a separate borrow checker:
  - `local` vs `global`: stack-allocated, non-escaping values (zero GC pressure, safe to pass down the call stack).
  - `unique` vs `aliased` / `once` vs `many`: enables safe destructive updates and linear consumption.
  - `portable` / `contended`: statically prevents data races across multicore domains.
- **Austral**: Minimalist linear types + scoped borrow regions + capability-based security (no ambient I/O), prioritizing compiler simplicity and auditability (~600-LOC linear checker).
- **Lobster**: Whole-program compile-time lifetime & ownership inference assigns a single static owner to almost every allocation and elides ~95% of reference counting automatically—zero user annotations.

---

## 3. Mapping to Goose: Immediate Wins vs. Later Evaluation vs. Rejects

### 3.1 Already Shipped or In-Flight on `fork`

- **Value semantics + second-class borrows**: Goose references are already non-escaping/root-tracked without `'a` lifetime syntax ([prior_art.md](prior_art.md) §1).
- **Destination-stack NRVO**: Returning growable/large values (`fn read_file(p) -> u8[>..], bool`) already constructs directly on the caller's destination stack—already covering Hylo's `set` convention for standard returns.
- **Higher RAII (Vale/Austral)**: Shipped as `linear` + `sealed` fields + `defer` claims + `take`/`replace` ([ownership.md](ownership.md)), already powering `http::ResponsePort`/`StreamPort`, `os::File`/`Mmap`, `proc::Child`, and `slot_pool`.
- **Compact arena handles**: `T&<u32 in pool>` ([relative_references.md](relative_references.md)) handles graphs cleanly in 4 bytes without Vale's fat generational pointers.
- **Call-site no-alias (`distinct`)**: Landing in Phase 22 from upstream `rfc-par-for` (`__restrict` verified at call sites).

### 3.2 Immediate / Near-Term Wins (Visible in Phases 22–26)

These require **0 compiler redesign** and can be exploited immediately whenever they simplify Phases 22–26 work:

| # | Idea & Origin | Where it Helps in Phases 22–26 | Cost | Concrete Action |
|---|---|---|---|---|
| **I1** | **Projection-lens HOF idiom** *(Hylo `yielded` without new syntax)* | Phases 22–24 stdlib (`ordered_dictionary`, `dictionary`, `slot_pool`, `H2Conn`) | 0 compiler LOC | Prefer single inline HOF mutators (`with_entry(k) { v => ... }`) over duplicating `get`/`get_mut` + double hash probes. |
| **I2** | **Higher RAII protocol state machines** *(Vale)* | Phases 22–24 (`web`, `sqlite`, `os`, `proc`) & Phase 26 (0-byte `sealed` witnesses) | 0 compiler LOC | Use `linear` + `sealed` not only for closeable handles (`File`/`Child`), but for must-complete protocol transitions (e.g., `sqlite` transaction `commit`/`rollback`, `web` HTTP/2 response stream completion, 0-byte verified-state tokens). |
| **I3** | **Wire `distinct` no-alias into Z3 & BCE** *(Hylo Law of Exclusivity, opt-in)* | Phase 22 (`rfc-par-for`) → Phase 26 (`src/z3prove.h`, `src/bce.h`) | ~60–120 C++ LOC | When a function marks slice/ref parameters `distinct`, let `z3prove.h` & `bce.h` preserve invariants across writes to the disjoint parameter instead of havocking all aliasable state—boosting auto-proof rate and BCE elimination on parsers, Fourneau, and `par for` kernels without imposing global exclusivity. |
| **I4** | **Non-escaping slice-view ergonomics check** *(Swift `Span<T>` / OxCaml `local`)* | Phases 23–24 (`web` / `script` / `build` dogfooding) | Audit only | Track places where `server.goose`, `tla2goose`, or `build.goose` are forced to copy or pass 3–4 parallel slices because a small borrowed view struct cannot hold non-escaping `u8[:]` slices; feed real counts into Candidate L2 below. |

### 3.3 Later-Stage Evaluation Candidates (Post-Phase-26 / Phase 27+)

Evaluate these only **after** Phases 22–26 (`#platform`, `web`, TLA+, Spacer/SARIF) stabilize, using real dogfood counts from this repo:

| # | Candidate & Origin | Problem it Solves in Goose | Rough Shape & Gate to Adopt |
|---|---|---|---|
| **L1** | **Immutable Region Borrowing (`freeze(pool)`)** *(Vale)* | `gen_pool` and handle-based subsystems (`gfx`, `physics`, ECS, TLA+ tables) still pay per-access generation/bounds checks inside tight read-only loops. | A scoped borrow proving a pool cannot shrink/free/reallocate inside a block (extending Goose's existing shrink rule from arrays to pools), letting BCE/codegen hoist or elide generation checks across all handles into that pool. Adopt if profiled overhead in `gen_pool`/graph workloads > 5%. |
| **L2** | **Non-Escaping Borrowed View Structs (`local` / `~Escapable`)** *(Swift 6 `Span`, OxCaml `local`)* | Helper structs like `HttpReqView`, `CsvRowView`, or parser cursors holding `u8[:]` slices currently hit placement/escape limits or duplicate slice parameters. | A lightweight qualifier (e.g., `local` / non-escaping struct carrying a single enclosing root, using Goose's existing root-depth check—**zero `'a` lifetime annotations**). Adopt if I4's dogfood audit shows ≥ 5 awkward multi-slice APIs across `stdlib/` and `tools/tla/`. |
| **L3** | **Write-Only Out-Init (`set`) & First-Class `yielded` Subscript Lenses** *(Hylo)* | Piecewise in-place initialization of huge structs / `soa struct` slots / pre-allocated ring buffers (where NRVO return isn't applicable), and container indexing that adapts cleanly across read/mutate/consume. | Evaluate whether `set` adds value beyond NRVO + `replace`, and whether `yielded` lenses meaningfully beat inline HOFs (`I1`) in `stdlib/` ergonomics. |
| **L4** | **Linear Coroutine Frames (`cancel(f)`)** *(Vale/Austral linearity + [ownership.md](ownership.md) §5 Design B)* | Currently `linear` handles and `defer` cannot safely live across `coro fn` `yield` points because frames can be dropped or copied. | Make a coroutine frame holding `linear` locals or active `defer` itself `linear`, with compiler-emitted `cancel(f)` running pending defers at the suspension point. High value once `web` platform async handlers scale up. |

### 3.4 Explicitly Rejected (Not Needed in Goose)

- **Universal generational references (Vale heap model)**: Adds pointer size and runtime check cost across the whole language; Goose's static stack-root safety + 4-byte `T&<u32 in pool>` + opt-in `gen_pool` is faster and simpler.
- **Perceus / FBIP / CoW / ARC (Koka, Lean 4, Roc, Swift classes) & Lobster RC fallback**: Goose has no heap and no reference counting; values are already mutated in place on data stacks.
- **Global Rust `'a` lifetimes or mandatory global Hylo exclusivity**: Reintroduces annotation/aliasing friction for little gain over Goose's root-depth checking + opt-in `distinct`.
- **Implicit C++/Rust `Drop` destructors**: Already rejected in [scope_exit_cleanup.md](scope_exit_cleanup.md) §4.7 and [ownership.md](ownership.md) §2; `linear` obligations + explicit `defer` keep copies as `memcpy` and drops as zero code.
