# What this fork adds to Goose

The fork tracks upstream `master` (aardappel/goose) and adds the work below on the branch `fork`.
Design notes and research are in [docs/design/report_fork.md](design/report_fork.md); the known
gaps are in [docs/design/deficiencies.md](design/deficiencies.md). Compile-time cost of each feature
is measured with `bench/compile_cost.py`.

## On `fork` now

**Contracts, proved by Z3 at compile time**
- `requires`, `ensures` (with `result`) and loop `invariant`, lowered to checks with the clause text;
  a Z3 tier (`src/z3prove.h`) proves what it can over the inlined code and keeps the rest as checks.
- Bitvector integers (wraparound and shift masking modeled), array lengths through push/pop/resize,
  value-ifs, `for` ranges, `while` conditions, invariants proved on entry and kept by one pass.
- Every contract broken at least once: vacuous proofs reported (V1); `--contracts-mutate` flips
  operators and moves literals and names which clause kills each mutant (V2, per clause).
- Bounds checks BCE kept are proved from contract facts (`--z3-bounds` for all functions).
- `--contracts-report`, `--contracts-test` (`// contract:proved|kept|vacuous`, `// z3:elide|keep`,
  `// mutants:...` annotations), `--no-z3`. No cost for programs without contracts.

**Compile-time execution (Jai style)**
- `#insert #run f(args);` at file scope and in function bodies: the generator runs on the embedded
  TinyCC and its emitted Goose text is spliced in.
- `let T = #run f(args);` bakes a value (numbers, structs, arrays, strings) as static data, with no
  re-parse: a 1M-entry table compiles in 0.3 s where printed literals took minutes.
- `--audit` lists every `extern fn` and `trusted fn` the program reaches, by source file.
- `#import_file "x" as name;` declares a `#run`'s file inputs (in the cache key by construction);
  a `#run` reading an undeclared file warns, and `--comptime-strict` refuses it.
- `#import` for generator-only modules, cache keyed by sources, files read and compiler version,
  `--comptime-limit` (CPU seconds), `comptime.fail(msg, file, line)`, `//#line` source maps,
  `comptime.decls`/`decl_*` declaration tables.
- Every run's text is dumped to `comptime-generated/`; errors, aborts and `-g` point there.

**Ownership** (upstream's `rfc-ownership` branch, merged before upstream rebased it)
- `own`, `take`, `replace`, `trusted fn`, owning slot and slice pools.
- Fork addition: `sealed` fields, written only by the declaring file and `trusted fn`s.

**Data parallelism**
- `par for` over ranges, counts and arrays on a lazy pool, chunk edges on 64 bytes, abort-safe;
  bodies writing anything but their own elements are compile errors. `simd for`.
- No-alias vectorize hints (`GS_IVDEP`) and `restrict` on slice parameters.

**Standard library and runtime**
- `stable_sort` from Odin's hodgepodge sort (fluxsort partition, branchless merge): 2.2-5x faster.
- Float to text by Schubfach: 21x faster, digits identical to the old code.
- `each_split` via memchr (2.6x), `parse_int` base 10 (1.6-1.8x), `valid_utf8` (new),
  `load_le64/32`, `mul_hi/mul_wide`, dictionary lookups with a caller's hash and equality,
  `rand_range` overflow check.

**Fixes and tools**
- `goose format` on the compiler stack, JIT headers beside `-o`, the runtime I/O test on drives
  without file modes.
- `bench/compile_cost.py` (compile-time cost per feature), `scripts/upstream_watch.py` (what
  upstream changed since the last check).

## In progress (branches merged into `fork` when their suites pass)

- **Columns structs** (`dod`): `columns struct R { ... }` stores each field as its own column in
  one growable region; zero-size fields. The dictionary keeps its tags apart from its slots
  (misses 2-3x faster) and `set` is `dictionary<K, empty>`.
- **Prover** (`modular`): modular calls (callee's `requires` checked, `ensures` assumed, only its
  effects forgotten), `old(e)`, overflow freedom as a proof goal, statement-deletion mutants.
- **More dictionaries** (`dicts`): `ordered_dictionary` (insertion order, fast iteration) and
  `string_dictionary` (owns its keys in a byte arena).

## Next

`par for` chunk contracts and captures by value, reductions, Z3 for array contents, capabilities
for `#run` file reads, run-time kill matrix and fire counters; see deficiencies.md.
