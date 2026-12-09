# Plans for thought

Directions worth trying that are not scheduled yet. Each entry: the idea, why, and what would
decide it. Move an entry into a design note when work starts.

## A data-first end-to-end slice (2026-12-01 — Shipped in Phases 14–15 & 21)

> **Status (2026-12-09):** Shipped! Addressed worker queues (`mput`/`mget`/`mpoll`), vendored SQLite 3 WAL (`packages/sqlite`), async HTTP I/O (`packages/http_io`), compiled `#html"""..."""` templates, `stdlib/sse` (with Datastar/dmax hypermedia helpers), and the full Conduit + Fourneau reference server (`samples/conduit/conduit.goose`, `bench/fourneau/server.goose`) are all implemented and benchmarked. See [bench/fourneau/README.md](../bench/fourneau/README.md) and [next_horizon_plan.md](design/next_horizon_plan.md).

SSE plus Datastar server in Goose over upstream's pending `net` module, with SQLite as storage.
Comptime would generate the typed store and the HTML fragments from one schema file. That reuses
three things we already built (comptime, soa structs, contracts) and gives us a measurable
end-to-end slice.

- Why: Goose has no database or frontend story yet; one thin slice from the schema to the
  browser shows where the real costs are before choosing a bigger direction (a Goose-native
  data-first engine, CQRS projections compiled from a schema).
- The `net` part (research_net_tina.md): keep upstream's blocking `tcp` package (PR 383) as the
  bottom layer; slice v0 is one acceptor, one hub worker owning every SSE stream, one SQLite
  writer, no runtime change. The gap that matters is queues: Goose's typed queues are one per type
  per process, so no worker can be addressed, broadcast to or woken from socket waits; that comes
  before any event loop. Thread-per-core (Tina, Seastar) only when one core is measured short.
  Research inputs: research_data_first_stack.md (Stardust, Acadia).
- Decides it: requests per second and latency per update for the slice, lines of generated vs
  hand-written code, and whether the SQLite binding or the network layer is the bottleneck.

## Data as the source of truth, change as data (2026-12-01)

Definitions live as data (a DUST/EDN-like notation: JSON's values plus tags, one member per line
so diffs read well); `#run` reads them, compiles them into closed Goose types and loops, and Z3
proves the constraints they state. One `Change` value (a merge patch keyed by entity, with
`apply`, `invert`, `compose`) is the same type for DB transactions, TLA+ state diffs (a
counterexample becomes a log the program replays), Datastar signal patches and undo.

- Why: Stardust (facts, queries, mutations, schemas all as versioned DUST documents) and Acadia
  (closed world: no recursion, typed migrations, endpoints as the only API) bracket the idea;
  Goose fits between them: open data at the edges and in definitions, closed types inside.
- Challenge kept in view: without a GC, "everything is data" makes Goose a slow dynamic database
  with a language attached; data stays at the edges and comptime compiles it away. Merge patches
  do not commute (single writer only; offline or many writers need CRDTs); durability is SQLite's.
- Decision (owner, 2026-12-01): too early or too sparse to adopt Stardust's or Acadia's model
  now. Only DUST format support goes in: as an internal utility, and as the test of typed,
  zero-cost encoding and decoding on Goose's flat memory model, where data crosses boundaries as
  a memcpy and is used in place. The rest stays here as ideas.
- First experiment: a DUST/EDN-subset reader and writer with typed decoding through
  `fields<T>`/`variants<E>`, errors naming the path, a policy for unknown keys; measured by a
  round-trip property test and decode speed against `from_bytes`. Then baked config via `#run`,
  the change algebra, a datom log on soa structs with a tiny no-recursion Datalog compiled
  by `#run`. Notes: research_data_ideas.md, research_data_first_stack.md.

## Property tests generated from contracts (2026-12-01 — Shipped)

> **Status (2026-12-09):** Shipped as `--contracts-prop` (`src/propgen.h`), V1–V4 mutation ladder (`--contracts-mutate`, `--contracts-v3`, `--contracts-v4`), and `--verdict`. See [command_line.md](command_line.md) and [fork_changes.md](fork_changes.md).

Property tests generated from contracts are a cheap, measurable check against Z3 on the same mutants. One contract, three uses: Z3 proves it at compile time where it can, it stays a run-time
check where it cannot, and it drives generated tests: `requires` filters the generated inputs,
`ensures` judges each result, seeded and reproducible, with counterexamples like Z3's models.

- Why: automated property-based testing without writing generators or properties by hand; the
  contracts already say what to test. It brings formal checking down from the ivory tower: the
  same clause a developer writes for documentation is proved, checked and tested.
- Ties in: the mutant ladder (V2 per clause: which clause each mutant breaks), Vx's "break every
  assertion separately", fire counters (V4) and simulation (research_vx_dst.md), checked `pure fn`
  (a pure body is safe to call with any generated input), comptime generators for input shapes
  (`fields<T>`, soa structs).
- Novel part: the comparison is built in. Run both on the same mutants and report, per clause,
  whether Z3 proved it, a property test broke it, both, or neither: the clauses neither touches are
  the weak spots, and the cost of each tool is measured on the same code.
- Decides it: mutant kill rate and CPU time of property tests vs Z3 on the contract fixtures and on
  real code (stdlib sort, dictionary, the TLA+ checker's tables); being built on branch `pure`.
