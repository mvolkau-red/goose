# Plans for thought

Directions worth trying that are not scheduled yet. Each entry: the idea, why, and what would
decide it. Move an entry into a design note when work starts.

## A data-first end-to-end slice (2026-12-01)

SSE plus Datastar server in Goose over upstream's pending `net` module, with SQLite as storage.
Comptime would generate the typed store and the HTML fragments from one schema file. That reuses
three things we already built (comptime, column structs, contracts) and gives us a measurable
end-to-end slice.

- Why: Goose has no database or frontend story yet; one thin slice from the schema to the
  browser shows where the real costs are before choosing a bigger direction (a Goose-native
  data-first engine, CQRS projections compiled from a schema).
- Open: the `net` part needs its own investigation first (upstream PR 383 is blocking TCP);
  see research_net_tina.md. Research inputs: research_data_first_stack.md (Stardust, Acadia).
- Decides it: requests per second and latency per update for the slice, lines of generated vs
  hand-written code, and whether the SQLite binding or the network layer is the bottleneck.
