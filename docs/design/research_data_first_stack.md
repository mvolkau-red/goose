# Research: a data-first stack for Goose (Stardust, Acadia, Datastar)

Status: research, nothing built. Read 2026-12-01 from stardustdb.com (home and the theory pages),
acadia.engineering (all documentation modules, home, download, blog) and data-star.dev (Tao of
Datastar, Rocket reference, Pro, Star Federation). Goose context: goose_spec.md §1, fork_changes.md,
report_fork.md, contracts_smt_comptime.md, multi_column.md (branch `dod`), ownership.md §11,
serialization.md, coroutines.md, stdlib, upstream PR 383.

**Problem.** Goose has no story for a database, or for a frontend tied to one. Both systems below put
the source of truth in the data layer and make the application a thin layer over it. A BEDD
experiment the owner runs in .NET already uses the Datastar half of this stack: server-rendered
HTML fragments and signals pushed over one SSE stream per tab, commands as idempotent POSTs,
and the browser as a thin view.

## 1. What they are

### Stardust (stardustdb.com)

- **What it is.** "An embedded temporal data engine": a library inside the application process with
  a C API and bindings for Go, Clojure, Python, Rust and Odin. The site says Stardust inspired
  Datastar and that the team's focus is Stardust. The Star Federation and Datastar pages do not
  mention it.
- **Data model.** An open ontology. Entities have an identity and a set of named facts, and every
  fact is optional (an invoice can gain `reason` without every invoice having one). Tags give roles,
  predicates test values, and existence checks are separate from value tests (a missing
  `resolved` is not `resolved = false`). The site names Datomic, Asami, Clojure, ECS (Flecs),
  SQLite/DuckDB and TigerBeetle's TIGER_STYLE as inspirations.
- **Reification.** Queries, mutations, schemas and transactions are stored as data with their own
  transaction history, so the application's behaviour is versioned alongside its facts.
- **Writes.** A *patch* groups the changes for one outcome. Patches can be nested and are
  all-or-nothing, and history records the effective changes, not the values the caller supplied.
  *Reactors* are stored mutations that run as standing rules inside the same transaction. They run
  in rounds over one snapshot, conflicting patches merge by priority, and the write commits when a
  round changes nothing. A conflict, an error or a chain that never settles rejects the whole write.
- **Reads.** Stored queries over tags, predicates and relationships, plus *live queries* that
  "follow the answer to the same question as the data changes". The theory pages do not give the
  query syntax.
- **Where truth lives.** In the engine: current facts plus history. History retention (a moving
  window, which makes the instance a cache) and backups (to S3, which make it an authoritative
  record) are mutually exclusive.
- **Flow to the UI and back.** Not specified. The intended path is server code that runs a live
  query, renders HTML and pushes it over Datastar SSE, with commands written as patches. Stardust
  has no browser-side part.
- **Consistency.** Each transaction is atomic, and derived facts commit with their sources. Write
  concurrency, isolation and replication are not described.
- **Offline.** None. It is a server-side engine.
- **Schemas and migrations.** A schema is a constraint applied by the operations that select it,
  not a shape every entity must have. Changing a schema changes which entities qualify and never
  rewrites the stored facts. There are no migrations in the usual sense.
- **Other features.** FUSE document projections (development only), an event bus for transient
  messages, typed SDKs generated from stored route contracts, and "blackholes" that remove values
  from history and backups.
- **Storage.** Append-only local files in which every accepted transaction stays queryable.
- **Licensing and maturity.** Proprietary and paid (perpetual licences; Community is
  non-commercial). Alpha "for experiments only", with no file-format guarantees. Licences are
  marked "not on sale yet", there is no trial and no public code, and the docs are conceptual
  essays. **Verdict: early. The ideas are clear, but the product cannot be evaluated.**

### Acadia (acadia.engineering)

- **What it is.** An Elm-like language for *database modules*, by Evan Czaplicki (Elm's author),
  built to fund Elm. A database module defines tables, sequences and transactions, and exposes
  `endpoint`s. `acadia make --gen-elm` generates typed clients (Elm now, Haskell listed) that use a
  dense binary format.
- **Data model.** Relational. `Table security row` is a typed record with a primary key, btree
  indexes (`Unique | NotUnique`) and foreign keys. CHECK constraints are replaced by precise custom
  types behind module boundaries. Tables map one-to-one to Postgres or SQLite tables, so psql and
  the rest of the SQL ecosystem keep working.
- **Queries.** `Rows` combinators: `map`, `filter`, `limitBy` (keyset pagination; there is no
  OFFSET), `groupBy`, `reduce` with `Reducer`s, `intersect` (inner join), `diff`, `exclude` and
  `union`. Whole-program static evaluation inlines everything and normalises the query into one
  SQL statement, stored as a procedure. **No recursion** guarantees termination and makes 1+N
  queries impossible to write.
- **Transactions.** A monad (`andThen`, `:=`) that is all-or-nothing. `Rows` may appear only at
  the end of a transaction, so results can stream in chunks and are never materialised mid-way.
- **Security.** Every table carries a row-level `Policy` with access, insert, update and remove
  predicates. Static symbolic evaluation removes the checks it proves true, such as "the update
  leaves `id` alone". Cookies arrive at every endpoint.
- **Where truth lives.** In SQLite or Postgres, with the Acadia program as the database's only API.
- **Flow to the UI and back.** Request and response through the generated client. There is no push
  and no live queries.
- **Consistency.** That of the underlying database.
- **Offline.** None.
- **Migrations.** "Verified migrations": the code is compiled against the actual database. A
  migration header lists endpoint changes (BREAKING, DROP, CHANGE), and each changed table needs
  `MIGRATE WITH f`, where `f : OLD.Row -> NEW.Row`. Nothing ships without explicit review.
- **Storage.** SQLite (released) and Postgres (not yet released).
- **Licensing and maturity.** Public alpha with closed binaries under a EULA that allows only
  unregistered, non-commercial use. Three blog posts so far (Aug-Sep 2026). **Verdict: real and
  usable for experiments, but small and closed.**

### The Datastar side (Star Federation)

- **Star Federation** is a US 501(c)(3) nonprofit that backs Datastar (MIT). Datastar Pro (paid)
  adds attributes, the Inspector, a bundler and Stellar CSS (alpha).
- **The Tao of Datastar.** Most state lives in the backend. Use signals only for user input. One
  long-lived SSE read stream plus short write requests (they call this CQRS). "Fat morph": send
  large DOM chunks and let morphing find the diff. Brotli on the stream ("200:1 is not uncommon").
  **No optimistic UI**: show progress and confirm success only from the backend. Offline is not
  covered.
- **Rocket** is Datastar's web-component API, in beta, shipped as a separate `datastar-rocket.js`
  bundle that includes Datastar. A component has typed props decoded by codecs, per-instance local
  signals (`$$x`), and `setup`/`render` hooks. Server morphs update its props, and `ignoredByMorph`
  shields its internals. It is the escape hatch for client-heavy widgets.

## 2. Ideas worth having in Goose

The shared idea is **one declaration of the data, from which storage, queries, invariants, the
wire format and the views are all derived**. Stardust stores that declaration in the engine.
Acadia compiles it. Goose's `#run` comptime is a compiler-side lever of exactly Acadia's kind.

### Small now (weeks; each is a package or a sample)

1. **An HTTP/1.1 + SSE + Datastar package** over the blocking `tcp` package (upstream PR 383,
   open). It needs a request-line and header parser, `Content-Length` bodies, an SSE writer for
   `datastar-patch-elements` and `datastar-patch-signals`, and `Last-Event-ID`. HTML is appended to
   a `u8[>..]` builder on a data stack and freed at the end of scope. Request-scoped allocation is
   what Goose's memory model does best.
2. **Comptime HTML templates**: a `#run` that reads `.html` files with holes and emits Goose
   functions that append to a builder. This is the Razor slices of the owner's .NET experiment,
   with no parsing at run time.
3. **A SQLite package.** The amalgamation is one C file, which fits "compiles to one C file". It
   needs prepare, bind and step, and copies columns into builders the way `ffi` does.
4. **Schema to Goose by comptime.** A `#run` reads a schema file, or a SQLite database's
   `sqlite_schema` at build time (Acadia's "compiled against your actual database"). It emits row
   types, typed insert and select functions, and `requires` clauses for constraints.
5. **Verified migrations, Acadia style.** The same `#run` diffs the stored schema against the
   declared one. The build fails unless a migration function `old_row -> new_row` exists for each
   changed table.
6. **An append-only event log store.** Events are flat structs in a `columns struct` and are
   persisted with `to_bytes`/`append_file` plus a checksum. The verified loader (serialization.md)
   reads them back. Projections are fold functions whose invariants are stated as contracts.

### Big later (months to years)

1. **CQRS projections compiled from the schema**: read models, their fold code and their SSE
   fragment invalidation, all generated by `#run`.
2. **Reactors.** Derived facts computed in the same transaction, using Stardust's
   rounds-to-fixpoint with priority merge. Termination is a proof obligation (a Z3 ranking, or
   Acadia's no-recursion rule).
3. **Acadia-like query combinators** written in Goose that comptime normalises into one SQL
   statement, or into a loop over columns for the native store. No 1+N queries and no OFFSET, by
   construction.
4. **A Goose-native temporal store**: open facts, history, retention and redaction (Stardust),
   built on columns and relative-reference images.
5. **TLA+-checked sync**: the command/stream protocol and any replication, checked by `tla2goose`.

## 3. Cross-features with the fork

| Fork feature | Use in a data-first stack |
| --- | --- |
| `#run` comptime (reads files, emits code, bakes values) | schema file or live SQLite schema -> row types, typed queries, templates, migration check; schema tables baked as static data |
| `columns struct` (dod) | table storage: one column per field, one growable region, zero-size columns for tags/flags; scans touch only the columns a query reads |
| contracts + Z3 | schema invariants as `requires`/`ensures` on insert/update; Acadia's "update keeps `id`" is a postcondition Z3 proves and elides, exactly as Acadia's symbolic evaluation does |
| `--contracts-mutate` | proves each schema invariant can fail (no vacuous constraints) |
| TLA+ -> Goose checker | model the protocol: idempotent command ids, single writer, `Last-Event-ID` resume, outbox to projections; the outbox model in report_fork.md is close already |
| `sealed` fields | aggregates whose state only their own file (the command handler) writes; projections read and cannot write |
| share-nothing threads + typed queues | one thread program per SSE stream or tab, one writer thread owning the store, commands and patches as flat messages on queues (actor/single-writer, like SQLite and TigerBeetle) |
| `to_bytes`/`from_bytes` verified loader | snapshot and log segments without a parse step; validation keeps loading safe |
| `par for` | rebuilding projections and analytical scans over columns |

## 4. Challenging the assumptions

- **Is "truth in the database" the right axis?** Not quite. Neither system's win comes from
  *where* the bytes live. It comes from **one typed declaration that the compiler checks end to
  end** (Acadia), or from **behaviour stored next to the facts** (Stardust). For Goose the axis
  is "schema as source, comptime as the compiler of everything around it". That works the same
  whether the bytes live in SQLite, in a log or in memory.
- **What Datastar-style hypermedia assumes.** Every interaction is a server round trip, with no
  optimistic UI by policy. That is fine on a LAN and visible on mobile at 100-300 ms RTT. A tab
  holds one open stream. With blocking sockets and no event loop (coroutines.md is a design, not
  built), that means one OS thread per tab, which caps out in the low thousands per box. Fat morph
  trades server CPU and bandwidth for simplicity and needs brotli, which is another C library.
  None of this hurts an internal tool or a game shell. It does decide whether Goose needs
  coroutines before this stack scales.
- **Where something simpler wins.**
  - *Plain SQLite plus generated types* covers most applications. Acadia itself compiles to SQLite.
  - *Local-first/CRDT* wins when offline or single-user editing matters. Then the truth is
    replicated and merged, and the server is just a peer. That needs Goose in the browser (the
    wasm design note), which is a different project from SSE.
  - *Event log plus projections in memory* wins for small, write-light services whose data fits
    in RAM, because no query planner is needed.
- **The cost without a GC.** Request-scoped work (parse, query, render, send) fits data stacks
  perfectly and costs nothing to free. A *database engine* does not fit: a page cache, B-trees and
  per-key indexes are long-lived, mutable and resized independently. Goose has no heap, only one
  resizable value per stack, plus `slot_pool`/`slice_pool` and dictionaries. A native engine would
  live in one region per structure inside the writer thread. That is possible for an append-only
  log with columns, and hard for a general B-tree store. Per-tab state also has to stay flat to
  cross queues.
- **Own the database or bind to one?** Bind first. SQLite is one C file with 25 years of crash
  testing, and Goose gains nothing by re-implementing a B-tree or a WAL. Own only the narrow part
  that the fork's features make clearly better: an append-only log with columns, proved
  invariants and TLA+-checked protocols. Stardust and Acadia are both closed alphas, so a public
  fork can take their ideas but cannot depend on them.
- **What the .NET experiment hides.** It works because ASP.NET gives it async I/O (Kestrel),
  brotli, Razor and a GC for per-tab state. Goose has none of those today, so "small now" really
  means four libraries (HTTP/SSE, templates, SQLite, compression), not one.

## 5. Ranked plan

| # | Step | Measure | Risks |
| --- | --- | --- | --- |
| 1 | **Datastar counter/todo sample**: minimal HTTP/1.1, one SSE thread per tab, POST commands with a client id to one writer thread over queues, writer appends to a log file and broadcasts fragment patches | p50/p99 command -> patch latency at 10/100/1000 tabs on loopback; RSS per tab; Goose lines (target < 600) and new C lines (target 0 beyond `tcp`) | PR 383 is open and may change; Windows runtime unverified there; thread-per-tab ceiling (that ceiling is the finding, not a failure) |
| 2 | SQLite package + `#run` schema reader emitting row types and typed queries | rows/s insert and select vs the same C; generated lines; compile time via `bench/compile_cost.py` | `#run` file reads have no capability check yet; build-time DB access couples the build to a file |
| 3 | Comptime templates + Acadia-style migration check | render ns per fragment vs hand-written appends (target <= 1.1x); a dropped column with no migration function fails the build | template syntax bikeshed; escaping must be right (XSS) |
| 4 | TLA+ model of the command/stream protocol (idempotent ids, `Last-Event-ID` resume, single writer), compiled by `tla2goose`, with seeded faults | states checked; each seeded fault (duplicate POST, lost patch on reconnect) found | the model drifts from the code unless the sample's handlers are generated from, or checked against, it |
| 5 | Event log + projections from the schema, contracts on invariants, `par for` rebuild | rebuild time for 10M events; Z3 proved vs kept clauses | recovery and fsync semantics, and compaction, are where real stores fail |
| 6 | **Big direction**: schema-compiled CQRS (projections, fragment invalidation, reactors to fixpoint), on SQLite first and an own columnar log second | one schema file -> working app with no hand-written query or patch code | scope creep into building a database; needs coroutines or an event loop to scale past thousands of tabs |

**Strongest challenge.** The value lies in a schema compiled end to end, not in owning a database.
Build the thin HTTP/SSE sample and the SQLite plus comptime layer first. Own storage only where
contracts and TLA+ give a guarantee SQLite cannot.

Skipped or unchecked: Stardust's reference, tutorials and enterprise pages, and its query syntax,
were not read, and the site is closed. Acadia's blog posts were listed, not read. No code was built
or measured. Every number in §5 is a target.
