# Research: data as the interface (facts, notation, code as data, change as data)

Status: research, nothing built. Read 2026-12-01: stardustdb.com (theory: overview, reification,
fields, schemas, components, standards, patches, queries, mutations, code, inspirations, sdks;
reference: overview, values, formats, types, documents, definitions, language syntax,
expressions, macros, queries, bounds, mutations, patches, reactors; the tutorials index),
acadia.engineering (README, every module's docs, both blog posts, the home page's migration
example). The lineage is from memory and marked **[memory]**; the sources named there are the
ones to read. Goose context: fork_changes.md, report_fork.md, contracts_smt_comptime.md,
serialization.md, multi_column.md (branch `dod`), research_vx_dst.md, goose_spec.md `const for`.

**Why this note.** research_data_first_stack.md judged Stardust and Acadia as products. This one
takes the approach: one value model for facts, definitions and changes, written in a notation
people read, with time as part of the data. Here "Dust" is DUST, Stardust's notation (§2).

## 1. The ideas and where they come from

Each line: the problem it solves, then its cost.

1. **Values, not places** (Hickey, "The Value of Values", 2012 **[memory]**). Problem: in-place
   updates lose history and make sharing unsafe. Values can be compared, cached, sent and kept.
   Cost: persistent structures need structural sharing, which in practice means a GC or
   reference counts.
2. **The language of the system** (Hickey, 2012 **[memory]**). Problem: programs are glued by
   types that only one process knows. Components should talk in plain, self-describing data that
   any reader can parse without the sender's classes. Cost: the meaning travels outside the
   types, so every reader validates on arrival.
3. **Simple, not easy** (Hickey, "Simple Made Easy", 2011 **[memory]**). Problem: complecting
   (braiding) state, identity, time and value. Separate them: identity is a name, state is the
   value at a time, time is an ordering of values. Cost: more concepts named explicitly.
4. **EDN** (github.com/edn-format/edn **[memory]**). A data-only subset of Clojure syntax: nil,
   booleans, strings, characters, integers, floats, symbols, keywords, lists, vectors, maps, sets,
   `;` comments, `#_` discard, and `#tag value` tagged elements with `#inst` and `#uuid` built in.
   Problem: JSON has no sets, no keywords, no comments and no extension point. Cost: dynamic
   typing. Tags are open, so a reader must be told what to do with tags it does not know.
5. **Datomic** (docs.datomic.com **[memory]**). The database is an accumulating set of
   *datoms* `[e a v tx added?]`, indexed as EAVT, AEVT, AVET and VAET. An attribute is itself an
   entity with `:db/valueType`, `:db/cardinality` and `:db/unique`, so the schema is data in the
   database. A transaction is data (a vector of assertions and retractions, or a map). The
   transaction entity carries metadata. `as-of`, `since`, `history` and `with` (hypothetical
   transactions) treat time as a value. Transaction functions are code run in the transactor.
   Problem: update-in-place destroys history, and audit is bolted on. Cost: storage grows with
   history, a single writer, an index per access path, and a value per datom (boxing).
6. **XTDB** (xtdb.com **[memory]**). Bitemporal: valid time and transaction time. Documents
   instead of attribute-level datoms, and SQL as well as Datalog in v2. Problem: corrections to
   the past ("as we now know it was"). Cost: two time axes in every query.
7. **RDF and open ontologies** (W3C RDF 1.1, schema.org **[memory]**). A fact is a triple
   (subject predicate object). Predicates are IRIs that anyone can define, so vocabularies merge
   without coordination. RDF and OWL assume an *open world*: a missing fact is unknown, not false.
   **SHACL** (W3C 2017) adds closed-world *shapes* that validate a graph for one use. That is
   exactly Stardust's "schema selected by an operation". Problem: integrating data whose owners
   never agreed on one schema. Cost: every property is optional and many-valued, and OWL
   reasoning ranges from expensive to undecidable. Use SHACL's idea, skip OWL.
8. **Datalog** (1977 onwards; Datomic, Soufflé, Differential Datalog **[memory]**). Queries are
   conjunctions of fact patterns joined by shared variables, with rules for recursion. It is
   data (a vector of clauses) and terminates in polynomial time on a finite database. Problem:
   SQL is a text format, hard to build and compose as data. Cost: a join per attribute (an EAV
   tax). Recursion and negation need stratification. Good joins need worst-case optimal
   algorithms (leapfrog triejoin).
9. **Code as data** (Lisp homoiconicity; Datomic transaction functions; Unison **[memory]**).
   Lisp: a program is a list, so macros are functions over programs. Unison: a definition is
   identified by the hash of its syntax tree, so names are metadata, renames are free, and builds
   and tests are cached by hash. Problem: code that cannot be inspected, versioned or stored next
   to the data it interprets. Cost: tools that work on text (diff, grep, editors) see less, and
   meaning depends on what a name resolves to *at which revision*.
10. **Change as data.** Event sourcing (Fowler 2005: state is a fold over facts that happened),
    CQRS (Young: write log apart from read models), Datomic's queryable log, CRDTs (Shapiro et al.
    2011: merges commutative, associative, idempotent), patches as values (Darcs/Pijul patch
    theory; JSON Patch RFC 6902 versus JSON Merge Patch RFC 7386). Problem: replay, audit, undo, sync and testing all need the change, not only the result.
    Cost: schema evolution of old events, compaction, and the fact that merge-patch-style changes
    are not commutative. Only CRDTs merge without coordination, at a cost in metadata.

## 2. What Stardust and Acadia add beyond the lineage

### Stardust: Datomic's model made document-shaped and JSON-compatible

- **DUST, the notation.** Text for people that uses JSON's value model plus tags. A map is
  `{name Ada role engineer age 36}`. A plain word in value position is text, so there are no
  quotes and no keyword type. `?x` is a variable and `#_ada` is a temporary id. Tagged values are
  single-member maps: `{#link #_ada}`, `{#utc ...}`, `{#dur PT0S}`, `{#sha256 hex}`. A multi-line
  map holds one member per line, and the parser enforces that layout (`Members_On_One_Line`).
  Comments exist. There are four formats: DUST, JSON (lossless apart from non-finite numbers),
  EDN (refuses duplicate keys, canonicalizes number spellings, `#utc` becomes `#inst`), and TRON
  (binary, members in trie order). In-memory documents are node trees with parent, first-child
  and next-sibling links that keep member order and duplicate keys. Time is one unit, i64
  ticks of 100 ns. **Beyond EDN:** the line layout makes diffs and review readable, the value
  model is exactly JSON's (so every JSON tool works), and the same notation is used for data,
  queries, patches and code.
- **Facts are documents, queried as datoms.** Entities hold nested maps, but queries see
  `[?e field ?v ?tx]` patterns, plus `member` clauses for object fields, `not`, predicates
  `[> ?v 5]`, derivations `[[* ?sal 2] ?double]` and `[schema name ?e]`. The query is a DUST map
  `{find [...] where [...] orderBy [...] parameters {...}}`. There are no rules and no recursion.
- **Change is JSON Merge Patch keyed by entity.** `1 {active false retired null}`. `null`
  retracts and `2 null` deletes. `#_tx {author ... reason ...}` makes the transaction an entity
  with metadata. History stores *effective* changes only: a no-op field is dropped, and a no-op
  patch commits nothing. Compare-and-set is `stardust/checkAndSet {entity expected-tx}`. Reading a
  transaction returns its patch. **The log and the change type are the same value.**
- **A mutation is a query plus a patch** (`query {...} patch {?e {status active}}`), stored by
  path, with statuses Committed, No_Change and No_Match. **A reactor** is a mutation marked
  `live true`. Reactors run in rounds over one snapshot, conflicts resolve by priority, and the
  loop stops at a fixpoint or rejects after 64 rounds. Recursion is bounded at run time,
  where Datalog bounds it by stratification.
- **Code as data with pinned revisions.** Macros are documents
  (`params`, `expands [* {insert amount} {insert rate}]`). A call can pin a *mapping revision*,
  and a query can pin every call to a title (`definitions {working-age 13}`). This is
  Unison's "a name resolves to a fixed definition", done with revision numbers in place of
  hashes. Definitions have history, so "why did this answer change" covers changes to the
  question as well as to the data.
- **Time and cost are data.** `asOf` (a transaction, an instant or a relative duration),
  `interval`, and a fourth term that binds a fact's transaction. `with facts` adds hypothetical
  facts that are never written (Datomic's `with`). Bounds (`maxCost`, `maxResults`, `maxBytes`,
  `maxWorkRows`) and an automatic work limit make every query terminate at run time.
- **Schemas are shapes selected by use, not storage conditions** (the SHACL idea). A mutation
  that selects through a schema must leave the entity valid for that schema. Changing a schema
  never rewrites facts. Typed SDKs are generated from the stored definitions.

### Acadia: the closed-world, compile-time counterpoint

- **Definitions are code, and the compiler checks them.** Tables, sequences, policies and queries
  are typed Elm-like values bound with `:=`. **The DB-module boundary:** `endpoint`s are the only
  way in or out. Clients are generated with a binary wire format. `NotSendable` marks a value as
  storable but never sent (`Password.Hash`). That puts a capability on data crossing the
  boundary.
- **Termination and no 1+N, by construction.** There is no recursion, so a query composes only
  `intersect`, `union`, `diff`, `groupBy` and `reduce` (relational algebra, which is non-recursive
  Datalog). The blog cites Datalog's polynomial-time guarantee as the inspiration.
- **Policies as predicates, removed by symbolic evaluation.** `update = \tok before after ->
  before.id == after.id && ...` reduces to `True` for code that leaves `id` alone, and the rest
  becomes a `WHERE`. A `Token` ADT carries proof of identity (`HasCookie UserID`).
- **Migrations as checked artifacts.** The code is compiled against the live database, and a
  generated header classifies every change: `Post.add BREAKING CHANGE`, `Post.rename DROP`,
  `Post.posts MIGRATE WITH dropColumn`, where `dropColumn : OLD.Post -> NEW.Post`. A schema change
  becomes a reviewed, typed function from old to new.

**Together.** Stardust: definitions and changes are data at run time, the world is open and the
history is kept. Acadia: definitions are compiled, the world is closed, and the compiler proves
it. Goose's `#run` sits between the two. A definition can be a data file (Stardust) that the
build reads, compiles and proves (Acadia).

## 3. Mapping onto Goose

- **A notation as Goose's universal literal and wire format.** This is a DUST or EDN subset: a
  reader to a node tree in a `slice_pool`, or in a relative-reference `Node[>..]` that is
  position-independent and so already an image (serialization.md), plus a writer. Typed decoding
  is `decode<T>(node) -> T, error`, written with `const for <N, A> in fields<T>`, which matches
  map keys by the name string `N`, and `variants<E>` for `#tag` values. Errors carry the path
  (`people[1].age`), as in Stardust. The decoder picks a policy for unknown keys (ignore, keep or
  refuse) and for missing keys (default or error). It is not a replacement for
  `to_bytes`/`from_bytes`. That pair is the binary image: fast, verified for *safety*, but with no
  type or version in it and no tolerance of a changed layout. The notation is the
  self-describing, diffable, schema-evolving layer: config, fixtures, logs, the wire, review.
  This is Stardust's DUST and TRON split. One caveat: `variants<E>` says its name string "is not
  a persistence identifier", so tag names used on the wire need explicit, stable spellings.
- **Facts in columns structs.** `columns struct Datom { e: u32, a: u16, v: u64, tx: u32,
  added: bool }` is one growable region, and a scan of `xs.a` touches one column. Strings and
  blobs go to a byte arena, with `v` holding the offset. Index orders (EAVT, AEVT, AVET) are
  `u32` permutations sorted with `stable_sort`, rebuilt per segment of the log. The better
  layout falls out of comptime: an attribute ontology says which attributes occur together,
  and `#run` emits one `columns struct` per *shape* (an ECS archetype: `Person { name, role, age
  }`). Datoms then stay the format of the log and the wire, and the projection is typed columns
  with field offsets, not joins. That is an open log with closed projections.
- **Schema and ontology as data, compiled by comptime.** An `ontology.dust` declares attributes
  (type, cardinality, unique, doc) and shapes (required attributes plus predicates).
  `#insert #run ontology_compile("ontology.dust")` emits row structs, typed constructors,
  decoders, Datalog clause helpers and `requires` clauses. `let O = #run load<Ontology>(...)`
  bakes the attribute table as static data. Version two is read beside version one, and the
  build fails unless a migration `old -> new` exists for each changed shape (Acadia). The
  comptime cache already keys on files read, so changing the ontology rebuilds exactly what
  depends on it.
- **Contracts as ontology constraints.** A shape's predicate (`amount > 0`,
  `status == paid => paid_at exists`) becomes `requires` on the generated insert and update and
  `ensures` on generated mutations. Z3 proves the ones that are known at compile time and keeps
  the rest as checks (Acadia's symbolic evaluation, done by the prover the fork already has).
  `--contracts-mutate` shows that each shape rule can fail. One limit: Z3 reasons about closed
  values. An open-world "unknown" has to be modelled as an explicit optional, which is where
  SHACL's closed-world shapes are the right model and OWL's open world is not.
- **Change as data: one value type.** `Change = { tx meta, ops: [assert e a v | retract e a v] }`,
  or the merge-patch form `{e {a v | null}}`, the same value everywhere. DB transactions and the
  event log: an append-only `columns struct` of ops, persisted with `to_bytes`. TLA+ actions: a
  generated checker emits the diff of `s` and `s'` as a `Change`, so a counterexample is a log
  the program replays. UI: `datastar-patch-signals` is merge-patch shaped (`null` removes a
  signal), and a fragment patch is a projection of a `Change`. Undo: the inverse, from the old
  values that effective-change logging already records. The algebra: `apply`, `invert`, `compose` and `effective(state, change)`, with property tests
  `apply(invert(c), apply(c, s)) == s` and `apply(c, apply(c, s)) == apply(c, s)` for merge
  patches. CRDT merge is a separate, optional change type, not this one.
- **Code as data.** Comptime already treats source as data: `comptime.decls` returns the
  declarations and their `requires`/`ensures` text as rows, which are datoms in all but name.
  Stored as facts (`[fn:f requires "n > 0"]`, `[fn:f calls fn:g]`, `[clause:3 status kept]`) and
  kept per build, they let Datalog answer questions such as "which kept checks guard code a
  mutant survived", "which functions changed but kept their contract hash", or "has this
  clause ever been proved". Proofs could also be cached by a Unison-style hash of the inlined
  body. That points to Glean or CodeQL-style program queries inside the compiler's own cache,
  with no new syntax.
- **Time travel and trace validation.** If the log is the only writer, then `asOf(tx)` is a fold
  over a prefix, and a snapshot is a `to_bytes` image every N transactions. A TLA+ behaviour is a
  sequence of states, and the store's transaction log is a sequence of changes. Trace validation
  (research_vx_dst.md V5) is then "this log is a behaviour of the spec", checked by the fork's
  checker restricted to the logged successors. Deterministic simulation records one seed plus
  the log, and `with facts` (hypothetical changes) is how a simulator explores faults without
  writing.

## 4. Challenging the owner

- **"Everything is data" costs performance in a no-GC systems language.** A datom stores a value
  per field: 16-24 bytes and a join where a struct has a field offset and 4 bytes. Persistent,
  structurally shared values (Clojure's HAMTs, Datomic's index segments) assume a GC. Goose has
  stacks with one growable each, plus pools. Goose's replacement for sharing is append-only
  regions and byte images: snapshots are cheap to copy and verify, but no two versions share
  nodes. Keep "data" at boundaries (log, wire, files, definitions) and typed columns inside
  loops. An interpreter for queries or reactors in a hot path is a pessimization when `#run`
  can compile the same query into loops.
- **Open-world ontologies versus closed static types.** Open world means that every attribute
  is optional and may be repeated, so code written against it is `?` and `match` everywhere, and
  Z3 cannot prove anything about "unknown". Stardust's own answer is the right one for Goose:
  open storage, with closed *views* selected per operation. A view is a type, and the decoder is
  the shape check. If the shapes are known at build time (they usually are), comptime makes them
  closed structs and openness costs nothing at run time. Truly unknown attributes become a
  passthrough bag that the program carries but never interprets.
- **EDN's dynamic typing versus Goose's static types.** A dynamic `Value` ADT spreads through
  every API that touches it, as `any` does. Rule: dynamic nodes live only between the parser and
  `decode<T>`, and nothing past the boundary holds a node. Tags map to ADT variants, decided at
  compile time. Keywords and symbols carry little meaning in a language with enums. DUST's
  "plain word is text" is simpler and enough.
- **The risk of building a database instead of a language.** The fork's leverage is language
  features that make *any* store better: columns, comptime, contracts, TLA+ checking. Durability
  is not one of them: fsync ordering, torn writes, compaction, concurrency, recovery. Those are
  where stores fail, and SQLite already gets them right. The TLA+ checker is already a
  specialised in-memory database (a fingerprint set, a state queue). That is the honest size of a
  Goose-native store: in memory, single writer, an append-only log, rebuilt projections.
  Anything beyond that is a separate project.
- **Code as data costs readability.** Stardust's macros pinned by revision number need the
  database to explain the code. Goose keeps source text as the truth and derives the facts.
  Never invert that.
- **Merge patch is not a sync story.** It cannot set a literal `null`, it replaces lists whole,
  and two patches do not commute. One change type across model, store, wire and UI works for a
  single writer (Datastar's model). Offline or multi-writer use needs a CRDT, which is a
  different type.

## 5. Ranked: smallest experiment to big direction

| # | Experiment | Measure | Risk |
| --- | --- | --- | --- |
| 1 | **Notation reader/writer + `decode<T>` via `fields<T>`/`variants<E>`**: DUST layout, EDN-compatible subset (nil, bool, i64, f64, text, vector, map, `#tag`, comments), path errors, unknown-key policy | round-trip property test over generated values; decode MB/s against `from_bytes` and a hand-written parser; package lines (target < 500) | `variants` names are not persistence ids (needs a tag attribute or a table); a set or tuple type is wanted |
| 2 | Same reader in `#run`: `let C = #run load<Config>("app.dust")` bakes typed config and fixtures | compile time for 1 MB and 100 MB of data (the 1M-entry baked-table result says it scales) | `#run` file reads have no capability check yet |
| 3 | **Change algebra**: a `Patch` (merge patch) value with `apply`, `invert`, `compose`, `effective` | properties (invertibility, idempotence) under a fuzzer; reuse in a Datastar signals sample and an undo stack | null-as-value and list edits need a second op form |
| 4 | **Datom log on a `columns struct` + tiny Datalog compiled by `#run`**: conjunctive clauses, `not`, predicates, no recursion (Acadia), `asOf` as a prefix | 10M datoms: query ns against the same query hand-written over shape columns; append rate with `to_bytes` + fsync | EAV joins lose to struct columns, and the measure is by how much |
| 5 | **Ontology file -> shapes -> columns structs + `requires`** by comptime, with an Acadia-style migration check between versions | a dropped attribute with no migration fails the build; Z3 proved/kept per shape rule; `--contracts-mutate` kills each | ontology language creep; keep it to attributes, cardinality, shapes and predicates |
| 6 | **Trace validation of the log against a TLA+ model** (V5) on the outbox model, with the checker emitting counterexamples as `Change` logs that the program replays | each seeded fault is found from the log; seconds per trace | model and code drift unless the handlers are generated from the model |
| 7 | **Program as facts**: `comptime.decls` plus contract and mutant results stored per build as datoms, queried with #4 | answers "kept checks never fired", "contract changed, body hash same" | compiler-internal churn |
| 8 | **Big direction: one change-as-data type across model, store, wire and UI**: TLA+ actions, DB transactions, event log, Datastar patches and undo share `Change`; the ontology, compiled by comptime, gives types, constraints and projections | one ontology + one change type -> a checked model, a store, a wire format and UI patches with no hand-written mapping | building a database; single-writer only; offline needs CRDTs |

**Strongest challenge.** "Everything is data" pays in Clojure because a GC makes values free to
share. In Goose, data should be the format at the edges and in definitions, and comptime should
compile it into closed types and loops. Open log, closed projections: otherwise Goose becomes a
slow dynamic database with a systems language attached.

Skipped or unchecked: the Stardust pages on history, backups, blackholes, FUSE, the event bus,
the query planner and the remaining reference pages (grouping, ordering, project, explain,
building) were not reread, and the checkers tutorial was not read. DUST comments were described
but never seen in an example. The lineage is from memory, not reread. Nothing was built or
measured.

## Result (2026-12-01): DUST support, built and measured

Decision (owner): only DUST goes in, as an internal utility and as the test of typed,
zero-cost encoding and decoding on Goose's flat memory model. Branch `dust`: `stdlib/dust.goose`
(the notation: a reader to the tree `json` parses to, writers in compact, pretty and JSON
layouts, lossless to JSON; typed `dust::read<T>` and `dust::write<T>`), `stdlib/derive.goose`
(the walks over `fields<T>` and `variants<E>`, moved out of `json` so that one derive serves two
formats: a format is a type and a list of global overloads), docs in `docs/stdlib.md`.
About 660 lines of dust and 135 of derive; `json` is 47 lines shorter for it.

- **One derive, two formats: yes.** `read_struct`, `read_enum`, `write_struct` and `write_enum`
  are generic over the format type; json's whole test (400 tables, 3000 damaged texts) passes
  unchanged against the shared walks. Cost of the split: json's write signature gained a format
  argument (`write_value(f: Out&, v)`), and a program's opt-in line is generic over the format
  (`fn ::read_value<F>(f: F&, v: S&) { derive::read_struct(f, v); }`).
- **No tree, no per-field allocation.** The typed reader is a cursor that reads a field where
  it stands. The path of an error (`.users[3].age: expected i64 at byte 57`) is 32 fixed
  slots in the cursor, written by two stores a field; the message is built only on error.
  Unknown members are an error by default and skipped on request.
- **Stable tags.** `variants<E>`'s name is not an identifier to persist, so the program gives
  each variant its spelling in one exhaustive `match` (`dust_tag`), and the text is `#dot` and
  `{#circ {r 3}}`. A renamed variant changes nothing written; an added one without a spelling
  does not compile. (A spelling with a quote or backslash does not read back: a shortcut.)
- **Tests.** 1500 random JSON documents with awkward strings round-trip JSON to DUST (compact and
  pretty) to JSON, and DUST to tree to DUST, to the same text; 400 random typed tables and 1500
  random strings round-trip; every parser and reader error; 7000 randomly damaged texts end in
  an error or in a value that is stable under writing and reading again. This found one bug:
  a float that overflows on reading (`E5953048`) was written as `null`, which does not read
  back; it is now an error where it is read.
- **What a text format costs over the flat image** (`bench/research/dust_flat.goose`, 100000
  records of `{i64, i32, u16, bool, f64, f64}`: image 31 bytes, DUST 70, JSON 82; gcc -O2, on a
  machine shared with other jobs, so ratios not digits):

  | per record | ns |
  |---|---|
  | memcpy of the image | 7-15 |
  | `to_bytes` / `from_bytes` | 10-15 / 17-26 |
  | `dust::write` / `dust::read` | 490-600 / 580-800 |
  | `json::write` / `json::read` | 420-600 / 460-670 |

  The text path is about 45 times `to_bytes` and 30 times `from_bytes`, and the typed DUST
  reader about a quarter slower than the typed JSON one. The notation is for edges, files and
  definitions: at 600 ns a record a 1 MB table is 10 ms, and once decoded the value is the flat
  image for good.
- **Decode once, then no work.** `test/threads/dust_queue.goose`: a batch decoded from DUST in
  `main` goes through `qput` to a worker, which sums it where it lies (no parser in the worker);
  its image is `to_bytes`/`from_bytes` and the text of the loaded copy is the original.
  `test/comptime/comptime_dust.goose`: `#import_file "table.dust"` and `let TABLE = #run
  load(text)` bake the decoded table as static data in the binary; the program has no parse and
  no allocation. The `#run` reads the file at compile time at the cost of one decode per edit of
  the file (the cache is keyed by its content).
- **Differences from Stardust's DUST** (kept for a smaller reader): double-quoted JSON strings,
  words are one token (text with a space is quoted), `//` line comments only.
- **Not done:** edit-in-place of a decoded tree, EDN output, the change algebra and everything
  after experiment 1; no u64 above 2^63-1 (as in json).
