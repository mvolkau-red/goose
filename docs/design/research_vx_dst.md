# Vx: breaking every check at least once, and deterministic simulation for Goose

> Correction (2026-11-30): "Vx" is the Vx programming language, see [research_vx.md](research_vx.md). The identification section below guessed wrong; the simulation-testing ideas stand.

2026-11-30. Research note, no code, nothing built or run. Read with
[contracts_smt_comptime.md](contracts_smt_comptime.md) section 1.6 (V1/V2/V3),
[report_fork.md](report_fork.md), [research_contracts_roadmap.md](research_contracts_roadmap.md)
(R1-R8), [child_threads.md](child_threads.md) 4.6-4.7, spec section 11.2, and the private TLA+ project's rule list. Code facts are from `src/runtime/runtime_threads.h`, `runtime_os.h` and
`docs/stdlib.md`. External sources marked **[memory]** were not fetched and must be checked before
they are quoted; the rest were checked by a web search on this date.

## 1. What "Vx" most likely names

| Candidate | Evidence | Likelihood |
| --- | --- | --- |
| **The V ladder of this fork**: V1 vacuity, V2 body mutants, V3 kill matrix (contracts_smt_comptime.md 1.6, report_fork.md 1); "Vx" = "the V-levels" | The owner's sentence ("break the contract invariants at least once to be sure they actually do something") is the title of section 1.6, "Every contract broken at least once", whose only structure is V1..V3. report_fork.md and the roadmap say "V1/V2". "More Vx" reads as "more levels on that ladder" | **~65%** |
| **TigerBeetle's VOPR** (Viewstamped Operation Replicator) and TigerStyle | The idea the ladder carries out at run time is VOPR's: thousands of assertions, a seeded simulator whose faults make them fire, and "coverage marks" that test a branch was taken **[memory]**. A spoken "V-O-P-R" can shrink to "Vx" | ~25% |
| Antithesis / Moonpool `sometimes` and reachability assertions | The closest *named* form of "a check that must fire at least once": a `sometimes` assertion fails the run if it is never true across all iterations; an `unreachable` one if it is ever hit ([Antithesis](https://antithesis.com/docs/properties_assertions/assertions/), [Moonpool](https://pierrez.github.io/moonpool/part3-building/14-always-sometimes.html)) | ~5% as the name, high as the idea |
| V language, Vale, Verus, VeriFast, Viper | Provers or languages; none has "kill each invariant once" as its signature. Verus and Viper already sit in the roadmap's gap table | <2% each |
| A literal "Vx" methodology | No hit on the web; no hit for `vx`, `vopr`, `tigerbeetle`, `tigerstyle`, `antithesis` in `C:\rnd\*.md`, review-improvements, tla/docs, tla/.scratch, cursor-memory*, goose/docs | none found |

Working reading: **Vx is the V ladder, and its lineage is mutation testing plus TigerBeetle-style
simulation.** The rest of this note extends the ladder with two run-time rungs, V4 and V5, built on a
deterministic simulator. Ask the owner once; if he meant VOPR, the plan below is unchanged.

The ladder today, and the gap: V1 and V2 judge clauses with Z3, V3 (not built) mutates the *code*
and runs the tests. Nothing mutates the *environment*: a kept check that only a lost message, a
full queue, a failed write or a late timeout can reach is never shown to fire. the project's rule list closes the
same gap for TLA+ by seeding faults into specs; the Goose programs that implement those specs
have no equivalent.

## 2. Ideas worth taking

| Idea | Where | What it means here |
| --- | --- | --- |
| Assertions crash the simulator; thousands of them; any crash is a bug with a seed | VOPR ([docs](https://docs.tigerbeetle.com/about/vopr)) | Goose already aborts on every kept check with file and line; a sim run that aborts prints its seed |
| Assertion density (two per function) and **pair assertions**: check the same fact at the write and at the read side | TigerStyle **[memory]** | `qput`/`qget`, `to_bytes`/`from_bytes`, a worker's result and the parent's join each get the clause on both sides; Z3 removes the side it proves |
| **Coverage marks**: a test states that a named branch was taken, so a test cannot pass by missing the path | TigerBeetle `testing/marks.zig`, from rust-analyzer **[memory]** | the run-time V4: each check site counts "reached" and "fired" |
| `sometimes`, `reachable`, `unreachable` assertions | Antithesis, Moonpool (links above) | `sometimes(c)` fails the campaign if `c` is never true over N seeds; it is how "this fault path was exercised" is stated |
| One thread, seeded PRNG, simulated time, storage and network faults, crash and restart | VOPR, FoundationDB simulation (Zhou et al., SIGMOD 2021) **[memory]** | Goose workers share nothing and meet only at runtime calls, so a scheduler over those calls is the whole simulator (section 3) |
| `BUGGIFY`: fault points in the code that fire only in simulation | FoundationDB **[memory]** | a later `sim_fault("name") -> bool` builtin, false outside `goose sim`; listed, not first |
| **Swarm testing**: each seed enables a random subset of fault kinds | Groce et al., ISSTA 2012 **[memory]**; VOPR's swarm option generator ([notes](https://sb2bg.github.io/marionette/tigerbeetle-lessons/)) | per seed, a random mask over the fault kinds of 3.3 and their rates |
| **Liveness mode**: after a faulty phase, heal everything and require convergence within a time bound | VOPR ([blog](https://tigerbeetle.com/blog/2023-07-06-simulation-testing-for-liveness/)) | stop faults at step K, then main must finish (or reach a stated quiescent point) within T of virtual time; else "stuck", the run-time `NoStuckDriver` |
| Static allocation, bounded everything | TigerStyle **[memory]** | queues are already bounded and `qput` refuses instead of blocking (spec 11.2): the refusal is a fault the sim can inject at any time without inventing behavior |
| Black-box history checking | Jepsen, Elle (Kingsbury, Alvaro, VLDB 2020) **[memory]** | trace validation against the TLA+ model (3.5) is the white-box version |
| Shrinking a failing run | Hypothesis's choice sequence **[memory]** | the run is a list of scheduler and fault choices; shrink the list, replay |

Not taken: "zero technical debt" is a process rule, not a mechanism; the fork's equivalent is
the project's rule "every rule broken by a seeded fault, or listed as unreachable by construction".

## 3. Fit for Goose: `goose sim`

### 3.1 Why Goose can be simulated cheaply

A worker is a separate program instance with its own stacks and its own copies of globals; it
touches the rest of the world only through `thread_spawn*`, `thread_wait`, `qput`/`qget`/`qpoll`/
`qget(ms)`/`qlimit` (`runtime_threads.h`: `gs_thread_start`, `gs_thread_wait`, `gs_qput`, `gs_qget`,
`gs_qwait`, `gs_qpoll`) and `os` (`runtime_os.h`: `time`, `clock*`, `sleep*`, `random_seed`,
`random_bytes`, files, stdin, env). So **every source of nondeterminism is a runtime call**, and
there is no shared memory to interleave between calls. A deterministic simulator needs no
instrumentation of user code: it replaces the runtime under those calls. This is the shape
FoundationDB had to build Flow for and TigerBeetle had to design its IO interface for; Goose has
it from the spec. `par for` is already schedule-free (child_threads.md 4.6) and runs with one
thread, so the sim runs it sequentially. Escapes: `extern fn` and user C are opaque; the sim
refuses them unless the program marks them pure (or the sim stubs them), and says so.

### 3.2 The scheduler

- Keep real OS threads, but pass one **baton**: only the holder runs; every runtime call above is
  a yield point where the holder hands the baton to the worker the seeded PRNG picks among the
  runnable ones. No coroutine rewrite of the generated C, no change to stacks. Cost: one handoff
  per runtime call, irrelevant beside a simulated network. `// shortcut: OS-thread baton, ~µs per
  switch; upgrade to fibers if schedules/s is the bottleneck`.
- **Virtual time**: `clock`, `time`, `sleep*` and `qget(ms)` deadlines read and advance one
  simulated clock. When every worker is blocked, time jumps to the next deadline (discrete events);
  if there is none, the run is a deadlock and fails with the seed.
- **Seed and replay**: `goose sim prog.goose --seeds N [--seed S]`; `random_seed()` returns a value
  derived from S, so the program's own `rng` is reproducible too. A failing run prints S and the
  decision count; `--seed S` replays it byte for byte. The decision log (who ran, which fault) is
  the trace for 3.5 and the input to shrinking.
- **Determinism self-check**: run each seed twice and compare the hash of the decision log and of
  stdout; a mismatch is a sim bug or an unmarked escape. The gtlc rule "traces identical at 0 and
  6 workers" (the TLA+ checker README section 3) is the first fixture.

### 3.3 Faults: only what the spec already allows

Every injected fault is a behavior the spec permits, so a failure is a real bug, never a
simulator artifact:

| Fault | Legal because |
| --- | --- |
| `qput` returns false | bounded queues refuse when full (11.2); a program that ignores the bool loses the message |
| `qget(ms)`/`qpoll` miss although a message is queued for later | timeouts and misses are defined results |
| Reordering among senders | queues are per type, senders independent; only per-sender order is kept |
| A contained worker aborts at a yield point | `thread_spawn_contained` defines that path (11.2); `thread_wait` returns false |
| File calls return false; `append_file` leaves a prefix; `write_file_atomic` leaves the old file | each `os` call's documented failure; atomic means old or new, never torn |
| `time()` jumps back or forward; `clock()` only forward | wall clock vs monotonic, as documented |
| `random_bytes` returns false | documented |
| Process crash and restart against the files left on disk | the program's own recovery path; needs a restartable `main` (later) |

Swarm: each seed draws a mask over these rows and a rate per row. Liveness mode: faults off after
step K, then a bound in virtual time.

### 3.4 V4: every kept check fired by a fault (the run-time twin of V2)

- Each kept check site (contract clause, `assert`, bounds check left after BCE and Z3) gets an id
  at lowering, the id the clause text and line already identify. Under `goose sim` the runtime
  counts per site: **reached** and **fired**. An abort ends that seed; the campaign continues.
- Report, per site: never reached / reached, never fired / fired by fault kind F at seed S. A
  site that stays unfired needs a stronger fault, a stronger test, or a line in a list of checks
  unreachable by construction, exactly as the project's rule list lists step rules no fault reaches.
- V2 asks "does a mutant of the *code* survive the proof"; V4 asks "does a change of the
  *environment* reach this check". Together: proved clauses are judged by V1/V2, kept clauses by
  V3/V4. `sometimes(c)` lets the author state a path that must be seen.
- Annotations as V2 has them: `// fired:<fault>` or `// unfired` next to the clause, checked in a
  fixture so a regression moves a test.

### 3.5 V5: trace validation of the Goose program against its TLA+ model

Cirstea, Kuppe, Loillier, Merz, "Validating Traces of Distributed Programs Against TLA+
Specifications" (2024) **[memory]**: the implementation logs events, a trace spec maps each event
to an action of the model (allowing unobserved variables and stuttering), and TLC checks that some
behavior of the spec matches the log. Here:
- The sim's decision log already is the event log for queue traffic; the program adds named
  events (`trace_event(name, flat values)`) at the points the model's actions mark.
- The checker is the fork's own gtlc (the TLA+ checker's `engine.goose`): its `hook_next` restricted to the
  successors that match the next logged event. A BFS over a narrow band, seconds per trace, no JVM.
- First target: an outbox model, which has a TLA+ model, 9+59 seeded faults in the private TLA+ project and the
  action-as-contract fixture (kept with the private TLA+ checker); a small Goose outbox with
  worker threads and a "wallet" worker is the implementation under sim.
- Kill matrix both ways: a V3 mutant of the Goose outbox must be rejected by V5 (the spec kills
  it) or by a V4 check; a TLA+ seeded fault mirrored into the code must show the same rule broken.

### 3.6 Costs and limits

- Normal builds: zero; the sim is a runtime variant selected at link (`-DGOOSE_SIM`), TinyCC JIT
  for speed.
- The sim finds what its schedules reach, never proves absence; TLC (on the model) and Z3 (on
  clauses) stay the proofs. Real IO timing, the C compiler, and the OS are outside it.
- `extern fn` and user C are opaque; GPU and graphics extensions are out.

## 4. Ranked plan

| # | Step | Measure | Done when |
| --- | --- | --- | --- |
| 1 | **V4 counters without a scheduler**: per kept check site, reached and fired counts, dumped at exit (`--check-coverage`), summed over `test/run_tests.py` and the gtlc fault runs | % of kept contract clauses and asserts ever reached and ever fired, per target (fixture, tlc.goose, goose-in-goose); run-time overhead | baseline file committed; the unfired list reviewed like the project's rule list |
| 2 | **`goose sim` core**: baton scheduler, virtual clock, seeded `random_seed`, decision log, replay, double-run determinism check | same seed gives same log hash over 1,000 seeds on gtlc (the largest model, 6 workers); schedules per second; slowdown vs native | gtlc counts and traces equal to the native run for every seed |
| 3 | **Faults and swarm** (3.3 rows 1-6), V4 report per fault kind | V4 "fired" share before and after faults; distinct failing seeds per CPU hour; time to replay | every kept clause in the fixture fired or listed unreachable |
| 4 | **Liveness mode and stuck detection** | seeded hang faults (a lost reply never retried) caught, steps to detect | a an outbox model-shaped hang found with a seed |
| 5 | **V5 trace validation** on a Goose an outbox model with gtlc | traces accepted per second; seeded code faults rejected by the spec vs by a check (kill matrix) | 9 an outbox model faults mirrored in code, each killed by V4 or V5 |
| 6 | Later: shrinking the decision list, `sim_fault` (BUGGIFY), `sometimes`, crash and restart | shrunk trace length vs original; new sites fired | after 1-5 pay off |

Step 1 is first because it needs no scheduler and answers the owner's question for run-time checks
today: which kept checks have never fired. It also aims steps 3 and 5 at the unfired sites.
