# Research: TLA+ for Goose (the runtime, the language, and programs written in it)

Status: research, 2026-12-01. Nothing built or run. Read in this tree: goose_spec.md §11.2,
child_threads.md §2.5 and §4.7-4.9, contracts_smt_comptime.md, research_vx_dst.md,
research_net_tina.md §3.2, research_data_ideas.md §3, report_fork.md §1 and §5, and the code
in `src/runtime/runtime_threads.h` (queues, workers, the `par for` pool), `src/comptime.h`
(cache) and `src/packages.h` (fetch lock). The fork already has a TLA+ model checker written in
Goose, interpreted and compiled to Goose, matching TLC on a real set of models, with liveness
(report_fork.md §5); "the checker" below means that one. Sources marked **[memory]** were not
fetched on this date.

**The question.** Goose makes TLA+ checking fast. Can TLA+ pay back into Goose: its runtime, its
semantics, and programs written in it? Z3 already proves sequential clauses per function.

## 0. Answer in five lines

1. Share-nothing removes *memory* interleavings, not *message* interleavings. Lost messages,
   lost wake-ups, replies taken by the wrong worker, deadlock and shutdown races remain, and
   they are exactly what TLA+ is for.
2. Goose has one property no other host of these tools has: code between two runtime calls is
   atomic with respect to every other worker. So a Goose program's actions are cut for free at
   the runtime calls. This is the reduction PlusCal labels, P handlers and IronFleet's
   reduction argument each have to establish by hand.
3. For the runtime as it is today (three single-lock protocols), a model mostly restates the C.
   The design that is not written yet (worker-addressed queues with a wake fd, and an event
   loop beside them) is where a model pays. Model it before the C lands.
4. For programs, use trace validation and spec-to-handler refinement, not extraction, first.
   Extraction needs typed bodies from comptime (P3), an abstraction for every data type, and
   it drifts less only if it is fully automatic.
5. Z3 and TLA+ meet in one place that is worth building: each worker handler proved by Z3 to
   implement one spec action, and the spec checked by the checker. That is IronFleet's
   structure at the cost of contracts.

## 1. Goose itself

### 1.1 Runtime protocols, judged one by one

| Protocol (code) | Subtle enough? | Properties worth stating | Verdict |
| --- | --- | --- | --- |
| Typed queue (`gs_qput/qget/qwait`): one mutex, one condvar, signal after unlock, bounded refusal | Barely. Every waiter re-checks `head` under the lock before it leaves, so a signal stolen by a timed waiter that times out still delivers the message to that waiter | no message lost or duplicated; FIFO; `count <= limit`; a blocked `qget` with a non-empty queue eventually runs (WF) | Model as the base module of 1.2, not on its own. ~40 lines of TLA+ for ~60 lines of C |
| **Worker-addressed queues + wake-up** (planned, research_net_tina §3.2, step 3) | **Yes.** Check-then-block against an eventfd/IOCP post is the textbook lost-wake-up. The usual optimization ("signal only if the owner is asleep") is where it breaks. Also: messages to a worker that has exited (ids are never reused), broadcast to N mailboxes vs per-sender order, refusal per mailbox | NoLostWakeup: `□(mailbox[w] # ⟨⟩ ∧ asleep[w] ⇒ ◇ ¬asleep[w])` under WF; NoLostMessage; per-sender FIFO; bounded; a dead worker's mailbox is refused or drained, never leaked silently; shutdown terminates | **First experiment** (§6) |
| `par for` pool (`gs_par_for`): gen counter, busy flag, chunk counter, active count, first abort wins | Moderately. Correct by reading: a new loop waits for `active == 0`, so no pool thread can miss a generation. The planned spin-then-park on one word (child_threads §4.9, futex/WaitOnAddress) is subtler than today's condvar | every chunk runs at most once, all run unless an abort; join after all chunks; one abort reported; no deadlock with nested and worker-issued loops | Trace validation target (cheap, deterministic); a model is worth it when the futex version lands |
| Spawn / wait / contained abort (`gs_threads`, `gs_aborted`) | A little: the first wait takes the abort message, later waits append nothing; waits on the same id from several workers | ids monotone; wait returns only after storage is released; message taken exactly once | Write spec §11.2 as TLA+ once (1.3) and trace-validate the runtime against it |
| Comptime cache (`comptime.h`, `WriteFileMakingDirs`) | No model needed, but a **bug found while reading**: the entry is written in place with `fopen("wb")`, and a reader accepts any entry whose header lines check out. A torn entry (header complete, text cut) from a concurrent build or the language server is a cache hit with truncated text | atomic publish | Fix, do not model: write through `.tmp` and rename, as the helper next to it in `toolchain.h` already does, or store the text's length or hash in the header |
| Package fetch lock (`FetchPackage`, `FileLock`) | Small, but **one race by reading**: a build without `--update` sees the directory and returns it *without the lock*, while another process with `--update` runs `git fetch`/`checkout` in place inside it. The reader compiles a half-updated checkout. The existing concurrent test covers two fetches, not fetch + update | readers never see a partial checkout | A 30-line model would show it in a second; so does this sentence. Fix: update into `.tmp` and swap, or take the lock for readers while an update is possible |
| Data-stack growth and trim | No. Regions are per thread; the shared part is the reservation size that halves on refusal | n/a | Asserts, not a model |

### 1.2 Compiler algorithms

No. BCE facts, the optimizer's fixpoint and the type checker are sequential and deterministic. Their
bugs are about values, so Z3, differential testing and the mutant ladder (V2/V3) fit them. The
compiler's concurrency (the compiler thread beside the main thread, the language server's editor and
compile threads, the comptime cache across processes) is small and lock-based. It goes through the
table above.

The exception is not in the compiler. **The checker's own parallel BFS is the most subtle
concurrent Goose code in existence:** workers, a shared packed state queue, the seen set,
termination detection when every worker is idle, and edges kept for the SCC pass. It is a Goose
program, so it belongs to §2 and makes a good second extraction target.

### 1.3 Language semantics

- **Share-nothing + copy-on-send as a TLA+ module** (`GooseThreads.tla`). It covers instances with
  private globals, spawn copying the arguments, one FIFO per flat type with `limit` and refusal,
  `qpoll`/timed miss, contained abort, `thread_wait` and its message, and main returning (which
  kills the workers). It is ~150 lines. It buys three things:
  (a) an executable reference for every alternative runtime (`goose sim`, addressed queues, a
  backend without threads), which can be trace-validated against it;
  (b) the environment that every program skeleton of §2 composes with, written once and trusted;
  (c) a precise place to settle open semantics questions before writing spec prose. Example: is
  order kept per sender or globally? Today it is global, because there is one mutex per queue.
  Addressed queues must say which.
- **Ownership, `sealed`, `par for` admission.** These are static typing rules about one thread's
  heap. TLA+ is the wrong tool: they need a soundness argument (a proof assistant, or the
  fork's mutants and tests). Say no.

## 2. Programs written in Goose

### 2.1 A bug class that share-nothing does not remove, found by reading the spec

Queues are per type, not per receiver (§11.2). Suppose two client workers each `qput(Req)` and then
`qget<Reply>()`. Client A can receive B's reply. Nothing in the type system or the runtime stops
this. The checker finds it in a handful of states on a 2-client model. This is the case for
models of *programs*, and also the case for addressed queues.

### 2.2 Goose -> TLA+ extraction (P, Quint, FizzBee, Stateright, PlusCal territory)

- **Feasible subset.** The subset is a `thread_fn` whose body is a loop over `qget<V>()` and a
  `match` on the variant, plus `qput`, `thread_spawn` and `thread_wait`. Its state must be finite
  enums, bounded counters and flat records. Arrays are abstracted to length or to a bounded
  multiset. Calls into sequential code are replaced by their `ensures` (the modular branch makes
  that sound). The segment between two runtime calls is one action, sound by share-nothing (§0.2).
  `os` calls are actions on an environment variable, and `extern fn` is refused.
- **How.** Extraction runs as a `#run` over `comptime.decls`, which needs the typed bodies and
  effects (P3) that are not there yet. It emits a `.tla` file that `INSTANCE`s `GooseThreads.tla`
  (1.3), and the user writes the properties.
- **Lesson from prior art.** Extraction from general code has rarely survived. The tools that
  stuck invert it: write the model in a modeling language and *generate* code (P's C/C# backends,
  PGo from Modular PlusCal), or explore the real code's schedules without any model (Coyote, loom,
  shuttle, Stateright running its actor code). Goose can do the second almost for free. The `goose
  sim` baton scheduler (research_vx_dst §3.2) is a systematic-testing harness. Give it DFS/PCT
  search and replay, and it is Coyote for Goose. That is not TLA+, and it needs no model.

### 2.3 A TLA+ spec as a module's contract

- **Trace validation.** The program logs `trace_event(name, flat values)` at the points where the
  spec's actions are taken. The checker's successor function is restricted to the successors that
  match the next event; a dead end is a divergence (research_vx_dst §3.5, V5). The checker is
  compiled, so the cost is seconds per trace and no JVM. The `Change` value of research_data_ideas
  §3 is a ready log format: a counterexample and a trace are then the same kind of data.
- **Spec -> code.** tla2goose already turns each action into a guard and a successor. For an
  implementation scaffold, the spec has to be written per process (PlusCal processes, or MPCal
  archetypes): process = `thread_fn`, channel variable = addressed mailbox, action = handler
  `fn on_X(s: S, m: M) -> S` with the guard as `requires` and the successor as `ensures`. The
  outbox fixture (actions as contracts, Z3 proves each keeps the invariant) is already the
  sequential half of this. The missing half is addressed mailboxes. Without them, a per-process
  channel has nowhere to go.
- **Refinement by Z3 per handler.** A hand-written handler carries `ensures s' == Next_X(old(s),
  m)`, or the weaker relation. Z3 proves it, the checker proves the spec's properties, and
  `GooseThreads.tla` is the trusted glue. This is IronFleet's layering without its proof cost.
  The atomicity step IronFleet proves by hand is free here (§0.2).

### 2.4 Temporal contracts

A clause like `ensures eventually` on a function has no good meaning: "eventually" is about events
across workers, not one call's return. P's answer works better: **monitors**. A monitor is a
small state machine over trace events, with "hot" states that must be left (P's liveness monitors
**[memory]**). In Goose, a monitor is a plain struct with handlers, fed by `trace_event`:
- in `goose sim`: checked at run time; "hot for more than K virtual seconds after faults stop" is
  the liveness-mode failure (research_vx_dst §3.3);
- on a model (hand-written or extracted): checked with the checker's SCC pass under weak fairness.

Fairness has to match the runtime. OS threads give roughly weak fairness. A `qput` that refuses
breaks every liveness property unless the program retries, and the model makes the program say
so. Z3 keeps the sequential clauses; nothing temporal goes to Z3.

### 2.5 Deterministic simulation driven by a spec

There are two directions, and both have users:
- **Spec -> tests (model-based testing).** The checker enumerates behaviors of the spec, and each
  one is replayed as inputs and as a schedule against the real program under `goose sim`. This
  worked at MongoDB for Realm Sync; Modelator/Atomkraft and Quint Connect do the same.
- **Program -> spec (trace validation).** `goose sim` seeds faults and schedules, and every run's
  trace is checked as in 2.3. This is CCF's CI.

Elle-style black-box checking (Jepsen) applies to the slice's SQLite store, not to the runtime.

## 3. Prior art and what each found worth it

| Work | What paid off in practice |
| --- | --- |
| P (AWS; S3's move to strong consistency; PObserve) | models of the core protocols found design changes before code; PObserve checks production and test logs against the P spec post hoc. Lesson: the model language is a programming language engineers accept, and conformance comes through logs ([CACM 2025](https://cacm.acm.org/practice/systems-correctness-practices-at-amazon-web-services), [P case studies](https://p-org.github.io/P/casestudies)) |
| Shuttle and loom (Rust) | loom: exhaustive search, good for small primitives. Shuttle: randomized (PCT), scales to the whole storage node, runs before every ShardStore deployment. Lesson: sound-and-small for primitives, unsound-and-big for systems ([shuttle](https://github.com/awslabs/shuttle)) |
| Coyote (.NET, Azure) | controls the scheduling of the real code; hundreds of bugs found before production; no model ([Coyote](https://microsoft.github.io/coyote)) |
| Stateright (Rust) | the same actor code is model-checked and run; a linearizability checker is built in **[memory]**. Lesson: no drift when the model *is* the code |
| Quint, Apalache, Modelator/Atomkraft | typed TLA+ syntax; Apalache checks inductive invariants and bounded runs with Z3; MBT generates tests from models. Atomkraft is quiet since 2022; Quint Connect replaces it ([Quint](https://github.com/informalsystems/quint)) |
| FizzBee | Python-like specs lower the entry cost; still design-level only, with no link to code ([fizzbee](https://github.com/fizzbee-io/fizzbee)) |
| PGo / TraceLink (OOPSLA 2025) | Modular PlusCal compiles to TLA+ and to Go; automatic trace validation found 9 bugs in the trusted base, one in the compiler ([paper](https://www.cs.ubc.ca/~bestchai/papers/oopsla25-trace-link.pdf)) |
| Trace validation, Cirstea, Kuppe, Loillier, Merz 2024 | found spec/implementation discrepancies in every system tried, including serious bugs other QA missed ([arXiv 2404.16075](https://arxiv.org/abs/2404.16075)) |
| CCF, "Smart casual verification" (NSDI 2025) | 6 bugs before production; trace validation in CI. Many bugs surfaced while *aligning* the spec with the code, not from checking it ([USENIX](https://www.usenix.org/conference/nsdi25/presentation/howard)) |
| MongoDB, "eXtreme modelling in practice" (VLDB 2020) | trace checking of the server's replication **failed**: the spec was too abstract to map to the code. Test-case generation for Realm Sync **worked** ([arXiv 2006.00915](https://arxiv.org/abs/2006.00915)) |
| IronFleet (SOSP 2015), Verus | TLA-style refinement proved down to code; the proofs are several times the code **[memory]**. Lesson: layer the spec, protocol and implementation, and prove the per-step refinement mechanically |

Common thread: the wins come from (1) modeling *before* code, (2) conformance through logs or
generated tests, (3) a model whose step granularity matches the code's. MongoDB failed on (3).
Goose gets (3) from share-nothing.

## 4. Division of labour with Z3

| | TLA+ checker (explicit state) | Z3 contracts |
| --- | --- | --- |
| Scope | many workers, interleavings, message loss and order, temporal properties, liveness under fairness | one function, sequential, bitvector-exact |
| Sizes | small constants (2-3 workers, short queues), exhaustively | all inputs, symbolically |
| Output | a counterexample trace (a log) | a counterexample input, or a proof |
| Cannot | prove for all N; reason about unbounded data | interleavings, "eventually", deadlock |

Where they meet:
1. **Inductive invariants.** The checker finds and tests a candidate on small instances; Z3
   proves it inductive for all sizes (Apalache's route). The outbox fixture does this already:
   0.29 s.
2. **Handler refines action** (2.3): Z3 per step, the checker per protocol.
3. **Abstraction soundness for extraction**: a sequential call replaced by its proved `ensures`.

## 5. Challenges

- **"Share-nothing makes this premature."** It is half true. Every protocol in the runtime today is
  one mutex and one condvar, and the checked-in code reads correct, so a model would restate it.
  The two real races found while writing this note (comptime cache, fetch update) are
  file-system races that a reviewer catches without TLA+. For *programs*, share-nothing does not
  help: §2.1 is a bug in the first program with two clients. The honest timing is: model now
  what is about to be designed (addressed queues, the event loop, the SSE slice's hub and writer),
  and nothing that exists.
- **Where a model restates the code:** the queue, spawn/wait, and the pool as written. Restating
  is only worth it as the *reference* that trace validation compares against (1.3), never as a
  model checked once and filed.
- **Drift.** Hand models drift the day after they are checked (MongoDB). The two cures that work
  are a trace check in CI (CCF, PObserve), so drift fails a build, or generating one side from the
  other (PGo, Stateright). Extraction is a cure only if fully automatic; a "mostly extracted"
  model that is then hand-tuned drifts like any other.
- **Cost of the abstraction gap.** Spec actions must map onto `trace_event` points one to one,
  with stuttering for internal steps. Design the spec at handler granularity from the start
  (§0.2), or the MongoDB failure repeats.
- **Is it TLA+ at all?** Schedule exploration of real code (2.2, last point) needs no TLA+; the
  checker contributes search and fingerprints, not the language. Keep the claim narrow. TLA+ is
  the *specification* (what must hold) and the *reference*; `goose sim` is the explorer of code.
- **Trust in the checker.** It matches TLC on 7 models and 59 seeded faults. Every model added
  here should also run under TLC once, until the checker covers the operators it uses.

## 6. Ranked plan

| # | Step | Measure | Done when |
| --- | --- | --- | --- |
| 1 | **Model the worker-addressed queues + wake fd before the C.** Mailbox per worker, per-sender FIFO, `limit`/refusal, wake word or fd with the "owner asleep" flag, send to an exited worker, broadcast, shutdown. Seeded faults: skip the wake when the flag reads awake; flag cleared before the re-check; wake before link; signal instead of broadcast for shutdown; the receiver checks empty and then blocks without a re-check; a refused send dropped | states and seconds with 2-3 workers on the checker and on TLC; each fault killed by a named property; TLA+ lines vs the C that follows | every fault killed; the C design note cites the properties; the §2.1 reply-stealing case is in the model as the motivating counterexample |
| 2 | **Trace validation of the `par for` pool** (pipeline, low bug yield): `GS_TRACE` events (gen, claim c, done c, abort, join) under a debug define, a 40-line spec, the compiled checker restricted to the logged successors | traces per second; overhead off and on; seeded C mutants (decrement before work, abort not stopping claims, signal lost) rejected | 3+ mutants rejected; the same pipeline reused by step 4 |
| 3 | Fix the comptime cache write (tmp + rename) and the fetch-update race | n/a | a concurrent test for each, like the existing fetch test |
| 4 | **`GooseThreads.tla`** (1.3) and trace validation of the addressed-queue C (step 1) under `goose sim` | runtime traces accepted; step 1's faults mirrored in C and rejected | the model and the C agree on every seed |
| 5 | **Outbox as a program:** handlers with `ensures` = the action (Z3), the spec checked by the checker, traces checked in sim, P-style monitors for liveness | bugs per approach (Z3, checker, trace, sim) on the 9 mirrored faults: the kill matrix | each fault killed by at least one, and the empty cells explained |
| 6 | Bigger direction: extraction by `#run` (after P3) for the subset of 2.2; first targets the SSE slice's hub and writer, and the checker's own parallel BFS termination | % of `thread_fn`s extracted with no hand edit; states; bugs vs `goose sim` alone | extraction beats sim on at least one real bug, or is dropped |

Step 1 is first because it is the only place where a model is cheaper than the code it governs,
and both the networking work and every later step need its result. If step 1 finds nothing that a
review of the design would miss, stop at step 3 and invest in `goose sim` (Coyote style) instead.
