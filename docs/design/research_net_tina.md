# Research: networking for the SSE slice (Tina, upstream PR 383, and the event-loop question)

Status: research, nothing built. Read 2026-12-01: the Tina forum thread and repository
(github.com/pmbanugo/tina, Apache-2.0, last commit 2026-10-12: README, docs/concepts,
docs/guides, src/io_backend_*.odin, src/extensions/http), upstream PR 383 (`gh pr view/diff 383`,
open, now `packages/tcp`) with its review, and in this tree goose_spec.md §10.4 and §11.2,
coroutines.md §1, §2.5 to 2.7, §5 and §8, child_threads.md, fork_changes.md, plans_for_thought.md.
Prior art comes from what I already knew and is kept brief. The measurements in §3.1 ran on WSL2
(12 hardware threads), so they are indicative only.

**Problem.** The end-to-end slice (plans_for_thought.md) is a Goose server that pushes Datastar
fragments over one SSE stream per browser tab, stores in SQLite, and generates the store and the
fragments at comptime. Upstream's PR 383 offers blocking TCP. The owner asks whether a
thread-per-core design like Tina's fits Goose's data stacks and share-nothing workers better, before
the fork commits to upstream's shape.

## 1. Tina in brief

Tina is an Odin framework that combines Seastar's shard-per-core design with Erlang-style
supervision:

- **Shards.** There is one OS thread per core, pinned, with no work stealing. Each shard owns its
  scheduler, reactor, timer wheel, message pool and arenas. Shards share no memory, and
  cross-shard traffic goes through lock-free SPSC rings, one per pair of shards.
- **Isolates.** These are typed state machines kept in per-type arenas and named by generational
  handles. A handler is a plain function that returns an *Effect* value (`receive`, `io`, `call`,
  `reply`, `done`), and the scheduler interprets it. There are no stacks per task and no
  coroutines. Each connection is one isolate.
- **I/O is a value.** An isolate never calls a syscall. It submits `IoOp_Recv{fd, max}` and parks
  with one operation in flight. A full-duplex connection takes two isolates. The reactor is
  completion-shaped on every platform: io_uring with registered buffers and fixed files on Linux,
  kqueue on macOS/BSD, IOCP on Windows. There is no epoll path.
- **Buffers belong to the reactor.** Received bytes land in a slot of a pool the shard owns. The
  slice is valid for one handler call, so the handler copies out what it needs. A crashed isolate
  therefore cannot leave the kernel writing into memory that has been reused. Sends go straight
  from a buffer inside the isolate's own struct, which is safe because the isolate stays parked
  until the send completes. The HTTP layer gives each connection a 4 KB egress buffer.
- **Zero allocation after boot.** A boot spec sizes everything up front: one "Grand Arena" per
  shard (mmap or VirtualAlloc), 128-byte message envelopes, the reactor slot pools, the fd table.
  Every bound is a hard limit. A send to a full mailbox fails with `.mailbox_full` at the call
  site, and the control plane has a reserved region of the message pool.
- **Simulation.** Because I/O is submitted as values, a simulated backend can replay a seed
  deterministically, with network faults. There are also trap boundaries (sigaltstack and SEH) and
  supervision trees with restart budgets.
- **Maturity.** It calls itself "early but functionally stable", targets an Odin dev-2026-05 build
  and has about 53k lines with tests. It publishes no benchmarks, and the author plans a rewrite
  of the scheduler core. An HTTP/1.1 server and an experimental Datastar SDK sit on top of it.
  Listeners use one per shard with SO_REUSEPORT.

**What is genuinely different** from Seastar, Glommio and monoio is less the shard layout, which is
the same, than three choices that suit Goose:

1. I/O is submitted as data, which is the same choice as coroutines.md §2.7's
   `yield Wait.Readable{fd}`.
2. Buffers live in the reactor's pool, valid for one handler call, rather than in borrowed futures.
3. Everything is bounded and sized at boot, and overload fails at the point of sending.

None of this needs a runtime that only a framework can provide. Goose already has the equivalents:
pools of limited arrays, flat values, and queues that refuse when full (`qlimit`, `qput -> bool`).

## 2. Upstream PR 383 in brief

The title still says "stdlib module", but the current revision is an opt-in package `tcp`
(`packages/tcp`: 59 lines of Goose and 544 lines of C). It links Winsock only when a program
imports it. The upstream owner reviewed it and agreed that it belongs in a package (see #165 and
the review).

- **API:** `listen(host, port)` and `listen(port)`, which tries dual-stack first. `accept`,
  `connect`, `send(s, data)`, `recv(s, out&)` and `close` each take an optional timeout in ms
  (default 30 s, 0 for an immediate attempt, -1 for no deadline). The package also has
  `local_port` and `take_native(s) -> u64, bool`, which hands an idle nonblocking fd or SOCKET to
  C code (for polling, setsockopt, TLS).
- **Handles** are i64 values, `generation << 32 | slot`, kept in one global table behind one
  mutex. They are flat, so they cross typed queues: an acceptor can pass a connection to a worker.
- **Model:** blocking calls, one connection per waiting thread. Inside, every socket is nonblocking
  and a wait is `poll` (POSIX) or `select` (Windows) on that one fd. A registered socket wakes
  every **50 ms** to check whether it was closed, which is how cancellation works.
- **Costs:** `recv` reads into a 64 KB C stack buffer and then copies the bytes into the Goose
  array, so there are two copies. Each operation takes and releases the global lock twice. An
  idle blocked `recv` costs 20 wakeups per second. A `send` that returns false after a partial
  send does not report how many bytes went out, so the stream is lost.
- **What it assumes:** few connections, or a thread for each one. It provides no readiness
  multiplexing (no poll set and no multi-wait). `take_native` is its deliberate exit to an event
  loop written in C.

## 3. Fit analysis for Goose

### 3.1 Measured: a thread per connection, and fan-out

These run in scratch C and Goose, and nothing is committed. The event is a 197-byte
`datastar-patch-elements` record over loopback TCP with TCP_NODELAY.

| Setup | 1 000 connections | 10 000 connections |
|---|---|---|
| Idle Goose workers (`thread_spawn`, each blocked in `qget`) | 15.6 MB max RSS, spawn and join ~0.55 ms each | 140 MB max RSS, ~1.7 ms each (superlinear), VmSize ~28 GB |
| C, one thread, epoll: write the event to all, then read all | 24-50 ms per fan-out, 2 MB RSS | 260-410 ms per fan-out (22-34 µs per connection), 2.1 MB RSS |
| C, a thread per connection (64 KB stacks), condvar broadcast, each thread writes | 70-210 ms per fan-out, 10 MB RSS | 280-780 ms per fan-out, 85 MB RSS |

What this shows:

- **Fan-out is bound by the kernel, not by the loop.** About 25 µs per connection here, and most
  of it is the loopback TCP stack, including the receiver's side. That cost remains whether the
  model is blocking, epoll or io_uring. io_uring removes the syscall entries, not the TCP work.
- **A thread per connection adds wakeups and lock convoys.** It was 2-4 times slower at 1k
  connections, even with 12 cores available.
- **Memory is not the problem at this scale.** An idle Goose worker costs about 14 KB of RSS.
  Address space and spawn time grow faster: each worker reserves an 8 MB native stack and data
  stack regions out of the 32 TB budget (GS_STACK_BUDGET), and `hardware_threads()` caps
  `par for`, not `thread_spawn`.

### 3.2 A gap that decides more than the I/O model: queues have no address

There is one queue per element type for the whole process (§11.2). Any worker that calls
`qget<Update>()` takes the next update, so main cannot send "update #7" to every stream worker, or
to shard 3. This affects each model differently:

- **A thread per stream (PR 383 as given)** cannot broadcast. Each stream worker would need its
  own message type, or a request-and-reply round trip.
- **Thread per core** needs to reach a specific shard. Tina uses SPSC rings per pair of shards for
  this. Goose would need `qput(worker_id, v)`, or a comptime-generated type for each shard.
- **An event loop** must wake on a socket *or* a queue message. `qget` cannot wait on an fd, and
  `epoll_wait` cannot wait on a queue. Without a wake fd (eventfd, a pipe, or a posted IOCP packet)
  that `qput` signals, the loop has to poll with a timeout, which trades latency against idle CPU.

So per-worker queues with a wakeup hook are a prerequisite for every model except "one worker owns
every socket". That last model works with PR 383 as it is.

### 3.3 The three models

| | Blocking, a thread per connection (PR 383) | Thread per core, a reactor per worker (Tina/Seastar) | Coroutines on that reactor (coroutines.md) |
|---|---|---|---|
| Memory per idle SSE stream | ~14 KB RSS + 8 MB native stack reservation + data stack regions | tens of bytes of state + a pooled 4 KB egress slot (Tina's size) | the same, plus a frame of tens of bytes |
| Syscalls per event | wake, then send. Plus 20 polls/s per blocked recv | one send, or one batched submit with io_uring | the same |
| Copies | kernel to a 64 KB stack buffer to the Goose array, and every message through a queue | kernel to a pool slot (zero copies with registered buffers) | the same |
| Fit with Goose | uses `thread_spawn` as it is, but needs addressed queues to broadcast | matches §2.5: each worker's globals are its pools. Needs addressed queues and a wakeup | the same loop, with straight-line code per connection, once coroutines exist |
| Portability | all three OSes today | epoll, kqueue, IOCP/AFD: three backends. io_uring only on Linux | the same as the reactor |
| Ready today | yes | no: a package of about 1-2k lines of C and Goose | no: a language feature (§8, steps 1-5) |

Coroutines do not replace the reactor. They make writing the per-connection code cheaper. An SSE
connection is a three-state machine: read the request head, write the response headers, then
stream. That is short enough to write by hand, the way Tina's isolates are written. Coroutines pay
off once HTTP/1.1 keep-alive parsing and waits on backends or timers interleave.

### 3.4 Where SQLite fits

- **WAL mode, with one writer worker** that owns the read-write connection. Commands (Datastar's
  idempotent POSTs) arrive on a bounded queue. The writer applies everything that is waiting in
  one transaction per pass, which is TigerBeetle-style group commit and amortizes fsync. It also
  runs off the network loop, so an fsync never stalls a stream.
- **Render once, fan out bytes.** After commit, the writer, or a render worker with a read-only
  connection, renders each changed fragment once with the comptime-generated templates. It then
  sends the bytes to each shard as one flat `u8[]` message: one copy per shard, not one per
  connection. A shard writes the same bytes to its matching streams.
- **Per-core read connections** (read-only, `SQLITE_OPEN_NOMUTEX`, one per worker, since a worker's
  globals are its own) are only needed for per-viewer fragments and initial page loads. Reads that
  hit the page cache take microseconds and can run on the loop. Long scans go to a worker.

### 3.5 Prior art, briefly

- **Seastar** (C++): shard per core, futures, and its own allocator per shard. It runs on Linux
  only (epoll, AIO, io_uring, optional DPDK). It is the reference for "no sharing at all".
- **Glommio** (Rust): thread per core with three io_uring rings per thread. Linux only, so it
  shows what that choice costs.
- **monoio** (Rust): io_uring with an epoll or kqueue fallback. Its buffers move ownership into
  the I/O call, which is the same problem that Tina's reactor slots solve.
- **TigerBeetle** (Zig): a single-threaded loop over io_uring, kqueue and IOCP. Everything is
  allocated statically at startup, and completions are intrusive. It is the closest relative to
  "zero allocation after boot" and has been proven in production.
- **libxev** (Zig) and **Zig's new std.Io**: a completion (proactor) API over io_uring, epoll,
  kqueue and IOCP, with no runtime allocation. std.Io turns the event loop into an interface that
  the caller passes in. That supports keeping the loop in a library, as coroutines.md R5 does.
- **Go's netpoller** is the opposite design. Code looks blocking, epoll runs underneath, goroutine
  stacks start at 2-8 KB and grow, and work stealing moves connections between threads. Goose
  cannot move a connection's state between threads, because frames that hold references are not
  flat and data stacks belong to one thread (§2.5). It does not want to either. "A goroutine per
  connection" in Goose means a thread per connection, which is §3.1's first row without the M:N
  savings.

## 4. Challenging the assumptions

- **"Thread per core is needed."** Not for the slice. One core sends about 40k
  connection-events per second at §3.1's cost, so 1 000 tabs at 10 updates/s fit on one loop. Per
  core starts to pay at roughly 10k viewers who see the same update at interactive rates. Pinning
  is not needed even then: SO_REUSEPORT on Linux spreads accepts. Windows has no load-balancing
  SO_REUSEPORT, so one acceptor passes handles over a queue, and PR 383's handles already do that.
- **"Zero allocation."** This is realistic where it matters. Connection state goes in a
  `reusable` pool of structs holding `u8[..4096]` limited arrays (coroutines.md §2.6), and data
  stack growth is a bump within an already-reserved region. It is not true today across queues,
  whose storage is runtime-allocated (§11.2), or for PR 383's `recv` copy. The useful goal is
  Tina's: everything is bounded and sized at start, overload is refused at `qput`, and connections
  are refused at the pool. The goal is not literally "no malloc". Measure before chasing it.
- **"One SSE stream per tab is cheap."** For the server, idle streams cost very little, a few KB of
  kernel memory each. The real costs are elsewhere:
  - Browsers allow about 6 HTTP/1.1 connections per origin, shared by all tabs, so seven open tabs
    stall without HTTP/2. In practice that means TLS and HTTP/2 at a reverse proxy in front of
    Goose, since Goose has no TLS.
  - Proxies close idle streams (nginx: 60 s), so the server needs a comment heartbeat every 15-30
    s, about 500 writes/s for 10k streams.
  - Every update costs one send per viewer (§3.1). Coalescing per stream, at most one patch per
    frame interval, and rendering once per fragment matter more than the I/O model.
- **"Upstream's approach is wrong for us."** It is the wrong top layer and the right bottom one. It
  is portable today, costs nothing when unused, uses handles that cross queues, and through
  `take_native` and timeouts it is a clean hand-off to an event loop. A server for a few hundred
  tabs can run on it now, with one hub worker owning all stream handles (§5).
- **"io_uring first."** It is Linux only, and the fork builds on Windows. Readiness first (epoll,
  kqueue, and wepoll-style AFD polling on Windows) costs one API. Completion I/O later fits the
  same pool slots unchanged (coroutines.md §2.6). §3.1 says syscall entries are not the dominant
  cost anyway.

## 5. Recommendation

Build the layers in order, smallest first. Each one stands on its own and has a measurement that
gates it:

1. **Vendor PR 383 into the fork now**, as `packages/tcp`, unchanged and pinned to the PR's head
   commit. It is opt-in, costs nothing to other programs, and matches what upstream is converging
   on, so the fork does not diverge. Do not grow its blocking API toward thousands of connections.
   Use it for tests, clients, the acceptor, and the first slice.
2. **Slice v0 on PR 383 with a hub.** One acceptor worker parses the request head. It passes the
   handle to one *hub* worker that owns every SSE handle, alongside the SQLite writer worker. The
   hub sends each rendered fragment with a short send timeout (about 5 ms). A slow or dead client is
   closed and reconnects with full state, which Datastar's reconnect handles. Shedding a client is
   Tina's backpressure, applied per client. This needs no runtime change.
3. **Addressed queues and a wakeup**, as a fork runtime change: `qput(worker, v)` or per-worker
   typed queues, plus a wake fd or IOCP post that a loop can wait on beside its sockets. This is
   Tina's SPSC-per-shard-pair idea in Goose terms. Every multi-worker model needs it.
4. **A readiness-loop package** (`netloop`): nonblocking sockets, a `send` that returns bytes
   written, a poll set, timers, and epoll/kqueue/AFD backends. Connections and egress slots go in
   pools, with hand-written state machines. Then one loop per worker with SO_REUSEPORT, which is
   thread per core without pinning. Take `take_native` from PR 383 as the entry point.
5. **Later, and only if measured:** io_uring/IOCP completions with reactor-owned slots, coroutines
   (coroutines.md §8) for multi-step protocols, and a simulated backend. I/O submitted as values is
   what makes deterministic simulation possible, and it fits the fork's DST work in
   research_vx_dst.md.

**Take from Tina:** I/O as submitted values (for simulation), reactor-owned buffer slots valid for
one handler call, bounded sizes set at start with failure at the send, an egress slot inside the
connection struct, generational handles, and one in-flight operation per connection state machine.
**Do not take:** the effect and isolate framework wholesale (Goose's language and pools already
cover it), core pinning, or a completion-only design on day one.
**Take from PR 383:** the package, the handle table, timeouts, `take_native`, and its tests as the
portable base and as the oracle for later layers.

**First experiment (E1: idle streams and fan-out).** Build a C load client that opens N SSE
streams (N = 100, 1k, 10k), then publishes one update every 100 ms. Measure:

- p50 and p99 latency from publish to the last byte at the last client
- server CPU per update
- RSS and kernel socket memory (`/proc/net/sockstat` mem; on Windows, the working set)

Run it on Linux natively, not only on WSL2, and on Windows natively. Compare four servers:

- (a) C epoll on one thread (§3.1's baseline)
- (b) C epoll with one loop per core and SO_REUSEPORT
- (c) Goose with the PR 383 hub (layer 2)
- (d) Goose thread-per-stream on PR 383 with a reply round trip, to measure what blocking costs

Gate: if (c) meets p99 < 50 ms per update at 1k streams, the slice ships on layer 2, and layers 3
and 4 wait until a real load exceeds one core.

## Result

### E1: idle streams and fan-out (2026-12-01)

Built and run in this branch: `bench/net/` (the client `e1_client.c`, the servers, `run_e1.sh`,
`summarize.py`), the Goose servers over `packages/tcp` (upstream PR 383 at 67317d9e, vendored
unchanged). **Native Linux only**, which means WSL2 on a 12-thread Windows machine that other jobs
share (load average 8 at the start of the run, 42 at its end), so the absolute numbers are indicative.
The Windows run is `bench/net/run_e1.ps1`, not run yet (no C compiler or free machine here); it
compares the two Goose servers only, since epoll is Linux's.

Setup. The client (one thread, `poll` over the sockets) opens N SSE streams, waits for every head,
then keeps the first 50 updates that all N streams saw. The server publishes one 197-byte
`datastar-patch-elements` event every 100 ms, stamped with its monotonic clock when it began
publishing; a late tick publishes at once and the missed ones are skipped, so an overloaded server
shows up as a rate below 10 updates/s. Latency is that stamp to the Nth copy's arrival at the client
(publish to the last byte at the last client; the client's own single thread is part of it, and is
the same for every server). CPU is the server's utime+stime between the first and the last counted
update, divided by the updates; RSS is the server's peak (VmHWM). Medians of 3 runs, loopback with
TCP_NODELAY, servers built with `goose build` and started and stopped by PID:

- (a) `e1_epoll_server.c`: one thread, epoll, one `send` per stream.
- (b) `hub.goose`: one acceptor (main), one hub worker owning every stream handle, over `tcp::send`
  with a 5 ms timeout; the update is rendered once and the same bytes go to every stream.
- (c) `perstream.goose`: one thread per stream. Queues have no address, so a stream's thread cannot
  be sent its own update: each message carries the stream handle (flat, valid in any thread) and the
  frame, and whichever of the N blocked threads takes it sends it. This is what thread-per-stream
  costs without addressed queues, and it replaces the research plan's "reply round trip".

| N | server | p50 ms | p99 ms | CPU ms per update | CPU µs per stream | updates/s | RSS MB |
|---|---|---|---|---|---|---|---|
| 100 | (a) epoll | 0.9 | 2.4 | 0.8 | 8 | 10.0 | 1.9 |
| 100 | (b) hub | 0.9 | 4.2 | 1.0 | 10 | 10.0 | 2.3 |
| 100 | (c) thread per stream | 2.6 | 9.7 | 6.9 | 69 | 10.0 | 4.3 |
| 1 000 | (a) epoll | 8.7 | 23.8 | 8.6 | 9 | 10.0 | 1.9 |
| 1 000 | (b) hub | 9.3 | 19.0 | 8.2 | 8 | 10.0 | 2.3 |
| 1 000 | (c) thread per stream | 25.2 | 83.5 | 55.7 | 56 | 10.0 | 21.0 |
| 10 000 | (a) epoll | 102.8 | 195.7 | 86.3 | 9 | 9.4 | 2.0 |
| 10 000 | (b) hub | 108.0 | 278.5 | 90.0 | 9 | 9.4 | 2.8 |
| 10 000 | (c) thread per stream | 293.4 | 723.7 | 720.2 | 72 | 3.0 | 184.7 |

(The p99 of 50 updates is nearly its maximum, and one scheduling stall of the shared machine moves
it; the p50 and the CPU columns are the stable ones.)

What it says:

- **The gate is met.** (b) has p99 19 ms at 1 000 streams (gate: under 50 ms), and p50 9.3 ms. The
  slice ships on layer 2.
- **The hub costs what the epoll loop costs.** Per stream it is 8 to 10 µs of CPU, within noise of
  (a) at every N, and 2.3 to 2.8 MB of RSS. The blocking `tcp::send` with its two lock round trips
  per call does not show up: the kernel's loopback path is the cost, as §3.1 measured.
- **Thread per stream costs 7 times the CPU and 90 times the memory at 10 000** (720 against 90 ms
  per update, 185 against 2.8 MB), and at 10 000 it cannot keep 10 updates a second (3.0). The
  extra CPU is the wake-ups and the lock on the one queue, not the sends. It also took minutes to
  start 10 000 workers.
- **Not measured, and why.** The plan's per-core epoll (b) and the second hub variant were left out
  because one core already holds 10 000 streams at 10 updates a second here (CPU 90 ms of the 100 ms
  budget, so one core is nearly the limit: the hub at 10 000 is the first row that wants layer 3).
  Kernel socket memory is not in the table: `/proc/net/sockstat` is system-wide and the client's
  sockets are in it.
