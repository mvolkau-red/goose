# Addressed queues and wake-ups: mailboxes for workers

Design note, December 2026. The gap is named in [research_net_tina.md](research_net_tina.md) §3.2:
the typed queues of spec §11.2 are one per element type for the whole process, so no worker can
be sent a message of its own, no message can reach all workers, and a worker blocked in a socket
wait cannot be woken by a message. This note is the smallest runtime change that closes the gap.
It is built on this branch; the measurements are in the research note's "Result" section.

## 1. What is added

A worker has a **mailbox**: a queue of its own that holds messages of any flat type. Main has
one too. Five names, none of which changes an existing one:

| | |
|---|---|
| `mput(w: i64, v) -> bool` | puts flat `v` in worker `w`'s mailbox; `false` if `w` has ended or never existed, or its mailbox is full. `w == -1` is main. |
| `mput_all(v) -> i64` | puts a copy in the mailbox of every running worker except the caller; returns how many got one. Main is not a worker and is not included. |
| `mget<T>() -> T`, `mget<T>(ms) -> T, bool`, `mpoll<T>() -> T, bool` | take the oldest `T` from the *caller's own* mailbox, as `qget`/`qpoll` do from the process queue. Messages of other types stay. |
| `os::worker_id() -> i64` | the caller's id: what `thread_spawn` returned, `-1` in main. |
| `os::mail_fd() -> i64` | a descriptor that is readable while the caller's mailbox is not empty (POSIX). It is for a loop that waits on sockets and messages together; `-1` where there is none (Windows, §4). |

`qput`, `qget`, `qpoll` and `qlimit` are unchanged and still mean the process-wide queue. A
program that wants "the next free worker takes it" keeps using them; a program that wants
"this worker" or "every worker" uses mailboxes. The two never mix: `mget<T>` does not see `qput`.

```goose
thread_fn shard(first: i64) {
    while true {
        let u, ok = mget<Update>(100);      // this shard's updates only
        ...
    }
}
let w = thread_spawn(shard, 0);
mput(w, Update { .. });                      // to that shard
mput_all(frame);                             // to every shard
```

## 2. Semantics

- **Share-nothing and copy-on-send are kept.** The value is copied into a runtime-owned node
  when `mput` runs (the same image `qput` makes, §11.2) and copied out by `mget`. No pointer is
  shared; the element type must be flat. Sending to a worker is an `memcpy` plus a lock, as
  `qput` is.
- **Order.** Messages to one mailbox from one sender arrive in the order sent; `mget<T>` takes
  the oldest `T`, so the order among the messages of one type is preserved, and other types do
  not block it.
- **Addressing a live worker.** A worker's mailbox exists when `thread_spawn` returns, so the
  spawner may `mput` at once, before the worker has run. It is released when the worker ends,
  with the messages left in it; later puts to that id return `false`. Ids are never reused (§11.2),
  so a stale id cannot reach a newer worker.
- **Bounds.** `qlimit<T>(n)` also bounds a mailbox: `mput` of a `T` returns `false`, queueing
  nothing, when the mailbox already holds `n` messages. Shortcut: the count is of all messages in
  the mailbox, not of the `T`s, so it is exact for a mailbox that receives one type, which is the
  case that matters, and conservative otherwise.
- **Broadcast** takes one copy per receiver (one `malloc` and one `memcpy` of the value each) and
  does not wait for anyone; a full or ended mailbox is skipped and not counted.
- **Wake.** `mail_fd()` makes a pipe on its first call and returns the read end. The runtime
  writes one byte when a put finds the mailbox empty, and drains the pipe when a get leaves it
  empty, both under the mailbox lock, so the descriptor is readable exactly while the mailbox is
  non-empty, with no counting and at most one byte in the pipe. A loop waits on its sockets and
  this descriptor with `poll`; when the latter is readable it calls `mpoll`. The tcp package
  has one hook: `tcp::watch(os::mail_fd())` makes that worker's idle waits (`recv`, `accept`) also
  watch the descriptor, and a `recv` that returns because a message arrived gives `-3`; an
  `accept` gives `false`. A `send` in progress is not interrupted. A worker that never calls
  `mail_fd` pays nothing: no pipe, no write.
- **Typechecking.** `mget<T>` of a `T` that no `qput` or `mput` in the program sends warns, like
  `qget<T>`. Shortcut: the two sets are one, so a `qput(T)` quiets the warning of an `mget<T>`.
  The warning is only a hint.

## 3. Cost and how it fits

- **Idle worker:** one mailbox of about 120 bytes (mutex, condition variable, list head) made in
  `thread_spawn`, against the ~14 KB RSS and 8 MB stack reservation the worker already has. Nothing
  else, until `mail_fd` is called (two descriptors).
- **`mput`:** the registry lookup and the delivery both happen under the one lock that already
  guards `thread_spawn` and `thread_wait` (`gs_threads_mutex`), then the mailbox's own lock, as
  `qput` takes the queue's. Shortcut: a single registry lock serializes concurrent senders; the
  hold time is a pointer lookup and a list append, and the research note's one-sender hub does
  not contend. Upgrade to a reader-writer lock or per-slot hazard pointers when a program has
  many concurrent senders.
- **`mput_all`:** a walk over the active workers, O(workers), under the registry lock. Same cost
  as the loop of `mput` a program would write, and the frame is read once.
- **`mget` scan:** O(messages of other types ahead of it in the mailbox). A mailbox that gets
  one type scans nothing. Shortcut: one list per mailbox, not one per type, so a worker with many
  types and a long backlog of the wrong one pays; upgrade to a list per type if a measurement says so.
- **Where it fits in the three models** of the research note: thread-per-stream gets a message of
  its own and a broadcast; thread-per-core gets Tina's per-shard mailbox without the per-pair SPSC
  rings (one mutex per mailbox instead); an event loop gets a descriptor to wait on, which is
  Tina's wake and the missing half of §3.2.

## 4. What this does not do

- **Windows.** `mput`, `mget` and the registry are plain locks and condition variables and work
  there. `mail_fd` returns `-1`: the equivalent is a connected loopback socket pair (`select`
  and `WSAPoll` wait on sockets only, so a pipe or an event handle will not do), signaled and
  drained exactly as the POSIX pipe. It is not built because this branch has no Windows machine to
  test it on.
- **No reply channel.** A message does not name its sender. A program that wants a reply puts
  `os::worker_id()` in the message.
- **No selective wait on a mailbox and a typed queue at once.** A worker that must wait on
  both reads one of them with a timeout. Mailboxes alone give the same result for the cases
  the research note lists.
- **No pinning, no per-pair rings, no priorities.**

## 5. The model

[addressed_queues.tla](addressed_queues.tla) (cfg [addressed_queues.cfg](addressed_queues.cfg), driver
[addressed_queues_check.sh](addressed_queues_check.sh)) models what `gs_mput`, `gs_mput_all`, `gs_mget` and
`gs_mail_fd` do, one atomic step per critical section: a sender that puts to one worker or to all of them
and finally a quit to each, workers that wait in `mget` (mutex and condition variable: check and sleep in
one step, the signal after the unlock a step of its own) or in a socket wait that also watches the doorbell
(the sender rings it in the step that links, the receiver drains it in the step that takes the last
message), a send to a worker that has left (refused), a full mailbox (refused), and shutdown. It was written
before the C and the C follows it; the faults below are the C's easy mistakes.

Properties, with the model in the spec it was written from (3 workers, a mailbox bound of 1, one data put and
the quits: 16 277 distinct states):

- `NoWrongWorker`: every message a worker takes is addressed to it.
- `NoLostMessage` and `NoDuplicate`: every message a put said true to is, exactly once, in a mailbox, taken,
  or dropped with a worker that left; none is anywhere else.
- `Bounded`, `FIFO`: a mailbox never holds more than its limit, and one sender's messages to one mailbox are
  taken in order.
- `DoorbellExact`: a poll worker's doorbell is readable exactly while its mailbox is not empty.
- `NoStranded` (safety) and `NoLostWakeup` (`[](asleep /\ mail => <>awake)`, under weak fairness): a sleeping
  worker with mail has a wake on its way, and wakes. `Termination` and `EventuallyReceived`: every worker
  leaves, and every accepted message is taken or dropped. No deadlock: the run ends in `Done`.

The correct protocol passes all of them. Each of the seven seeded faults is a copy of one rule gone wrong, and
each is killed by the property named in the table. "Invariants" runs the invariants alone, "deadlock" the
checker's deadlock check alone, "temporal" the temporal properties alone (the fork's checker with
`tla2goose`'s `tlc`, `--workers 4`; the TLC column is TLC 1.8.0 in the `tla-tools` image, which finished
the invariant and deadlock rows: its liveness check of this model had not finished after 20 minutes, where
the fork's checker takes about a second).

| fault (what the C would get wrong) | killed by | fork checker | TLC 1.8.0 |
|---|---|---|---|
| `skip_wake_awake`: the sender reads "is the owner awake" before it links and skips the signal when it was | `NoStranded`; deadlock; `NoLostWakeup` | 348 states; 46 766; (temporal) | 511 states; 910 |
| `drain_after_check`: the poll worker drains the doorbell in a step after it saw the mailbox empty | `DoorbellExact`; deadlock | 152; 21 161 | 405; 25 372 |
| `wake_before_link`: the wake (signal, or doorbell) comes before the message is linked | `DoorbellExact` (poll), `NoStranded` (cond); deadlock | 12; 54 250 | 60; 50 998 |
| `bcast_signal_one`: `mput_all` signals one mailbox only, the usual signal-for-broadcast mistake | `NoStranded`; deadlock | 52; 8 614 | 290; 12 416 |
| `no_recheck`: the cond worker sees the mailbox empty, unlocks, and only then blocks | `NoStranded`; deadlock; `NoLostWakeup` | 428; 31 112 | 367; 38 765 |
| `refused_dropped`: a send the full mailbox refuses is reported as accepted | `NoLostMessage`; a temporal property (`EventuallyReceived`) | 337; 26 979 | 218 |
| `typed_queue`: today's one queue per type, any worker takes the head | `NoWrongWorker`; a temporal property | 51; 306 354 | 48 |

`typed_queue` is the case that motivates the feature: two clients that each `qput(Req)` and then
`qget<Reply>()` can take each other's reply. The checker finds it in 4 steps (client 1's message taken by
worker 2). With mailboxes the same program is `mput(server, Req { from: worker_id() })` and
`mput(req.from, Reply)`, and the property holds.

Two findings from writing it. The doorbell must be drained inside the take that empties the mailbox, not by
a receiver that looks again: `drain_after_check` loses a wake-up with a message in the mailbox, and a
level-triggered doorbell is safe against the gap between "saw it empty" and the wait only if the sender sets it
under the same lock that links the message (`wake_before_link`). And the signal for a cond worker cannot be
skipped on a stale read of its state, which is what makes the optimization "ring only if the owner is asleep"
unsafe here; the C always signals (it is one `pthread_cond_signal` with no waiter).

Size: the model is 139 lines of TLA+ (224 with its comments) for the 152 lines of C of the mailbox block in
`runtime_threads.h`, plus about 25 lines where `thread_spawn` and a worker's exit make and release the
mailbox and 20 in the tcp package's wait. The model has no Windows doorbell; the socket-pair version in
section 4 is the same two steps.

## 6. Tests

`test/threads/mailbox_basic.goose` (main's mailbox, types that do not block each other, a put
before the worker runs, a put to an ended or unknown worker, order, the limit, broadcast count and
receipt) and `packages/tcp/test/wake.goose` (a worker blocked in `tcp::recv`, and in
`tcp::accept`, woken by `mput` through `os::mail_fd()`, and quiet again once the mailbox is
drained). The research note's "Result" section has the hub with one worker and with several
using `mput_all`.
