// Worker mailboxes (§11.2): mput/mget/mpoll address one worker, mput_all every worker.
import os;

struct Job { n: i64 }
struct Result { who: i64, n: i64 }
struct Capped { n: i64 }

// Takes its job from its own mailbox (put before it ran) and answers main.
thread_fn echo() {
    let j = mget<Job>();
    mput(-1, Result { who: worker_id(), n: j.n * 2 });
}

// Waits for a broadcast.
thread_fn listener() {
    let j = mget<Job>();
    mput(-1, Result { who: worker_id(), n: j.n });
}

thread_fn quick() {}

fn main() {
    print(worker_id());                                         // -1

    // Main's mailbox: types do not block each other, and a queue is another thing.
    mput(-1, 5);
    mput(-1, Job { n: 7 });
    mput(-1, 6);
    print(mget<Job>().n, " ", mget<i64>(), " ", mget<i64>());   // 7 5 6
    mput(-1, 1);
    let q, gotq = qpoll<i64>();
    print(q, " ", gotq);                                        // 0 false
    print(mget<i64>());                                         // 1

    // Nothing there: poll and timed waits miss.
    let p, gotp = mpoll<Job>();
    let w, gotw = mget<Job>(20);
    print(p.n, " ", gotp, " ", w.n, " ", gotw);                 // 0 false 0 false

    // Not running, never issued, and not an address.
    print(mput(99, Job { n: 1 }), " ", mput(-2, Job { n: 1 }));  // false false

    // A put right after the spawn, before the worker has run.
    let id = thread_spawn(echo);
    print(mput(id, Job { n: 21 }));                             // true
    let r = mget<Result>();
    print(r.who == id, " ", r.n);                               // true 42
    thread_wait(id);
    print(mput(id, Job { n: 1 }));                              // false

    // Order of one type from one sender.
    for i in 5 { mput(-1, Job { n: i }); }
    var order: i64 = 0;
    for i in 5 { order = order * 10 + mget<Job>().n; }
    print(order);                                               // 1234

    // A mailbox's limit is the type's qlimit.
    qlimit<Capped>(2);
    print(mput(-1, Capped { n: 1 }), " ", mput(-1, Capped { n: 2 }), " ", mput(-1, Capped { n: 3 }));  // true true false
    print(mget<Capped>().n, " ", mput(-1, Capped { n: 4 }));    // 1 true
    mget<Capped>();
    mget<Capped>();

    // Broadcast: every running worker but the caller, one copy each.
    let a = thread_spawn(listener);
    let b = thread_spawn(listener);
    let c = thread_spawn(listener);
    print(mput_all(Job { n: 9 }));                              // 3
    var sum: i64 = 0;
    var seen: i64 = 0;
    for i in 3 {
        let r2 = mget<Result>();
        sum += r2.n;
        if r2.who == a || r2.who == b || r2.who == c { seen += 1; }
    }
    print(sum, " ", seen);                                      // 27 3
    thread_wait(a);
    thread_wait(b);
    thread_wait(c);
    print(mput_all(Job { n: 1 }));                              // 0

    // A worker that has ended is not an address.
    let d = thread_spawn(quick);
    thread_wait(d);
    print(mput(d, Job { n: 1 }));                               // false
}
