// Regression: returning from main without thread_wait while detached workers
// are still finishing must not unmap TinyCC JIT code out from under them.
struct Ack { id: i64 }

thread_fn short_worker(id: i64) {
    var acc: i64 = 0;
    for i in 0..2000 { acc += i * id; }
    if acc >= 0 { qput(Ack { id: id }); }
}

fn main() {
    for i in 0..8 {
        let _ = thread_spawn(short_worker, i + 1);
    }
    var sum: i64 = 0;
    for _ in 0..8 {
        sum += qget<Ack>().id;
    }
    print("sum=", sum);
}
