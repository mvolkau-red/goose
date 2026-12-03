// A par for in a thread program: the worker's pool threads read what the chunk captured, and
// an abort in a chunk of a contained worker ends that worker, and not the process: thread_wait
// answers false and takes the message, as for an abort in the worker's own code.
struct Res { sum: i64 }

fn fill(out: i64[>..]&, bad: i64) {
    par for i in out.len {
        if i == bad { abort("chunk fails"); }
        out[i] = i * 2;
    }
}

thread_fn job(bad: i64) {
    var out: i64[>..] = [];
    for i in 50000 { out.push(0); }
    fill(out, bad);
    var s = 0;
    for i in 50000 { s += out[i]; }
    qput(Res { sum: s });
}

fn main() {
    var why: u8[>..] = [];
    let ok = thread_wait(thread_spawn_contained(job, -1), why);
    print(ok, " ", qget<Res>().sum);
    let ok2 = thread_wait(thread_spawn_contained(job, 40000), why);
    print(ok2, " ", why.len > 11);
    let ok3 = thread_wait(thread_spawn_contained(job, -1), why);
    print(ok3, " ", qget<Res>().sum);
}
