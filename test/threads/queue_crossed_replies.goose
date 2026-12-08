// A known pitfall of typed queues (§11.2), not a bug: a queue belongs to a
// type, not to a receiver, so with two clients that each qput a Req and then
// qget<Reply>(), a reply goes to whichever client is waiting, not the one it
// is for. Client 1 waits first and takes the reply meant for client 2.
// Per-client reply types, below, are the workaround.
import os;

struct Req { client: i64 }
struct Reply { to: i64 }
struct Got { client: i64, reply_to: i64 }

thread_fn client(id: i64, pause_ms: i64) {
    qput(Req { client: id });
    sleep_ms(pause_ms);
    let r = qget<Reply>();
    qput(Got { client: id, reply_to: r.to });
}

// One reply type per client: nothing else can take it.
struct ReplyA { to: i64 }
struct ReplyB { to: i64 }
struct GotA { reply_to: i64 }
struct GotB { reply_to: i64 }

thread_fn client_a() {
    qput(Req { client: 1 });
    qput(GotA { reply_to: qget<ReplyA>().to });
}

thread_fn client_b() {
    qput(Req { client: 2 });
    sleep_ms(400);
    qput(GotB { reply_to: qget<ReplyB>().to });
}

fn main() {
    // Client 1 puts its request, and is waiting for its reply long before
    // client 2 (which pauses before it waits) has asked for anything.
    let w1 = thread_spawn(client, 1, 0);
    let a = qget<Req>();
    sleep_ms(200);
    let w2 = thread_spawn(client, 2, 400);
    let b = qget<Req>();
    qput(Reply { to: b.client });
    let first = qget<Got>();
    print("client ", first.client, " took the reply for client ", first.reply_to);
    qput(Reply { to: a.client });
    let second = qget<Got>();
    print("client ", second.client, " took the reply for client ", second.reply_to);
    thread_wait(w1);
    thread_wait(w2);

    // The workaround: the same exchange, each client with a reply type of its own.
    let wa = thread_spawn(client_a);
    let a2 = qget<Req>();
    sleep_ms(200);
    let wb = thread_spawn(client_b);
    let b2 = qget<Req>();
    qput(ReplyB { to: b2.client });
    qput(ReplyA { to: a2.client });
    print("client 1 took the reply for client ", qget<GotA>().reply_to);
    print("client 2 took the reply for client ", qget<GotB>().reply_to);
    thread_wait(wa);
    thread_wait(wb);
}
