// A message wakes a worker blocked in recv or accept: tcp::watch(os::mail_fd()).
import std;
import os;
import tcp from "..";

struct Ping { n: i64 }
struct Woke { r: i64, fast: bool, n: i64, after: i64 }

thread_fn reader(sock: i64) {
    assert(tcp::watch(mail_fd()));
    qput(1);
    var buf: u8[>..] = [];
    let t0 = clock_ns();
    let r = tcp::recv(sock, buf, 20000);
    let fast = (clock_ns() - t0) / 1000000 < 10000;
    let ping, got = mpoll<Ping>();
    assert(got);
    // Drained: the descriptor is quiet again, so this wait runs out its time.
    let after = tcp::recv(sock, buf, 50);
    qput(Woke { r: r, fast: fast, n: ping.n, after: after });
}

thread_fn acceptor(listener: i64) {
    assert(tcp::watch(mail_fd()));
    qput(1);
    let t0 = clock_ns();
    let c, ok = tcp::accept(listener, 20000);
    let fast = (clock_ns() - t0) / 1000000 < 10000;
    let ping, got = mpoll<Ping>();
    assert(got);
    var accepted: i64 = 0;
    if ok { accepted = 1; }
    qput(Woke { r: accepted, fast: fast, n: ping.n, after: 0 });
}

fn main() {
    let l, ok = tcp::listen("127.0.0.1", 0);
    assert(ok);
    let port, pok = tcp::local_port(l);
    assert(pok);
    let client, connected = tcp::connect("127.0.0.1", port, 2000);
    assert(connected);
    let peer, accepted = tcp::accept(l, 2000);
    assert(accepted);

    let r = thread_spawn(reader, peer);
    assert(qget<i64>() == 1);
    sleep_ms(100);
    mput(r, Ping { n: 7 });
    let w = qget<Woke>();
    print(w.r, " ", w.fast, " ", w.n, " ", w.after);        // -3 true 7 -2
    thread_wait(r);

    let a = thread_spawn(acceptor, l);
    assert(qget<i64>() == 1);
    sleep_ms(100);
    mput(a, Ping { n: 8 });
    let v = qget<Woke>();
    print(v.r, " ", v.fast, " ", v.n);                       // 0 true 8
    thread_wait(a);

    tcp::close(client);
    tcp::close(peer);
    tcp::close(l);
}
