// E1 server (b): one acceptor (main), one hub worker that owns every stream handle, over packages/tcp.
// usage: hub port [interval_ms]
// The acceptor reads the request head, answers it, and passes the handle to the hub through a queue.
// The hub renders each update once and sends the same bytes to every stream, on the clock of
// e1_client.c: T0 is os::clock_ns() when the update began; a late tick publishes at once and the
// missed ones are skipped. A stream whose send fails is dropped (it would reconnect).
import std;
import os;
import tcp from "../../packages/tcp";

let HEAD = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n\r\n";
let PAD = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
const SEND_MS: i64 = 5;    // a slow or dead client is shed after this

thread_fn hub(interval_ms: i64) {
    var streams: i64[>..] = [];
    var frame: u8[>..] = [];
    var seq: i64 = 0;
    let interval = interval_ms * 1000000;
    var next = clock_ns() + interval;
    while true {
        // Take new streams until the next tick; the queue wait is the timer.
        let left = (next - clock_ns() + 999999) / 1000000;
        let h, got = qget<i64>(left);
        if got {
            streams.push(h);
            continue;
        }
        let t0 = clock_ns();
        if t0 < next { continue; }
        frame.resize(0);
        frame.append("event: datastar-patch-elements\ndata: elements <div id=\"s\">");
        format_int(frame, seq);
        frame.push(' ');
        format_int(frame, t0);
        frame.push(' ');
        frame.append(PAD);
        frame.append("</div>\n\n");
        seq += 1;
        var i = 0;
        while i < streams.len {
            if tcp::send(streams[i], frame, SEND_MS) { i += 1; } else {
                tcp::close(streams[i]);
                swap_remove(streams, i);
            }
        }
        next += interval;
        let t = clock_ns();
        if next < t { next = t; }
    }
}

fn main() {
    let args = args();
    var port = 8080;
    var interval_ms = 100;
    if args.len > 1 { let p, ok = parse_int(args[1]); assert(ok); port = p; }
    if args.len > 2 { let p, ok = parse_int(args[2]); assert(ok); interval_ms = p; }
    let l, ok = tcp::listen("127.0.0.1", port);
    assert(ok);
    qlimit<i64>(1 << 20);
    thread_spawn(hub, interval_ms);
    print("READY");
    flush_stdout();
    var req: u8[>..] = [];
    while true {
        let c, accepted = tcp::accept(l, -1);
        if !accepted { continue; }
        req.resize(0);
        // shortcut: the head is one small write, so one recv has all of it; upgrade when a real client splits it.
        if tcp::recv(c, req, 1000) > 0 && tcp::send(c, HEAD, 1000) { qput(c); } else { tcp::close(c); }
    }
}
