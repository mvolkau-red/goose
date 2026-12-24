// E1 server (c): a thread per stream, over packages/tcp.
// usage: perstream port [interval_ms]
// Queues have no address (one queue per type), so a stream's thread cannot be sent "its" update:
// every update message carries the stream handle (flat i64, valid in any thread) and the frame, and
// whichever sender thread takes it sends it. N senders block in qget<Update> and are woken one per
// message; this is the cost of broadcasting without addressed queues. The publisher (one worker,
// as the hub in hub.goose) renders once and puts N messages per tick. Frame, clock and tick rules
// are those of hub.goose.
import std;
import os;
import tcp from "../../packages/tcp";

let HEAD = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n\r\n";
let PAD = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
const SEND_MS: i64 = 5;    // a slow or dead client is shed after this

struct Update { h: i64, bytes: u8[..256] }

// Sends what it is given to the stream in the message; its own stream is not special.
thread_fn sender() {
    while true {
        let u = qget<Update>();
        if !tcp::send(u.h, u.bytes, SEND_MS) { tcp::close(u.h); }
    }
}

thread_fn publisher(interval_ms: i64) {
    var streams: i64[>..] = [];
    var frame: u8[>..] = [];
    var seq: i64 = 0;
    var u = Update { .. };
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
        u.bytes.resize(0);
        u.bytes.append(frame);
        for h in streams { u.h = h; qput(u); }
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
    qlimit<Update>(1 << 22);
    thread_spawn(publisher, interval_ms);
    print("READY");
    flush_stdout();
    var req: u8[>..] = [];
    while true {
        let c, accepted = tcp::accept(l, -1);
        if !accepted { continue; }
        req.resize(0);
        // shortcut: the head is one small write, so one recv has all of it; upgrade when a real client splits it.
        if tcp::recv(c, req, 1000) > 0 && tcp::send(c, HEAD, 1000) { thread_spawn(sender); qput(c); } else { tcp::close(c); }
    }
}
