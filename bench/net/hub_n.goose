// E1 server (d): the hub of hub.goose split over W workers, with worker mailboxes.
// usage: hub_n port interval_ms [workers]
// The acceptor (main) hands each new stream to one hub worker round robin, by mput to its mailbox.
// A publisher worker renders each update once and mput_all()s it to the hub workers, each of which
// sends it to the streams it owns. Frame, clock and tick rules are those of hub.goose.
import std;
import os;
import tcp from "../../packages/tcp";

let HEAD = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n\r\n";
let PAD = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
const SEND_MS: i64 = 5;    // a slow or dead client is shed after this

// kind 0: a new stream `h` for the receiver to own; kind 1: a frame to send to all of its streams.
struct Msg { kind: i64, h: i64, bytes: u8[..256] }

thread_fn hub() {
    var streams: i64[>..] = [];
    while true {
        let m = mget<Msg>();
        if m.kind == 0 { streams.push(m.h); continue; }
        var i = 0;
        while i < streams.len {
            if tcp::send(streams[i], m.bytes, SEND_MS) { i += 1; } else {
                tcp::close(streams[i]);
                swap_remove(streams, i);
            }
        }
    }
}

thread_fn publisher(interval_ms: i64) {
    var frame: u8[>..] = [];
    var seq: i64 = 0;
    var m = Msg { .. };
    m.kind = 1;
    let interval = interval_ms * 1000000;
    var next = clock_ns() + interval;
    while true {
        let left = (next - clock_ns() + 999999) / 1000000;
        if left > 0 { sleep_ms(left); }
        let t0 = clock_ns();
        frame.resize(0);
        frame.append("event: datastar-patch-elements\ndata: elements <div id=\"s\">");
        format_int(frame, seq);
        frame.push(' ');
        format_int(frame, t0);
        frame.push(' ');
        frame.append(PAD);
        frame.append("</div>\n\n");
        seq += 1;
        m.bytes.resize(0);
        m.bytes.append(frame);
        mput_all(m);
        next += interval;
        let t = clock_ns();
        if next < t { next = t; }
    }
}

fn main() {
    let args = args();
    var port = 8080;
    var interval_ms = 100;
    var workers = 4;
    if args.len > 1 { let p, ok = parse_int(args[1]); assert(ok); port = p; }
    if args.len > 2 { let p, ok = parse_int(args[2]); assert(ok); interval_ms = p; }
    if args.len > 3 { let p, ok = parse_int(args[3]); assert(ok && p > 0); workers = p; }
    let l, ok = tcp::listen("127.0.0.1", port);
    assert(ok);
    qlimit<Msg>(1 << 20);
    var hubs: i64[>..] = [];
    for i in workers { hubs.push(thread_spawn(hub)); }
    thread_spawn(publisher, interval_ms);
    print("READY");
    flush_stdout();
    var req: u8[>..] = [];
    var k = 0;
    var m = Msg { .. };
    while true {
        let c, accepted = tcp::accept(l, -1);
        if !accepted { continue; }
        req.resize(0);
        // shortcut: the head is one small write, so one recv has all of it; upgrade when a real client splits it.
        if tcp::recv(c, req, 1000) > 0 && tcp::send(c, HEAD, 1000) {
            m.h = c;
            mput(hubs[k % workers], m);
            k += 1;
        } else {
            tcp::close(c);
        }
    }
}
