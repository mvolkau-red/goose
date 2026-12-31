namespace tcp;

let default_timeout_ms: i64 = 30000;

extern fn tcp_native::connect(host: const u8[:], port: i64, timeout_ms: i64) -> i64 = "goose_tcp_connect";
extern fn tcp_native::listen(host: const u8[:], port: i64) -> i64 = "goose_tcp_listen";
extern fn tcp_native::listen_unix(path: const u8[:]) -> i64 = "goose_tcp_listen_unix";
extern fn tcp_native::connect_unix(path: const u8[:], timeout_ms: i64) -> i64 = "goose_tcp_connect_unix";
extern fn tcp_native::accept(s: i64, timeout_ms: i64) -> i64 = "goose_tcp_accept";
extern fn tcp_native::take(s: i64) -> u64 = "goose_tcp_take_native";
extern fn tcp_native::local_port(s: i64) -> i64 = "goose_tcp_local_port";
extern fn tcp_native::watch(fd: i64) -> i64 = "goose_tcp_watch";
extern fn send(s: i64, data: const u8[:], timeout_ms: i64) -> bool = "goose_tcp_send";
extern fn recv(s: i64, out: u8[>..]&, timeout_ms: i64) -> i64 = "goose_tcp_recv";
extern fn close(s: i64) -> bool = "goose_tcp_close";
extern fn resolve(host: const u8[:], out_ips: u8[>..]&) -> bool = "goose_tcp_resolve";
extern fn set_nodelay(s: i64, enabled: bool) -> bool = "goose_tcp_set_nodelay";

fn connect(host: const u8[:], port: i64, timeout_ms: i64) -> i64, bool {
    let s = tcp_native::connect(host, port, timeout_ms);
    if s < 0 { return 0, false; }
    return s, true;
}
fn connect(host: const u8[:], port: i64) -> i64, bool {
    return tcp::connect(host, port, default_timeout_ms);
}

fn listen(host: const u8[:], port: i64) -> i64, bool {
    let s = tcp_native::listen(host, port);
    if s < 0 { return 0, false; }
    return s, true;
}
fn listen(port: i64) -> i64, bool {
    return tcp::listen("", port);
}

fn listen_unix(path: const u8[:]) -> i64, bool {
    let s = tcp_native::listen_unix(path);
    if s < 0 { return 0, false; }
    return s, true;
}

fn connect_unix(path: const u8[:], timeout_ms: i64) -> i64, bool {
    let s = tcp_native::connect_unix(path, timeout_ms);
    if s < 0 { return 0, false; }
    return s, true;
}
fn connect_unix(path: const u8[:]) -> i64, bool {
    return tcp::connect_unix(path, default_timeout_ms);
}

fn accept(s: i64, timeout_ms: i64) -> i64, bool {
    let c = tcp_native::accept(s, timeout_ms);
    if c < 0 { return 0, false; }
    return c, true;
}
fn accept(s: i64) -> i64, bool {
    return tcp::accept(s, default_timeout_ms);
}

fn send(s: i64, data: const u8[:]) -> bool {
    return tcp::send(s, data, default_timeout_ms);
}
fn recv(s: i64, out: u8[>..]&) -> i64 {
    return tcp::recv(s, out, default_timeout_ms);
}

fn local_port(s: i64) -> i64, bool {
    let p = tcp_native::local_port(s);
    if p < 0 { return 0, false; }
    return p, true;
}

// Makes this thread's idle waits, recv and accept, also watch descriptor `fd`, usually
// os::mail_fd(): a recv then returns -3, and an accept false, once it is readable, which
// is how a message wakes a worker blocked in a socket wait. watch(-1) stops watching.
// False where the platform has no such descriptor (Windows).
fn watch(fd: i64) -> bool {
    return tcp_native::watch(fd) == 1;
}

// Transfers an idle socket to a C adapter, which then owns its descriptor.
fn take_native(s: i64) -> u64, bool {
    let fd = tcp_native::take(s);
    if fd == 0xffffffffffffffff { return 0, false; }
    return fd, true;
}
