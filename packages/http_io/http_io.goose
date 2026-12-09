// Thread-per-core async HTTP I/O package (`epoll`+`kTLS` on Linux, `WSAPoll` on Windows, `poll` elsewhere).
namespace http_io;

const EV_ACCEPT: i64 = 1;
const EV_READ:   i64 = 2;
const EV_CLOSE:  i64 = 3;
const EV_WAKE:   i64 = 4;

extern fn loop_new_raw(max_conns: i64) -> i64 = "goose_hio_loop_new";
extern fn loop_free(h: i64) = "goose_hio_loop_free";
extern fn listen_raw(h: i64, host: const u8[:], port: i64, reuseport: bool) -> i64 = "goose_hio_listen";
extern fn local_port(fd: i64) -> i64 = "goose_hio_local_port";
extern fn accept(h: i64, listen_fd: i64) -> i64 = "goose_hio_accept";
extern fn recv_raw(fd: i64, out: u8[>..]&, max_bytes: i64) -> i64 = "goose_hio_recv";
extern fn send(fd: i64, data: const u8[:]) -> i64 = "goose_hio_send";
extern fn send_all(fd: i64, data: const u8[:]) -> bool = "goose_hio_send_all";
extern fn close(h: i64, fd: i64) = "goose_hio_close";
extern fn wake(h: i64) = "goose_hio_wake";
extern fn poll_raw(h: i64, fds: i64[>..]&, kinds: i64[>..]&, timeout_ms: i64) -> i64 = "goose_hio_poll";
extern fn enable_ktls(fd: i64, is_tx: bool, key: const u8[:], iv: const u8[:], salt: const u8[:], rec_seq: const u8[:]) -> bool = "goose_hio_enable_ktls";
extern fn backend_raw(h: i64) -> i64 = "goose_hio_backend";

fn loop_new(max_conns: i64 = 1024) -> i64 { return loop_new_raw(max_conns); }
fn listen(h: i64, host: const u8[:], port: i64, reuseport: bool = true) -> i64 { return listen_raw(h, host, port, reuseport); }
fn recv(fd: i64, out: u8[>..]&, max_bytes: i64 = 16384) -> i64 { return recv_raw(fd, out, max_bytes); }
fn poll(h: i64, fds: i64[>..]&, kinds: i64[>..]&, timeout_ms: i64 = 50) -> i64 {
    fds.clear();
    kinds.clear();
    return poll_raw(h, fds, kinds, timeout_ms);
}
fn backend_name(h: i64) -> const u8[:] {
    return match backend_raw(h) {
        1 => "linux-epoll+ktls",
        2 => "linux-epoll",
        3 => "windows-wsapoll",
        _ => "posix-poll",
    };
}
