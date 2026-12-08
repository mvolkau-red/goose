// Thread-per-core async HTTP I/O package (`io_uring`+`kTLS` on Linux, `WSAPoll` on Windows, `poll` elsewhere).
namespace http_io;

const EV_ACCEPT: i64 = 1;
const EV_READ:   i64 = 2;
const EV_CLOSE:  i64 = 3;
const EV_WAKE:   i64 = 4;

extern fn hio_native::loop_new(max_conns: i64) -> i64 = "goose_hio_loop_new";
extern fn hio_native::loop_free(h: i64) = "goose_hio_loop_free";
extern fn hio_native::listen(h: i64, host: const u8[:], port: i64, reuseport: i64) -> i64 = "goose_hio_listen";
extern fn hio_native::local_port(fd: i64) -> i64 = "goose_hio_local_port";
extern fn hio_native::accept(h: i64, listen_fd: i64) -> i64 = "goose_hio_accept";
extern fn hio_native::recv(fd: i64, out: u8[>..]&, max_bytes: i64) -> i64 = "goose_hio_recv";
extern fn hio_native::send(fd: i64, data: const u8[:]) -> i64 = "goose_hio_send";
extern fn hio_native::close(h: i64, fd: i64) = "goose_hio_close";
extern fn hio_native::wake(h: i64) = "goose_hio_wake";
extern fn hio_native::poll(h: i64, fds: i64[>..]&, kinds: i64[>..]&, timeout_ms: i64) -> i64 = "goose_hio_poll";
extern fn hio_native::enable_ktls(fd: i64, is_tx: i64, key: const u8[:], iv: const u8[:], salt: const u8[:], rec_seq: const u8[:]) -> i64 = "goose_hio_enable_ktls";
extern fn hio_native::backend(h: i64) -> i64 = "goose_hio_backend";

fn loop_new(max_conns: i64 = 1024) -> i64 { return hio_native::loop_new(max_conns); }
fn loop_free(h: i64) { hio_native::loop_free(h); }
fn listen(h: i64, host: const u8[:], port: i64, reuseport: bool = true) -> i64 {
    return hio_native::listen(h, host, port, if reuseport { 1 } else { 0 });
}
fn local_port(fd: i64) -> i64 { return hio_native::local_port(fd); }
fn accept(h: i64, listen_fd: i64) -> i64 { return hio_native::accept(h, listen_fd); }
fn recv(fd: i64, out: u8[>..]&, max_bytes: i64 = 16384) -> i64 { return hio_native::recv(fd, out, max_bytes); }
fn send(fd: i64, data: const u8[:]) -> i64 { return hio_native::send(fd, data); }

fn send_all(fd: i64, data: const u8[:]) -> bool {
    var off: i64 = 0;
    var spins: i64 = 0;
    while off < data.len {
        let n = hio_native::send(fd, data[off..]);
        if n > 0 { off += n; spins = 0; continue; }
        if n == -1 {
            spins += 1;
            if spins > 100000 { return false; }
            continue;
        }
        return false;
    }
    return true;
}

fn close(h: i64, fd: i64) { hio_native::close(h, fd); }
fn wake(h: i64) { hio_native::wake(h); }
fn poll(h: i64, fds: i64[>..]&, kinds: i64[>..]&, timeout_ms: i64 = 50) -> i64 {
    fds.clear();
    kinds.clear();
    return hio_native::poll(h, fds, kinds, timeout_ms);
}
fn enable_ktls(fd: i64, is_tx: bool, key: const u8[:], iv: const u8[:], salt: const u8[:], rec_seq: const u8[:]) -> bool {
    return hio_native::enable_ktls(fd, if is_tx { 1 } else { 0 }, key, iv, salt, rec_seq) == 1;
}
fn backend_name(h: i64) -> const u8[:] {
    return match hio_native::backend(h) {
        1 => "linux-io_uring+epoll+ktls",
        2 => "linux-epoll",
        3 => "windows-wsapoll",
        _ => "posix-poll",
    };
}
