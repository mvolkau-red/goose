// Thread-per-core async HTTP I/O package:
// Linux `io_uring` (`SINGLE_ISSUER | DEFER_TASKRUN` + multishot poll, automatic `epoll` fallback)
// + `kTLS`/TLS 1.3, Windows `WSAPoll`, macOS/BSD `poll`.
namespace http_io;

const EV_ACCEPT: i64 = 1;
const EV_READ:   i64 = 2;
const EV_CLOSE:  i64 = 3;
const EV_WAKE:   i64 = 4;
const EV_WRITE:  i64 = 5;

extern fn loop_new_raw(max_conns: i64) -> i64 = "goose_hio_loop_new";
extern fn loop_free(h: i64) = "goose_hio_loop_free";
extern fn listen_raw(h: i64, host: const u8[:], port: i64, reuseport: bool) -> i64 = "goose_hio_listen";
extern fn adopt_listen(h: i64, listen_fd: i64) -> bool = "goose_hio_adopt_listen";
extern fn local_port(fd: i64) -> i64 = "goose_hio_local_port";
extern fn accept(h: i64, listen_fd: i64) -> i64 = "goose_hio_accept";
extern fn accept_nb(listen_fd: i64) -> i64 = "goose_hio_accept_nb";
extern fn attach_slot(h: i64, fd: i64, slot_id: i64) -> bool = "goose_hio_attach_slot";
extern fn set_write(h: i64, fd: i64, slot_id: i64, want_write: bool) -> bool = "goose_hio_set_write";
extern fn recv_raw(fd: i64, out: u8[>..]&, max_bytes: i64) -> i64 = "goose_hio_recv";
extern fn send(fd: i64, data: const u8[:]) -> i64 = "goose_hio_send";
extern fn send_all(fd: i64, data: const u8[:]) -> bool = "goose_hio_send_all";
extern fn close(h: i64, fd: i64) = "goose_hio_close";
extern fn wake_fd(h: i64) -> i64 = "goose_hio_wake_fd";
extern fn wake(h: i64) = "goose_hio_wake";
extern fn poll_raw(h: i64, fds: i64[>..]&, kinds: i64[>..]&, timeout_ms: i64) -> i64 = "goose_hio_poll";
extern fn poll_slots_raw(h: i64, fds: i64[>..]&, slots: i64[>..]&, kinds: i64[>..]&, timeout_ms: i64) -> i64 = "goose_hio_poll_slots";
extern fn enable_ktls(fd: i64, is_tx: bool, key: const u8[:], iv: const u8[:], salt: const u8[:], rec_seq: const u8[:]) -> bool = "goose_hio_enable_ktls";
extern fn tls_ctx_new(cert_path: const u8[:], key_path: const u8[:]) -> i64 = "goose_hio_tls_ctx_new";
extern fn tls_ctx_free(ctx: i64) = "goose_hio_tls_ctx_free";
extern fn tls_new(ctx: i64, fd: i64) -> i64 = "goose_hio_tls_new";
extern fn tls_accept_step(ssl: i64) -> i64 = "goose_hio_tls_accept_step";
extern fn tls_alpn_is_h2(ssl: i64) -> i64 = "goose_hio_tls_alpn_is_h2";
extern fn tls_recv(ssl: i64, out: u8[>..]&, max_bytes: i64) -> i64 = "goose_hio_tls_recv";
extern fn tls_send(ssl: i64, data: const u8[:]) -> i64 = "goose_hio_tls_send";
extern fn tls_free(ssl: i64) = "goose_hio_tls_free";
extern fn backend_raw(h: i64) -> i64 = "goose_hio_backend";

// General completion-based proactor I/O (`stdlib/io_ring.goose`) raw bindings.
extern fn ior_ring_new(max_slots: i64, rx_bufs: i64, rx_buf_size: i64) -> i64 = "goose_ior_ring_new";
extern fn ior_ring_free(h: i64) = "goose_ior_ring_free";
extern fn ior_listen(h: i64, host: const u8[:], port: i64, reuseport: bool) -> i64 = "goose_ior_listen";
extern fn ior_adopt_listen(h: i64, listen_fd: i64) -> bool = "goose_ior_adopt_listen";
extern fn ior_local_port(h: i64) -> i64 = "goose_ior_local_port";
extern fn ior_rx_ptr(h: i64, buf_id: i64, len: i64) -> u64 = "goose_ior_rx_ptr";
extern fn ior_rx_into(h: i64, buf_id: i64, len: i64, out: u8[>..]&) -> i64 = "goose_ior_rx_into";
extern fn ior_rx_release(h: i64, buf_id: i64) = "goose_ior_rx_release";
extern fn ior_rx_consume(h: i64, buf_id: i64, len: i64, out: u8[>..]&) -> i64 = "goose_ior_rx_consume";
extern fn ior_submit_recv(h: i64, slot: i64, gen: i64) -> bool = "goose_ior_submit_recv";
extern fn ior_submit_send(h: i64, slot: i64, gen: i64, data: const u8[:]) -> bool = "goose_ior_submit_send";
extern fn ior_submit_send_recv(h: i64, slot: i64, gen: i64, data: const u8[:]) -> bool = "goose_ior_submit_send_recv";
extern fn ior_submit_send_close(h: i64, slot: i64, gen: i64, data: const u8[:]) -> bool = "goose_ior_submit_send_close";
extern fn ior_submit_send_shared(h: i64, slot: i64, gen: i64, sp_handle: u64, ptr: u64, len: i64, rel_fn: u64, after: i64) -> bool = "goose_ior_submit_send_shared";
extern fn ior_submit_close(h: i64, slot: i64, gen: i64) = "goose_ior_submit_close";
extern fn ior_submit_file_read(h: i64, fd: i64, offset: i64, len: i64, tag: i64) -> bool = "goose_ior_submit_file_read";
extern fn ior_submit_file_write(h: i64, fd: i64, offset: i64, data: const u8[:], tag: i64) -> bool = "goose_ior_submit_file_write";
extern fn ior_submit_file_write_sync(h: i64, fd: i64, offset: i64, data: const u8[:], datasync: bool, write_tag: i64, fsync_tag: i64) -> bool = "goose_ior_submit_file_write_sync";
extern fn ior_submit_file_fsync(h: i64, fd: i64, datasync: bool, tag: i64) -> bool = "goose_ior_submit_file_fsync";
extern fn ior_file_open(path: const u8[:], direct: bool, create: bool) -> i64 = "goose_ior_file_open";
extern fn ior_file_open_ex(path: const u8[:], direct: bool, create: bool) -> i64 = "goose_ior_file_open_ex";
extern fn ior_file_close(fd: i64) = "goose_ior_file_close";
extern fn ior_submit_now(h: i64) -> bool = "goose_ior_submit_now";
extern fn ior_register_file_fd(h: i64, fd: i64) -> bool = "goose_ior_register_file_fd";
extern fn ior_dir_fsync(dir_path: const u8[:]) -> bool = "goose_ior_dir_fsync";
extern fn ior_submit_timeout(h: i64, timeout_ms: i64, tag: i64) -> bool = "goose_ior_submit_timeout";
extern fn ior_wake_fd(h: i64) -> i64 = "goose_ior_wake_fd";
extern fn ior_wake(h: i64) = "goose_ior_wake";
extern fn ior_backend(h: i64) -> i64 = "goose_ior_backend";
extern fn ior_register_file_slab(h: i64, n_bufs: i64, buf_bytes: i64) -> bool = "goose_ior_register_file_slab";
extern fn ior_set_skb_clamp(h: i64, rcvbuf: i64, sndbuf: i64) -> bool = "goose_ior_set_skb_clamp";
extern fn ior_set_tx_cap(h: i64, max_bytes: i64) -> bool = "goose_ior_set_tx_cap";
extern fn ior_tx_pending(h: i64, slot: i64, gen: i64) -> i64 = "goose_ior_tx_pending";
extern fn ior_tx_sp_stats(h: i64, which: i64) -> i64 = "goose_ior_tx_sp_stats";
extern fn ior_active_slots(h: i64) -> i64 = "goose_ior_active_slots";
extern fn ior_stats(h: i64, out48: u8[:]) -> bool = "goose_ior_stats";
extern fn ior_wait(h: i64, ev_kinds: i64[>..]&, ev_slots: i64[>..]&, ev_gens: i64[>..]&,
                   ev_aux: i64[>..]&, ev_lens: i64[>..]&, timeout_ms: i64) -> i64 = "goose_ior_wait";
extern fn ior_connect(h: i64, host: const u8[:], port: i64, timeout_ms: i64) -> i64 = "goose_ior_connect";
extern fn ior_set_keep_fd(h: i64, on: bool) -> bool = "goose_ior_set_keep_fd";
extern fn ior_promote_recv(h: i64, slot: i64, gen: i64) -> bool = "goose_ior_promote_recv";
extern fn ior_enable_ktls(h: i64, slot: i64, gen: i64, is_tx: bool,
                          key: const u8[:], iv: const u8[:], salt: const u8[:], rec_seq: const u8[:]) -> bool = "goose_ior_enable_ktls";
extern fn ior_enable_ktls_ex(h: i64, slot: i64, gen: i64, is_tx: bool,
                             key: const u8[:], iv: const u8[:], salt: const u8[:], rec_seq: const u8[:]) -> i64 = "goose_ior_enable_ktls_ex";
extern fn ior_send_tls_ctrl(h: i64, slot: i64, gen: i64, rec_type: i64, data: const u8[:]) -> bool = "goose_ior_send_tls_ctrl";
extern fn ior_copy_nt_crc32c(init_crc: u32, dst: u8[:], src: const u8[:]) -> u32 = "goose_ior_copy_nt_crc32c";

fn loop_new(max_conns: i64 = 1024) -> i64 { return loop_new_raw(max_conns); }
fn listen(h: i64, host: const u8[:], port: i64, reuseport: bool = true) -> i64 { return listen_raw(h, host, port, reuseport); }
fn recv(fd: i64, out: u8[>..]&, max_bytes: i64 = 16384) -> i64 { return recv_raw(fd, out, max_bytes); }
fn poll(h: i64, fds: i64[>..]&, kinds: i64[>..]&, timeout_ms: i64 = 50) -> i64 {
    fds.clear();
    kinds.clear();
    return poll_raw(h, fds, kinds, timeout_ms);
}
fn poll_slots(h: i64, fds: i64[>..]&, slots: i64[>..]&, kinds: i64[>..]&, timeout_ms: i64 = 50) -> i64 {
    fds.clear();
    slots.clear();
    kinds.clear();
    return poll_slots_raw(h, fds, slots, kinds, timeout_ms);
}
fn backend_name(h: i64) -> const u8[:] {
    return match backend_raw(h) {
        5 => "linux-iouring+ktls",
        4 => "linux-iouring",
        1 => "linux-epoll+ktls",
        2 => "linux-epoll",
        3 => "windows-wsapoll",
        _ => "posix-poll",
    };
}
