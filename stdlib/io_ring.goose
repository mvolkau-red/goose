// General completion-based proactor I/O engine (`stdlib/io_ring.goose`):
//   - Linux: true completion `io_uring` (registered direct files, multishot `ACCEPT_DIRECT`,
//     `PBUF_RING` provided buffers, linked `SEND->RECV` & `SEND->CLOSE` chains, `IORING_OP_READ`,
//     `IORING_OP_TIMEOUT`), with automatic `epoll` fallback.
//   - Windows: multi-worker IOCP (`CreateIoCompletionPort` + `AcceptEx` round-robin handoff +
//     `WSARecv`/`WSASend` + batched `GetQueuedCompletionStatusEx`).
//   - Compile-time linear `RxLease` tokens statically prevent RX buffer leaks and UAF.
//   - Verified by `docs/design/io_ring.tla`.
import std, os, http_io, ilp;

namespace io_ring;

const EV_ACCEPT:    i64 = 1;
const EV_RECV:      i64 = 2;
const EV_SEND_DONE: i64 = 3;
const EV_CLOSE:     i64 = 4;
const EV_WAKE:      i64 = 5;
const EV_FILE_READ:  i64 = 6;
const EV_TIMEOUT:    i64 = 7;
const EV_FILE_WRITE: i64 = 8;
const EV_FILE_FSYNC: i64 = 9;
const EV_TLS_CTRL:   i64 = 10;

// Completion-shaped operation descriptor (usable directly or yielded from a `coro fn`).
enum Op {
    Recv          { slot: i64, gen: i64 },
    Send          { slot: i64, gen: i64, data: const u8[:] },
    SendThenRecv  { slot: i64, gen: i64, data: const u8[:] },
    SendThenClose { slot: i64, gen: i64, data: const u8[:] },
    Close         { slot: i64, gen: i64 },
    FileRead      { fd: i64, offset: i64, len: i64, tag: i64 },
    FileWrite     { fd: i64, offset: i64, data: const u8[:], tag: i64 },
    FileWriteSync { fd: i64, offset: i64, data: const u8[:], datasync: bool, write_tag: i64, fsync_tag: i64 },
    FileFsync     { fd: i64, datasync: bool, tag: i64 },
    Timeout       { timeout_ms: i64, tag: i64 },
}

// Sealed linear lease over one kernel-provided RX buffer (`buf_id`).
// Must be consumed via `release(lease)` or `consume_into(lease, out)`.
sealed struct RxLease {
    ring_h: i64,
    slot:   i64,
    buf_id: i32,
    len:    i32,
}

trusted fn acquire_rx(h: i64, slot: i64, buf_id: i64, len: i64) -> linear RxLease {
    return RxLease { ring_h: h, slot: slot, buf_id: buf_id as! i32, len: len as! i32 };
}

fn rx_len(lease: const RxLease&) -> i64 = lease.len;
fn rx_slot(lease: const RxLease&) -> i64 = lease.slot;

// Zero-copy provenance-bound read-only view directly over the kernel-provided RX buffer (Axiom A1).
// Attempting to use the returned slice after `release(lease)` / `consume_into(lease, ...)` is a compile error!
trusted fn rx_view(lease: const RxLease&) -> const u8[:] {
    if lease.buf_id < 0 || lease.len <= 0 { return __raw_slice(lease, 0 as u64, 0); }
    let p = http_io::ior_rx_ptr(lease.ring_h, lease.buf_id, lease.len);
    return __raw_slice(lease, p, if p != 0 { lease.len } else { 0 });
}

// Scoped zero-copy callback over one `RxLease`'s kernel-provided RX buffer (0 `memcpy`, Axiom A1).
trusted fn with_rx_slice<F>(lease: const RxLease&) {
    let v = rx_view(lease);
    F(v);
}

fn copy_into(lease: const RxLease&, out: u8[>..]&) -> i64 {
    if lease.buf_id < 0 || lease.len <= 0 { return 0; }
    return http_io::ior_rx_into(lease.ring_h, lease.buf_id, lease.len, out);
}

trusted fn release(lease: linear RxLease) {
    if lease.buf_id >= 0 {
        http_io::ior_rx_release(lease.ring_h, lease.buf_id);
    }
}

// Copies bytes into `out` and releases the provided buffer back to the ring in one FFI call.
trusted fn consume_into(lease: linear RxLease, out: u8[>..]&) -> i64 {
    if lease.buf_id < 0 { return 0; }
    return http_io::ior_rx_consume(lease.ring_h, lease.buf_id, lease.len, out);
}

fn ring_new(max_slots: i64 = 4096, rx_bufs: i64 = 512, rx_buf_size: i64 = 4096) -> i64 =
    http_io::ior_ring_new(max_slots, rx_bufs, rx_buf_size);

fn ring_free(h: i64) { http_io::ior_ring_free(h); }

fn listen(h: i64, host: const u8[:], port: i64, reuseport: bool = true) -> i64 =
    http_io::ior_listen(h, host, port, reuseport);
fn add_listen(h: i64, host: const u8[:], port: i64, reuseport: bool = true) -> i64 =
    http_io::ior_add_listen(h, host, port, reuseport);
fn attach_reuseport_cbpf(fd: i64, n_workers: i64) -> bool =
    http_io::ior_attach_reuseport_cbpf(fd, n_workers);

// Stage 45B (`CP-030`): Outbound non-blocking connect adopting socket directly into the ring.
// Returns `(slot, gen, ok)`.
fn connect(h: i64, host: const u8[:], port: i64, timeout_ms: i64 = 5000) -> i64, i64, bool {
    let packed = http_io::ior_connect(h, host, port, timeout_ms);
    if packed < 0 { return -1, 0, false; }
    let slot = packed & 0xFFFFFFFF;
    let gen = ((packed as! u64) >> 32) as i64;
    return slot, gen, true;
}

// Stage 45B (`CP-030`) & `53B-TLS1`: Enable Linux kTLS AES-GCM-128/256 offload on an active ring slot.
fn set_keep_fd(h: i64, on: bool) -> bool = http_io::ior_set_keep_fd(h, on);
fn promote_recv(h: i64, slot: i64, gen: i64) -> bool = http_io::ior_promote_recv(h, slot, gen);
fn enable_ktls(h: i64, slot: i64, gen: i64, is_tx: bool,
               key: const u8[:], iv: const u8[:], salt: const u8[:], rec_seq: const u8[:]) -> bool =
    http_io::ior_enable_ktls(h, slot, gen, is_tx, key, iv, salt, rec_seq);
// Returns `0` on success, `-2` on Linux `<6.14` `-EBUSY` rekey, `-1` on error/unsupported.
fn enable_ktls_ex(h: i64, slot: i64, gen: i64, is_tx: bool,
                  key: const u8[:], iv: const u8[:], salt: const u8[:], rec_seq: const u8[:]) -> i64 =
    http_io::ior_enable_ktls_ex(h, slot, gen, is_tx, key, iv, salt, rec_seq);
fn send_tls_ctrl(h: i64, slot: i64, gen: i64, rec_type: i64, data: const u8[:]) -> bool =
    http_io::ior_send_tls_ctrl(h, slot, gen, rec_type, data);

fn adopt_listen(h: i64, listen_fd: i64) -> bool = http_io::ior_adopt_listen(h, listen_fd);
fn stop_accept(h: i64) -> bool = http_io::ior_stop_accept(h);
fn local_port(h: i64) -> i64 = http_io::ior_local_port(h);
fn wake_fd(h: i64) -> i64 = http_io::ior_wake_fd(h);
fn wake(h: i64) { http_io::ior_wake(h); }
fn register_file_slab(h: i64, n_bufs: i64, buf_bytes: i64) -> bool =
    http_io::ior_register_file_slab(h, n_bufs, buf_bytes);
fn set_skb_clamp(h: i64, rcvbuf: i64, sndbuf: i64) -> bool =
    http_io::ior_set_skb_clamp(h, rcvbuf, sndbuf);
fn set_tx_cap(h: i64, max_bytes: i64) -> bool =
    http_io::ior_set_tx_cap(h, max_bytes);
fn tx_pending(h: i64, slot: i64, gen: i64) -> i64 =
    http_io::ior_tx_pending(h, slot, gen);
fn tx_sp_queued(h: i64) -> i64 = http_io::ior_tx_sp_stats(h, 0);
fn tx_sp_fallbacks(h: i64) -> i64 = http_io::ior_tx_sp_stats(h, 1);
fn active_slots(h: i64) -> i64 = http_io::ior_active_slots(h);

// Non-atomic per-ring telemetry counters (owned strictly by the single polling worker: 0 atomics).
struct Stats {
    sqes_submitted:    i64 = 0,
    cqes_reaped:       i64 = 0,
    syscalls:          i64 = 0,
    tx_pool_hits:      i64 = 0,
    tx_heap_fallbacks: i64 = 0,
    enobufs:           i64 = 0,
}

fn stats(h: i64) -> Stats {
    var raw: u8[48] = [0; 48];
    if !http_io::ior_stats(h, raw[..]) { return Stats {}; }
    return Stats {
        sqes_submitted:    load_le64(raw[..], 0) as! i64,
        cqes_reaped:       load_le64(raw[..], 8) as! i64,
        syscalls:          load_le64(raw[..], 16) as! i64,
        tx_pool_hits:      load_le64(raw[..], 24) as! i64,
        tx_heap_fallbacks: load_le64(raw[..], 32) as! i64,
        enobufs:           load_le64(raw[..], 40) as! i64,
    };
}

pure fn stats_delta(a: const Stats&, b: const Stats&) -> Stats {
    return Stats {
        sqes_submitted:    if b.sqes_submitted >= a.sqes_submitted { b.sqes_submitted - a.sqes_submitted } else { 0 },
        cqes_reaped:       if b.cqes_reaped >= a.cqes_reaped { b.cqes_reaped - a.cqes_reaped } else { 0 },
        syscalls:          if b.syscalls >= a.syscalls { b.syscalls - a.syscalls } else { 0 },
        tx_pool_hits:      if b.tx_pool_hits >= a.tx_pool_hits { b.tx_pool_hits - a.tx_pool_hits } else { 0 },
        tx_heap_fallbacks: if b.tx_heap_fallbacks >= a.tx_heap_fallbacks { b.tx_heap_fallbacks - a.tx_heap_fallbacks } else { 0 },
        enobufs:           if b.enobufs >= a.enobufs { b.enobufs - a.enobufs } else { 0 },
    };
}

fn backend_name(h: i64) -> const u8[:] {
    return match http_io::ior_backend(h) {
        1 => "linux-iouring-proactor",
        2 => "windows-iocp",
        3 => "linux-epoll-proactor",
        _ => "posix-poll-proactor",
    };
}

fn submit_recv(h: i64, slot: i64, gen: i64) -> bool = http_io::ior_submit_recv(h, slot, gen);

// Phase 48B: Per-tenant `CreditWindow` + `DrrScheduler` recv admission (`0.0%` tax when `tenant_id == 0`).
// Returns `(submitted, paused_by_backpressure)`: when paused, the caller leaves `submit_recv` unarmed
// so the offending tenant's socket clamps at the kernel TCP window with 0 HoL blocking on victim tenants!
pure fn drr_should_pause_recv(tenant_id: u64, sched: const ilp::DrrScheduler&,
                              slot_credit: const ilp::CreditWindow&) -> bool {
    if ilp::drr_is_bypass(tenant_id) { return ilp::credit_avail(slot_credit) <= 0; }
    return ilp::drr_should_pause_socket(sched, tenant_id, slot_credit);
}

fn submit_recv_tenant(h: i64, slot: i64, gen: i64, tenant_id: u64,
                      sched: const ilp::DrrScheduler&, slot_credit: const ilp::CreditWindow&) -> bool, bool {
    if drr_should_pause_recv(tenant_id, sched, slot_credit) {
        return true, true;
    }
    return submit_recv(h, slot, gen), false;
}
fn submit_send(h: i64, slot: i64, gen: i64, data: const u8[:]) -> bool = http_io::ior_submit_send(h, slot, gen, data);
fn submit_send_recv(h: i64, slot: i64, gen: i64, data: const u8[:]) -> bool = http_io::ior_submit_send_recv(h, slot, gen, data);
fn submit_send_close(h: i64, slot: i64, gen: i64, data: const u8[:]) -> bool = http_io::ior_submit_send_close(h, slot, gen, data);

// Zero-copy SharedPage send: bumps atomic refcount once, hands `sp->ptr + off` directly to
// `IORING_OP_SEND` / `WSASend` (0 `memcpy`, 0 TX-pool/heap alloc), and decrements refcount on CQE completion.
trusted fn submit_send_shared_impl<T>(h: i64, slot: i64, gen: i64, sp: const SharedPage<T>&,
                                      off: i64, len: i64, after: i64) -> bool {
    let total = shared_bytes(sp);
    if off < 0 || len < 0 || off > total || len > total - off { return false; }
    if len == 0 {
        return http_io::ior_submit_send_shared(h, slot, gen, 0, 0, 0, 0, after);
    }
    let base = shared_ptr(sp);
    if base == 0 { return false; }
    let cloned = shared_clone(sp);
    let raw_h = shared_into_raw(cloned);
    if raw_h == 0 { return false; }
    return http_io::ior_submit_send_shared(h, slot, gen, raw_h, base + (off as! u64), len,
                                           shared_release_fn_ptr(), after);
}

trusted fn submit_send_shared<T>(h: i64, slot: i64, gen: i64, sp: const SharedPage<T>&,
                                 off: i64, len: i64) -> bool =
    submit_send_shared_impl(h, slot, gen, sp, off, len, 0);

trusted fn submit_send_shared_recv<T>(h: i64, slot: i64, gen: i64, sp: const SharedPage<T>&,
                                      off: i64, len: i64) -> bool =
    submit_send_shared_impl(h, slot, gen, sp, off, len, 1);

trusted fn submit_send_shared_close<T>(h: i64, slot: i64, gen: i64, sp: const SharedPage<T>&,
                                       off: i64, len: i64) -> bool =
    submit_send_shared_impl(h, slot, gen, sp, off, len, 2);
fn submit_close(h: i64, slot: i64, gen: i64) { http_io::ior_submit_close(h, slot, gen); }
fn file_open(path: const u8[:], direct: bool = true, create: bool = true) -> i64 =
    http_io::ior_file_open(path, direct, create);
// CP-203: Honest open returning `(fd, actual_direct)` so callers never assume `O_DIRECT` on buffered fallback!
fn file_open_ex(path: const u8[:], direct: bool = true, create: bool = true) -> i64, bool {
    let raw = http_io::ior_file_open_ex(path, direct, create);
    if raw < 0 { return -1, false; }
    let fd = raw & 0xFFFFFFFF;
    let is_direct = (((raw as! u64) >> 48) & 1) != 0;
    return fd, is_direct;
}
fn file_close(fd: i64) { http_io::ior_file_close(fd); }
fn submit_now(h: i64) -> bool = http_io::ior_submit_now(h);
fn register_file_fd(h: i64, fd: i64) -> bool = http_io::ior_register_file_fd(h, fd);
fn dir_fsync(dir_path: const u8[:]) -> bool = http_io::ior_dir_fsync(dir_path);
fn submit_file_read(h: i64, fd: i64, offset: i64, len: i64, tag: i64) -> bool =
    http_io::ior_submit_file_read(h, fd, offset, len, tag);
fn submit_file_write(h: i64, fd: i64, offset: i64, data: const u8[:], tag: i64) -> bool =
    http_io::ior_submit_file_write(h, fd, offset, data, tag);
fn submit_file_write_sync(h: i64, fd: i64, offset: i64, data: const u8[:], datasync: bool,
                          write_tag: i64, fsync_tag: i64) -> bool =
    http_io::ior_submit_file_write_sync(h, fd, offset, data, datasync, write_tag, fsync_tag);
fn submit_file_fsync(h: i64, fd: i64, datasync: bool, tag: i64) -> bool =
    http_io::ior_submit_file_fsync(h, fd, datasync, tag);
fn submit_timeout(h: i64, timeout_ms: i64, tag: i64) -> bool =
    http_io::ior_submit_timeout(h, timeout_ms, tag);

// Stage 53B (`53B-NT3`): Adaptive fused 1-pass 3-way `crc32q` + copy (`< 256 KiB` temporal / `>= 256 KiB` 64B-aligned NT + sfence).
fn copy_nt_crc32c(dst: u8[:], src: const u8[:], init_crc: u32 = 0) -> u32
    requires dst.len >= src.len
{
    return http_io::ior_copy_nt_crc32c(init_crc, dst, src);
}

fn submit(h: i64, op: Op) -> bool {
    return match op {
        .Recv(r)          => submit_recv(h, r.slot, r.gen),
        .Send(s)          => submit_send(h, s.slot, s.gen, s.data),
        .SendThenRecv(s)  => submit_send_recv(h, s.slot, s.gen, s.data),
        .SendThenClose(s) => submit_send_close(h, s.slot, s.gen, s.data),
        .Close(c)         => { submit_close(h, c.slot, c.gen); true },
        .FileRead(f)      => submit_file_read(h, f.fd, f.offset, f.len, f.tag),
        .FileWrite(f)     => submit_file_write(h, f.fd, f.offset, f.data, f.tag),
        .FileWriteSync(f) => submit_file_write_sync(h, f.fd, f.offset, f.data, f.datasync, f.write_tag, f.fsync_tag),
        .FileFsync(f)     => submit_file_fsync(h, f.fd, f.datasync, f.tag),
        .Timeout(t)       => submit_timeout(h, t.timeout_ms, t.tag),
    };
}

fn wait(h: i64, kinds: i64[>..]&, slots: i64[>..]&, gens: i64[>..]&,
        aux: i64[>..]&, lens: i64[>..]&, timeout_ms: i64 = 50) -> i64 {
    kinds.clear();
    slots.clear();
    gens.clear();
    aux.clear();
    lens.clear();
    return http_io::ior_wait(h, kinds, slots, gens, aux, lens, timeout_ms);
}
