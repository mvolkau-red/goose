// Phase 33A: Unified BlockIo (`DirectIoRing` + `SimBlockDev`), Deterministic Network (`SimNet`),
// and Skewed Clock (`SimClock`) for TigerBeetle VOPR & Jepsen-at-Home storage verification.
//
// Two swappable backends share the exact same sector-aligned `BlockIo` contract:
//   - `DirectIoRing`: Linux `io_uring` (`O_DIRECT` + `IORING_OP_READ`/`WRITE`/`FSYNC`/`FDATASYNC`)
//     and Windows overlapped `FILE_FLAG_NO_BUFFERING | FILE_FLAG_OVERLAPPED` on IOCP, plus
//     explicit parent-directory `dir_fsync`.
//   - `SimBlockDev`: Deterministic in-memory VOPR fault engine modeling write-cache reordering,
//     512 B sector-granular torn writes, silent bit-flips, Latent Sector Errors (`-EIO`),
//     misdirected writes, stale/phantom reads, gray slowness, vanished unfsynced file creation,
//     and exhaustive crash-at-every-write-boundary replay.
import std, os, sim, io_ring, ilp, time;

namespace storage_sim;

const SECTOR_SIZE: i64 = 512;
const PAGE_SIZE:   i64 = 4096;

enum IoStatus {
    Ok,
    Eio,
    Unaligned,
    OutOfBounds,
    Closed,
}

struct IoResult {
    status: IoStatus = IoStatus.Ok,
    bytes:  i64      = 0,
}

pure fn io_ok(r: IoResult) -> bool = match r.status {
    .Ok => true,
    _   => false,
};

// Castagnoli CRC32C (0x82F63B78) unified onto Tier A-Core hardware 3-way SSE4.2+PCLMULQDQ.
pure fn crc32c_chain(data: const u8[:], prev_crc: u32 = 0) -> u32 {
    return crc32c(data, prev_crc);
}

// ============================================================================
// 1. Production Backend: `DirectIoRing` (`io_ring` `O_DIRECT` / Win IOCP)
// ============================================================================

root struct DirectIoRing {
    ring_h:       i64      = -1,
    fd:           i64      = -1,
    align:        i64      = SECTOR_SIZE,
    max_io_bytes: i64      = 65536,
    batch_cap:    i64      = 64,
    direct:       bool     = true,
    next_tag:     i64      = 1,
    ev_kinds:     i64[>..] = [],
    ev_slots:     i64[>..] = [],
    ev_gens:      i64[>..] = [],
    ev_aux:       i64[>..] = [],
    ev_lens:      i64[>..] = [],
    // Stash for out-of-order CQEs received while waiting for a specific `(kind, tag)`.
    stash_kinds:  i64[>..] = [],
    stash_slots:  i64[>..] = [],
    stash_lens:   i64[>..] = [],
    stash_doffs:  i64[>..] = [],
    stash_dlens:  i64[>..] = [],
    stash_data:   u8[>..]  = [],
    // CP-203: 4 non-atomic per-ring I/O telemetry counters (owned by single ring thread).
    stat_writes:      i64  = 0,
    stat_write_bytes: i64  = 0,
    stat_fsyncs:      i64  = 0,
    stat_fsync_ns:    i64  = 0,
    // M2 fsyncgate fail-closed latch: once a write/fsync returns EIO, subsequent writes/fsyncs
    // fail closed with EIO until explicit recovery (`direct_reset_poison` / reopen) because Linux
    // clears page-cache writeback error flags after the first failed fsync.
    io_poisoned:      bool = false,
}

fn direct_reset_poison(d: DirectIoRing&) { d.io_poisoned = false; }

fn direct_reset_stats(d: DirectIoRing&) {
    d.stat_writes = 0;
    d.stat_write_bytes = 0;
    d.stat_fsyncs = 0;
    d.stat_fsync_ns = 0;
}

fn direct_stash_cqe(d: DirectIoRing&, k: i64, tg: i64, bid: i64, res: i64) {
    var doff: i64 = d.stash_data.len;
    var dlen: i64 = 0;
    if k == io_ring::EV_FILE_READ && bid >= 0 {
        let lease = io_ring::acquire_rx(d.ring_h, tg, bid, res);
        if res > 0 {
            dlen = io_ring::consume_into(lease, d.stash_data);
        } else {
            io_ring::release(lease);
        }
    }
    d.stash_kinds.push(k);
    d.stash_slots.push(tg);
    d.stash_lens.push(res);
    d.stash_doffs.push(doff);
    d.stash_dlens.push(dlen);
}

pure fn round_up_sector(n: i64) -> i64 {
    if n <= SECTOR_SIZE { return SECTOR_SIZE; }
    let max_safe: i64 = 9223372036854775296; // INT64_MAX rounded down to 512
    let clamped = if n > max_safe { max_safe } else { n };
    return ((clamped + SECTOR_SIZE - 1) / SECTOR_SIZE) * SECTOR_SIZE;
}

fn direct_close(d: DirectIoRing&) {
    d.io_poisoned = false;
    if d.ring_h >= 0 && d.fd >= 0 {
        let _ = io_ring::register_file_fd(d.ring_h, -1);
    }
    if d.fd >= 0 {
        io_ring::file_close(d.fd);
        d.fd = -1;
    }
    if d.ring_h >= 0 {
        io_ring::ring_free(d.ring_h);
        d.ring_h = -1;
    }
}

fn direct_open(d: DirectIoRing&, path: const u8[:], direct: bool = true,
               create: bool = true, max_io_bytes: i64 = 65536, align: i64 = SECTOR_SIZE) -> bool {
    direct_close(d);
    let clamped = if max_io_bytes < PAGE_SIZE { PAGE_SIZE } else if max_io_bytes > 262144 { 262144 } else { max_io_bytes };
    let buf_sz = ((clamped + 4095) / 4096) * 4096;
    // Keep network `rx_slab` minimal (16 x 4 KiB) because file I/O uses the dedicated 4 MiB `fslab`.
    let rh = io_ring::ring_new(64, 16, 4096);
    if rh < 0 { return false; }
    // Pre-register a >=4 MiB aligned slab (`64 x 64 KiB` or `>=4 MiB`) via `IORING_REGISTER_BUFFERS`!
    let slab_bufs: i64 = if buf_sz <= 65536 { 64 } else { (4194304 + buf_sz - 1) / buf_sz };
    let slab_ok = io_ring::register_file_slab(rh, slab_bufs, buf_sz);
    let fd, actual_direct = io_ring::file_open_ex(path, direct, create);
    if fd < 0 {
        io_ring::ring_free(rh);
        return false;
    }
    let _ = io_ring::register_file_fd(rh, fd);
    d.ring_h = rh;
    d.fd = fd;
    d.align = round_up_sector(align);
    d.max_io_bytes = if slab_ok { buf_sz } else { 4096 };
    d.batch_cap = if slab_ok { slab_bufs } else { 4 };
    d.direct = actual_direct;
    d.next_tag = 1;
    d.stash_kinds.clear();
    d.stash_slots.clear();
    d.stash_lens.clear();
    d.stash_doffs.clear();
    d.stash_dlens.clear();
    d.stash_data.clear();
    direct_reset_stats(d);
    return true;
}

fn direct_dir_fsync(dir_path: const u8[:]) -> bool = io_ring::dir_fsync(dir_path);

fn direct_aligned(d: const DirectIoRing&, offset: i64, len: i64) -> bool {
    if offset < 0 || len <= 0 { return false; }
    if !d.direct { return true; }
    return (offset % d.align) == 0 && (len % d.align) == 0;
}

fn direct_wait_tag(d: DirectIoRing&, want_kind: i64, want_tag: i64, out_buf: u8[>..]&, is_read: bool) -> IoResult {
    // 1. Check stashed out-of-order CQEs first so concurrent tags are NEVER dropped!
    for si in 0..d.stash_kinds.len {
        if d.stash_kinds[si] == want_kind && d.stash_slots[si] == want_tag {
            let res = d.stash_lens[si];
            let doff = d.stash_doffs[si];
            let dlen = d.stash_dlens[si];
            if is_read && res > 0 && dlen > 0 && doff >= 0 && doff + dlen <= d.stash_data.len {
                out_buf.append(d.stash_data[doff..doff + dlen]);
            }
            let last = d.stash_kinds.len - 1;
            if si < last {
                d.stash_kinds[si] = d.stash_kinds[last];
                d.stash_slots[si] = d.stash_slots[last];
                d.stash_lens[si] = d.stash_lens[last];
                d.stash_doffs[si] = d.stash_doffs[last];
                d.stash_dlens[si] = d.stash_dlens[last];
            }
            d.stash_kinds.pop();
            d.stash_slots.pop();
            d.stash_lens.pop();
            d.stash_doffs.pop();
            d.stash_dlens.pop();
            if d.stash_kinds.len == 0 {
                d.stash_data.clear();
            } else if d.stash_data.len > 1048576 {
                // Compact live stashed payloads so sustained out-of-order pipelining stays bounded!
                var new_data: u8[>..] = [];
                for k in 0..d.stash_kinds.len {
                    let ko = d.stash_doffs[k];
                    let kl = d.stash_dlens[k];
                    d.stash_doffs[k] = new_data.len;
                    if kl > 0 && ko >= 0 && ko + kl <= d.stash_data.len {
                        new_data.append(d.stash_data[ko..ko + kl]);
                    }
                }
                d.stash_data.clear();
                d.stash_data.append(new_data[..]);
            }
            if is_read {
                if res > 0 { return IoResult { status: IoStatus.Ok, bytes: dlen }; }
                if res == 0 { return IoResult { status: IoStatus.Ok, bytes: 0 }; }
                return IoResult { status: IoStatus.Eio, bytes: res };
            }
            if res < 0 { return IoResult { status: IoStatus.Eio, bytes: res }; }
            return IoResult { status: IoStatus.Ok, bytes: res };
        }
    }
    for _ in 0..1024 {
        let n = io_ring::wait(d.ring_h, d.ev_kinds, d.ev_slots, d.ev_gens, d.ev_aux, d.ev_lens, 5000);
        if n < 0 { break; }
        if n == 0 { continue; }
        var matched = false;
        var matched_res = IoResult { status: IoStatus.Eio, bytes: -1 };
        for i in 0..n {
            let k = d.ev_kinds[i];
            let tg = d.ev_slots[i];
            let bid = d.ev_aux[i];
            let res = d.ev_lens[i];
            if !matched && k == want_kind && tg == want_tag {
                matched = true;
                if is_read {
                    if res > 0 && bid >= 0 {
                        let lease = io_ring::acquire_rx(d.ring_h, tg, bid, res);
                        let got = io_ring::consume_into(lease, out_buf);
                        matched_res = IoResult { status: IoStatus.Ok, bytes: got };
                    } else if res == 0 {
                        matched_res = IoResult { status: IoStatus.Ok, bytes: 0 };
                    } else {
                        matched_res = IoResult { status: IoStatus.Eio, bytes: res };
                    }
                } else {
                    if res < 0 { matched_res = IoResult { status: IoStatus.Eio, bytes: res }; }
                    else { matched_res = IoResult { status: IoStatus.Ok, bytes: res }; }
                }
                continue;
            }
            // Stash non-matching CQE (copying read payload out before releasing ring buffer) instead of dropping!
            direct_stash_cqe(d, k, tg, bid, res);
        }
        if matched { return matched_res; }
    }
    return IoResult { status: IoStatus.Eio, bytes: -1 };
}

fn direct_read_block(d: DirectIoRing&, offset: i64, len: i64, out: u8[>..]&) -> IoResult {
    if d.ring_h < 0 || d.fd < 0 { return IoResult { status: IoStatus.Closed, bytes: 0 }; }
    if !direct_aligned(d, offset, len) { return IoResult { status: IoStatus.Unaligned, bytes: 0 }; }
    out.clear();
    var total: i64 = 0;
    while total < len {
        let rem = len - total;
        let chunk = if rem > d.max_io_bytes { d.max_io_bytes } else { rem };
        let tag = d.next_tag;
        d.next_tag += 1;
        if !io_ring::submit_file_read(d.ring_h, d.fd, offset + total, chunk, tag) {
            return IoResult { status: IoStatus.Eio, bytes: -1 };
        }
        let r = direct_wait_tag(d, io_ring::EV_FILE_READ, tag, out, true);
        if !io_ok(r) { return r; }
        if r.bytes == 0 { break; }
        total += r.bytes;
        if d.direct && (r.bytes % d.align) != 0 { break; }
    }
    return IoResult { status: IoStatus.Ok, bytes: total };
}

fn direct_write_block(d: DirectIoRing&, offset: i64, data: const u8[:]) -> IoResult {
    if d.ring_h < 0 || d.fd < 0 { return IoResult { status: IoStatus.Closed, bytes: 0 }; }
    if d.io_poisoned { return IoResult { status: IoStatus.Eio, bytes: -1 }; }
    if !direct_aligned(d, offset, data.len) { return IoResult { status: IoStatus.Unaligned, bytes: 0 }; }
    var dummy: u8[>..] = [];
    var total: i64 = 0;
    while total < data.len {
        let rem = data.len - total;
        let chunk = if rem > d.max_io_bytes { d.max_io_bytes } else { rem };
        let tag = d.next_tag;
        d.next_tag += 1;
        if !io_ring::submit_file_write(d.ring_h, d.fd, offset + total, data[total..total + chunk], tag) {
            d.io_poisoned = true;
            return IoResult { status: IoStatus.Eio, bytes: -1 };
        }
        let r = direct_wait_tag(d, io_ring::EV_FILE_WRITE, tag, dummy, false);
        if !io_ok(r) || r.bytes <= 0 {
            d.io_poisoned = true;
            return IoResult { status: IoStatus.Eio, bytes: if r.bytes < 0 { r.bytes } else { -1 } };
        }
        total += r.bytes;
        d.stat_writes += 1;
    }
    d.stat_write_bytes += total;
    return IoResult { status: IoStatus.Ok, bytes: total };
}

fn direct_fsync(d: DirectIoRing&, datasync: bool = true) -> IoResult {
    if d.ring_h < 0 || d.fd < 0 { return IoResult { status: IoStatus.Closed, bytes: 0 }; }
    if d.io_poisoned { return IoResult { status: IoStatus.Eio, bytes: -1 }; }
    let tag = d.next_tag;
    d.next_tag += 1;
    let t0 = clock_ns();
    if !io_ring::submit_file_fsync(d.ring_h, d.fd, datasync, tag) {
        d.io_poisoned = true;
        return IoResult { status: IoStatus.Eio, bytes: -1 };
    }
    var dummy: u8[>..] = [];
    let r = direct_wait_tag(d, io_ring::EV_FILE_FSYNC, tag, dummy, false);
    if io_ok(r) {
        d.stat_fsyncs += 1;
        let dt = clock_ns() - t0;
        if dt > 0 { d.stat_fsync_ns += dt; }
    } else if r.status == IoStatus.Eio {
        d.io_poisoned = true;
    }
    return r;
}

// Linked single-syscall `WRITE_FIXED -> FDATASYNC` for `<= d.max_io_bytes` aligned blocks (Linux `IOSQE_IO_LINK`).
fn direct_write_sync(d: DirectIoRing&, offset: i64, data: const u8[:], datasync: bool = true) -> IoResult {
    if d.ring_h < 0 || d.fd < 0 { return IoResult { status: IoStatus.Closed, bytes: 0 }; }
    if d.io_poisoned { return IoResult { status: IoStatus.Eio, bytes: -1 }; }
    if !direct_aligned(d, offset, data.len) { return IoResult { status: IoStatus.Unaligned, bytes: 0 }; }
    if data.len > d.max_io_bytes {
        // Stage 39A: Pipeline 1-4 MiB multi-page WAL writes across zero-alloc stack waves + 1 `fsync`!
        let step = if d.align > 0 && d.max_io_bytes >= d.align {
            (d.max_io_bytes / d.align) * d.align
        } else {
            d.max_io_bytes
        };
        if step <= 0 || offset < 0 || data.len > 9223372036854775807 - offset {
            return IoResult { status: IoStatus.Unaligned, bytes: 0 };
        }
        let wave_cap = if d.batch_cap > 0 && d.batch_cap < 64 { d.batch_cap } else { 64 };
        var offs: i64[64] = [0; 64];
        var doffs: i64[64] = [0; 64];
        var lens: i64[64] = [0; 64];
        var pos: i64 = 0;
        var total_bytes: i64 = 0;
        while pos < data.len {
            var cnt: i64 = 0;
            while pos < data.len && cnt < wave_cap {
                let rem = data.len - pos;
                let chunk = if rem > step { step } else { rem };
                offs[cnt] = offset + pos;
                doffs[cnt] = pos;
                lens[cnt] = chunk;
                pos += chunk;
                cnt += 1;
            }
            let wr = direct_write_batch(d, offs[..cnt], data, doffs[..cnt], lens[..cnt]);
            if !io_ok(wr) { return wr; }
            total_bytes += wr.bytes;
        }
        let fr = direct_fsync(d, datasync);
        if !io_ok(fr) { return fr; }
        return IoResult { status: IoStatus.Ok, bytes: total_bytes };
    }
    let wtag = d.next_tag;
    let ftag = d.next_tag + 1;
    d.next_tag += 2;
    let t_fs0 = clock_ns();
    if !io_ring::submit_file_write_sync(d.ring_h, d.fd, offset, data, datasync, wtag, ftag) {
        d.io_poisoned = true;
        return IoResult { status: IoStatus.Eio, bytes: -1 };
    }
    var dummy: u8[>..] = [];
    let wr = direct_wait_tag(d, io_ring::EV_FILE_WRITE, wtag, dummy, false);
    let fr = direct_wait_tag(d, io_ring::EV_FILE_FSYNC, ftag, dummy, false);
    if !io_ok(wr) || wr.bytes != data.len || !io_ok(fr) {
        d.io_poisoned = true;
        return IoResult { status: IoStatus.Eio, bytes: -1 };
    }
    d.stat_writes += 1;
    d.stat_write_bytes += wr.bytes;
    d.stat_fsyncs += 1;
    let dt_fs = clock_ns() - t_fs0;
    if dt_fs > 0 { d.stat_fsync_ns += dt_fs; }
    return IoResult { status: IoStatus.Ok, bytes: wr.bytes };
}

// Stage 43B / CP-203: True CPU/IO overlapped write+sync — submits async write+fsync SQEs into `io_ring`
// AND kicks the kernel via non-blocking `io_ring::submit_now` BEFORE running `F()` on CPU so NVMe DMA +
// `fdatasync` execute concurrently (`1.47x` speedup vs serial)!
fn direct_write_sync_overlap<F>(d: DirectIoRing&, offset: i64, data: const u8[:], datasync: bool = true) -> IoResult {
    if d.ring_h < 0 || d.fd < 0 { return IoResult { status: IoStatus.Closed, bytes: 0 }; }
    if d.io_poisoned { return IoResult { status: IoStatus.Eio, bytes: -1 }; }
    if !direct_aligned(d, offset, data.len) { return IoResult { status: IoStatus.Unaligned, bytes: 0 }; }
    if data.len > d.max_io_bytes {
        let step = if d.align > 0 && d.max_io_bytes >= d.align {
            (d.max_io_bytes / d.align) * d.align
        } else {
            d.max_io_bytes
        };
        if step <= 0 || offset < 0 || data.len > 9223372036854775807 - offset {
            return IoResult { status: IoStatus.Unaligned, bytes: 0 };
        }
        let wave_cap = if d.batch_cap > 0 && d.batch_cap < 64 { d.batch_cap } else { 64 };
        var offs: i64[64] = [0; 64];
        var doffs: i64[64] = [0; 64];
        var lens: i64[64] = [0; 64];
        var pos: i64 = 0;
        var total_bytes: i64 = 0;
        while pos < data.len {
            var cnt: i64 = 0;
            while pos < data.len && cnt < wave_cap {
                let rem = data.len - pos;
                let chunk = if rem > step { step } else { rem };
                offs[cnt] = offset + pos;
                doffs[cnt] = pos;
                lens[cnt] = chunk;
                pos += chunk;
                cnt += 1;
            }
            let wr = direct_write_batch(d, offs[..cnt], data, doffs[..cnt], lens[..cnt]);
            if !io_ok(wr) { return wr; }
            total_bytes += wr.bytes;
        }
        let ftag = d.next_tag;
        d.next_tag += 1;
        let t_fs0 = clock_ns();
        if !io_ring::submit_file_fsync(d.ring_h, d.fd, datasync, ftag) {
            d.io_poisoned = true;
            return IoResult { status: IoStatus.Eio, bytes: -1 };
        }
        let _ = io_ring::submit_now(d.ring_h);
        F();
        var dummy: u8[>..] = [];
        let fr = direct_wait_tag(d, io_ring::EV_FILE_FSYNC, ftag, dummy, false);
        if !io_ok(fr) { d.io_poisoned = true; return fr; }
        d.stat_fsyncs += 1;
        let dt_fs = clock_ns() - t_fs0;
        if dt_fs > 0 { d.stat_fsync_ns += dt_fs; }
        return IoResult { status: IoStatus.Ok, bytes: total_bytes };
    }
    let wtag = d.next_tag;
    let ftag = d.next_tag + 1;
    d.next_tag += 2;
    let t_fs0 = clock_ns();
    if !io_ring::submit_file_write_sync(d.ring_h, d.fd, offset, data, datasync, wtag, ftag) {
        d.io_poisoned = true;
        return IoResult { status: IoStatus.Eio, bytes: -1 };
    }
    let _ = io_ring::submit_now(d.ring_h);
    F();
    var dummy: u8[>..] = [];
    let wr = direct_wait_tag(d, io_ring::EV_FILE_WRITE, wtag, dummy, false);
    let fr = direct_wait_tag(d, io_ring::EV_FILE_FSYNC, ftag, dummy, false);
    if !io_ok(wr) || wr.bytes != data.len || !io_ok(fr) {
        d.io_poisoned = true;
        return IoResult { status: IoStatus.Eio, bytes: -1 };
    }
    d.stat_writes += 1;
    d.stat_write_bytes += wr.bytes;
    d.stat_fsyncs += 1;
    let dt_fs = clock_ns() - t_fs0;
    if dt_fs > 0 { d.stat_fsync_ns += dt_fs; }
    return IoResult { status: IoStatus.Ok, bytes: wr.bytes };
}

// Multi-SQE pipelined batch write: submits up to `d.batch_cap` sector-aligned writes into `io_ring`
// before reaping all completions in a single batch (`IORING_OP_WRITE_FIXED` on Linux!).
// Fails closed (`IoStatus.Eio`) on any short write so truncated blocks can never silently succeed.
fn direct_write_batch(d: DirectIoRing&, offsets: const i64[:], data: const u8[:],
                      data_offs: const i64[:], lens: const i64[:]) -> IoResult {
    if d.ring_h < 0 || d.fd < 0 { return IoResult { status: IoStatus.Closed, bytes: 0 }; }
    if d.io_poisoned { return IoResult { status: IoStatus.Eio, bytes: -1 }; }
    let n = offsets.len;
    if data_offs.len != n || lens.len != n { return IoResult { status: IoStatus.Eio, bytes: -1 }; }
    if n == 0 { return IoResult { status: IoStatus.Ok, bytes: 0 }; }
    for i in 0..n {
        if !direct_aligned(d, offsets[i], lens[i]) || lens[i] > d.max_io_bytes {
            return IoResult { status: IoStatus.Unaligned, bytes: 0 };
        }
        if data_offs[i] < 0 || data_offs[i] > data.len || lens[i] > data.len - data_offs[i] {
            return IoResult { status: IoStatus.OutOfBounds, bytes: 0 };
        }
    }
    let cap = if d.batch_cap > 0 { d.batch_cap } else { 1 };
    var total: i64 = 0;
    var base: i64 = 0;
    while base < n {
        let batch = if n - base > cap { cap } else { n - base };
        let t0 = d.next_tag;
        var submitted: i64 = 0;
        for j in 0..batch {
            let idx = base + j;
            let tg = d.next_tag;
            d.next_tag += 1;
            if !io_ring::submit_file_write(d.ring_h, d.fd, offsets[idx], data[data_offs[idx]..data_offs[idx] + lens[idx]], tg) {
                break;
            }
            submitted += 1;
        }
        var done: i64 = 0;
        var any_err = false;
        for _ in 0..1024 {
            if done >= submitted { break; }
            let evs = io_ring::wait(d.ring_h, d.ev_kinds, d.ev_slots, d.ev_gens, d.ev_aux, d.ev_lens, 5000);
            if evs < 0 { any_err = true; break; }
            for k in 0..evs {
                if d.ev_kinds[k] == io_ring::EV_FILE_WRITE && d.ev_slots[k] >= t0 && d.ev_slots[k] < t0 + submitted {
                    let idx = base + (d.ev_slots[k] - t0);
                    let res = d.ev_lens[k];
                    if res != lens[idx] { any_err = true; } else { total += res; }
                    done += 1;
                } else {
                    direct_stash_cqe(d, d.ev_kinds[k], d.ev_slots[k], d.ev_aux[k], d.ev_lens[k]);
                }
            }
        }
        if submitted < batch || done < submitted || any_err {
            d.io_poisoned = true;
            return IoResult { status: IoStatus.Eio, bytes: -1 };
        }
        d.stat_writes += submitted;
        base += batch;
    }
    d.stat_write_bytes += total;
    return IoResult { status: IoStatus.Ok, bytes: total };
}

// Multi-SQE pipelined batch read: automatically splits spans `> d.max_io_bytes` into
// `<= d.max_io_bytes` sub-reads, submits up to `d.batch_cap` SQEs in flight into `io_ring`
// (`IORING_OP_READ_FIXED` on Linux!), and writes each result into `out` at its exact slot offset.
// Fails closed (`IoStatus.Eio` + `out.clear()`) on any short/EOF read so callers never observe
// silently zero-padded pages.
fn direct_read_batch(d: DirectIoRing&, offsets: const i64[:], lens: const i64[:], out: u8[>..]&) -> IoResult {
    if d.ring_h < 0 || d.fd < 0 { return IoResult { status: IoStatus.Closed, bytes: 0 }; }
    out.clear();
    let n = offsets.len;
    if lens.len != n { return IoResult { status: IoStatus.Eio, bytes: -1 }; }
    if n == 0 { return IoResult { status: IoStatus.Ok, bytes: 0 }; }
    let step = if d.direct {
        if d.align <= 0 { return IoResult { status: IoStatus.Unaligned, bytes: 0 }; }
        (d.max_io_bytes / d.align) * d.align
    } else {
        d.max_io_bytes
    };
    if step <= 0 { return IoResult { status: IoStatus.Unaligned, bytes: 0 }; }
    var sub_f_offs: i64[>..] = [];
    var sub_d_offs: i64[>..] = [];
    var sub_lens:   i64[>..] = [];
    var total_need: i64 = 0;
    for i in 0..n {
        if !direct_aligned(d, offsets[i], lens[i]) {
            return IoResult { status: IoStatus.Unaligned, bytes: 0 };
        }
        let len_i = lens[i];
        if len_i > 9223372036854775807 - offsets[i] || len_i > 9223372036854775807 - total_need {
            return IoResult { status: IoStatus.OutOfBounds, bytes: 0 };
        }
        var done_i: i64 = 0;
        while done_i < len_i {
            let rem = len_i - done_i;
            let chunk = if rem > step { step } else { rem };
            sub_f_offs.push(offsets[i] + done_i);
            sub_d_offs.push(total_need);
            sub_lens.push(chunk);
            total_need += chunk;
            done_i += chunk;
        }
    }
    out.resize(total_need, 0);
    let sub_n = sub_lens.len;
    let cap = if d.batch_cap > 0 { d.batch_cap } else { 1 };
    var total_got: i64 = 0;
    var base: i64 = 0;
    while base < sub_n {
        let batch = if sub_n - base > cap { cap } else { sub_n - base };
        let t0 = d.next_tag;
        var submitted: i64 = 0;
        for j in 0..batch {
            let idx = base + j;
            let tg = d.next_tag;
            d.next_tag += 1;
            if !io_ring::submit_file_read(d.ring_h, d.fd, sub_f_offs[idx], sub_lens[idx], tg) {
                break;
            }
            submitted += 1;
        }
        var done: i64 = 0;
        var any_err = false;
        for _ in 0..1024 {
            if done >= submitted { break; }
            let evs = io_ring::wait(d.ring_h, d.ev_kinds, d.ev_slots, d.ev_gens, d.ev_aux, d.ev_lens, 5000);
            if evs < 0 { any_err = true; break; }
            for k in 0..evs {
                if d.ev_kinds[k] == io_ring::EV_FILE_READ && d.ev_slots[k] >= t0 && d.ev_slots[k] < t0 + submitted {
                    let rel = d.ev_slots[k] - t0;
                    let idx = base + rel;
                    let bid = d.ev_aux[k];
                    let res = d.ev_lens[k];
                    if res > 0 && bid >= 0 {
                        // `53C-IO-READ-PIPELINE`: 1-copy direct from registered `fslab` via `rx_view` (no intermediate `scratch`!).
                        let lease = io_ring::acquire_rx(d.ring_h, d.ev_slots[k], bid, res);
                        let view = io_ring::rx_view(lease);
                        if view.len != sub_lens[idx] {
                            any_err = true;
                        } else {
                            let dst_off = sub_d_offs[idx];
                            out[dst_off..dst_off + view.len].copy_from(view);
                            total_got += view.len;
                        }
                        io_ring::release(lease);
                    } else {
                        if bid >= 0 {
                            let lease = io_ring::acquire_rx(d.ring_h, d.ev_slots[k], bid, res);
                            io_ring::release(lease);
                        }
                        any_err = true;
                    }
                    done += 1;
                } else {
                    direct_stash_cqe(d, d.ev_kinds[k], d.ev_slots[k], d.ev_aux[k], d.ev_lens[k]);
                }
            }
        }
        if submitted < batch || done < submitted || any_err {
            out.clear();
            return IoResult { status: IoStatus.Eio, bytes: -1 };
        }
        base += batch;
    }
    return IoResult { status: IoStatus.Ok, bytes: total_got };
}

fn direct_pipe_submit(d: DirectIoRing&, t0: i64, sub_f_offs: const i64[:], sub_lens: const i64[:],
                      assigned_sub_end: i64, cap: i64, next_sub: i64&, inflight_sqes: i64&) -> bool {
    var pushed: i64 = 0;
    while next_sub < assigned_sub_end && inflight_sqes < cap {
        let tg = t0 + next_sub;
        if !io_ring::submit_file_read(d.ring_h, d.fd, sub_f_offs[next_sub], sub_lens[next_sub], tg) {
            if pushed > 0 { let _ = io_ring::submit_now(d.ring_h); }
            return false;
        }
        next_sub += 1;
        inflight_sqes += 1;
        pushed += 1;
    }
    if pushed > 0 { let _ = io_ring::submit_now(d.ring_h); }
    return true;
}

// Reaps any matching `[t0, t0 + next_sub)` CQEs that a re-entrant callback `F` stashed into `d.stash_*`.
fn direct_pipe_reap_stash(d: DirectIoRing&, t0: i64, next_sub: i64, eff_qd: i64, stride: i64,
                          sub_item: const i64[:], sub_d_offs: const i64[:], sub_lens: const i64[:],
                          ring_buf: u8[>..]&, slot_rem: i64[8]&, slot_err: bool[8]&,
                          inflight_sqes: i64&, copy_data: bool) {
    if d.stash_kinds.len == 0 { return; }
    var keep: i64 = 0;
    for i in 0..d.stash_kinds.len {
        let tg = d.stash_slots[i];
        if d.stash_kinds[i] == io_ring::EV_FILE_READ && tg >= t0 && tg < t0 + next_sub {
            if copy_data {
                let sidx = tg - t0;
                let sl = sub_item[sidx] % eff_qd;
                let res = d.stash_lens[i];
                let dlen = d.stash_dlens[i];
                let doff = d.stash_doffs[i];
                if res > 0 && dlen == sub_lens[sidx] && doff + dlen <= d.stash_data.len {
                    let dst = sl * stride + sub_d_offs[sidx];
                    ring_buf[dst..dst + dlen].copy_from(d.stash_data[doff..doff + dlen]);
                } else {
                    slot_err[sl] = true;
                }
                slot_rem[sl] -= 1;
            }
            inflight_sqes -= 1;
        } else {
            if keep != i {
                d.stash_kinds[keep] = d.stash_kinds[i];
                d.stash_slots[keep] = d.stash_slots[i];
                d.stash_lens[keep]  = d.stash_lens[i];
                d.stash_doffs[keep] = d.stash_doffs[i];
                d.stash_dlens[keep] = d.stash_dlens[i];
            }
            keep += 1;
        }
    }
    if keep < d.stash_kinds.len {
        d.stash_kinds.resize(keep, 0);
        d.stash_slots.resize(keep, 0);
        d.stash_lens.resize(keep, 0);
        d.stash_doffs.resize(keep, 0);
        d.stash_dlens.resize(keep, 0);
        if keep == 0 { d.stash_data.clear(); }
    }
}

// `53C-IO-READ-PIPELINE`: QD=4 Cold NVMe Async Read Pipeline over `DirectIoRing`'s registered DMA `fslab`.
// Pre-reserves monotonic tags (callback-reentrant safe + checks `d.stash_*`), submits up to `qd` items ahead
// (clamped to `1..min(n, min(d.batch_cap, 8))` and `inflight_sqes <= d.batch_cap`), kicks `io_ring::submit_now`
// BEFORE invoking `F(idx, data) -> bool` for true NVMe-DMA/CPU overlap, delivers items strictly in order `0..n-1`
// (deferring per-slot errors to item delivery for exact `SimBlockDev` early-stop parity), supports multi-chunk
// spans `> d.max_io_bytes`, and always drains all in-flight SQEs/fslab leases on early stop or error!
fn direct_read_pipeline<F>(d: DirectIoRing&, offsets: const i64[:], lens: const i64[:],
                           qd: i64 = 4) -> IoResult {
    if d.ring_h < 0 || d.fd < 0 { return IoResult { status: IoStatus.Closed, bytes: 0 }; }
    let n = offsets.len;
    if lens.len != n { return IoResult { status: IoStatus.Eio, bytes: -1 }; }
    if n == 0 { return IoResult { status: IoStatus.Ok, bytes: 0 }; }
    let step = if d.direct {
        if d.align <= 0 { return IoResult { status: IoStatus.Unaligned, bytes: 0 }; }
        (d.max_io_bytes / d.align) * d.align
    } else {
        d.max_io_bytes
    };
    if step <= 0 { return IoResult { status: IoStatus.Unaligned, bytes: 0 }; }

    var item_sub_end: i64[>..] = [];
    var item_sub_cnt: i64[>..] = [];
    var sub_f_offs:   i64[>..] = [];
    var sub_d_offs:   i64[>..] = [];
    var sub_lens:     i64[>..] = [];
    var sub_item:     i64[>..] = [];
    var max_item_len: i64 = 0;
    for i in 0..n {
        if !direct_aligned(d, offsets[i], lens[i]) {
            return IoResult { status: IoStatus.Unaligned, bytes: 0 };
        }
        let len_i = lens[i];
        if len_i > 9223372036854775807 - offsets[i] {
            return IoResult { status: IoStatus.OutOfBounds, bytes: 0 };
        }
        if len_i > max_item_len { max_item_len = len_i; }
        let s0 = sub_lens.len;
        var done_i: i64 = 0;
        while done_i < len_i {
            let rem = len_i - done_i;
            let chunk = if rem > step { step } else { rem };
            sub_f_offs.push(offsets[i] + done_i);
            sub_d_offs.push(done_i);
            sub_lens.push(chunk);
            sub_item.push(i);
            done_i += chunk;
        }
        item_sub_cnt.push(sub_lens.len - s0);
        item_sub_end.push(sub_lens.len);
    }
    if sub_lens.len > 9223372036854775807 - d.next_tag {
        return IoResult { status: IoStatus.OutOfBounds, bytes: 0 };
    }

    let cap = if d.batch_cap > 0 { d.batch_cap } else { 1 };
    let eff_qd = clamp(qd, 1, min(n, min(cap, 8)));
    let stride = if max_item_len > 0 { max_item_len } else { 1 };
    if stride > 9223372036854775807 / eff_qd {
        return IoResult { status: IoStatus.OutOfBounds, bytes: 0 };
    }
    var ring_buf: u8[>..] = [];
    ring_buf.resize(eff_qd * stride, 0);
    var slot_rem: i64[8]  = [0; 8];
    var slot_err: bool[8] = [false; 8];

    // Pre-reserve exact tag range `[t0, t0 + sub_lens.len)` so re-entrant I/O in `F` never collides!
    let t0 = d.next_tag;
    d.next_tag += sub_lens.len;
    var next_item: i64 = 0;
    var deliver_item: i64 = 0;
    var assigned_sub_end: i64 = 0;
    var next_sub: i64 = 0;
    var inflight_sqes: i64 = 0;
    var total_bytes: i64 = 0;
    var any_err = false;
    var stopped = false;

    while deliver_item < n && !any_err && !stopped {
        while next_item < n && (next_item - deliver_item) < eff_qd {
            let sl = next_item % eff_qd;
            slot_rem[sl] = item_sub_cnt[next_item];
            slot_err[sl] = false;
            assigned_sub_end = item_sub_end[next_item];
            next_item += 1;
        }
        if !direct_pipe_submit(d, t0, sub_f_offs[..], sub_lens[..], assigned_sub_end, cap, next_sub, inflight_sqes) {
            any_err = true;
            break;
        }

        let head_sl = deliver_item % eff_qd;
        while slot_rem[head_sl] > 0 && !any_err && !slot_err[head_sl] {
            direct_pipe_reap_stash(d, t0, next_sub, eff_qd, stride, sub_item[..], sub_d_offs[..],
                                   sub_lens[..], ring_buf, slot_rem, slot_err, inflight_sqes, true);
            if slot_rem[head_sl] <= 0 || slot_err[head_sl] { break; }
            if next_sub < assigned_sub_end && inflight_sqes < cap {
                if !direct_pipe_submit(d, t0, sub_f_offs[..], sub_lens[..], assigned_sub_end, cap, next_sub, inflight_sqes) {
                    any_err = true;
                    break;
                }
            }
            if inflight_sqes <= 0 { any_err = true; break; }
            let evs = io_ring::wait(d.ring_h, d.ev_kinds, d.ev_slots, d.ev_gens, d.ev_aux, d.ev_lens, 5000);
            if evs <= 0 { any_err = true; break; }
            for k in 0..evs {
                if d.ev_kinds[k] == io_ring::EV_FILE_READ && d.ev_slots[k] >= t0 && d.ev_slots[k] < t0 + next_sub {
                    let sidx = d.ev_slots[k] - t0;
                    let sl = sub_item[sidx] % eff_qd;
                    let bid = d.ev_aux[k];
                    let res = d.ev_lens[k];
                    if res > 0 && bid >= 0 {
                        let lease = io_ring::acquire_rx(d.ring_h, d.ev_slots[k], bid, res);
                        let view = io_ring::rx_view(lease);
                        if view.len != sub_lens[sidx] {
                            slot_err[sl] = true;
                        } else {
                            let dst = sl * stride + sub_d_offs[sidx];
                            ring_buf[dst..dst + view.len].copy_from(view);
                        }
                        io_ring::release(lease);
                    } else {
                        if bid >= 0 {
                            let lease = io_ring::acquire_rx(d.ring_h, d.ev_slots[k], bid, res);
                            io_ring::release(lease);
                        }
                        slot_err[sl] = true;
                    }
                    slot_rem[sl] -= 1;
                    inflight_sqes -= 1;
                } else {
                    direct_stash_cqe(d, d.ev_kinds[k], d.ev_slots[k], d.ev_aux[k], d.ev_lens[k]);
                }
            }
        }
        if any_err || slot_err[head_sl] { any_err = true; break; }

        // Top up any pending sub-chunks & kick `submit_now` (if pushed > 0) BEFORE invoking `F`!
        if !direct_pipe_submit(d, t0, sub_f_offs[..], sub_lens[..], assigned_sub_end, cap, next_sub, inflight_sqes) {
            any_err = true;
            break;
        }

        let base_off = head_sl * stride;
        let len_h = lens[deliver_item];
        let keep_going = F(deliver_item, ring_buf[base_off..base_off + len_h]);
        total_bytes += len_h;
        deliver_item += 1;
        if !keep_going { stopped = true; break; }
    }

    // Mandatory fail-safe drain: reap every already-submitted CQE (including stashed ones!) & release fslab leases!
    direct_pipe_reap_stash(d, t0, next_sub, eff_qd, stride, sub_item[..], sub_d_offs[..],
                           sub_lens[..], ring_buf, slot_rem, slot_err, inflight_sqes, false);
    var drain_iters: i64 = 0;
    while inflight_sqes > 0 && drain_iters < 1024 {
        drain_iters += 1;
        let evs = io_ring::wait(d.ring_h, d.ev_kinds, d.ev_slots, d.ev_gens, d.ev_aux, d.ev_lens, 5000);
        if evs <= 0 { any_err = true; break; }
        for k in 0..evs {
            if d.ev_kinds[k] == io_ring::EV_FILE_READ && d.ev_slots[k] >= t0 && d.ev_slots[k] < t0 + next_sub {
                let bid = d.ev_aux[k];
                let res = d.ev_lens[k];
                if bid >= 0 {
                    let lease = io_ring::acquire_rx(d.ring_h, d.ev_slots[k], bid, res);
                    io_ring::release(lease);
                }
                inflight_sqes -= 1;
            } else {
                direct_stash_cqe(d, d.ev_kinds[k], d.ev_slots[k], d.ev_aux[k], d.ev_lens[k]);
            }
        }
    }
    if any_err || inflight_sqes > 0 {
        return IoResult { status: IoStatus.Eio, bytes: -1 };
    }
    return IoResult { status: IoStatus.Ok, bytes: total_bytes };
}

// Phase 48B: Per-Tenant Weighted DRR NVMe read wave over `DirectIoRing`.
// Fast-paths directly to `direct_read_batch` with `0.0%` scheduler tax when all `tenant_ids[i] == 0`.
// Records per-request completion latency (from wave start, capturing queueing delay!) in `lat_ns_out`.
fn direct_read_wave_drr(d: DirectIoRing&, tenant_ids: const u64[:],
                        offsets: const i64[:], lens: const i64[:],
                        sched: ilp::DrrScheduler&,
                        out_buf: u8[>..]&, out_starts: i64[>..]&,
                        out_order: i64[>..]&, lat_ns_out: i64[>..]&) -> IoResult {
    out_buf.clear();
    out_starts.clear();
    out_order.clear();
    lat_ns_out.clear();
    let n = offsets.len;
    if tenant_ids.len != n || lens.len != n {
        return IoResult { status: IoStatus.Eio, bytes: -1 };
    }
    if n == 0 { return IoResult { status: IoStatus.Ok, bytes: 0 }; }

    var any_mt = false;
    for i in 0..n {
        if tenant_ids[i] != 0 { any_mt = true; break; }
    }
    let clk = time::system_clock();
    let t0 = time::clock_mono(clk);
    if !any_mt {
        let r = direct_read_batch(d, offsets, lens, out_buf);
        if !io_ok(r) { return r; }
        let dt = time::mono_diff(time::clock_mono(clk), t0).ns;
        var pos: i64 = 0;
        for i in 0..n {
            out_starts.push(pos);
            pos += lens[i];
            out_order.push(i);
            lat_ns_out.push(dt);
        }
        return r;
    }

    if !ilp::drr_order_wave(sched, tenant_ids, lens, out_order) {
        return IoResult { status: IoStatus.Eio, bytes: -1 };
    }
    out_starts.resize(n, 0);
    lat_ns_out.resize(n, 0);
    // Pipelined `direct_read_batch` slices in DRR priority order (fixes QD=64 -> QD=1 collapse!).
    let wave_sz = clamp(d.batch_cap, 1, 64);
    var b_offs: i64[>..] = [];
    var b_lens: i64[>..] = [];
    var b_buf:  u8[>..]  = [];
    var total_bytes: i64 = 0;
    var step: i64 = 0;
    while step < out_order.len {
        let take = min(wave_sz, out_order.len - step);
        b_offs.clear();
        b_lens.clear();
        for k in 0..take {
            let idx = out_order[step + k];
            b_offs.push(offsets[idx]);
            b_lens.push(lens[idx]);
        }
        let r = direct_read_batch(d, b_offs[..], b_lens[..], b_buf);
        if !io_ok(r) {
            out_buf.clear();
            out_starts.clear();
            out_order.clear();
            lat_ns_out.clear();
            return r;
        }
        let wave_dt = time::mono_diff(time::clock_mono(clk), t0).ns;
        let base_out = out_buf.len;
        out_buf.append(b_buf[..]);
        var rel: i64 = 0;
        for k in 0..take {
            let idx = out_order[step + k];
            out_starts[idx] = base_out + rel;
            rel += lens[idx];
            lat_ns_out[idx] = wave_dt;
        }
        total_bytes += r.bytes;
        step += take;
    }
    return IoResult { status: IoStatus.Ok, bytes: total_bytes };
}

// ============================================================================
// 2. VOPR Fault-Injecting Simulation Backend: `SimBlockDev`
// ============================================================================

struct FaultConfig {
    reorder_ppm:               i64  = 0,     // Unfsynced write-cache subset/reorder survival on crash
    torn_write_ppm:            i64  = 0,     // 512 B sector-granular torn writes on crash
    bitflip_ppm:               i64  = 0,     // Silent bit-flip on stored sector
    lse_ppm:                   i64  = 0,     // Latent Sector Error (-EIO) on read
    misdirect_ppm:             i64  = 0,     // Misdirected write (wrong LBA) or gray drop
    stale_read_ppm:            i64  = 0,     // Stale/phantom read returning previous sector version
    slow_io_ppm:               i64  = 0,     // Gray slowness (100x latency spike on Sim.now_ms)
    base_io_ms:                i64  = 1,     // Normal virtual I/O latency
    drop_unfsynced_dir_create: bool = true,  // File vanishes on crash if created without dir_fsync
    // Realistic NVMe/SSD latency & queue-depth model (all 0 by default -> bit-identical legacy clock).
    jitter_ms:                 i64  = 0,     // Deterministic uniform [0..jitter_ms] per-I/O jitter
    qd_slope_ms:               i64  = 0,     // Additional ms per queued/in-flight I/O above QD=1
    fsync_extra_ms:            i64  = 0,     // Extra barrier latency on fsync / dir_fsync
    fsync_eio_ppm:             i64  = 0,     // fsyncgate EIO injection rate (0 by default)
    drop_fdatasync_meta_ppm:   i64  = 0,     // Simulate fdatasync omitting metadata/size flush when datasync==true
    tail_p99_ppm:              i64  = 0,     // Tail-latency spike probability (ppm)
    tail_mult:                 i64  = 10,    // Tail-latency multiplier when `tail_p99_ppm` triggers
    bw_mb_s:                   i64  = 0,     // Stage 41D: calibrated NVMe/SSD throughput (MB/s; 0 = legacy fixed clock)
}

struct PendingWrite {
    offset:   i64,
    len:      i64,
    data_off: i64,
    seq:      i64,
}

const LOG_WRITE:     u8 = 1;
const LOG_FSYNC:     u8 = 2;
const LOG_DIR_FSYNC: u8 = 3;

struct BoundaryOp {
    kind:     u8,
    offset:   i64,
    len:      i64,
    data_off: i64,
}

root struct SimBlockDev {
    capacity:         i64               = 0,
    n_sectors:        i64               = 0,
    align:            i64               = SECTOR_SIZE,
    open:             bool              = false,
    io_poisoned:      bool              = false,
    dir_dirty:        bool              = false,
    file_vanished:    bool              = false,
    cfg:              FaultConfig       = FaultConfig { .. },
    durable:          u8[>..]           = [],
    prev_sectors:     u8[>..]           = [],
    has_prev:         u8[>..]           = [],
    lse_bad:          u8[>..]           = [],
    stale_pinned:     u8[>..]           = [],
    pending:          PendingWrite[>..] = [],
    pending_data:     u8[>..]           = [],
    next_seq:         i64               = 0,
    // Counters for V4 coverage & observability.
    stat_reads:       i64               = 0,
    stat_writes:      i64               = 0,
    stat_fsyncs:      i64               = 0,
    stat_fsync_eios:  i64               = 0,
    stat_crashes:     i64               = 0,
    stat_torn:        i64               = 0,
    stat_reordered:   i64               = 0,
    stat_bitflips:    i64               = 0,
    stat_lses:        i64               = 0,
    stat_misdirects:  i64               = 0,
    stat_stale_reads: i64               = 0,
    stat_slow_ios:    i64               = 0,
    // Queue-depth & latency-distribution telemetry (updated deterministically per I/O).
    inflight_qd:      i64               = 0,
    stat_max_qd:      i64               = 0,
    stat_total_io_ms: i64               = 0,
    stat_max_io_ms:   i64               = 0,
    stat_tail_ios:    i64               = 0,
    // Optional crash-boundary recording for exhaustive replay.
    recording:         bool              = false,
    init_dir_dirty:    bool              = false,
    init_snapshot:     u8[>..]           = [],
    init_pending:      PendingWrite[>..] = [],
    init_pending_data: u8[>..]           = [],
    log_ops:           BoundaryOp[>..]   = [],
    log_data:          u8[>..]           = [],
}

fn sim_roll(s: sim::Sim&, ppm: i64) -> bool {
    if ppm <= 0 { return false; }
    if ppm >= 1000000 { return true; }
    return (sim::next_u64(s) % 1000000) < (ppm as u64);
}

fn sim_dev_init(dev: SimBlockDev&, capacity_bytes: i64, cfg: FaultConfig = FaultConfig { .. },
                created_new: bool = true, align: i64 = SECTOR_SIZE) {
    let cap = round_up_sector(capacity_bytes);
    let nsec = cap / SECTOR_SIZE;
    dev.capacity = cap;
    dev.n_sectors = nsec;
    dev.align = round_up_sector(align);
    dev.open = true;
    dev.io_poisoned = false;
    dev.dir_dirty = created_new;
    dev.file_vanished = false;
    dev.cfg = cfg;
    dev.durable.clear();
    dev.prev_sectors.clear();
    dev.has_prev.clear();
    dev.lse_bad.clear();
    dev.stale_pinned.clear();
    dev.pending.clear();
    dev.pending_data.clear();
    for _ in 0..cap {
        dev.durable.push(0);
        dev.prev_sectors.push(0);
    }
    for _ in 0..nsec {
        dev.has_prev.push(0);
        dev.lse_bad.push(0);
        dev.stale_pinned.push(0);
    }
    dev.next_seq = 0;
    dev.stat_reads = 0;
    dev.stat_writes = 0;
    dev.stat_fsyncs = 0;
    dev.stat_crashes = 0;
    dev.stat_torn = 0;
    dev.stat_reordered = 0;
    dev.stat_bitflips = 0;
    dev.stat_lses = 0;
    dev.stat_misdirects = 0;
    dev.stat_stale_reads = 0;
    dev.stat_slow_ios = 0;
    dev.inflight_qd = 0;
    dev.stat_max_qd = 0;
    dev.stat_total_io_ms = 0;
    dev.stat_max_io_ms = 0;
    dev.stat_tail_ios = 0;
    dev.recording = false;
    dev.init_dir_dirty = false;
    dev.init_snapshot.clear();
    dev.init_pending.clear();
    dev.init_pending_data.clear();
    dev.log_ops.clear();
    dev.log_data.clear();
}

fn sim_dev_close(dev: SimBlockDev&) { dev.open = false; }
fn sim_dev_reopen(dev: SimBlockDev&) { dev.open = true; dev.io_poisoned = false; }

fn sim_dev_check_bounds(dev: const SimBlockDev&, offset: i64, len: i64) -> IoStatus {
    if !dev.open { return IoStatus.Closed; }
    if offset < 0 || len <= 0 || (offset % dev.align) != 0 || (len % dev.align) != 0 {
        return IoStatus.Unaligned;
    }
    if offset > dev.capacity || len > dev.capacity - offset {
        return IoStatus.OutOfBounds;
    }
    return IoStatus.Ok;
}

fn sim_dev_commit_sector(dev: SimBlockDev&, lba: i64, src: const u8[:]) {
    if lba < 0 || lba >= dev.n_sectors || src.len < SECTOR_SIZE { return; }
    let base = lba * SECTOR_SIZE;
    // Save previous durable sector bytes for stale/phantom read simulation.
    for i in 0..SECTOR_SIZE {
        dev.prev_sectors[base + i] = dev.durable[base + i];
        dev.durable[base + i] = src[i];
    }
    dev.has_prev[lba] = 1;
    // Writing a sector heals a previous LSE on real NVMe drives.
    dev.lse_bad[lba] = 0;
}

fn sim_dev_set_qd(dev: SimBlockDev&, qd: i64) {
    let q = if qd < 0 { 0 } else { qd };
    dev.inflight_qd = q;
    if q > dev.stat_max_qd { dev.stat_max_qd = q; }
}

const MAX_SIM_IO_MS: i64 = 1000000000;

pure fn bw_transfer_ms(bytes: i64, bw_mb_s: i64) -> i64 {
    if bytes <= 0 || bw_mb_s <= 0 { return 0; }
    let eff_bw = min(bw_mb_s, 1000000);
    let bps = eff_bw * 1048576;
    let full_sec = bytes / bps;
    if full_sec >= MAX_SIM_IO_MS / 1000 { return MAX_SIM_IO_MS; }
    let rem = bytes % bps;
    let rem_ms = if rem == 0 { 0 } else { (rem * 1000 + bps - 1) / bps };
    return min(full_sec * 1000 + rem_ms, MAX_SIM_IO_MS);
}

fn sim_dev_advance_clock(dev: SimBlockDev&, s: sim::Sim&, is_fsync: bool = false, bytes: i64 = 0) {
    var dt = dev.cfg.base_io_ms;
    if dt <= 0 { dt = 1; }
    if dt > MAX_SIM_IO_MS { dt = MAX_SIM_IO_MS; }
    if bytes > 0 && dev.cfg.bw_mb_s > 0 {
        dt = min(dt + bw_transfer_ms(bytes, dev.cfg.bw_mb_s), MAX_SIM_IO_MS);
    }
    if is_fsync && dev.cfg.fsync_extra_ms > 0 {
        let ex = min(dev.cfg.fsync_extra_ms, MAX_SIM_IO_MS);
        dt = min(dt + ex, MAX_SIM_IO_MS);
    }
    if dev.cfg.qd_slope_ms > 0 {
        let pend_qd = dev.pending.len + 1;
        let eff_qd = if dev.inflight_qd > pend_qd { dev.inflight_qd } else { pend_qd };
        if eff_qd > dev.stat_max_qd { dev.stat_max_qd = eff_qd; }
        if eff_qd > 1 {
            let slope = min(dev.cfg.qd_slope_ms, MAX_SIM_IO_MS);
            let q_extra = if (eff_qd - 1) > MAX_SIM_IO_MS / max(slope, 1) { MAX_SIM_IO_MS } else { (eff_qd - 1) * slope };
            dt = min(dt + q_extra, MAX_SIM_IO_MS);
        }
    }
    if dev.cfg.jitter_ms > 0 {
        let jspan: u64 = (dev.cfg.jitter_ms as u64) + 1;
        let j = min((sim::next_u64(s) % jspan) as! i64, MAX_SIM_IO_MS);
        dt = min(dt + j, MAX_SIM_IO_MS);
    }
    if sim_roll(s, dev.cfg.slow_io_ppm) {
        dt = if dt > MAX_SIM_IO_MS / 100 { MAX_SIM_IO_MS } else { dt * 100 };
        dev.stat_slow_ios += 1;
    }
    if dev.cfg.tail_p99_ppm > 0 && sim_roll(s, dev.cfg.tail_p99_ppm) {
        let m = clamp(dev.cfg.tail_mult, 2, 10000);
        dt = if dt > MAX_SIM_IO_MS / m { MAX_SIM_IO_MS } else { dt * m };
        dev.stat_tail_ios += 1;
    }
    dev.stat_total_io_ms += dt;
    if dt > dev.stat_max_io_ms { dev.stat_max_io_ms = dt; }
    s.now_ms += dt;
}

fn sim_dev_write_block(dev: SimBlockDev&, s: sim::Sim&, offset: i64, data: const u8[:]) -> IoResult {
    let st = sim_dev_check_bounds(dev, offset, data.len);
    match st {
        .Ok => {},
        _   => { return IoResult { status: st, bytes: 0 }; },
    };
    if dev.io_poisoned { return IoResult { status: IoStatus.Eio, bytes: -1 }; }
    dev.stat_writes += 1;
    sim_dev_advance_clock(dev, s, false, data.len);

    if dev.recording {
        let loff = dev.log_data.len;
        dev.log_data.append(data);
        dev.log_ops.push(BoundaryOp { kind: LOG_WRITE, offset: offset, len: data.len, data_off: loff });
    }

    // Misdirected write or silent gray drop.
    var target_off = offset;
    if sim_roll(s, dev.cfg.misdirect_ppm) {
        dev.stat_misdirects += 1;
        let max_start_sec = (dev.capacity - data.len) / SECTOR_SIZE;
        let mode = sim::next_u64(s) % 2;
        if mode == 0 || max_start_sec <= 0 {
            // Silent gray drop: write claims Ok but never enters volatile queue.
            return IoResult { status: IoStatus.Ok, bytes: data.len };
        }
        // Misdirected to a different aligned LBA that fits `data.len`.
        let alt_sec = (sim::next_u64(s) % ((max_start_sec + 1) as u64)) as! i64;
        let cand = alt_sec * SECTOR_SIZE;
        if cand != offset { target_off = cand; }
        else { target_off = ((alt_sec + 1) % (max_start_sec + 1)) * SECTOR_SIZE; }
    }

    let doff = dev.pending_data.len;
    dev.pending_data.append(data);
    dev.pending.push(PendingWrite {
        offset:   target_off,
        len:      data.len,
        data_off: doff,
        seq:      dev.next_seq,
    });
    dev.next_seq += 1;
    return IoResult { status: IoStatus.Ok, bytes: data.len };
}

fn sim_dev_read_block(dev: SimBlockDev&, s: sim::Sim&, offset: i64, len: i64, out: u8[>..]&) -> IoResult {
    let st = sim_dev_check_bounds(dev, offset, len);
    match st {
        .Ok => {},
        _   => { return IoResult { status: st, bytes: 0 }; },
    };
    dev.stat_reads += 1;
    sim_dev_advance_clock(dev, s, false, len);
    out.clear();

    let first_lba = offset / SECTOR_SIZE;
    let count = len / SECTOR_SIZE;

    // 1. Check for Latent Sector Error (`-EIO`), either pinned or probabilistically triggered.
    for k in 0..count {
        let lba = first_lba + k;
        if dev.lse_bad[lba] != 0 || sim_roll(s, dev.cfg.lse_ppm) {
            dev.lse_bad[lba] = 1;
            dev.stat_lses += 1;
            return IoResult { status: IoStatus.Eio, bytes: -5 };
        }
    }

    // 2. Start from durable disk bytes, then overlay unfsynced write-cache (read-your-writes).
    for i in 0..len {
        out.push(dev.durable[offset + i]);
    }
    for pw in dev.pending {
        let p_lo = pw.offset;
        let p_hi = pw.offset + pw.len;
        let r_hi = offset + len;
        let ov_lo = if p_lo > offset { p_lo } else { offset };
        let ov_hi = if p_hi < r_hi { p_hi } else { r_hi };
        if ov_lo < ov_hi {
            for pos in ov_lo..ov_hi {
                out[pos - offset] = dev.pending_data[pw.data_off + (pos - p_lo)];
            }
        }
    }

    // 3. Apply stale/phantom sector reads (returns prior durable version of a sector).
    for k in 0..count {
        let lba = first_lba + k;
        if dev.has_prev[lba] != 0 && (dev.stale_pinned[lba] != 0 || sim_roll(s, dev.cfg.stale_read_ppm)) {
            dev.stat_stale_reads += 1;
            let base = lba * SECTOR_SIZE;
            let dst = k * SECTOR_SIZE;
            for j in 0..SECTOR_SIZE {
                out[dst + j] = dev.prev_sectors[base + j];
            }
        }
    }

    // 4. Optional probabilistic silent bit-flip on read/stored sector.
    if sim_roll(s, dev.cfg.bitflip_ppm) {
        let flip_idx = (sim::next_u64(s) % (len as u64)) as! i64;
        let bit = 1 << ((sim::next_u64(s) % 8) as! i64);
        out[flip_idx] ^= bit as! u8;
        dev.durable[offset + flip_idx] ^= bit as! u8;
        dev.stat_bitflips += 1;
    }

    return IoResult { status: IoStatus.Ok, bytes: len };
}

fn sim_dev_commit_range(dev: SimBlockDev&, pw: PendingWrite, lo_sec: i64, hi_sec: i64) {
    let first_lba = pw.offset / SECTOR_SIZE;
    let nsec = pw.len / SECTOR_SIZE;
    let lo = if lo_sec < 0 { 0 } else { lo_sec };
    let hi = if hi_sec > nsec { nsec } else { hi_sec };
    for k in lo..hi {
        let src_off = pw.data_off + k * SECTOR_SIZE;
        sim_dev_commit_sector(dev, first_lba + k, dev.pending_data[src_off..src_off + SECTOR_SIZE]);
    }
}

fn sim_dev_vanish(dev: SimBlockDev&) {
    dev.file_vanished = true;
    for i in 0..dev.durable.len { dev.durable[i] = 0; }
    for i in 0..dev.has_prev.len { dev.has_prev[i] = 0; }
    dev.pending.clear();
    dev.pending_data.clear();
}

fn sim_dev_reset_poison(dev: SimBlockDev&) { dev.io_poisoned = false; }

fn sim_dev_fsync(dev: SimBlockDev&, s: sim::Sim&, datasync: bool = true) -> IoResult {
    if !dev.open { return IoResult { status: IoStatus.Closed, bytes: 0 }; }
    if dev.io_poisoned { return IoResult { status: IoStatus.Eio, bytes: -1 }; }
    dev.stat_fsyncs += 1;
    sim_dev_advance_clock(dev, s, true);
    if dev.cfg.fsync_eio_ppm > 0 && sim_roll(s, dev.cfg.fsync_eio_ppm) {
        // fsyncgate (POSIX/Linux): failed fsync returns EIO, latches io_poisoned fail-closed,
        // and does NOT guarantee pending writes are durable!
        dev.stat_fsync_eios += 1;
        dev.io_poisoned = true;
        return IoResult { status: IoStatus.Eio, bytes: -1 };
    }
    if dev.recording {
        dev.log_ops.push(BoundaryOp { kind: LOG_FSYNC, offset: if datasync { 1 } else { 0 }, len: 0, data_off: 0 });
    }
    // When `datasync == true` and `drop_fdatasync_meta_ppm` fires, simulate Linux/XFS fdatasync
    // leaving the last size-extending pending write unpersisted on crash until full `fsync`!
    let skip_last = datasync && dev.pending.len > 0 && dev.cfg.drop_fdatasync_meta_ppm > 0 &&
                    sim_roll(s, dev.cfg.drop_fdatasync_meta_ppm);
    let n_commit = if skip_last { dev.pending.len - 1 } else { dev.pending.len };
    for i in 0..n_commit {
        let pw = dev.pending[i];
        sim_dev_commit_range(dev, pw, 0, pw.len / SECTOR_SIZE);
    }
    if skip_last {
        let kept = dev.pending[dev.pending.len - 1];
        var kept_bytes: u8[>..] = [];
        kept_bytes.append(dev.pending_data[kept.data_off..kept.data_off + kept.len]);
        dev.pending.clear();
        dev.pending_data.clear();
        dev.pending_data.append(kept_bytes[..]);
        dev.pending.push(PendingWrite { offset: kept.offset, len: kept.len, data_off: 0, seq: kept.seq });
    } else {
        dev.pending.clear();
        dev.pending_data.clear();
    }
    return IoResult { status: IoStatus.Ok, bytes: 0 };
}

fn sim_dev_dir_fsync(dev: SimBlockDev&, s: sim::Sim&) -> bool {
    if !dev.open { return false; }
    sim_dev_advance_clock(dev, s, true);
    if dev.recording {
        dev.log_ops.push(BoundaryOp { kind: LOG_DIR_FSYNC, offset: 0, len: 0, data_off: 0 });
    }
    dev.dir_dirty = false;
    return true;
}

// Explicit deterministic fault injectors for unit tests and seeded mutant kills.
fn sim_dev_inject_bitflip(dev: SimBlockDev&, lba: i64, byte_off: i64, bit_idx: i64) {
    if lba < 0 || lba >= dev.n_sectors || byte_off < 0 || byte_off >= SECTOR_SIZE { return; }
    let pos = lba * SECTOR_SIZE + byte_off;
    let mask = (1 << (bit_idx & 7)) as! u8;
    dev.durable[pos] ^= mask;
    dev.stat_bitflips += 1;
}

fn sim_dev_inject_lse(dev: SimBlockDev&, lba: i64) {
    if lba >= 0 && lba < dev.n_sectors { dev.lse_bad[lba] = 1; }
}

fn sim_dev_clear_lse(dev: SimBlockDev&, lba: i64) {
    if lba >= 0 && lba < dev.n_sectors { dev.lse_bad[lba] = 0; }
}

fn sim_dev_pin_stale_sector(dev: SimBlockDev&, lba: i64, pinned: bool) {
    if lba >= 0 && lba < dev.n_sectors { dev.stale_pinned[lba] = if pinned { 1 } else { 0 }; }
}

// Commit a subset of sectors (0..min(nsec, 64)) of one pending write via a 64-bit mask.
fn sim_dev_commit_torn_write(dev: SimBlockDev&, pw: PendingWrite, sector_mask: u64) {
    let first_lba = pw.offset / SECTOR_SIZE;
    let nsec = pw.len / SECTOR_SIZE;
    let limit = if nsec < 64 { nsec } else { 64 };
    for k in 0..limit {
        let bit = (sector_mask >> (k as u64)) & 1;
        if bit != 0 {
            let src_off = pw.data_off + k * SECTOR_SIZE;
            sim_dev_commit_sector(dev, first_lba + k, dev.pending_data[src_off..src_off + SECTOR_SIZE]);
        }
    }
}

// Simulate sudden power loss:
//   - Unfsynced file creations vanish if `dir_dirty && cfg.drop_unfsynced_dir_create`.
//   - Unfsynced volatile writes may drop, survive out-of-order, or tear on 512 B boundaries (any write size!).
fn sim_dev_crash(dev: SimBlockDev&, s: sim::Sim&) {
    dev.stat_crashes += 1;
    dev.io_poisoned = false;
    if dev.dir_dirty && dev.cfg.drop_unfsynced_dir_create {
        sim_dev_vanish(dev);
        return;
    }

    var dropped_earlier = false;
    for pw in dev.pending {
        let nsec = pw.len / SECTOR_SIZE;
        let is_torn = nsec > 1 && sim_roll(s, dev.cfg.torn_write_ppm);
        let survives = sim_roll(s, dev.cfg.reorder_ppm);
        if is_torn {
            dev.stat_torn += 1;
            let shape = sim::next_u64(s) % 3;
            if shape == 0 {
                // Prefix of 1..nsec-1 sectors (exact for any write size).
                let cut = 1 + ((sim::next_u64(s) % ((nsec - 1) as u64)) as! i64);
                sim_dev_commit_range(dev, pw, 0, cut);
            } else if shape == 1 {
                // Suffix of 1..nsec-1 sectors.
                let cut = 1 + ((sim::next_u64(s) % ((nsec - 1) as u64)) as! i64);
                sim_dev_commit_range(dev, pw, cut, nsec);
            } else {
                // Scattered non-empty proper subset (guarantees 1 <= kept < nsec for any nsec).
                let first_lba = pw.offset / SECTOR_SIZE;
                let force_drop = (sim::next_u64(s) % (nsec as u64)) as! i64;
                var kept: i64 = 0;
                for k in 0..nsec {
                    if k == force_drop { continue; }
                    if (sim::next_u64(s) & 1) != 0 {
                        let src_off = pw.data_off + k * SECTOR_SIZE;
                        sim_dev_commit_sector(dev, first_lba + k, dev.pending_data[src_off..src_off + SECTOR_SIZE]);
                        kept += 1;
                    }
                }
                if kept == 0 {
                    let pick = if force_drop == 0 { 1 } else { 0 };
                    sim_dev_commit_range(dev, pw, pick, pick + 1);
                }
            }
            dropped_earlier = true;
        } else if survives {
            if dropped_earlier { dev.stat_reordered += 1; }
            sim_dev_commit_range(dev, pw, 0, nsec);
        } else {
            dropped_earlier = true;
        }
    }
    dev.pending.clear();
    dev.pending_data.clear();
}

// Explicit crash plan (keep_mask bit i for i < 64 => pending[i] survives; if i == torn_idx, torn_sector_mask lands).
fn sim_dev_crash_plan(dev: SimBlockDev&, keep_mask: u64, torn_idx: i64 = -1, torn_sector_mask: u64 = 1) {
    dev.stat_crashes += 1;
    if dev.dir_dirty && dev.cfg.drop_unfsynced_dir_create {
        sim_dev_vanish(dev);
        return;
    }
    var dropped_earlier = false;
    for pw, idx in dev.pending {
        if idx == torn_idx {
            dev.stat_torn += 1;
            sim_dev_commit_torn_write(dev, pw, torn_sector_mask);
            dropped_earlier = true;
        } else if idx < 64 && ((keep_mask >> (idx as u64)) & 1) != 0 {
            if dropped_earlier { dev.stat_reordered += 1; }
            sim_dev_commit_range(dev, pw, 0, pw.len / SECTOR_SIZE);
        } else {
            dropped_earlier = true;
        }
    }
    dev.pending.clear();
    dev.pending_data.clear();
}

// ============================================================================
// 3. Exhaustive Crash-at-Every-Write-Boundary Replay
// ============================================================================

const CRASH_BEFORE_WRITE:   i64 = 0;  // Crash before write k lands (unfsynced writes lost)
const CRASH_TORN_PREFIX:    i64 = 1;  // First 512 B sector of write k lands, rest old
const CRASH_TORN_SUFFIX:    i64 = 2;  // Last 512 B sector of write k lands, first sectors old
const CRASH_REORDER_LATEST: i64 = 3;  // Write k lands out of order while earlier unfsynced write drops

struct BoundaryReport {
    ok:            bool = true,
    total_checked: i64  = 0,
    failed_op:     i64  = -1,
    failed_mode:   i64  = -1,
}

fn sim_dev_begin_record(dev: SimBlockDev&) {
    dev.recording = true;
    dev.init_dir_dirty = dev.dir_dirty;
    dev.init_snapshot.clear();
    dev.init_snapshot.append(dev.durable[..]);
    dev.init_pending.clear();
    for pw in dev.pending { dev.init_pending.push(pw); }
    dev.init_pending_data.clear();
    dev.init_pending_data.append(dev.pending_data[..]);
    dev.log_ops.clear();
    dev.log_data.clear();
}

fn sim_dev_end_record(dev: SimBlockDev&) {
    dev.recording = false;
}

// Replays `dev`'s recorded ops into `dst` up to `op_idx` and triggers crash `mode` on the target op.
// Works for arbitrary write sizes (>32 KiB) and arbitrary pending depths (>64).
fn sim_dev_materialize_boundary(src: const SimBlockDev&, dst: SimBlockDev&, op_idx: i64, mode: i64) {
    sim_dev_init(dst, src.capacity,
                 FaultConfig { drop_unfsynced_dir_create: src.cfg.drop_unfsynced_dir_create },
                 src.init_dir_dirty, src.align);
    for i in 0..src.init_snapshot.len {
        dst.durable[i] = src.init_snapshot[i];
    }
    for pw in src.init_pending { dst.pending.push(pw); }
    dst.pending_data.append(src.init_pending_data[..]);
    if op_idx < 0 || op_idx >= src.log_ops.len { return; }

    var tmp_s = sim::Sim { .. };
    sim::init_seed(tmp_s, 1, 100000);
    // Replay ops `0..op_idx` verbatim.
    for i in 0..op_idx {
        let op = src.log_ops[i];
        match op.kind {
            LOG_WRITE => {
                let _ = sim_dev_write_block(dst, tmp_s, op.offset, src.log_data[op.data_off..op.data_off + op.len]);
            },
            LOG_FSYNC => {
                let _ = sim_dev_fsync(dst, tmp_s, true);
            },
            LOG_DIR_FSYNC => {
                let _ = sim_dev_dir_fsync(dst, tmp_s);
            },
            _ => {},
        };
    }
    let target = src.log_ops[op_idx];
    if target.kind == LOG_WRITE {
        let _ = sim_dev_write_block(dst, tmp_s, target.offset, src.log_data[target.data_off..target.data_off + target.len]);
        let last_idx = dst.pending.len - 1;
        let nsec = target.len / SECTOR_SIZE;
        dst.stat_crashes += 1;
        if dst.dir_dirty && dst.cfg.drop_unfsynced_dir_create {
            sim_dev_vanish(dst);
            return;
        }
        match mode {
            CRASH_BEFORE_WRITE => {
                // Drop all unfsynced pending writes.
            },
            CRASH_TORN_PREFIX => {
                // Prior unfsynced writes land cleanly; target write tears after first 512 B sector.
                for k in 0..last_idx {
                    sim_dev_commit_range(dst, dst.pending[k], 0, dst.pending[k].len / SECTOR_SIZE);
                }
                dst.stat_torn += 1;
                sim_dev_commit_range(dst, dst.pending[last_idx], 0, 1);
            },
            CRASH_TORN_SUFFIX => {
                // Only last 512 B sector of target write lands.
                dst.stat_torn += 1;
                sim_dev_commit_range(dst, dst.pending[last_idx], nsec - 1, nsec);
            },
            CRASH_REORDER_LATEST => {
                // Only the latest write lands; all earlier unfsynced writes vanish!
                if last_idx > 0 { dst.stat_reordered += 1; }
                sim_dev_commit_range(dst, dst.pending[last_idx], 0, nsec);
            },
            _ => {},
        };
        dst.pending.clear();
        dst.pending_data.clear();
    } else if target.kind == LOG_FSYNC {
        let _ = sim_dev_fsync(dst, tmp_s, true);
        if dst.dir_dirty && dst.cfg.drop_unfsynced_dir_create {
            sim_dev_vanish(dst);
        }
    } else if target.kind == LOG_DIR_FSYNC {
        let _ = sim_dev_dir_fsync(dst, tmp_s);
        dst.pending.clear();
        dst.pending_data.clear();
    }
}

// Exhaustively replays every recorded write boundary across all 4 crash modes, calling `verify(dst)`.
// Returns the first failing `(failed_op, failed_mode)` or `ok = true` with `total_checked`.
fn sim_dev_check_all_boundaries<F>(src: const SimBlockDev&, scratch: SimBlockDev&) -> BoundaryReport {
    var rep = BoundaryReport { ok: true, total_checked: 0, failed_op: -1, failed_mode: -1 };
    for i in 0..src.log_ops.len {
        let op = src.log_ops[i];
        if op.kind == LOG_WRITE {
            let nsec = op.len / SECTOR_SIZE;
            for mode in 0..4 {
                if (mode == CRASH_TORN_PREFIX || mode == CRASH_TORN_SUFFIX) && nsec <= 1 { continue; }
                sim_dev_materialize_boundary(src, scratch, i, mode);
                rep.total_checked += 1;
                if !F(scratch) {
                    rep.ok = false;
                    rep.failed_op = i;
                    rep.failed_mode = mode;
                    return rep;
                }
            }
        } else if op.kind == LOG_FSYNC {
            sim_dev_materialize_boundary(src, scratch, i, CRASH_BEFORE_WRITE);
            rep.total_checked += 1;
            if !F(scratch) {
                rep.ok = false;
                rep.failed_op = i;
                rep.failed_mode = CRASH_BEFORE_WRITE;
                return rep;
            }
        }
    }
    return rep;
}

// Deterministic 64-bit content hash of durable disk + pending queue + LSE state (`--verify-determinism`).
pure fn mix64(h: u64, v: u64) -> u64 {
    var x = h ^ (v + 0x9e3779b97f4a7c15);
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9;
    x = (x ^ (x >> 27)) * 0x94d049bb133111eb;
    return x ^ (x >> 31);
}

pure fn sim_dev_hash(dev: const SimBlockDev&) -> u64 {
    var h: u64 = 0xcbf29ce484222325;
    h = mix64(h, dev.capacity as! u64);
    h = mix64(h, if dev.dir_dirty { 1 } else { 0 });
    h = mix64(h, if dev.file_vanished { 1 } else { 0 });
    var i: i64 = 0;
    while i + 8 <= dev.durable.len {
        var w: u64 = 0;
        for b in 0..8 {
            w |= (dev.durable[i + b] as u64) << ((b * 8) as u64);
        }
        h = mix64(h, w);
        i += 8;
    }
    while i < dev.durable.len {
        h = mix64(h, dev.durable[i]);
        i += 1;
    }
    for pw in dev.pending {
        h = mix64(h, pw.offset as! u64);
        h = mix64(h, pw.len as! u64);
    }
    for b in dev.pending_data {
        h = mix64(h, b);
    }
    for b in dev.lse_bad {
        h = mix64(h, b);
    }
    for b in dev.has_prev {
        h = mix64(h, b);
    }
    for b in dev.stale_pinned {
        h = mix64(h, b);
    }
    return h;
}

// ============================================================================
// 4. Deterministic Asymmetric Network (`SimNet`) & Skewed Wall Clock (`SimClock`)
// ============================================================================

struct NetConfig {
    base_delay_ms: i64 = 2,
    jitter_ms:     i64 = 5,
    drop_ppm:      i64 = 0,
    dup_ppm:       i64 = 0,
    reorder_ppm:   i64 = 0,
    slow_ppm:      i64 = 0,
}

struct NetPacket {
    deliver_at: i64,
    seq:        i64,
    src:        i64,
    dst:        i64,
    kind:       i64,
    data_off:   i64,
    data_len:   i64,
}

pure fn pkt_before(a: NetPacket, b: NetPacket) -> bool {
    return a.deliver_at < b.deliver_at || (a.deliver_at == b.deliver_at && a.seq < b.seq);
}

root struct SimNet {
    n_nodes:      i64             = 0,
    cfg:          NetConfig       = NetConfig { .. },
    // Directional partition matrix `n_nodes * n_nodes`: 1 = link src->dst dropped.
    asym_drop:    u8[>..]         = [],
    queue:        NetPacket[>..]  = [],
    payloads:     u8[>..]         = [],
    next_seq:     i64             = 0,
    stat_sent:    i64             = 0,
    stat_dropped: i64             = 0,
    stat_duped:   i64             = 0,
    stat_reord:   i64             = 0,
}

fn sim_net_init(net: SimNet&, n_nodes: i64, cfg: NetConfig = NetConfig { .. }) {
    let n = if n_nodes < 0 { 0 } else { n_nodes };
    net.n_nodes = n;
    net.cfg = cfg;
    net.asym_drop.clear();
    for _ in 0..(n * n) { net.asym_drop.push(0); }
    net.queue.clear();
    net.payloads.clear();
    net.next_seq = 0;
    net.stat_sent = 0;
    net.stat_dropped = 0;
    net.stat_duped = 0;
    net.stat_reord = 0;
}

// Asymmetric one-way partition: blocks packets `src -> dst` while leaving `dst -> src` intact!
fn sim_net_partition_one_way(net: SimNet&, src: i64, dst: i64, blocked: bool = true) {
    if src >= 0 && src < net.n_nodes && dst >= 0 && dst < net.n_nodes {
        net.asym_drop[src * net.n_nodes + dst] = if blocked { 1 } else { 0 };
    }
}

// Symmetric bidirectional partition between `a` and `b`.
fn sim_net_partition(net: SimNet&, a: i64, b: i64, blocked: bool = true) {
    sim_net_partition_one_way(net, a, b, blocked);
    sim_net_partition_one_way(net, b, a, blocked);
}

fn sim_net_heal_all(net: SimNet&) {
    for i in 0..net.asym_drop.len { net.asym_drop[i] = 0; }
}

fn sim_net_enqueue(net: SimNet&, deliver_at: i64, src: i64, dst: i64, kind: i64,
                   data_off: i64, data_len: i64) {
    let p = NetPacket {
        deliver_at: deliver_at,
        seq:        net.next_seq,
        src:        src,
        dst:        dst,
        kind:       kind,
        data_off:   data_off,
        data_len:   data_len,
    };
    net.next_seq += 1;
    heap_push(net.queue, p) { a, b => pkt_before(a, b) };
}

fn sim_net_send(net: SimNet&, s: sim::Sim&, src: i64, dst: i64, kind: i64, data: const u8[:]) {
    if src < 0 || src >= net.n_nodes || dst < 0 || dst >= net.n_nodes { return; }
    net.stat_sent += 1;
    if net.asym_drop[src * net.n_nodes + dst] != 0 || sim_roll(s, net.cfg.drop_ppm) {
        net.stat_dropped += 1;
        return;
    }
    let off = net.payloads.len;
    net.payloads.append(data);
    var delay = if net.cfg.base_delay_ms < 0 { 0 } else { net.cfg.base_delay_ms };
    if net.cfg.jitter_ms > 0 {
        delay += (sim::next_u64(s) % ((net.cfg.jitter_ms + 1) as u64)) as! i64;
    }
    if sim_roll(s, net.cfg.reorder_ppm) {
        delay += 20 + ((sim::next_u64(s) % 40) as! i64);
        net.stat_reord += 1;
    }
    if sim_roll(s, net.cfg.slow_ppm) {
        delay = if delay > 0 { delay * 50 } else { 50 };
    }
    sim_net_enqueue(net, s.now_ms + delay, src, dst, kind, off, data.len);
    if sim_roll(s, net.cfg.dup_ppm) {
        net.stat_duped += 1;
        let dup_delay = delay + 1 + ((sim::next_u64(s) % 10) as! i64);
        sim_net_enqueue(net, s.now_ms + dup_delay, src, dst, kind, off, data.len);
    }
}

fn sim_net_deliver_next(net: SimNet&, s: sim::Sim&, out_src: i64&, out_dst: i64&,
                        out_kind: i64&, out_data: u8[>..]&) -> bool {
    if net.queue.len == 0 { return false; }
    let p = heap_pop(net.queue) { a, b => pkt_before(a, b) };
    if p.deliver_at > s.now_ms { s.now_ms = p.deliver_at; }
    out_src = p.src;
    out_dst = p.dst;
    out_kind = p.kind;
    out_data.clear();
    out_data.append(net.payloads[p.data_off..p.data_off + p.data_len]);
    if net.queue.len == 0 { net.payloads.clear(); }
    return true;
}

// Per-node skewed wall clock (models NTP jumps ±60s independent of monotonic `Sim.now_ms`).
root struct SimClock {
    n_nodes:     i64      = 0,
    max_skew_ms: i64      = 60000,
    offsets_ms:  i64[>..] = [],
}

fn sim_clock_init(clk: SimClock&, n_nodes: i64, max_skew_ms: i64 = 60000) {
    let n = if n_nodes < 0 { 0 } else { n_nodes };
    let cap_skew: i64 = 1152921504606846976; // 1 << 60
    clk.n_nodes = n;
    clk.max_skew_ms = if max_skew_ms < 0 { 0 } else if max_skew_ms > cap_skew { cap_skew } else { max_skew_ms };
    clk.offsets_ms.clear();
    for _ in 0..n { clk.offsets_ms.push(0); }
}

fn sim_clock_wall_ms(clk: const SimClock&, s: const sim::Sim&, node: i64) -> i64 {
    if node < 0 || node >= clk.n_nodes { return s.now_ms; }
    return s.now_ms + clk.offsets_ms[node];
}

fn sim_clock_jump(clk: SimClock&, node: i64, delta_ms: i64) {
    if node >= 0 && node < clk.n_nodes {
        clk.offsets_ms[node] += delta_ms;
    }
}

fn sim_clock_random_jump(clk: SimClock&, s: sim::Sim&, node: i64) {
    if node < 0 || node >= clk.n_nodes || clk.max_skew_ms <= 0 { return; }
    let lim = clk.max_skew_ms as u64;
    let span = lim * 2 + 1;
    let r = sim::next_u64(s) % span;
    let off = if r >= lim { (r - lim) as! i64 } else { -((lim - r) as! i64) };
    clk.offsets_ms[node] = off;
}

// ============================================================================
// 5. Deterministic Fault-Injecting S3 Object Store Simulator (`SimS3`, Stage 37A-3)
// ============================================================================
// Implements the shared `<C>` `ObjectStore` ADL seam (`::obj_has`, `::obj_put`,
// `::obj_get`, `::obj_get_range`, `::obj_put_if_absent`, `::obj_put_cas`,
// `::obj_del`, `::obj_list`) with zero OS/network I/O so 100k VOPR seeds run in ms.
// Models: AmbiguousPut (500/503 AFTER durable commit), 412 CAS races, stale/non-atomic
// LIST, and truncated or bit-flipped ranged GETs.

const OBJ_OK:  i64 = 0;
const OBJ_404: i64 = 404;
const OBJ_412: i64 = 412;
const OBJ_ERR: i64 = -1;

struct SimS3Faults {
    ambiguous_put_ppm: i64 = 0, // commits durably, then returns OBJ_ERR
    cas_race_ppm:      i64 = 0, // returns OBJ_412 on conditional PUT
    stale_list_ppm:    i64 = 0, // omits newest key or includes stale deleted key
    corrupt_range_ppm: i64 = 0, // bit-flip or 1B truncation on ranged GET
}

// Stage 41D: Calibrated S3 latency, 503 throttling, DNS stall, and Object Lock WORM physics (all 0 => legacy bit-exact).
struct SimS3LatencyCfg {
    ttfb_get_ms:          i64 = 0,
    ttfb_put_ms:          i64 = 0,
    bw_mb_s:              i64 = 0,
    throttle_503_ppm:     i64 = 0,
    backoff_base_ms:      i64 = 100,
    dns_stall_ppm:        i64 = 0,
    dns_stall_ms:         i64 = 0,
    worm_retain_until_sec: i64 = 0,
}

struct SimS3Entry {
    alive:             bool = false,
    k_off:             i64  = 0,
    k_len:             i64  = 0,
    v_off:             i64  = 0,
    v_len:             i64  = 0,
    etag_ver:          u64  = 0,
    last_modified_sec: i64  = 0,
    retain_until_sec:  i64  = 0,
}

root struct SimS3 {
    faults:                SimS3Faults        = SimS3Faults {},
    lat:                   SimS3LatencyCfg    = SimS3LatencyCfg {},
    clock:                 sim::SimFaultClock = sim::SimFaultClock {},
    next_etag:             u64                = 1,
    now_sec:               i64                = 0,
    now_ms:                i64                = 0,
    gets:                  i64                = 0,
    bytes_read:            i64                = 0,
    puts:                  i64                = 0,
    dels:                  i64                = 0,
    ambiguous_injected:    i64                = 0,
    corrupt_injected:      i64                = 0,
    throttles_503:         i64                = 0,
    dns_stalls:            i64                = 0,
    worm_rejected:         i64                = 0,
    inject_ambiguous_next: bool               = false,
    inject_412_next:       bool               = false,
    inject_corrupt_next:   bool               = false,
    inject_get_err_next:   bool               = false,
    inject_stale_list:     bool               = false,
    entries:               SimS3Entry[>..]    = [],
    arena:                 u8[>..]            = [],
}

fn sim_s3_init(st: SimS3&, seed: u64 = 1, faults: SimS3Faults = SimS3Faults {},
               lat: SimS3LatencyCfg = SimS3LatencyCfg {}) {
    st.faults = faults;
    st.lat = lat;
    sim::fault_clock_init(st.clock, seed);
    st.next_etag = 1;
    st.now_sec = 0;
    st.now_ms = 0;
    st.gets = 0;
    st.bytes_read = 0;
    st.puts = 0;
    st.dels = 0;
    st.ambiguous_injected = 0;
    st.corrupt_injected = 0;
    st.throttles_503 = 0;
    st.dns_stalls = 0;
    st.worm_rejected = 0;
    st.inject_ambiguous_next = false;
    st.inject_412_next = false;
    st.inject_corrupt_next = false;
    st.inject_get_err_next = false;
    st.inject_stale_list = false;
    st.entries.clear();
    st.arena.clear();
}

// Advances calibrated S3 virtual clock (`now_ms`) with TTFB, bandwidth, DNS stall, and 503 SlowDown physics.
// Returns false on simulated `503 SlowDown` throttle (after adding backoff delay).
fn sim_s3_advance_clock(st: SimS3&, is_put: bool, bytes: i64) -> bool {
    let i64_max: i64 = 9223372036854775807;
    var dt = clamp(if is_put { st.lat.ttfb_put_ms } else { st.lat.ttfb_get_ms }, 0, MAX_SIM_IO_MS);
    if bytes > 0 && st.lat.bw_mb_s > 0 {
        dt = min(dt + bw_transfer_ms(bytes, st.lat.bw_mb_s), MAX_SIM_IO_MS);
    }
    if st.lat.dns_stall_ppm > 0 && sim_s3_roll(st, st.lat.dns_stall_ppm) {
        st.dns_stalls += 1;
        let ds = clamp(st.lat.dns_stall_ms, 0, MAX_SIM_IO_MS);
        dt = min(dt + ds, MAX_SIM_IO_MS);
    }
    if st.lat.throttle_503_ppm > 0 && sim_s3_roll(st, st.lat.throttle_503_ppm) {
        st.throttles_503 += 1;
        let bo = clamp(st.lat.backoff_base_ms, 1, MAX_SIM_IO_MS);
        dt = min(dt + bo, MAX_SIM_IO_MS);
        st.now_ms = if st.now_ms > i64_max - dt { i64_max } else { st.now_ms + dt };
        return false;
    }
    st.now_ms = if st.now_ms > i64_max - dt { i64_max } else { st.now_ms + dt };
    return true;
}

pure fn sim_s3_is_worm_locked(st: const SimS3&, idx: i64) -> bool {
    return idx >= 0 && idx < st.entries.len && st.entries[idx].alive &&
           st.entries[idx].retain_until_sec > st.now_sec;
}

fn sim_s3_roll(st: SimS3&, ppm: i64) -> bool {
    return sim::fault_roll(st.clock, ppm);
}

fn sim_s3_find_any(st: const SimS3&, key: const u8[:]) -> i64 {
    for i in 0..st.entries.len {
        let e = st.entries[i];
        if e.k_len == key.len && st.arena[e.k_off..e.k_off + e.k_len] == key {
            return i;
        }
    }
    return -1;
}

fn sim_s3_find(st: const SimS3&, key: const u8[:]) -> i64 {
    let idx = sim_s3_find_any(st, key);
    if idx >= 0 && st.entries[idx].alive { return idx; }
    return -1;
}

fn sim_s3_format_etag(ver: u64, out: u8[>..]&) {
    out.clear();
    out.append("\"etag-");
    format(out, ver);
    out.push('"');
}

fn sim_s3_store_commit(st: SimS3&, idx: i64, key: const u8[:], data: const u8[:]) -> u64 {
    let ver = st.next_etag;
    st.next_etag += 1;
    let voff = st.arena.len;
    st.arena.append(data);
    let slot = if idx >= 0 { idx } else { sim_s3_find_any(st, key) };
    if slot >= 0 {
        st.entries[slot].alive = true;
        st.entries[slot].v_off = voff;
        st.entries[slot].v_len = data.len;
        st.entries[slot].etag_ver = ver;
        st.entries[slot].last_modified_sec = st.now_sec;
        if st.lat.worm_retain_until_sec > st.entries[slot].retain_until_sec {
            st.entries[slot].retain_until_sec = st.lat.worm_retain_until_sec;
        }
    } else {
        let koff = st.arena.len;
        st.arena.append(key);
        st.entries.push(SimS3Entry {
            alive: true, k_off: koff, k_len: key.len,
            v_off: voff, v_len: data.len, etag_ver: ver,
            last_modified_sec: st.now_sec,
            retain_until_sec: max(0, st.lat.worm_retain_until_sec),
        });
    }
    return ver;
}

fn ::obj_has(st: storage_sim::SimS3&, key: const u8[:]) -> bool {
    return storage_sim::sim_s3_find(st, key) >= 0;
}

fn ::obj_put(st: storage_sim::SimS3&, key: const u8[:], data: const u8[:], etag_out: u8[>..]&) -> bool {
    etag_out.clear();
    st.puts += 1;
    if !storage_sim::sim_s3_advance_clock(st, true, data.len) { return false; }
    let idx = storage_sim::sim_s3_find(st, key);
    if storage_sim::sim_s3_is_worm_locked(st, idx) {
        st.worm_rejected += 1;
        return false;
    }
    let ver = storage_sim::sim_s3_store_commit(st, idx, key, data);
    if st.inject_ambiguous_next || storage_sim::sim_s3_roll(st, st.faults.ambiguous_put_ppm) {
        st.inject_ambiguous_next = false;
        st.ambiguous_injected += 1;
        return false; // Committed durably, but client observes 500/503!
    }
    storage_sim::sim_s3_format_etag(ver, etag_out);
    return true;
}

fn ::obj_put_if_absent(st: storage_sim::SimS3&, key: const u8[:], data: const u8[:], etag_out: u8[>..]&) -> i64 {
    etag_out.clear();
    st.puts += 1;
    if !storage_sim::sim_s3_advance_clock(st, true, data.len) { return storage_sim::OBJ_ERR; }
    if st.inject_412_next || storage_sim::sim_s3_roll(st, st.faults.cas_race_ppm) {
        st.inject_412_next = false;
        return storage_sim::OBJ_412;
    }
    if storage_sim::sim_s3_find(st, key) >= 0 { return storage_sim::OBJ_412; }
    let ver = storage_sim::sim_s3_store_commit(st, -1, key, data);
    if st.inject_ambiguous_next || storage_sim::sim_s3_roll(st, st.faults.ambiguous_put_ppm) {
        st.inject_ambiguous_next = false;
        st.ambiguous_injected += 1;
        return storage_sim::OBJ_ERR;
    }
    storage_sim::sim_s3_format_etag(ver, etag_out);
    return storage_sim::OBJ_OK;
}

fn ::obj_put_cas(st: storage_sim::SimS3&, key: const u8[:], expected_etag: const u8[:],
                 data: const u8[:], etag_out: u8[>..]&) -> i64 {
    etag_out.clear();
    st.puts += 1;
    if !storage_sim::sim_s3_advance_clock(st, true, data.len) { return storage_sim::OBJ_ERR; }
    if st.inject_412_next || storage_sim::sim_s3_roll(st, st.faults.cas_race_ppm) {
        st.inject_412_next = false;
        return storage_sim::OBJ_412;
    }
    let idx = storage_sim::sim_s3_find(st, key);
    if idx < 0 { return storage_sim::OBJ_412; }
    if storage_sim::sim_s3_is_worm_locked(st, idx) {
        st.worm_rejected += 1;
        return storage_sim::OBJ_412;
    }
    var cur_et: u8[>..] = [];
    storage_sim::sim_s3_format_etag(st.entries[idx].etag_ver, cur_et);
    if cur_et[..] != expected_etag { return storage_sim::OBJ_412; }
    let ver = storage_sim::sim_s3_store_commit(st, idx, key, data);
    if st.inject_ambiguous_next || storage_sim::sim_s3_roll(st, st.faults.ambiguous_put_ppm) {
        st.inject_ambiguous_next = false;
        st.ambiguous_injected += 1;
        return storage_sim::OBJ_ERR;
    }
    storage_sim::sim_s3_format_etag(ver, etag_out);
    return storage_sim::OBJ_OK;
}

fn ::obj_get_status(st: storage_sim::SimS3&, key: const u8[:], out: u8[>..]&, etag_out: u8[>..]&) -> i64 {
    out.clear();
    etag_out.clear();
    st.gets += 1;
    if st.inject_get_err_next {
        st.inject_get_err_next = false;
        return storage_sim::OBJ_ERR;
    }
    let idx = storage_sim::sim_s3_find(st, key);
    let sz = if idx >= 0 { st.entries[idx].v_len } else { 0 };
    if !storage_sim::sim_s3_advance_clock(st, false, sz) { return storage_sim::OBJ_ERR; }
    if idx < 0 { return storage_sim::OBJ_404; }
    let e = st.entries[idx];
    st.bytes_read += e.v_len;
    out.append(st.arena[e.v_off..e.v_off + e.v_len]);
    storage_sim::sim_s3_format_etag(e.etag_ver, etag_out);
    if st.inject_corrupt_next {
        st.inject_corrupt_next = false;
        st.corrupt_injected += 1;
        if out.len > 0 { out[out.len / 2] ^= 0x01; }
    }
    return storage_sim::OBJ_OK;
}

fn ::obj_get(st: storage_sim::SimS3&, key: const u8[:], out: u8[>..]&, etag_out: u8[>..]&) -> bool {
    return ::obj_get_status(st, key, out, etag_out) == storage_sim::OBJ_OK;
}

fn ::obj_get(st: storage_sim::SimS3&, key: const u8[:], out: u8[>..]&) -> bool {
    var etag_ig: u8[>..] = [];
    return ::obj_get(st, key, out, etag_ig);
}

fn ::obj_get_range(st: storage_sim::SimS3&, key: const u8[:], off: i64, len: i64, out: u8[>..]&) -> bool {
    out.clear();
    st.gets += 1;
    if off < 0 || len <= 0 { return false; }
    let idx = storage_sim::sim_s3_find(st, key);
    var avail: i64 = 0;
    if idx >= 0 && off < st.entries[idx].v_len {
        avail = st.entries[idx].v_len - off;
        if avail > len { avail = len; }
    }
    if !storage_sim::sim_s3_advance_clock(st, false, avail) { return false; }
    if idx < 0 || off >= st.entries[idx].v_len { return false; }
    let e = st.entries[idx];
    st.bytes_read += avail;
    out.append(st.arena[e.v_off + off..e.v_off + off + avail]);
    if st.inject_corrupt_next || storage_sim::sim_s3_roll(st, st.faults.corrupt_range_ppm) {
        st.inject_corrupt_next = false;
        st.corrupt_injected += 1;
        if out.len > 1 && (rand_u64(st.clock.prng) & 1) == 0 {
            out.pop(); // 1-byte truncation!
        } else if out.len > 0 {
            out[0] ^= 0x80; // 1-bit flip!
        }
    }
    return true;
}

fn ::obj_size(st: storage_sim::SimS3&, key: const u8[:]) -> i64 {
    let idx = storage_sim::sim_s3_find(st, key);
    if idx < 0 { return -1; }
    return st.entries[idx].v_len;
}

fn ::obj_get_suffix(st: storage_sim::SimS3&, key: const u8[:], suffix_len: i64,
                    out: u8[>..]&, total_size_out: i64&) -> bool {
    out.clear();
    total_size_out = 0;
    st.gets += 1;
    if suffix_len <= 0 { return false; }
    let idx = storage_sim::sim_s3_find(st, key);
    var avail: i64 = 0;
    if idx >= 0 {
        avail = min(suffix_len, st.entries[idx].v_len);
    }
    if !storage_sim::sim_s3_advance_clock(st, false, avail) { return false; }
    if idx < 0 { return false; }
    let e = st.entries[idx];
    total_size_out = e.v_len;
    let start = e.v_len - avail;
    st.bytes_read += avail;
    out.append(st.arena[e.v_off + start..e.v_off + e.v_len]);
    return true;
}

fn ::obj_del(st: storage_sim::SimS3&, key: const u8[:]) -> bool {
    st.dels += 1;
    if !storage_sim::sim_s3_advance_clock(st, true, 0) { return false; }
    let idx = storage_sim::sim_s3_find(st, key);
    if idx < 0 { return true; } // Idempotent S3 DELETE semantics (204)
    if storage_sim::sim_s3_is_worm_locked(st, idx) {
        st.worm_rejected += 1;
        return false; // COMPLIANCE Object Lock rejects delete until `retain_until_sec`!
    }
    st.entries[idx].alive = false;
    return true;
}

fn sim_s3_list_impl(st: SimS3&, prefix: const u8[:], keys_out: u8[][>..]&,
                    mtimes_out: i64[>..]&, want_mtimes: bool) -> bool {
    keys_out.clear();
    if want_mtimes { mtimes_out.clear(); }
    if !sim_s3_advance_clock(st, false, 0) { return false; }
    let stale = st.inject_stale_list || sim_s3_roll(st, st.faults.stale_list_ppm);
    st.inject_stale_list = false;
    var newest_idx: i64 = -1;
    var newest_ver: u64 = 0;
    if stale {
        for i in 0..st.entries.len {
            let e = st.entries[i];
            if !e.alive { continue; }
            let k = st.arena[e.k_off..e.k_off + e.k_len];
            if k.len < prefix.len || k[..prefix.len] != prefix { continue; }
            if e.etag_ver > newest_ver { newest_ver = e.etag_ver; newest_idx = i; }
        }
    }
    for i in 0..st.entries.len {
        let e = st.entries[i];
        let k = st.arena[e.k_off..e.k_off + e.k_len];
        if k.len < prefix.len || k[..prefix.len] != prefix { continue; }
        if e.alive {
            if stale && i == newest_idx { continue; } // Stale LIST omits most recently written matching key!
            keys_out.push(str(k));
            if want_mtimes { mtimes_out.push(e.last_modified_sec); }
        } else if stale {
            keys_out.push(str(k)); // Stale LIST resurrects recently deleted matching key!
            if want_mtimes { mtimes_out.push(-1); }
        }
    }
    return true;
}

fn ::obj_list(st: storage_sim::SimS3&, prefix: const u8[:], keys_out: u8[][>..]&) -> bool {
    var unused_m: i64[>..] = [];
    return storage_sim::sim_s3_list_impl(st, prefix, keys_out, unused_m, false);
}

fn ::obj_mtime(st: storage_sim::SimS3&, key: const u8[:]) -> i64 {
    let idx = storage_sim::sim_s3_find(st, key);
    if idx < 0 { return -1; }
    return st.entries[idx].last_modified_sec;
}

// Single-pass list returning both keys & `last_modified_sec` (kills 10,000x per-key `obj_mtime` GC storm!).
fn ::obj_list_mtimes(st: storage_sim::SimS3&, prefix: const u8[:],
                     keys_out: u8[][>..]&, mtimes_out: i64[>..]&) -> bool {
    return storage_sim::sim_s3_list_impl(st, prefix, keys_out, mtimes_out, true);
}

// Batched S3 `DeleteObjects` (<= 1000 keys/request, still honoring WORM Object Lock!).
fn ::obj_del_batch(st: storage_sim::SimS3&, keys: const u8[][:]) -> i64 {
    if keys.len == 0 { return 0; }
    var deleted: i64 = 0;
    var in_batch: i64 = 0;
    for kv in keys {
        if in_batch == 0 {
            st.dels += 1;
            if !storage_sim::sim_s3_advance_clock(st, true, 0) { return deleted; }
        }
        let idx = storage_sim::sim_s3_find(st, kv[..]);
        if idx < 0 {
            deleted += 1;
        } else if storage_sim::sim_s3_is_worm_locked(st, idx) {
            st.worm_rejected += 1;
        } else {
            st.entries[idx].alive = false;
            deleted += 1;
        }
        in_batch += 1;
        if in_batch >= 1000 { in_batch = 0; }
    }
    return deleted;
}

// ============================================================================
// 5. Stage 47D: Zero-IndexedDB Browser `OpfsBlockDev` (`FileSystemSyncAccessHandle`)
//    Zero C++ / Zero COOP-COEP: maps directly onto WASI `path_open`/`fd_read`/`fd_write`/
//    `fd_datasync`/`fd_filestat_set_size` inside a Dedicated Web Worker against WASM linear
//    memory, with automatic in-RAM `SimBlockDev` fallback in private/incognito sessions or
//    native VOPR runs!
// ============================================================================

extern fn opfs_wasi_fdatasync(fd: i32) -> i32 = "fdatasync";
extern fn opfs_wasi_ftruncate(fd: i32, sz: i64) -> i32 = "ftruncate";

root struct OpfsBlockDev {
    slot:            i32      = 0,
    fd:              i32      = 3,
    disk_cap:        i64      = 0,
    align:           i64      = PAGE_SIZE,
    in_ram_fallback: bool     = false,
    defer_flush:     bool     = false,
    opened:          bool     = false,
    writes:          i64      = 0,
    reads:           i64      = 0,
    flushes:         i64      = 0,
    bytes_written:   i64      = 0,
    bytes_read:      i64      = 0,
    ram_volatile:    u8[>..]  = [],
    ram_durable:     u8[>..]  = [],
}

fn opfs_block_path(slot: i32, off: i64, out: u8[>..]&) {
    out.clear();
    format(out, "/opfs/", slot, "/", off);
}

fn opfs_size(d: const OpfsBlockDev&) -> i64 {
    if d.in_ram_fallback { return d.ram_durable.len; }
    #if TARGET_ARCH == "wasm32" || TARGET_ARCH == "wasm64" {
        var sp: u8[>..] = [];
        format(sp, "/opfs/", d.slot, "/size");
        let info, ok = stat(sp[..]);
        if !ok { return -1; }
        return info.size;
    }
    return d.ram_durable.len;
}

fn opfs_grow(d: OpfsBlockDev&, new_size: i64) -> bool {
    if new_size <= 0 { return false; }
    let aligned = round_up_sector(new_size);
    if d.in_ram_fallback {
        if aligned > d.ram_durable.len {
            d.ram_durable.resize(aligned, 0);
            d.ram_volatile.resize(aligned, 0);
        }
        d.disk_cap = d.ram_durable.len;
        return true;
    }
    #if TARGET_ARCH == "wasm32" || TARGET_ARCH == "wasm64" {
        if opfs_wasi_ftruncate(d.fd, aligned) != 0 { return false; }
        d.disk_cap = aligned;
        return true;
    }
    d.disk_cap = aligned;
    return true;
}

fn opfs_close(d: OpfsBlockDev&) {
    d.opened = false;
}

// Simulate instant tab-kill crash in in-RAM fallback mode (discards un-flushed volatile writes!).
fn opfs_sim_crash(d: OpfsBlockDev&) {
    if !d.in_ram_fallback { return; }
    d.ram_volatile.clear();
    d.ram_volatile.append(d.ram_durable[..]);
}

fn opfs_open(d: OpfsBlockDev&, slot: i32 = 0, disk_cap: i64 = 524288,
             in_ram_fallback: bool = false, align: i64 = SECTOR_SIZE) -> bool {
    let cap = round_up_sector(if disk_cap < PAGE_SIZE * 4 { PAGE_SIZE * 4 } else { disk_cap });
    d.slot = if slot < 0 { 0 } else { slot };
    d.fd = 3 + d.slot;
    d.align = round_up_sector(align);
    d.writes = 0;
    d.reads = 0;
    d.flushes = 0;
    d.bytes_written = 0;
    d.bytes_read = 0;
    d.opened = false;

    #if TARGET_ARCH == "wasm32" || TARGET_ARCH == "wasm64" {
        if !in_ram_fallback {
            d.in_ram_fallback = false;
            let cur = opfs_size(d);
            if cur >= 0 {
                let target = if cur > cap { cur } else { cap };
                if cur < target && !opfs_grow(d, target) {
                    // Fall back cleanly to in-RAM buffer if OPFS quota/truncate fails
                    d.in_ram_fallback = true;
                } else {
                    d.disk_cap = target;
                    d.opened = true;
                    return true;
                }
            } else {
                // Restricted private/incognito mode: OPFS SyncAccessHandle unavailable -> in-RAM fallback
                d.in_ram_fallback = true;
            }
        } else {
            d.in_ram_fallback = true;
        }
    }
    #if TARGET_ARCH != "wasm32" && TARGET_ARCH != "wasm64" {
        let _ = in_ram_fallback;
        d.in_ram_fallback = true;
    }

    if d.ram_durable.len < cap {
        d.ram_durable.resize(cap, 0);
        d.ram_volatile.resize(cap, 0);
    }
    d.disk_cap = d.ram_durable.len;
    d.opened = true;
    return true;
}

fn opfs_read_block(d: OpfsBlockDev&, s: sim::Sim&, off: i64, len: i64, out: u8[>..]&) -> IoResult {
    let _ = s.seed;
    if !d.opened { return IoResult { status: IoStatus.Closed, bytes: 0 }; }
    if off < 0 || len <= 0 || (off % d.align) != 0 || (len % d.align) != 0 {
        return IoResult { status: IoStatus.Unaligned, bytes: 0 };
    }
    if off > d.disk_cap || len > d.disk_cap - off {
        return IoResult { status: IoStatus.OutOfBounds, bytes: 0 };
    }
    if d.in_ram_fallback {
        out.clear();
        out.append(d.ram_volatile[off..off + len]);
        d.reads += 1;
        d.bytes_read += len;
        return IoResult { status: IoStatus.Ok, bytes: len };
    }
    #if TARGET_ARCH == "wasm32" || TARGET_ARCH == "wasm64" {
        var p: u8[>..] = [];
        opfs_block_path(d.slot, off, p);
        out.clear();
        let got = read_file(p[..], 0, len, out);
        if got < 0 { return IoResult { status: IoStatus.Eio, bytes: got }; }
        if out.len < len { out.resize(len, 0); }
        d.reads += 1;
        d.bytes_read += len;
        return IoResult { status: IoStatus.Ok, bytes: len };
    }
    return IoResult { status: IoStatus.Eio, bytes: -1 };
}

fn opfs_write_block(d: OpfsBlockDev&, s: sim::Sim&, off: i64, data: const u8[:]) -> IoResult {
    let _ = s.seed;
    if !d.opened { return IoResult { status: IoStatus.Closed, bytes: 0 }; }
    if off < 0 || data.len <= 0 || (off % d.align) != 0 || (data.len % d.align) != 0 {
        return IoResult { status: IoStatus.Unaligned, bytes: 0 };
    }
    if off > d.disk_cap || data.len > d.disk_cap - off {
        if off > 9223372036854771712 - data.len || !opfs_grow(d, off + data.len) {
            return IoResult { status: IoStatus.OutOfBounds, bytes: 0 };
        }
    }
    if d.in_ram_fallback {
        for i in 0..data.len { d.ram_volatile[off + i] = data[i]; }
        d.writes += 1;
        d.bytes_written += data.len;
        return IoResult { status: IoStatus.Ok, bytes: data.len };
    }
    #if TARGET_ARCH == "wasm32" || TARGET_ARCH == "wasm64" {
        var p: u8[>..] = [];
        opfs_block_path(d.slot, off, p);
        if !write_file(p[..], data) {
            return IoResult { status: IoStatus.Eio, bytes: -1 };
        }
        d.writes += 1;
        d.bytes_written += data.len;
        return IoResult { status: IoStatus.Ok, bytes: data.len };
    }
    return IoResult { status: IoStatus.Eio, bytes: -1 };
}

fn opfs_fsync_force(d: OpfsBlockDev&, s: sim::Sim&) -> IoResult {
    let _ = s.seed;
    if !d.opened { return IoResult { status: IoStatus.Closed, bytes: 0 }; }
    if d.in_ram_fallback {
        d.ram_durable.clear();
        d.ram_durable.append(d.ram_volatile[..]);
        d.flushes += 1;
        return IoResult { status: IoStatus.Ok, bytes: 0 };
    }
    #if TARGET_ARCH == "wasm32" || TARGET_ARCH == "wasm64" {
        if opfs_wasi_fdatasync(d.fd) != 0 {
            return IoResult { status: IoStatus.Eio, bytes: -1 };
        }
        d.flushes += 1;
        return IoResult { status: IoStatus.Ok, bytes: 0 };
    }
    return IoResult { status: IoStatus.Eio, bytes: -1 };
}

fn opfs_fsync(d: OpfsBlockDev&, s: sim::Sim&) -> IoResult {
    if !d.opened { return IoResult { status: IoStatus.Closed, bytes: 0 }; }
    if d.defer_flush { return IoResult { status: IoStatus.Ok, bytes: 0 }; }
    return opfs_fsync_force(d, s);
}

fn opfs_write_sync(d: OpfsBlockDev&, s: sim::Sim&, off: i64, data: const u8[:]) -> IoResult {
    let wr = opfs_write_block(d, s, off, data);
    if !io_ok(wr) { return wr; }
    return opfs_fsync(d, s);
}
