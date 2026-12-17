// Power-of-2 ring buffer with zero-copy two-slice `readable_slices`
// for `http_io`, SSE streams, and BFS queues.
namespace ring_buffer;

import std;

root struct Ring<T> {
    data: T[>..<] = [],
    mask: i64     = 0,
    head: i64     = 0,
    tail: i64     = 0,
}

fn init<T>(r: Ring<T>&, min_cap: i64, fill: T) {
    let cap = next_pow2(max(min_cap, 2));
    r.data.clear();
    r.data.resize(cap, fill);
    r.mask = cap - 1;
    r.head = 0;
    r.tail = 0;
}

pure fn cap<T>(r: const Ring<T>&) -> i64 { r.data.len }
pure fn len<T>(r: const Ring<T>&) -> i64 { r.tail - r.head }
pure fn is_empty<T>(r: const Ring<T>&) -> bool { r.tail == r.head }
pure fn is_full<T>(r: const Ring<T>&) -> bool { r.data.len == 0 || (r.tail - r.head) >= r.data.len }

fn clear<T>(r: Ring<T>&) {
    r.head = 0;
    r.tail = 0;
}

fn push<T>(r: Ring<T>&, v: T) -> bool {
    if is_full(r) { return false; }
    r.data[r.tail & r.mask] = v;
    r.tail += 1;
    return true;
}

fn pop<T>(r: Ring<T>&, out: T&) -> bool {
    if r.tail == r.head { return false; }
    out = r.data[r.head & r.mask];
    r.head += 1;
    return true;
}

fn peek<T>(r: const Ring<T>&, out: T&) -> bool {
    if r.tail == r.head { return false; }
    out = r.data[r.head & r.mask];
    return true;
}

// Returns the 1 or 2 contiguous readable slices covering all queued elements
// (first wraps at buffer end; second is empty when no wrap occurs).
fn readable_slices<T>(r: const Ring<T>&) -> const T[:], const T[:] {
    let n = r.tail - r.head;
    if n <= 0 || r.data.len == 0 { return r.data[0..0], r.data[0..0]; }
    let s = r.head & r.mask;
    let first_len = min(n, r.data.len - s);
    let rem = n - first_len;
    return r.data[s..s + first_len], r.data[0..rem];
}

// Advances `head` by `n` consumed elements (e.g. after `writev` over `readable_slices`).
fn consume<T>(r: Ring<T>&, n: i64) {
    let take = min(max(n, 0), r.tail - r.head);
    r.head += take;
}

// Appends up to `src.len` bytes into a byte ring buffer; returns bytes written.
fn write_bytes(r: Ring<u8>&, src: const u8[:]) -> i64 {
    let avail = r.data.len - (r.tail - r.head);
    let n = min(src.len, avail);
    if n <= 0 { return 0; }
    let w = r.tail & r.mask;
    let first = min(n, r.data.len - w);
    r.data[w..w + first].copy_from(src[..first]);
    if n > first {
        r.data[0..n - first].copy_from(src[first..n]);
    }
    r.tail += n;
    return n;
}

// Reads up to `max_bytes` from a byte ring buffer into `out`; returns bytes read.
fn read_bytes(r: Ring<u8>&, out: u8[>..]&, max_bytes: i64) -> i64 {
    let n = min(max(max_bytes, 0), r.tail - r.head);
    if n <= 0 { return 0; }
    let s = r.head & r.mask;
    let first = min(n, r.data.len - s);
    out.append(r.data[s..s + first]);
    if n > first {
        out.append(r.data[0..n - first]);
    }
    r.head += n;
    return n;
}
