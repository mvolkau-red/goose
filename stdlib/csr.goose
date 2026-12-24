// Stage 36B: Zero-overhead Compressed Sparse Row (CSR) arenas (`CsrBytes` & `CsrSlice<T>`).
//
// Stores variable-length byte slices or typed rows in two flat contiguous buffers:
//   - `#mono offs: u32[>..] = [0]` (monotone non-decreasing prefix offsets; `offs.len == rows + 1`)
//   - `data: u8[>..]` / `T[>..]`   (packed flat payload, 0 per-row heap allocations)
//
// `CsrBytes` matches Apache Arrow Utf8/Binary IPC layout directly (`offs_bytes`/`data_bytes`).
namespace csr;

root struct CsrBytes {
    #mono sealed offs: u32[>..] = [0],
    data:              u8[>..]  = [],
}

fn csr_clear(c: CsrBytes&) {
    c.offs.clear();
    c.offs.push(0);
    c.data.clear();
}

fn csr_init(c: CsrBytes&) {
    csr_clear(c);
}

pure fn csr_len(c: const CsrBytes&) -> i64 {
    return if c.offs.len > 0 { c.offs.len - 1 } else { 0 };
}

fn csr_push(c: CsrBytes&, s: const u8[:]) -> i64 {
    if c.offs.len == 0 { c.offs.push(0); }
    let idx = c.offs.len - 1;
    c.data.append(s);
    assert(c.data.len <= 0xFFFFFFFF);
    c.offs.push(c.data.len as! u32);
    return idx;
}

pure fn csr_get(c: const CsrBytes&, i: i64) -> const u8[:] {
    assert(i >= 0 && i < c.offs.len - 1);
    let lo = c.offs[i] as i64;
    let hi = c.offs[i + 1] as i64;
    assert(hi <= c.data.len);
    return c.data[lo..hi];
}

// Linear scan returning the first row index matching `needle`, or -1 if absent.
pure fn csr_find(c: const CsrBytes&, needle: const u8[:]) -> i64 {
    let n = csr_len(c);
    for i in 0..n {
        if csr_get(c, i) == needle { return i; }
    }
    return -1;
}

pure fn csr_offs_bytes(c: const CsrBytes&) -> const u8[:] {
    return bytes_of(c.offs[..]);
}

pure fn csr_data_bytes(c: const CsrBytes&) -> const u8[:] {
    return c.data[..];
}

// Generic typed CSR container (e.g. CSR adjacency lists, ragged rows, multi-value maps).
root struct CsrSlice<T> {
    #mono sealed offs: u32[>..] = [0],
    data:              T[>..]   = [],
}

fn slice_clear<T>(c: CsrSlice<T>&) {
    c.offs.clear();
    c.offs.push(0);
    c.data.clear();
}

pure fn slice_len<T>(c: const CsrSlice<T>&) -> i64 {
    return if c.offs.len > 0 { c.offs.len - 1 } else { 0 };
}

fn slice_push<T>(c: CsrSlice<T>&, xs: const T[:]) -> i64 {
    if c.offs.len == 0 { c.offs.push(0); }
    let idx = c.offs.len - 1;
    c.data.append(xs);
    assert(c.data.len <= 0xFFFFFFFF);
    c.offs.push(c.data.len as! u32);
    return idx;
}

fn slice_push_elem<T>(c: CsrSlice<T>&, x: T) {
    c.data.push(x);
}

fn slice_end_row<T>(c: CsrSlice<T>&) -> i64 {
    if c.offs.len == 0 { c.offs.push(0); }
    let idx = c.offs.len - 1;
    assert(c.data.len <= 0xFFFFFFFF);
    c.offs.push(c.data.len as! u32);
    return idx;
}

pure fn slice_get<T>(c: const CsrSlice<T>&, i: i64) -> const T[:] {
    assert(i >= 0 && i < c.offs.len - 1);
    let lo = c.offs[i] as i64;
    let hi = c.offs[i + 1] as i64;
    assert(hi <= c.data.len);
    return c.data[lo..hi];
}

// Direct zero-copy scatter builder (`CP-117`): computes monotonic prefix sums from `counts[0..n_rows]`
// into sealed `c.offs`, resizes `c.data`, and initializes `write_pos[0..n_rows]` in place so callers
// scatter straight into `c.data` with 0 secondary data allocation or copy!
fn slice_init_scatter<T>(c: CsrSlice<T>&, counts: const u32[:], write_pos: u32[:], fill: T) {
    let nr = counts.len;
    assert(write_pos.len >= nr);
    c.offs.clear();
    c.offs.resize(nr + 1, 0);
    var acc: i64 = 0;
    for r in 0..nr {
        assert(acc <= 0xFFFFFFFF);
        c.offs[r] = acc as! u32;
        write_pos[r] = acc as! u32;
        acc += counts[r];
    }
    assert(acc <= 0xFFFFFFFF);
    c.offs[nr] = acc as! u32;
    c.data.clear();
    c.data.resize(acc, fill);
}
